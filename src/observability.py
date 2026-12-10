"""Agent-facing observation and recovery bundles.

This module turns low-level desktop state into artifacts that an AI can reason
about: screenshot, OCR text, UI tree, target candidates, and a short markdown
brief. It is intentionally best-effort. A missing OCR engine or inaccessible UI
tree should be visible in the bundle, not fatal to the workflow.
"""

from __future__ import annotations

import copy
import functools
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .backends.visual_policy import (
    ATTACHED_VISUAL_INPUT_CODE,
    attached_surface,
)
from .platform.contracts import CaptureUnavailableError

from .timing import (
    begin_process_timing,
    finish_process_timing,
    snapshot_process_timing,
    timing_enabled,
)


def _capture_process_timing_scope(func):
    """Always restore the observation's process-timing context."""

    @functools.wraps(func)
    def wrapped(*args, **kwargs):
        token = begin_process_timing()
        try:
            return func(*args, **kwargs)
        finally:
            finish_process_timing(token)

    return wrapped


def _consume_worker_spawn_timing(backend: Any) -> Dict[str, Any]:
    """Consume complete, role-labelled spawn aggregates from one backend."""

    roles = (
        ("command", "_a11y_client"),
        ("event", "_a11y_event_client"),
        ("authority", "_scene_cache_authority_client"),
    )
    by_role: Dict[str, Dict[str, Any]] = {}

    def merge(role: str, value: Dict[str, Any]) -> None:
        count = int(value.get("count") or 0)
        if count <= 0:
            return
        current = by_role.get(role)
        if current is None:
            by_role[role] = dict(value)
            return
        maxima = [
            float(item)
            for item in (current.get("max_ms"), value.get("max_ms"))
            if item is not None
        ]
        current.update(
            {
                "count": int(current.get("count") or 0) + count,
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

    consume_archived = getattr(backend, "consume_archived_worker_spawn_timing", None)
    if callable(consume_archived):
        archived = consume_archived()
        if isinstance(archived, list):
            for item in archived:
                if (
                    isinstance(item, (list, tuple))
                    and len(item) == 2
                    and isinstance(item[1], dict)
                ):
                    merge(str(item[0]), item[1])
    seen: set[int] = set()
    for role, attribute in roles:
        client = getattr(backend, attribute, None)
        if client is None or id(client) in seen:
            continue
        seen.add(id(client))
        consume = getattr(client, "consume_spawn_timing", None)
        if not callable(consume):
            continue
        value = consume()
        if isinstance(value, dict) and int(value.get("count") or 0) > 0:
            merge(role, value)

    counts = [int(value.get("count") or 0) for value in by_role.values()]
    failures = [int(value.get("failures") or 0) for value in by_role.values()]
    totals = [float(value.get("total_ms") or 0.0) for value in by_role.values()]
    maxima = [
        float(value["max_ms"])
        for value in by_role.values()
        if value.get("max_ms") is not None
    ]
    return {
        "count": sum(counts),
        "failures": sum(failures),
        "total_ms": round(sum(totals), 1),
        "max_ms": round(max(maxima), 1) if maxima else None,
        "by_role": by_role,
    }


_OCR_POOL: Optional[ThreadPoolExecutor] = None
_OCR_POOL_LOCK = threading.Lock()


def _shared_ocr_pool() -> ThreadPoolExecutor:
    """Lazily-created shared pool for per-frame work (OCR + contours).

    Both workers are pure-frame tasks (pyatspi never crosses threads, per
    the comment at the submit site), so one bounded pool serves every
    capture instead of paying thread create/join churn per observe.
    """
    global _OCR_POOL
    pool = _OCR_POOL
    if pool is not None:
        return pool
    with _OCR_POOL_LOCK:
        if _OCR_POOL is None:
            _OCR_POOL = ThreadPoolExecutor(
                max_workers=2, thread_name_prefix="vtcu-frame"
            )
        return _OCR_POOL


@_capture_process_timing_scope
def capture_state_bundle(
    backend: Any,
    output: str | Path,
    *,
    visuals: Optional[Iterable[str]] = None,
    recent_actions: Optional[List[Dict[str, Any]]] = None,
    previous_scene: Optional[Dict[str, Any]] = None,
    min_ocr_confidence: float = 0.5,
    annotate: bool = True,
    controls_override: Optional[Dict[str, Any]] = None,
    windows_override: Optional[List[Dict[str, Any]]] = None,
    window_override: Optional[Dict[str, Any]] = None,
    skip_ocr: bool = False,
    verbosity: str = "compact",
    ocr_regions: Optional[List[Dict[str, int]]] = None,
) -> Dict[str, Any]:
    """Capture a complete agent-readable state bundle.

    Writes the following files when possible:
      screenshot.png, screenshot_annotated.png, ui_tree.json, ocr.json,
      scene.json, state_delta.json, window.json, candidates.json,
      AGENT_BRIEF.md

    ``bundle["timing"]`` records per-phase wall-clock milliseconds (window,
    windows, screenshot, tree walk, OCR, scene build, annotation, total).
    OCR runs on a worker thread overlapped with the AT-SPI tree walk — the
    two dominant phases — so ``ocr_wait_ms`` shows how much OCR time
    remained after the walk finished.

    ``controls_override`` (``{"controls": [...], "meta": {...}}``) replaces
    the live tree walk with an already-spliced controls list (subtree-splice
    resync); the splice meta is recorded under ``bundle["splice"]`` and its
    measured walk time stands in for ``tree_ms``.

    ``windows_override`` (a ``list_windows()`` result) replaces the live
    inventory listing; the session shares one snapshot per observe so the
    per-window subprocess chain runs once, and the bundle records
    ``windows_source: "session_shared"`` instead of a misleading near-zero
    ``windows_ms``.

    ``window_override`` (a shared-inventory entry for the attached window)
    replaces the live ``get_window_info()`` call; ``application_identity``
    still runs so the receipt keeps its identity field, and the bundle
    records ``window_source: "session_shared"``.
    """
    out_dir = Path(output).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    # Recorded attachment facts only: an observation of an attached surface
    # still reports pixel-only targets, but must not publish their raw point
    # as a safe dispatch.
    attached_visual = attached_surface(backend) is not None

    bundle: Dict[str, Any] = {
        "output": str(out_dir),
        "timestamp": _utc_now(),
        "files": [],
        "errors": {},
    }
    timing: Dict[str, Any] = {
        "window_ms": 0.0,
        "windows_ms": 0.0,
        "screenshot_ms": 0.0,
        "tree_ms": 0.0,
        "ocr_ms": 0.0,
        "ocr_wait_ms": 0.0,
        "proposals_ms": 0.0,
        "scene_ms": 0.0,
        "annotate_ms": 0.0,
        "total_ms": 0.0,
    }
    # Detailed OCR timing is emitted only when the producer returns real
    # measurements. Missing or failed phases stay absent rather than becoming
    # fabricated zero-cost buckets.
    capture_timing_on = timing_enabled("VTCU_CAPTURE_TIMING")
    bundle["timing"] = timing
    total_started = time.monotonic()

    phase = time.monotonic()
    if window_override is not None:
        # The session's shared inventory already described the attached
        # window this command; describing it again would repeat the
        # per-window probe chain for a near-identical snapshot. Identity
        # reconciliation still runs so the receipt shape is unchanged.
        window = dict(window_override)
        identity_fn = getattr(backend, "application_identity", None)
        if identity_fn is not None:
            try:
                window["identity"] = identity_fn(
                    title=str(window.get("title") or "")
                )
            except Exception as exc:
                bundle.setdefault("errors", {})["window_identity"] = str(exc)
        bundle["window_source"] = "session_shared"
    else:
        window = _safe_call(lambda: backend.get_window_info(), "window", bundle) or {}
    _write_json(out_dir / "window.json", window, bundle)
    bundle["window"] = window
    timing["window_ms"] = _elapsed_ms(phase)

    phase = time.monotonic()
    if windows_override is not None:
        # The session already listed windows this command; re-listing would
        # repeat the per-window subprocess chain for a near-identical
        # snapshot.  The receipt records the sharing rather than a
        # near-zero "windows_ms" that would read as a free inventory.
        windows = windows_override
        bundle["windows_source"] = "session_shared"
    else:
        list_windows = getattr(backend, "list_windows", None)
        windows = _safe_call(list_windows, "windows", bundle) if list_windows else []
    windows = windows if isinstance(windows, list) else []
    _write_json(out_dir / "windows.json", windows, bundle)
    bundle["windows"] = windows
    timing["windows_ms"] = _elapsed_ms(phase)

    phase = time.monotonic()
    frame = _safe_call(lambda: backend.screenshot_region(), "screenshot", bundle)
    capture_result = getattr(backend, "_last_capture_result", None) if frame is not None else None
    frame_origin = (
        getattr(capture_result, "frame_origin", None)
        if capture_result is not None
        else None
    )
    capture_receipt: Dict[str, Any] = {}
    if capture_result is not None and hasattr(capture_result, "to_dict"):
        capture_receipt = capture_result.to_dict()
        bundle["capture"] = capture_receipt
    # Proposals are stamped with the capture's display generation so a
    # later stale-generation refusal can trust the stamp.  A
    # capture without generation metadata (legacy/test doubles) degrades to
    # 0, matching the legacy ``--visual`` shim's topology-unaware stamp.
    display_generation = getattr(capture_result, "display_generation", None)
    if not isinstance(display_generation, int) or isinstance(display_generation, bool):
        display_generation = 0
    if frame is not None:
        try:
            import cv2

            cv2.imwrite(str(out_dir / "screenshot.png"), frame)
            bundle["files"].append("screenshot.png")
            bundle["screenshot_size"] = {
                "width": int(frame.shape[1]),
                "height": int(frame.shape[0]),
            }
        except Exception as exc:
            bundle["errors"]["screenshot_write"] = str(exc)
    timing["screenshot_ms"] = _elapsed_ms(phase)

    # OCR and the AT-SPI tree walk are independent (OCR needs only the
    # screenshot; the walk needs only AT-SPI) and both spend their time in
    # native code (ONNX Runtime inference / D-Bus waits), so run OCR on a
    # worker thread while the walk proceeds on this thread. This roughly
    # halves the cost of a full observe, where the two phases otherwise
    # dominate serially. The walk stays on the calling thread so pyatspi
    # never crosses threads. Contours proposals (also pure frame work,
    # ~milliseconds of cv2) share the pool on a second worker.
    ocr_lines: List[Dict[str, Any]] = []
    ocr_pool: Optional[ThreadPoolExecutor] = None
    ocr_future = None
    contours_future = None
    ocr_phase_timing: Dict[str, Any] = {}
    if frame is not None:
        ocr_pool = _shared_ocr_pool()
        if not skip_ocr:
            def _run_ocr() -> List[Dict[str, Any]]:
                import json
                import os

                # Imported inside the worker so monkeypatching
                # ``src.vision.ocr.list_text`` keeps working in tests.
                from .vision.ocr import list_text

                target_regions = ocr_regions
                if target_regions is None:
                    raw_env = os.environ.get("VT_OCR_REGIONS", "").strip()
                    if raw_env:
                        try:
                            parsed = json.loads(raw_env)
                            if isinstance(parsed, list):
                                target_regions = parsed
                        except Exception:
                            pass
                if target_regions is not None:
                    kwargs: Dict[str, Any] = {
                        "min_confidence": min_ocr_confidence,
                        "regions": target_regions,
                    }
                else:
                    kwargs = {"min_confidence": min_ocr_confidence}
                # Keep the legacy call shape byte-for-byte when profiling is
                # off; tests and downstream adapters may wrap list_text with
                # the historical signature.
                if capture_timing_on:
                    kwargs["timing"] = ocr_phase_timing
                return list_text(frame, **kwargs)
            ocr_started = time.monotonic()
            ocr_future = ocr_pool.submit(_run_ocr)

        def _run_contours() -> tuple:
            # Returns (proposals, latency_ms, error) — the same degraded-
            # receipt convention as collect_proposals: a provider failure
            # removes its proposals but never fails the pass.
            from .vision.providers import ContoursProvider

            started = time.monotonic()
            try:
                proposals = ContoursProvider().propose(
                    frame, display_generation=display_generation
                )
                return proposals, _elapsed_ms(started), ""
            except Exception as exc:
                return [], _elapsed_ms(started), f"{type(exc).__name__}: {exc}"

        contours_future = ocr_pool.submit(_run_contours)

    tree_phase = time.monotonic()
    if controls_override is not None:
        tree = {"controls": list(controls_override.get("controls") or [])}
        splice_meta = dict(controls_override.get("meta") or {})
        bundle["splice"] = splice_meta
        controls = _normalize_controls(tree)
        _write_json(out_dir / "ui_tree.json", tree, bundle)
        bundle["control_count"] = len(controls)
        timing["tree_ms"] = float(splice_meta.get("walk_ms", 0.0))
    else:
        snapshot_scene = getattr(backend, "snapshot_scene_tree", backend.snapshot_tree)
        tree = _safe_call(lambda: snapshot_scene(), "ui_tree", bundle)
        controls = _normalize_controls(tree)
        _write_json(out_dir / "ui_tree.json", tree if tree is not None else [], bundle)
        bundle["control_count"] = len(controls)
        timing["tree_ms"] = _elapsed_ms(tree_phase)
    bundle["controls"] = controls

    # Surface a truncated/bounded tree walk so the agent knows the tree may be
    # partial instead of silently trusting a reduced control set.
    tree_status = getattr(backend, "_last_tree_status", None)
    bundle["tree_status"] = tree_status if isinstance(tree_status, dict) else {}
    authority_receipt = getattr(
        backend, "_last_scene_tree_cache_authority_receipt", {}
    )
    if not isinstance(authority_receipt, dict):
        authority_receipt = {}
    bundle["tree_cache"] = {
        "certified_reused": controls_override is None
        and getattr(backend, "_last_scene_tree_cache_reused", False) is True,
        "generation": copy.deepcopy(
            getattr(backend, "_last_scene_tree_generation_receipt", {})
        )
        if controls_override is None
        else {
            "source": "incremental_override",
            "snapshot_generation": None,
            "current_generation": None,
            "coherent": False,
        },
        "authority": copy.deepcopy(
            authority_receipt
        )
        if controls_override is None
        else {
            "status": "unavailable",
            "provider": "incremental_override",
            "reason": "no_full_snapshot",
        },
    }
    if isinstance(tree_status, dict) and tree_status.get("truncated"):
        bundle["errors"]["ui_tree"] = (
            f"tree walk {tree_status.get('reason', 'truncated')} after "
            f"{tree_status.get('nodes', 0)} nodes in "
            f"{tree_status.get('walk_seconds', 0):.1f}s"
        )

    if ocr_future is not None:
        wait_started = time.monotonic()
        try:
            ocr_lines = ocr_future.result()
        except Exception as exc:
            bundle["errors"]["ocr"] = str(exc)
        timing["ocr_wait_ms"] = _elapsed_ms(wait_started)
        timing["ocr_ms"] = _elapsed_ms(ocr_started)
        if capture_timing_on and ocr_phase_timing:
            for source, destination in (
                ("prep_ms", "ocr_prep_ms"),
                ("engine_ms", "ocr_engine_ms"),
                ("postprocess_ms", "ocr_postprocess_ms"),
                ("total_ms", "ocr_profile_total_ms"),
                ("engine_calls", "ocr_engine_calls"),
                ("cache_hit", "ocr_cache_hit"),
            ):
                if source in ocr_phase_timing:
                    timing[destination] = ocr_phase_timing[source]
    _write_json(out_dir / "ocr.json", {"lines": ocr_lines}, bundle)
    bundle["ocr_count"] = len(ocr_lines)

    visual_results = []
    template_ms = 0.0
    if visuals and frame is not None:
        template_started = time.monotonic()
        try:
            from .vision import find_visual_in

            for visual in visuals:
                try:
                    visual_results.append({
                        "template": visual,
                        "match": find_visual_in(visual, frame, confidence=0.8),
                    })
                except Exception as exc:
                    visual_results.append({"template": visual, "error": str(exc)})
        except Exception as exc:
            bundle["errors"]["visual_search"] = str(exc)
        template_ms = _elapsed_ms(template_started)
    bundle["visual_search"] = visual_results

    # One proposal pass per observe.  OCR lines are reused (no
    # second inference); contours arrive from the worker pool; --visual
    # template matches are converted, not re-matched.  Best-effort like every
    # other phase: a failure lands in errors['proposals'], never kills the
    # capture.
    proposal_set = None
    if frame is not None:
        proposals_started = time.monotonic()
        try:
            proposal_set = _build_proposal_set(
                frame=frame,
                display_generation=display_generation,
                ocr_lines=ocr_lines,
                ocr_ran=ocr_future is not None,
                ocr_ms=timing["ocr_ms"],
                ocr_error=str(bundle["errors"].get("ocr") or ""),
                visual_results=visual_results,
                template_ms=template_ms,
                contours_future=contours_future,
            )
        except Exception as exc:
            bundle["errors"]["proposals"] = str(exc)
            if contours_future is not None:
                # Never leak a pending worker into the pool shutdown below.
                try:
                    contours_future.result()
                except Exception:
                    pass
        timing["proposals_ms"] = _elapsed_ms(proposals_started)
    if proposal_set is not None:
        bundle["proposals"] = proposal_set.to_dict()
        if capture_receipt:
            bundle["proposals"]["capture"] = capture_receipt
        _write_json(out_dir / "proposals.json", bundle["proposals"], bundle)
    bundle["proposal_count"] = (
        len(proposal_set.proposals) if proposal_set is not None else 0
    )

    from .scene import (
        build_scene_graph,
        build_scene_targets,
        collect_dialogs,
        collect_popups,
        diff_scenes,
    )

    phase = time.monotonic()
    scene = build_scene_graph(
        tree,
        ocr_lines,
        image_regions=_fusion_regions(visual_results, proposal_set),
        screenshot_size=bundle.get("screenshot_size"),
        frame_origin=frame_origin,
        window=window,
        previous=previous_scene,
        windows=windows,
    )
    if capture_receipt:
        scene["coordinate_authority"] = capture_receipt
    state_delta = diff_scenes(previous_scene, scene)
    _write_json(out_dir / "scene.json", scene, bundle)
    _write_json(out_dir / "state_delta.json", state_delta, bundle)
    bundle["scene"] = scene
    bundle["scene_summary"] = scene.get("summary") or {}
    bundle["state_delta"] = state_delta
    bundle["dialogs"] = collect_dialogs(scene)
    bundle["popups"] = collect_popups(scene)

    targets = build_scene_targets(
        scene,
        bundle.get("screenshot_size"),
        attached_visual=attached_visual,
    )
    candidates = {
        "timestamp": bundle["timestamp"],
        "window": window,
        "screenshot_size": bundle.get("screenshot_size"),
        "scene_version": scene.get("version"),
        "targets": targets,
        "visual_search": visual_results,
        "capture": capture_receipt or None,
    }
    _write_json(out_dir / "candidates.json", candidates, bundle)
    bundle["candidate_count"] = len(targets)
    timing["scene_ms"] = _elapsed_ms(phase)

    phase = time.monotonic()
    if annotate and frame is not None:
        try:
            annotated = frame.copy()
            _annotate_state(
                annotated,
                targets,
                visual_results,
                recent_actions or [],
                proposal_set=proposal_set,
            )
            import cv2

            cv2.imwrite(str(out_dir / "screenshot_annotated.png"), annotated)
            bundle["files"].append("screenshot_annotated.png")
        except Exception as exc:
            bundle["errors"]["annotation"] = str(exc)
    timing["annotate_ms"] = _elapsed_ms(phase)

    # Each producer flag has an independent sink. Enabling walk or worker
    # timing no longer requires VTCU_CAPTURE_TIMING as a hidden third switch.
    if timing_enabled("VTCU_PROC_TIMING"):
        timing["proc"] = snapshot_process_timing()
    if timing_enabled("VTCU_AUTHORITY_TIMING"):
        timing["worker_spawn"] = _consume_worker_spawn_timing(backend)
    if controls_override is None and timing_enabled("VTCU_WALK_TIMING"):
        try:
            authority_receipt_t = (
                getattr(backend, "_last_scene_tree_cache_authority_receipt", {}) or {}
            )
            auth_timing = authority_receipt_t.get("timing") or {}
            if isinstance(auth_timing, dict):
                for key in ("walk_full_ms", "walk_cache_reused"):
                    if key in auth_timing:
                        timing[key] = auth_timing[key]
        except Exception:
            pass

    brief = render_agent_brief(
        bundle,
        targets,
        proposal_set=proposal_set,
        verbosity=verbosity,
        attached_visual=attached_visual,
    )
    (out_dir / "AGENT_BRIEF.md").write_text(brief, encoding="utf-8")
    bundle["files"].append("AGENT_BRIEF.md")

    timing["total_ms"] = _elapsed_ms(total_started)
    _write_json(out_dir / "state.json", bundle, bundle)
    return bundle


def build_target_candidates(
    controls: List[Dict[str, Any]],
    ocr_lines: List[Dict[str, Any]],
    screenshot_size: Optional[Dict[str, int]] = None,
    *,
    attached_visual: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Build stable-enough target ids from UI controls and OCR text.

    ``attached_visual`` keeps OCR rows visible but publishes no ``click_text``
    suggestion for them: that route cannot bind its matched point to the
    attached window as the event recipient.
    """
    targets: Dict[str, Dict[str, Any]] = {}

    for i, ctrl in enumerate(controls):
        role = str(ctrl.get("role") or "")
        name = str(ctrl.get("name") or ctrl.get("automation_id") or "")
        bbox = ctrl.get("bbox") if isinstance(ctrl.get("bbox"), dict) else None
        if not name and not ctrl.get("automation_id"):
            continue
        if role and role not in _ACTIONABLE_ROLES and not ctrl.get("automation_id"):
            continue

        base = ctrl.get("automation_id") or name or role or f"control-{i}"
        target_id = _unique_id(targets, f"tree:{_slug(base)}")
        selector: Dict[str, Any] = {}
        if ctrl.get("automation_id"):
            selector["automation_id"] = ctrl.get("automation_id")
        elif name:
            selector["name"] = name
        if role:
            selector["role"] = role

        targets[target_id] = {
            "id": target_id,
            "kind": "tree",
            "label": name or ctrl.get("automation_id") or target_id,
            "role": role,
            "bbox": bbox,
            "selector": selector,
            "suggested_action": {"type": "click", **selector},
        }

    for i, line in enumerate(ocr_lines):
        text = str(line.get("text") or "").strip()
        if not text:
            continue
        target_id = _unique_id(targets, f"ocr:{_slug(text)}")
        region = _padded_region(line, screenshot_size, padding=36)
        confidence = _safe_float(line.get("confidence"), 0.5)
        action: Dict[str, Any] = {
            "type": "click_text",
            "text": text,
            "ocr_confidence": max(0.4, min(confidence - 0.05, 0.95)),
            "region": region,
        }
        target_row = {
            "id": target_id,
            "kind": "ocr_text",
            "label": text,
            "text": text,
            "bbox": _bbox_from_line(line),
            "confidence": line.get("confidence"),
            "suggested_action": action,
        }
        if attached_visual:
            target_row["suggested_action"] = {}
            target_row["refusal"] = {
                "code": ATTACHED_VISUAL_INPUT_CODE,
                "path": "request.action.target",
                "route": "scene_ocr_target",
                "message": (
                    "OCR text on an attached window is read-only: its "
                    "matched point cannot be bound to the window as the "
                    "event recipient"
                ),
            }
        targets[target_id] = target_row

    return targets


def render_agent_brief(
    bundle: Dict[str, Any],
    targets: Dict[str, Dict[str, Any]],
    *,
    failure: Optional[Dict[str, Any]] = None,
    proposal_set: Any = None,
    verbosity: str = "compact",
    attached_visual: bool = False,
) -> str:
    """Render a short markdown brief for an AI operator.

    ``attached_visual`` is true for an attached surface. Pixel-only targets
    are still listed (they are real observations) but the brief never
    prescribes replaying their raw point, and it says which route remains
    available instead.

    ``proposal_set`` adds the capped Set-of-Mark proposals
    section in compact mode only — full-mode consumers read
    ``proposals.json`` directly, and the section's token cost is pinned to
    the compact size class.  When omitted, the set is rebuilt from
    ``bundle["proposals"]`` if present.
    """
    if not attached_visual:
        # A failure bundle or a retained candidates file carries the same
        # refusal rows without the capture call's flag.
        attached_visual = any(
            isinstance(target, dict)
            and isinstance(target.get("refusal"), dict)
            and target["refusal"].get("code") == ATTACHED_VISUAL_INPUT_CODE
            for target in targets.values()
        )
    lines = ["# Agent Brief", ""]
    window = bundle.get("window") or {}
    title = window.get("title") or "unknown"
    size = bundle.get("screenshot_size") or {}
    if size:
        lines.append(f"Window: {title}, screenshot {size.get('width')}x{size.get('height')}")
    else:
        lines.append(f"Window: {title}")
    identity = window.get("identity") or {}
    native_id = identity.get("window_id") or window.get("window_id")
    if native_id is not None:
        lines.append(f"Native window: {native_id} (authoritative attachment)")
    pid_facts = [
        f"{key}={identity[key]}"
        for key in ("launch_pid", "agent_pid", "window_pid", "atspi_pid")
        if identity.get(key) is not None
    ]
    if pid_facts:
        lines.append("PID evidence: " + ", ".join(pid_facts))
    for warning in identity.get("warnings") or []:
        lines.append(f"Identity warning: {warning}")
    lines.append(f"Controls: {bundle.get('control_count', 0)}")
    lines.append(f"OCR lines: {bundle.get('ocr_count', 0)}")
    lines.append(f"Candidate targets: {len(targets)}")
    scene_summary = bundle.get("scene_summary") or {}
    if scene_summary:
        lines.append(
            "Scene: "
            f"{scene_summary.get('nodes', 0)} nodes, "
            f"{scene_summary.get('fused', 0)} fused, "
            f"{scene_summary.get('actionable', 0)} actionable"
        )
    delta_summary = (bundle.get("state_delta") or {}).get("summary") or {}
    if delta_summary:
        lines.append(
            "Delta: "
            f"+{delta_summary.get('added', 0)} "
            f"-{delta_summary.get('removed', 0)} "
            f"~{delta_summary.get('changed', 0)}"
        )
    lines.append("")

    dialogs = bundle.get("dialogs") or []
    if dialogs:
        lines.append("## Dialogs")
        for dialog in dialogs:
            purpose = dialog.get("purpose") or "unknown"
            evidence = dialog.get("purpose_evidence")
            modal = " modal" if dialog.get("modal") else ""
            lines.append(
                f"- `{dialog.get('title')}`:{modal} purpose={purpose}"
                + (f" ({evidence})" if evidence else "")
            )
            if dialog.get("message"):
                lines.append(f"  message: {dialog['message']}")
            buttons = dialog.get("buttons") or []
            if buttons:
                labels = [
                    button.get("label") or "?"
                    if button.get("enabled")
                    else f"{button.get('label') or '?'} (disabled)"
                    for button in buttons
                ]
                lines.append(f"  buttons: {', '.join(labels)}")
        lines.append("")

    popups = bundle.get("popups") or []
    if popups:
        lines.append("## Popups")
        for popup in popups:
            popup_type = popup.get("type") or "unknown"
            evidence = popup.get("type_evidence")
            lines.append(
                f"- `{popup.get('label')}`: type={popup_type}"
                + (f" ({evidence})" if evidence else "")
            )
            if popup.get("anchor_node"):
                lines.append(f"  anchor: {popup['anchor_node']}")
            items = popup.get("items") or []
            if items:
                lines.append(f"  items: {', '.join(items)}")
        lines.append("")

    if verbosity == "compact":
        if proposal_set is None and bundle.get("proposals"):
            try:
                from .vision.contracts import ProposalSet

                proposal_set = ProposalSet.from_dict(bundle["proposals"])
            except Exception:
                proposal_set = None
        if proposal_set is not None:
            from .vision.som import render_som_section

            lines.extend(render_som_section(proposal_set))

    if failure:
        lines.extend([
            "## Failure",
            f"Action: {failure.get('action_type', '?')}",
            f"Error: {failure.get('error', '?')}",
            "",
        ])

    errors = bundle.get("errors") or {}
    if errors:
        lines.append("## Warnings")
        for key, value in errors.items():
            lines.append(f"- {key}: {value}")
        lines.append("")

    if bundle.get("control_count", 0) == 0 and bundle.get("ocr_count", 0) > 0:
        if attached_visual:
            lines.append(
                "Accessibility tree is empty or unavailable. Visual/OCR "
                "dispatch is unavailable on this attached window; OCR text "
                "below is for orientation and verification only."
            )
        else:
            lines.append("Accessibility tree is empty or unavailable. Prefer `click_text`, `hover_text`, or visual selectors.")
        lines.append("")

    def _render_target(target: Dict[str, Any]) -> str:
        action = target.get("suggested_action", {})
        label = target.get("label") or target.get("id")
        refusal = target.get("refusal")
        if isinstance(refusal, dict) and refusal.get("code"):
            return (
                f"- {target['id']}: {target.get('role') or target.get('kind') or 'target'} "
                f"`{label}` at {_short_bbox(target.get('bbox'))}; "
                f"pixel dispatch unavailable ({refusal.get('code')}); "
                "use an accessibility action or observe read-only"
            )
        if target.get("kind") == "ocr_text":
            return (
                f"- {target['id']}: OCR text `{label}` at {_short_bbox(target.get('bbox'))}; "
                "MCP `act` arguments "
                f"`{json.dumps({'action': action}, ensure_ascii=False)}`"
            )
        return (
            f"- {target['id']}: {target.get('role') or 'control'} `{label}`; "
            "MCP `act` arguments "
            f"`{json.dumps({'action': action}, ensure_ascii=False)}`"
        )

    all_targets = list(targets.values())
    # Interactive controls lead (and OCR text, a primary click_text targeting
    # mode); static tree text is demoted to landmarks so the actionable list is
    # not dominated by captions and subtitles.
    recommended = [
        target
        for target in all_targets
        if target.get("interactive") or target.get("kind") == "ocr_text"
    ]
    # Deduplicate: when multiple targets share a label, keep the one with the
    # largest bbox (the actual control, not its inner text child).
    seen_labels: Dict[str, int] = {}
    deduped: List[Dict[str, Any]] = []
    for target in recommended:
        label = (target.get("label") or "").strip().lower()
        if not label:
            deduped.append(target)
            continue
        bbox = target.get("bbox") or {}
        area = (bbox.get("width") or 0) * (bbox.get("height") or 0)
        if label in seen_labels:
            existing = deduped[seen_labels[label]]
            existing_bbox = existing.get("bbox") or {}
            existing_area = (existing_bbox.get("width") or 0) * (existing_bbox.get("height") or 0)
            if area > existing_area:
                deduped[seen_labels[label]] = target
        else:
            seen_labels[label] = len(deduped)
            deduped.append(target)
    recommended = deduped
    # Sort by relevance: showing+visible first, then by bbox area descending
    # so prominent controls lead and small header chrome doesn't dominate.
    def _relevance(t: Dict[str, Any]) -> tuple:
        state = t.get("state") or {}
        visible = state.get("showing", True) and state.get("visible", True) and not state.get("offscreen", False)
        bbox = t.get("bbox") or {}
        area = (bbox.get("width") or 0) * (bbox.get("height") or 0)
        return (not visible, -area)
    recommended.sort(key=_relevance)
    landmarks = [
        target
        for target in all_targets
        if not target.get("interactive")
        and target.get("kind") != "ocr_text"
        and target.get("bbox")
    ]

    lines.append("## Recommended Targets")
    if not all_targets:
        lines.append("- No targets found. Use a screenshot, visual template, or coordinate/region selector.")
    elif not recommended:
        lines.append("- No interactive controls found; see Text Landmarks below or use OCR/coordinate selectors.")
    else:
        for target in recommended[:25]:
            lines.append(_render_target(target))
    lines.append("")

    if landmarks:
        lines.append("## Text Landmarks")
        lines.append("Static text (not directly interactive) — orient by these or reach them via `find`/OCR.")
        for target in landmarks[:15]:
            label = target.get("label") or target.get("id")
            lines.append(f"- {target['id']}: {target.get('role') or 'text'} `{label}`")
        lines.append("")

    lines.append("## After Navigation")
    lines.append(
        "After an action changes the current view, wait for the expected "
        "transition or re-observe before targeting view-specific controls. "
        "Rendering and accessibility updates are asynchronous, and target "
        "IDs should come from the latest observation. \"No control found\" "
        "usually means the control is not present in the current scene; "
        "confirm the active view and re-observe before treating it as a "
        "selector or tool failure."
    )
    lines.append("")

    lines.append("## Next Step")
    if failure:
        lines.append("Inspect `screenshot_annotated.png`, then retry with a target from `candidates.json` or a narrower region.")
    else:
        lines.append(
            "Call MCP `act` with one recommended arguments object above. "
            "Its response includes the next screenshot; do not reuse stale "
            "target ids after navigation."
        )
    lines.append("")
    return "\n".join(lines)


def write_failure_bundle(
    backend: Any,
    *,
    action: Dict[str, Any],
    action_index: int,
    error: str,
    detail: Optional[Dict[str, Any]] = None,
    wait_results: Optional[List[Dict[str, Any]]] = None,
    recent_actions: Optional[List[Dict[str, Any]]] = None,
    root: str | Path = "results/failures",
) -> Optional[Path]:
    """Write a failure bundle and return its directory."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    action_type = str(action.get("type") or "action")
    out_dir = Path(root).expanduser().resolve() / f"{action_index:03d}_{_slug(action_type)}_{stamp}"
    failure = {
        "timestamp": _utc_now(),
        "action_index": action_index,
        "action_type": action_type,
        "action": action,
        "error": error,
        "detail": detail or {},
        "wait_results": wait_results or [],
    }
    try:
        bundle = capture_state_bundle(
            backend,
            out_dir,
            recent_actions=recent_actions,
            annotate=True,
        )
        (out_dir / "failure.json").write_text(
            json.dumps(failure, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        targets = {}
        try:
            candidates = json.loads((out_dir / "candidates.json").read_text(encoding="utf-8"))
            targets = candidates.get("targets", {})
        except Exception:
            pass
        brief = render_agent_brief(bundle, targets, failure=failure)
        (out_dir / "error.md").write_text(brief, encoding="utf-8")
        _write_latest_pointer(Path(root).expanduser().resolve(), out_dir)
        return out_dir
    except Exception:
        return None


def load_targets(path_or_dir: str | Path) -> Dict[str, Dict[str, Any]]:
    """Load a target map from candidates.json, state dir, or direct JSON."""
    p = Path(path_or_dir).expanduser().resolve()
    if p.is_dir():
        p = p / "candidates.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("targets"), dict):
        return data["targets"]
    if isinstance(data, dict):
        return data
    raise ValueError(f"Targets file must contain an object: {p}")


def suggest_from_trace(trace_path: str | Path, failure: Optional[str | Path] = None) -> str:
    """Create a lightweight repair suggestion from a JSONL trace/failure dir."""
    entries = []
    p = Path(trace_path).expanduser().resolve()
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    failed = next((e for e in reversed(entries) if e.get("status") == "error"), None)
    lines = ["# Suggested Repair", ""]
    if not failed:
        lines.append("No failed action was found in the trace.")
        return "\n".join(lines)

    action = failed.get("action", "?")
    error = str(failed.get("error") or "")
    lines.append(f"Failed action: `{action}`")
    lines.append(f"Error: {error}")
    lines.append("")

    if "OCR text not found" in error:
        lines.extend([
            "- Run `observe` and inspect `ocr.json` to see the exact text OCR can read.",
            "- Remove or widen the `region` if the target text is outside the search area.",
            "- If OCR sees the text but clicking misses, specify an explicit `offset` (clamped to the text interior).",
        ])
    elif "Visual match not found" in error or action in {"click", "hover"}:
        lines.extend([
            "- Check whether the template is stale by running `observe --visual <template>`.",
            "- Re-crop the template from a clean screenshot if typography or layout changed.",
            "- Prefer `click_text` or `click_target` when the label is readable.",
        ])
    elif "wait condition failed" in error:
        lines.extend([
            "- Inspect `wait_results` in the trace to see which condition timed out.",
            "- Increase `timeout` only after confirming the expected UI change actually happens.",
            "- For visual UIs, prefer `assert_text` or `assert_visual` for the postcondition.",
        ])
    else:
        lines.extend([
            "- Open the failure bundle screenshot and candidates if available.",
            "- Retry using a target id from `candidates.json` or a narrower explicit selector.",
        ])

    failure_dir = _resolve_failure_dir(failure or failed.get("failure_bundle"))
    if failure_dir:
        lines.append("")
        lines.append(f"Failure bundle: {failure_dir}")
        candidates = failure_dir / "candidates.json"
        if candidates.exists():
            lines.append(f"Targets: {candidates}")

    return "\n".join(lines)


def _safe_call(fn, key: str, bundle: Dict[str, Any]) -> Any:
    try:
        return fn()
    except Exception as exc:
        bundle["errors"][key] = str(exc)
        if key == "screenshot" and isinstance(exc, CaptureUnavailableError):
            bundle["capture_refusal"] = {
                "code": exc.code,
                "message": str(exc),
                "route": exc.route,
            }
        return None


def _elapsed_ms(started: float) -> float:
    """Milliseconds since a ``time.monotonic()`` timestamp, rounded."""
    return round((time.monotonic() - started) * 1000.0, 1)


def _write_json(path: Path, data: Any, bundle: Dict[str, Any]) -> None:
    try:
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        bundle["files"].append(path.name)
    except Exception as exc:
        bundle.setdefault("errors", {})[f"write_{path.name}"] = str(exc)


def _normalize_controls(tree: Any) -> List[Dict[str, Any]]:
    if isinstance(tree, dict) and isinstance(tree.get("controls"), list):
        return tree["controls"]
    if isinstance(tree, list):
        return tree
    return []


def _fusion_regions(
    visual_results: List[Dict[str, Any]], proposal_set: Any
) -> List[Dict[str, Any]]:
    """Build the ``image_regions`` fusion input for one observe.

    Template proposals enrich their legacy ``--visual`` region (same match,
    now with full contract provenance) so template candidates keep the live
    re-match dispatch path.  Contours/learned proposals fuse as first-class
    ``vision:`` nodes, and text-anchored composites ride with them — a
    compact graphic grounded by its adjacent label is exactly the
    actionable ``vision:`` candidate an agent clicks.  OCR proposals are
    deliberately absent — the same lines already fused through the OCR
    path (identical geometry), and the OCR tier's scene representation
    stays the ``ocr:`` node.
    """
    proposals = list(proposal_set.proposals) if proposal_set is not None else []
    by_label: Dict[str, List[Any]] = {}
    for proposal in proposals:
        if proposal.source == "template":
            by_label.setdefault(proposal.label, []).append(proposal)

    regions: List[Dict[str, Any]] = []
    for result in visual_results:
        item = dict(result)
        stem = Path(str(result.get("template") or "")).stem
        matched = by_label.get(stem)
        if matched:
            item["proposal"] = matched[0].to_dict()
        regions.append(item)
    for proposal in proposals:
        if proposal.source in ("contours", "learned", "composite"):
            regions.append({"proposal": proposal.to_dict()})
    return regions


def _build_proposal_set(
    *,
    frame: Any,
    display_generation: int,
    ocr_lines: List[Dict[str, Any]],
    ocr_ran: bool,
    ocr_ms: float,
    ocr_error: str,
    visual_results: List[Dict[str, Any]],
    template_ms: float,
    contours_future: Any,
) -> Any:
    """Assemble one ``ProposalSet`` from the observe pipeline's own artifacts.

    Unlike ``collect_proposals`` this never re-runs a provider: OCR lines are
    the ones the observe already computed (RapidOCR inference runs once per
    capture), ``--visual`` template matches are converted rather than
    re-matched, and contours arrive pre-computed from the worker pool.
    Provider order, within-provider confidence sort, dedupe, and the
    degraded-receipt convention follow ``collect_proposals`` exactly
    (precedence: template → OCR → contours).
    """
    from .vision.contracts import (
        ProposalSet,
        ProposalSource,
        ProviderReceipt,
        RegionProposal,
        dedupe_proposals,
        hash_frame,
    )
    from .vision.providers import ocr_line_to_proposal

    sha = hash_frame(frame)
    ordered: List[Any] = []
    receipts: List[Any] = []

    if visual_results:
        proposals: List[Any] = []
        errors: List[str] = []
        for result in visual_results:
            match = result.get("match")
            if match:
                proposals.append(
                    RegionProposal(
                        region={
                            "left": int(match["left"]),
                            "top": int(match["top"]),
                            "width": int(match["width"]),
                            "height": int(match["height"]),
                        },
                        source=ProposalSource.TEMPLATE.value,
                        provider_id="template_registry",
                        frame_sha256=sha,
                        display_generation=display_generation,
                        label=Path(str(result.get("template") or "")).stem,
                        kind="template",
                        confidence=max(0.0, min(1.0, float(match.get("confidence", 0.0)))),
                    )
                )
            elif result.get("error"):
                errors.append(str(result["error"]))
        proposals.sort(key=lambda p: -p.confidence)
        ordered.extend(proposals)
        receipts.append(
            ProviderReceipt(
                provider_id="template_registry",
                source=ProposalSource.TEMPLATE.value,
                proposal_count=len(proposals),
                latency_ms=template_ms,
                error="; ".join(errors),
            )
        )

    if ocr_ran:
        proposals = [
            ocr_line_to_proposal(
                line, frame_sha256=sha, display_generation=display_generation
            )
            for line in ocr_lines
        ]
        proposals.sort(key=lambda p: -p.confidence)
        ordered.extend(proposals)
        receipts.append(
            ProviderReceipt(
                provider_id="ocr_lines",
                source=ProposalSource.OCR.value,
                proposal_count=len(proposals),
                latency_ms=ocr_ms,
                error=ocr_error,
            )
        )

    if contours_future is not None:
        contours_proposals, contours_ms, contours_error = contours_future.result()
        # ContoursProvider already emits its deterministic order; keep the
        # collect_proposals within-provider confidence sort for parity.
        contours_proposals = sorted(contours_proposals, key=lambda p: -p.confidence)
        ordered.extend(contours_proposals)
        receipts.append(
            ProviderReceipt(
                provider_id="contours_cv2",
                source=ProposalSource.CONTOURS.value,
                proposal_count=len(contours_proposals),
                latency_ms=contours_ms,
                error=contours_error,
            )
        )

    # Fusion tail — same passes collect_proposals applies: ground compact
    # graphics named by adjacent text, then label unlabeled contour glyphs.
    from .vision.composite import anchor_adjacent_graphics
    from .vision.glyphs import label_glyph_regions

    return ProposalSet(
        frame_sha256=sha,
        display_generation=display_generation,
        proposals=label_glyph_regions(
            anchor_adjacent_graphics(dedupe_proposals(ordered)), frame
        ),
        provider_receipts=receipts,
    )


def _annotate_state(
    frame: Any,
    targets: Dict[str, Dict[str, Any]],
    visual_results: List[Dict[str, Any]],
    recent_actions: List[Dict[str, Any]],
    proposal_set: Any = None,
) -> None:
    from .record.overlay import draw_click_marker, draw_match_box, draw_text_marker

    for i, target in enumerate(list(targets.values())[:40]):
        bbox = target.get("bbox")
        if bbox:
            draw_match_box(frame, bbox, label=str(i))
    for result in visual_results:
        match = result.get("match")
        if match:
            draw_match_box(frame, match, color=(255, 0, 255), label="visual")
    for action in recent_actions[-10:]:
        cx = action.get("center_x")
        cy = action.get("center_y")
        if cx is not None and cy is not None:
            draw_click_marker(frame, int(cx), int(cy), label=str(action.get("type", "action")))
    if proposal_set is not None and proposal_set.proposals:
        # Numbered SOM boxes, drawn last so proposal numbers sit
        # on top of the target-index boxes they may overlap.
        from .vision.som import draw_som_boxes, som_entries

        draw_som_boxes(frame, som_entries(proposal_set))
    draw_text_marker(frame, f"targets={len(targets)}", position="top-left")


def _padded_region(
    line: Dict[str, Any],
    screenshot_size: Optional[Dict[str, int]],
    padding: int,
) -> Dict[str, int]:
    left = int(line.get("left", 0)) - padding
    top = int(line.get("top", 0)) - padding
    right = int(line.get("right", line.get("left", 0))) + padding
    bottom = int(line.get("bottom", line.get("top", 0))) + padding
    if screenshot_size:
        width = max(1, int(screenshot_size.get("width", right)))
        height = max(1, int(screenshot_size.get("height", bottom)))
        left = max(0, min(left, width - 1))
        top = max(0, min(top, height - 1))
        right = max(left + 1, min(right, width))
        bottom = max(top + 1, min(bottom, height))
    return {"left": left, "top": top, "width": right - left, "height": bottom - top}


def _bbox_from_line(line: Dict[str, Any]) -> Dict[str, int]:
    return {
        "left": int(line.get("left", 0)),
        "top": int(line.get("top", 0)),
        "width": int(line.get("width", 0)),
        "height": int(line.get("height", 0)),
        "right": int(line.get("right", 0)),
        "bottom": int(line.get("bottom", 0)),
    }


def _safe_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _short_bbox(bbox: Any) -> str:
    if not isinstance(bbox, dict):
        return "unknown bbox"
    return f"{bbox.get('left')},{bbox.get('top')} {bbox.get('width')}x{bbox.get('height')}"


def _slug(value: Any) -> str:
    text = str(value).strip().lower()
    text = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return text[:48] or "target"


def _unique_id(existing: Dict[str, Any], base: str) -> str:
    if base not in existing:
        return base
    i = 2
    while f"{base}:{i}" in existing:
        i += 1
    return f"{base}:{i}"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _write_latest_pointer(root: Path, out_dir: Path) -> None:
    try:
        root.mkdir(parents=True, exist_ok=True)
        (root / "latest.txt").write_text(str(out_dir), encoding="utf-8")
    except Exception:
        pass


def _resolve_failure_dir(failure: Optional[str | Path]) -> Optional[Path]:
    if not failure:
        return None
    p = Path(failure).expanduser().resolve()
    if p.is_file() and p.name == "latest.txt":
        try:
            p = Path(p.read_text(encoding="utf-8").strip())
        except Exception:
            return None
    return p if p.exists() and p.is_dir() else None


_ACTIONABLE_ROLES = {
    "button",
    "check box",
    "combo box",
    "edit",
    "hyperlink",
    "list item",
    "menu item",
    "radio button",
    "tab item",
    "tree item",
}
