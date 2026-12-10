"""Command-line interface for VulcansTrace-Computer-Use.

    vtcu discover --exe app.exe --output ui.json
    vtcu run --script demo.json [--trace trace.jsonl] [--dry-run]
    vtcu validate demo.json
    vtcu capture-templates --ui ui.json --output templates/
    vtcu templates-check --templates-dir templates/ --frame shot.png
    vtcu screenshot --output screenshot.png
    vtcu session --title-re "VulcansTrace" --output state/session/
    vtcu daemon --window-id 6291471 --output state/daemon/
    vtcu nested-wayland-cell --exec dotnet run --project MyApp.csproj
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

def _carry_execution_evidence(result: Dict[str, Any], exc: BaseException) -> None:
    """Publish the scoped evidence an exception carries onto its receipt.

    A compositor-session receipt is a durable artifact, and a raise after
    real platform activity is exactly the case where the receipt's own
    guessed `dispatched` is weakest. The measured snapshot outranks the
    guess: it is joined monotonically, so a known YES can never be written
    down as a NO because the failure happened to be labelled `not_applied`.
    """
    from .platform.dispatch_scope import execution_evidence_of, merge_verdict

    evidence = execution_evidence_of(exc)
    if evidence is None:
        return
    result["dispatched"] = merge_verdict(
        result.get("dispatched", False), evidence.dispatched
    )
    result["execution"] = evidence.to_dict()


def _validate_masks(masks) -> List[Tuple[int, int, int, int]]:
    """Validate a parsed masks JSON value.

    Each mask must be a 4-int sequence [left, top, right, bottom].
    Raises ValueError with a clear message on any deviation; this is the
    boundary between user input (CLI string) and the recorder/overlay code
    that unpacks via `for left, top, right, bottom in masks`.
    """
    if not isinstance(masks, list):
        raise ValueError(
            f"top-level must be a list, got {type(masks).__name__}"
        )
    for i, m in enumerate(masks):
        if not isinstance(m, (list, tuple)):
            raise ValueError(
                f"mask #{i} must be a list of 4 ints, got {type(m).__name__}"
            )
        if len(m) != 4:
            raise ValueError(
                f"mask #{i} must have 4 elements [l,t,r,b], got {len(m)}"
            )
        for j, v in enumerate(m):
            if not isinstance(v, int) or isinstance(v, bool):
                raise ValueError(
                    f"mask #{i} coord {j} must be int, got "
                    f"{type(v).__name__} ({v!r})"
                )
    return masks


def cmd_discover(args: argparse.Namespace) -> int:
    """Discover the UI tree of an app and write it as JSON."""
    from .discover import discover_tree

    try:
        tree = discover_tree(
            exe_path=args.exe,
            title=args.title,
            title_re=args.title_re,
            automation_id=args.automation_id,
            pid=args.pid,
            max_depth=args.max_depth,
            launch_wait=args.launch_wait,
        )
    except Exception as exc:
        print(f"discover failed: {exc}", file=sys.stderr)
        return 1

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(tree, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"discover: {tree.get('control_count', 0)} controls → {output}")
    return 0


def _print_risk_block(result: Dict[str, Any], output: Any) -> None:
    """Say on stderr that the safety check blocked an action, and how an
    operator lets that one action through."""
    if result.get("status") != "risk_policy_blocked":
        return
    print(f"action blocked: {result.get('error')}", file=sys.stderr)
    request = result.get("approval_request") or {}
    if request.get("id"):
        print(
            f"to approve it once: python -m src approve {request['id']} --output {output}",
            file=sys.stderr,
        )


def cmd_run(args: argparse.Namespace) -> int:
    """Execute a declarative action script.

    Each action runs as the session's admitted ``act`` command carrying
    THIS invocation's explicit ``--mode``: admission, the grant
    and the receipt apply per action, and a refusal is reported and fails
    the run — never retried as best-effort. Dry-run stays a pure trace
    log: nothing is dispatched, so nothing needs admission.
    """
    from .script.loader import load_script
    from .script.jsonl import TraceLogger
    from .script.schema import close_left_unresolved, extract_selector

    try:
        script = load_script(args.script)
    except Exception as exc:
        print(f"load failed: {exc}", file=sys.stderr)
        return 1

    logger = TraceLogger(output=args.trace)

    # Optional video recording
    recorder = None
    if args.video:
        from .record import Recorder
        import json as _json

        masks = []
        if args.masks:
            try:
                masks = _json.loads(args.masks)
            except _json.JSONDecodeError:
                print(f"invalid masks JSON: {args.masks}", file=sys.stderr)
                logger.close()
                return 1
            try:
                masks = _validate_masks(masks)
            except ValueError as e:
                print(f"invalid masks: {e}", file=sys.stderr)
                logger.close()
                return 1

        recorder = Recorder(
            output_path=args.video,
            fps=args.fps,
            cursor_highlight=not args.no_cursor,
            cursor_style=args.cursor_style,
            masks=masks,
            segment_labels=not args.no_labels,
            startup_delay=args.startup_delay,
        )

    actions = script.get("actions", [])

    if args.dry_run:
        try:
            logger.log(
                action="meta",
                status="ok",
                elapsed_ms=0.0,
                mode="dry_run",
                action_count=len(actions),
            )
            for action in actions:
                logger.log(
                    action=action.get("type", ""),
                    status="skip",
                    elapsed_ms=0.0,
                    reason="dry_run",
                    selector=extract_selector(action),
                )
            logger.log(
                action="meta",
                status="ok",
                elapsed_ms=0.0,
                mode="complete",
                all_passed=True,
            )
        finally:
            logger.close()
        return 0

    session = None
    ok = False
    try:
        session = _build_session(args)
        # The session owns the executor that actually runs each action.
        # Forward the script-level defaults the direct-executor path used
        # to read from the script dict, and keep recorder segmentation.
        session.executor.recorder = recorder
        session.executor._failure_dir = script.get("failure_dir", "results/failures")
        for key in ("exe", "targets", "targets_file"):
            if key in script:
                session.executor.script[key] = script[key]
        if recorder:
            recorder.start()
        ok = True
        for action in actions:
            action_type = action.get("type", "")
            try:
                result = session.process(
                    {
                        "command": "act",
                        "mode": args.mode,
                        "action": action,
                        # A script paces itself with explicit wait actions;
                        # no per-action settle or observation beyond the
                        # executor's own receipts.
                        "settle": 0,
                        "observe": False,
                    }
                )
            except Exception as exc:
                logger.log(
                    action=action_type,
                    status="error",
                    elapsed_ms=0.0,
                    error=str(exc),
                    outcome="unknown",
                )
                if close_left_unresolved(action, "unknown"):
                    ok = False
                    break
                if action.get("required", True):
                    ok = False
                continue
            status = result.get("status")
            entry = result.get("trace_entry") or {}
            outcome = result.get("outcome", entry.get("outcome"))
            if status == "refused":
                refusal = result.get("refusal") or {}
                logger.log(
                    action=action_type,
                    status="refused",
                    elapsed_ms=0.0,
                    error=result.get("error"),
                    refusal=refusal,
                    outcome=outcome or "not_applied",
                )
                print(
                    f"action refused ({refusal.get('code')}): "
                    f"{refusal.get('message')}",
                    file=sys.stderr,
                )
            else:
                # Mirror the executor's own trace entry so --trace keeps
                # recording what ran (the session journal holds it too).
                fields = {
                    key: value
                    for key, value in entry.items()
                    if key not in ("action", "status", "elapsed_ms")
                }
                if status == "risk_policy_blocked":
                    fields.update(error=result.get("error"), outcome="not_applied")
                logger.log(
                    action=entry.get("action", action_type),
                    status=entry.get("status", status),
                    elapsed_ms=entry.get("elapsed_ms", 0.0),
                    **fields,
                )
                if status == "error" and result.get("error"):
                    print(f"action failed: {result['error']}", file=sys.stderr)
                _print_risk_block(result, args.output)
            if close_left_unresolved(action, outcome or ("unknown" if status not in ("ok", "refused") else None)):
                ok = False
                break
            if status != "ok" and action.get("required", True):
                ok = False
        logger.log(
            action="meta",
            status="ok" if ok else "fail",
            elapsed_ms=0.0,
            mode="complete",
            all_passed=ok,
        )
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
    except Exception as exc:
        print(f"executor crashed: {exc}", file=sys.stderr)
    finally:
        if recorder:
            result = recorder.stop()
            if result:
                logger.log(
                    action="meta",
                    status="ok" if ok else "partial",
                    elapsed_ms=0.0,
                    mode="recording_result",
                    **{k: v for k, v in result.items() if k != "video"},
                )
        if session is not None:
            session.close()
        logger.close()

    return 0 if ok else 1


def cmd_validate(args: argparse.Namespace) -> int:
    """Validate a script without executing it."""
    from .script.loader import load_script

    try:
        script = load_script(args.script)
    except Exception as exc:
        print(f"invalid: {exc}", file=sys.stderr)
        return 1

    actions = script.get("actions", [])
    print(f"valid: {len(actions)} actions")
    for i, a in enumerate(actions):
        from .script.schema import SELECTOR_FIELDS
        sel_keys = [k for k in a if k in SELECTOR_FIELDS]
        print(f"  [{i:3d}] {a['type']:<15s}  selector={sel_keys or '-'}")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    """Inspect a discover JSON file."""
    ui_path = Path(args.ui_file)
    if not ui_path.exists():
        print(f"file not found: {ui_path}", file=sys.stderr)
        return 1

    data = json.loads(ui_path.read_text(encoding="utf-8"))
    controls = data.get("controls", [])

    if args.control:
        # Find a specific control by automation_id
        found = [c for c in controls if c.get("automation_id") == args.control]
        if not found:
            print(f"control '{args.control}' not found", file=sys.stderr)
            return 1
        for c in found:
            print(json.dumps(c, indent=2, ensure_ascii=False))
        return 0

    # Summary mode
    win = data.get("window", {})
    print(f"window: {win.get('title', '?')}")
    print(f"class:  {win.get('class_name', '?')}")
    print(f"controls: {len(controls)}")
    print()

    # Group by role
    from collections import Counter
    roles = Counter(c.get("role", "?") for c in controls)
    for role, count in roles.most_common():
        print(f"  {role:<25s} {count}")

    print()
    # Show controls with automation_id set (most actionable)
    actionable = [c for c in controls if c.get("automation_id")]
    print(f"actionable (has automation_id): {len(actionable)}")
    for c in actionable[:20]:
        name = c.get("name", "")
        aid = c.get("automation_id", "")
        role = c.get("role", "")
        patterns = c.get("patterns", [])
        p_str = f"  patterns={patterns}" if patterns else ""
        print(f"  {aid:<30s} {role:<15s} {name}{p_str}")

    if len(actionable) > 20:
        print(f"  ... and {len(actionable) - 20} more")


def cmd_capture_templates(args: argparse.Namespace) -> int:
    """Auto-generate template images from a discover JSON's control bboxes."""
    import json as _json

    ui_path = Path(args.ui)
    if not ui_path.exists():
        print(f"file not found: {ui_path}", file=sys.stderr)
        return 1

    data = _json.loads(ui_path.read_text(encoding="utf-8"))
    controls = data.get("controls", [])
    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)

    from .vision import crop_template, _capture_screen
    from .backends.roles import is_actionable

    # Capture a fresh screenshot
    try:
        screenshot = _capture_screen()
    except Exception as exc:
        print(f"screenshot failed: {exc}", file=sys.stderr)
        return 1
    from .vision.contracts import hash_frame as _hash_frame

    frame_h, frame_w = screenshot.shape[:2]
    frame_digest = _hash_frame(screenshot)

    # Filter controls
    filter_roles = set(args.filter_role) if args.filter_role else None
    captured = 0
    template_map = {}
    seen_fnames: dict = {}  # fname -> count, for collision detection

    for ctrl in controls:
        bbox = ctrl.get("bbox", {})
        if not bbox or not bbox.get("width") or not bbox.get("height"):
            continue
        if bbox.get("width", 0) < 5 or bbox.get("height", 0) < 5:
            continue  # too small, probably noise

        role = ctrl.get("role", "")
        if filter_roles:
            if role not in filter_roles:
                continue
        else:
            # Default: only actionable controls
            if not is_actionable(role):
                continue

        # Build a filename from automation_id or name
        ident = ctrl.get("automation_id") or ctrl.get("name", "").replace(" ", "_") or f"ctrl_{ctrl.get('depth', 0)}"
        ident = ident.replace("/", "_").replace("\\", "_")
        fname = f"{role}_{ident}.png".replace(" ", "_")

        # Collision handling: if we've seen this fname, append _2, _3, ...
        if fname in seen_fnames:
            seen_fnames[fname] += 1
            n = seen_fnames[fname]
            stem, ext = fname.rsplit(".", 1)
            fname = f"{stem}_{n}.{ext}"
            # Also suffix the ident so the map key stays unique and
            # matches the file suffix
            ident = f"{ident}_{n}"
        else:
            seen_fnames[fname] = 1

        try:
            out_path = str(out_dir / fname)
            record = crop_template(
                screenshot,
                bbox,
                out_path,
                padding=args.padding,
                control_bbox=bbox,
            )
            template_map[ident] = {
                "file": fname,
                "sha256": record["sha256"],
                "bbox": record["bbox"],
                "scale": record["scale"],
                "quality": record["quality"],
            }
            captured += 1
        except Exception as exc:
            print(f"  skip {ident}: {exc}", file=sys.stderr)

    # Write an index so the AI knows which template to use. The v2 index
    # carries the shared source-frame digest plus each template's crop
    # provenance (bbox, capture scale, quality) — enough to register the
    # templates with lineage or audit them for staleness later
    # (vtcu templates-check).
    index_path = out_dir / "templates.json"
    index_path.write_text(
        _json.dumps(
            {
                "schema": "vtcu.templates-index/2",
                "source_frame": {
                    "sha256": frame_digest,
                    "width": int(frame_w),
                    "height": int(frame_h),
                },
                "templates": template_map,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    print(f"captured {captured} templates → {out_dir}/")
    print(f"index: {index_path}")
    return 0


def cmd_templates_check(args: argparse.Namespace) -> int:
    """Audit a template directory against a frame for staleness.

    Every ``*.png`` in the directory is assessed explicitly: ``fresh``
    (still matches), ``stale`` (no match and the recorded crop site
    changed — the UI moved on), ``moved_or_resized``, ``inconclusive``
    (no match, no provenance), or ``low_information`` (the template
    itself is uniform/too small — it never should have been registered).
    Exit 0 when every template is fresh/moved/inconclusive, 1 when any
    template is stale or low-information (both demand a re-crop), 2 on
    usage errors.
    """
    import json as _json
    import hashlib as _hashlib
    from pathlib import Path as _Path

    from .vision.templates import TemplateEntry, assess_staleness

    templates_dir = _Path(args.templates_dir)
    if not templates_dir.is_dir():
        print(f"template directory not found: {templates_dir}", file=sys.stderr)
        return 2

    if args.frame:
        try:
            import cv2
        except ImportError:
            print("Need opencv-python to read a frame image", file=sys.stderr)
            return 2
        frame = cv2.imread(args.frame)
        if frame is None:
            print(f"cannot read frame image: {args.frame}", file=sys.stderr)
            return 2
    else:
        from .vision import _capture_screen

        try:
            frame = _capture_screen(args.window_id)
        except Exception as exc:
            print(f"screenshot failed: {exc}", file=sys.stderr)
            return 2

    provenance: dict = {}
    source_frame: dict = {}
    index_path = templates_dir / "templates.json"
    if index_path.is_file():
        try:
            doc = _json.loads(index_path.read_text(encoding="utf-8"))
        except ValueError:
            doc = {}
        if isinstance(doc, dict):
            records = doc.get("templates")
            if isinstance(records, dict):
                provenance = records
            frame_block = doc.get("source_frame")
            if isinstance(frame_block, dict):
                source_frame = frame_block


    actionable_count = 0
    for png in sorted(templates_dir.glob("*.png")):
        record = provenance.get(png.stem, {})
        if not isinstance(record, dict):
            record = {}
        bbox = record.get("bbox")
        entry = TemplateEntry(
            name=png.stem,
            path=str(png),
            sha256=_hashlib.sha256(png.read_bytes()).hexdigest(),
            source_frame_sha256=str(source_frame.get("sha256") or ""),
            source_frame_size=(
                {
                    "width": int(source_frame["width"]),
                    "height": int(source_frame["height"]),
                }
                if source_frame.get("width") and source_frame.get("height")
                else None
            ),
            bbox=(
                {k: int(bbox[k]) for k in ("left", "top", "width", "height")}
                if isinstance(bbox, dict)
                else None
            ),
            scale=float(record.get("scale", 1.0) or 1.0),
        )
        verdict = assess_staleness(entry, frame)
        status = verdict.get("status")
        if status in ("stale", "low_information"):
            actionable_count += 1
        print(f"{png.stem}: {status} — {verdict.get('reason', '')}")

    summary = (
        f"{actionable_count} template(s) need a re-crop"
        if actionable_count
        else "no stale templates"
    )
    print(f"audited {templates_dir}: {summary}")
    return 1 if actionable_count else 0


def cmd_mission_validate_receipt(args: argparse.Namespace) -> int:
    """Independently reopen and validate one W7 mission proof bundle."""
    from .sdk.mission_evidence import (
        MissionEvidenceError,
        validate_mission_proof_bundle,
    )

    try:
        validation = validate_mission_proof_bundle(args.bundle)
    except MissionEvidenceError as exc:
        payload = {
            "schema": "vtcu.cross_os_mission_gate_report/1",
            "status": "invalid",
            "valid": False,
            "passed": False,
            "error": exc.to_dict(),
        }
        if args.json:
            print(json.dumps(payload, sort_keys=True))
        else:
            print(
                f"mission-validate-receipt refused: {exc.code}: {exc}",
                file=sys.stderr,
            )
        return 1

    payload = validation.to_dict()
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(
            "mission-validate-receipt: "
            f"{'PASS' if validation.passed else 'FAIL'} · "
            f"{validation.gate_report['attempt_count']} attempts · "
            f"bundle {validation.bundle_sha256}"
        )
    return 0 if validation.passed else 1


def cmd_mission_report(args: argparse.Namespace) -> int:
    """Validate one W7 proof bundle and write its deterministic HTML report."""
    from .sdk.mission_evidence import (
        MissionEvidenceError,
        write_mission_html_report,
    )

    try:
        validation = write_mission_html_report(args.bundle, args.output)
    except MissionEvidenceError as exc:
        payload = {
            "schema": "vtcu.cross_os_mission_gate_report/1",
            "status": "invalid",
            "valid": False,
            "passed": False,
            "error": exc.to_dict(),
        }
        if args.json:
            print(json.dumps(payload, sort_keys=True))
        else:
            print(f"mission-report refused: {exc.code}: {exc}", file=sys.stderr)
        return 1

    payload = validation.to_dict()
    payload["output"] = str(Path(args.output).expanduser().resolve())
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(
            "mission-report: "
            f"{'PASS' if validation.passed else 'FAIL'} → {payload['output']}"
        )
    return 0 if validation.passed else 1


def cmd_mission_admission(args: argparse.Namespace) -> int:
    """Inspect a durable mission root's admission facts, or record the
    decision owner's explicit disposition of one run's admission hold."""
    from .sdk.mission_admission import (
        MISSION_ADMISSION_SCHEMA,
        MissionAdmissionError,
        inspect_checkpoint_root,
        record_disposition,
    )

    root = Path(args.mission_root).expanduser()
    try:
        if args.dispose is None:
            stray = [
                flag
                for flag, value in (
                    ("--evidence-sha256", args.evidence_sha256),
                    ("--decided-by", args.decided_by),
                    ("--reason", args.reason),
                )
                if value is not None
            ]
            if stray:
                raise MissionAdmissionError(
                    "invalid_disposition_request",
                    f"{', '.join(stray)} only apply with --dispose",
                )
            payload = inspect_checkpoint_root(root)
        else:
            missing = [
                flag
                for flag, value in (
                    ("--evidence-sha256", args.evidence_sha256),
                    ("--decided-by", args.decided_by),
                    ("--reason", args.reason),
                )
                if value is None
            ]
            if missing:
                raise MissionAdmissionError(
                    "invalid_disposition_request",
                    f"--dispose requires {', '.join(missing)}",
                )
            payload = record_disposition(
                root,
                run_directory=args.dispose,
                evidence_sha256=args.evidence_sha256,
                decided_by=args.decided_by,
                reason=args.reason,
            )
    except MissionAdmissionError as exc:
        refusal = {
            "schema": MISSION_ADMISSION_SCHEMA,
            "status": "refused",
            "error": exc.to_dict(),
        }
        if args.json:
            print(json.dumps(refusal, sort_keys=True))
        else:
            print(f"mission-admission refused: {exc.code}: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(payload, sort_keys=True))
    elif args.dispose is None:
        blocking = payload["blocking_runs"]
        print(
            "mission-admission: new missions "
            f"{'allowed' if payload['new_mission_allowed'] else 'refused'} · "
            f"{len(blocking)} blocking · {len(payload['disposed_runs'])} disposed"
        )
        for run in blocking:
            print(
                f"  {run['run_directory']} {run['lifecycle']} "
                f"run_id={run['run_id']} recovery={run['recovery']} "
                f"evidence_sha256={run['evidence_sha256']}"
            )
    else:
        record = payload["record"]
        print(
            "mission-admission: disposition recorded for "
            f"{record['run_directory']} ({record['lifecycle']}) · "
            f"record {payload['record_sha256']}"
        )
    return 0


def cmd_screenshot(args: argparse.Namespace) -> int:
    """Capture a single screenshot."""
    from .record.overlay import draw_click_marker, draw_text_marker

    try:
        import cv2
    except ImportError:
        print("opencv-python required: pip install opencv-python-headless", file=sys.stderr)
        return 1

    title_re = getattr(args, "title_re", None)
    pid = getattr(args, "pid", None)
    window_id = getattr(args, "window_id", None)

    if title_re or pid or window_id:
        backend = _make_backend()
        try:
            if window_id:
                backend._window_id = window_id
                if pid:
                    backend._pid = pid
            else:
                backend.find_window(title_re=title_re or "", pid=pid)
            frame = backend.screenshot_region()
        except Exception as exc:
            print(f"screenshot failed: {exc}", file=sys.stderr)
            return 1
        finally:
            _close_backend_platform(backend)
    else:
        from .vision import _capture_screen

        try:
            frame = _capture_screen()
        except Exception as exc:
            print(f"screenshot failed: {exc}", file=sys.stderr)
            return 1

    if frame is None:
        print("screenshot failed: no frame captured", file=sys.stderr)
        return 1

    if args.annotate and args.click_x is not None and args.click_y is not None:
        draw_click_marker(frame, args.click_x, args.click_y, label="manual")
        draw_text_marker(frame, f"click=({args.click_x},{args.click_y})", position="top-left")

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    cv2.imwrite(str(out), frame)
    print(f"screenshot: {out} ({frame.shape[1]}x{frame.shape[0]})")
    return 0


def _make_backend():
    from .platform.factory import create_platform

    return create_platform().backend


def _close_backend_platform(backend) -> None:
    """Close factory-owned services attached to a short-lived backend."""
    owner = getattr(backend, "_platform_owner", None)
    if owner is not None:
        owner.close()


def cmd_observe(args: argparse.Namespace) -> int:
    """Capture an agent-facing state bundle for the current app/window.

    The bundle lands in a numbered ``<output>/0000_observe/`` subdirectory;
    the printed path is authoritative.
    """
    import signal

    from .session import DesktopSession

    os.environ.setdefault("VT_ATSPI_WALK_BUDGET_S", "30")

    timeout_s = getattr(args, "timeout", 60)
    session = None
    result = None
    try:
        backend = _make_backend()
        session = DesktopSession(
            backend,
            args.output,
            min_ocr_confidence=args.ocr_confidence,
            annotate=not args.no_annotate,
        )
        # Selecting the window may launch or activate it - an effect - so it
        # goes through the session's admitted `attach` with this
        # invocation's explicit --mode, exactly as `session` does. Calling
        # session.attach() directly ran that effect with no grant in force,
        # so every selector-bearing observe failed `authority_missing`.
        attached = _attach_session(session, args)
        if not attached.get("attached"):
            from .sdk import InProcessClient, Request

            response = InProcessClient(session).process(
                Request(command="windows", args={"desktop": True})
            )
            inventory = (
                response.result
                if response.ok
                else {
                    "status": "error",
                    "error": response.error.to_dict() if response.error else {},
                }
            )
            print(
                "observe needs a target window; choose a native window_id "
                "from this desktop inventory:",
                file=sys.stderr,
            )
            print(json.dumps(inventory, indent=2), file=sys.stderr)
            return 2

        if hasattr(signal, "SIGALRM"):
            def _alarm_handler(signum, frame):
                raise TimeoutError(f"observe exceeded {timeout_s}s timeout")

            old_handler = signal.signal(signal.SIGALRM, _alarm_handler)
            signal.alarm(timeout_s)
        try:
            result = session.observe(label="observe", visuals=args.visual or [])
        finally:
            if hasattr(signal, "SIGALRM"):
                signal.alarm(0)
                signal.signal(signal.SIGALRM, old_handler)
    except TimeoutError as exc:
        print(f"observe timeout: {exc}", file=sys.stderr)
        out_dir = Path(args.output)
        partial = sorted(out_dir.rglob("screenshot.png"))
        if partial:
            print(f"partial results: {partial[-1].parent}")
        return 1
    except Exception as exc:
        print(f"observe failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if session is not None:
            session.close()

    print(f"observe: {result.get('candidate_count', 0)} targets -> {result['output']}")
    print(f"brief: {Path(result['output']) / 'AGENT_BRIEF.md'}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Report installed dependencies and runtime capabilities as JSON.

    With ``--self-test``, run the L4.F release-readiness self-test instead:
    profile detection, route checks, and a live windows→attach→observe→
    reversible-action slice against the bundled fixture app, producing a
    receipted report (see src/selftest.py).
    """
    if getattr(args, "self_test", False):
        from .selftest import run_self_test

        report = run_self_test(
            output_dir=args.output,
            profile=getattr(args, "profile", "auto"),
            include_screenshots=getattr(args, "include_screenshots", False),
            deep=getattr(args, "deep", False),
            qualified_workers=getattr(args, "qualified_workers", None),
        )
        print(json.dumps(report, indent=2, default=str))
        return int(report.get("exit_code", 1))

    from .platform.capability_registry import probe_capability_report
    from .platform.factory import detect_display_server, probe_capabilities

    display_server = detect_display_server()
    caps = probe_capabilities(display_server)
    claim_report = probe_capability_report(caps)


    report = {
        "display_server": display_server,
        "display": caps.display,
        "python": sys.version.split()[0],
        "dependencies": {
            "gi": caps.atspi_available,
            "mss": "mss" in caps.capture_providers,
            "xshm_ctypes": "xshm_ctypes" in caps.capture_providers,
            "opencv": _check_import("cv2"),
            "numpy": _check_import("numpy"),
            "uiautomation": _check_import("uiautomation"),
        },
        "system_tools": {
            "xdotool": shutil.which("xdotool") is not None,
            "xwd": shutil.which("xwd") is not None,
            "xwininfo": shutil.which("xwininfo") is not None,
            "convert": shutil.which("convert") is not None,
            "ydotool": shutil.which("ydotool") is not None,
            "dbus-send": shutil.which("dbus-send") is not None,
        },
        "capabilities": caps.to_dict(),
        "capability_axes": claim_report["axes"],
        "support_claim": claim_report["support_claim"],
        "qualification": claim_report["qualification"],
        "capability_evidence": claim_report["evidence"],
        "capability_limitations": claim_report["limitations"],
        "activation_surfaces": claim_report.get("activation_surfaces", []),
        "mission_workflows": claim_report.get("mission_workflows", []),
        "agent_navigation_claims": claim_report.get(
            "agent_navigation_claims", []
        ),
    }
    print(json.dumps(report, indent=2))
    return 0


def cmd_capabilities(args: argparse.Namespace) -> int:
    """Report live runtime facts, the support claim, and reachable surfaces.

    The support claim answers which cell this host resolves to. It never
    answered "what is here?", so shipped surfaces went unfound; the
    catalog answers that second question beside it.
    """
    from .platform.capability_registry import probe_capability_report
    from .platform.factory import detect_display_server, probe_capabilities
    from .platform.surface_catalog import build_surface_catalog

    display_server = detect_display_server()
    caps = probe_capabilities(display_server)
    report = probe_capability_report(caps)
    report["surfaces"] = build_surface_catalog()
    print(json.dumps(report, indent=2))
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    """List the actions a session refused, or approve one of them by id."""
    from .safety.approvals import ApprovalError, ApprovalStore

    store = ApprovalStore(Path(args.output).expanduser().resolve() / "approvals")
    if args.id is None:
        print(json.dumps({"pending": store.pending()}, indent=2, ensure_ascii=False))
        return 0
    try:
        receipt = store.grant(args.id, ttl_seconds=args.ttl)
    except ApprovalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(receipt, indent=2, ensure_ascii=False))
    return 0


def _windows_topology_precondition() -> str:
    """Name the one unmet prerequisite behind a cascade of consequences.

    This probe reads native Windows display APIs.  Off Windows every
    downstream check fails at once, and a dozen consequence clauses read
    as an absent or broken host rather than as one prerequisite nobody
    started -- a misreading an external evaluator made verbatim.
    """
    if os.name == "nt":
        return ""
    return (
        "Cause: this probe reads native Windows display APIs and this host "
        "is not Windows. The conditions above are consequences of that one "
        "unmet prerequisite, not independent failures, and they are not a "
        "statement about Windows support. Build the Windows companion from "
        "requirements-windows-companion.txt under a Windows CPython, then "
        "reach it with `session --federate-windows`."
    )


def cmd_windows_topology(args: argparse.Namespace) -> int:
    """Persist one read-only native Windows topology snapshot."""
    from .platform.windows_topology_snapshot import write_windows_topology_snapshot

    result = write_windows_topology_snapshot(args.output)
    if args.json:
        print(json.dumps(result, indent=2))
    elif result.get("passed"):
        snapshot = result["snapshot"]
        print(
            "Windows topology: RESOLVED "
            f"({len(snapshot['outputs'])} output(s), "
            f"fingerprint={snapshot['topology_fingerprint']}, "
            f"receipt={result['receipt']})"
        )
    else:
        print(
            "Windows topology: UNRESOLVED "
            f"({'; '.join(result.get('errors', []))})",
            file=sys.stderr,
        )
        cause = _windows_topology_precondition()
        if cause:
            print(cause, file=sys.stderr)
    return 0 if result.get("passed") else 1


def cmd_nested_wayland_cell(args: argparse.Namespace) -> int:
    """Run an isolated GNOME/Mutter Wayland development cell.

    This is an E2 development harness, not stock-compositor qualification.
    A command passed after ``--exec`` inherits the cell environment and keeps
    the compositor and portal stack alive until that command exits.
    """
    import signal
    import subprocess
    import time

    from .platform.nested_cell import NestedGnomeCell, parse_env_pairs

    width, height = args.resolution
    try:
        portal_env_overrides = parse_env_pairs(list(args.portal_env or []))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.keyboard_input and not args.capture_broker:
        print("error: --keyboard-input requires --capture-broker", file=sys.stderr)
        return 2
    cell = NestedGnomeCell(
        base_dir=Path(args.runtime_dir) if args.runtime_dir else None,
        wayland_display=args.wayland_display,
        resolution=(width, height),
        enable_portal=not args.no_portal,
        enable_remote_desktop=not args.no_remote_desktop,
        enable_capture_broker=args.capture_broker,
        enable_keyboard_input=args.keyboard_input,
        enable_pipewire=not args.no_pipewire,
        portal_env_overrides=portal_env_overrides or None,
    )
    interrupted = False

    def _handle_signal(signum, frame):
        nonlocal interrupted
        interrupted = True

    old_handlers = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        old_handlers[signum] = signal.signal(signum, _handle_signal)

    command_proc = None
    exit_code = 0
    try:
        cell.start(timeout=args.start_timeout)
        status = cell.status().to_dict()
        if args.probe:
            payload = {
                "evidence_class": "E2_development_cell",
                "status": status,
                "profile": cell.probe_profile().to_dict(),
            }
            print(json.dumps(payload, indent=2))
        elif args.json:
            print(json.dumps(status, indent=2))
        else:
            print(
                f"nested Wayland cell ready: {status['wayland_display']} "
                f"({status['runtime_dir']})",
                file=sys.stderr,
            )

        command = list(args.exec_command or [])
        if command and command[0] == "--":
            command = command[1:]
        if command:
            command_proc = subprocess.Popen(command, env=cell.env)
            while command_proc.poll() is None and not interrupted:
                time.sleep(0.1)
            if command_proc.poll() is None:
                command_proc.terminate()
            exit_code = int(command_proc.wait())
        elif args.duration > 0:
            deadline = time.monotonic() + args.duration
            while time.monotonic() < deadline and not interrupted:
                time.sleep(0.1)
        elif not args.json and not args.probe:
            while not interrupted:
                time.sleep(0.2)
    except Exception as exc:
        print(f"nested Wayland cell failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if command_proc is not None and command_proc.poll() is None:
            command_proc.terminate()
            try:
                command_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                command_proc.kill()
                command_proc.wait(timeout=1.0)
        cell.stop()
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)
    return exit_code




def cmd_compositor_capture(args: argparse.Namespace) -> int:
    """Capture one exact native window in the opt-in private GNOME cell."""

    from .backends.linux.mutter_capture import MutterWindowCapture
    from .backends.linux.compositor_artifacts import write_compositor_capture
    from .platform.contracts import CaptureUnavailableError

    try:
        target = json.loads(args.target) if args.target is not None else None
        with MutterWindowCapture() as capture:
            if args.list:
                listing = capture.list_windows()
            else:
                png, receipt = capture.capture(target, timeout=args.timeout)
        if args.list:
            print(json.dumps(listing, indent=2))
            return 0

        result = write_compositor_capture(png, receipt, args.output)
        print(json.dumps(result, indent=2))
        return 0
    except CaptureUnavailableError as exc:
        print(json.dumps({
            "status": "refused",
            "capture_refusal": {"code": exc.code, "message": str(exc), "route": exc.route},
        }, indent=2))
        return 2
    except Exception as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        return 1


def cmd_compositor_session(args: argparse.Namespace) -> int:
    """JSONL image selection and exact actions through compositor-bound roots."""
    from .backends.linux.mutter_visual import MutterVisualSession, VisualSelectionError
    from .backends.linux.compositor_artifacts import write_compositor_capture
    from .platform import authority as _authority
    from .platform.contracts import PlatformError
    from .session_authority import admit_standalone

    # Mutating commands carry an explicit mode: admitted before the
    # broker session is touched; `exact` refuses because no compositor route
    # is qualified, omission refuses mode_required.
    allowed = {
        "windows": {"command"},
        "capture": {"command", "target", "timeout"},
        "click": {"command", "capture_id", "x", "y", "timeout", "mode"},
        "actions": {"command", "target", "timeout"},
        "invoke": {"command", "action_token", "action", "timeout", "mode"},
        "focus": {"command", "target", "timeout", "mode"},
        "key": {"command", "keyboard_token", "key", "timeout", "mode"},
        "close": {"command"},
    }
    mutating_tools = {"click": "compositor_click", "focus": "compositor_focus",
                      "key": "compositor_key", "invoke": "compositor_invoke"}
    ledger = _authority.GrantLedger()

    @contextlib.contextmanager
    def admitted(command, request):
        """Yield a refusal dict (nothing runs) or None with the grant installed."""
        tool = mutating_tools.get(command)
        if tool is None:
            yield None
            return
        operation = admit_standalone(tool, request, ledger)
        if operation.refusal is not None:
            yield operation.attach(operation.refusal)
            return
        assert operation.context is not None
        try:
            with _authority.executing(operation.context):
                yield None
        finally:
            ledger.retire(operation.grant.grant_id)  # type: ignore[union-attr]
    session = MutterVisualSession()
    exit_status = 0
    try:
        inventory = session.list_windows()
        print(json.dumps({"status": "ready", "protocol": "vtcu.compositor_visual/1", "inventory": inventory}), flush=True)
        for line in sys.stdin:
            command = None
            result = None
            stop = False
            exit_code = 0
            try:
                request = json.loads(line)
                if not isinstance(request, dict):
                    raise VisualSelectionError("invalid_request", "Command must be a JSON object")
                command = request.get("command")
                if not isinstance(command, str) or command not in allowed or set(request) - allowed[command]:
                    if command in ("click", "capture", "actions", "invoke", "focus", "key"):
                        session._discard()
                    raise VisualSelectionError("invalid_request", "Unknown command or conflicting/unsupported fields")
                if command == "windows":
                    result = {"status": "ok", "inventory": session.list_windows()}
                elif command == "capture":
                    png, receipt, selection = session.observe(request.get("target"), request.get("timeout", args.timeout))
                    try:
                        result = write_compositor_capture(png, receipt, args.output, selection)
                    except Exception:
                        session._discard()
                        raise
                elif command in {"click", "focus", "key", "invoke"}:
                    with admitted(command, request) as refusal:
                        if refusal is not None:
                            result = refusal
                            exit_code = 2
                        elif command == "invoke":
                            result = session.invoke(
                                request.get("action_token"), request.get("action"), request.get("timeout", args.timeout),
                            )
                        else:
                            if command == "click":
                                result, png, receipt = session.click(
                                    request.get("capture_id"), request.get("x"), request.get("y"), request.get("timeout", args.timeout),
                                )
                            elif command == "focus":
                                result, png, receipt = session.focus(request.get("target"), request.get("timeout", args.timeout))
                            else:
                                result, png, receipt = session.key(
                                    request.get("keyboard_token"), request.get("key"), request.get("timeout", args.timeout),
                                )
                            if png is not None:
                                try:
                                    result["post_capture"] = write_compositor_capture(png, receipt, args.output)
                                except Exception as exc:
                                    result["post_capture_error"] = str(exc)
                                    if command == "focus":
                                        result.pop("keyboard_token", None)
                                        result["keyboard_ready"] = False
                                        try:
                                            session._discard()
                                        except Exception as cleanup:
                                            result["cleanup_error"] = str(cleanup)
                elif command == "actions":
                    result = session.actions(request.get("target"), request.get("timeout", args.timeout))
                else:
                    session.close()
                    result = {"status": "closed"}
                    stop = True
            except PlatformError as exc:
                outcome = exc.outcome
                result = {
                    "status": "refused" if outcome == "not_applied" else "error",
                    "code": getattr(exc, "code", "native_operation_failed"),
                    "message": str(exc), "outcome": outcome,
                    "dispatched": getattr(exc, "dispatched", False if outcome == "not_applied" else None),
                    # Same receipt vocabulary as the shared chooser adapter, so
                    # a post-dispatch stop means the same thing on both surfaces.
                    "postcondition": {"verified": False, "terminal": outcome == "unknown",
                                      "retry_allowed": outcome != "unknown",
                                      "mutation_outcome": outcome},
                }
                _carry_execution_evidence(result, exc)
                stop = outcome == "unknown" or command == "close"
                exit_code = 2
            except Exception as exc:
                # Same fail-closed contract as the shared chooser receipt: an
                # unfamiliar exception on a mutating command proves nothing
                # about dispatch; a read has no input to lose.
                mutating = command in {"click", "focus", "key", "invoke"}
                outcome = "unknown" if mutating else "not_applied"
                result = {"status": "error", "code": "invalid_or_failed_request", "message": str(exc),
                          "outcome": outcome, "dispatched": None if mutating else False,
                          "postcondition": {"verified": False, "terminal": outcome == "unknown",
                                            "retry_allowed": outcome != "unknown",
                                            "mutation_outcome": outcome}}
                _carry_execution_evidence(result, exc)
                stop = outcome == "unknown" or command == "close"
                exit_code = 1
            print(json.dumps(result), flush=True)
            if stop:
                exit_status = exit_code
                break
    except Exception as exc:
        print(json.dumps({"status": "error", "code": "session_unavailable", "message": str(exc)}), flush=True)
        exit_status = 1
    finally:
        try:
            session.close()
        except Exception as exc:
            print(f"Compositor session teardown failed: {exc}", file=sys.stderr, flush=True)
            exit_status = 1
    return exit_status


def _parse_resolution(value: str) -> Tuple[int, int]:
    """Parse WIDTHxHEIGHT for the nested Wayland cell."""
    try:
        width_text, height_text = value.casefold().split("x", 1)
        width, height = int(width_text), int(height_text)
    except (AttributeError, TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError(
            "resolution must be WIDTHxHEIGHT, for example 1920x1080"
        ) from exc
    if width < 320 or height < 200:
        raise argparse.ArgumentTypeError("resolution must be at least 320x200")
    return width, height


def _check_import(module_name: str) -> bool:
    try:
        __import__(module_name)
        return True
    except ImportError:
        return False


def cmd_suggest(args: argparse.Namespace) -> int:
    """Suggest a repair from a failed trace/failure bundle."""
    from .observability import suggest_from_trace

    try:
        text = suggest_from_trace(args.trace, failure=args.failure)
    except Exception as exc:
        print(f"suggest failed: {exc}", file=sys.stderr)
        return 1

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"suggest: {out}")
    else:
        print(text)
    return 0


def cmd_act(args: argparse.Namespace) -> int:
    """Execute a single action against the desktop, then re-observe.

    This is the interactive AI-cursor loop: one action in, full state
    bundle out. The AI sees the screen, acts, sees the result, repeat.

    Usage examples:
      vtcu act --mode best_effort --pid 12345 --type list_windows
      vtcu act --pid 12345 --type click --coords 1000,200
      vtcu act --pid 12345 --type type_text --text "Is my system secure?"
      vtcu act --pid 12345 --type press_key --key Return

    Every call returns the same bundle as `observe`: screenshot,
    annotated screenshot, OCR, candidates, and AGENT_BRIEF.md.
    """
    import json as _json
    import time as _time

    from .script.jsonl import TraceLogger
    from .observability import capture_state_bundle

    # ── Build the single-action script ──────────────────────────
    action: dict = {"type": args.type, "required": not args.optional}

    # Populate action fields based on type
    if args.text is not None:
        action["text"] = args.text
    if args.text_value is not None:
        action["text_value"] = args.text_value
    if args.key is not None:
        action["key"] = args.key
    if args.value is not None:
        action["value"] = args.value
    if args.checked is not None:
        action["checked"] = args.checked
    if args.where is not None:
        try:
            action["where"] = _json.loads(args.where)
        except _json.JSONDecodeError:
            print(f"invalid --where JSON: {args.where}", file=sys.stderr)
            return 1
    if args.row_text is not None:
        action["row_text"] = args.row_text
    if args.row_index is not None:
        action["row_index"] = args.row_index
    if args.append:
        action["replace"] = False
    if args.no_verify:
        action["verify"] = False
    if args.window_id is not None:
        action["window_id"] = args.window_id
    if args.window_title is not None:
        action["title"] = args.window_title
    if args.window_title_re is not None:
        action["title_re"] = args.window_title_re
    if args.absent:
        action["present"] = False
    if args.close_dialog:
        action["close"] = True
    if args.coords is not None:
        try:
            parts = args.coords.split(",")
            action["coords"] = [int(parts[0].strip()), int(parts[1].strip())]
        except (ValueError, IndexError):
            print(f"invalid --coords '{args.coords}', expected 'X,Y'", file=sys.stderr)
            return 1
    if args.region is not None:
        try:
            r = _json.loads(args.region)
            action["region"] = r
        except _json.JSONDecodeError:
            print(f"invalid --region JSON: {args.region}", file=sys.stderr)
            return 1
    if args.offset is not None:
        try:
            action["offset"] = _json.loads(args.offset)
        except _json.JSONDecodeError:
            print(f"invalid --offset JSON: {args.offset}", file=sys.stderr)
            return 1
    if args.confidence is not None:
        action["ocr_confidence"] = args.confidence
    if args.target is not None:
        action["target"] = args.target
        # Resolve targets file if provided
        if args.targets_file:
            action["targets_file"] = args.targets_file
    if args.visual is not None:
        action["visual"] = args.visual

    # Animated cursor movement for visible actions
    if args.move_delay > 0:
        action["move_delay"] = args.move_delay

    script = {"actions": [action]}

    # ── Optional targets file ───────────────────────────────────
    if args.targets_file:
        script["targets_file"] = args.targets_file

    # ── Set up output directory ─────────────────────────────────
    out_dir = Path(args.output).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # ── Execute the action through the session's admitted commands ──
    # Every effectful step runs as a journaled session command carrying
    # THIS invocation's explicit --mode: admission, the grant and
    # the receipt apply, and a refusal is reported and fails the command —
    # it is never retried as best-effort. The re-observe stays read-only.
    trace_path = out_dir / "trace.jsonl"
    logger = TraceLogger(output=str(trace_path))

    session = None
    t0 = None
    ok = False
    act_result: Dict[str, Any] = {}
    bundle: Optional[Dict[str, Any]] = None
    try:
        wants_attach = bool(args.exe or args.pid is not None or args.title or args.title_re or args.automation_id)
        if wants_attach and args.mode == "best_effort":
            # The combined CLI would otherwise launch/activate just to learn
            # that the requested action cannot use that attachment.
            from .backends.visual_policy import ATTACHED_VISUAL_INPUT_CODE
            from .script.schema import PIXEL_MUTATING_ACTION_TYPES, pixel_route_for_action, retained_target_pixel_route

            route = pixel_route_for_action(action)
            if route is None and args.type in PIXEL_MUTATING_ACTION_TYPES and args.target and args.targets_file:
                from .observability import load_targets

                target = load_targets(args.targets_file).get(args.target)
                if target is not None:
                    route = retained_target_pixel_route(target)
            if route is not None:
                refusal = {
                    "code": ATTACHED_VISUAL_INPUT_CODE, "route": route,
                    "message": "The requested pixel input cannot enforce delivery to the selected window. "
                               "Nothing was launched or activated; use a supported semantic control.",
                }
                logger.log(action=args.type, status="refused", elapsed_ms=0, outcome="not_applied", refusal=refusal)
                print(f"action refused ({refusal['code']}): {refusal['message']}", file=sys.stderr)
                if args.json:
                    print(_json.dumps({"status": "refused", "outcome": "not_applied", "refusal": refusal}))
                return 1

        session = _build_session(args)
        # The session's executor normally reads script-level defaults from
        # its own script dict; forward the ones this script carries.
        for key in ("targets", "targets_file"):
            if key in script:
                session.executor.script[key] = script[key]

        # Attach to the target window (itself effectful: launch/activate).
        attach_request: Dict[str, Any] = {
            "command": "attach",
            "mode": args.mode,
            "launch_wait": args.launch_wait,
            "observe": False,
        }
        if args.exe:
            attach_request["exe"] = args.exe
        if args.pid is not None:
            attach_request["pid"] = args.pid
        for field, value in (
            ("title", args.title),
            ("title_re", args.title_re),
            ("automation_id", args.automation_id),
        ):
            if value:
                attach_request[field] = value
        if wants_attach:
            attached = session.process(attach_request)
            if attached.get("status") == "refused":
                refusal = attached.get("refusal") or {}
                print(
                    f"attach refused ({refusal.get('code')}): "
                    f"{refusal.get('message')}",
                    file=sys.stderr,
                )
                return 1
            if not attached.get("attached"):
                print(
                    "window attach failed: "
                    f"{attached.get('message') or attached.get('error')}",
                    file=sys.stderr,
                )
                return 1

        # Execute the one action under its own admission.
        t0 = _time.time()
        try:
            act_result = session.process(
                {
                    "command": "act",
                    "mode": args.mode,
                    "action": action,
                    "settle": args.settle,
                }
            )
        except Exception as exc:
            # The action failed without a typed receipt; the run carries on
            # to the re-observe exactly as the direct-executor path did.
            print(f"action failed: {exc}", file=sys.stderr)
            act_result = {}
        else:
            status = act_result.get("status")
            if status == "refused":
                refusal = act_result.get("refusal") or {}
                entry = act_result.get("trace_entry") or {}
                logger.log(
                    action=args.type,
                    status="refused",
                    elapsed_ms=entry.get("elapsed_ms", 0.0),
                    error=act_result.get("error"),
                    refusal=refusal,
                    outcome="not_applied",
                )
                print(
                    f"action refused ({refusal.get('code')}): "
                    f"{refusal.get('message')}",
                    file=sys.stderr,
                )
            else:
                # Mirror the executor's own trace entry so trace.jsonl keeps
                # recording what ran (the session journal holds it too).
                entry = act_result.get("trace_entry") or {}
                fields = {
                    key: value
                    for key, value in entry.items()
                    if key not in ("action", "status", "elapsed_ms")
                }
                logger.log(
                    action=entry.get("action", args.type),
                    status=entry.get("status", status),
                    elapsed_ms=entry.get("elapsed_ms", 0.0),
                    **fields,
                )
                if status == "error" and act_result.get("error"):
                    print(f"action failed: {act_result['error']}", file=sys.stderr)
                _print_risk_block(act_result, args.output)
                # --optional keeps an action *error* from failing the
                # command; a refusal is an authorization verdict, never
                # downgraded.
                ok = status == "ok" or (
                    status != "refused" and not action.get("required", True)
                )

        # Re-observe while the session (and its backend) is still open.
        try:
            bundle = capture_state_bundle(session.backend, out_dir, annotate=True)
        except Exception as exc:
            print(f"re-observe failed: {exc}", file=sys.stderr)
            return 1
    except Exception as exc:
        print(f"action failed: {exc}", file=sys.stderr)
        ok = False
    finally:
        if session is not None:
            session.close()
        logger.close()

    if bundle is None:
        # The session (and with it the backend) never came up, so there is
        # nothing to report or re-observe.
        return 1

    elapsed_ms = round((_time.time() - t0) * 1000, 1) if t0 is not None else 0.0

    # The executor's own entry doubles as the action detail for the report.
    action_detail = act_result.get("trace_entry") or {}

    # ── Print result for the AI ─────────────────────────────────
    result = {
        "action": args.type,
        "status": "ok" if ok else str(act_result.get("status") or "error"),
        "elapsed_ms": elapsed_ms,
        "detail": action_detail.get("detail") or action_detail.get("error", {}),
        "method": action_detail.get("method"),
        "targets_found": bundle.get("candidate_count", 0),
        "ocr_lines": bundle.get("ocr_count", 0),
        "scene_summary": bundle.get("scene_summary") or {},
        "state_delta": bundle.get("state_delta") or {},
        "output": str(out_dir),
        "screenshot": str(out_dir / "screenshot.png"),
        "screenshot_annotated": str(out_dir / "screenshot_annotated.png"),
        "brief": str(out_dir / "AGENT_BRIEF.md"),
        "candidates": str(out_dir / "candidates.json"),
        "scene": str(out_dir / "scene.json"),
        "state_delta_file": str(out_dir / "state_delta.json"),
        "trace": str(trace_path),
    }
    if isinstance(act_result, dict):
        # The operation's authorization receipt rides the report verbatim,
        # so the caller sees the decision next to the outcome.
        if act_result.get("authorization") is not None:
            result["authorization"] = act_result["authorization"]
        if act_result.get("status") == "refused":
            result["refusal"] = act_result.get("refusal") or {}

    if args.json:
        print(_json.dumps(result, indent=2, ensure_ascii=False))
    else:
        status_label = "OK" if ok else "FAILED"
        print(f"act: {args.type} → {status_label} ({elapsed_ms}ms, method={result['method']})")
        print(f"  targets: {result['targets_found']}")
        print(f"  brief:   {result['brief']}")
        print(f"  shot:    {result['screenshot_annotated']}")

    return 0 if ok else 1


def _build_session(args: argparse.Namespace, *, session_factory=None):
    """Construct the platform backend and DesktopSession from CLI args.

    Some callers (``act``, ``run``) carry only a subset of the session
    tuning flags; the ``getattr`` defaults match ``_add_session_args`` so
    the shared commands keep their exact behavior.
    """
    from .platform.factory import create_platform
    from .session import DesktopSession
    from .safety.operator_policy import load_operator_policy
    from . import selector_memory

    backend = create_platform().backend
    # ``act`` spells the threshold ``--confidence`` and leaves it unset
    # (None) unless given; ``observe``/``session`` spell it
    # ``--ocr-confidence`` with a 0.5 default. An unset value is the default,
    # never a None that DesktopSession cannot use.
    confidence = getattr(args, "ocr_confidence", None)
    if confidence is None:
        confidence = getattr(args, "confidence", None)
    return (session_factory or DesktopSession)(
        backend,
        args.output,
        settle=getattr(args, "settle", 1.0),
        min_ocr_confidence=0.5 if confidence is None else confidence,
        annotate=not getattr(args, "no_annotate", False),
        verbosity=getattr(args, "verbosity", "compact"),
        selector_memory=None
        if getattr(args, "no_selector_memory", False)
        else (getattr(args, "selector_memory", None) or selector_memory.default_store_dir()),
        risk_policy=load_operator_policy(args.risk_policy)
        if getattr(args, "risk_policy", None)
        else None,
    )


def _attach_session(session, args: argparse.Namespace):
    """Attach through the session's admitted public ``attach`` command.

    Attaching may launch or activate a window — an effect — so it is
    admitted like every other effectful operation: the
    request carries THIS invocation's explicit ``--mode``. A refusal is
    fatal for the command: the operator's choice is never re-read as
    best-effort. The automatic observation stays off; each caller observes
    explicitly after startup, exactly as before.
    """
    if not _has_attach_target(args):
        # Nothing to attach to: no operation is admitted, no mode is needed
        # and nothing is dispatched. Later requests carry their own mode.
        return {"attached": False, "reason": "no_startup_selector"}
    if getattr(args, "mode", None) is None:
        # Only reachable with a startup selector (see _has_attach_target):
        # the attach is an effect and needs the operator's explicit mode.
        # Never read as best-effort.
        raise SystemExit(
            "error: --mode {exact,best_effort} is required when the session "
            "attaches at startup (--pid/--window-id/--active/--exe/--title/"
            "--title-re/--automation-id); omission is never read as best_effort"
        )
    result = session.process(
        {
            "command": "attach",
            "mode": args.mode,
            "exe": args.exe,
            "pid": args.pid,
            "window_id": args.window_id,
            "active": args.active,
            "title": args.title,
            "title_re": args.title_re,
            "automation_id": args.automation_id,
            "launch_wait": args.launch_wait,
            "observe": False,
        }
    )
    if isinstance(result, dict) and result.get("status") == "refused":
        refusal = result.get("refusal") or {}
        raise RuntimeError(
            "attach refused ({}): {}".format(
                refusal.get("code"), refusal.get("message")
            )
        )
    return result


def _has_attach_target(args: argparse.Namespace) -> bool:
    """True when startup can identify or launch a concrete app window."""
    return bool(
        args.exe
        or args.pid is not None
        or args.window_id is not None
        or args.active
        or args.title
        or args.title_re
        or args.automation_id
    )

def _open_federated_client(
    args: argparse.Namespace,
    local_client: Any,
    attached: Dict[str, Any],
) -> tuple[Any, Any, Dict[str, Any]]:
    """Open and health-check one Windows child around an existing WSLg client."""
    from .sdk import FederatedDesktopClient
    from .windows_companion import (
        WindowsCompanionConfig,
        open_windows_companion,
    )

    windows_output = args.windows_output or str(Path(args.output) / "windows")
    windows_config = WindowsCompanionConfig(
        windows_python=args.windows_python,
        repo=args.windows_repo or "",
        output=windows_output,
        startup_timeout=args.windows_startup_timeout,
        request_timeout=args.windows_request_timeout,
        # The child session admits its own startup attach; it inherits the
        # mode this invocation stated explicitly.
        mode=args.mode,
    )

    def _open_windows_child():
        return open_windows_companion(windows_config, stderr=sys.stderr)

    windows_client = _open_windows_child()
    try:
        has_active_local = bool(attached.get("attached"))
        client = FederatedDesktopClient(
            local_client,
            windows_client,
            active_platform="wslg" if has_active_local else None,
            mission_root=Path(args.output) / "missions",
            child_recovery={"windows": _open_windows_child},
        )
        initial_status = client.initial_status
        if initial_status.get("status") != "ok":
            raise RuntimeError(
                "federated startup health check failed: "
                f"{initial_status.get('platforms')}"
            )
        return client, windows_client, initial_status
    except Exception:
        windows_client.close()
        raise



def cmd_session(args: argparse.Namespace) -> int:
    """Run a persistent JSONL desktop session over stdin/stdout."""
    from .sdk import DaemonClient, InProcessClient
    from .sdk.client import serve_jsonl
    from .session import DesktopSession


    passive_proof = getattr(args, "x11_passive_proof", False)
    if passive_proof and (
        sys.platform != "linux" or getattr(args, "daemon_sock", None)
        or getattr(args, "federate_windows", False) or _has_attach_target(args)
    ):
        print("the X11 passive proof requires a cold, local Linux stdio session", file=sys.stderr)
        return 1

    if getattr(args, "daemon_sock", None):
        if getattr(args, "federate_windows", False):
            print(
                "session failed: --federate-windows cannot be combined with "
                "--daemon-sock",
                file=sys.stderr,
            )
            return 1
        client = None
        try:
            client = DaemonClient(args.daemon_sock, timeout=getattr(args, "timeout", 30.0))
            client.handshake(client_protocol=DesktopSession.PROTOCOL_VERSION)
            serve_jsonl(client, sys.stdin, sys.stdout)
            return 0
        except Exception as exc:
            print(f"session failed connecting to daemon: {exc}", file=sys.stderr)
            if client is not None:
                client.close()
            return 1

    session = None
    windows_client = None
    try:
        if passive_proof:
            from functools import partial

            from .x11_passive_session import PassiveProofSession, private_xvfb_peer

            # Verify the cell before constructing a platform or attaching a window.
            factory = partial(PassiveProofSession, private_peer=private_xvfb_peer())
            session = _build_session(args, session_factory=factory)
        else:
            session = _build_session(args)
        attached = _attach_session(session, args)
        initial = (
            None
            if (
                args.no_initial_observe
                or not _has_attach_target(args)
                or not attached.get("attached")
            )
            else session.observe(label="initial")
        )
        client = InProcessClient(session)
        if getattr(args, "federate_windows", False):
            client, windows_client, initial_status = _open_federated_client(
                args,
                client,
                attached,
            )
            initial = client.qualify_initial_observation(
                initial,
                platform="wslg",
            )
        else:
            initial_status = session.status()
        serve_jsonl(
            client,
            sys.stdin,
            sys.stdout,
            initial_status=initial_status,
            initial_observation=initial,
        )
        return 0
    except Exception as exc:
        print(f"session failed: {exc}", file=sys.stderr)
        if windows_client is not None:
            windows_client.close()
        if session is not None:
            session.close()
        return 1


def cmd_windows_companion(args: argparse.Namespace) -> int:
    """Bridge this WSL process to one native Windows JSONL session."""
    from .windows_companion import (
        WindowsCompanionConfig,
        serve_windows_companion,
    )

    config = WindowsCompanionConfig(
        windows_python=args.windows_python,
        repo=args.windows_repo or "",
        output=args.output,
        startup_timeout=args.startup_timeout,
        request_timeout=args.request_timeout,
        mode=args.mode,
    )
    try:
        serve_windows_companion(
            config,
            sys.stdin,
            sys.stdout,
            stderr=sys.stderr,
        )
        return 0
    except Exception as exc:
        print(f"windows companion failed: {exc}", file=sys.stderr)
        return 1


def cmd_package_windows_companion(args: argparse.Namespace) -> int:
    """Build a deterministic, manifest-closed companion archive."""
    from .windows_package import (
        WindowsPackageConfig,
        build_windows_companion_package,
    )
    from .session import DesktopSession

    try:
        receipt = build_windows_companion_package(
            WindowsPackageConfig(
                repo=Path(args.repo or Path(__file__).resolve().parents[1]),
                output=Path(args.output),
                version=args.package_version,
                protocol=DesktopSession.PROTOCOL_VERSION,
            )
        )
        print(json.dumps(receipt, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(f"Windows companion package failed: {exc}", file=sys.stderr)
        return 1


def cmd_verify_windows_companion_package(args: argparse.Namespace) -> int:
    """Verify a companion archive without extracting or executing it."""
    from .windows_package import verify_windows_companion_package

    try:
        receipt = verify_windows_companion_package(args.package)
        print(json.dumps(receipt, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(f"Windows companion package verification failed: {exc}", file=sys.stderr)
        return 1


def cmd_mcp(args: argparse.Namespace) -> int:
    """Run a persistent desktop session as an MCP stdio server."""
    from .mcp_server import McpSessionServer
    from .sdk import DaemonClient, InProcessClient
    from .session import DesktopSession


    if getattr(args, "daemon_sock", None) and getattr(
        args, "federate_windows", False
    ):
        print(
            "mcp server failed: --federate-windows cannot be combined with "
            "--daemon-sock",
            file=sys.stderr,
        )
        return 1

    tool_surface = (
        "full" if getattr(args, "full_tool_surface", False) else "agent"
    )

    if getattr(args, "daemon_sock", None):
        client = None
        try:
            client = DaemonClient(args.daemon_sock, timeout=getattr(args, "timeout", 30.0))
            client.handshake(client_protocol=DesktopSession.PROTOCOL_VERSION)
            McpSessionServer(
                client,
                tool_surface=tool_surface,
                federated=False,
                reference_journal_directory=Path(args.output),
                compositor_tools=bool(getattr(args, "compositor_tools", False)),
            ).serve(
                sys.stdin,
                sys.stdout,
            )
            return 0
        except Exception as exc:
            print(f"mcp server failed connecting to daemon: {exc}", file=sys.stderr)
            if client is not None:
                client.close()
            return 1

    session = None
    windows_client = None
    try:
        session = _build_session(args)
        attached = _attach_session(session, args)
        if (
            not args.no_initial_observe
            and _has_attach_target(args)
            and attached.get("attached")
        ):
            session.observe(label="initial")
        if getattr(args, "goal", None):
            # An operator can state the task once, at session start, instead
            # of relying on the driver to declare it. The ledger then rides
            # every response from the first call, which is what makes an
            # armed session comparable to an unarmed one on identical
            # instructions - the difference is the session, not the prompt.
            session.ledger.declare(args.goal, revision=0)
        client = InProcessClient(session)
        if getattr(args, "federate_windows", False):
            client, windows_client, _ = _open_federated_client(
                args,
                client,
                attached,
            )
        McpSessionServer(
            client,
            tool_surface=tool_surface,
            federated=bool(getattr(args, "federate_windows", False)),
            reference_journal_directory=Path(args.output),
            compositor_tools=bool(getattr(args, "compositor_tools", False)),
        ).serve(
            sys.stdin,
            sys.stdout,
        )
        return 0
    except Exception as exc:
        print(f"mcp server failed: {exc}", file=sys.stderr)
        if windows_client is not None:
            windows_client.close()
        if session is not None:
            session.close()
        return 1


def cmd_daemon(args: argparse.Namespace) -> int:
    """Serve one persistent desktop session over the local Unix socket."""
    from .sdk.daemon_server import DaemonServer

    session = None
    daemon = None
    try:
        session = _build_session(args)
        attached = _attach_session(session, args)
        if (
            not args.no_initial_observe
            and _has_attach_target(args)
            and attached.get("attached")
        ):
            session.observe(label="initial")
        daemon = DaemonServer(
            session,
            runtime_dir=Path(args.runtime_dir) if args.runtime_dir else None,
            generation=args.generation,
            socket_name=args.socket_name,
            max_in_flight=args.max_in_flight,
        )
        daemon.serve_forever()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        print(f"daemon failed: {exc}", file=sys.stderr)
        return 1
    finally:
        # The session is torn down only once no handler thread can be
        # running a request against it: closing it under a request opens,
        # queries and closes X displays on two threads at once.
        # A request that outlives the drain keeps the
        # session; the process exit releases what it holds.
        drained = daemon.stop() if daemon is not None else True
        if session is not None:
            if drained:
                session.close()
            else:
                print(
                    "daemon: a request was still being dispatched when the daemon "
                    "stopped; the session was not torn down under it and is "
                    "released by process exit",
                    file=sys.stderr,
                    flush=True,
                )


def _add_session_args(parser: argparse.ArgumentParser) -> None:
    """Shared attach/session arguments for the session and mcp commands."""
    parser.add_argument(
        "--daemon-sock",
        help="Connect to an existing DaemonServer socket instead of spawning in-process",
    )
    # A startup attach may launch or activate a window - an effect -
    # so it is admitted like every other effectful operation and needs the
    # operator's explicit mode. It is required exactly when a startup
    # selector is given (_attach_session enforces it); a server started
    # with no selector performs no effect at startup, and every later
    # effectful request carries its own mode. Nothing defaults it.
    parser.add_argument(
        "--mode",
        choices=["exact", "best_effort"],
        help=(
            "Authorization mode for the startup attach: 'exact' runs only an "
            "individually qualified route (none today, so it refuses), "
            "'best_effort' runs the positively-selected legacy cascade "
            "claiming no exact recipient. Required whenever a startup "
            "selector (--pid/--window-id/--active/--exe/--title/--title-re/"
            "--automation-id) is given; omission is never read as best-effort"
        ),
    )
    parser.add_argument("--pid", type=int, help="Process ID to attach to")
    parser.add_argument(
        "--window-id",
        help="Native window ID to attach to (preferred across PID sandboxes)",
    )
    parser.add_argument(
        "--active",
        action="store_true",
        help="Attach to the currently active native window",
    )
    parser.add_argument("--exe", help="Path to executable to launch")
    parser.add_argument("--title", help="Window title (exact match)")
    parser.add_argument("--title-re", help="Window title regex")
    parser.add_argument("--automation-id", help="Window automation ID")
    parser.add_argument(
        "--launch-wait",
        type=float,
        default=3.0,
        help="Seconds to wait after launch (default 3.0)",
    )
    parser.add_argument(
        "--output",
        "-o",
        default="state/session/",
        help="Directory for numbered observations and session trace",
    )
    parser.add_argument(
        "--settle",
        type=float,
        default=1.0,
        help="Default delay after each action before observation",
    )
    parser.add_argument(
        "--ocr-confidence",
        type=float,
        default=0.5,
        help="Minimum OCR confidence",
    )
    parser.add_argument(
        "--no-annotate",
        action="store_true",
        help="Skip annotated screenshots",
    )
    parser.add_argument(
        "--no-initial-observe",
        action="store_true",
        help="Start without capturing the initial state",
    )
    parser.add_argument(
        "--verbosity",
        choices=["compact", "full"],
        default="compact",
        help=(
            "Response detail for observe/act (default: compact reports only "
            "changed/removed targets; full includes the complete target map)"
        ),
    )
    parser.add_argument(
        "--selector-memory",
        default=None,
        help=(
            "Directory for per-app learned selector stores (default: "
            "$XDG_STATE_HOME/vtcu/selectors/, else ~/.local/state/vtcu/selectors/)"
        ),
    )
    parser.add_argument(
        "--no-selector-memory",
        action="store_true",
        help="Disable learned selector recording and recall",
    )
    parser.add_argument(
        "--risk-policy",
        default=None,
        metavar="FILE",
        help=(
            "The operator's risk policy for this session: a JSON file "
            '("schema": "vtcu.risk_policy/1") listing controls to hold and '
            "controls to allow, each by label and role. Read once at start; "
            "a request that carries the file's path or name is refused"
        ),
    )


def _add_federation_args(parser: argparse.ArgumentParser) -> None:
    """Shared Windows-companion arguments for JSONL and MCP federation."""
    parser.add_argument(
        "--federate-windows",
        action="store_true",
        help=(
            "Compose this WSLg session with one native Windows companion; "
            "federated attach objects must name platform wslg or windows"
        ),
    )
    parser.add_argument(
        "--windows-python",
        default=os.environ.get("VTCU_WINDOWS_PYTHON", "py.exe"),
        help=(
            "Windows Python visible through WSL interop when federation is "
            "enabled"
        ),
    )
    parser.add_argument(
        "--windows-repo",
        help="Repository path exposed to the Windows child",
    )
    parser.add_argument(
        "--windows-output",
        help="Windows child state directory (default: <output>/windows)",
    )
    parser.add_argument(
        "--windows-startup-timeout",
        type=float,
        default=30.0,
    )
    parser.add_argument(
        "--windows-request-timeout",
        type=float,
        default=30.0,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vtcu",
        description="VulcansTrace-Computer-Use — AI-driven desktop automation",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # discover
    p_disc = sub.add_parser("discover", help="Dump an app's UI tree as JSON")
    p_disc.add_argument("--exe", help="Path to executable (launches the app)")
    p_disc.add_argument("--title", help="Window title (exact match)")
    p_disc.add_argument("--title-re", help="Window title regex")
    p_disc.add_argument("--automation-id", help="Window automation ID")
    p_disc.add_argument("--pid", type=int, help="Process ID (attach to running app)")
    p_disc.add_argument("--output", "-o", default="ui.json", help="Output JSON path")
    p_disc.add_argument("--max-depth", type=int, default=20, help="Max tree depth")
    p_disc.add_argument("--launch-wait", type=float, default=3.0, help="Seconds to wait after launch")
    p_disc.set_defaults(func=cmd_discover)

    # run
    p_run = sub.add_parser("run", help="Execute a declarative action script")
    p_run.add_argument("--script", required=True, help="Path to JSON/YAML script")
    # Every effectful operation states its mode explicitly. Omission
    # fails at argparse; it is never read as best-effort.
    p_run.add_argument(
        "--mode",
        required=True,
        choices=["exact", "best_effort"],
        help=(
            "Authorization mode for every action in the script: 'exact' "
            "runs only an individually qualified route (none today, so it "
            "refuses), 'best_effort' runs the positively-selected legacy "
            "cascade claiming no exact recipient. Required; omission is "
            "never read as best-effort"
        ),
    )
    p_run.add_argument("--trace", help="Write JSONL trace to this path")
    p_run.add_argument(
        "--output", "-o", default="state/run/",
        help="Directory for the session's own trace and journals (default state/run/)",
    )
    p_run.add_argument("--dry-run", action="store_true", help="Log actions without executing")
    p_run.add_argument("--video", help="Write MP4 recording to this path")
    p_run.add_argument("--fps", type=float, default=15.0, help="Recording framerate (default 15)")
    p_run.add_argument("--masks", help='JSON array of [l,t,r,b] regions to black out')
    p_run.add_argument("--no-cursor", action="store_true", help="Disable cursor highlight overlay")
    p_run.add_argument(
        "--cursor-style",
        choices=["circle", "pointer"],
        default="pointer",
        help="Cursor overlay style (default: pointer)",
    )
    p_run.add_argument("--no-labels", action="store_true", help="Disable segment label overlay")
    p_run.add_argument("--startup-delay", type=float, default=0.5, help="Seconds to wait before first capture, letting the target window activate (default 0.5)")
    p_run.set_defaults(func=cmd_run)

    # validate
    p_val = sub.add_parser("validate", help="Validate a script without executing")
    p_val.add_argument("script", help="Path to JSON/YAML script")
    p_val.set_defaults(func=cmd_validate)

    # inspect
    p_ins = sub.add_parser("inspect", help="Inspect a discover JSON file")
    p_ins.add_argument("ui_file", help="Path to discover JSON")
    p_ins.add_argument("--control", help="Show a specific control by automation_id")
    p_ins.set_defaults(func=cmd_inspect)

    # capture-templates
    p_ct = sub.add_parser(
        "capture-templates",
        help="Auto-generate template images from a discover JSON",
    )
    p_ct.add_argument("--ui", required=True, help="Path to discover JSON")
    p_ct.add_argument("--output", "-o", default="templates/", help="Output directory")
    p_ct.add_argument(
        "--filter-role", action="append", default=None,
        help="Only capture specific roles (repeatable). Default: actionable only.",
    )
    p_ct.add_argument("--padding", type=int, default=2, help="Padding around each crop")
    p_ct.set_defaults(func=cmd_capture_templates)

    # templates-check (visual target hygiene)
    p_tchk = sub.add_parser(
        "templates-check",
        help="Audit a template directory against a frame for staleness",
    )
    p_tchk.add_argument(
        "--templates-dir",
        required=True,
        help="Directory of template PNGs (a sibling templates.json provenance index enables stale verdicts)",
    )
    p_tchk.add_argument(
        "--window-id",
        default=None,
        help="Capture this window instead of the default screen",
    )
    p_tchk.add_argument(
        "--frame",
        default=None,
        help="Audit against a PNG frame image instead of a live capture",
    )
    p_tchk.set_defaults(func=cmd_templates_check)

    # mission-validate-receipt
    p_mission_validate = sub.add_parser(
        "mission-validate-receipt",
        help="Independently validate a durable W7 mission proof bundle",
    )
    p_mission_validate.add_argument(
        "--bundle",
        type=Path,
        required=True,
        help="Path to a mission proof-bundle directory",
    )
    p_mission_validate.add_argument(
        "--json",
        action="store_true",
        help="Emit the complete machine-readable validation result",
    )
    p_mission_validate.set_defaults(func=cmd_mission_validate_receipt)

    # mission-report
    p_mission_report = sub.add_parser(
        "mission-report",
        help="Render a validated W7 mission proof bundle as deterministic HTML",
    )
    p_mission_report.add_argument(
        "--bundle",
        type=Path,
        required=True,
        help="Path to a mission proof-bundle directory",
    )
    p_mission_report.add_argument(
        "--output",
        "-o",
        type=Path,
        required=True,
        help="Destination HTML path",
    )
    p_mission_report.add_argument(
        "--json",
        action="store_true",
        help="Emit the complete machine-readable validation result",
    )
    p_mission_report.set_defaults(func=cmd_mission_report)

    # mission-admission
    p_mission_admission = sub.add_parser(
        "mission-admission",
        help=(
            "Inspect a durable mission root's admission facts, or record the "
            "decision owner's explicit disposition of one run's admission hold"
        ),
    )
    p_mission_admission.add_argument(
        "--mission-root",
        type=Path,
        required=True,
        help="The durable mission checkpoint root (a session's <output>/missions)",
    )
    p_mission_admission.add_argument(
        "--dispose",
        metavar="RUN_DIRECTORY",
        default=None,
        help=(
            "Release this run directory's hold on new missions. Changes "
            "nothing about the run: its outcome, uncertainty, resume and retry "
            "rules stay as they are"
        ),
    )
    p_mission_admission.add_argument(
        "--evidence-sha256",
        default=None,
        help="The run's evidence digest the decision owner reviewed (required with --dispose)",
    )
    p_mission_admission.add_argument(
        "--decided-by",
        default=None,
        help="The decision owner recording the disposition (required with --dispose)",
    )
    p_mission_admission.add_argument(
        "--reason",
        default=None,
        help="Why the hold is released (required with --dispose; 1-500 printable characters)",
    )
    p_mission_admission.add_argument(
        "--json",
        action="store_true",
        help="Emit the complete machine-readable result",
    )
    p_mission_admission.set_defaults(func=cmd_mission_admission)

    # screenshot
    p_ss = sub.add_parser("screenshot", help="Capture a screenshot")
    p_ss.add_argument("--output", "-o", default="screenshot.png", help="Output PNG path")
    p_ss.add_argument("--annotate", action="store_true", help="Draw overlays on the screenshot")
    p_ss.add_argument("--click-x", type=int, default=None, help="X coordinate to mark")
    p_ss.add_argument("--click-y", type=int, default=None, help="Y coordinate to mark")
    p_ss.add_argument("--title-re", help="Window title regex to capture (instead of full screen)")
    p_ss.add_argument("--pid", type=int, help="Process ID whose window to capture")
    p_ss.add_argument("--window-id", type=int, help="X11 window ID to capture")
    p_ss.set_defaults(func=cmd_screenshot)

    # observe
    p_obs = sub.add_parser(
        "observe",
        help="Capture screenshot, tree, OCR, candidates, and AGENT_BRIEF.md",
    )
    p_obs.add_argument("--exe", help="Path to executable (optional launch)")
    p_obs.add_argument("--title", help="Window title (exact match)")
    p_obs.add_argument("--title-re", help="Window title regex")
    p_obs.add_argument("--automation-id", help="Window automation ID")
    p_obs.add_argument("--pid", type=int, help="Process ID (attach to running app)")
    p_obs.add_argument(
        "--window-id",
        help="Native window ID (preferred across PID sandboxes)",
    )
    p_obs.add_argument(
        "--active",
        action="store_true",
        help="Observe the currently active native window",
    )
    p_obs.add_argument(
        "--mode",
        choices=["exact", "best_effort"],
        help=(
            "Authorization mode for the attach that selects the observed "
            "window (it may launch or activate it - an effect): 'exact' runs "
            "only an individually qualified route (none today, so it "
            "refuses), 'best_effort' runs the legacy cascade claiming no "
            "exact recipient. Required whenever a selector (--pid/--window-id/"
            "--active/--exe/--title/--title-re/--automation-id) is given; "
            "omission is never read as best-effort"
        ),
    )
    p_obs.add_argument("--output", "-o", default="state/", help="Output directory")
    p_obs.add_argument("--launch-wait", type=float, default=3.0, help="Seconds to wait after launch")
    p_obs.add_argument("--visual", action="append", help="Template path to probe (repeatable)")
    p_obs.add_argument("--ocr-confidence", type=float, default=0.5, help="Minimum OCR confidence")
    p_obs.add_argument("--no-annotate", action="store_true", help="Skip screenshot_annotated.png")
    p_obs.add_argument("--timeout", type=int, default=60, help="Overall timeout in seconds (default 60)")
    p_obs.set_defaults(func=cmd_observe)

    # act — single-action interactive AI cursor
    p_act = sub.add_parser(
        "act",
        help="Execute ONE action, then re-observe. The interactive AI cursor loop.",
        description=(
            "Execute a single action against the desktop, then immediately capture "
            "a fresh state bundle (screenshot, OCR, candidates, AGENT_BRIEF.md). "
            "Designed for the perceive → act → perceive loop.\n\n"
            "Examples:\n"
            "  vtcu act --mode best_effort --pid 12345 --type list_windows\n"
            "  vtcu act --pid 12345 --type click --coords 1000,200\n"
            "  vtcu act --pid 12345 --type type_text --text 'Is my system secure?'\n"
            "  vtcu act --pid 12345 --type press_key --key Return\n"
            "\nA window attachment does not provide a recipient-enforced pointer. "
            "Generic template/OCR input is unavailable while attached; "
            "observation and supported semantic controls remain available.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p_act.add_argument("--type", required=True,
        choices=["click", "click_text", "click_target", "hover", "hover_text",
                 "type_text", "set_text", "press_key", "screenshot",
                 "focus", "enter_text", "toggle", "expand", "collapse",
                 "select_option", "select_row", "list_windows",
                 "switch_window", "wait_window", "dismiss_dialog"],
        help="Action type to execute")
    # The action (and the attach that may precede it) is effectful
    # and states its mode explicitly. Omission fails at argparse; it is
    # never read as best-effort.
    p_act.add_argument("--mode", required=True,
        choices=["exact", "best_effort"],
        help=(
            "Authorization mode: 'exact' runs only an individually "
            "qualified route (none today, so it refuses), 'best_effort' "
            "runs the positively-selected legacy cascade claiming no "
            "exact recipient. Required; omission is never read as "
            "best-effort"
        ),
    )
    # Targeting
    p_act.add_argument("--pid", type=int, help="Process ID (attach to running app)")
    p_act.add_argument("--exe", help="Path to executable (launches the app)")
    p_act.add_argument("--title", help="Window title (exact match)")
    p_act.add_argument("--title-re", help="Window title regex")
    p_act.add_argument("--automation-id", help="Window automation ID")
    p_act.add_argument("--launch-wait", type=float, default=3.0,
        help="Seconds to wait after launch (default 3.0)")
    # Action parameters
    p_act.add_argument("--text", help="Text to click/type/hover on (for click_text, type_text, hover_text)")
    p_act.add_argument("--text-value", help="Text value for set_text or enter_text")
    p_act.add_argument("--key", help="Key to press (e.g. Return, Tab, Escape)")
    p_act.add_argument("--value", help="Option value for select_option")
    checked_group = p_act.add_mutually_exclusive_group()
    checked_group.add_argument("--checked", dest="checked", action="store_true",
        help="Set a toggle to checked")
    checked_group.add_argument("--unchecked", dest="checked", action="store_false",
        help="Set a toggle to unchecked")
    p_act.set_defaults(checked=None)
    p_act.add_argument("--where", help="JSON column/value object for select_row")
    p_act.add_argument("--row-text", help="Visible row text for select_row")
    p_act.add_argument("--row-index", type=int, help="Zero-based row index")
    p_act.add_argument("--append", action="store_true",
        help="Append in enter_text instead of replacing")
    p_act.add_argument("--no-verify", action="store_true",
        help="Disable semantic value/OCR verification")
    p_act.add_argument("--window-id", help="Native window ID for window actions")
    p_act.add_argument("--window-title", help="Exact target title for window actions")
    p_act.add_argument("--window-title-re", help="Target title regex for window actions")
    p_act.add_argument("--absent", action="store_true",
        help="wait_window waits for absence")
    p_act.add_argument("--close-dialog", action="store_true",
        help="dismiss_dialog closes the window instead of pressing Escape")
    p_act.add_argument("--coords", help="Screen coordinates 'X,Y' for click/hover")
    p_act.add_argument("--visual", help="Path to template image for visual click")
    p_act.add_argument("--target", help="Target ID from candidates.json")
    p_act.add_argument("--targets-file", help="Path to candidates.json with target definitions")
    p_act.add_argument("--region", help="JSON bbox region {left,top,width,height}")
    p_act.add_argument("--offset", help="JSON click offset {x,y} from text match center")
    p_act.add_argument("--confidence", type=float, help="OCR confidence threshold (default 0.5)")
    # Output
    p_act.add_argument("--output", "-o", default="state/",
        help="Output directory for state bundle (default state/)")
    p_act.add_argument("--settle", type=float, default=1.0,
        help="Seconds to wait after action before re-observing (default 1.0)")
    p_act.add_argument("--move-delay", type=float, default=0.0,
        help="Animate cursor movement to target over N seconds so it's visible (default 0 = instant)")
    p_act.add_argument("--json", action="store_true",
        help="Output result as JSON instead of human-readable")
    p_act.add_argument("--optional", action="store_true",
        help="Don't fail if the action errors (still re-observe)")
    p_act.set_defaults(func=cmd_act)

    # session — persistent JSONL AI desktop connection
    p_session = sub.add_parser(
        "session",
        help="Keep one desktop connection alive and serve JSONL commands",
        description=(
            "Attach once, then accept newline-delimited JSON commands on stdin. "
            "Supported commands: observe, act, type, perform, find, attach, windows, "
            "status, recall, recover, wait_for, wait_delta, events, history, "
            "watch_status, brief, latest_state, get_node, by_role, by_label, "
            "children_of, ancestor_path, changed_since, close. Federated "
            "sessions additionally expose "
            "register_shared_artifact, verify_shared_artifact_open, "
            "artifact_status, transfer_file, transfer_status, "
            "deliver_clipboard, clipboard_delivery_status, "
            "restore_clipboard, correlate_window, correlations, "
            "attach_correlated, mission_validate, mission_run, mission_status, "
            "and durable mission_resume. "
            "Responses are written as one JSON object per line on stdout. "
            "Protocol v11: "
            "responses are compact by default "
            "(delta-filtered targets); use --verbosity full or a per-request "
            "verbosity field for the complete target map. Successful target "
            "acts are remembered per application; the recall command "
            "re-verifies them against the live scene. The recover command "
            "mechanically dismisses unexpected dialogs and re-observes."
        ),
    )
    _add_session_args(p_session)
    _add_federation_args(p_session)
    p_session.add_argument(
        "--x11-passive-proof", action="store_true",
        help="Private Xvfb proof only: enable negotiated passive XID selection; tracking disables desktop actions.",
    )
    p_session.set_defaults(func=cmd_session)

    p_companion = sub.add_parser(
        "windows-companion",
        help="Bridge a WSL JSONL client to the native Windows backend",
        description=(
            "Launch the existing session command under Windows Python through "
            "WSL interop and proxy its private stdin/stdout protocol. Windows "
            "windows are returned with platform-qualified HWND attach objects."
        ),
    )
    p_companion.add_argument(
        "--windows-python",
        default=os.environ.get("VTCU_WINDOWS_PYTHON", "py.exe"),
        help=(
            "Windows Python visible from WSL (default: py.exe); install "
            "requirements-windows-companion.txt into this interpreter"
        ),
    )
    # The child `session` command starts with no selector, so it performs
    # no startup attach and admits every later effectful request on its
    # own explicit mode. `--mode` is only passed through for a child that
    # is given a startup selector; nothing defaults it.
    p_companion.add_argument(
        "--mode",
        choices=["exact", "best_effort"],
        help=(
            "Authorization mode passed to the Windows child session's "
            "startup attach, if it has one (omission is never read as best-effort)"
        ),
    )
    p_companion.add_argument(
        "--windows-repo",
        help="Repository path to expose to Windows (default: this checkout)",
    )
    p_companion.add_argument(
        "--output",
        "-o",
        default="state/windows-companion",
        help="Shared state directory for the Windows child session",
    )
    p_companion.add_argument("--startup-timeout", type=float, default=30.0)
    p_companion.add_argument("--request-timeout", type=float, default=30.0)
    p_companion.set_defaults(func=cmd_windows_companion)

    p_package_companion = sub.add_parser(
        "package-windows-companion",
        help="Build a deterministic per-user Windows companion package",
    )
    p_package_companion.add_argument(
        "--repo",
        help="Repository root to package (default: this checkout)",
    )
    p_package_companion.add_argument(
        "--output",
        "-o",
        default="dist/vtcu-windows-companion.zip",
        help="Destination zip archive",
    )
    p_package_companion.add_argument(
        "--package-version",
        default="protocol-11",
        help="Package version written to the content manifest",
    )
    p_package_companion.set_defaults(func=cmd_package_windows_companion)

    p_verify_companion = sub.add_parser(
        "verify-windows-companion-package",
        help="Verify a Windows companion archive and every manifest digest",
    )
    p_verify_companion.add_argument("package", help="Companion zip archive")
    p_verify_companion.set_defaults(func=cmd_verify_windows_companion_package)

    p_mcp = sub.add_parser(
        "mcp",
        help="Serve the persistent session as an MCP stdio server",
        description=(
            "Attach once, then speak newline-delimited JSON-RPC 2.0 (MCP) on "
            "stdin/stdout. The session commands are exposed as MCP tools: "
            "observe, act, type, perform, find, attach, windows, status, recall, "
            "recover, wait_for, wait_delta, events, history, watch_status, brief, "
            "latest_state, get_node, by_role, by_label, children_of, "
            "ancestor_path, changed_since, close. "
            "With --federate-windows and --full-tool-surface, the diagnostic "
            "mission_validate, mission_run, mission_status, and durable "
            "mission_resume tools are also available. "
            "Point an MCP client at this "
            "command to drive one or both desktops."
        ),
    )
    _add_session_args(p_mcp)
    _add_federation_args(p_mcp)
    p_mcp.add_argument(
        "--full-tool-surface",
        action="store_true",
        help=(
            "Expose diagnostic and low-level scene-query tools in addition "
            "to the default bounded agent surface."
        ),
    )
    p_mcp.add_argument(
        "--compositor-tools",
        action="store_true",
        help=(
            "Opt in to exact native windows, capture, Click, action discovery "
            "and invocation (compositor_* tools) backed by the private "
            "GNOME cell capture broker; without it the tool surface is "
            "unchanged."
        ),
    )
    p_mcp.add_argument(
        "--goal",
        help=(
            "Declare the session's task goal at startup, so the task ledger "
            "rides every response from the first call. Equivalent to the "
            "client issuing 'goal' itself; useful when the operator knows "
            "the task and does not want to spend the client's first call "
            "stating it."
        ),
    )
    p_mcp.set_defaults(func=cmd_mcp)

    p_daemon = sub.add_parser(
        "daemon",
        help="Serve the persistent session over a same-user Unix socket",
        description=(
            "Host one desktop session behind $XDG_RUNTIME_DIR/vtcu/daemon.sock. "
            "The server verifies Linux peer credentials, requires a version "
            "handshake before desktop dispatch, and binds no TCP listener."
        ),
    )
    _add_session_args(p_daemon)
    p_daemon.add_argument(
        "--runtime-dir",
        help="Runtime root (default: XDG_RUNTIME_DIR); socket lives under vtcu/",
    )
    p_daemon.add_argument("--socket-name", default="daemon.sock")
    p_daemon.add_argument("--generation", type=int, default=1)
    p_daemon.add_argument("--max-in-flight", type=int, default=8)
    p_daemon.set_defaults(func=cmd_daemon)

    # doctor
    p_doc = sub.add_parser(
        "doctor",
        help="Report installed dependencies and runtime capabilities as JSON",
    )
    p_doc.add_argument(
        "--json",
        action="store_true",
        help="explicit JSON output (doctor output is always JSON; flag "
        "accepted for script symmetry)",
    )
    p_doc.add_argument(
        "--self-test",
        action="store_true",
        help="run the L4.F release-readiness self-test (profile detection, "
        "route checks, live attach→observe→reversible-action slice)",
    )
    p_doc.add_argument(
        "--output",
        default=None,
        help="new or empty output directory for the self-test report bundle; "
        "the default creates a unique state/doctor/run-* directory",
    )
    p_doc.add_argument(
        "--profile",
        choices=("auto", "host", "nested"),
        default="auto",
        help="which environment to self-test (auto = detect; nested never "
        "auto-starts a cell)",
    )
    p_doc.add_argument(
        "--include-screenshots",
        action="store_true",
        help="include captured frames in the evidence bundle (redacted "
        "default excludes them)",
    )
    p_doc.add_argument(
        "--deep",
        action="store_true",
        help="exercise the native-Wayland portal consent and ScreenCast "
        "lifecycle (shallow mode reports that route as pass_refused)",
    )
    p_doc.add_argument(
        "--qualified-workers",
        type=int,
        default=None,
        metavar="N",
        help="request bounded desktop-test workers; currently refused until "
        "parallel resource/teardown qualification closes",
    )
    p_doc.set_defaults(func=cmd_doctor)

    # capabilities
    p_caps = sub.add_parser(
        "capabilities",
        help="Report what this session can actually do, as JSON",
    )
    p_caps.set_defaults(func=cmd_capabilities)

    # approve — an operator's approval of one refused high-risk action
    p_approve = sub.add_parser(
        "approve",
        help="List the high-risk actions a session refused, or approve one by id",
        description=(
            "A session refuses a high-risk action with status "
            "risk_policy_blocked and an approval_request id. Without ID, list "
            "what is waiting. With ID, approve that exact action once: the "
            "session lets it through when the same call is sent again."
        ),
    )
    p_approve.add_argument("id", nargs="?", help="approval_request id to approve")
    p_approve.add_argument(
        "--output", "-o", required=True,
        help="The session's output directory (its --output)",
    )
    p_approve.add_argument(
        "--ttl", type=float, default=300.0,
        help="Seconds the approval waits for the action to be sent again (default 300)",
    )
    p_approve.set_defaults(func=cmd_approve)

    # windows-topology — read-only native display/DPI snapshot
    p_windows_topology = sub.add_parser(
        "windows-topology",
        help="Persist native Windows CCD/HMONITOR/DPI topology truth",
    )
    p_windows_topology.add_argument(
        "--output",
        type=Path,
        # Evidence belongs in the evidence tree, like every other receipt-
        # producing command (compositor-capture, compositor-session, observe).
        # A bare relative filename wrote this receipt into whatever directory
        # the caller happened to be in - including a repo checkout.
        default=Path("state/windows-topology/snapshot.json"),
        help="Destination JSON receipt (default: state/windows-topology/snapshot.json)",
    )
    p_windows_topology.add_argument(
        "--json",
        action="store_true",
        help="Emit the validation result and snapshot as JSON",
    )
    p_windows_topology.set_defaults(func=cmd_windows_topology)

    # nested-wayland-cell (E2 development harness)
    p_cell = sub.add_parser(
        "nested-wayland-cell",
        help="Run an isolated GNOME/Mutter Wayland development cell",
    )
    p_cell.add_argument("--runtime-dir")
    p_cell.add_argument("--wayland-display", default="wayland-nested-0")
    p_cell.add_argument(
        "--resolution", type=_parse_resolution, default=(1920, 1080)
    )
    p_cell.add_argument("--start-timeout", type=float, default=15.0)
    p_cell.add_argument("--duration", type=float, default=0.0)
    p_cell.add_argument("--probe", action="store_true")
    p_cell.add_argument("--json", action="store_true")
    p_cell.add_argument("--no-portal", action="store_true")
    p_cell.add_argument("--no-remote-desktop", action="store_true")
    p_cell.add_argument(
        "--capture-broker",
        action="store_true",
        help="Enable the trusted exact-window capture broker only in this private GNOME cell",
    )
    p_cell.add_argument(
        "--keyboard-input",
        action="store_true",
        help="Enable guarded native navigation keys in the private cell; requires --capture-broker and cc",
    )
    p_cell.add_argument(
        "--portal-env",
        dest="portal_env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help=(
            "Extra environment for the portal backend process only "
            "(repeatable), e.g. --portal-env G_MESSAGES_DEBUG=all. "
            "Note: GTK_BACKEND=x11 degrades the GNOME portal backend to "
            "settings-only mode; it does not make the consent dialog "
            "visible — use the cell's RDP route for that"
        ),
    )
    p_cell.add_argument("--no-pipewire", action="store_true")
    p_cell.add_argument(
        "--exec",
        dest="exec_command",
        nargs=argparse.REMAINDER,
        help="Run the remaining command inside the cell",
    )
    p_cell.set_defaults(func=cmd_nested_wayland_cell)

    p_compositor = sub.add_parser(
        "compositor-capture",
        help="List or capture exact native windows in an opted-in private GNOME cell",
    )
    compositor_action = p_compositor.add_mutually_exclusive_group(required=True)
    compositor_action.add_argument("--list", action="store_true")
    compositor_action.add_argument(
        "--target", help="Exact target JSON returned by --list, including compositor_instance",
    )
    p_compositor.add_argument("--timeout", type=float, default=8.0)
    p_compositor.add_argument("--output", "-o", default="state/compositor-capture")
    p_compositor.set_defaults(func=cmd_compositor_capture)

    p_visual = sub.add_parser(
        "compositor-session",
        help="Run JSONL exact-window capture, actions, and opted-in keyboard input",
    )
    p_visual.add_argument("--timeout", type=float, default=8.0)
    p_visual.add_argument("--output", "-o", default="state/compositor-session")
    p_visual.set_defaults(func=cmd_compositor_session)

    # suggest
    p_sug = sub.add_parser("suggest", help="Suggest repairs from a failed trace")
    p_sug.add_argument("--trace", required=True, help="Path to JSONL trace")
    p_sug.add_argument("--failure", help="Failure bundle dir or latest.txt")
    p_sug.add_argument("--output", "-o", help="Write markdown suggestion to a file")
    p_sug.set_defaults(func=cmd_suggest)

    return parser


def _dispatch(argv: Optional[list] = None) -> int:
    """Parse and run one command. Grants whatever authority the command has."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


def main(argv: Optional[list] = None) -> int:
    """The installed entry (console ``vtcu`` and ``python -m src``).

    On the secure cell, the commands that can start the AT-SPI worker or
    perform an effect run only inside the owner-bound A2 launch: this entry
    validates what can be judged first, then routes through
    ``src.cell_a2.run_owned`` or refuses (exit 64). Everywhere else it is
    exactly the parser and dispatch it always was.
    """
    from . import cell_entry

    return cell_entry.main(argv)
