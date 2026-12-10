"""Execute a validated action script against a platform backend.

The executor reads action dicts from a script and dispatches them to
the platform backend. Every action gets a JSONL trace entry.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from ..platform import authority
from ..platform.dispatch_scope import PRIMARY, auxiliary_scope, current_scope
from ..platform.contracts import (
    ROW_NOT_SELECTED,
    InputError,
    PlatformError,
    RouteUnavailableError,
)
from ..platform.display_transform import window_to_desktop
from ..backends.visual_policy import (
    AttachedVisualInputRefused,
    require_unbound_visual_input,
)
from .schema import (
    DIRECT_SEMANTIC_TEXT_ROUTE,
    classify_action_tier,
    close_left_unresolved,
    extract_selector,
    has_semantic_address,
    pixel_route_for_action,
    retained_target_pixel_route,
)

if TYPE_CHECKING:
    from .jsonl import TraceLogger


#: What reaches a control ``select_row`` found no row for, and what names a
#: row in a grid that holds some: the route a ``row_not_selected`` refusal
#: names.
_ROW_CLICK_ROUTE = (
    "click_target with the same query clicks this control, which selects it "
    "where a grid publishes each row as one cell"
)
_ROW_LISTING_ROUTE = (
    "find with the grid as within lists the rows it holds; select_row takes "
    "one by row_text or row_index"
)


def _tier_log_fields(
    action: Dict[str, Any], detail: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Selector-tier provenance for session.jsonl entries. Flat fields: ``tier`` always,
    ``tier3_source`` only when a visual sub-source is known."""
    classification = classify_action_tier(action, detail)
    out: Dict[str, Any] = {"tier": classification["tier"]}
    if classification.get("tier3_source"):
        out["tier3_source"] = classification["tier3_source"]
    return out


def _values_match(actual: Any, expected: Any) -> bool:
    """Compare a control read-back with the value passed to set_value.

    Strings must match exactly; numeric read-backs compare by value so a
    slider reporting "3.0" still verifies against ``value: 3``.
    """
    if str(actual) == str(expected):
        return True
    try:
        return float(actual) == float(expected)
    except (TypeError, ValueError):
        return False


def _mark_outcome(exc: Exception, outcome: str) -> Exception:
    """Attach mutation certainty to an exception without changing its type."""
    try:
        setattr(exc, "outcome", outcome)
    except Exception:
        pass
    return exc


# Actions that do not mutate application state. Failures in these actions
# can never leave unknown mutation side-effects.
_READ_ONLY_ACTIONS = frozenset({
    "assert_text",
    "assert_not_text",
    "assert_visual",
    "assert_screenshot_changed",
    "screenshot",
    "diagnostics",
    "discover",
    "visual_probe",
    "wait",
    "wait_window",
    "list_windows",
})

# Retained-target addressing for raw pointer actions. A target id resolves
# through the shared target map before backend input; an action that also
# names a second locator authority or a contradicting identity field is
# refused before dispatch instead of silently re-addressing the input.
_TARGET_ALTERNATE_AUTHORITIES = ("coords", "region", "visual", "ocr_text")
_TARGET_IDENTITY_FIELDS = (
    "automation_id", "name", "text", "title", "title_re", "role",
    "control_type", "class_name", "best_match", "text_discriminator",
    "uia_identity", "atspi_root_index", "atspi_index_path",
)


def _classify_failure_outcome(
    exc: Exception,
    input_result: Optional[Any],
    *,
    action_type: str,
    handler_started: bool,
    scope_baseline: int = 0,
) -> str:
    """Preserve current-action dispatch evidence; untyped mutation errors are unknown."""
    input_outcome = (
        getattr(input_result, "outcome", None)
        if input_result is not None
        else None
    )
    exc_outcome = getattr(exc, "outcome", None)
    if exc_outcome not in {"applied", "not_applied", "unknown"}:
        exc_outcome = None

    if input_outcome == "applied":
        if exc_outcome == "unknown":
            return "unknown"
        return "applied"

    if input_outcome == "unknown":
        return "unknown"

    if exc_outcome in {"applied", "unknown"}:
        return exc_outcome

    if exc_outcome == "not_applied":
        # An exception may CLAIM a pre-dispatch refusal, and nothing has ever
        # checked that claim. If the REQUESTED MUTATION's own leg already
        # crossed the boundary - or may have - then "nothing was dispatched,
        # the desktop is untouched, retry freely" is false, whatever the
        # raiser believed: a swallowed cascade primitive followed by a
        # refused coordinate fallback is exactly that shape. Fail closed to
        # unknown rather than invite a replay over a desktop we may already
        # have touched.
        #
        # The scope read is PRIMARY, not request-wide. A recovery Escape or a
        # preparation scroll is real activity that must survive in its own
        # scope, but it says nothing about whether the requested mutation
        # ran, and letting it flip a genuine refusal to `unknown` latched
        # terminal stops over targets that were never touched.
        scope = current_scope()
        if (
            scope is not None
            and scope.evidence(since=scope_baseline).primary is not False
        ):
            return "unknown"
        return "not_applied"

    scope = current_scope()
    if scope is not None and scope.has_measurements(since=scope_baseline):
        # THIS action's slice, never the whole request: an earlier action's
        # real write must not answer for a later one that never reached a
        # primitive, in either direction.
        primary = scope.evidence(since=scope_baseline).primary
        if primary is False:
            # MEASURED: not one primitive of the requested mutation ran.
            # Preparation may well have - a focus grab, a scroll, a
            # recovery Escape - and that is auxiliary activity which makes
            # a blind retry unsafe until the target is revalidated. It does
            # not make it uncertain whether an UNINVOKED mutation changed
            # the target. Calling that `unknown` manufactured a terminal
            # stop over a desktop the tool itself had proven untouched.
            #
            # Only the untyped default is overridden here: an explicit
            # `applied`/`unknown` from the raiser was honoured above and
            # carries information this scope does not have.
            return "not_applied"
        if primary is None:
            # Unestablished invocation is never promoted to a known zero by
            # an error label.
            return "unknown"
        measured = scope.evidence(since=scope_baseline).effect
        if measured in {"applied", "not_applied", "unknown"}:
            # Primary invocation is KNOWN and the effect was measured at
            # the site that could see it; that beats a label derived from
            # the exception's name.
            return str(measured)

    if not handler_started:
        return "not_applied"

    if action_type in _READ_ONLY_ACTIONS:
        return "not_applied"

    return "unknown"

# Scene roles that identify a data grid for the unique-grid fallback in
# visual select_row/select_cell (Avalonia over AT-SPI exposes the DataGrid
# as role "data grid" with only a localized accessible name).
_GRID_SCENE_ROLES = frozenset({"data grid", "datagrid", "table", "tree table"})
# Semantic actions whose caller wanted text entry. `type_text` is absent on
# purpose: it is keystroke injection, does not resolve a semantic selector,
# and silently fails on Avalonia TextBoxes - so it is never the route to
# recommend.
_TEXT_ENTRY_ACTION_TYPES = frozenset({"enter_text", "set_text"})
# Normalized roles of two-state controls whose OFF state AT-SPI expresses only
# by the absence of the positive one (an unpressed GTK4 toggle button exposes
# neither PRESSED nor CHECKABLE) (see ``Executor._toggle_state``).
_TWO_STATE_ROLES = frozenset({"toggle button", "checkbox", "radio button"})


def _parse_coords(value: Any) -> tuple[int, int]:
    """Normalize a coords selector to (x, y) screen coordinates.

    Accepts:
      - [x, y]
      - {"x": x, "y": y}
    """
    if isinstance(value, (list, tuple)) and len(value) == 2:
        return int(value[0]), int(value[1])
    if isinstance(value, dict):
        if "x" in value and "y" in value:
            return int(value["x"]), int(value["y"])
    raise ValueError(
        f"Invalid coords selector: {value!r}. "
        "Expected [x, y] or {{'x': x, 'y': y}}."
    )


def _ocr_suffix_fallback(text: str) -> Optional[str]:
    """Drop one short OCR badge token while preserving a specific label."""

    words = text.strip().split()
    if len(words) < 3 or len(words[0]) > 3:
        return None
    suffix = " ".join(words[1:])
    return suffix if len(suffix) >= 8 else None


class Executor:
    """Runs a script's actions through a platform backend."""

    def __init__(
        self,
        script: Dict[str, Any],
        logger: TraceLogger,
        dry_run: bool = False,
        recorder: Any = None,
    ):
        self.script = script
        self.logger = logger
        self.dry_run = dry_run
        self.recorder = recorder
        self._backend = None
        self._platform = None
        self._default_exe: Optional[str] = script.get("exe")
        self._failure_dir = script.get("failure_dir", "results/failures")
        # One-shot popup-selection authority handed over by the session for
        # a single journaled dispatch; never set by scripts or direct calls.
        self._popup_selection_dispatch: Optional[Dict[str, Any]] = None
        # Internal, per-action timing evidence; never part of a public receipt.
        self._verified_edit_window_target: Optional[List[Any]] = None
        # Short history of executed actions for screenshot annotation.
        self._recent_actions: List[Dict[str, Any]] = []
        # Path to the most recent screenshot saved in this script; used as the
        # implicit baseline for assert_screenshot_changed when no baseline is given.
        self._last_screenshot_path: Optional[str] = None
        # Route name of the pixel-derived dispatch currently being admitted,
        # so a typed attached-visual refusal can name it in the trace without
        # parsing the exception's message.
        self._active_visual_route: Optional[str] = None

    def _get_backend(self):
        """Lazily create the platform backend."""
        if self._backend:
            return self._backend

        from ..platform.factory import create_platform

        self._platform = create_platform()
        self._backend = self._platform.backend
        return self._backend

    def close(self) -> None:
        """Release services created by this executor.

        A session may inject and own ``_backend`` itself; in that case
        ``_platform`` stays ``None`` and closing the executor is a no-op.
        """
        if self._platform is not None:
            self._platform.close()
            self._platform = None

    def run(self) -> bool:
        """Execute all actions. Returns True if all succeeded."""
        actions = self.script.get("actions", [])

        if self.dry_run:
            self.logger.log(
                action="meta",
                status="ok",
                elapsed_ms=0.0,
                mode="dry_run",
                action_count=len(actions),
            )

        # Start recording if a recorder was provided
        if self.recorder and not self.dry_run:
            self.recorder.start()

        all_ok = True
        stopped_at: Optional[int] = None
        stopped_type: Optional[str] = None
        stopped_reason: Optional[str] = None
        for index, action in enumerate(actions):
            ok = self._run_one(action, index)
            if not ok and action.get("required", True):
                all_ok = False
            entry = getattr(self.logger, "last_entry", None) or {}
            # One exception to "a non-required failure continues": a close
            # whose own outcome is unknown may have reached its window, so the
            # window set every later action was planned against is no longer
            # established. Later scripted actions - a prompt's OK, a retry,
            # typing into whatever took focus - would act over it. Only the
            # published outcome of THIS action is read; a proven pre-send
            # refusal leaves the ordinary `required` handling in place.
            if not ok and entry.get("action") == action.get("type"):
                reason = close_left_unresolved(action, entry.get("outcome"))
                if reason is not None:
                    all_ok = False
                    stopped_at, stopped_type, stopped_reason = index, str(action.get("type")), reason
                    break

        # Caller (CLI) owns recorder lifecycle stop so it can read
        # the result dict (frame_count, capture_stats, etc.) for the trace.

        self.logger.log(
            action="meta",
            status="ok" if all_ok else "fail",
            elapsed_ms=0.0,
            mode="complete",
            all_passed=all_ok,
            **(
                {
                    "stopped_at": stopped_at,
                    "stopped_action": stopped_type,
                    "stopped_reason": stopped_reason,
                    "remaining": len(actions) - stopped_at - 1,
                }
                if stopped_reason is not None
                else {}
            ),
        )
        return all_ok

    def _run_one(self, action: Dict[str, Any], action_index: int = 0) -> bool:
        """Execute a single action. Returns True on success."""
        self._verified_edit_window_target = None
        action_type = action.get("type", "")
        t0 = time.monotonic()
        handler_started = False
        input_result = None
        capture_result = None
        self._active_visual_route = None
        # This action's slice coordinate. Every evidence question the
        # failure path asks is asked about what happened from HERE.
        _scope = current_scope()
        scope_baseline = len(_scope) if _scope is not None else 0

        try:
            if self.dry_run:
                self.logger.log(
                    action=action_type,
                    status="skip",
                    elapsed_ms=0.0,
                    reason="dry_run",
                    selector=extract_selector(action),
                )
                return True

            backend = self._get_backend()

            # Drain any stale receipt from a prior action or direct backend call
            # so it cannot pollute the current action's outcome classification.
            consume_input = getattr(backend, "consume_input_result", None)
            if callable(consume_input):
                try:
                    consume_input()
                except Exception:
                    pass
            consume_capture = getattr(backend, "consume_capture_result", None)
            if callable(consume_capture):
                try:
                    consume_capture()
                except Exception:
                    pass

            handler = getattr(self, f"_act_{action_type}", None)

            if not handler:
                raise ValueError(f"No handler for action '{action_type}'")
            # Capture before-state if the action has embedded wait conditions
            # that need a baseline (tree_change, screenshot_diff).
            # The "launch" action uses "wait" as its launch delay in seconds,
            # so it must not be parsed as a smart-wait condition.
            before_snapshot = None
            before_screenshot = None
            wait_config = action.get("wait")

            if wait_config and action_type != "launch":
                from .waits import parse_wait
                conditions = parse_wait(wait_config)
                cond_names = [c.get("condition", "") for c in conditions]
                if "tree_change" in cond_names:
                    try:
                        before_snapshot = backend.snapshot_tree()
                    except Exception:
                        pass
                if "screenshot_diff" in cond_names:
                    needs_before = True
                    for c in conditions:
                        if c.get("condition") == "screenshot_diff":
                            needs_before = True
                    if needs_before:
                        try:
                            before_screenshot = backend.screenshot_region(
                                bbox=next(
                                    (c.get("bbox") for c in conditions
                                     if c.get("condition") == "screenshot_diff"),
                                    None,
                                ),
                            )
                        except Exception:
                            pass
            else:
                conditions = []

            # Start a labeled recording segment for this action
            segment_label = action.get("label") or action_type
            if self.recorder:
                self.recorder.start_segment(segment_label)

            # Execute the action
            handler_started = True
            detail = handler(action, backend)
            if not isinstance(detail, dict):
                detail = {"result": detail}
            input_result = getattr(backend, "consume_input_result", lambda: None)()
            if input_result is not None:
                detail["input"] = input_result.to_dict()
            capture_result = getattr(
                backend, "consume_capture_result", lambda: None
            )()
            if capture_result is not None:
                detail["capture"] = capture_result.to_dict()
            # Remember this action so future screenshots can annotate it.
            if isinstance(detail, dict):
                self._track_action(action_type, detail)

            # Pin recording to the discovered window so xwd captures the right app
            # instead of whatever window happens to be active.
            if action_type == "find_window" and self.recorder and hasattr(backend, "window_id"):
                self.recorder.set_window_id(backend.window_id)

            # Run wait conditions if any
            wait_results = []
            if conditions:
                from .waits import run_waits
                results = run_waits(
                    conditions, backend,
                    before_snapshot=before_snapshot,
                    before_screenshot=before_screenshot,
                )
                wait_results = [r.to_dict() for r in results]
                # If any wait failed, the action is considered failed
                if not all(r.passed for r in results):
                    elapsed = (time.monotonic() - t0) * 1000
                    failure_bundle = self._write_failure_bundle(
                        backend,
                        action,
                        action_index,
                        "wait condition failed",
                        detail=detail,
                        wait_results=wait_results,
                    )
                    self.logger.log(
                        action=action_type,
                        status="error",
                        elapsed_ms=round(elapsed, 1),
                        detail=detail or {},
                        method=detail.get("method") if detail else None,
                        wait_results=wait_results,
                        error="wait condition failed",
                        outcome="applied",
                        failure_bundle=str(failure_bundle) if failure_bundle else None,
                        **_tier_log_fields(action, detail),
                    )
                    if self.recorder:
                        self.recorder.end_segment()
                    return False

            if self.recorder:
                self.recorder.end_segment()

            elapsed = (time.monotonic() - t0) * 1000
            self.logger.log(
                action=action_type,
                status="ok",
                elapsed_ms=round(elapsed, 1),
                detail=detail or {},
                method=detail.get("method") if detail else None,
                wait_results=wait_results if wait_results else None,
                outcome="applied",
                **_tier_log_fields(action, detail),
            )
            return True

        except Exception as exc:
            elapsed = (time.monotonic() - t0) * 1000
            if self.recorder:
                self.recorder.end_segment()
            failure_bundle = None
            backend = None
            try:
                backend = self._backend or self._get_backend()
                failure_bundle = self._write_failure_bundle(
                    backend,
                    action,
                    action_index,
                    str(exc),
                )
            except Exception:
                failure_bundle = None
            if backend is None:
                try:
                    backend = self._backend or self._get_backend()
                except Exception:
                    backend = None
            if input_result is None and backend is not None:
                try:
                    consume = getattr(backend, "consume_input_result", None)
                    if callable(consume):
                        # A receipt may only classify the slice that made
                        # it. An AUXILIARY preparation (focus, switch_window)
                        # legitimately reports `applied` for ITS OWN work;
                        # answering "did the requested write land?" with it
                        # publishes an invented success. The slot is drained
                        # either way - it just cannot speak for this failure.
                        try:
                            input_result = consume(
                                ownership=PRIMARY, since=scope_baseline
                            )
                        except TypeError:
                            input_result = consume()
                except Exception:
                    pass
            if capture_result is None and backend is not None:
                try:
                    capture_result = getattr(
                        backend, "consume_capture_result", lambda: None
                    )()
                except Exception:
                    pass
            outcome = _classify_failure_outcome(
                exc,
                input_result,
                action_type=action_type,
                handler_started=handler_started,
                scope_baseline=scope_baseline,
            )
            route_refusal: Dict[str, Dict[str, Any]] = {}
            if isinstance(exc, AttachedVisualInputRefused):
                # Typed, pre-effect refusal from the shared backend policy
                # (a pixel-derived route reached from a semantic fallback as
                # well as our own call sites). Travels as data so the session
                # publishes retry_allowed:false and never recovers/replays it.
                route_refusal["refusal"] = {
                    "code": exc.code,
                    "message": str(exc),
                    "route": self._active_visual_route or "attached_visual_input",
                }
                self._active_visual_route = None
            elif isinstance(exc, RouteUnavailableError):
                # Travels as data: the session promotes this to a refusal
                # with mutation certainty instead of a retryable error.
                refusal: Dict[str, Any] = {
                    "code": exc.code,
                    "message": str(exc),
                    "route": exc.route,
                }
                if exc.keys:
                    refusal["keys"] = list(exc.keys)
                facts = getattr(exc, "receipt", None)
                if isinstance(facts, dict) and facts:
                    # An authority refusal's own facts (what it was decided
                    # from, and whether it outlasts this operation) travel
                    # with it, so the session can tell a refusal no replay
                    # can clear from one a fresh operation might pass.
                    refusal["receipt"] = dict(facts)
                route_refusal["refusal"] = refusal
            self.logger.log(
                action=action_type,
                status="error",
                elapsed_ms=round(elapsed, 1),
                error=str(exc),
                outcome=outcome,
                input=input_result.to_dict() if input_result is not None else None,
                capture=(
                    capture_result.to_dict()
                    if capture_result is not None
                    else None
                ),
                selector=extract_selector(action),
                failure_bundle=str(failure_bundle) if failure_bundle else None,
                **route_refusal,
                **_tier_log_fields(action, None),
            )
            return False
        finally:
            # Any action may have mutated the UI; drop backend structure
            # caches so the next action's control search re-walks the tree
            # instead of missing controls that just appeared or vanished.
            invalidate = getattr(self._backend, "invalidate_caches", None)
            if invalidate is not None:
                try:
                    invalidate()
                except Exception:
                    pass

    # ── Action handlers ─────────────────────────────────────────

    def _act_launch(self, action: Dict, backend) -> Dict:
        exe = action.get("exe") or self._default_exe
        if not exe:
            raise ValueError("'launch' requires 'exe' in action or script root")
        wait = action.get("wait", 3.0)
        args = action.get("args") or action.get("arguments")
        try:
            pid = backend.launch(exe, wait=wait, arguments=args)
        except TypeError:
            pid = backend.launch(exe, wait=wait)
        result = {"exe": exe, "pid": pid, "wait": wait}
        if args is not None:
            result["args"] = args
        return result

    def _act_relaunch_app(self, action: Dict, backend) -> Dict:
        raise ValueError(
            "relaunch_app is only valid inside scenario setup steps; "
            "it is intercepted by scenario_start with the scenario's "
            "isolated environment"
        )

    def _act_find_window(self, action: Dict, backend) -> Dict:
        sel = extract_selector(action)
        backend.find_window(**sel)
        return {"selector": sel}

    def _require_unbound_visual(self, backend, route: str) -> None:
        """Refuse a pixel-derived input route on an attached surface.

        The shared backend-neutral policy decides whether ``backend`` is
        attached (native surface, exact frame, or attached process). An
        attached session cannot enforce the authorized recipient of a
        template/OCR-derived point, so the route refuses before any match,
        motion, focus or click. Raw/unbound best-effort keeps working, and
        genuinely recipient-enforced routes never call this.
        """
        self._active_visual_route = route
        require_unbound_visual_input(backend)
        self._active_visual_route = None

    def _click_to_screen(self, backend, relative):
        """Return a (x, y) -> (screen_x, screen_y) offset closure.

        Window-relative coords get the backend's window origin added; screen
        coords (``relative=False``) pass through. Used by every click variant.
        """
        def _to_screen(x: int, y: int) -> tuple[int, int]:
            if not relative:
                return x, y
            geo_fn = getattr(backend, "_window_geometry", None)
            if geo_fn is None:
                return x, y
            try:
                g = geo_fn()
                ox, oy = g["x"], g["y"]
                if not isinstance(ox, (int, float)) or not isinstance(oy, (int, float)):
                    return x, y
                # Route through the centralized display transform layer (L3)
                # instead of ad hoc offset arithmetic.
                tf = window_to_desktop({"x": int(ox), "y": int(oy)})
                sx, sy = tf.transform_point(x, y)
                return int(round(sx)), int(round(sy))
            except (TypeError, ValueError, KeyError, AttributeError):
                return x, y
        return _to_screen

    def _resolve_click_coords(
        self, action: Dict, backend, sel: Dict, detail: Dict
    ) -> Optional[tuple[int, int, str]]:
        """Resolve a click action to explicit screen coordinates.

        Returns ``(screen_x, screen_y, source)`` when the action carries a
        coordinate (explicit ``coords``, bare ``region``, or a ``visual``
        template match), or ``None`` when only a semantic selector remains
        (the caller should fall back to ``backend.click(**sel)``).

        Annotates ``detail`` with coordinates for tracing. A bound UIA peer
        cannot be replaced by a coordinate or visual source; semantic variants
        must resolve that peer's live bounds instead.
        """
        if "uia_identity" in sel and any(key in sel for key in ("coords", "region", "visual", "ocr_text")):
            raise InputError("bound UIA selector cannot use a coordinate or visual fallback", outcome="not_applied")
        effective_route = pixel_route_for_action({**action, **sel})
        if effective_route is not None:
            self._require_unbound_visual(backend, effective_route)
        relative = action.get("relative", True)
        _to_screen = self._click_to_screen(backend, relative)

        if "coords" in sel:
            x, y = _parse_coords(sel["coords"])
            sx, sy = _to_screen(x, y)
            detail["center_x"] = sx
            detail["center_y"] = sy
            return sx, sy, "coords"

        if "region" in sel and not sel.get("visual"):
            region = sel["region"]
            x = region["left"] + region["width"] // 2
            y = region["top"] + region["height"] // 2
            sx, sy = _to_screen(x, y)
            detail["center_x"] = x
            detail["center_y"] = y
            return sx, sy, "region"

        if sel.get("visual"):
            if has_semantic_address(sel):
                # A live accessibility/provider address beside a template is
                # the supported route. Only the fallback that actually uses
                # the template is attached-refused (in the backend).
                return None
            from ..vision import find_visual
            match = find_visual(
                sel["visual"],
                confidence=sel.get("confidence", 0.8),
                region=sel.get("region"),
                multiscale=sel.get("multiscale", False),
            )
            if match:
                detail["match"] = match
                detail["center_x"] = match["center_x"]
                detail["center_y"] = match["center_y"]
                return int(match["center_x"]), int(match["center_y"]), "visual"

        return None

    @staticmethod
    def _dispatch_coordinate_with_capture(
        backend: Any,
        capture: Any,
        operation: Any,
    ) -> Any:
        setter = getattr(backend, "set_coordinate_capture_authority", None)
        if callable(setter):
            setter(capture if isinstance(capture, dict) else None)
        try:
            return operation()
        finally:
            if callable(setter):
                setter(None)

    def _dispatch_popup_capture_click(
        self, action: Dict, backend: Any, record: Dict[str, Any]
    ) -> Dict:
        """Dispatch a click through the retained popup-selection authority.

        ``coords`` are POPUP-LOCAL pixels consumed by the native authority
        against the exact popup drawable of the retained capture receipt —
        never projected through the parent window origin or the global
        input router. The session owns cleanup across dispatch and every
        earlier refusal; typed InputErrors carry mutation certainty for
        the common receipt classifier.
        """
        del backend  # popup dispatch never touches the parent coordinate path
        detail: Dict[str, Any] = {
            "selector": {},
            "source": "popup_capture",
            "popup_capture_id": record.get("capture_id"),
            "popup_frame_sha256": record.get("frame_sha256"),
        }
        raw = action.get("coords")
        if isinstance(raw, dict):
            point = (raw.get("x"), raw.get("y"))
        elif isinstance(raw, (list, tuple)) and len(raw) == 2:
            point = (raw[0], raw[1])
        else:
            point = (None, None)
        if any(
            isinstance(value, bool) or not isinstance(value, int)
            for value in point
        ):
            raise InputError(
                "popup capture click requires integer popup-local coords",
                outcome="not_applied",
            )
        x, y = point
        detail["coords"] = [int(x), int(y)]
        authority = record.get("authority")
        dispatch = getattr(authority, "dispatch", None)
        if not callable(dispatch):
            raise InputError(
                "popup selection authority is missing or already consumed; "
                "re-observe to obtain a fresh popup_capture_id",
                outcome="not_applied",
            )
        receipt = dispatch(x=int(x), y=int(y))
        if not isinstance(receipt, dict):
            raise InputError(
                "popup selection dispatch omitted its native receipt",
                outcome="unknown",
            )
        detail["popup_dispatch"] = receipt
        detail["method"] = str(receipt.get("method") or "popup_capture")
        return detail

    def _resolve_retained_target(self, target_id: Any, action: Dict) -> Dict:
        """Resolve one retained target id, or refuse in the agent's terms.

        Shared by the raw pointer path and every semantic action, so an
        unresolvable id reads the same everywhere. The bare
        ``_resolve_target`` ValueError named ``script.targets_file`` and the
        other script-authoring slots, which an MCP agent cannot reach: a
        fresh agent read that as a dead end.
        """
        from ..mcp_target_refs import looks_like_target_reference

        if looks_like_target_reference(target_id):
            raise InputError(
                f"{target_id!r} is a find handle, not a retained target id: "
                "pass it as the action's 'handle' field, or use a 'tree:' id "
                "from observe or brief in 'target'. Repeating find would "
                "return another handle and fail the same way.",
                outcome="not_applied",
            )
        try:
            return self._resolve_target(str(target_id), action)
        except ValueError as exc:
            raise InputError(
                f"target {target_id!r} is not in the retained target map; "
                "re-observe, or use a 'tree:' id from observe or brief "
                "(refused before dispatch)",
                outcome="not_applied",
            ) from exc

    def _resolve_pointer_target(
        self, action: Dict, sel: Dict, backend: Any = None
    ) -> Dict:
        """Resolve a retained target id for a raw pointer action before input.

        click/double_click/right_click/open_context_menu/hover/drag accept
        the same retained target ids as click_target and focus, but the raw
        ``target`` kwarg used to ride into the backend unresolved, where an
        empty selector died as a generic control-not-found unknown
        (a current, observed Save id).
        Resolve through the shared target map (``_resolve_target``) and
        return the effective native selector with the raw id stripped.

        Typed pre-dispatch certainty: a target id absent from the retained
        map, a target without a native selector, a second locator authority,
        or an identity field contradicting the retained selector raises
        ``InputError`` (``not_applied``) before any backend input. Genuine
        mid-dispatch failures keep their own outcome.

        ``find`` returns an opaque ``target:<nonce>:<seq>`` handle, which
        belongs in the action's ``handle`` slot, not here. Sending that
        agent back to ``find`` would only mint another handle that fails
        the same way, so the refusal names the correct slot instead.
        """
        target_id = action.get("target")
        if not target_id:
            return sel
        target = self._resolve_retained_target(target_id, action)
        alternates = [
            key
            for key in _TARGET_ALTERNATE_AUTHORITIES
            if sel.get(key) is not None
        ]
        if alternates:
            raise InputError(
                f"target {target_id!r} cannot be combined with alternate "
                f"locator authority {alternates}; exactly one locator "
                "authority is allowed per action",
                outcome="not_applied",
            )
        selector = target.get("selector")
        if not isinstance(selector, dict) or not selector:
            raise InputError(
                f"target {target_id!r} carries no native selector to "
                "dispatch; use click_target (suggested actions) or re-observe",
                outcome="not_applied",
            )
        mismatched = sorted(
            field
            for field in _TARGET_IDENTITY_FIELDS
            if field in sel and field in selector and sel[field] != selector[field]
        )
        if mismatched:
            raise InputError(
                f"action fields {mismatched} conflict with retained target "
                f"{target_id!r}; refused before dispatch",
                outcome="not_applied",
            )
        # A retained candidates record can carry a template, a proposal
        # coordinate or an OCR lookup; its published suggestion is not a raw
        # authorization. Refuse before the selector's coords can be mistaken
        # for caller-supplied raw coordinates on an attached surface.
        route = retained_target_pixel_route(target)
        if route is not None and backend is not None:
            self._require_unbound_visual(backend, route)
        return {**selector, **{k: v for k, v in sel.items() if k != "target"}}

    def _act_click(self, action: Dict, backend) -> Dict:
        popup_record = getattr(self, "_popup_selection_dispatch", None)
        if popup_record is not None:
            return self._dispatch_popup_capture_click(
                action, backend, popup_record
            )
        if "popup_capture_id" in action:
            # A popup token without a live one-shot authority would click
            # the wrong surface as a parent-coordinate dispatch — refuse.
            raise InputError(
                "popup_capture_id has no live selection authority "
                "(expired, consumed, or used outside the session act path)",
                outcome="not_applied",
            )
        sel = extract_selector(action)
        if not sel:
            raise InputError(
                "click carries no addressing: provide a retained target id, "
                "a control selector, coords, region, or a visual template",
                outcome="not_applied",
            )
        sel = self._resolve_pointer_target(action, sel, backend)
        detail: Dict[str, Any] = {"selector": sel}
        if action.get("target"):
            detail["target"] = action["target"]
        move_delay = float(action.get("move_delay", 0.0))

        resolved = self._resolve_click_coords(action, backend, sel, detail)
        button = str(action.get("button", "left"))
        click_count = int(action.get("click_count", 1))
        if resolved is not None:
            sx, sy, source = resolved
            detail["source"] = source
            capture = (detail.get("match") or {}).get("capture")
            if button != "left" or click_count != 1:
                method = self._dispatch_coordinate_with_capture(
                    backend,
                    capture,
                    lambda: backend.click_at(
                        sx,
                        sy,
                        move_delay=move_delay,
                        button=button,
                        clicks=click_count,
                    ),
                )
            else:
                method = self._dispatch_coordinate_with_capture(
                    backend,
                    capture,
                    lambda: backend.click_at(sx, sy, move_delay=move_delay),
                )
            detail["method"] = method
            return detail

        # Semantic selector only: button/click_count are meaningless on the
        # AT-SPI invoke path (a single left invoke). Ignore them and warn.
        if button != "left" or click_count != 1:
            detail["warning"] = (
                f"button/click_count ignored on semantic click "
                f"(button={button!r}, click_count={click_count}); use coords, "
                "region, visual, or a dedicated double_click/right_click action"
            )
        method = backend.click(**sel)
        detail["method"] = method
        return detail

    def _click_at_with(
        self, action: Dict, backend, *, button: str, clicks: int
    ) -> Dict:
        """Shared handler for button/count-aware click variants.

        Double/right-click cannot go through the AT-SPI invoke path (which
        only fires a single left invoke), so a coordinate is mandatory. The
        coordinate comes from explicit ``coords``, a bare ``region``, a
        ``visual`` match, or — when only a semantic selector is given —
        :meth:`backend.control_coords` resolving the matched control's bbox
        center.
        """
        sel = extract_selector(action)
        sel = self._resolve_pointer_target(action, sel, backend)
        detail: Dict[str, Any] = {"selector": sel, "button": button, "clicks": clicks}
        move_delay = float(action.get("move_delay", 0.0))

        resolved = self._resolve_click_coords(action, backend, sel, detail)
        if resolved is None:
            # Semantic selector only: resolve the control's bbox center.
            tree_keys = {
                "automation_id", "name", "text", "title", "title_re",
                "role", "control_type", "class_name", "best_match",
                "index", "depth", "bbox", "uia_identity",
                "atspi_root_index", "atspi_index_path", "text_discriminator",
            }
            semantic_sel = {
                k: v for k, v in sel.items() if k in tree_keys and v is not None
            }
            if not semantic_sel:
                raise InputError(
                    f"{action.get('type')} carries no addressing: provide a "
                    "retained target id, coords, region, a visual template, "
                    "or a control selector (automation_id/name/role/...)",
                    outcome="not_applied",
                )
            coords = backend.control_coords(**semantic_sel)
            # control_coords returns screen-absolute coordinates (AT-SPI
            # CoordType.SCREEN / UIA BoundingRectangle), so unlike explicit
            # window-relative ``coords`` no window-origin offset is applied.
            sx, sy = coords["x"], coords["y"]
            detail["center_x"] = sx
            detail["center_y"] = sy
            source = "control_bbox"
        else:
            sx, sy, source = resolved
        detail["source"] = source
        capture = (detail.get("match") or {}).get("capture")
        method = self._dispatch_coordinate_with_capture(
            backend,
            capture,
            lambda: backend.click_at(
                sx, sy, move_delay=move_delay, button=button, clicks=clicks
            ),
        )
        detail["method"] = method
        return detail

    def _act_double_click(self, action: Dict, backend) -> Dict:
        return self._click_at_with(action, backend, button="left", clicks=2)

    def _act_right_click(self, action: Dict, backend) -> Dict:
        return self._click_at_with(action, backend, button="right", clicks=1)

    def _act_open_context_menu(self, action: Dict, backend) -> Dict:
        """Right-click to open a context menu.

        Semantically identical to :meth:`_act_right_click`; the separate type
        exists for AI-author discoverability and so traces read as intent.
        """
        detail = self._click_at_with(action, backend, button="right", clicks=1)
        detail["action"] = "open_context_menu"
        return detail

    def _act_click_target(self, action: Dict, backend) -> Dict:
        """Click a target id produced by observe/candidates.json."""
        target_id = action.get("target")
        target = self._resolve_retained_target(target_id, action)
        target_route = retained_target_pixel_route(target)
        if target_route is not None:
            self._require_unbound_visual(backend, target_route)
        suggested = dict(target.get("suggested_action") or {})
        if not suggested:
            selector = dict(target.get("selector") or {})
            if not selector:
                raise ValueError(f"Target {target_id!r} has no suggested action or selector")
            suggested = {"type": "click", **selector}

        suggested_type = suggested.get("type", "click")
        if suggested_type not in {"click", "click_text", "click_tab"}:
            raise ValueError(
                f"Target {target_id!r} suggests unsupported action {suggested_type!r}"
            )

        # Allow the script action to override confidence, region, offset, etc.
        # Stamps/provenance (display_generation, proposal) are not selector
        # overrides — they ride the detail channel below instead.
        overrides = {
            k: v
            for k, v in action.items()
            if k not in {"type", "target", "targets", "targets_file", "wait",
                         "required", "query", "display_generation", "proposal"}
        }
        resolved = {**suggested, **overrides}
        if suggested_type == "click_text":
            detail = self._act_click_text(resolved, backend)
        elif suggested_type == "click_tab":
            detail = self._act_click_tab(resolved, backend)
        else:
            detail = self._act_click(resolved, backend)
        detail["target"] = target_id
        detail["target_label"] = target.get("label")
        if isinstance(target.get("proposal"), dict):
            # Proposal-driven actions name their frame,
            # provider, confidence, and generation on the trace detail
            # channel; the click's transform/generation ride the existing
            # coordinate_receipt.
            proposal = target["proposal"]
            detail["proposal"] = {
                key: proposal.get(key)
                for key in (
                    "source", "provider_id", "label", "kind", "confidence",
                    "frame_sha256", "display_generation",
                )
                if proposal.get(key) is not None
            }
        return detail

    def _act_click_text(self, action: Dict, backend) -> Dict:
        text = action.get("text") or action.get("ocr_text")
        confidence = action.get("ocr_confidence", 0.5)
        region = action.get("region")
        index = action.get("index", 0)
        offset = action.get("offset")

        cached_screenshot = action.get("screenshot")
        self._require_unbound_visual(
            backend,
            "cached_screenshot_ocr" if cached_screenshot else "ocr_text",
        )
        if cached_screenshot:
            import cv2
            import numpy as np
            from ..vision.ocr import find_text, safe_click_point

            img = cv2.imread(str(cached_screenshot))
            if img is None:
                raise RuntimeError(f"Cannot read screenshot: {cached_screenshot}")
            img_rgb = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
            match = find_text(
                text,
                screenshot=img_rgb,
                confidence=confidence,
                region=region,
                index=index,
            )
            if not match:
                raise RuntimeError(
                    f"OCR text not found in cached screenshot: {text!r} "
                    f"(confidence={confidence}, region={region})"
                )

            shot_h, shot_w = img_rgb.shape[:2]
            click_x, click_y = safe_click_point(
                match, offset, frame_size=(shot_w, shot_h)
            )
            geo_fn = getattr(backend, "_window_geometry", None)
            try:
                g = geo_fn() if geo_fn else {"x": 0, "y": 0}
                screen_x = click_x + g["x"]
                screen_y = click_y + g["y"]
            except Exception:
                screen_x = click_x
                screen_y = click_y
            backend.click_at(screen_x, screen_y)
            return {
                "text": text,
                "method": f"ocr:{match['confidence']:.2f}",
                "match": match,
                "center_x": screen_x,
                "center_y": screen_y,
                "source": "cached_screenshot",
            }

        from ..vision.ocr import OcrTextNotFoundError

        requested_text = text
        try:
            result = backend.ocr_click(
                text=text,
                confidence=confidence,
                region=region,
                index=index,
                offset=offset,
            )
        except OcrTextNotFoundError:
            fallback_text = _ocr_suffix_fallback(text)
            if fallback_text is None:
                raise
            result = backend.ocr_click(
                text=fallback_text,
                confidence=confidence,
                region=region,
                index=index,
                offset=offset,
                require_unique=True,
            )
            text = fallback_text

        if isinstance(result, dict):
            detail: Dict[str, Any] = {"text": text, **result}
        else:
            detail = {"text": text, "method": result}
        if text != requested_text:
            detail["requested_text"] = requested_text
        return detail

    def _act_hover(self, action: Dict, backend) -> Dict:
        sel = extract_selector(action)
        if not sel:
            raise InputError(
                "hover carries no addressing: provide a retained target id, "
                "a control selector, coords, region, or a visual template",
                outcome="not_applied",
            )
        sel = self._resolve_pointer_target(action, sel, backend)
        detail: Dict[str, Any] = {"selector": sel}
        move_delay = float(action.get("move_delay", 0.0))

        effective_route = pixel_route_for_action({**action, **sel})
        if effective_route is not None:
            # Refuse before the pre-resolution match and before the backend's
            # own visual hover route; nothing is captured, moved or focused.
            self._require_unbound_visual(backend, effective_route)

        # Explicit screen coordinates
        if "coords" in sel:
            x, y = _parse_coords(sel["coords"])
            capture = (detail.get("match") or {}).get("capture")
            method = self._dispatch_coordinate_with_capture(
                backend,
                capture,
                lambda: backend.hover_at(x, y, move_delay=move_delay),
            )
            detail["center_x"] = x
            detail["center_y"] = y
            detail["method"] = method
            return detail

        # Region hover (no template): hover the center of the supplied bbox.
        if "region" in sel and not sel.get("visual"):
            region = sel["region"]
            x = region["left"] + region["width"] // 2
            y = region["top"] + region["height"] // 2
            method = self._dispatch_coordinate_with_capture(
                backend,
                None,
                lambda: backend.hover_at(x, y, move_delay=move_delay),
            )
            detail["center_x"] = x
            detail["center_y"] = y
            detail["method"] = method
            return detail

        # Pre-resolve visual match for annotation. A semantic address in the
        # same selector keeps its supported route; the backend refuses only
        # the template fallback it would actually take.
        if sel.get("visual") and not has_semantic_address(sel):
            from ..vision import find_visual
            match = find_visual(
                sel["visual"],
                confidence=sel.get("confidence", 0.8),
                region=sel.get("region"),
                multiscale=sel.get("multiscale", False),
            )
            if match:
                detail["match"] = match
                detail["center_x"] = match["center_x"]
                detail["center_y"] = match["center_y"]

        method = backend.hover(**sel)
        detail["method"] = method
        return detail

    def _act_hover_text(self, action: Dict, backend) -> Dict:
        text = action.get("text") or action.get("ocr_text")
        confidence = action.get("ocr_confidence", 0.5)
        region = action.get("region")
        index = action.get("index", 0)
        offset = action.get("offset")

        self._require_unbound_visual(backend, "hover_text")
        result = backend.hover_text(
            text=text,
            confidence=confidence,
            region=region,
            index=index,
            offset=offset,
        )
        if isinstance(result, dict):
            detail: Dict[str, Any] = {"text": text, **result}
        else:
            detail = {"text": text, "method": result}
        return detail

    def _act_set_text(self, action: Dict, backend) -> Dict:
        # Every other semantic action resolves a retained target id here; this
        # one read the raw selector, so a `tree:`/`target:` id rode into the
        # backend as an unexpected `target` kwarg and died as a TypeError.
        sel = self._semantic_selector(action)
        # text_value is the string to type (META_FIELDS).
        # For backward compatibility, set_text may also use text as the value.
        # Pop text from sel to avoid collision with the backend's value param.
        text = action.get("text_value", action.get("text", ""))
        sel.pop("text", None)
        method = backend.set_text(text=text, **sel)
        if isinstance(method, dict):
            method = method.get("method")
        return {"selector": sel, "method": method, "length": len(text)}

    def _act_type_text(self, action: Dict, backend) -> Dict:
        text = action.get("text", "")
        method = backend.type_text(text=text)
        result: Dict[str, Any] = {"method": method, "length": len(text)}

        # Optional post-paste verification: confirm the text actually landed
        # somewhere visible. Catches the silent false-positive where xclip
        # paste succeeds at the OS level but the target control never got
        # focus, so the text goes nowhere.
        verify_text = action.get("verify_text")
        if verify_text:
            time.sleep(0.5)  # let the UI settle after paste
            from ..vision.ocr import find_text
            match = find_text(verify_text, confidence=0.5)
            if match is None:
                raise RuntimeError(
                    f"type_text verify_text failed: '{verify_text}' not "
                    f"visible on screen after typing {len(text)} chars. The "
                    f"text likely did not land in the target control (focus "
                    f"may have been lost)."
                )
            result["verified"] = True
            result["verify_confidence"] = match.get("confidence")

        return result

    def _act_focus(self, action: Dict, backend) -> Dict:
        sel = self._semantic_selector(action)
        method = backend.focus(**sel)
        state = self._control_state(backend, sel)
        focused = None if state is None else state.get("focused")
        if focused is not True:
            # The focus was dispatched, or found already held, and the control
            # does not read focused - or its focus cannot be read: a typed
            # ``unknown``, so the applied receipt of a dispatched
            # coordinate click cannot publish the failure as ``applied`` and
            # an unreadable focus is never reported as a completed one.
            seen = "does not read focused" if focused is False else "cannot be read"
            raise InputError(
                f"focus verification failed for {sel}: the control's keyboard focus {seen} after the focus; "
                "whether it had any other effect is unknown. Re-observe before acting.",
                outcome="unknown",
            )
        return {
            "selector": sel,
            "method": method,
            "focused": True,
            "verified": True,
            "state": state,
        }

    def _resolve_replacement(
        self, action: Dict, backend, sel: Dict[str, Any], text: str
    ) -> tuple[str, bool, Optional[Dict[str, Any]]]:
        """Turn ``replace: {"match": ...}`` into an exact full-buffer write.

        Overwriting a whole document to change one line makes the caller
        restate every byte it wants preserved, and a fresh agent that
        retyped a note lost the task on a single trailing newline.
        Splicing against the live
        readback preserves the rest by construction: the caller names only
        the text it is replacing, never the text it is keeping.

        Fails closed. An unreadable control, an absent match, or an
        ambiguous one refuses before any write, so a miscount can never
        silently edit the wrong occurrence.
        """
        spec = action.get("replace", True)
        if isinstance(spec, bool):
            return text, spec, None
        if not isinstance(spec, dict):
            # Only the three documented shapes exist. Anything else - the
            # match form serialized as a string, "true"/"false" as strings -
            # used to coerce to bool and overwrite the whole input: a fresh
            # agent sent replace='{"match": "<line>"}' and the tool collapsed
            # a document to that one line.
            raise InputError(
                "replace must be true, false, or the object form "
                '{"match": "<exact existing text>"}; got '
                f"{type(spec).__name__} {str(spec)[:60]!r}. If you meant the "
                "match form, send it as an object, not a string",
                outcome="not_applied",
            )
        match = spec.get("match")
        if not isinstance(match, str) or match == "":
            raise InputError(
                "replace.match must be a non-empty string naming the exact "
                "existing text to replace",
                outcome="not_applied",
            )
        state = self._control_state(backend, sel)
        readable = None
        if isinstance(state, dict):
            for key in ("value", "text"):
                candidate = state.get(key)
                if candidate is not None and str(candidate) != "":
                    readable = str(candidate)
                    break
        if readable is None:
            raise InputError(
                "replace.match needs the control's current text and this "
                "provider published none: pass the complete new value with "
                "replace: true instead",
                outcome="not_applied",
            )
        occurrences = readable.count(match)
        if occurrences == 0:
            raise InputError(
                f"replace.match {match!r} does not occur in the control's "
                "current text: re-observe and quote the text exactly, "
                "including its leading whitespace",
                outcome="not_applied",
            )
        if occurrences > 1:
            raise InputError(
                f"replace.match {match!r} occurs {occurrences} times: "
                "extend it until it names one place uniquely",
                outcome="not_applied",
            )
        spliced = readable.replace(match, text, 1)
        if authority.current_context() is not None:
            # The sink receives the composed buffer, not the admitted
            # fragment. Record the derivation so the guard admits the full
            # spliced value wherever a text sink presents what it is about
            # to write - and so a peer process re-verifies the same relation
            # (against its own read of `before`) instead of trusting this
            # one. Outside an admitted operation there is nothing to derive
            # against.
            authority.derive_material("text", spliced, basis="splice", source=text,
                                      before=readable, match=match)
        return spliced, True, {
            "match_length": len(match),
            "occurrences": occurrences,
            "before_length": len(readable),
            "after_length": len(spliced),
            "preserved_length": len(readable) - len(match),
        }

    def _act_enter_text(self, action: Dict, backend) -> Dict:
        text = str(
            action.get("value", action.get("text_value", action.get("text", "")))
        )
        sel = self._semantic_selector(action, text_is_value=True)
        text, replace, spliced = self._resolve_replacement(action, backend, sel, text)
        verify = action.get("verify", "auto")
        verify_text = action.get("verify_text")
        timeout = float(action.get("timeout", 3.0))
        native = getattr(backend, "enter_text", None)
        if callable(native):
            if not replace and authority.current_context() is not None:
                # The native enter_text appends by composing the control's
                # current buffer with the fragment (backends/win/text.py
                # reads `before` and writes `before + text`), so the sink
                # receives a value the request never stated. Derive it from
                # a readback taken before the call; a buffer this readback
                # cannot see records no derivation rather than an invented
                # one. The keyboard fallback below needs none: it types the
                # fragment itself, which is exactly the admitted text.
                state = self._control_state(backend, sel)
                before = None
                if isinstance(state, dict):
                    for key in ("value", "text"):
                        candidate = state.get(key)
                        if candidate is not None and str(candidate) != "":
                            before = str(candidate)
                            break
                if before:
                    authority.derive_material(
                        "text", before + text, basis="append", source=text, before=before
                    )
            result = native(
                text=text, replace=replace, verify=verify, timeout=timeout,
                semantic_focus_only=bool(action.get("semantic_focus_only")), **sel,
            )
            if not isinstance(result, dict):
                raise InputError("native text transaction omitted its result", outcome="unknown")
            disabled = verify is False or str(verify).lower() in {"false", "none", "off"}
            if disabled:
                result = {**result, "verified": False, "verification": "disabled"}
            elif result.get("verified") is not True:
                raise InputError("native text transaction was not verified", outcome="unknown")
            if spliced is not None:
                return {"selector": sel, **result, "replaced": spliced}
            return {"selector": sel, **result}

        if action.get("text_route") == DIRECT_SEMANTIC_TEXT_ROUTE:
            return self._enter_text_direct(
                backend, sel, text, replace=replace, spliced=spliced, verify=verify
            )

        # Everything from here to the write is PREPARATION for the requested
        # text mutation, not the mutation itself: bringing the window
        # forward, revealing the control, and grabbing focus all touch the
        # desktop on the request's behalf. Declared by this call site, never
        # inferred from whether the write below later succeeds - which is
        # exactly the inference that let a refused write publish its
        # preparation as the requested mutation's own invocation.
        with auxiliary_scope():
            window_method = self._activate_window_for_input(backend)
            scroll_method = None
            scroll_error = None
            reveal = getattr(backend, "scroll_into_view", None)
            if callable(reveal):
                watermark = authority.effect_watermark()
                try:
                    scroll_method = reveal(**sel)
                except Exception as exc:
                    # A reveal whose scroll may have applied
                    # is terminal - focus and the write below would be
                    # further channels over it. Only a reveal that left
                    # nothing uncertain (unsupported, already visible) is
                    # swallowed. Some providers expose Component but cannot
                    # scroll an already-visible or non-scrollable control.
                    # Focus/readback remains the authority for whether the
                    # transaction worked; surface the exception type so a
                    # silently broken provider (e.g. a pyatspi shape change)
                    # stays visible in the trace.
                    authority.stop_if_uncertain_since(watermark, exc, "enter_text reveal")
                    scroll_error = f"{type(exc).__name__}: {exc}"
            focus_selector = dict(sel)
            if action.get("semantic_focus_only"):
                focus_selector["semantic_only"] = True
            focus_method = backend.focus(**focus_selector)
        focus_state = self._control_state(backend, sel)
        if focus_state is not None and focus_state.get("focused") is False:
            focus_deadline = time.monotonic() + 1.0
            while time.monotonic() < focus_deadline:
                invalidate = getattr(backend, "invalidate_caches", None)
                if callable(invalidate):
                    try:
                        invalidate(force=True)
                    except Exception:
                        pass
                time.sleep(0.05)
                focus_state = self._control_state(backend, sel)
                if focus_state is None or focus_state.get("focused") is not False:
                    break
        if focus_state is not None and focus_state.get("focused") is False:
            # AT-SPI Component.grab_focus returning True is a dispatch
            # receipt, but GTK/Avalonia can publish the focused state on a
            # later event-loop tick. An exact semantic EditableText write
            # below re-resolves the same selector and verifies readback, so
            # it does not depend on keyboard focus. Keep failing closed for
            # a coordinate/keyboard focus route whose state stayed false.
            # ``atspi_focus_unverified``: the grab applied and
            # never read back; the backend has restricted this operation to
            # that direct write on that object, so it is the only route left.
            if focus_method not in {
                "atspi_focus",
                "atspi_focus_unavailable",
                "atspi_focus_unverified",
            }:
                raise RuntimeError(f"enter_text could not verify focus for {sel}")
            focus_verified = False
        else:
            focus_verified = (
                focus_state is not None and focus_state.get("focused") is True
            )

        readback_state = None
        preimage: Optional[Dict[str, str]] = None
        if replace and callable(getattr(backend, "set_text", None)):
            input_method = backend.set_text(text=text, **sel)
            if isinstance(input_method, dict):
                readback_state = input_method.get("control_state")
                input_method = input_method.get("method")
        else:
            if not focus_verified:
                err = RuntimeError(
                    f"enter_text keystroke input requires verified target focus for {sel}"
                )
                _mark_outcome(err, "not_applied")
                raise err
            if replace and callable(getattr(backend, "press_key", None)):
                backend.press_key(key="ctrl+a")
                backend.press_key(key="Delete")
            elif not replace:
                # An append adds to the END of the value, and keystrokes land
                # at the caret, which a whole-value write or a focus grab can
                # leave anywhere (GTK 4.22 leaves it at the start). The value
                # is read first, because the result is verified against it,
                # and the caret is sent to the end. Moving the caret changes
                # no content: it prepares the typed text, like the focus above.
                preimage = self._readable_text(self._control_state(backend, sel))
                if callable(getattr(backend, "press_key", None)):
                    with auxiliary_scope():
                        backend.press_key(key=authority.APPEND_CARET_KEY)
            input_method = backend.type_text(text=text)
        try:
            verification = self._verify_entered_text(
                backend,
                sel,
                text,
                replace=replace,
                verify=verify,
                verify_text=verify_text,
                timeout=timeout,
                readback_state=readback_state,
                preimage=preimage,
            )
        except RuntimeError as first_error:
            # set_text/type_text already ran before verification began.
            # A verification failure therefore cannot honestly claim that
            # the mutation was not applied, even when the visible value is
            # wrong. The no-replay rule: a mutation already dispatched by
            # the backend is never re-issued from this handler.
            _mark_outcome(first_error, "unknown")
            raise
        return {
            "selector": sel,
            "method": input_method,
            "window_method": window_method,
            "scroll_method": scroll_method,
            "scroll_error": scroll_error,
            "focus_method": focus_method,
            "focus_verified": focus_verified,
            "length": len(text),
            "replace": replace,
            **({"replaced": spliced} if spliced is not None else {}),
            **verification,
        }

    def _enter_text_direct(
        self,
        backend: Any,
        sel: Dict[str, Any],
        text: str,
        *,
        replace: bool,
        spliced: Optional[Dict[str, Any]],
        verify: Any,
    ) -> Dict[str, Any]:
        """The direct semantic replacement route, chosen before any effect.

        One object-addressed EditableText write on the freshly resolved
        control, then exact readback from that same object. Nothing runs
        before it: no window activation, no reveal, no focus. A provider
        that answers those preparation calls with an error (GTK 4.22 replies
        NotSupported to GrabFocus and ScrollTo, while application state may
        still change) therefore never leaves this write behind an uncertain
        preparation. The backend refuses a control without EditableText
        before sending anything and stops after a declined write; a write
        that raised, and a readback that is missing or different, stay
        ``unknown`` - the write is never repeated and no other input
        mechanism follows it.
        """
        if not replace:
            raise InputError(
                "the direct semantic text route replaces a whole value; appending "
                "needs verified keyboard focus",
                outcome="not_applied",
            )
        writer = getattr(backend, "set_text", None)
        if not getattr(backend, "direct_text_replacement", False) or not callable(writer):
            raise InputError(
                "this backend offers no direct semantic text route", outcome="not_applied"
            )
        receipt = writer(text=text, direct=True, **sel)
        state = receipt.get("control_state") if isinstance(receipt, dict) else None
        if verify is False or str(verify).lower() in {"false", "none", "off"}:
            verification: Dict[str, Any] = {"verified": False, "verification": "disabled"}
        else:
            readable = (
                [str(state[key]) for key in ("value", "text") if state.get(key) is not None]
                if isinstance(state, dict) else []
            )
            if text == "":
                matched = bool(readable) and all(value == "" for value in readable)
            else:
                matched = text in readable
            if not matched:
                err = RuntimeError(
                    "enter_text direct write was dispatched but the written control's own "
                    f"readback does not show it: expected {text!r}, read back "
                    f"{readable[0] if readable else None!r}; it may still have applied and "
                    "is not written again"
                )
                _mark_outcome(err, "unknown")
                raise err
            verification = {"verified": True, "verification": "control_value", "readback": text}
            self._verified_edit_window_target = receipt.get("_edit_window_target")
        return {
            "selector": sel,
            "method": receipt.get("method") if isinstance(receipt, dict) else receipt,
            "route": DIRECT_SEMANTIC_TEXT_ROUTE,
            "window_method": None,
            "scroll_method": None,
            "scroll_error": None,
            "focus_method": None,
            "focus_verified": False,
            "length": len(text),
            "replace": True,
            **({"replaced": spliced} if spliced is not None else {}),
            **verification,
        }

    @staticmethod
    def _activate_window_for_input(backend: Any) -> Optional[str]:
        """Bring the backend's managed window forward before text input.

        A backend that can bring forward the window it is bound to does only
        that. ``switch_window`` selects a window: on Linux it adopts the
        window from scratch, which clears the accessibility frame a paired
        attach pinned beside it, and the focus request that follows is then
        refused for naming a recipient the grant did not bind."""
        info_getter = getattr(backend, "get_window_info", None)
        bring_forward = getattr(backend, "focus_bound_window", None)
        switch = getattr(backend, "switch_window", None)
        if not callable(info_getter) or not (callable(bring_forward) or callable(switch)):
            return None
        info = info_getter() or {}
        if info.get("focused") is True:
            return "already_focused"
        window_id = info.get("window_id") or info.get("handle")
        if window_id is None:
            return None
        if callable(bring_forward):
            return bring_forward()
        return switch(window_id=window_id)

    def _act_toggle(self, action: Dict, backend) -> Dict:
        sel = self._semantic_selector(action)
        desired = action.get("checked")
        # A toggle that names no state asks for the control's state to
        # MOVE, and "it moved" can only be read against the state before the
        # call. That state is captured here first - a read, never an effect -
        # and replaced below by the backend's own reading at the call when it
        # reports one. A toggle that names its state is verified against that
        # state; its reading before the call says whether the toggle can have
        # been needed at all.
        reading = self._control_state(backend, sel)
        prior = self._toggle_state(reading)
        if desired is False and prior is False and self._atspi_reading(reading):
            # The named state already holds by the AT-SPI reading's own
            # evidence - an off state the AT-SPI backend cannot see for itself
            # (it reads only positive states), so its own no-op would miss it
            # and dispatch a toggle that can only move the control away from
            # the named state. Nothing is sent.
            return {"selector": sel, "method": "noop:already_set", "before": prior, "checked": prior,
                    "verified": True}
        result = backend.toggle(checked=desired, **sel)
        detail = result if isinstance(result, dict) else {"method": result}
        noop = str(detail.get("method") or "").startswith("noop:")
        # The backend's own reading at the call, when it has a definite one,
        # is the state before the toggle; otherwise the reading taken here.
        before = detail["before"] if isinstance(detail.get("before"), bool) else prior
        if not noop and before is not None and detail.get("before") is None:
            detail = {**detail, "before": before}
        if desired is None and not noop and detail.get("confirmed") is True:
            # The backend already read its own control's state back and saw it
            # move (a tri-state box can move between two states that both read
            # unchecked here): not compared a second time.
            state = self._control_state(backend, sel)
            return {"selector": sel, **detail, "checked": self._toggle_state(state), "verified": True}
        if desired is not None and not noop and before is not None and before == desired:
            # The control already read the named state, and a toggle was sent
            # anyway (the backend could not read that state for itself): it
            # can only have moved the control away from it, so reading the
            # named state now - before the toolkit propagated the toggle -
            # would verify nothing.
            raise InputError(
                f"toggle verification failed for {sel}: the control already read {desired} before the toggle, "
                "but the toggle was dispatched anyway (the backend could not read that state), so it may have "
                f"moved the control away from {desired}; whether the toggle had any other effect is unknown. "
                "Re-observe before acting.",
                outcome="unknown",
            )
        # The state the control must read for the request to count as done:
        # the named state, or - for a toggle that named none - the opposite of
        # the state read before the call.
        expected = desired if desired is not None else (None if before is None else not before)
        if expected is None:
            # A toggle that names no state and whose state could not be read
            # before it was dispatched: a reading now cannot show that anything
            # moved, so its outcome is unknown - never the applied,
            # verified toggle a positive reading afterwards used to publish.
            state = self._control_state(backend, sel)
            raise InputError(
                f"toggle verification failed for {sel}: the control's state could not be read before the "
                f"toggle (it reads {self._toggle_state(state)} now), so whether the toggle changed it is "
                "unknown; whether the toggle had any other effect is unknown too. Re-observe before acting.",
                outcome="unknown",
            )
        # AT-SPI state propagates asynchronously after the dispatch (GTK
        # processes the action signal after the action call returns), so an
        # immediate read can still show the PRE-dispatch state. Poll briefly
        # for the expected state - same discipline as _verify_entered_text.
        deadline = time.monotonic() + 1.0
        actual: Optional[bool] = None
        while True:
            state = self._control_state(backend, sel)
            actual = self._toggle_state(state)
            if actual == expected:
                break
            if time.monotonic() >= deadline:
                # The toggle was dispatched and the state it was to produce
                # did not read back: typed ``unknown``, so a receipt that says
                # the input itself was applied (a coordinate click, an
                # answered action) cannot turn this into ``applied``, and it is
                # never a clean miss.
                if actual is None and noop:
                    # Nothing was sent: the backend's own reading said the
                    # named state already held.
                    actual = before
                    break
                if actual is None:
                    # A control whose state cannot be read after the
                    # toggle is not a verified toggle, and no longer the
                    # ``applied`` / ``verified: false`` it used to publish.
                    raise InputError(
                        f"toggle verification failed for {sel}: the control's state could not be read after "
                        f"the toggle, so whether it reached {expected} is unknown; whether the toggle had any "
                        "other effect is unknown too. Re-observe before acting.",
                        outcome="unknown",
                    )
                if desired is None:
                    raise InputError(
                        f"toggle verification failed for {sel}: the state still reads "
                        f"{actual}, as it read before the toggle, so the requested "
                        "state change did not happen; whether the toggle had any other "
                        "effect is unknown. Re-observe before acting.",
                        outcome="unknown",
                    )
                raise InputError(
                    f"toggle verification failed for {sel}: expected {desired}, "
                    f"got {actual}",
                    outcome="unknown",
                )
            time.sleep(0.1)
        return {
            "selector": sel,
            **detail,
            "checked": actual,
            "verified": True,
        }

    def _act_expand(self, action: Dict, backend) -> Dict:
        return self._set_expanded(action, backend, True)

    def _act_collapse(self, action: Dict, backend) -> Dict:
        return self._set_expanded(action, backend, False)

    def _act_select_option(self, action: Dict, backend) -> Dict:
        sel = self._semantic_selector(action)
        value = str(action.get("value", ""))
        select = getattr(backend, "select_option", backend.select_combo)
        result = select(value=value, **sel)
        detail = result if isinstance(result, dict) else {"method": result}
        state = self._control_state(backend, sel)
        actual = None if state is None else (
            state.get("selected_value") or state.get("value") or state.get("text")
        )
        if actual not in (None, "") and str(actual) != value:
            # Dispatched, and the control reads another value: a typed
            # ``unknown``, never ``applied`` on the receipt of a
            # dispatched click and never a clean miss.
            raise InputError(
                f"select_option verification failed for {sel}: "
                f"expected {value!r}, got {actual!r}",
                outcome="unknown",
            )
        verified = actual not in (None, "") and str(actual) == value
        verification = "control_value" if verified else None
        if not verified and detail.get("confirmed") is True:
            # The backend read the selection back itself (the Windows combo:
            # the item read selected after reading not selected, or the
            # combo's own selection reads the value).
            verified, verification = True, "selection_read_back"
        verify = action.get("verify", "auto")
        if not verified and verify is not False:
            time.sleep(0.25)
            try:
                from ..vision.ocr import find_text

                verification_bbox = self._verification_bbox(sel, state)
                if not verification_bbox:
                    raise RuntimeError(
                        "target exposes no bbox for target-local OCR verification"
                    )
                frame = backend.screenshot_region(bbox=verification_bbox)
                match = find_text(value, screenshot=frame, confidence=0.45)
                if match is not None:
                    verified = True
                    verification = "ocr"
            except Exception:
                pass
        if not verified and verify is not False:
            raise InputError(
                f"select_option verification failed: {value!r} was not "
                "read back from the control or found on screen",
                outcome="unknown",
            )
        return {
            "selector": sel,
            "value": value,
            **detail,
            "actual": actual,
            "verified": verified,
            "verification": verification or "disabled",
            "verification_bbox": (
                self._verification_bbox(sel, state) if verification == "ocr" else None
            ),
        }

    def _grid_selector(self, action: Dict) -> Dict:
        """Semantic selector for grid actions, honoring the ``grid`` alias.

        ``grid`` names the DataGrid directly (blueprint shape:
        ``{"type": "select_row", "grid": "FindingsDataGrid", ...}``); an
        explicit ``automation_id``/``name`` wins when both are present.
        """
        sel = self._semantic_selector_or_empty(action)
        grid = action.get("grid")
        if grid and not any(sel.get(key) for key in ("automation_id", "name", "text")):
            sel["automation_id"] = str(grid)
        return sel

    def _semantic_selector_or_empty(self, action: Dict) -> Dict:
        """Like :meth:`_semantic_selector` but tolerates an empty selector
        (the ``grid`` alias supplies the target instead)."""
        try:
            return self._semantic_selector(action)
        except ValueError:
            if action.get("grid"):
                return {}
            raise

    def _act_select_row(self, action: Dict, backend) -> Dict:
        sel = self._grid_selector(action)
        # At this fallback site: a failed lookup may
        # be retried by grid name and then visually only while nothing of the
        # failed attempt applied or may have applied - the ledger decides,
        # never the exception's type.
        watermark = authority.effect_watermark()
        try:
            # A ``where`` the action does not name is not presented: no grant
            # admits a value the caller never gave.
            result = backend.select_row(
                where=action.get("where"),
                row_text=str(action.get("row_text") or ""),
                row_index=action.get("row_index"),
                **sel,
            )
        except (RuntimeError, PlatformError) as backend_error:
            if (
                isinstance(backend_error, PlatformError)
                and backend_error.outcome == "unknown"
            ):
                raise
            authority.stop_if_uncertain_since(watermark, backend_error, "select_row")
            alt = self._grid_name_fallback(action, sel)
            if alt is not None:
                try:
                    result = backend.select_row(
                        where=action.get("where"),
                        row_text=str(action.get("row_text") or ""),
                        row_index=action.get("row_index"),
                        **alt,
                    )
                except (RuntimeError, PlatformError) as fallback_error:
                    if (
                        isinstance(fallback_error, PlatformError)
                        and fallback_error.outcome == "unknown"
                    ):
                        raise
                    authority.stop_if_uncertain_since(watermark, fallback_error, "select_row")
                    result = self._select_row_visually(
                        action, backend, alt, fallback_error
                    )
                sel = alt
            else:
                result = self._select_row_visually(action, backend, sel, backend_error)
        detail = result if isinstance(result, dict) else {"method": result}
        selected = detail.get("selected")
        if selected is False:
            # Dispatched, and the row reads not selected: a typed ``unknown``,
            # never ``applied`` on the receipt of a dispatched
            # click and never a clean miss.
            raise InputError(
                f"DataGrid row selection verification failed for {sel}: the row does not read selected after "
                "the selection; whether it had any other effect is unknown. Re-observe before acting.",
                outcome="unknown",
            )
        # Only a positive selected-state readback is proof of selection.
        # Row identity (e.g. the visual fallback re-finding the clicked row)
        # rides along in the detail as separate evidence, but it can never
        # promote itself to a verified selection the toolkit never reported.
        return {
            "selector": sel,
            **detail,
            "verified": selected is True,
            "verification": (
                "selected_state" if selected is True else "unavailable"
            ),
        }

    def _grid_name_fallback(self, action: Dict, sel: Dict) -> Optional[Dict]:
        """Alternate selector for a failed ``grid`` lookup.

        ``grid`` maps to ``automation_id``, but some toolkits (Avalonia over
        AT-SPI) never surface AutomationId — the same grid is then only
        reachable by its accessible name. Returns ``None`` unless the alias
        was what populated ``automation_id``.
        """
        grid = action.get("grid")
        if not grid or sel.get("automation_id") != str(grid):
            return None
        alt = {k: v for k, v in sel.items() if k != "automation_id"}
        alt["name"] = str(grid)
        return alt

    def _act_select_cell(self, action: Dict, backend) -> Dict:
        sel = self._grid_selector(action)
        try:
            result = backend.select_cell(
                column=action.get("column"),
                column_index=action.get("column_index"),
                where=action.get("where"),
                row_text=str(action.get("row_text") or ""),
                row_index=action.get("row_index"),
                **sel,
            )
        except (RuntimeError, PlatformError) as first_error:
            if (
                isinstance(first_error, PlatformError)
                and first_error.outcome == "unknown"
            ):
                raise
            alt = self._grid_name_fallback(action, sel)
            if alt is not None:
                try:
                    result = backend.select_cell(
                        column=action.get("column"),
                        column_index=action.get("column_index"),
                        where=action.get("where"),
                        row_text=str(action.get("row_text") or ""),
                        row_index=action.get("row_index"),
                        **alt,
                    )
                    sel = alt
                except (RuntimeError, PlatformError) as second_error:
                    if (
                        isinstance(second_error, PlatformError)
                        and second_error.outcome == "unknown"
                    ):
                        raise
                    result = self._select_cell_visually(
                        action, backend, alt, second_error
                    )
                    sel = alt
            else:
                result = self._select_cell_visually(
                    action, backend, sel, first_error
                )
        detail = result if isinstance(result, dict) else {"method": result}
        selected = detail.get("selected")
        if selected is False:
            raise RuntimeError(f"DataGrid cell selection verification failed for {sel}")
        identity_verified = detail.get("cell_identity_verified") is True
        verified = selected is True or identity_verified
        return {
            "selector": sel,
            **detail,
            "verified": verified,
            "verification": (
                "selected_state" if selected is True
                else "cell_identity" if identity_verified
                else "unavailable"
            ),
        }

    def _act_activate(self, action: Dict, backend) -> Dict:
        """Activate a window (bring to front) or a control (default action)."""
        window_keys = ("window_id", "title", "title_re")
        if any(action.get(key) is not None for key in window_keys):
            sel = {key: action.get(key) for key in window_keys if action.get(key) is not None}
            method = backend.switch_window(**sel)
            return {"selector": sel, "method": method, "activated": "window"}
        sel = self._semantic_selector(action)
        identity = self._verify_retained_identity(backend, action, sel)
        method = backend.activate(**sel)
        return {
            "selector": sel,
            "method": method,
            "activated": "control",
            **identity,
        }

    def _expected_target_label(self, action: Dict) -> Optional[str]:
        """Name the caller believes it is addressing, or None.

        A tree target's label is its accessible name by construction
        (``build_target_candidates``: ``name or automation_id or id``), so a
        label that is the id itself carries no name to check.
        """
        target_id = action.get("target")
        if not target_id:
            return None
        try:
            target = self._resolve_target(str(target_id), action)
        except ValueError:
            return None
        label = str(target.get("label") or "").strip()
        if not label or label == str(target_id):
            return None
        return label

    def _verify_retained_identity(
        self, backend: Any, action: Dict, sel: Dict
    ) -> Dict[str, Any]:
        """Refuse a drifted retained target before its default action fires.

        A retained target's native selector is an exact index path, and a
        live list renumbers under it. One new file in a GTK chooser shifted
        every row by one, so the id an agent had read as ``source-note.txt``
        addressed ``aaa-other-files``: activation navigated into the wrong
        folder and reported ``applied``, ``activated: control``, with nothing
        in the receipt naming the node it hit.

        A name or pattern in the selector is already the backend's lookup
        constraint, so it needs no second read. Otherwise the node is read
        back before dispatch: an unreadable name is reported as unavailable,
        and a name that is not the one the caller holds is drift.
        """
        expected = self._expected_target_label(action)
        if expected is None:
            return {"verified": False, "verification": "no_named_expectation"}
        if str(sel.get("name") or "").strip() or str(sel.get("name_re") or "").strip():
            return {
                "verified": True,
                "verification": "selector_constrained",
                "target_name": expected,
            }
        state, reason = self._identity_readback(backend, sel)
        observed = str((state or {}).get("name") or "").strip()
        if not observed:
            unavailable = {
                "verified": False,
                "verification": "unavailable",
                "expected_name": expected,
            }
            # An unreadable node is not proof of anything, but silence about
            # why leaves the caller guessing whether the guard even ran.
            if reason:
                unavailable["unavailable_reason"] = reason
            elif state is not None:
                unavailable["unavailable_reason"] = "the toolkit reports no name"
            return unavailable
        if not self._labels_match(expected, observed):
            raise InputError(
                f"target {action.get('target')!r} drifted: it was observed as "
                f"{expected!r} and now addresses {observed!r}. Re-observe and "
                "use a current target id (refused before dispatch).",
                outcome="not_applied",
            )
        return {
            "verified": True,
            "verification": "name_readback",
            "target_name": observed,
        }

    @staticmethod
    def _identity_readback(
        backend: Any, sel: Dict[str, Any]
    ) -> tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Read a control's live identity, keeping the failure's reason.

        ``_control_state`` swallows every failure into ``None``, which is
        right for an optional post-action check and wrong for a guard: an
        agent told only "unavailable" cannot tell a nameless control from a
        lookup that never resolved.
        """
        getter = getattr(backend, "get_control_state", None)
        if getter is None:
            return None, "backend exposes no control-state read"
        try:
            state = getter(**sel)
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"[:200]
        if not isinstance(state, dict):
            return None, "the control did not resolve"
        return state, None

    @staticmethod
    def _labels_match(expected: str, observed: str) -> bool:
        """Compare a retained label with a live accessible name.

        Both sides are the same AT-SPI field, so the comparison only has to
        absorb presentation: case, runs of whitespace, and a clipped or
        path-enriched label still name their node.
        """
        def normalized(value: str) -> str:
            return " ".join(str(value or "").split()).casefold().rstrip("… .")

        first, second = normalized(expected), normalized(observed)
        if not first or not second:
            return False
        return first == second or first in second or second in first

    def _act_set_value(self, action: Dict, backend) -> Dict:
        sel = self._semantic_selector(action)
        value = action.get("value")
        result = backend.set_value(value=value, **sel)
        # Backends may return {"method", "read_back"} or a bare method string.
        # The read-back goes through the same accessible used for the write,
        # so prefer it over a fresh (possibly cold-walk) state lookup.
        if isinstance(result, dict):
            method = result.get("method")
            actual = result.get("read_back")
        else:
            method, actual = result, None
        if actual is None:
            state = self._control_state(backend, sel)
            actual = None if state is None else (
                state.get("value") if state.get("value") is not None else state.get("text")
            )
        verified = actual is not None and _values_match(actual, value)
        if actual is not None and not verified:
            # The write was dispatched and the value reads otherwise: a typed
            # ``unknown``, never ``applied`` on the receipt of the
            # dispatched write and never a clean miss.
            raise InputError(
                f"set_value verification failed for {sel}: "
                f"expected {value!r}, got {actual!r}",
                outcome="unknown",
            )
        out: Dict[str, Any] = {
            "selector": sel,
            "method": method,
            "value": value,
            "actual": actual,
            "verified": verified,
        }
        if actual is None:
            out["note"] = "read-back unavailable"
        return out

    def _act_invoke_menu_item(self, action: Dict, backend) -> Dict:
        path = action.get("path")
        if path is None:
            path = [str(action.get("value", ""))]
        result = backend.invoke_menu_item([str(segment) for segment in path])
        detail = result if isinstance(result, dict) else {"method": result}
        return {"path": [str(segment) for segment in path], **detail}

    def _act_drag(self, action: Dict, backend) -> Dict:
        """Drag from a coordinate/region/visual/control to `to` or `offset`."""
        sel = extract_selector(action)
        sel = self._resolve_pointer_target(action, sel, backend)
        detail: Dict[str, Any] = {"selector": sel}
        move_delay = float(action.get("move_delay", 0.0))

        resolved = self._resolve_click_coords(action, backend, sel, detail)
        if resolved is not None:
            x1, y1, source = resolved
        else:
            tree_keys = {
                "automation_id", "name", "text", "title", "title_re",
                "role", "control_type", "class_name", "best_match",
                "index", "depth", "bbox", "uia_identity",
                "atspi_root_index", "atspi_index_path",
                "text_discriminator",
            }
            semantic_sel = {
                k: v for k, v in sel.items() if k in tree_keys and v is not None
            }
            if not semantic_sel:
                raise InputError(
                    "drag carries no source addressing: provide a retained "
                    "target id, coords, region, a visual template, or a "
                    "control selector (automation_id/name/role/...)",
                    outcome="not_applied",
                )
            coords = backend.control_coords(**semantic_sel)
            # control_coords is screen-absolute; no window-origin offset.
            x1, y1 = coords["x"], coords["y"]
            source = "control_bbox"
        detail["source"] = source

        relative = action.get("relative", True)
        _to_screen = self._click_to_screen(backend, relative)
        if "to" in action:
            tx, ty = _parse_coords(action["to"])
            x2, y2 = _to_screen(tx, ty)
        else:
            offset = action.get("offset") or {}
            x2 = x1 + int(offset.get("x", 0))
            y2 = y1 + int(offset.get("y", 0))
        detail["from"] = {"x": x1, "y": y1}
        detail["to"] = {"x": x2, "y": y2}
        detail["method"] = backend.drag(x1, y1, x2, y2, move_delay=move_delay)
        return detail

    def _act_resize(self, action: Dict, backend) -> Dict:
        width = int(action["width"])
        height = int(action["height"])
        method = backend.resize_window(width, height)
        return {"method": method, "width": width, "height": height}

    def _act_list_windows(self, action: Dict, backend) -> Dict:
        windows = backend.list_windows()
        return {"method": "window_inventory", "windows": windows, "count": len(windows)}

    def _act_switch_window(self, action: Dict, backend) -> Dict:
        result = backend.switch_window(
            window_id=action.get("window_id"),
            title=action.get("title"),
            title_re=action.get("title_re"),
            index=int(action.get("index", 0)),
        )
        info = backend.get_window_info()
        return {"method": result, "window": info, "verified": bool(info)}

    def _act_wait_window(self, action: Dict, backend) -> Dict:
        present = bool(action.get("present", True))
        timeout = float(action.get("timeout", 10.0))
        poll = float(action.get("poll_interval", 0.25))
        deadline = time.monotonic() + timeout
        last_windows = []
        while time.monotonic() < deadline:
            last_windows = backend.list_windows()
            matches = self._matching_windows(last_windows, action)
            if bool(matches) == present:
                return {
                    "method": "window_wait",
                    "present": present,
                    "matches": matches,
                    "windows": last_windows,
                }
            time.sleep(poll)
        raise RuntimeError(
            f"wait_window timed out after {timeout}s: present={present}, "
            f"windows={last_windows}"
        )

    def _act_dismiss_dialog(self, action: Dict, backend) -> Dict:
        if any(action.get(key) is not None for key in ("window_id", "title", "title_re")):
            # The switch (or adoption) that gets to the dialog is PREPARATION:
            # the requested mutation is the dismissal that follows. It stays
            # recorded as an applied auxiliary effect - the visit really
            # happened - while a close the backend proved it never sent still
            # reads `not_applied` for the request rather than `unknown`.
            with auxiliary_scope():
                backend.switch_window(
                    window_id=action.get("window_id"),
                    title=action.get("title"),
                    title_re=action.get("title_re"),
                    index=int(action.get("index", 0)),
                )
        if action.get("close", False):
            backend.close_window()
            method = "close_window"
        else:
            method = backend.press_key(key=str(action.get("key") or "Escape"))
        return {"method": method, "window": backend.get_window_info()}

    def _act_dismiss(self, action: Dict, backend) -> Dict:
        """Vocabulary alias for :meth:`_act_dismiss_dialog`."""
        return self._act_dismiss_dialog(action, backend)

    def _act_scroll_into_view(self, action: Dict, backend) -> Dict:
        """Ask the accessibility backend to reveal a semantic control."""
        sel = self._semantic_selector(action)
        reveal = getattr(backend, "scroll_into_view", None)
        if not callable(reveal):
            raise RuntimeError("backend does not support scroll_into_view")
        method = reveal(**sel)
        return {"selector": sel, "method": method}

    def _act_press_key(self, action: Dict, backend) -> Dict:
        key = action.get("key", "")
        repeat = action.get("repeat", 1)
        if repeat == 1:
            return {"method": backend.press_key(key=key), "key": key}
        method = backend.press_key(key=key, repeat=repeat)
        return {"method": method, "key": key, "repeat": repeat}

    def _set_expanded(self, action: Dict, backend, expanded: bool) -> Dict:
        # The same contract as a toggle that names its state:
        # verified only by the requested state read back, polled through the
        # toolkit's propagation; a state that cannot be read afterwards, or
        # reads otherwise, is a typed ``unknown`` - never ``applied`` on the
        # receipt of an answered action or a dispatched click.
        sel = self._semantic_selector(action)
        reading = self._control_state(backend, sel)
        prior = self._expanded_state(reading)
        if expanded is False and prior is False and self._atspi_reading(reading):
            # Already collapsed by the AT-SPI reading's own evidence
            # (EXPANDABLE without EXPANDED) - a state the AT-SPI backend cannot
            # see for itself, so its own no-op would miss it and dispatch an
            # action that can only expand the control. Nothing is sent.
            return {"selector": sel, "method": "noop:already_set", "before": prior, "expanded": prior,
                    "verified": True}
        result = backend.set_expanded(expanded=expanded, **sel)
        detail = result if isinstance(result, dict) else {"method": result}
        noop = str(detail.get("method") or "").startswith("noop:")
        before = detail["before"] if isinstance(detail.get("before"), bool) else prior
        if not noop and before is not None and before == expanded:
            # Already in the requested state, and the backend - which could
            # not read that state - dispatched anyway: that can only have
            # moved the control away from it.
            raise InputError(
                f"expansion verification failed for {sel}: the control already read expanded={expanded} "
                "before the call, but it was dispatched anyway (the backend could not read that state), so it "
                f"may have moved the control away from expanded={expanded}; whether the call had any other "
                "effect is unknown. Re-observe before acting.",
                outcome="unknown",
            )
        deadline = time.monotonic() + 1.0
        while True:
            actual = self._expanded_state(self._control_state(backend, sel))
            if actual == expanded:
                break
            if time.monotonic() >= deadline:
                if actual is None and noop:
                    # Nothing was sent: the backend's own reading said the
                    # requested state already held.
                    actual = before
                    break
                if actual is None:
                    raise InputError(
                        f"expansion verification failed for {sel}: the control's expanded state could not be "
                        f"read after the call, so whether it reached expanded={expanded} is unknown; whether "
                        "the call had any other effect is unknown too. Re-observe before acting.",
                        outcome="unknown",
                    )
                raise InputError(
                    f"expansion verification failed for {sel}: "
                    f"expected {expanded}, got {actual}",
                    outcome="unknown",
                )
            time.sleep(0.1)
        return {
            "selector": sel,
            **detail,
            "expanded": actual,
            "verified": True,
        }

    def _act_scroll(self, action: Dict, backend) -> Dict:
        # A session query reaches here as an exact target id: it resolves to
        # its control's selector, as every semantic action's does. Handed to a
        # backend raw, it went to a `click_target` no backend has, and the
        # scroll failed ("'LinuxBackend' object has no attribute
        # 'click_target'"). Without a target the wheel turns where the
        # selector or the pointer is.
        sel = (
            self._semantic_selector(action)
            if action.get("target")
            else extract_selector(action)
        )
        scroll_route = pixel_route_for_action({**action, **sel})
        if scroll_route is not None:
            self._require_unbound_visual(backend, scroll_route)
        direction = action.get("direction", "down")
        amount = int(action.get("amount", 3))
        if sel.get("coords") is not None:
            # Backend coords are screen-absolute; script coords default to
            # window-relative, so add the window origin like clicks do.
            to_screen = self._click_to_screen(backend, action.get("relative", True))
            x, y = _parse_coords(sel["coords"])
            sel["coords"] = list(to_screen(x, y))
        method = backend.scroll(
            direction=direction,
            amount=amount,
            **sel,
        )
        return {
            "selector": sel,
            "method": method,
            "direction": direction,
            "amount": amount,
        }

    def _act_select_combo(self, action: Dict, backend) -> Dict:
        # Session query acts are materialized as exact target IDs. Resolve that
        # target through candidates.json just like the other semantic actions;
        # passing the raw ``target`` field to a backend makes it fall back to an
        # arbitrary combo when several are visible.
        sel = self._semantic_selector(action)
        value = action.get("value", "")
        result = backend.select_combo(value=value, **sel)
        # A backend may report what it read back (the Windows combo:
        # ``{"method", "selected", "confirmed"}``) or a bare method string.
        detail = result if isinstance(result, dict) else {"method": result}
        return {"selector": sel, **detail, "value": value}

    def _act_click_tab(self, action: Dict, backend) -> Dict:
        sel = extract_selector(action)
        value = action.get("value", "")
        method = backend.click_tab(value=value, **sel)
        return {"selector": sel, "method": method, "value": value}

    def _act_wait(self, action: Dict, backend) -> Dict:
        seconds = action.get("seconds", 1.0)
        time.sleep(seconds)
        return {"seconds": seconds}

    def _act_screenshot(self, action: Dict, backend) -> Dict:
        output = action.get("output", "screenshot.png")
        annotate = action.get("annotate", False)

        frame = backend.screenshot_region()
        if annotate:
            self._annotate_frame(frame, label_prefix=str(len(self._recent_actions)))

        try:
            import cv2
            out_path = Path(output).expanduser()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            if not cv2.imwrite(str(out_path), frame):
                raise RuntimeError("cv2.imwrite returned false")
        except Exception as exc:
            raise RuntimeError(f"Failed to write screenshot: {exc}") from exc

        result: Dict[str, Any] = {"output": str(output)}
        if annotate:
            result["annotated"] = True
        self._last_screenshot_path = str(out_path)
        return result

    def _act_close_window(self, action: Dict, backend) -> Dict:
        backend.close_window()
        return {}

    def _act_close_app(self, action: Dict, backend) -> Dict:
        backend.close_app()
        return {}

    def _act_maximize(self, action: Dict, backend) -> Dict:
        backend.maximize()
        return {}

    def _act_diagnostics(self, action: Dict, backend) -> Dict:
        """Dump full diagnostics: UI tree + screenshot + summary.

        Writes to the output directory:
          ui_tree.json   - full discover output (re-dumped at this point)
          screenshot.png - current screen state
          summary.json   - control counts by role
        """
        import json as _json
        from pathlib import Path
        from datetime import datetime, timezone

        def _utc_now() -> str:
            return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        output = action.get("output", "diagnostics/")
        out_dir = Path(output).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        result: Dict[str, Any] = {"output": str(out_dir), "files": []}

        # 1. Re-dump UI tree at this moment
        try:
            tree = backend.snapshot_tree()
            tree_path = out_dir / "ui_tree.json"
            tree_path.write_text(
                _json.dumps(tree, indent=2, ensure_ascii=False, default=str),
                encoding="utf-8",
            )
            result["files"].append("ui_tree.json")
            result["control_count"] = len(tree) if isinstance(tree, list) else 0
        except Exception as exc:
            result["tree_error"] = str(exc)

        # 2. Screenshot
        try:
            frame = backend.screenshot_region()
            if frame is not None:
                import cv2
                ss_path = out_dir / "screenshot.png"
                cv2.imwrite(str(ss_path), frame)
                result["files"].append("screenshot.png")
        except Exception as exc:
            result["screenshot_error"] = str(exc)

        # 3. Summary — count controls by role from the tree
        try:
            tree = backend.snapshot_tree()
            if isinstance(tree, list):
                from collections import Counter
                roles = Counter(c.get("role", "unknown") for c in tree)
                summary = {
                    "timestamp": _utc_now(),
                    "total_controls": len(tree),
                    "by_role": dict(roles.most_common()),
                }
                sum_path = out_dir / "summary.json"
                sum_path.write_text(
                    _json.dumps(summary, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
                result["files"].append("summary.json")
                result["summary"] = summary
        except Exception as exc:
            result["summary_error"] = str(exc)

        return result

    def _act_discover(self, action: Dict, backend) -> Dict:
        # Inline discover during a script run
        from ..discover import discover_tree
        output = action.get("output", "ui.json")
        import json
        from pathlib import Path

        tree = discover_tree(pid=backend._pid) if backend._pid else {}
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(tree, indent=2, ensure_ascii=False), encoding="utf-8")
        return {"output": output, "controls": len(tree.get("controls", []))}

    def _act_visual_probe(self, action: Dict, backend) -> Dict:
        """Capture visual state: screenshot, window info, cursor, recent actions, template search."""
        import json as _json
        from datetime import datetime, timezone
        from pathlib import Path

        def _utc_now() -> str:
            return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        output = action.get("output", "probe/")
        visuals = action.get("visuals", [])
        annotate = action.get("annotate", True)
        out_dir = Path(output).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        result: Dict[str, Any] = {"output": str(out_dir), "files": []}

        # 1. Window / cursor info
        try:
            info = backend.get_window_info()
            result["window"] = info
        except Exception as exc:
            result["window_error"] = str(exc)
            result["window"] = {}

        try:
            from ..record.overlay import get_cursor_pos
            result["cursor"] = {"x": get_cursor_pos()[0], "y": get_cursor_pos()[1]}
        except Exception as exc:
            result["cursor_error"] = str(exc)

        # 2. Screenshot
        frame = None
        try:
            frame = backend.screenshot_region()
            import cv2
            ss_path = out_dir / "screenshot.png"
            cv2.imwrite(str(ss_path), frame)
            result["files"].append("screenshot.png")
            result["screenshot_size"] = {"width": frame.shape[1], "height": frame.shape[0]}
        except Exception as exc:
            result["screenshot_error"] = str(exc)

        # 3. Visual searches
        visual_results = []
        if visuals and frame is not None:
            from ..vision import find_visual_in
            for tpl in visuals:
                try:
                    match = find_visual_in(tpl, frame, confidence=action.get("confidence", 0.8))
                    visual_results.append({"template": tpl, "match": match})
                except Exception as exc:
                    visual_results.append({"template": tpl, "error": str(exc)})
        result["visual_search"] = visual_results

        # 4. Annotated screenshot
        if annotate and frame is not None:
            try:
                annotated = frame.copy()
                self._annotate_frame(
                    annotated,
                    extra_matches=[v["match"] for v in visual_results if v.get("match")],
                    label_prefix="probe",
                )
                ann_path = out_dir / "screenshot_annotated.png"
                import cv2
                cv2.imwrite(str(ann_path), annotated)
                result["files"].append("screenshot_annotated.png")
            except Exception as exc:
                result["annotation_error"] = str(exc)

        # 5. Recent action history
        result["recent_actions"] = [
            {
                "type": a.get("type"),
                "method": a.get("method"),
                "center_x": a.get("center_x"),
                "center_y": a.get("center_y"),
                "selector": a.get("selector"),
            }
            for a in self._recent_actions[-10:]
        ]

        result["timestamp"] = _utc_now()

        # 6. Write probe.json
        try:
            probe_path = out_dir / "probe.json"
            probe_path.write_text(
                _json.dumps(result, indent=2, ensure_ascii=False, default=str),
                encoding="utf-8",
            )
            result["files"].append("probe.json")
        except Exception as exc:
            result["probe_json_error"] = str(exc)

        return result

    def _act_assert_text(self, action: Dict, backend) -> Dict:
        text = action.get("text") or action.get("ocr_text")
        confidence = action.get("ocr_confidence", 0.5)
        region = action.get("region")
        timeout = action.get("timeout", 5.0)
        poll = action.get("poll_interval", 0.3)
        case_sensitive = bool(action.get("case_sensitive", False))

        from ..vision.ocr import find_text

        deadline = time.monotonic() + timeout
        last_error = None
        while time.monotonic() < deadline:
            try:
                frame = backend.screenshot_region()
                match = find_text(
                    text,
                    screenshot=frame,
                    confidence=confidence,
                    region=region,
                    case_sensitive=case_sensitive,
                )
                if match:
                    return {
                        "text": text,
                        "method": f"ocr:{match['confidence']:.2f}",
                        "match": match,
                    }
            except Exception as exc:
                last_error = str(exc)
            time.sleep(poll)

        raise RuntimeError(
            f"assert_text failed: {text!r} not found within {timeout}s"
            + (f" ({last_error})" if last_error else "")
        )

    def _act_assert_not_text(self, action: Dict, backend) -> Dict:
        text = action.get("text") or action.get("ocr_text")
        confidence = action.get("ocr_confidence", 0.5)
        region = action.get("region")
        timeout = action.get("timeout", 5.0)
        poll = action.get("poll_interval", 0.3)
        case_sensitive = bool(action.get("case_sensitive", False))

        from ..vision.ocr import find_text

        deadline = time.monotonic() + timeout
        last_error = None
        while time.monotonic() < deadline:
            try:
                frame = backend.screenshot_region()
                match = find_text(
                    text,
                    screenshot=frame,
                    confidence=confidence,
                    region=region,
                    case_sensitive=case_sensitive,
                )
                if not match:
                    return {
                        "text": text,
                        "method": "ocr:absent",
                        "region": region,
                    }
            except Exception as exc:
                last_error = str(exc)
            time.sleep(poll)

        raise RuntimeError(
            f"assert_not_text failed: {text!r} still found within {timeout}s"
            + (f" ({last_error})" if last_error else "")
        )

    def _act_assert_visual(self, action: Dict, backend) -> Dict:
        visual = action.get("visual")
        confidence = action.get("confidence", 0.8)
        region = action.get("region")
        multiscale = action.get("multiscale", False)
        timeout = action.get("timeout", 5.0)
        poll = action.get("poll_interval", 0.3)

        from ..vision import find_visual

        deadline = time.monotonic() + timeout
        last_error = None
        while time.monotonic() < deadline:
            try:
                frame = backend.screenshot_region()
                match = find_visual(
                    visual,
                    confidence=confidence,
                    region=region,
                    screenshot=frame,
                    multiscale=multiscale,
                )
                if match:
                    return {
                        "visual": visual,
                        "method": f"visual:{match['confidence']:.2f}",
                        "match": match,
                    }
            except Exception as exc:
                last_error = str(exc)
            time.sleep(poll)

        raise RuntimeError(
            f"assert_visual failed: {visual!r} not found within {timeout}s"
            + (f" ({last_error})" if last_error else "")
        )

    def _act_assert_screenshot_changed(self, action: Dict, backend) -> Dict:
        threshold = action.get("threshold", 0.01)
        timeout = action.get("timeout", 2.0)
        poll = action.get("poll_interval", 0.3)
        bbox = action.get("bbox") or action.get("region")

        baseline = None
        baseline_source = "current"
        if action.get("baseline"):
            try:
                import cv2

                baseline_path = Path(action["baseline"]).expanduser()
                baseline = cv2.imread(str(baseline_path))
                if baseline is None:
                    raise RuntimeError(f"baseline image not found or unreadable: {baseline_path}")
                baseline_source = f"baseline:{baseline_path}"
            except Exception as exc:
                raise RuntimeError(f"could not read baseline image: {exc}") from exc
        elif self._last_screenshot_path:
            try:
                import cv2

                baseline_path = Path(self._last_screenshot_path).expanduser()
                baseline = cv2.imread(str(baseline_path))
                if baseline is None:
                    raise RuntimeError(f"last screenshot not found or unreadable: {baseline_path}")
                baseline_source = f"last_screenshot:{baseline_path}"
            except Exception as exc:
                raise RuntimeError(f"could not read last screenshot image: {exc}") from exc
        else:
            baseline = backend.screenshot_region(bbox=bbox)
            baseline_source = "current"

        from .waits import _image_diff

        deadline = time.monotonic() + timeout
        last_diff = 0.0
        while time.monotonic() < deadline:
            current = backend.screenshot_region(bbox=bbox)
            last_diff = _image_diff(baseline, current)
            if last_diff >= threshold:
                return {
                    "method": "screenshot_diff",
                    "diff_fraction": last_diff,
                    "threshold": threshold,
                    "baseline_source": baseline_source,
                }
            time.sleep(poll)

        raise RuntimeError(
            f"assert_screenshot_changed failed: diff {last_diff:.4f} "
            f"below threshold {threshold}"
        )

    def _track_action(self, action_type: str, detail: Dict[str, Any]) -> None:
        """Store a summary of the just-executed action for screenshot annotation."""
        entry = {
            "type": action_type,
            "method": detail.get("method"),
            "center_x": detail.get("center_x"),
            "center_y": detail.get("center_y"),
            "bbox": detail.get("match") if isinstance(detail.get("match"), dict) else None,
            "selector": detail.get("selector"),
            "text": detail.get("text") or detail.get("text_value"),
        }
        self._recent_actions.append(entry)
        # Keep a short rolling history; 20 is enough for context without bloat.
        if len(self._recent_actions) > 20:
            self._recent_actions.pop(0)

    def _semantic_selector(
        self,
        action: Dict[str, Any],
        *,
        text_is_value: bool = False,
    ) -> Dict[str, Any]:
        """Resolve a semantic action's target ID into a backend selector."""
        from .schema import SELECTOR_FIELDS

        selector: Dict[str, Any] = {}
        target_id = action.get("target")
        if target_id:
            target = self._resolve_retained_target(target_id, action)
            target_selector = target.get("selector")
            if isinstance(target_selector, dict):
                selector.update(target_selector)
            suggested = target.get("suggested_action")
            if isinstance(suggested, dict):
                selector.update({
                    key: value
                    for key, value in suggested.items()
                    if key in SELECTOR_FIELDS and key != "target"
                })

        selector.update({
            key: value
            for key, value in action.items()
            if key in SELECTOR_FIELDS and key != "target" and value is not None
        })
        if text_is_value:
            selector.pop("text", None)
        if not selector:
            # Stays a ValueError, because callers such as select_row catch it
            # to produce richer scene diagnostics - but it carries its
            # outcome. Selector resolution runs inside the handler and
            # before any dispatch, so `handler_started` is already true and
            # `_classify_failure_outcome` fell through to "unknown". That
            # published `terminal: true` over an untouched desktop; the
            # harness's task-stop gate latched on it and every later input
            # call - `recover` and `close` included - refused
            # `task_stopped`, costing a passing provider its whole run
            # (revision 42 -> 42, zero causal events, zero effects).
            # Generic advice is correct but incomplete for text entry: the
            # documented route is not "add a target to this `act`", it is a
            # different call. `type` focuses through AT-SPI EditableText,
            # verifies the readback, and presses `submit` in the same call -
            # which is why type-then-click is never two calls. An agent that
            # reached `act`/`enter_text` has already chosen the wrong tool,
            # so naming the field it is missing would send it one step
            # deeper.
            raise _mark_outcome(
                ValueError(
                    "semantic action requires a target ID or control "
                    "selector: pass `target` with a node id from a prior "
                    "observation, or `name`/`role` to select the control"
                    + (
                        # Both slots, deliberately. A live proof of an
                        # earlier version of this hint - which named only
                        # `query` - found that the `find` match for the
                        # editor exposed neither a name nor a role, so the
                        # one route it advertised was the one that scene
                        # could not fill; the handle was the way through.
                        "; for text entry prefer the `type` call: address it "
                        "with `query` {\"name\": ..., \"role\": ...} or the "
                        "`handle` from a prior `find`, and it verifies the "
                        "text landed and presses `submit` in the same call"
                        if action.get("type") in _TEXT_ENTRY_ACTION_TYPES
                        else ""
                    )
                ),
                "not_applied",
            )
        return selector

    @staticmethod
    def _control_state(backend: Any, selector: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        getter = getattr(backend, "get_control_state", None)
        if getter is None:
            return None
        try:
            state = getter(**selector)
            return state if isinstance(state, dict) else None
        except Exception:
            return None

    @staticmethod
    def _readable_text(state: Optional[Dict[str, Any]]) -> Dict[str, str]:
        """The text a control state publishes, by the field that carries it."""
        if not isinstance(state, dict):
            return {}
        return {key: str(state[key]) for key in ("value", "text") if state.get(key) is not None}

    def _verify_entered_text(
        self,
        backend: Any,
        selector: Dict[str, Any],
        expected: str,
        *,
        replace: bool,
        verify: Any,
        verify_text: Optional[str],
        timeout: float,
        readback_state: Optional[Dict[str, Any]] = None,
        preimage: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Prove the entered text from the control's own readback.

        A replacement must read back as exactly ``expected``. An append must
        read back as the value before it followed by ``expected``, field by
        field against ``preimage``; with no readable preimage, as a value
        that ends with ``expected``. The text appearing somewhere else in
        the value proves nothing about an append.
        """
        if verify is False or str(verify).lower() in {"false", "none", "off"}:
            return {"verified": False, "verification": "disabled"}

        deadline = time.monotonic() + max(0.1, timeout)
        last_readable = None
        last_wanted = expected
        last_state: Optional[Dict[str, Any]] = None
        while time.monotonic() < deadline:
            # A native writer's retained accessible remains the identity after
            # the write. Searching its old name can fail or find a different peer.
            state = readback_state if readback_state is not None else self._control_state(backend, selector)
            if state is not None:
                last_state = state
                # Some controls expose a stale or placeholder Value iface
                # alongside the real content in Text (and vice versa). An
                # empty replacement is proved only when every readable field
                # is empty; this prevents one empty placeholder from masking
                # another non-empty field.
                fields = self._readable_text(state)
                readable_fields = list(fields.values())
                if (
                    replace
                    and expected == ""
                    and readable_fields
                    and all(readable == "" for readable in readable_fields)
                ):
                    return {
                        "verified": True,
                        "verification": "control_value",
                        "readback": "",
                    }
                candidates = {key: readable for key, readable in fields.items() if readable != ""}
                if candidates:
                    last_key, last_readable = next(iter(candidates.items()))
                    if not replace and preimage and last_key in preimage:
                        last_wanted = preimage[last_key] + expected
                    for key, readable in candidates.items():
                        if replace:
                            matched = readable == expected
                        elif preimage:
                            matched = key in preimage and readable == preimage[key] + expected
                        else:
                            matched = readable.endswith(expected)
                        if matched:
                            return {
                                "verified": True,
                                "verification": "control_value",
                                "readback": readable,
                            }
            if readback_state is not None:
                break
            time.sleep(0.1)

        if last_readable is not None:
            raise RuntimeError(
                f"enter_text verification failed: expected {last_wanted!r}, "
                f"read back {last_readable!r}"
            )

        needles: List[str] = []
        needle_lines = [
            line for line in str(verify_text or expected).splitlines() if line.strip()
        ]
        if needle_lines:
            if verify_text or len(needle_lines) == 1:
                needles.append(needle_lines[0][:80])
            else:
                # Multi-line entry scrolls the field to the end, so only the
                # last line is visible — and it may itself wrap, so also try
                # progressively shorter trailing fragments.
                needles.append(needle_lines[-1][:80])
                tail = str(expected).rstrip()[-40:]
                if tail and tail not in needles:
                    needles.append(tail)
                words = needle_lines[-1].split()
                if len(words) >= 3:
                    short = " ".join(words[-3:])
                    if short not in needles:
                        needles.append(short)
        if needles:
            try:
                from ..vision.ocr import find_text

                verification_bbox = self._verification_bbox(selector, last_state)
                if not verification_bbox:
                    raise RuntimeError(
                        "target exposes no bbox for target-local OCR verification"
                    )
                frame = backend.screenshot_region(bbox=verification_bbox)
                for needle in needles:
                    match = find_text(needle, screenshot=frame, confidence=0.45)
                    if match is not None:
                        return {
                            "verified": True,
                            "verification": "ocr",
                            "verify_text": needle,
                            "verify_confidence": match.get("confidence"),
                            "verification_bbox": verification_bbox,
                        }
            except Exception:
                pass
        raise RuntimeError(
            "enter_text verification failed: the backend exposed no readable "
            f"value and target-local OCR could not find {needles!r}"
        )

    @staticmethod
    def _verification_bbox(
        selector: Dict[str, Any], state: Optional[Dict[str, Any]]
    ) -> Optional[Dict[str, Any]]:
        """Return a screen-space target box suitable for scoped OCR."""
        for candidate in (
            (state or {}).get("bbox"),
            selector.get("bbox"),
        ):
            if not isinstance(candidate, dict):
                continue
            if candidate.get("width") and candidate.get("height"):
                return {
                    "left": int(candidate.get("left", 0)),
                    "top": int(candidate.get("top", 0)),
                    "width": int(candidate["width"]),
                    "height": int(candidate["height"]),
                }
        return None

    @staticmethod
    def _toggle_state(state: Optional[Dict[str, Any]]) -> Optional[bool]:
        """A two-state control's state from a ``get_control_state`` reading:
        the first definite ``checked``/``selected``/``pressed``/``expanded``,
        else ``False`` where the reading itself shows a two-state control with
        its positive state absent, else ``None`` (unreadable).

        The AT-SPI backend reports only positive states (an unchecked box has
        no CHECKED, an unpressed toggle button no PRESSED, a collapsed GTK4
        expander no EXPANDED), and also carries the control's ``role`` and
        ``states``. A control that declares ``checkable`` or ``expandable``,
        or whose role is a two-state role, and lacks the positive state reads
        off, so an uncheck can be verified instead of reported
        unverifiable. A reading that carries no such evidence (a Windows
        control without TogglePattern, a push button) stays ``None``."""
        if state is None:
            return None
        for key in ("checked", "selected", "pressed", "expanded"):
            if state.get(key) is not None:
                return bool(state[key])
        states = state.get("states") or ()
        if "checkable" in states or "expandable" in states:
            return False
        if str(state.get("role") or "") in _TWO_STATE_ROLES:
            return False
        return None

    @staticmethod
    def _expanded_state(state: Optional[Dict[str, Any]]) -> Optional[bool]:
        """An expandable control's state from a ``get_control_state`` reading:
        ``expanded`` when definite, else ``False`` where the AT-SPI reading
        declares the control ``expandable`` without EXPANDED (a collapsed GTK4
        expander exposes no COLLAPSED), else ``None`` (unreadable)."""
        if state is None:
            return None
        if state.get("expanded") is not None:
            return bool(state["expanded"])
        if "expandable" in (state.get("states") or ()):
            return False
        return None

    @staticmethod
    def _atspi_reading(state: Optional[Dict[str, Any]]) -> bool:
        """Whether a ``get_control_state`` reading is the AT-SPI backend's - it
        carries the control's raw ``states`` beside the positive ones, which
        is what lets an absent positive state read off. The Windows backend's
        reading carries none, and its own no-op reads definite states."""
        return isinstance(state, dict) and state.get("states") is not None

    @staticmethod
    def _matching_windows(
        windows: List[Dict[str, Any]], action: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        matches = []
        for window in windows:
            if action.get("window_id") is not None:
                if str(window.get("window_id")) != str(action["window_id"]):
                    continue
            if action.get("title") is not None:
                if str(window.get("title") or "") != str(action["title"]):
                    continue
            if action.get("title_re") is not None:
                if not re.search(str(action["title_re"]), str(window.get("title") or "")):
                    continue
            matches.append(window)
        return matches

    def _visual_grid_context(
        self,
        action: Dict[str, Any],
        backend: Any,
        selector: Dict[str, Any],
        backend_error: Exception,
    ) -> Dict[str, Any]:
        """Capture a fused scene and locate grid rows for visual fallbacks.

        Shared by the select_row/select_cell visual paths. Returns the
        matched rows plus everything needed to turn a scene bbox into a
        screen coordinate; raises RuntimeError chained to ``backend_error``.
        """
        try:
            frame = backend.screenshot_region()
            capture_result = getattr(backend, "_last_capture_result", None)
            frame_origin = (
                getattr(capture_result, "frame_origin", None)
                if capture_result is not None
                else None
            )
            snapshotter = getattr(backend, "snapshot_scene_tree", None)
            if snapshotter is None:
                snapshotter = backend.snapshot_tree
            snapshot = snapshotter()
            window = backend.get_window_info() or {}
            from ..vision.ocr import list_text
            from ..scene import build_scene_graph

            ocr_lines = list_text(frame, min_confidence=0.45)
            scene = build_scene_graph(
                snapshot,
                ocr_lines,
                screenshot_size={"width": int(frame.shape[1]), "height": int(frame.shape[0])},
                frame_origin=frame_origin,
                window=window,
            )
        except Exception as exc:
            raise RuntimeError(
                f"{backend_error}; visual row fallback could not capture scene: {exc}"
            ) from backend_error

        grid = next(
            (
                node for node in scene.get("nodes", {}).values()
                if self._scene_node_matches(node, selector)
            ),
            None,
        )
        # Some toolkits (Avalonia over AT-SPI) surface neither the
        # AutomationId nor a matching accessible name for the grid. When
        # exactly one grid-like node is visible, it is unambiguous which
        # grid the action means — use it.
        grid_candidates = [
            node
            for node in scene.get("nodes", {}).values()
            if str(node.get("role") or "").casefold() in _GRID_SCENE_ROLES
            and node.get("bbox")
        ]
        if grid is None and len(grid_candidates) == 1:
            grid = grid_candidates[0]
        if grid is None or not grid.get("bbox"):
            if not grid_candidates:
                raise RuntimeError(
                    f"{backend_error}; no data grid is visible in the scene "
                    f"— it may be empty, collapsed, offscreen, not yet rendered, "
                    f"or missing from a truncated accessibility tree; observe "
                    f"the current view and confirm that the grid and its rows "
                    f"are present before selecting a row"
                ) from backend_error
            raise RuntimeError(
                f"{backend_error}; visual row fallback could not identify the "
                f"grid ({len(grid_candidates)} grid-like nodes seen; pass an "
                f"explicit grid name/automation_id to disambiguate)"
            ) from backend_error

        grid_box = grid["bbox"]
        rows = []
        for node in scene.get("nodes", {}).values():
            bbox = node.get("bbox")
            name = str(node.get("name") or "").casefold()
            role = str(node.get("role") or "").casefold()
            if not bbox or not self._bbox_inside(bbox, grid_box):
                continue
            is_row = role in {"table row", "data item"} or (
                role == "table cell" and "datagridrow" in name
            )
            if is_row:
                rows.append(node)
        rows.sort(key=lambda node: (node["bbox"]["top"], node["bbox"]["left"]))

        if not rows:
            grid_label = str(grid.get("name") or grid.get("id") or "the grid")
            raise RuntimeError(
                f"{backend_error}; visual row fallback found the grid "
                f"'{grid_label}' but it exposes no row nodes — its rows may be "
                f"empty, virtualized, offscreen, or unavailable through the "
                f"accessibility tree; observe or scroll the grid and confirm "
                f"that row nodes are present before selecting a row"
            ) from backend_error

        first_row_top = rows[0]["bbox"]["top"] if rows else grid_box["bottom"]
        headers = [
            line
            for line in ocr_lines
            if str(line.get("text") or "").strip()
            and self._point_inside(
                float(line.get("center_x", 0)),
                float(line.get("center_y", 0)),
                grid_box,
            )
            and float(line.get("center_y", 0)) < float(first_row_top)
        ]
        headers.sort(key=lambda line: float(line.get("center_x", 0)))

        constraints = []
        for column, value in (action.get("where") or {}).items():
            needle = str(column).casefold()
            matches_header = [
                header for header in headers
                if needle == str(header.get("text") or "").casefold()
                or needle in str(header.get("text") or "").casefold()
            ]
            if not matches_header:
                raise RuntimeError(
                    f"{backend_error}; visual row fallback found no column "
                    f"header matching where key {column!r} "
                    f"(headers: {[str(h.get('text')) for h in headers]})"
                ) from backend_error
            exact_headers = [
                header for header in matches_header
                if needle == str(header.get("text") or "").casefold()
            ]
            matches_header = exact_headers or matches_header
            if len(matches_header) > 1:
                raise RuntimeError(
                    f"{backend_error}; visual row fallback found ambiguous "
                    f"column headers for where key {column!r}: "
                    f"{[str(h.get('text')) for h in matches_header]}"
                ) from backend_error
            constraints.append(
                (str(column), headers.index(matches_header[0]), str(value).casefold())
            )

        expected = [value for _, _, value in constraints]
        row_needle = str(action.get("row_text") or "").casefold()
        if row_needle:
            expected.append(row_needle)
        matches = []
        for index, row in enumerate(rows):
            bbox = row["bbox"]
            row_lines = [
                line
                for line in ocr_lines
                if self._point_inside(
                    float(line.get("center_x", 0)),
                    float(line.get("center_y", 0)),
                    bbox,
                )
            ]
            line_text = [
                str(line.get("text") or "").strip() for line in row_lines
            ]
            text = " | ".join(value for value in line_text if value)
            if row_needle and row_needle not in text.casefold():
                continue
            if constraints and any(
                wanted not in " ".join(
                    str(line.get("text") or "").casefold()
                    for line in row_lines
                    if self._ocr_line_column(line, headers) == column_index
                )
                for _, column_index, wanted in constraints
            ):
                continue
            matches.append((index, row, text))
        row_index = action.get("row_index")
        if row_index is not None:
            matches = [item for item in matches if item[0] == int(row_index)]
        if not matches:
            raise RuntimeError(
                f"{backend_error}; visual row fallback found {len(rows)} rows but "
                f"none matched values {expected}"
            ) from backend_error
        if len(matches) > 1:
            raise RuntimeError(
                f"{backend_error}; visual row fallback is ambiguous: "
                f"{len(matches)} rows matched values {expected}; add "
                "row_index or more column constraints"
            ) from backend_error

        # Scene bboxes are relative to the (possibly calibrated) window origin
        # used by build_scene_graph, not the decorated WM geometry — adding the
        # latter back would misclick by the decoration offset.
        coordinate_window = scene.get("coordinate_window") or {}
        geometry = coordinate_window.get("geometry") or window.get("geometry") or {}
        click_origin = frame_origin or {
            "x": int(geometry.get("x", 0)),
            "y": int(geometry.get("y", 0)),
        }
        return {
            "matches": matches,
            "rows": rows,
            "expected": expected,
            "ocr_lines": ocr_lines,
            "scene": scene,
            "grid_box": grid_box,
            "geometry": geometry,
            "frame_origin": click_origin,
            "headers": headers,
        }

    @staticmethod
    def _ocr_line_column(
        line: Dict[str, Any], headers: List[Dict[str, Any]]
    ) -> int:
        """Nearest OCR header column for one row-local OCR fragment."""
        x = float(line.get("center_x", 0))
        return min(
            range(len(headers)),
            key=lambda index: abs(
                x - float(headers[index].get("center_x", 0))
            ),
        )

    @staticmethod
    def _grid_header_center_x(header: Dict[str, Any]) -> float:
        geometry = header["geometry"]
        bbox = geometry.get("bbox")
        if bbox:
            return float(bbox["left"]) + float(bbox["width"]) / 2
        return float(geometry.get("center_x", 0))

    @classmethod
    def _merge_grid_headers(
        cls,
        semantic_headers: List[Dict[str, Any]],
        ocr_headers: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Merge physical semantic columns with OCR labels by geometry.

        Semantic headers preserve unnamed icon columns, while OCR supplies
        names that accessibility may omit. Choosing one source wholesale
        makes mixed ``where`` + named ``column`` actions inconsistent. Each
        physical semantic header is therefore retained and enriched with OCR
        labels whose centers fall inside its horizontal band; OCR-only headers
        are inserted as additional physical columns.
        """
        entries = []
        for header in semantic_headers:
            label = str(header.get("name") or header.get("text") or "").strip()
            entries.append(
                {
                    "geometry": header,
                    "labels": [label] if label else [],
                    "source": "semantic",
                }
            )

        for header in ocr_headers:
            label = str(header.get("text") or "").strip()
            center = float(header.get("center_x", 0))
            containing = [
                entry
                for entry in entries
                if entry["source"] == "semantic"
                and entry["geometry"].get("bbox")
                and float(entry["geometry"]["bbox"]["left"]) - 4 <= center
                <= float(entry["geometry"]["bbox"]["right"]) + 4
            ]
            if containing:
                entry = min(
                    containing,
                    key=lambda item: abs(
                        cls._grid_header_center_x(item) - center
                    ),
                )
                if label and label not in entry["labels"]:
                    entry["labels"].append(label)
            else:
                entries.append(
                    {
                        "geometry": header,
                        "labels": [label] if label else [],
                        "source": "ocr",
                    }
                )

        entries.sort(key=cls._grid_header_center_x)
        return entries

    @staticmethod
    def _grid_header_label(entry: Dict[str, Any]) -> str:
        labels = [str(label) for label in entry.get("labels") or [] if label]
        generic = {"datagridcolumnheader", "columnheader", "header"}
        return next(
            (label for label in labels if label.casefold() not in generic),
            labels[0] if labels else "",
        )

    def _verify_visual_row_identity(
        self,
        action: Dict[str, Any],
        backend: Any,
        selector: Dict[str, Any],
        backend_error: Exception,
        expected_index: int,
    ) -> tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
        """Re-resolve a visual row after the click.

        A pre-click OCR match proves where the click should land, not that the
        same identity remained under that coordinate after the UI reacted.
        Requiring a fresh, unique match keeps visual verification useful
        without pretending that the toolkit exposed a selected state.
        """
        try:
            context = self._visual_grid_context(
                action, backend, selector, backend_error
            )
        except RuntimeError as exc:
            return False, None, str(exc)
        matches = context.get("matches") or []
        verified = len(matches) == 1 and int(matches[0][0]) == int(expected_index)
        if verified:
            return True, context, None
        return (
            False,
            context,
            "post-click visual row lookup did not reproduce the same unique row",
        )

    def _resolve_visual_cell_column(
        self,
        context: Dict[str, Any],
        action: Dict[str, Any],
        backend_error: Exception,
    ) -> tuple[List[Dict[str, Any]], int, Dict[str, Any]]:
        """Resolve one physical visual column from semantic and OCR headers."""
        rows = context["rows"]
        first_row_top = rows[0]["bbox"]["top"]
        semantic_headers = [
            node
            for node in (context["scene"].get("nodes") or {}).values()
            if str(node.get("role") or "").casefold() == "header item"
            and node.get("bbox")
            and self._bbox_inside(node["bbox"], context["grid_box"])
            and float(node["bbox"]["top"]) < float(first_row_top)
        ]
        semantic_headers.sort(
            key=lambda node: float(node["bbox"].get("left", 0))
        )
        ocr_headers = [
            line
            for line in context["ocr_lines"]
            if str(line.get("text") or "").strip()
            and self._point_inside(
                float(line.get("center_x", 0)),
                float(line.get("center_y", 0)),
                context["grid_box"],
            )
            and float(line.get("center_y", 0)) < float(first_row_top)
        ]
        ocr_headers.sort(key=lambda line: float(line.get("center_x", 0)))
        headers = self._merge_grid_headers(semantic_headers, ocr_headers)

        column = action.get("column")
        column_index = action.get("column_index")
        if column is not None:
            wanted = str(column).casefold()
            matching_headers = [
                entry
                for entry in headers
                if any(
                    wanted == str(label).casefold()
                    or wanted in str(label).casefold()
                    for label in entry.get("labels") or []
                )
            ]
            exact_headers = [
                entry
                for entry in matching_headers
                if any(
                    wanted == str(label).casefold()
                    for label in entry.get("labels") or []
                )
            ]
            matching_headers = exact_headers or matching_headers
            if not matching_headers:
                raise RuntimeError(
                    f"{backend_error}; visual cell fallback found no column "
                    f"header matching {column!r} "
                    "(headers: "
                    f"{[self._grid_header_label(item) for item in headers]})"
                ) from backend_error
            if len(matching_headers) > 1:
                raise RuntimeError(
                    f"{backend_error}; visual cell fallback found ambiguous "
                    f"column headers matching {column!r}: "
                    f"{[self._grid_header_label(item) for item in matching_headers]}"
                ) from backend_error
            header_entry = matching_headers[0]
            column_index = headers.index(header_entry)
        else:
            column_index = int(column_index)
            if not 0 <= column_index < len(headers):
                raise RuntimeError(
                    f"{backend_error}; visual cell fallback column index "
                    f"{column_index} out of range ({len(headers)} column headers)"
                ) from backend_error
            header_entry = headers[column_index]
        return headers, int(column_index), header_entry

    def _select_row_visually(
        self,
        action: Dict[str, Any],
        backend: Any,
        selector: Dict[str, Any],
        backend_error: Exception,
    ) -> Dict[str, Any]:
        """Fuse a fresh tree and OCR frame to select a visually readable row."""
        try:
            self._require_unbound_visual(backend, "scene_ocr_row")
        except AttachedVisualInputRefused as refused:
            self._active_visual_route = None
            if isinstance(backend_error, authority.AuthorityRefusedError):
                # The native attempt was itself refused. That refusal is the
                # answer; this route's own refusal must not replace it.
                raise backend_error from None
            # The accessibility route selected no row, and this one cannot
            # exist here. Why the first failed is the answer, with the call
            # that does reach such a control: this route's refusal alone read
            # as if select_row would work where pixels were allowed, and its
            # reason sat in the input receipt's detail.
            picks_a_row = bool(
                action.get("where") or action.get("row_text")
                or action.get("row_index") is not None
            )
            raise RouteUnavailableError(
                f"{backend_error}; its OCR fallback cannot deliver input to "
                f"{refused.surface}, so no row was selected and nothing was clicked",
                route=_ROW_LISTING_ROUTE if picks_a_row else _ROW_CLICK_ROUTE,
                code=ROW_NOT_SELECTED,
            ) from backend_error
        try:
            ctx = self._visual_grid_context(action, backend, selector, backend_error)
        except Exception as exc:
            # Both the native lookup and this read-only fallback failed before
            # input. Do not turn that certainty into an unknown mutation.
            if getattr(backend_error, "outcome", None) == "not_applied":
                _mark_outcome(exc, "not_applied")
            raise
        matches = ctx["matches"]
        index, row, text = matches[0]
        bbox = row["bbox"]
        origin = ctx["frame_origin"]
        x = int(bbox["left"] + min(bbox["width"] // 2, 250) + int(origin.get("x", 0)))
        y = int(bbox["top"] + bbox["height"] // 2 + int(origin.get("y", 0)))
        method = backend.click_at(x, y)
        identity_verified, _, verification_error = self._verify_visual_row_identity(
            action, backend, selector, backend_error, index
        )
        result = {
            "method": f"scene_ocr_row:{method}",
            "row_index": index,
            "row_text": text,
            "row_bbox": bbox,
            "matched_values": ctx["expected"],
            "match_count": len(matches),
            "backend_error": str(backend_error),
            "selected": None,
            "row_identity_verified": identity_verified,
        }
        if verification_error:
            result["verification_error"] = verification_error
        return result

    def _select_cell_visually(
        self,
        action: Dict[str, Any],
        backend: Any,
        selector: Dict[str, Any],
        backend_error: Exception,
    ) -> Dict[str, Any]:
        """Visual select_cell: row via the shared scene fallback, cell via
        the column header's OCR position intersected with the row band."""
        self._require_unbound_visual(backend, "scene_ocr_cell")
        try:
            ctx = self._visual_grid_context(action, backend, selector, backend_error)
        except Exception as exc:
            if getattr(backend_error, "outcome", None) == "not_applied":
                _mark_outcome(exc, "not_applied")
            raise
        matches = ctx["matches"]
        index, row, text = matches[0]
        bbox = row["bbox"]
        origin = ctx["frame_origin"]

        # Prefer semantic header geometry because it preserves unnamed
        # columns (for example an icon-only pin/unpin row action). OCR alone
        # necessarily drops blank headers and shifts every subsequent
        # absolute column index left by one.
        _, column_index, header_entry = self._resolve_visual_cell_column(
            ctx, action, backend_error
        )

        header = header_entry["geometry"]
        if header.get("bbox"):
            header_box = header["bbox"]
            header_center_x = float(header_box["left"]) + float(
                header_box["width"]
            ) / 2
        else:
            header_center_x = float(header.get("center_x", 0))
        x = int(header_center_x + int(origin.get("x", 0)))
        y = int(bbox["top"] + bbox["height"] // 2 + int(origin.get("y", 0)))
        method = backend.click_at(x, y)
        row_identity_verified, post_ctx, verification_error = (
            self._verify_visual_row_identity(
                action, backend, selector, backend_error, index
            )
        )
        cell_identity_verified = False
        if row_identity_verified and post_ctx is not None:
            try:
                _, post_column_index, post_header_entry = (
                    self._resolve_visual_cell_column(
                        post_ctx, action, backend_error
                    )
                )
                cell_identity_verified = (
                    post_column_index == column_index
                    and self._grid_header_label(post_header_entry)
                    == self._grid_header_label(header_entry)
                )
                if not cell_identity_verified:
                    verification_error = (
                        "post-click visual column lookup did not reproduce "
                        "the same column"
                    )
            except RuntimeError as exc:
                verification_error = str(exc)
        result = {
            "method": f"scene_ocr_cell:{method}",
            "row_index": index,
            "row_text": text,
            "row_bbox": bbox,
            "column_index": column_index,
            "column_header": self._grid_header_label(header_entry),
            "matched_values": ctx["expected"],
            "match_count": len(matches),
            "backend_error": str(backend_error),
            "selected": None,
            "row_identity_verified": row_identity_verified,
            "cell_identity_verified": cell_identity_verified,
        }
        if verification_error:
            result["verification_error"] = verification_error
        return result

    @staticmethod
    def _scene_node_matches(node: Dict[str, Any], selector: Dict[str, Any]) -> bool:
        if selector.get("automation_id") and node.get("automation_id") != selector["automation_id"]:
            return False
        if selector.get("name") and str(node.get("name") or "") != str(selector["name"]):
            return False
        if selector.get("role") and str(node.get("role") or "").casefold() != str(selector["role"]).casefold():
            return False
        return bool(selector)

    @staticmethod
    def _bbox_inside(inner: Dict[str, Any], outer: Dict[str, Any]) -> bool:
        center_x = inner["left"] + inner["width"] / 2
        center_y = inner["top"] + inner["height"] / 2
        return Executor._point_inside(center_x, center_y, outer)

    @staticmethod
    def _point_inside(x: float, y: float, bbox: Dict[str, Any]) -> bool:
        return (
            bbox["left"] <= x <= bbox["right"]
            and bbox["top"] <= y <= bbox["bottom"]
        )

    def _annotate_frame(
        self,
        frame,
        extra_matches: Optional[List[Dict[str, Any]]] = None,
        label_prefix: str = "",
    ) -> None:
        """Draw overlays for recent actions and optional extra matches."""
        from ..record.overlay import draw_click_marker, draw_match_box, draw_text_marker

        # Draw recent actions
        for i, action in enumerate(self._recent_actions):
            label = f"{label_prefix}:{i}:{action.get('type', '?')}"
            cx = action.get("center_x")
            cy = action.get("center_y")
            if cx is not None and cy is not None:
                draw_click_marker(frame, int(cx), int(cy), label=label)
            bbox = action.get("bbox")
            if bbox:
                draw_match_box(frame, bbox, label=f"match:{i}")

        # Draw extra matches (e.g., probe targets)
        if extra_matches:
            for j, match in enumerate(extra_matches):
                if match:
                    draw_match_box(frame, match, color=(255, 0, 255), label=f"probe:{j}")

        # Top banner with summary
        summary = f"actions={len(self._recent_actions)}"
        draw_text_marker(frame, summary, position="top-left")

    def _resolve_target(self, target_id: str, action: Dict[str, Any]) -> Dict[str, Any]:
        targets: Dict[str, Any] = {}
        inline = action.get("targets") or self.script.get("targets")
        if isinstance(inline, dict):
            targets.update(inline)

        targets_file = action.get("targets_file") or self.script.get("targets_file")
        if targets_file:
            from ..observability import load_targets

            targets.update(load_targets(targets_file))

        if target_id in targets:
            target = targets[target_id]
            if not isinstance(target, dict):
                raise ValueError(f"Target {target_id!r} must be an object")
            return target

        raise ValueError(
            f"Target {target_id!r} not found. Provide script.targets, "
            "script.targets_file, action.targets, or action.targets_file."
        )


    def _write_failure_bundle(
        self,
        backend,
        action: Dict[str, Any],
        action_index: int,
        error: str,
        detail: Optional[Dict[str, Any]] = None,
        wait_results: Optional[List[Dict[str, Any]]] = None,
    ):
        from ..observability import write_failure_bundle

        return write_failure_bundle(
            backend,
            action=action,
            action_index=action_index,
            error=error,
            detail=detail,
            wait_results=wait_results,
            recent_actions=self._recent_actions,
            root=self._failure_dir,
        )
