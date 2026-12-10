"""
Raw input mixin for the Windows backend.

Parallel to ``src/backends/linux/input.py``. Houses the
coordinate-driven primitives (``click_at``, ``hover_at``,
``press_key``, ``type_text``, ``scroll``, ``drag``), the
vision-driven primitives (``hover_text``, ``ocr_click``),
and the ``_parse_coords`` helper. ``_visual_click`` lives
in ``uia.py`` because it's the visual fallback inside the
selector cascade.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from ...platform.dispatch_scope import (
    AUXILIARY,
    NO,
    UNKNOWN,
    YES,
    mark,
    mark_unknown,
    record_unresolved,
)
from ..visual_policy import require_unbound_visual_input
from . import _helpers


class InputMixin:
    """Raw mouse + keyboard primitives and OCR-driven actions."""
    _last_input_result: Any = None

    # ── Coordinate helpers ───────────────────────────────────────────

    @staticmethod
    def _parse_coords(coords: Any) -> tuple[int, int]:
        """Normalize a ``coords`` selector to ``(x, y)``.

        Accepts either a 2-element sequence ``[x, y]`` or a
        dict ``{"x": x, "y": y}``. Raises ``ValueError`` on
        any other shape.
        """
        if isinstance(coords, (list, tuple)) and len(coords) == 2:
            return int(coords[0]), int(coords[1])
        if isinstance(coords, dict) and "x" in coords and "y" in coords:
            return int(coords["x"]), int(coords["y"])
        raise ValueError(
            f"Invalid coords selector: {coords!r}. "
            "Expected [x, y] or {'x': x, 'y': y}."
        )

    def _coordinate_preflight(
        self,
        action: str,
        points: list[Dict[str, int]],
        requested: Dict[str, Any],
    ) -> Dict[str, Any]:
        from ...platform.contracts import CoordinateAuthorityError, InputResult

        authorize = getattr(self, "_authorize_coordinate_dispatch", None)
        if not callable(authorize):
            # Standalone mixin hosts used by adapters/tests are explicitly
            # outside the production WinBackend coordinate claim.
            return {
                "display_generation": 0,
                "topology_fingerprint": "",
                "qualified": False,
            }
        try:
            return dict(authorize(action, points))
        except CoordinateAuthorityError as exc:
            self._last_input_result = InputResult(
                driver="coordinate_authority",
                action=action,
                outcome="not_applied",
                requested=requested,
                resolved_screen=points[-1] if points else None,
                window_generation=int(getattr(self, "window_generation", 0)),
                display_generation=int(getattr(exc, "generation", 0)),
                coordinate_receipt=dict(getattr(exc, "receipt", {}) or {}),
                # Refused before any primitive ran: a known NO, not UNKNOWN.
                dispatched=NO,
                detail=f"{exc.code}: {exc}",
            )
            raise

    def _coordinate_applied(
        self,
        *,
        action: str,
        requested: Dict[str, Any],
        resolved: Dict[str, int],
        coordinate_receipt: Dict[str, Any],
    ) -> None:
        from ...platform.contracts import InputResult

        self._last_input_result = InputResult(
            driver="pyautogui",
            action=action,
            outcome="applied",
            requested=requested,
            resolved_screen=resolved,
            window_generation=int(getattr(self, "window_generation", 0)),
            display_generation=int(coordinate_receipt.get("display_generation", 0)),
            coordinate_receipt=coordinate_receipt,
            # The pyautogui primitive was invoked above; whether the
            # application actually reacts is a postcondition, not dispatch.
            dispatched=YES,
            detail="pyautogui dispatch accepted; application delivery unconfirmed",
        )

    # ── Mouse primitives ─────────────────────────────────────────────

    def click_at(
        self,
        x: int,
        y: int,
        *,
        button: str = "left",
        clicks: int = 1,
        interval: float = 0.0,
        move_delay: float = 0.0,
    ) -> str:
        """Click an explicit physical-screen coordinate."""
        # A screen point names no recipient; refused before
        # any preparation, warp or mark in a restricting operation.
        _helpers._refuse_unaddressed("pyautogui.click")
        try:
            import pyautogui  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "pyautogui required for coordinate click: "
                "pip install pyautogui"
            ) from exc
        resolved = {"x": int(x), "y": int(y)}
        requested = {
            **resolved,
            "button": button,
            "clicks": int(clicks),
        }
        authority = self._coordinate_preflight(
            "click_at", [resolved], requested
        )
        if clicks > 1 and interval == 0.0:
            interval = 0.05
        clicked = False
        try:
            if move_delay > 0:
                # Cursor warping is real pointer input on a shared desktop:
                # it fires hover/enter handlers and moves the visible
                # pointer. It is AUXILIARY - the caller asked for a click,
                # not a move - and it is marked BEFORE the call, so a
                # moveTo that raises leaves auxiliary UNKNOWN rather than
                # the whole request reading as untouched.
                mark(ownership=AUXILIARY)
                _helpers._dispatch_leg(
                    YES,
                    "pyautogui.moveTo",
                    detail="click_at pointer preparation",
                    ownership=AUXILIARY,
                )
                pyautogui.moveTo(x=x, y=y, duration=move_delay)
            # Marked at invocation, never conditioned on the return: once
            # click() is entered the fact is YES, whatever the call does
            # next or whichever fallback follows it.
            _helpers._dispatch_leg(YES, "pyautogui.click", detail="click_at")
            # Admitted: dispatched from here, never ahead of the guard.
            mark()
            clicked = True
            pyautogui.click(
                x=x, y=y, button=button, clicks=clicks, interval=interval
            )
        except Exception:
            if clicked:
                # The click primitive was invoked; the escalation is
                # uncertainty about the event stream, never a known-NO.
                mark_unknown()
                record_unresolved("click_at_failed_after_invocation")
                # The CURRENT operation's uncertainty is recorded on the
                # scope, which is this request's own evidence. It is NOT
                # written back onto `_last_input_result`: that receipt
                # belongs to a PREVIOUS, already-answered operation, and
                # downgrading its known YES to UNKNOWN because a later
                # unrelated action failed rewrites a fact that was true.
            elif move_delay > 0:
                # The pointer warp above had already crossed the boundary
                # when this raised: the auxiliary YES stands and the cursor
                # position is unresolved, even though the click itself is a
                # known NO. Both facts, separately - the requested mutation
                # stays safely unapplied and the desktop stays known-moved.
                record_unresolved("click_at_pointer_preparation_failed")
            raise
        self._coordinate_applied(
            action="click_at",
            requested=requested,
            resolved=resolved,
            coordinate_receipt=authority,
        )
        return "pyautogui"

    def hover_at(self, x: int, y: int, *, move_delay: float = 0.0) -> str:
        """Move the cursor to an explicit physical-screen coordinate."""
        _helpers._refuse_unaddressed("pyautogui.moveTo")
        try:
            import pyautogui  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "pyautogui required for coordinate hover: "
                "pip install pyautogui"
            ) from exc
        resolved = {"x": int(x), "y": int(y)}
        authority = self._coordinate_preflight(
            "hover_at", [resolved], dict(resolved)
        )
        # Cursor warp is a mutating platform verb like any other dispatch.
        _helpers._dispatch_leg(YES, "pyautogui.moveTo", detail="hover_at")
        # Admitted: dispatched from here, never ahead of the guard.
        mark()
        pyautogui.moveTo(x=x, y=y, duration=max(0.0, float(move_delay)))
        self._coordinate_applied(
            action="hover_at",
            requested=dict(resolved),
            resolved=resolved,
            coordinate_receipt=authority,
        )
        return "pyautogui"

    def drag(
        self,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        *,
        move_delay: float = 0.0,
    ) -> str:
        """Drag between two physical-screen coordinates."""
        _helpers._refuse_unaddressed("pyautogui.dragTo")
        try:
            import pyautogui  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "pyautogui required for drag: pip install pyautogui"
            ) from exc
        start = {"x": int(x1), "y": int(y1)}
        end = {"x": int(x2), "y": int(y2)}
        requested = {"from": start, "to": end}
        authority = self._coordinate_preflight(
            "drag", [start, end], requested
        )
        # Gesture preparation: the pointer really moves to the drag origin
        # before any button goes down. AUXILIARY, marked at invocation, and
        # guarded - a warp that raises has already moved the cursor, so the
        # auxiliary YES stands beside an unresolved pointer position while
        # the drag itself remains a known NO.
        _helpers._dispatch_leg(
            YES,
            "pyautogui.moveTo",
            detail="drag origin preparation",
            ownership=AUXILIARY,
        )
        # Admitted: dispatched from here, never ahead of the guard.
        mark(ownership=AUXILIARY)
        try:
            pyautogui.moveTo(x=start["x"], y=start["y"])
        except Exception:
            record_unresolved("drag_pointer_preparation_failed")
            raise
        dragged = False
        try:
            # Marked at invocation: a button-down that lands mid-dragTo is a
            # dispatch fact even when the call raises or a retry follows.
            mark()
            _helpers._dispatch_leg(YES, "pyautogui.dragTo", detail="drag")
            dragged = True
            pyautogui.dragTo(
                x=end["x"],
                y=end["y"],
                duration=max(0.3, float(move_delay)),
                button="left",
            )
        except Exception:
            if dragged:
                # Same escalation contract as click_at: uncertainty about the
                # gesture, never a collapse to not-dispatched.
                mark_unknown()
                record_unresolved("drag_failed_after_invocation")
                # The previous operation's retained receipt is immutable:
                # this operation's uncertainty lives on the scope above.
            raise
        self._coordinate_applied(
            action="drag",
            requested=requested,
            resolved=end,
            coordinate_receipt=authority,
        )
        return "pyautogui"

    def scroll(
        self,
        direction: str = "down",
        amount: int = 3,
        automation_id: str = "",
        name: str = "",
        name_re: str = "",
        role: str = "",
        text: str = "",
        index: int = 0,
        visual: str = "",
        confidence: float = 0.8,
        region: Any = None,
        multiscale: bool = False,
        coords: Any = None,
        **kwargs: Any,
    ) -> str:
        """Scroll the mouse wheel at a control, at coords, or at the pointer.

        Uses ``pyautogui.scroll`` (vertical) and
        ``pyautogui.hscroll`` (horizontal).
        """
        _helpers._refuse_unaddressed("pyautogui.scroll")
        if "uia_identity" in kwargs and (coords is not None or visual or region is not None):
            from ...platform.contracts import InputError
            raise InputError("bound UIA scroll cannot use an alternate location", outcome="not_applied")
        try:
            import pyautogui  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "pyautogui required for scroll: pip install pyautogui"
            ) from exc

        move_cursor: Optional[Dict[str, int]] = None
        # Resolve the wheel location; movement occurs only after authority.
        if coords is not None:
            x, y = self._parse_coords(coords)
            move_cursor = {"x": x, "y": y}
        elif "uia_identity" in kwargs or any([automation_id, name, name_re, role, text, visual]):
            ctrl = self._find_control(
                automation_id=automation_id,
                name=name,
                name_re=name_re,
                role=role,
                text=text,
                index=index,
                **kwargs,
            )
            if not ctrl:
                if "uia_identity" in kwargs:
                    from ...platform.contracts import InputError
                    raise InputError("bound UIA scroll target is absent or ambiguous", outcome="not_applied")
                raise RuntimeError(
                    "Control not found for scroll: "
                    f"{dict(automation_id=automation_id, name=name, role=role, text=text)}"
                )
            rect = ctrl.BoundingRectangle
            move_cursor = {
                "x": (rect.left + rect.right) // 2,
                "y": (rect.top + rect.bottom) // 2,
            }

        if move_cursor is None:
            position_getter = getattr(pyautogui, "position", None)
            if callable(position_getter):
                position = position_getter()
                if isinstance(position, (tuple, list)) and len(position) >= 2:
                    cursor = {"x": int(position[0]), "y": int(position[1])}
                else:
                    cursor = {
                        "x": int(getattr(position, "x", 0)),
                        "y": int(getattr(position, "y", 0)),
                    }
            else:
                cursor = {"x": 0, "y": 0}
        else:
            cursor = move_cursor
        requested = {
            "direction": direction,
            "amount": int(amount),
        }
        authority = self._coordinate_preflight(
            "scroll", [cursor], requested
        )
        if move_cursor is not None:
            # Positioning the wheel target is preparation, not the scroll.
            _helpers._dispatch_leg(
                YES,
                "pyautogui.moveTo",
                detail="scroll target preparation",
                ownership=AUXILIARY,
            )
            # Admitted: dispatched from here, never ahead of the guard.
            mark(ownership=AUXILIARY)
            try:
                pyautogui.moveTo(cursor["x"], cursor["y"])
            except Exception:
                record_unresolved("scroll_pointer_preparation_failed")
                raise

        clicks = max(1, amount)
        if direction in ("up", "down"):
            wheel = "pyautogui.scroll"
            delta = clicks if direction == "down" else -clicks
        elif direction in ("left", "right"):
            wheel = "pyautogui.hscroll"
            delta = clicks if direction == "right" else -clicks
        else:
            raise ValueError(f"Unsupported scroll direction: {direction}")
        _helpers._dispatch_leg(YES, wheel)
        # Admitted: dispatched from here, never ahead of the guard.
        # Marked at invocation: wheel events may have reached the queue
        # even when the call raises afterwards.
        mark()
        try:
            if wheel == "pyautogui.scroll":
                pyautogui.scroll(delta)
            else:
                pyautogui.hscroll(delta)
        except Exception:
            # Same escalation contract as click_at and drag.
            mark_unknown()
            record_unresolved("scroll_failed_after_invocation")
            # The previous operation's retained receipt is immutable:
            # this operation's uncertainty lives on the scope above.
            raise
        self._coordinate_applied(
            action="scroll",
            requested=requested,
            resolved=cursor,
            coordinate_receipt=authority,
        )

        return "pyautogui"

    # ── Keyboard primitives ──────────────────────────────────────────

    def press_key(self, key: str = "", repeat: int = 1, **_: Any) -> str:
        """Send a validated chord, ``repeat`` times, only to the already-foreground attached window."""
        from .keyboard import press_key

        # The keyboard focus is decided when the keys land: no recipient.
        _helpers._refuse_unaddressed("win32.SendInput")
        return press_key(self, key, repeat)

    def type_text(self, text: str = "", **_: Any) -> str:
        """Type text into whatever currently has focus."""
        _helpers._refuse_unaddressed("pyautogui.typewrite")
        try:
            import pyautogui  # type: ignore
        except Exception as exc:
            mark_unknown()
            record_unresolved("type_text_failed_after_invocation")
            raise RuntimeError(f"type_text failed: {exc}") from exc
        _helpers._dispatch_leg(YES, "pyautogui.typewrite", detail="type_text")
        # Admitted: dispatched from here, never ahead of the guard.
        # Marked at invocation: partial typing before a mid-stream raise
        # is still a dispatch fact.
        mark()
        try:
            pyautogui.typewrite(text, interval=0.01)
            return "type"
        except Exception as exc:
            mark_unknown()
            record_unresolved("type_text_failed_after_invocation")
            raise RuntimeError(f"type_text failed: {exc}") from exc

    # ── OCR-driven actions ───────────────────────────────────────────

    def hover_text(
        self,
        text: str = "",
        confidence: float = 0.5,
        region: Any = None,
        index: int = 0,
        offset: Any = None,
        **_: Any,
    ) -> Dict[str, Any]:
        """Hover over text found via OCR. Returns method + match dict.

        Refused on an attachment before any capture or pointer motion: an OCR
        match is a screen point, not a recipient (see
        :mod:`src.backends.visual_policy`).
        """
        require_unbound_visual_input(self)
        import importlib
        vision = importlib.import_module("src.vision")
        from ...vision.ocr import find_text, safe_click_point

        capture_result_fn = getattr(vision, "_capture_screen_result", None)
        capture_result = (
            capture_result_fn()
            if callable(capture_result_fn)
            and hasattr(self, "_coordinate_authority_validator")
            else None
        )
        screenshot = (
            capture_result.frame
            if capture_result is not None
            else vision._capture_screen()
        )
        match = find_text(
            text,
            screenshot=screenshot,
            confidence=confidence,
            region=region,
            index=index,
        )
        if not match:
            raise RuntimeError(
                f"OCR text not found: {text!r} "
                f"(confidence={confidence}, region={region})"
            )

        shot_h, shot_w = screenshot.shape[:2]
        screen_x, screen_y = safe_click_point(
            match, offset, frame_size=(shot_w, shot_h)
        )
        if capture_result is not None:
            origin = getattr(capture_result, "frame_origin", None) or {}
            screen_x += int(origin.get("x", 0))
            screen_y += int(origin.get("y", 0))
        setter = getattr(self, "set_coordinate_capture_authority", None)
        if callable(setter) and capture_result is not None:
            setter(capture_result.to_dict())
        try:
            self.hover_at(screen_x, screen_y)
        finally:
            if callable(setter):
                setter(None)
        return {
            "method": f"ocr:{match['confidence']:.2f}",
            "match": match,
            "center_x": screen_x,
            "center_y": screen_y,
        }

    def ocr_click(
        self,
        text: str = "",
        confidence: float = 0.5,
        region: Any = None,
        index: int = 0,
        offset: Any = None,
        require_unique: bool = False,
        **_: Any,
    ) -> Dict[str, Any]:
        """Click text found via OCR. Returns method + match dict.

        Refused on an attachment before any capture, match or pointer effect:
        the match yields a screen point, not the attached window as the
        click's recipient (see :mod:`src.backends.visual_policy`).
        """
        require_unbound_visual_input(self)
        import importlib
        vision = importlib.import_module("src.vision")
        from ...vision.ocr import (
            OcrTextNotFoundError,
            find_text,
            safe_click_point,
        )

        capture_result_fn = getattr(vision, "_capture_screen_result", None)
        capture_result = (
            capture_result_fn()
            if callable(capture_result_fn)
            and hasattr(self, "_coordinate_authority_validator")
            else None
        )
        screenshot = (
            capture_result.frame
            if capture_result is not None
            else vision._capture_screen()
        )
        match = find_text(
            text,
            screenshot=screenshot,
            confidence=confidence,
            region=region,
            index=index,
            require_unique=require_unique,
        )
        if not match:
            raise OcrTextNotFoundError(
                f"OCR text not found: {text!r} "
                f"(confidence={confidence}, region={region})"
            )

        shot_h, shot_w = screenshot.shape[:2]
        screen_x, screen_y = safe_click_point(
            match, offset, frame_size=(shot_w, shot_h)
        )
        if capture_result is not None:
            origin = getattr(capture_result, "frame_origin", None) or {}
            screen_x += int(origin.get("x", 0))
            screen_y += int(origin.get("y", 0))
        setter = getattr(self, "set_coordinate_capture_authority", None)
        if callable(setter) and capture_result is not None:
            setter(capture_result.to_dict())
        try:
            self.click_at(screen_x, screen_y)
        finally:
            if callable(setter):
                setter(None)
        return {
            "method": f"ocr:{match['confidence']:.2f}",
            "match": match,
            "center_x": screen_x,
            "center_y": screen_y,
        }
