"""Input router — capability-based driver chain with receipts.

Wraps the backend's input primitives (xdotool, AT-SPI actions) behind a
unified interface that returns :class:`InputResult` receipts.  Adds modifier
key safety: stuck modifiers are detected and cleared before each operation,
and the receipt records whether cleanup was needed.

Driver chain (priority order):
  1. ``atspi_action``  — AT-SPI Action interface via the isolated worker
  2. ``portal_remote_desktop`` — consented native Wayland input
  3. ``xdotool``       — X11/XWayland synthetic events
  4. (future) ``ydotool`` — uinput-based, works on Wayland + X11

The router never owns the dispatch primitives — it delegates to the
backend's existing methods and wraps the outcome in a receipt.
"""

from __future__ import annotations

import logging
import os
import shutil
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..backends.visual_policy import AttachedVisualInputRefused
from . import authority as authority
from .contracts import AuthorityRefusedError, InputError, InputResult, RouteUnavailableError

log = logging.getLogger(__name__)

# xdotool keysym names for modifier keys
_MODIFIER_KEYS = {"shift", "ctrl", "alt", "super", "meta", "ctrl_l", "ctrl_r",
                  "shift_l", "shift_r", "alt_l", "alt_r"}


class InputRouter:
    """Capability-based input driver chain.

    Usage::

        router = InputRouter(backend)
        result = router.click(500, 300)
        print(result.driver)           # "xdotool"
        print(result.resolved_screen)  # {"x": 500, "y": 300}

        result = router.type_text("hello")
        print(result.driver)           # "xdotool"
        print(result.detail)           # "xclip_paste:clipboard_restored" or ""
    """

    def __init__(
        self,
        backend: Any,
        a11y_client: Any = None,
        portal_client: Any = None,
    ) -> None:
        self._backend = backend
        self._a11y_client = a11y_client
        self._portal_client = portal_client
        native_wayland = (
            os.environ.get("XDG_SESSION_TYPE", "").casefold() == "wayland"
        )
        if self._portal_client is None and native_wayland:
            try:
                from ..backends.linux.portal_client import PortalRemoteDesktopClient

                candidate = PortalRemoteDesktopClient()
                if candidate.is_available() and candidate.transport_ready:
                    self._portal_client = candidate
            except Exception:
                self._portal_client = None
        self._drivers = self._probe_drivers()
        self._dispatching = False

    @property
    def drivers(self) -> List[str]:
        """Available input drivers in priority order."""
        return list(self._drivers)

    # ── Input operations ─────────────────────────────────────────────

    def click(
        self,
        x: int,
        y: int,
        button: str = "left",
        clicks: int = 1,
        generation: int = 0,
    ) -> InputResult:
        """Click at screen coordinates, returning a receipt.

        Clears stuck modifiers before the click.  Delegates to the
        backend's ``click_at`` for actual dispatch.
        """
        if self._prefer_portal():
            button_number = {"left": 1, "middle": 2, "right": 3}.get(button, 1)
            receipt = self._portal_client.dispatch_click(x, y, button_number)
            receipt.window_generation = generation
            if receipt.outcome != "applied":
                raise InputError(receipt.detail, outcome=receipt.outcome, generation=generation)
            return receipt
        _, receipt = self.dispatch_operation(
            action="click",
            operation=lambda: self._backend.click_at(
                x, y, button=button, clicks=clicks
            ),
            requested={"x": x, "y": y, "button": button, "clicks": clicks},
            resolved_screen={"x": x, "y": y},
            generation=generation,
        )
        return receipt

    def type_text(
        self,
        text: str,
        generation: int = 0,
    ) -> InputResult:
        """Type text at the current cursor position, returning a receipt.

        Clears stuck modifiers before typing.  Delegates to the backend's
        ``type_text`` which handles clipboard paste for long/multiline text.
        """
        if self._prefer_portal():
            receipt = self._portal_client.dispatch_text(text)
            receipt.window_generation = generation
            if receipt.outcome != "applied":
                raise InputError(receipt.detail, outcome=receipt.outcome, generation=generation)
            return receipt
        _, receipt = self.dispatch_operation(
            action="type",
            operation=lambda: self._backend.type_text(text),
            requested={"text_length": len(text)},
            generation=generation,
        )
        return receipt

    def press_key(
        self,
        key: str,
        generation: int = 0,
    ) -> InputResult:
        """Press a key or combo, returning a receipt.

        For non-modifier keys, clears stuck modifiers first.  Modifier
        combos (``ctrl+a``, ``alt+F4``) are passed through as-is since
        the modifier is intentional.
        """
        if self._prefer_portal():
            keysym = self._keysym(key)
            if keysym is None:
                raise InputError(
                    f"portal RemoteDesktop cannot resolve keysym for {key!r}",
                    outcome="not_applied",
                    generation=generation,
                )
            receipt = self._portal_client.dispatch_keysym(keysym)
            receipt.window_generation = generation
            if receipt.outcome != "applied":
                raise InputError(receipt.detail, outcome=receipt.outcome, generation=generation)
            return receipt
        is_combo = self._is_combo(key)
        _, receipt = self.dispatch_operation(
            action="key",
            operation=lambda: self._backend.press_key(key=key),
            requested={"key": key},
            generation=generation,
            clear_before=not is_combo,
        )
        return receipt

    def scroll(
        self,
        direction: str = "down",
        amount: int = 3,
        x: Optional[int] = None,
        y: Optional[int] = None,
        generation: int = 0,
    ) -> InputResult:
        """Scroll the mouse wheel, returning a receipt."""
        if self._prefer_portal():
            receipt = self._portal_client.dispatch_scroll(direction, amount)
            receipt.window_generation = generation
            if receipt.outcome != "applied":
                raise InputError(receipt.detail, outcome=receipt.outcome, generation=generation)
            return receipt
        kwargs: Dict[str, Any] = {"direction": direction, "amount": amount}
        if x is not None and y is not None:
            kwargs["x"] = x
            kwargs["y"] = y
        _, receipt = self.dispatch_operation(
            action="scroll",
            operation=lambda: self._backend.scroll(**kwargs),
            requested={"direction": direction, "amount": amount},
            resolved_screen={"x": x, "y": y} if x is not None else None,
            generation=generation,
        )
        return receipt

    # ── AT-SPI action dispatch ───────────────────────────────────────

    def atspi_action(
        self,
        pid: int,
        automation_id: str = "",
        name: str = "",
        role: str = "",
        action_index: int = 0,
        action_name: str = "",
        generation: int = 0,
    ) -> InputResult:
        """Perform an AT-SPI action via the isolated worker.

        Returns a receipt with ``driver="atspi_action"``.  Raises
        :class:`InputError` if the worker is unavailable or the action
        fails.
        """
        if self._a11y_client is None or not self._a11y_client.alive:
            raise InputError(
                "AT-SPI worker not available for atspi_action dispatch"
            )

        backend = getattr(self, "_backend", None)
        try:
            result = self._a11y_client.do_action(
                pid=pid,
                window_id=getattr(backend, "window_id", None) if backend else None,
                atspi_root=getattr(backend, "_atspi_root", None) if backend else None,
                atspi_path=getattr(backend, "_atspi_path", None) if backend else None,
                atspi_title=getattr(backend, "_atspi_window_title", "") if backend else "",
                atspi_address=getattr(backend, "_atspi_frame_address", None) if backend else None,
                automation_id=automation_id,
                name=name,
                role=role,
                action_index=action_index,
                action_name=action_name,
                # DoAction may fall back to native pointer input in the
                # worker: the client attaches the ambient operation grant
                # and a fresh dispatch id, and the worker refuses without.
            )
        except Exception as exc:
            raise InputError(
                f"atspi_action failed: {exc}",
                outcome=getattr(exc, "outcome", "not_applied"),
                generation=getattr(exc, "generation", generation),
            ) from exc

        if not result.get("ok"):
            raise InputError(
                f"atspi_action rejected: {result.get('error', 'unknown')}"
            )

        return InputResult(
            driver="atspi_action",
            # The worker observed the application-side action result.
            outcome="applied",
            delivery_confirmed=True,
            action=action_name or f"action_{action_index}",
            method=str(result.get("method", "atspi_action")),
            requested={
                "pid": pid,
                "automation_id": automation_id,
                "name": name,
                "role": role,
            },
            window_generation=generation,
            detail=f"method={result.get('method', 'atspi_action')}",
        )

    # ── Modifier safety ──────────────────────────────────────────────

    def dispatch_operation(
        self,
        *,
        action: str,
        operation: Callable[[], Any],
        requested: Optional[Dict[str, Any]] = None,
        resolved_screen: Optional[Dict[str, int]] = None,
        generation: int = 0,
        clear_before: bool = True,
    ) -> Tuple[Any, InputResult]:
        """Run one input operation with receipts and guaranteed cleanup."""
        # VTCU_INPUT_TIMING — additive diagnostic for the input-router
        # bucket. Mirrors VTCU_AUTHORITY_TIMING pattern: zero cost when
        # off. When on, stamps pre_clear_ms, dispatch_ms,
        # post_release_ms into the InputResult.timing field. The
        # modifier-keyup subprocess itself is bracketed by VTCU_PROC_TIMING.
        input_timing_on = os.environ.get("VTCU_INPUT_TIMING", "").strip().lower() in (
            "1",
            "true",
            "on",
            "yes",
        )
        _t_pre = time.monotonic() if input_timing_on else 0.0
        raw_result: Any = None
        operation_error: Optional[Exception] = None
        # Preparation is an effect. The blanket pre-operation
        # modifier release the router used to send is a global keyboard
        # release of modifiers VT-CU did not press: never owned, so it is
        # withheld unconditionally and the receipt says so. The operation
        # itself is admitted by the grant at its sinks.
        pre_detail = "modifier_preparation_withheld" if clear_before else ""
        _t_dispatch = time.monotonic() if input_timing_on else 0.0
        _t_post = _t_dispatch
        post_detail = ""
        self._dispatching = True
        try:
            raw_result = operation()
        except Exception as exc:
            operation_error = exc
        finally:
            self._dispatching = False
            _t_post = time.monotonic() if input_timing_on else 0.0
            # Cleanup is an effect too: the release runs only when this
            # execution's own key input may have left a modifier down
            # (the grant guard's ownership rule), never as a blanket sweep.
            post_detail = self._release_modifiers()

        _t_done = time.monotonic() if input_timing_on else 0.0
        input_timing = (
            {
                "pre_clear_ms": round((_t_dispatch - _t_pre) * 1000.0, 1),
                "dispatch_ms": round((_t_post - _t_dispatch) * 1000.0, 1),
                "post_release_ms": round((_t_done - _t_post) * 1000.0, 1),
            }
            if input_timing_on
            else {}
        )
        if operation_error is not None:
            if isinstance(operation_error, AttachedVisualInputRefused):
                operation_error.timing = input_timing
                raise operation_error
            if isinstance(operation_error, AuthorityRefusedError):
                # The grant guard refused: same typed denial, code, route
                # and receipt intact, so nothing upstream reads it as a
                # retryable failure or as a route that merely does not exist.
                error: InputError = AuthorityRefusedError(
                    operation_error.code,
                    f"{action} failed: {operation_error}",
                    receipt=operation_error.receipt,
                    route=operation_error.route,
                )
            elif isinstance(operation_error, RouteUnavailableError):
                # The receipt wrapper must not flatten a refusal class: this
                # path re-raised every failure as a plain InputError, which
                # dropped the code and the route and left the surface with a
                # retryable error for a call that can never work.
                error = RouteUnavailableError(
                    f"{action} failed: {operation_error}",
                    route=operation_error.route,
                    code=operation_error.code,
                    keys=operation_error.keys,
                )
            else:
                error = InputError(
                    f"{action} failed: {operation_error}",
                    outcome=getattr(operation_error, "outcome", "not_applied"),
                    generation=getattr(operation_error, "generation", generation),
                )
            error.timing = input_timing
            raise error from operation_error

        method = self._method_from_result(raw_result)
        detail = "|".join(
            item for item in (pre_detail, post_detail) if item
        )
        driver = self._driver_from_method(method)
        delivery_confirmed = self._delivery_confirmed(raw_result, method)
        receipt = InputResult(
            driver=driver,
            # Synthetic injection (xdotool/ydotool/visual/portal) proves
            # delivery only; application-side acceptance is unobserved.
            # Known-success AT-SPI semantic methods (or an explicit structured
            # claim) are the paths that observe application-side acceptance.
            outcome="applied",
            delivery_confirmed=delivery_confirmed,
            method=method,
            action=action,
            requested=requested,
            resolved_screen=resolved_screen,
            window_generation=generation,
            detail=detail,
        )
        receipt.timing = input_timing
        return raw_result, receipt

    @staticmethod
    def _is_combo(key: str) -> bool:
        lowered = key.casefold()
        return "+" in key or any(mod in lowered for mod in _MODIFIER_KEYS)

    @staticmethod
    def _method_from_result(result: Any) -> str:
        if isinstance(result, str):
            return result
        if isinstance(result, dict):
            return str(result.get("method") or "")
        return ""

    @staticmethod
    def _driver_from_method(method: str) -> str:
        lowered = method.casefold()
        if "atspi" in lowered:
            return "atspi_action"
        if "ydotool" in lowered:
            return "ydotool"
        if "libei" in lowered:
            return "libei"
        if "portal_remote_desktop" in lowered:
            return "portal_remote_desktop"
        if "xclip" in lowered or "xdotool" in lowered or not lowered:
            return "xdotool"
        if "visual" in lowered:
            return "xdotool"
        return lowered.split(":", 1)[0]

    @staticmethod
    def _delivery_confirmed(result: Any, method: str) -> bool:
        """Return only an explicit or DoAction-backed confirmation claim.

        A method name containing ``atspi`` identifies the provider, not a
        successful application-side action. In particular,
        ``atspi_focus_unavailable`` is a normal negative sentinel. Structured
        providers may state their result explicitly; known successful AT-SPI
        semantic methods retain their confirmed contract.
        """
        if isinstance(result, dict) and isinstance(
            result.get("delivery_confirmed"), bool
        ):
            return bool(result["delivery_confirmed"])
        lowered = method.strip().casefold()
        base = lowered.split(":", 1)[0]
        return base in {
            "atspi_action",
            "atspi_component_scroll",
            "atspi_editable_text",
            "atspi_focus",
            "atspi_selection",
            "atspi_text",
            "atspi_value",
        }

    #: X11 keysym names this release route may ever own or report. Read-only
    #: knowledge for the held-modifier report; the release set itself always
    #: comes from the execution's owned-resource records.
    _MODIFIER_XKEY_NAMES = (
        "Shift_L", "Shift_R", "Control_L", "Control_R", "Alt_L", "Alt_R",
        "Meta_L", "Meta_R", "Super_L", "Super_R", "Hyper_L", "Hyper_R",
    )

    def _held_modifier_keys(self) -> List[str]:
        """Read-only snapshot of the modifier keys currently held on the X
        server (query_keymap). Empty when Xlib or the display is unavailable;
        never sends input and never touches anything else."""
        try:
            display_name = os.environ.get("DISPLAY")
            if not display_name:
                return []
            from Xlib import XK, display as xlib_display

            conn = xlib_display.Display(display_name)
            try:
                names = {
                    XK.string_to_keysym(name): name
                    for name in self._MODIFIER_XKEY_NAMES
                }
                keymap = conn.query_keymap()
                held: List[str] = []
                for keycode in range(8, 256):
                    byte_index, bit = keycode >> 3, keycode & 7
                    if not (keymap[byte_index] >> bit) & 1:
                        continue
                    name = names.get(conn.keycode_to_keysym(keycode, 0))
                    if name and name not in held:
                        held.append(name)
                return held
            finally:
                conn.close()
        except Exception:
            return []

    def _release_modifiers(self, detail: str = "modifiers_released") -> str:
        """Release only the modifiers THIS operation still owns.

        A modifier release is native keyboard input to the focused window:
        it is recorded as AUXILIARY dispatch evidence, never as the requested
        operation and never as nothing. The release set comes from the grant
        guard's ownership records (``keydown`` acquired it); with nothing
        owned nothing is sent - a foreign-held modifier (xtest, the user) is
        reported read-only instead, so the receipt explains what was left in
        place and why.
        """
        try:
            from ..backends.linux import _xdotool
        except ImportError:
            return ""
        from .dispatch_scope import auxiliary_scope

        owned = authority.owned_resources("keyboard.modifier")
        if not owned:
            self.held_modifiers_report = self._held_modifier_keys()
            withheld = "modifier_release_withheld:no_owned_modifiers"
            if self.held_modifiers_report:
                withheld += f";held={','.join(self.held_modifiers_report)}"
            return withheld
        try:
            with auxiliary_scope():
                for row in sorted(owned.values(), key=lambda r: r.get("sequence", 0)):
                    _xdotool("keyup", str(row["name"]), check=False)
            return detail
        except AuthorityRefusedError as exc:
            return f"modifier_release_withheld:{exc.code}"
        except Exception:
            return ""

    def _prefer_portal(self) -> bool:
        """Prefer the portal for native Wayland even when XWayland is present.

        A stock Wayland desktop commonly exports ``DISPLAY`` for XWayland.
        Its presence does not mean xdotool can reach native surfaces, so the
        session type is authoritative.  WSLg does not normally export
        ``XDG_SESSION_TYPE=wayland`` and retains its proven X11 route.
        """
        native_wayland = (
            os.environ.get("XDG_SESSION_TYPE", "").casefold() == "wayland"
        )
        return bool(
            self._portal_client is not None
            and "portal_remote_desktop" in self._drivers
            and (
                native_wayland
                or not (os.environ.get("DISPLAY") and "xdotool" in self._drivers)
            )
        )

    @staticmethod
    def _keysym(key: str) -> Optional[int]:
        """Resolve common X11 keysyms used by the portal compatibility API."""
        names = {
            "enter": 0xFF0D,
            "return": 0xFF0D,
            "tab": 0xFF09,
            "escape": 0xFF1B,
            "esc": 0xFF1B,
            "backspace": 0xFF08,
            "delete": 0xFFFF,
            "left": 0xFF51,
            "up": 0xFF52,
            "right": 0xFF53,
            "down": 0xFF54,
            "home": 0xFF50,
            "end": 0xFF57,
            "space": 0x20,
        }
        normalized = key.strip().casefold()
        if normalized in names:
            return names[normalized]
        if len(key) == 1:
            codepoint = ord(key)
            return codepoint if codepoint < 0x100 else 0x01000000 | codepoint
        if normalized.startswith("f") and normalized[1:].isdigit():
            number = int(normalized[1:])
            if 1 <= number <= 35:
                return 0xFFBD + number
        return None

    # ── Driver probing ───────────────────────────────────────────────

    def _probe_drivers(self) -> List[str]:
        """Detect available input drivers in priority order."""
        drivers: List[str] = []

        # AT-SPI actions via the isolated worker
        if self._a11y_client is not None:
            try:
                if self._a11y_client.alive:
                    drivers.append("atspi_action")
            except Exception:
                pass

        if self._portal_client is not None:
            drivers.append("portal_remote_desktop")

        # xdotool (X11 synthetic events) - requires X11 DISPLAY
        if os.environ.get("DISPLAY") and shutil.which("xdotool"):
            drivers.append("xdotool")

        # ydotool (uinput fallback)
        if shutil.which("ydotool"):
            drivers.append("ydotool")

        return drivers or ["unsupported"]

    def close(self) -> None:
        """Close any portal session owned by this router."""
        if self._portal_client is not None:
            self._portal_client.close()
