"""Input injection mixin for the Linux backend."""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import _helpers
from ..roles import ROW_ADDRESSABLE_ROLES, normalize_atspi_role
from ..visual_policy import require_unbound_visual_input
from ...platform import authority as _authority
from ...platform.contracts import (
    BUTTON_NOT_PRESSABLE,
    InputError,
    MENU_ITEM_KEYBOARD_ONLY,
    RouteUnavailableError,
)


def xdotool_chord(key: str) -> str:
    """``key`` as xdotool must be told it.

    xdotool reads a capital letter as its shifted keysym, so ``Ctrl+W``
    presses Ctrl+Shift+W - in GNOME Text Editor, nothing - and the call
    still reports applied. In a chord the letter names the key; Shift is
    pressed only when the chord says Shift. A bare capital letter is left
    alone: that is typing the capital.

    xdotool also takes keysym names only, so a character such as ``*`` is
    pressed as its name, ``asterisk`` (:func:`authority.chord_parts`, the
    naming the admitted key is compared in): KCalc multiplies on ``*``, and
    a model's ``*`` was refused while its digits after it went on and ran
    together.
    """
    parts = _authority.chord_parts(key)
    if len(parts) > 1 and len(parts[-1]) == 1 and parts[-1].isalpha():
        parts[-1] = parts[-1].lower()
    return "+".join(parts)


# What reaches a control when a coordinate click cannot.
_POINTER_GAP_ROUTE = (
    "act on a control that advertises an accessibility action (click_target "
    "invokes it directly), or use the keyboard: key chords reach a window "
    "bound by window_id, so press the application's shortcut - a find for "
    "its menu item shows it when the application lists its shortcuts, and "
    "empty-state text names some, such as Ctrl+O to open a file"
)

# Why a coordinate click is refused where the display does not deliver it.
_POINTER_GAP_WHY = (
    "coordinate clicks do not reach windows on this display (WSLg's shared "
    "XWayland does not deliver xdotool pointer input)"
)

# What reaches a control with no AT-SPI action when the pointer cannot:
# click_target needs that same action, so only the keyboard is left.
_KEYBOARD_INSTEAD_ROUTE = (
    "click_target cannot help: it invokes the AT-SPI action this control "
    "lacks. Use the keyboard - key chords reach a window bound by "
    "window_id - and press the application's shortcut for this control: a "
    "find for the menu item of the same name shows it when the application "
    "lists its shortcuts, and in GNOME applications Ctrl+O opens a file and "
    "F10 the main menu"
)

# What selects a tab with no AT-SPI action when the pointer cannot: the
# application's own tab-switching menu items, one tab per press.
_TAB_BY_KEYBOARD_ROUTE = (
    "click_target cannot select this tab: it invokes the AT-SPI action the "
    "tab lacks. Use the keyboard - key chords reach a window bound by "
    "window_id - and press the key the application lists for its Previous "
    "Tab or Next Tab menu item once per tab to move (press_key takes "
    "repeat): a find for that menu item shows its key"
)

# Why a GTK 3 push button is pressed with its keyboard focus and Space.
_GTK3_ACTION_FREEZES = (
    "a GTK 3 button is pressed only with its keyboard focus and Space: its "
    "accessibility action runs the button's handler inside the accessibility "
    "call, and a dialog opened that way freezes the application once it is "
    "dismissed"
)

# What does the same as a GTK 3 button that cannot take that press.
_GTK3_BUTTON_ROUTE = (
    "press the shortcut of the menu item of the same name instead - a find "
    "for that menu item shows the shortcut its application publishes"
)

# Why a GTK 3 menu item is activated only from the keyboard.
_GTK3_MENU_ITEM_ACTION_FREEZES = (
    "a GTK 3 menu item is activated only from the keyboard: its accessibility "
    "action runs the item's handler inside the accessibility call, and a "
    "dialog opened that way freezes the application once it is dismissed"
)

# The keyboard route to a GTK 3 menu item that publishes no shortcut, and no
# menu path whose letters reach it alone.
_GTK3_MENU_KEYS_ROUTE = (
    "reach it with press_key instead: F10 opens the menu bar, Right moves to "
    "the item's menu and Down to the item - repeat presses a key several "
    "times in one call - and Return activates it"
)


class InputMixin:
    """Click, type, scroll, hover, drag — all input injection."""

    # xdotool mouse-button ids; semantic names mirror the Windows/pyautogui API
    _BUTTON_IDS = {"left": "1", "middle": "2", "right": "3"}

    def _refuse_xdotool_for_native_wayland(
        self, context: str, *, route: str = ""
    ) -> None:
        """Fail closed when an xdotool fallback would target a Wayland window.

        L4 rule: xdotool stays X11-only; no X11 input tool is ever used
        against a Wayland session. A native-Wayland AT-SPI attachment has no
        X11 window geometry (see ``_window_geometry``), so screen coordinates
        derived from its tree are window-relative at best — an xdotool click
        would land on whatever X11 sees at those coordinates, a wrong-target
        mutation. Refuse instead.

        ``route`` names the call that does work on this attachment. Agents
        retried these refusals: the
        message said what was missing and never what to do instead, and the
        AT-SPI routes that reach the very same controls were left unnamed.
        """
        if getattr(self, "_window_id", None):
            return
        if getattr(self, "_atspi_window_title", ""):
            message = f"native Wayland AT-SPI attachment: {context}"
            if route:
                message = f"{message}. {route}"
            raise RouteUnavailableError(message, route=route)

    # Every pointer and keyboard primitive below is global X input: it
    # addresses no window, the server routes it wherever focus or the
    # pointer is. No exact route is qualified for it, so it
    # runs only under a best-effort grant, admitted before the first
    # preparation effect, and claims no exact recipient. The guard lives in
    # ``_helpers._xdotool``; the ``check_effect`` calls at each method's top
    # make the refusal precede the preparation the method would otherwise
    # start with.

    def _broker_capture_with_origin(self) -> tuple[Any, Dict[str, int]]:
        """Capture a fallback frame and retain its screen-coordinate origin."""
        screenshot = self._capture_window_screen()
        receipt = getattr(self, "_last_capture_result", None)
        origin = getattr(receipt, "frame_origin", None) if receipt else None
        if (
            receipt is not None
            and getattr(receipt, "provider", "") == "xwd"
            and origin is None
        ):
            raise RuntimeError(
                "xwd capture succeeded but its screen origin is unavailable; "
                "refusing coordinate input"
            )
        origin = origin or {"x": 0, "y": 0}
        return screenshot, {
            "x": int(origin.get("x", 0)),
            "y": int(origin.get("y", 0)),
            "width": int(screenshot.shape[1]),
            "height": int(screenshot.shape[0]),
        }

    def _attached_window_reused(self) -> Optional[str]:
        """Why the attached window's id no longer names it, or ``None``.

        An X11 id outlives its window: the server hands a disconnected
        client's ids to the next client, so the number can name another
        process's window. The owning pid recorded when the window was adopted
        is compared with the pid the id names now; ``None`` when either cannot
        be read (never a guess). An exact native binding keeps its own
        destruction watch, so it is not re-judged here.
        """
        wid = getattr(self, "_window_id", None)
        recorded = getattr(self, "_native_window_pid", None)
        if not wid or not recorded or getattr(self, "_exact_native_anchor", None) is not None:
            return None
        pid_of = getattr(self, "_window_pid", None)
        try:
            current = pid_of(wid) if callable(pid_of) else None
        except Exception:
            current = None
        if current is not None and current != recorded:
            return (
                f"window id {wid} now names a window of another process "
                f"(pid {current}), not the attached window (pid {recorded})"
            )
        return None

    def click_at(
        self,
        x: int,
        y: int,
        *,
        move_delay: float = 0.0,
        button: str = "left",
        clicks: int = 1,
    ) -> str:
        """Click an explicit screen coordinate. Returns 'xdotool'.

        ``button`` accepts the semantic names ``"left"``/``"middle"``/
        ``"right"`` (or the raw xdotool ids ``"1"``/``"2"``/``"3"``).
        ``clicks`` repeats the click that many times with a short gap between
        repeats so the server records distinct events (needed for
        double-click).

        If move_delay > 0, the cursor visibly moves to the target in steps,
        pauses briefly, then clicks — so a human watching can see the action.
        """
        self._refuse_xdotool_for_native_wayland(
            "coordinate clicks require an X11 window",
            route=(
                "Address the control itself: act with "
                '{"type": "click", "target": "<node id from observe/find>"}, '
                '{"type": "click", "name": ..., "role": ...}, or '
                '{"type": "click_target", "query": {...}} - each reaches '
                "this window through AT-SPI"
            ),
        )
        btn = self._BUTTON_IDS.get(str(button), str(button))
        window_id = getattr(self, "_window_id", None)
        # The whole click is admitted before its first preparation effect:
        # the activation below is listed as preparation, and a grant that
        # covers activation but not the button must refuse here, not after
        # the window was raised. The material binds what will actually be
        # clicked: the destination coords, the button AND the count - the
        # loop below multiplies the admitted button by exactly `clicks`,
        # and xdotool's own `--repeat` is refused by the grammar, so no
        # sink can produce more presses than were admitted here. Global X
        # input addresses no window; only a best-effort grant lists it,
        # and it claims no exact recipient.
        clicks = max(1, int(clicks))
        _authority.check_effect(
            _authority.POINTER_BUTTON, detail="coordinate click",
            material={"coords": [int(x), int(y)], "button": btn, "clicks": clicks},
        )
        # On WSLg's shared XWayland, pointer input xdotool injects is not
        # delivered to the window under it: a header-bar Open button and a
        # window's own close button both ignored the click while it
        # reported applied. Refused before anything is pressed, and after
        # the admission above: the probe opens an X connection, which a
        # click no grant covers must never do.
        gap_fn = getattr(self, "_coordinate_pointer_gap", None)
        if callable(gap_fn) and gap_fn():
            raise RouteUnavailableError(
                f"{_POINTER_GAP_WHY}, so this click would report applied without landing",
                route=_POINTER_GAP_ROUTE,
            )
        if window_id and not self._attached_window_reused():
            # Coordinate-backed actions do not receive the implicit focus
            # transfer that an AT-SPI action invocation does.  On WSLg/RDP,
            # xdotool can move and click successfully while the application
            # silently ignores the click because its managed window is not
            # active.  Best-effort activation keeps region, explicit
            # coordinate, and bbox-fallback clicks transactional.  The calls
            # intentionally do not raise: some compositors reject one focus
            # verb while accepting the other, and the pointer action remains
            # a useful fallback.  A window that is gone - or whose id now
            # names another process's window - is never activated in its
            # place: the number is a destination for the click still, but it
            # is no longer the attachment, and raising it would hand focus to
            # a stranger.
            _helpers._xdotool("windowactivate", str(window_id), check=False)
            _helpers._xdotool("windowfocus", str(window_id), check=False)
        if move_delay > 0:
            _helpers._animated_move(int(x), int(y), duration=move_delay)
            time.sleep(0.15)
        else:
            _helpers._xdotool("mousemove", str(int(x)), str(int(y)), check=True)
        for i in range(clicks):
            _helpers._xdotool("click", btn, check=True)
            if i + 1 < clicks:
                time.sleep(0.05)
        return "xdotool"

    def click(
        self,
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        text: str = "",
        index: int = 0,
        visual: str = "",
        confidence: float = 0.8,
        region: Any = None,
        multiscale: bool = False,
        coords: Any = None,
        bbox: Optional[Dict[str, Any]] = None,
        atspi_root_index: Optional[int] = None,
        atspi_index_path: Optional[List[int]] = None,
        **kwargs,
    ) -> str:
        """Click a control, focusing editors without invoking editing commands."""
        # Normalize: text selector means same thing as name (matches Windows backend)
        name = name if name is not None else (text or None)

        # Explicit coordinate click
        if coords is not None:
            x, y = self._parse_coords(coords)
            return self.click_at(x, y)

        # Region click without a template: click the center of the region.
        if region is not None and not visual:
            x = region["left"] + region["width"] // 2
            y = region["top"] + region["height"] // 2
            return self.click_at(x, y)

        # Try tree-based first, with a short retry so slow-starting controls
        # (e.g. the Agent input on a busy headless display) are found.
        acc = None
        tree_keys = [
            automation_id, name is not None, name_re, role, bbox,
            atspi_index_path,
        ]
        if not any(tree_keys) and not visual:
            # Known before dispatch: no selector field can address a
            # control, so retrying cannot help. Typed InputError carries
            # not_applied certainty, as does the searched-but-absent case
            # below: nothing is dispatched either way.
            raise InputError(
                "click selector is empty: no target resolution, selector "
                "field, coordinate, region, or visual template reached the "
                f"backend (automation_id={automation_id!r}, name={name!r}, "
                f"role={role!r})",
                outcome="not_applied",
            )
        if any(tree_keys):
            deadline = time.time() + 5
            while time.time() < deadline:
                try:
                    acc = self._find_single(
                        automation_id=automation_id, name=name, name_re=name_re,
                        role=role, text=text, index=index, bbox=bbox,
                        atspi_root_index=atspi_root_index,
                        atspi_index_path=atspi_index_path,
                        text_discriminator=kwargs.get("text_discriminator"),
                    )
                    break
                except RuntimeError:
                    time.sleep(0.3)

        # Visual fallback: template match on screen
        if not acc and visual:
            return self._visual_click(
                visual, confidence=confidence,
                region=region, multiscale=multiscale,
            )

        if not acc:
            # The search was exhausted and nothing was dispatched: this is
            # certain non-application, not dispatch uncertainty.
            raise InputError(
                f"Control not found and no visual selector: "
                f"automation_id={automation_id!r}, name={name!r}, role={role!r}",
                outcome="not_applied",
            )

        role_norm = normalize_atspi_role(acc.get_role_name() or "")

        action_count = 0
        # An editor's Action list is editing commands, not a primary click:
        # GTK can advertise buffer.delete-line at index zero.
        if role_norm in {"edit", "password edit"}:
            # A grab that applied or may have applied without
            # verified focus is terminal; only a clean miss (decline or
            # pre-dispatch failure) reaches the coordinate tier.
            watermark = _authority.effect_watermark()
            try:
                if _helpers._component_grab_focus(acc):
                    return "atspi_focus"
            except Exception as exc:
                _authority.stop_if_uncertain_since(watermark, exc, "click")
            else:
                _authority.stop_if_uncertain_since(watermark, None, "click")
        # Table cells and rows require row selection semantics rather than
        # action activation (which on GTK4 columnviews does not select the
        # row). A cell in a Table or Selection container refuses
        # there (its selection is index-addressed, never qualified) and never
        # falls through; only an item with neither keeps its own action. The
        # one selection that is dispatched addresses the admitted cell object
        # itself and is proved on it (_helpers._select_addressed_cell).
        elif role_norm in {"table cell", "table row", "row"}:
            if _helpers._native_select(acc):
                return "atspi_selection"
            if _helpers._action_count_strict(acc) > 0:
                action_index = _helpers._primary_action_index(acc)
                if action_index is not None:
                    if not _helpers._do_action(acc, action_index):
                        raise RuntimeError(
                            "Control advertised an AT-SPI action but exposes no "
                            "callable action method"
                        )
                    return "atspi_action"
        # Other controls retain their primary action. An advertised refusal
        # is final; only zero-action controls continue to coordinate input.
        elif (action_count := _helpers._action_count_strict(acc)) > 0:
            pressed = self._press_gtk3_button(acc, name, role_norm)
            if pressed is not None:
                return pressed
            refused = self._gtk3_menu_item_refusal(acc, name, role_norm)
            if refused is not None:
                raise refused
            action_index = _helpers._primary_action_index(acc)
            if action_index is not None:
                if not _helpers._do_action(acc, action_index):
                    raise RuntimeError(
                        "Control advertised an AT-SPI action but exposes no "
                        "callable action method"
                    )
                return "atspi_action"

        # Why this click falls to the pointer, and what reaches the control
        # without it. Both depend on what the control is, and `role_norm`
        # above already knows. A single select_row sentence for every
        # zero-action control misfires on a text edit whose grab_focus was
        # swallowed (that branch falls through to here), where select_row
        # answers "this control is not in a row of its parent"; and the
        # "advertises no AT-SPI action" reason is unverified on the edit and
        # row branches, which never compute `action_count`.
        #
        # These are two different axes. The reason names what was actually
        # attempted above; the route names what select_row can reach, which
        # is a wider set - a list item is a row to the row walk but takes the
        # action branch here, so it never attempted a selection. Any other
        # control is left with the keyboard, and which keyboard route exists
        # depends on the binding.
        if role_norm in {"table cell", "table row", "row"}:
            reason = "this row's AT-SPI selection did not apply"
        elif role_norm in {"edit", "password edit"}:
            reason = "this control refuses AT-SPI focus"
        else:
            reason = "this control advertises no AT-SPI action"
        route: Optional[str] = None
        if role_norm in {"edit", "password edit"}:
            route = (
                "type with the same query writes through AT-SPI EditableText "
                "and verifies the readback, which needs no focus click"
            )
        elif role_norm in ROW_ADDRESSABLE_ROLES:
            route = (
                'act with {"type": "select_row", "query": {...}} (the same '
                "query that named this row) selects a list or table row "
                "through AT-SPI Selection"
            )

        # Tier 2: xdotool coordinate click — screen-authoritative
        # coordinates only; a window-local (0, 0) provider answer must fail
        # closed instead of clicking wherever the window happens to be.
        bbox = self._authoritative_screen_bounds(acc)
        if bbox:
            cx = bbox["left"] + bbox["width"] // 2
            cy = bbox["top"] + bbox["height"] // 2
            try:
                return self.click_at(cx, cy)
            except RouteUnavailableError as refused:
                if refused.route != _POINTER_GAP_ROUTE:
                    raise
                # The display does not deliver the pointer click this control
                # fell back to. Name the control and why it needed the
                # pointer: the generic refusal sent the agent back to
                # click_target, the very call that fell back here.
                label = f"'{name}' ({role_norm})" if name else f"this {role_norm or 'control'}"
                tab = role_norm == "tab item"
                raise RouteUnavailableError(
                    f"{label}: {reason}, so its click needs the pointer, and "
                    f"{_POINTER_GAP_WHY}; nothing was clicked"
                    + (_helpers._selected_tab_clause(acc) if tab else ""),
                    route=_TAB_BY_KEYBOARD_ROUTE if tab else (route or _KEYBOARD_INSTEAD_ROUTE),
                ) from refused
        # The coordinate tier is a pointer route; on a native Wayland
        # attachment it cannot exist, and saying "no bounding box" for a
        # control whose bbox the agent just read is the wrong reason
        # (a chooser sidebar list item).
        self._refuse_xdotool_for_native_wayland(
            f"{reason}, and its coordinate click is a pointer route",
            route=route or (
                "act on a control that advertises an action invokes it "
                "directly, or in a cell started with --keyboard-input use "
                "compositor_focus and an advertised chord"
            ),
        )

        # Certain non-application only when no dispatch path ran at all:
        # an ordinary control that advertised zero actions and exposes no
        # screen bounds. A swallowed grab_focus (edit) or a refused
        # selection (table cell/row) may have sent input, so those stay
        # untyped and the executor boundary keeps them unknown.
        if (
            action_count == 0
            and role_norm not in {"edit", "password edit"}
            and role_norm not in {"table cell", "table row", "row"}
        ):
            raise InputError(
                "Control has no action interface and no bounding box",
                outcome="not_applied",
            )
        raise RuntimeError("Control has no action interface and no bounding box")

    def _press_gtk3_button(
        self, acc: Any, name: Optional[str], role_norm: Optional[str] = None,
    ) -> Optional[str]:
        """Press a GTK 3 push button with its keyboard focus and Space.

        ``None`` when this route does not apply, and the caller presses the
        control through its accessibility action as before: the control is
        not a GTK 3 push button, or the binding has no native window a key
        can reach (a frame bound through accessibility alone has no other
        route).

        A GTK 3 button's accessibility action emits ``clicked`` inside the
        accessibility call, so a handler that opens a modal dialog runs the
        dialog's loop there, and once that dialog is dismissed the
        application never answers again while any accessibility client
        listens for events (Mousepad 0.7: 9 of 9 tries with a listener, 0 of
        3 without; the same dialog opened by Ctrl+Shift+S closed normally).
        Space on the focused button emits ``clicked`` from the application's
        own event loop instead.

        A button that is not showing (Mousepad's hidden toolbar Save As) or
        cannot take keyboard focus cannot take that press: it is refused
        before anything is sent, naming the keyboard route that does the
        same. Focus is verified before Space is pressed, as Space reaches
        whatever holds focus.
        """
        if not getattr(self, "_window_id", None):
            return None
        if role_norm is None:
            role_norm = normalize_atspi_role(acc.get_role_name() or "")
        if role_norm != "button" or not _helpers._gtk3_control(acc):
            return None
        if not name:
            try:
                name = str(acc.get_name() or "")
            except Exception:
                name = ""
        label = f"'{name}' ({role_norm})" if name else f"this {role_norm}"
        from ...discover.linux import _get_states

        # A state set that cannot be read decides nothing here: the focus
        # readback below still gates the key.
        states = set(_get_states(acc))
        if states and not states & {"sensitive", "enabled"}:
            raise InputError(f"{label} is disabled; nothing was clicked", outcome="not_applied")
        for absent, why in (("showing", "is not showing"), ("focusable", "cannot take keyboard focus")):
            if states and absent not in states:
                raise RouteUnavailableError(
                    f"{label} {why}, and {_GTK3_ACTION_FREEZES}; nothing was clicked",
                    route=_GTK3_BUTTON_ROUTE,
                    code=BUTTON_NOT_PRESSABLE,
                )
        key = _authority.BUTTON_PRESS_KEY
        # The whole press is admitted before the focus it starts with: a
        # grant that covers the focus but not the key refuses here, before
        # focus moved.
        _authority.check_effect(
            _authority.KEYBOARD_KEY, detail="button press", material={"key": key},
        )
        watermark = _authority.effect_watermark()
        try:
            focused = _helpers._component_grab_focus(acc)
        except Exception as exc:
            _authority.stop_if_uncertain_since(watermark, exc, "click")
            raise
        if not focused and not _helpers._component_is_focused(acc):
            # A grab that applied and never read back stops the operation
            # unknown; a declined one moved nothing.
            _authority.stop_if_uncertain_since(watermark, None, "click")
            raise InputError(
                f"{label} did not take keyboard focus, so Space was not "
                "pressed; nothing was clicked",
                outcome="not_applied",
            )
        self.press_key(key)
        return f"focus+xdotool_key:{key}"

    def _gtk3_menu_item_refusal(
        self, acc: Any, name: Optional[str], role_norm: Optional[str] = None,
    ) -> Optional[RouteUnavailableError]:
        """Why a GTK 3 menu item is not activated through its action, or ``None``.

        ``None`` when this does not apply, and the caller invokes the item's
        action as before: the control is not a GTK 3 menu item, it is an
        option of a combo box (choosing one selects a value and runs no
        command), or the binding has no native window a key can reach.

        A GTK 3 menu item's accessibility action runs its handler inside the
        accessibility call, as a button's does: Mousepad's File > Save As...
        opened the Save dialog that way, and Mousepad froze once the dialog
        was dismissed (1 of 1 try). Its shortcut, its menu path or the menu
        bar's keys run the handler from the application's own event loop.
        Mousepad's toggles read as plain menu items, so every item is refused
        alike, naming the shortcut it publishes, else the menu path its letters
        reach it by alone (Alt+V, then t), else the menu bar's keys; ``keys``
        carries the first two as data.
        """
        if not getattr(self, "_window_id", None):
            return None
        if role_norm is None:
            role_norm = normalize_atspi_role(acc.get_role_name() or "")
        if role_norm != "menu item" or not _helpers._gtk3_control(acc):
            return None
        if _helpers._inside_combo_box(acc):
            return None
        from ...discover.linux import _get_shortcut

        try:
            raw_role = str(acc.get_role_name() or "")
            label = str(name or acc.get_name() or "").strip()
        except Exception:
            raw_role, label = "", str(name or "").strip()
        key = _get_shortcut(acc, raw_role, _helpers._action_names(acc), label)
        shown = f"'{label}' ({role_norm})" if label else f"this {role_norm}"
        if key:
            return RouteUnavailableError(
                f"{shown}: {_GTK3_MENU_ITEM_ACTION_FREEZES}; its shortcut is "
                f"{key}, and nothing was activated",
                route=f'act with {{"type": "press_key", "key": "{key}"}}, the shortcut this item lists',
                code=MENU_ITEM_KEYBOARD_ONLY,
                keys=(key,),
            )
        path = _helpers._menu_path_keys(acc)
        if path:
            presses = ", then ".join(f'{{"type": "press_key", "key": "{press}"}}' for press in path)
            return RouteUnavailableError(
                f"{shown}: {_GTK3_MENU_ITEM_ACTION_FREEZES}; it publishes no "
                f"shortcut, its menu path is {' then '.join(path)}, and nothing was activated",
                route=f"act with {presses}: the menu path this item lists, each letter lower-case as written",
                code=MENU_ITEM_KEYBOARD_ONLY,
                keys=path,
            )
        return RouteUnavailableError(
            f"{shown}: {_GTK3_MENU_ITEM_ACTION_FREEZES}; it publishes no "
            "shortcut, and nothing was activated",
            route=_GTK3_MENU_KEYS_ROUTE,
            code=MENU_ITEM_KEYBOARD_ONLY,
        )

    def hover_at(self, x: int, y: int, *, move_delay: float = 0.0) -> str:
        """Move the cursor to an explicit screen coordinate. Returns 'xdotool'.

        If move_delay > 0, the cursor visibly glides to the target.
        """
        self._refuse_xdotool_for_native_wayland(
            "pointer motion requires an X11 window",
            route=(
                "Hover is a coordinate-only effect here; act with "
                '{"type": "click", "target": ...} or {"type": "click", '
                '"name": ..., "role": ...} invokes the control '
                "directly, and observe already reports the tree without a "
                "hover"
            ),
        )
        _authority.check_effect(
            _authority.POINTER_MOTION, detail="pointer motion",
            material={"coords": [int(x), int(y)]},
        )
        if move_delay > 0:
            _helpers._animated_move(int(x), int(y), duration=move_delay)
        else:
            _helpers._xdotool("mousemove", str(int(x)), str(int(y)), check=True)
        return "xdotool"

    def control_coords(self, **sel: Any) -> Dict[str, int]:
        """Resolve a semantic selector to a control's bbox center.

        Used by button-aware click variants (double/right-click) that must
        reach a coordinate but cannot go through the AT-SPI Action interface
        (which only fires a single left invoke). Raises if no control is
        found or it has no bounding box.

        A native Wayland attachment has no coordinate route at all, so it
        refuses here — before bounds are read — with the same route hint as
        every other pointer primitive. Reading bounds first produced
        "Control has no bounding box" for a row whose bbox the message
        itself printed.
        """
        self._refuse_xdotool_for_native_wayland(
            "double-click and right-click are pointer coordinate routes",
            route=(
                'act with {"type": "click", "name": ..., "role": ...} selects '
                "the control through AT-SPI; a dialog's own button (for "
                'example {"type": "click", "name": "Open", "role": "button"}) '
                "then continues"
            ),
        )
        acc = self._find_single(**sel)
        bbox = self._authoritative_screen_bounds(acc)
        if not bbox or not bbox.get("width") or not bbox.get("height"):
            raise RuntimeError(f"Control has no bounding box: {sel}")
        return {
            "x": bbox["left"] + bbox["width"] // 2,
            "y": bbox["top"] + bbox["height"] // 2,
        }

    def hover(
        self,
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        text: str = "",
        index: int = 0,
        visual: str = "",
        confidence: float = 0.8,
        region: Any = None,
        multiscale: bool = False,
        coords: Any = None,
        **kwargs,
    ) -> str:
        """Hover over a control. Returns the method used.

        Same selector cascade as click(), but only moves the cursor; it does not
        press the mouse button. Useful for revealing tooltips, hover states, or
        moving the cursor off a scrollbar that covers content.
        """
        name = name if name is not None else (text or None)

        if coords is not None:
            x, y = self._parse_coords(coords)
            return self.hover_at(x, y)

        if region is not None and not visual:
            x = region["left"] + region["width"] // 2
            y = region["top"] + region["height"] // 2
            return self.hover_at(x, y)

        acc = None
        tree_keys = [automation_id, name is not None, name_re, role]
        if not any(tree_keys) and not visual:
            # Same known-before-dispatch certainty as click(): no selector
            # field can address a control, so retrying cannot help.
            raise InputError(
                "hover selector is empty: no target resolution, selector "
                "field, coordinate, region, or visual template reached the "
                f"backend (automation_id={automation_id!r}, name={name!r}, "
                f"role={role!r})",
                outcome="not_applied",
            )
        if any(tree_keys):
            try:
                acc = self._find_single(
                    automation_id=automation_id, name=name, name_re=name_re,
                    role=role, text=text, index=index,
                )
            except RuntimeError:
                pass

        if not acc and visual:
            # The tree search above is read-only, so a mixed selector whose
            # control exists still takes the semantic route. Only the
            # pixel-derived branch is refused, and before it captures a frame
            # or moves the pointer.
            require_unbound_visual_input(self)
            from ...vision import find_visual_in
            try:
                screenshot = self._capture_window_xwd()
                geo = self._fresh_window_geometry()
            except RuntimeError:
                screenshot, geo = self._broker_capture_with_origin()

            match = find_visual_in(
                visual, screenshot,
                confidence=confidence, region=region,
            )
            if not match:
                # Nothing was dispatched: certain non-application.
                raise InputError(
                    f"Visual match not found: {visual} (confidence={confidence})",
                    outcome="not_applied",
                )
            self.hover_at(match["center_x"] + geo["x"], match["center_y"] + geo["y"])
            return f"visual:{match['confidence']:.2f}"

        if not acc:
            # The search was exhausted and nothing was dispatched: this is
            # certain non-application, not dispatch uncertainty.
            raise InputError(
                f"Control not found and no visual selector: "
                f"automation_id={automation_id!r}, name={name!r}, role={role!r}",
                outcome="not_applied",
            )

        bbox = self._authoritative_screen_bounds(acc)
        if bbox:
            cx = bbox["left"] + bbox["width"] // 2
            cy = bbox["top"] + bbox["height"] // 2
            self.hover_at(cx, cy)
            return "xdotool"

        # Nothing was dispatched on the way here — hover only moves the
        # cursor after bounds resolve — so this miss is certain.
        raise InputError(
            "Control has no bounding box",
            outcome="not_applied",
        )

    def hover_text(
        self,
        text: str = "",
        confidence: float = 0.5,
        region: Any = None,
        index: int = 0,
        offset: Any = None,
        **kwargs,
    ) -> Dict[str, Any]:
        """Hover over text found via OCR. Returns method + match dict.

        Refused on an attachment before any capture or pointer motion: an
        OCR match is a screen point, not a recipient (see
        :mod:`src.backends.visual_policy`).
        """
        require_unbound_visual_input(self)
        from ...vision.ocr import find_text, safe_click_point


        try:
            screenshot = self._capture_window_xwd()
            geo = self._fresh_window_geometry()
        except RuntimeError:
            screenshot, geo = self._broker_capture_with_origin()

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

        # Safe interior point: the click is calculated to stay inside the
        # matched text box (a supplied offset is clamped into its interior)
        # and refuses when no interior exists.
        shot_h, shot_w = screenshot.shape[:2]
        click_x, click_y = safe_click_point(
            match, offset, frame_size=(shot_w, shot_h)
        )

        screen_x = click_x + geo["x"]
        screen_y = click_y + geo["y"]
        self.hover_at(screen_x, screen_y)
        match_screen = dict(match)
        match_screen["center_x"] = screen_x
        match_screen["center_y"] = screen_y
        match_screen["left"] += geo["x"]
        match_screen["top"] += geo["y"]
        match_screen["right"] += geo["x"]
        match_screen["bottom"] += geo["y"]

        return {
            "method": f"ocr:{match['confidence']:.2f}",
            "match": match_screen,
            "center_x": screen_x,
            "center_y": screen_y,
        }

    def scroll(
        self,
        direction: str = "down",
        amount: int = 3,
        automation_id: str = "",
        name: Optional[str] = None,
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

        Maps direction to xdotool mouse buttons:
          up    -> button 4
          down  -> button 5
          left  -> button 6
          right -> button 7
        """
        self._refuse_xdotool_for_native_wayland(
            "mouse-wheel input requires an X11 window",
            route=(
                "Use scroll_into_view with the target's node id or query: it "
                "scrolls through the scroller's own AT-SPI interface and "
                "re-observes"
            ),
        )
        direction_map = {
            "up": "4",
            "down": "5",
            "left": "6",
            "right": "7",
        }
        button = direction_map.get(direction, "5")
        _authority.check_effect(
            _authority.POINTER_WHEEL, detail="mouse-wheel input",
            material={"direction": direction, "amount": amount},
        )

        # Move the pointer to where the wheel turns, if one is named.
        wheel_point: Optional[Tuple[int, int]] = None
        if coords is not None:
            x, y = self._parse_coords(coords)
            wheel_point = (x, y)
        elif any([automation_id, name is not None, name_re, role, visual]):
            center = self.control_coords(
                automation_id=automation_id,
                name=name,
                name_re=name_re,
                role=role,
                text=text,
                index=index,
                **kwargs,
            )
            wheel_point = (int(center["x"]), int(center["y"]))

        if wheel_point is not None:
            _helpers._xdotool("mousemove", str(wheel_point[0]), str(wheel_point[1]), check=True)
        for step in range(max(1, amount)):
            # Wheel steps are pointer buttons 4-7 to X; the grant lists them
            # as the wheel effect, which the guard records per step.
            _helpers._xdotool("click", button, check=True)
            time.sleep(0.02)

        return "xdotool"

    def _parse_coords(self, coords: Any) -> tuple[int, int]:
        """Normalize a coords selector to (x, y)."""
        if isinstance(coords, (list, tuple)) and len(coords) == 2:
            return int(coords[0]), int(coords[1])
        if isinstance(coords, dict) and "x" in coords and "y" in coords:
            return int(coords["x"]), int(coords["y"])
        raise ValueError(
            f"Invalid coords selector: {coords!r}. "
            "Expected [x, y] or {{'x': x, 'y': y}}."
        )

    def _visual_click(
        self,
        template_path: str,
        confidence: float = 0.8,
        region: Any = None,
        multiscale: bool = False,
    ) -> str:
        """Click at a template match location using xdotool. Returns 'visual'.

        When the display can't be captured full-screen (e.g. RDP/composited),
        we capture the target window directly and add its screen offset so
        xdotool clicks at the right screen coordinates.

        Refused on an attachment before any capture, match or pointer effect:
        a template match yields a screen point, and nothing here binds that
        point to the attached window as the click's recipient (see
        :mod:`src.backends.visual_policy`).
        """
        require_unbound_visual_input(self)
        from ...vision import find_visual_in

        # Bind the window-local frame to a fresh screen origin. If either side
        # cannot be proven, fall back to the broker's receipt-bound pair;
        # never combine a successful capture with an invented (0, 0) origin.
        try:
            screenshot = self._capture_window_xwd()
            geo = self._fresh_window_geometry()
        except RuntimeError:
            screenshot, geo = self._broker_capture_with_origin()

        match = find_visual_in(
            template_path,
            screenshot,
            confidence=confidence,
            region=region,
        )
        if not match:
            # Nothing was dispatched: certain non-application.
            raise InputError(
                f"Visual match not found: {template_path} "
                f"(confidence={confidence})",
                outcome="not_applied",
            )

        # Adjust match coordinates by window screen offset
        screen_x = match["center_x"] + geo["x"]
        screen_y = match["center_y"] + geo["y"]

        self.click_at(screen_x, screen_y)
        return f"visual:{match['confidence']:.2f}"

    def ocr_click(
        self,
        text: str = "",
        confidence: float = 0.5,
        region: Any = None,
        index: int = 0,
        offset: Any = None,
        require_unique: bool = False,
        **kwargs,
    ) -> Dict[str, Any]:
        """Click text found via OCR. Returns method + match dict.

        Captures the target window directly (xwd) when possible so it works on
        RDP/composited displays, then maps the detected text coordinates back
        to screen coordinates using the window client-area origin.

        Refused on an attachment before any capture, match or pointer effect:
        the match yields a screen point, not the attached window as the
        click's recipient (see :mod:`src.backends.visual_policy`).
        """
        require_unbound_visual_input(self)
        from ...vision.ocr import (
            OcrTextNotFoundError,
            find_text,
            safe_click_point,
        )

        # Prefer window-local capture; fall back to full-screen capture
        try:
            screenshot = self._capture_window_xwd()
            geo = self._fresh_window_geometry()
        except RuntimeError:
            screenshot, geo = self._broker_capture_with_origin()

        # Translate screen-absolute region to window-relative.
        # click_text regions use screen-absolute coordinates (matching
        # screen_bbox in the scene); the captured screenshot is window-relative.
        if region and isinstance(region, dict) and (geo.get("x", 0) or geo.get("y", 0)):
            region = {
                "left": region.get("left", 0) - geo.get("x", 0),
                "top": region.get("top", 0) - geo.get("y", 0),
                "width": region.get("width", 0),
                "height": region.get("height", 0),
            }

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

        # Safe interior point: the click is calculated to stay inside the
        # matched text box (a supplied offset is clamped into its interior)
        # and refuses when no interior exists.
        shot_h, shot_w = screenshot.shape[:2]
        click_x, click_y = safe_click_point(
            match, offset, frame_size=(shot_w, shot_h)
        )

        screen_x = click_x + geo["x"]
        screen_y = click_y + geo["y"]
        self.click_at(screen_x, screen_y)

        # Return screen-absolute coordinates for annotations/traces
        match_screen = dict(match)
        match_screen["center_x"] = screen_x
        match_screen["center_y"] = screen_y
        match_screen["left"] += geo["x"]
        match_screen["top"] += geo["y"]
        match_screen["right"] += geo["x"]
        match_screen["bottom"] += geo["y"]

        return {
            "method": f"ocr:{match['confidence']:.2f}",
            "match": match_screen,
            "center_x": screen_x,
            "center_y": screen_y,
        }

    def press_key(self, key: str = "", repeat: int = 1) -> str:
        """Press a single key or key combination at the current focus,
        ``repeat`` times.

        Supports xdotool key names such as Return, Escape, Tab, ctrl+a,
        alt+F4, etc.
        """
        if not key:
            raise ValueError("key is required")
        # The guard checks attachment shape only (see
        # _refuse_xdotool_for_native_wayland), so it cannot claim anything
        # about a portal RemoteDesktop consent it never queried; and `type`
        # with a *key* submit re-dispatches this very call
        # (session_act.py: sub_action = {"type": "press_key", ...}), so the
        # generic "type with submit" arm was self-defeating here. Name the
        # button form, which activates through act click, and the opt-in
        # chord route.
        self._refuse_xdotool_for_native_wayland(
            "keyboard injection requires an X11 window",
            route=(
                "A frame binding has no keyboard route. If `windows` lists "
                "this frame's window with a native window_id, attach "
                "{window_id: <that id>, title: <this frame's label>, "
                "atspi_root: <root>, atspi_path: <path>}: one paired binding "
                "then carries key chords (on the native window) and "
                "accessibility targets (on this frame) - the pairing is your "
                "choice, and it is not proven to be the native window. "
                "Otherwise every keyboard shortcut "
                "has a control behind it: act with {\"type\": \"click\", "
                "\"target\": ...} (or {\"type\": \"click\", \"name\": ..., "
                "\"role\": ...}) on the menu or button that the shortcut "
                "would trigger (find and observe list them), or type with "
                "submit.button to enter text and activate in one call - a "
                "submit.key re-enters this same refusal. In a cell started "
                "with --keyboard-input, compositor_focus then compositor_key "
                "sends one advertised chord"
            ),
        )
        # Global keyboard input reaches whichever window holds focus. No
        # exact route exists for it; a best-effort grant admits
        # it as such, and nothing releases modifiers VT-CU did not press:
        # xdotool's --clearmodifiers is a blanket release, so it is gone.
        # The chord itself is the material: a grant admitted for another key
        # refuses here before anything is pressed. So is the count, as a
        # coordinate click's is: the loop below presses the admitted key
        # exactly `repeat` times, and xdotool's own `--repeat` is refused by
        # the grammar, so no sink presses more than was admitted here.
        repeat = max(1, int(repeat))
        _authority.check_effect(
            _authority.KEYBOARD_KEY, detail="keyboard input", material={"key": key, "repeat": repeat},
        )
        chord = xdotool_chord(key)
        for press in range(repeat):
            _helpers._xdotool("key", chord, check=True)
            if press + 1 < repeat:
                time.sleep(0.05)
        return "xdotool"

    def type_text(self, text: str = "") -> str:
        """Type text at the current cursor position."""
        self._refuse_xdotool_for_native_wayland(
            "keystroke injection requires an X11 window",
            route=(
                "Use the type tool: it writes through AT-SPI EditableText "
                "and verifies the readback, which works on this attachment"
            ),
        )
        # The paste route writes the clipboard (an effect every client of
        # the display sees) before the chord; both are admitted up front so
        # a grant that covers neither refuses before the clipboard changes.
        _authority.check_effect(
            _authority.KEYBOARD_TEXT, detail="text input", material={"text": text},
        )
        if "\n" in text or len(text) > 200:
            if shutil.which("xclip"):
                _authority.check_effect(
                    _authority.KEYBOARD_KEY, detail="paste chord",
                    material={"key": "ctrl+v"},
                )
                previous_clipboard = _helpers._read_clipboard_text()
                with _authority.effect(
                    _authority.CLIPBOARD_WRITE, detail="xclip -loops 1",
                    material={"text": text},
                ) as permit:
                    proc = subprocess.Popen(
                        ["xclip", "-selection", "clipboard", "-loops", "1"],
                        stdin=subprocess.PIPE,
                        text=True,
                    )
                    assert proc.stdin is not None
                    proc.stdin.write(text)
                    proc.stdin.close()
                    # This execution now owns the value it wrote, and binds
                    # the text it displaced; that record is what authorizes
                    # the restore below - of that preimage, and nothing else.
                    permit.acquired("clipboard", "clipboard", state=text,
                                    preimage=previous_clipboard)
                time.sleep(0.1)
                try:
                    _helpers._xdotool("key", "ctrl+v", check=True)
                    proc.wait(timeout=2)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                    # Owned cleanup: this execution wrote the clipboard, so
                    # restoring it releases VT-CU's own state; the guard
                    # withholds it otherwise (a concurrent copy survives) and
                    # the method string names the refusal.
                    restored = _helpers._restore_clipboard_text(previous_clipboard)
                if restored:
                    return "xclip_paste:clipboard_restored"
                withheld_code = _helpers._clipboard_restore_receipt().get("code", "unknown")
                return f"xclip_paste:clipboard_restore_withheld:{withheld_code}"

        _helpers._xdotool("type", "--", text, check=True)
        return "xdotool"

    def drag(
        self,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        *,
        move_delay: float = 0.0,
    ) -> str:
        """Drag from one screen coordinate to another with the left button.

        The pointer pauses after press and glides to the destination —
        real motion is required for drag-and-drop to register. Returns
        'xdotool'.
        """
        self._refuse_xdotool_for_native_wayland(
            "pointer drag requires an X11 window",
            route=(
                "No AT-SPI drag route exists on this attachment: drive the "
                "control's own affordances instead - act with "
                '{"type": "click", "name": ..., "role": ...} on its buttons, '
                "or type "
                "into the target field"
            ),
        )
        x1, y1, x2, y2 = int(x1), int(y1), int(x2), int(y2)
        # The drag path points are motion; the press/release is the button
        # effect. The endpoints are bound material now: corners admission
        # normalized as absolute (identity / relative:false resolution)
        # compare here, corners the executor resolved through a window
        # origin or a control bbox are recorded, and the presented
        # drag_delta is the origin-invariant dimension either way.
        # Intermediate `motion_to` waypoints stay record-only (residual).
        _authority.check_effect(
            _authority.POINTER_BUTTON, detail="pointer drag",
            material={"button": "1", "x1": x1, "y1": y1, "x2": x2, "y2": y2},
        )
        _helpers._xdotool("mousemove", str(x1), str(y1), check=True)
        _helpers._xdotool("mousedown", "1", check=True)
        try:
            time.sleep(0.1)
            _helpers._animated_move(x2, y2, duration=max(0.3, float(move_delay)))
        finally:
            # Owned cleanup: the press above is this execution's own, so the
            # release is authorized as cleanup of exactly that button. If the
            # press never landed, ownership is absent: the release is refused
            # and withheld (never a blanket release of a user-held button);
            # the original refusal, not the withheld cleanup, is the error.
            try:
                _helpers._xdotool("mouseup", "1", check=True)
            except _authority.AuthorityRefusedError:
                pass
        return "xdotool"

    def click_tab(
        self,
        value: str = "",
        automation_id: str = "",
        name: Optional[str] = None,
        name_re: str = "",
        role: str = "",
        index: int = 0,
        **kwargs,
    ) -> str:
        """Click a tab by name, with geometric text-match and index fallbacks."""
        from ...discover.linux import _get_bounds

        tab_role = role or "tab item"
        acc = None

        if self._bound_recipient() is not None:
            # The grant bound ONE tab at admission. That tab is
            # clicked or nothing is: no text-geometry match and no index
            # choice among every tab in the tree ever stands in for it, and a
            # value naming another tab is refused, not searched for.
            acc = self._find_single(name=value or None, role=tab_role, index=index)
            try:
                bound_name = acc.get_name() or ""
            except Exception:
                bound_name = ""
            if value and bound_name != value:
                raise InputError(
                    f"click_tab value {value!r} does not name the admission-bound tab "
                    f"({bound_name!r}); a bound tab is never exchanged for another tab",
                    outcome="not_applied",
                )
            return self._click_resolved_tab(acc)

        # Tier 0: direct name match
        if value:
            try:
                candidate = self._find_single(
                    name=value, role=tab_role, index=index,
                )
                cand_name = ""
                try:
                    cand_name = candidate.get_name() or ""
                except Exception:
                    pass
                if cand_name == value:
                    acc = candidate
            except RuntimeError:
                pass

        # Tier 1: geometric text-match — find text node matching value,
        # then find the tab item whose bbox contains that text's center.
        if acc is None and value:
            acc = self._find_tab_by_text(value, tab_role)

        # Tier 2: index-based — Nth tab item sorted by screen position. Only
        # when the request names no tab at all: the index is
        # then the whole of what was admitted. A named tab that no tier found
        # is refused, never replaced by whichever tab sits at that index.
        if acc is None and not value:
            all_tabs = self._find_controls(role=tab_role)
            if all_tabs:
                def _tab_pos(a: Any) -> Tuple[int, int]:
                    b = _get_bounds(a)
                    if not b:
                        return (999999, 999999)
                    return (b["top"], b["left"])
                all_tabs.sort(key=_tab_pos)
                idx = min(index, len(all_tabs) - 1)
                acc = all_tabs[idx]

        if acc is None:
            raise RuntimeError(
                f"No tab item found for value={value!r} index={index}"
            )
        return self._click_resolved_tab(acc)

    def _click_resolved_tab(self, acc: Any) -> str:
        # Execute the semantic action. An advertised refusal must never turn
        # into a synthetic click on the tab's coordinates.
        if _helpers._action_count_strict(acc) > 0:
            action_index = _helpers._primary_action_index(
                acc, preferred=("select", "click", "press", "activate")
            )
            if action_index is None or not _helpers._do_action(acc, action_index):
                raise RuntimeError(
                    "Tab advertised an AT-SPI action but exposes no callable "
                    "action method"
                )
            return "atspi_action"

        bbox = self._authoritative_screen_bounds(acc)
        if bbox:
            cx = bbox["left"] + bbox["width"] // 2
            cy = bbox["top"] + bbox["height"] // 2
            return self.click_at(cx, cy)

        raise RuntimeError("Tab has no action interface and no bbox")

    def _find_tab_by_text(
        self, value: str, tab_role: str,
    ) -> Optional[Any]:
        """Find a tab item by matching visible text in geometrically-overlapping nodes."""
        from ...discover.linux import _get_bounds

        norm_value = re.sub(r"[^\w]", "", value).lower()
        if not norm_value:
            return None

        all_tabs = self._find_controls(role=tab_role)
        if not all_tabs:
            return None

        tab_bboxes: List[Tuple[Any, Dict[str, int]]] = []
        for tab in all_tabs:
            b = _get_bounds(tab)
            if b and b["width"] > 0 and b["height"] > 0:
                tab_bboxes.append((tab, b))
        if not tab_bboxes:
            return None

        clean_re = re.compile(r"^[^\w]+", re.UNICODE)
        for _node, _role, node_name, _auto_id in self._walk_tree_entries():
            if not node_name:
                continue
            cleaned = clean_re.sub("", node_name).strip()
            norm_name = re.sub(r"[^\w]", "", cleaned).lower()
            # The label must BE the value (modulo decoration),
            # not merely contain it or be contained by it - "B" is not "Bee".
            if norm_name != norm_value:
                continue
            text_bbox = _get_bounds(_node)
            if not text_bbox or text_bbox["width"] <= 0:
                continue
            cx = text_bbox["left"] + text_bbox["width"] / 2
            cy = text_bbox["top"] + text_bbox["height"] / 2
            for tab, tb in tab_bboxes:
                if (tb["left"] - 4 <= cx <= tb["left"] + tb["width"] + 4
                        and tb["top"] - 4 <= cy <= tb["top"] + tb["height"] + 4):
                    return tab
        return None
