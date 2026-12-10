"""
UIA element-resolution mixin for the Windows backend.

Parallel to ``src/backends/linux/atspi.py``. Houses the
selector cascade (``automation_id`` → ``name`` → ``role+index``
→ ``class_name+index``), the UIA pattern actions (Invoke,
Value, Toggle, ExpandCollapse, RangeValue, SelectionItem),
DataGrid helpers, and the visual fallback path.

The mixin is **pure**: every method is a thin wrapper around
``uiautomation.Control``. The lazy UIA import lives in
``_helpers``; this module only references it via
``_helpers._import_uia()``.
"""
from __future__ import annotations

import re
import time
from typing import Any, Callable, Dict, List, Mapping, NoReturn, Optional, Tuple

from ...platform import authority
from ...platform.contracts import AuthorityRefusedError, InputError
from ...platform.dispatch_scope import (
    AUXILIARY,
    YES,
    mark,
    record_unresolved,
)
from ..roles import normalize_role_name
from ..visual_policy import require_unbound_visual_input
from . import _helpers
from . import text as _win_text
from ._helpers import _is_protected_refusal

#: The detail every leg, row and admission of the selection replacement names.
_SELECTION_DETAIL = "selection_replacement"

#: The element effects each recipient gate establishes its recipient for: a recipient authority
#: permits only these, so no leg can borrow it for an effect its gate never decided.
_SELECTS = frozenset({authority.UIA_SELECTION})
_INVOKES = frozenset({authority.UIA_INVOKE})
_SCROLLS = frozenset({authority.UIA_SCROLL})
_VALUES = frozenset({authority.UIA_VALUE})
_FOCUSES = frozenset({authority.UIA_FOCUS})
#: A click's arms: SelectionItem Select; Invoke and Toggle.
_CLICKS = _SELECTS | _INVOKES
#: Decided before anything beneath it is read, and authorizing no leg itself.
_NO_EFFECT: frozenset[str] = frozenset()
#: How long a pattern call's own control state is read back, after the provider call returned, before the read
#: stops and leaves the act ``unknown`` (a click's Select and Toggle arms, the toggle action's Toggle, and the
#: focus, expand/collapse, value, row and combo sinks); the same window the executor's toggle verification polls.
_CLICK_READBACK_S = 1.0
_CLICK_READBACK_INTERVAL_S = 0.1
#: UIA ``ToggleState`` values, as a refusal names them.
_TOGGLE_STATES = {0: "off", 1: "on", 2: "indeterminate"}
#: UIA ``ExpandCollapseState`` values, as a refusal names them.
_EXPAND_STATES = {0: "collapsed", 1: "expanded", 2: "partially expanded", 3: "a leaf node"}
#: The detail a row carries once the state its call changes read back as requested (the row's interpreted reply).
_TOGGLE_CHANGED = "uia.TogglePattern.Toggle:toggle_state_changed"
_SELECTION_CONFIRMED = "uia.SelectionItemPattern.Select:item_selected"
_FOCUS_GAINED = "uia.SetFocus:keyboard_focus_gained"
_EXPANDED = "uia.ExpandCollapsePattern.Expand:expanded"
_COLLAPSED = "uia.ExpandCollapsePattern.Collapse:collapsed"
_VALUE_READ_BACK = "uia.ValuePattern.SetValue:value_read_back"
_RANGE_READ_BACK = "uia.RangeValuePattern.SetValue:value_read_back"
#: What an entered Invoke leaves behind, whatever it returned: nothing interprets its reply.
_UNACKNOWLEDGED_INVOKE = (
    "InvokePattern.Invoke returned without a qualified acknowledgement that the {act} took effect, so its "
    "outcome is unknown; the call itself did not fail, and no other tier was tried. Re-observe before acting.")


def _toggle_reading(pattern: Any) -> Optional[int]:
    """The provider's current ``ToggleState`` (0 off, 1 on, 2 indeterminate), or
    ``None`` when it cannot be read. A read, never an effect; it never raises."""
    try:
        return int(pattern.ToggleState)
    except Exception:
        return None


def _selected_reading(pattern: Any) -> Optional[bool]:
    """The item's current ``IsSelected``, or ``None`` when it cannot be read.
    A read, never an effect; it never raises."""
    try:
        return bool(pattern.IsSelected)
    except Exception:
        return None


def _read_back(read: Callable[[], Any], holds: Callable[[Any], bool]) -> Tuple[bool, Any]:
    """Read ``read()`` until ``holds`` accepts a reading or the read-back window
    closes. Returns whether it held and the last reading. Reads only: nothing
    here sends another command to the control."""
    deadline = time.monotonic() + _CLICK_READBACK_S
    while True:
        reading = read()
        if holds(reading):
            return True, reading
        if time.monotonic() >= deadline:
            return False, reading
        time.sleep(_CLICK_READBACK_INTERVAL_S)


def _unconfirmed_toggle(before: Optional[int], after: Optional[int], *, act: str = "click",
                        requested: Optional[bool] = None) -> str:
    """Why a returned Toggle is ``unknown``: the requested state change was not
    read back, and nothing else the call did is known either. ``act`` is the
    action that entered it (a click's Toggle arm, or the toggle action);
    ``requested`` is the state a toggle action named, if it named one."""
    if before is None:
        seen = f"its toggle state could not be read before the {act}, so no change can be confirmed"
    elif after is None:
        seen = "its toggle state could not be read back after it, so no change can be confirmed"
    elif after == before or requested is None:
        seen = (f"its toggle state still reads {_TOGGLE_STATES.get(after, after)} "
                f"{_CLICK_READBACK_S:g} s after it returned, so the requested state change did not happen")
    else:
        seen = (f"its toggle state reads {_TOGGLE_STATES.get(after, after)} {_CLICK_READBACK_S:g} s after it "
                f"returned, not the requested {'on' if requested else 'off'}, so the requested state was not "
                "reached")
    return ("TogglePattern.Toggle returned, but " + seen + f"; whether the {act} had any other effect is "
            "unknown, so its outcome is unknown. The call itself did not fail, and no other tier was tried. "
            "Re-observe before acting.")


def _unconfirmed_selection(before: Optional[bool], selected: Optional[bool], *, act: str = "click") -> str:
    """Why a returned Select is ``unknown``: the item was not read going from
    not selected to selected, and nothing else the ``act`` (a click, a row or
    combo selection) did is known either."""
    if selected is None:
        seen = "the item's selection state could not be read back after it, so no selection can be confirmed"
    elif selected is False:
        seen = (f"the item still reads not selected {_CLICK_READBACK_S:g} s after it returned, so the "
                "requested selection did not take")
    elif before is True:
        seen = (f"the item already read selected before the {act}, so its reading selected now does not show "
                f"that the {act} changed anything")
    else:
        seen = (f"the item's selection state could not be read before the {act}, so its reading selected now "
                f"does not show that the {act} changed anything")
    return ("SelectionItemPattern.Select returned, but " + seen + f"; whether the {act} had any other effect is "
            "unknown, so its outcome is unknown. The call itself did not fail, and no other tier was tried. "
            "Re-observe before acting.")


def _focus_reading(control: Any) -> Optional[bool]:
    """The control's current ``HasKeyboardFocus``, or ``None`` when it cannot
    be read. A read, never an effect; it never raises."""
    try:
        return bool(control.HasKeyboardFocus)
    except Exception:
        return None


def _expand_reading(pattern: Any) -> Optional[int]:
    """The provider's current ``ExpandCollapseState`` (0 collapsed, 1 expanded,
    2 partially expanded, 3 leaf), or ``None`` when it cannot be read. A read,
    never an effect; it never raises."""
    try:
        return int(pattern.ExpandCollapseState)
    except Exception:
        return None


def _value_reading(pattern: Any) -> Optional[str]:
    """The provider's current ``ValuePattern.Value``, or ``None`` when it cannot
    be read. A read, never an effect; it never raises."""
    try:
        value = pattern.Value
    except Exception:
        return None
    return None if value is None else str(value)


def _range_reading(pattern: Any) -> Optional[float]:
    """The provider's current ``RangeValuePattern.Value``, or ``None`` when it
    cannot be read. A read, never an effect; it never raises."""
    try:
        return float(pattern.Value)
    except Exception:
        return None


def _value_holds(reading: Optional[str], value: Any) -> bool:
    """Whether a ValuePattern reading is the requested value: the same text
    modulo the line separator the control stores (as ``type`` compares it), or
    the same number ("3.0" for ``value: 3``)."""
    if reading is None:
        return False
    if _win_text._same_text(reading, str(value)):
        return True
    try:
        return float(reading) == float(value)
    except (TypeError, ValueError):
        return False


def _combo_selection_reading(control: Any) -> Optional[List[str]]:
    """The names of the elements a combo's own SelectionPattern reports
    selected, read raw (``GetCurrentSelection``), or ``None`` when that cannot
    be read completely. A read, never an effect; it never raises."""
    try:
        getter = getattr(control, "GetSelectionPattern", None)
        pattern = getter() if callable(getter) else None
        raw = getattr(pattern, "pattern", None) if pattern else None
        array = raw.GetCurrentSelection() if raw is not None else None
        if array is None:
            return None
        length = array.Length
        if type(length) is not int or length < 0:
            return None
        return [str(array.GetElement(index).CurrentName or "") for index in range(length)]
    except Exception:
        return None


def _unconfirmed_state(call: str, act: str, seen: str) -> str:
    """Why a returned provider call is ``unknown``: what was read of the state
    it was to change (``seen``), and that nothing else the ``act`` did is
    known either. The call was entered, so this is never a clean miss."""
    return (f"{call} returned, but " + seen + f"; whether the {act} had any other effect is unknown, so its "
            "outcome is unknown. The call itself did not fail, and no other tier was tried. Re-observe before "
            "acting.")


def _unconfirmed_focus(before: Optional[bool], after: Optional[bool]) -> str:
    if before is None:
        seen = ("the control's keyboard focus could not be read before the focus, so its reading now does not "
                "show that the focus changed anything")
    elif after is None:
        seen = "the control's keyboard focus could not be read back after it, so no focus change can be confirmed"
    else:
        seen = (f"the control still does not have the keyboard focus {_CLICK_READBACK_S:g} s after it returned, so "
                "the requested focus did not take")
    return _unconfirmed_state("SetFocus", "focus", seen)


def _unconfirmed_expansion(expanded: bool, before: Optional[int], after: Optional[int], *, act: str) -> str:
    wanted = "expanded" if expanded else "collapsed"
    if before is None:
        seen = (f"its expand/collapse state could not be read before the {act}, so its reading now does not show "
                f"that the {act} changed anything")
    elif after is None:
        seen = f"its expand/collapse state could not be read back after it, so no change to {wanted} can be confirmed"
    else:
        seen = (f"it reads {_EXPAND_STATES.get(after, after)} {_CLICK_READBACK_S:g} s after it returned, not "
                f"{wanted}, so the requested state was not reached")
    return _unconfirmed_state(f"ExpandCollapsePattern.{'Expand' if expanded else 'Collapse'}", act, seen)


def _unconfirmed_value(call: str, value: Any, before: Any, after: Any, *, act: str) -> str:
    if before is None:
        seen = (f"the control's value could not be read before the {act}, so its reading now does not show that "
                f"the {act} changed anything")
    elif after is None:
        seen = f"the control's value could not be read back after it, so no write of {value!r} can be confirmed"
    else:
        seen = (f"the control's value reads {after!r} {_CLICK_READBACK_S:g} s after it returned, not the requested "
                f"{value!r}, so the requested value was not written")
    return _unconfirmed_state(call, act, seen)


class UiaMixin:
    """UIA element resolution, semantic actions, and pattern invocation."""

    # ── Lazy worker access ───────────────────────────────────────────

    def _uia(self) -> Any:
        """Return the cached ``uiautomation`` worker, loading it lazily.

        The constructor never imports ``uiautomation``. The first
        UIA-touching method (``find_window``, ``list_desktop_windows``,
        ``walk``, etc.) calls this helper, which caches the result
        on ``self.uia`` for subsequent calls. Tests that pre-set
        ``backend.uia = FakeUia()`` continue to work because the
        cached value is honored before the lazy import runs.
        """
        cached = getattr(self, "uia", None)
        if cached is not None:
            return cached
        cached = _helpers._import_uia()
        self.uia = cached
        return cached

    # ── Selector cascade ─────────────────────────────────────────────

    def _ensure_window(self) -> None:
        if not getattr(self, "_window", None):
            raise RuntimeError(
                "No window attached. Use 'find_window' action first."
            )

    def _find_control(self, **sel: Any) -> Any:
        """Try the live tree, then exact ItemContainer virtualization."""
        self._ensure_window()
        control = self._cascade_find(self._window, sel)
        if control is not None:
            return control
        if "uia_identity" in sel:
            return None  # A bound peer must never fall through to realization.
        return self._find_virtualized_control(self._window, sel)

    def _find_virtualized_control(
        self, root: Any, sel: Dict[str, Any]
    ) -> Any:
        """Resolve one exact off-viewport item through ItemContainerPattern."""
        name = sel.get("name") or sel.get("text")
        if (
            not name
            or sel.get("automation_id")
            or sel.get("title_re")
            or sel.get("class_name")
            or int(sel.get("index", 0)) != 0
        ):
            return None

        uia = self._uia()
        pattern_id = getattr(
            getattr(uia, "PatternId", None), "ItemContainerPattern", None
        )
        property_id = getattr(
            getattr(uia, "PropertyId", None), "NameProperty", None
        )
        control_factory = getattr(getattr(uia, "Control", None), "CreateControlFromElement", None)
        if pattern_id is None or property_id is None or not callable(control_factory):
            return None

        pending = [root]
        visited = 0
        while pending and visited < 512:
            current = pending.pop()
            visited += 1
            try:
                pattern = current.GetPattern(pattern_id)
            except Exception:
                pattern = None
            raw_pattern = getattr(pattern, "pattern", None)
            finder = getattr(raw_pattern, "FindItemByProperty", None)
            if callable(finder):
                try:
                    element = finder(None, property_id, str(name))
                    if element:
                        control = control_factory(element)
                        role = sel.get("role") or sel.get("control_type")
                        if role:
                            try:
                                observed = str(control.ControlTypeName or "")
                                normalized = str(role).lower().replace("control", "")
                                if observed.lower() not in {
                                    normalized,
                                    str(role).lower(),
                                }:
                                    control = None
                            except Exception:
                                pass
                        if control is not None:
                            return control
                except Exception:
                    pass
            try:
                pending.extend(reversed(current.GetChildren()))
            except Exception:
                pass
        return None

    def _scroll_find_control(
        self, root: Any, sel: Dict[str, Any]
    ) -> Any:
        """Find an unrealized item by advancing UIA ScrollPattern containers."""
        role = str(sel.get("role") or sel.get("control_type") or "")
        # Accepts the normalized role or the raw UIA type.
        if normalize_role_name(role) not in {"list item", "tree item", "data item"}:
            return None

        candidates: List[Tuple[Any, Any]] = []
        pending = [root]
        visited = 0
        while pending and visited < 512:
            current = pending.pop()
            visited += 1
            try:
                pattern = current.GetScrollPattern()
                if pattern and bool(pattern.VerticallyScrollable):
                    candidates.append((current, pattern))
            except Exception:
                pass
            try:
                pending.extend(reversed(current.GetChildren()))
            except Exception:
                pass
        candidates.sort(
            key=lambda item: (
                str(getattr(item[0], "Name", "")) != "Items View"
            )
        )

        uia = self._uia()
        no_scroll = getattr(getattr(uia, "ScrollPattern", None), "NoScrollValue", -1)
        no_amount = getattr(getattr(uia, "ScrollAmount", None), "NoAmount", 2)
        large_increment = getattr(
            getattr(uia, "ScrollAmount", None), "LargeIncrement", 3
        )
        # Container scrolling performed to DISCOVER a control really moves
        # the application's viewport, so it is dispatch and must be
        # recorded - and it is AUXILIARY, because the caller asked for a
        # click or a write, not for this scroll. Recording it is what makes
        # "the target was never found, so the requested mutation is a known
        # NO" and "the desktop was nevertheless moved" both true and both
        # visible, instead of one of them being a lie.
        for container, pattern in candidates:
            # Each container is decided before it is scrolled,
            # outside the handler below, which reads any raise as a scroll.
            verdict = self._protected_recipient(container, "scroll_into_view", _SCROLLS)
            try:
                _helpers._dispatch_leg(
                    YES,
                    "uia.ScrollPattern.SetScrollPercent",
                    detail="container discovery reset",
                    ownership=AUXILIARY,
                    recipient=verdict,
                    target=container,
                )
                # Admitted: dispatched from here, never ahead of the guard.
                mark(ownership=AUXILIARY)
                pattern.SetScrollPercent(no_scroll, 0, waitTime=0)
            except Exception as exc:
                if _is_protected_refusal(exc):
                    raise
                # The primitive was invoked and then failed: the YES stands
                # and the viewport's state is now unresolved. Without this
                # the retry derivation would downgrade a real unknown to a
                # mere revalidation hint.
                record_unresolved("uia_container_scroll_reset_failed")
            for _ in range(32):
                control = self._cascade_find(root, sel)
                if control is not None:
                    return control
                try:
                    if float(pattern.VerticalScrollPercent) >= 100.0:
                        break
                    # The scroll before this one may have cost
                    # what established the container, so every advance is
                    # decided afresh, before its own leg.
                    verdict = self._protected_recipient(container, "scroll_into_view", _SCROLLS)
                    _helpers._dispatch_leg(
                        YES,
                        "uia.ScrollPattern.Scroll",
                        detail="container discovery advance",
                        ownership=AUXILIARY,
                        recipient=verdict,
                        target=container,
                    )
                    # Admitted: dispatched from here, never ahead of the guard.
                    mark(ownership=AUXILIARY)
                    if not pattern.Scroll(
                        no_amount, large_increment, waitTime=0
                    ):
                        break
                except Exception as exc:
                    if _is_protected_refusal(exc):
                        raise
                    record_unresolved("uia_container_scroll_advance_failed")
                    break
                time.sleep(0.05)
        return None


    def _cascade_find(self, root: Any, sel: Dict[str, Any]) -> Any:
        """Walk the tree looking for a match on the selector dict.

        All specified selectors are ANDed: a control must match
        every non-None selector to be accepted. Match quality is
        scored so when multiple controls match, the best one
        wins.
        """
        auto_id = sel.get("automation_id")
        name = sel.get("name") or sel.get("text")
        title_re = sel.get("title_re")
        role = sel.get("role") or sel.get("control_type")
        cls = sel.get("class_name")
        best = sel.get("best_match")
        target_index = sel.get("index", 0)
        target_bbox = sel.get("bbox")
        binding = sel.get("uia_identity")
        bound = "uia_identity" in sel
        if bound:
            if (
                not isinstance(binding, dict)
                or type(binding.get("pid")) is not int or binding["pid"] <= 0
                or type(binding.get("hwnd")) is not int or binding["hwnd"] < 0
                or not isinstance(binding.get("runtime_id"), list)
                or not binding["runtime_id"]
                or any(type(part) is not int for part in binding["runtime_id"])
            ):
                return None
            try:
                if root.ProcessId != binding["pid"]:
                    return None
            except Exception:
                return None

        matches: List[Any] = []

        def _walk(ctrl: Any, depth: int) -> None:
            if depth > 30:
                return
            try:
                children = ctrl.GetChildren()
            except Exception:
                return
            for child in children:
                score = 0
                rejected = False
                if isinstance(binding, dict):
                    try:
                        rejected = (
                            child.ProcessId != binding["pid"]
                            or (child.NativeWindowHandle or 0) != binding["hwnd"]
                            or list(child.GetRuntimeId()) != binding["runtime_id"]
                        )
                    except Exception:
                        rejected = True

                if not rejected and auto_id:
                    try:
                        if child.AutomationId == auto_id:
                            score += 100
                        else:
                            rejected = True
                    except Exception:
                        rejected = True

                if not rejected and name:
                    try:
                        if child.Name == name:
                            score += 50
                        elif best and name.lower() in (child.Name or "").lower():
                            score += 30
                        else:
                            rejected = True
                    except Exception:
                        rejected = True

                if not rejected and title_re:
                    try:
                        if re.search(title_re, child.Name or ""):
                            score += 40
                        else:
                            rejected = True
                    except Exception:
                        rejected = True

                if not rejected and role:
                    try:
                        # Both sides go through the normalizer, so a selector
                        # may carry either the cross-platform role ("edit") or
                        # the raw UIA type ("EditControl") and still resolve.
                        ct = child.ControlTypeName or ""
                        if normalize_role_name(ct) == normalize_role_name(str(role)):
                            score += 20
                        else:
                            rejected = True
                    except Exception:
                        rejected = True

                if not rejected and cls:
                    try:
                        if child.ClassName == cls:
                            score += 10
                        else:
                            rejected = True
                    except Exception:
                        rejected = True

                # Always recurse so we find nested controls.
                _walk(child, depth + 1)

                if not rejected and score > 0:
                    distance = float("inf")
                    if target_bbox:
                        try:
                            rect = child.BoundingRectangle
                            child_x = (rect.left + rect.right) / 2
                            child_y = (rect.top + rect.bottom) / 2
                            target_x = (
                                target_bbox["left"] + target_bbox["width"] / 2
                            )
                            target_y = (
                                target_bbox["top"] + target_bbox["height"] / 2
                            )
                            distance = (
                                (child_x - target_x) ** 2
                                + (child_y - target_y) ** 2
                            ) ** 0.5
                        except Exception:
                            pass
                    matches.append((score, distance, child))

        _walk(root, 0)

        if not matches:
            return None
        if bound:
            # The scene query already consumed its index. Require the exact
            # observed peer, not the Nth match of the now-narrowed selector.
            return matches[0][2] if len(matches) == 1 else None
        matches.sort(key=lambda item: (-item[0], item[1]))
        if target_index >= len(matches):
            return None
        return matches[target_index][2]

    # ── Coordinate / visual fallbacks (shared) ──────────────────────

    def _coord_click(self, ctrl: Any) -> str:
        """Click the center of a control's fresh UIA bounding box."""
        rect = ctrl.BoundingRectangle
        cx = (rect.left + rect.right) // 2
        cy = (rect.top + rect.bottom) // 2
        self.click_at(cx, cy)
        return "coordinate"

    def _visual_click(
        self,
        template_path: str,
        confidence: float = 0.8,
        region: Optional[Dict[str, int]] = None,
        multiscale: bool = False,
    ) -> str:
        """Click at a template match location. Returns 'visual'.

        Refused on an attachment before any capture, match, coordinate
        preflight or pointer effect: a template match yields a screen point,
        and no fact here binds that point to the attached window as the
        click's recipient (see :mod:`src.backends.visual_policy`).
        """
        require_unbound_visual_input(self)
        from ...vision import find_visual
        match = find_visual(
            template_path,
            confidence=confidence,
            region=region,
            multiscale=multiscale,
        )
        if not match:
            raise RuntimeError(
                f"Visual match not found: {template_path} "
                f"(confidence={confidence})"
            )
        setter = getattr(self, "set_coordinate_capture_authority", None)
        if callable(setter):
            setter(match.get("capture"))
        try:
            self.click_at(int(match["center_x"]), int(match["center_y"]))
        finally:
            if callable(setter):
                setter(None)
        return f"visual:{match['confidence']:.2f}"

    # ── Selector-driven click / hover ───────────────────────────────

    def click(self, **sel: Any) -> str:
        """Click a control. Returns execution method: 'pattern:selection',
        'pattern:toggle', 'coordinate', or 'visual'; an entered Invoke raises.
        An entered Select or Toggle returns its method only when the control's
        own state, read back, shows the requested mutation (the item selected;
        the toggle state moved); otherwise it raises ``unknown``. Like the
        Invoke, an entered pattern arm ends the cascade.
        Under a selection-replacement grant it is that one gated Select or a
        refusal (:meth:`_replace_selection`), never this cascade. In a
        restricting session the cascade runs only on a control established
        outside the protected container (:meth:`_protected_recipient`), and
        its coordinate and visual routes refuse."""
        if authority.selection_replacement_in_force():
            return self._replace_selection(dict(sel))
        visual_path = sel.pop("visual", None)
        confidence = sel.pop("confidence", 0.8)
        region = sel.pop("region", None)
        multiscale = sel.pop("multiscale", False)
        coords = sel.pop("coords", None)

        # Explicit coordinate click
        if coords is not None:
            x, y = self._parse_coords(coords)
            return self.click_at(x, y)

        # Region click without a template: click the center of the region.
        if region is not None and not visual_path:
            x = region["left"] + region["width"] // 2
            y = region["top"] + region["height"] // 2
            return self.click_at(x, y)

        # Try tree-based first.
        ctrl: Any = None
        tree_keys = {
            "automation_id", "name", "text", "role", "control_type",
            "class_name", "best_match", "index", "depth", "bbox", "uia_identity",
        }
        if sel.keys() & tree_keys:
            try:
                ctrl = self._find_control(**sel)
            except Exception:
                pass
            if ctrl is None and "uia_identity" in sel:
                raise InputError("bound UIA control is absent or ambiguous", outcome="not_applied")

        # Visual fallback: template match on screen.
        if not ctrl and visual_path:
            return self._visual_click(
                visual_path,
                confidence=confidence,
                region=region,
                multiscale=multiscale,
            )

        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")

        # Decided on the control every arm below acts on,
        # before any arm marks or admits anything; each arm presents it for
        # that control, and the guard re-establishes it at each entry.
        verdict = self._protected_recipient(ctrl, "click", _CLICKS)

        # A single click on a list item selects; Invoke is its default/open
        # action and is closer to a double-click. Prefer SelectionItem when
        # the provider exposes both so file lists and WPF navigation behave
        # like one semantic click.
        # Each arm is marked AT INVOCATION - after its guard admitted it and
        # before the pattern call. A pattern that is absent, unreadable or
        # refused at its admission hands over to the next tier and leaves no
        # mark of a primitive it never entered; a protected-scope
        # refusal is never swallowed: it ends the click. An arm that was
        # entered ends the cascade, whatever its call raised or returned: its
        # command may already have run, so no later tier may send another for
        # this click, and its return is no acknowledgement - only the
        # control's own state, read back, decides that the requested mutation
        # happened - and only a state that MOVED decides it: an item
        # that already read selected before the call reads selected after it
        # whether or not the call did anything, so that reading interprets
        # nothing.
        select = select_permit = None
        was_selected: Optional[bool] = None
        try:
            pattern = ctrl.GetSelectionItemPattern()
            if pattern:
                # The state this click is to change, read before its leg is
                # admitted: a provider read, not an effect.
                was_selected = _selected_reading(pattern)
                select_permit = _helpers._admit_leg("uia.SelectionItemPattern.Select", recipient=verdict, target=ctrl)
                select = pattern
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            # Not entered (no SelectionItemPattern, or its admission refused):
            # the next tier may still be tried.
        if select is not None and select_permit is not None:
            selected: Optional[bool] = None
            confirmed = False
            with _helpers._crossing(select_permit, "uia.SelectionItemPattern.Select"):
                # Crossed into the primitive: dispatched from here, never ahead of the guard.
                mark()
                select.Select()
                read_selected, selected = _read_back(lambda: _selected_reading(select), lambda now: now is True)
                confirmed = read_selected and was_selected is False
                if confirmed:
                    select_permit.applied(_SELECTION_CONFIRMED)
            if not confirmed:
                # Not read going from not selected to selected: the row stays
                # may-have-applied, and the click is unknown - never applied,
                # and never a clean miss.
                raise InputError(_unconfirmed_selection(was_selected, selected), outcome="unknown")
            return "pattern:selection"

        # InvokePattern is deterministic and does not move the pointer.
        invoke = None
        try:
            pattern = ctrl.GetInvokePattern()
            if pattern:
                _helpers._dispatch_leg(YES, "uia.InvokePattern.Invoke", recipient=verdict, target=ctrl)
                invoke = pattern
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            # Not entered (no InvokePattern, or its admission refused): the
            # next tier may still be tried.
        if invoke is not None:
            # Admitted: dispatched from here, never ahead of the guard.
            mark()
            # Entered: Invoke may have run its command whatever it raises, so
            # its error reaches the caller - with that effect unresolved, no
            # later tier may send another command for this click.
            invoke.Invoke()
            # Returned: no qualified acknowledgement interprets what it returned
            # (the wrapper's Boolean or any other value), so the effect stays
            # unresolved - unknown, not applied and not a provider failure - and
            # no later tier may send another command for this click either.
            raise InputError(_UNACKNOWLEDGED_INVOKE.format(act="click"), outcome="unknown")

        # TogglePattern covers checkboxes and toggle buttons.
        toggle = toggle_permit = None
        before: Optional[int] = None
        try:
            pattern = ctrl.GetTogglePattern()
            if pattern:
                # Decided afresh before its own leg - an earlier
                # arm reaching here was asked at most, never entered.
                verdict = self._protected_recipient(ctrl, "click", _CLICKS)
                # The state this click is to change, read before its leg is
                # admitted: a provider read, not an effect.
                before = _toggle_reading(pattern)
                toggle_permit = _helpers._admit_leg("uia.TogglePattern.Toggle", recipient=verdict, target=ctrl)
                toggle = pattern
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            # Not entered (no TogglePattern, or its admission refused): the
            # coordinate tier may still be tried.
        if toggle is not None and toggle_permit is not None:
            # Entered: Toggle may have run whatever it raises, so its error
            # reaches the caller with the effect unresolved, and no later tier
            # may send another command for this click. Its return is no
            # acknowledgement either: the requested mutation - the
            # control's toggle state moving - is decided by reading that state
            # back, and only a reading that moved interprets the reply.
            confirmed = False
            after: Optional[int] = None
            with _helpers._crossing(toggle_permit, "uia.TogglePattern.Toggle"):
                # Crossed into the primitive: dispatched from here, never ahead of the guard.
                mark()
                toggle.Toggle()
                if before is not None:
                    confirmed, after = _read_back(lambda: _toggle_reading(toggle),
                                                  lambda now: now is not None and now != before)
                    if confirmed:
                        toggle_permit.applied(_TOGGLE_CHANGED)
            if not confirmed:
                # Not read back: the row stays may-have-applied, and the click
                # is unknown - never applied, and never a clean miss.
                raise InputError(_unconfirmed_toggle(before, after), outcome="unknown")
            return "pattern:toggle"

        # Fallback: coordinate click.
        return self._coord_click(ctrl)

    # ── Selection replacement: the one gated SelectionItem Select ─────

    def _replace_selection(self, sel: Dict[str, Any]) -> NoReturn:
        """The protected selection replacement: enter ``SelectionItem.Select``
        on the bound target T exactly once, and only while the issuer binding in
        force still describes the live provider; otherwise refuse before entry,
        leaving no mark, dispatch leg or effect row of its own.

        In order: the grant as a whole (current, coherent with its binding, its
        one Select still admissible); the presented addressing, which must name
        the bound T and nothing else; the live C and T, each exactly the bound
        peer and still carrying its bound name and role; T's own SelectionItem,
        the container it reports and its selected state, read raw; C's
        complete selection, read raw from the provider's array - never through
        the wrapper's ``GetSelection``, which drops what it cannot convert -
        and equal to the expressly authorized S0, with T outside it; then the
        native support contract, which no installed provider has on this
        build, so a live provider refuses there (fail closed). Only then is the
        Select admitted (its effect row), crossed (its leg) and marked, and
        entered once. Nothing interprets its return - no qualified
        acknowledgement exists - so this never returns normally: the outcome is
        ``unknown``, the operation is latched and no other mechanism follows."""
        method = authority.SELECTION_REPLACEMENT_METHOD
        refuse = self._selection_refusal
        # 1. The authority, whole, before any provider read.
        authority.check_effect(authority.UIA_SELECTION, detail=f"{method}:{_SELECTION_DETAIL}")
        binding = authority.selection_replacement_binding()
        target_peer, container_peer = binding["target"], binding["container"]
        target_key = authority.selection_identity_key(target_peer["uia_identity"])
        container_key = authority.selection_identity_key(container_peer["uia_identity"])
        members = {authority.selection_identity_key(m["uia_identity"]): m for m in binding["initial_selection"]}
        # 2. What the dispatch presents names the bound T, by its identity, and nothing else.
        locators = sorted(key for key in ("coords", "region", "visual", "ocr_text") if sel.get(key) is not None)
        if locators:
            raise refuse(authority.AUTHORITY_ARGUMENT_MISMATCH, "locator_not_bound",
                         f"the dispatch presents {locators}; the clause authorizes no coordinate or visual route")
        if authority.selection_identity_key(sel.get("uia_identity")) != target_key:
            raise refuse(authority.AUTHORITY_ARGUMENT_MISMATCH, "presented_target_mismatch",
                         "the dispatch does not present the UIA identity of the bound target")
        # 3. The live C and T: each exactly the bound peer, still the bound element
        #    (no attached window finds no peer, and refuses like any absent one).
        peers = self._selection_peers({container_key: "container", target_key: "target"})
        for role in ("container", "target"):
            if len(peers[role]) != 1:
                reason = "peer_absent" if not peers[role] else "peer_ambiguous"
                raise refuse(authority.AUTHORITY_TARGET_MISMATCH, reason,
                             f"the bound {role} is {reason.split('_')[1]} in the attached window", role=role)
        (container,), (target,) = peers["container"], peers["target"]
        container_semantics = self._selection_semantics(container, container_peer)
        live_target = self._selection_semantics(target, target_peer)
        for role, semantics in (("container", container_semantics), ("target", live_target)):
            if semantics is None:
                raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "peer_drifted",
                             f"the live {role} no longer carries its bound name and role", role=role)
        assert live_target is not None
        # 4. T's own SelectionItem - the one primitive this clause may enter - read raw.
        try:
            item = target.GetSelectionItemPattern()
        except Exception:
            item = None
        raw_item = getattr(item, "pattern", None) if item else None
        if item is None or raw_item is None:
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "target_unselectable",
                         "the bound target exposes no SelectionItem provider")
        try:
            support = self._selection_replacement_support(container)
        except Exception:
            support = None
        try:
            owner = self._selection_element_identity(raw_item.CurrentSelectionContainer)
        except Exception:
            owner = None
        if owner is None:
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "container_unreadable",
                         "the target's SelectionItem does not report a readable selection container")
        if owner != container_key:
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "container_mismatch",
                         "the target's SelectionItem names another selection container than the bound one")
        try:
            target_selected = raw_item.CurrentIsSelected
        except Exception:
            target_selected = None
        if type(target_selected) not in (bool, int):
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "target_state_unreadable",
                         "the target's selected state is unreadable")
        # 5. The complete live selection of C against the expressly authorized S0.
        inventory = self._selection_inventory(container)
        live = [key for key, _ in inventory]
        if len(set(live)) != len(live):
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "inventory_ambiguous",
                         "the container reports one selected element more than once")
        if bool(target_selected) != (target_key in live):
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "inventory_contradictory",
                         "the target's selected state contradicts the container's selection")
        if target_key in live:
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "target_selected",
                         "the target is already selected; the clause replaces a selection it is not part of")
        unauthorized = [key for key in live if key not in members]
        if unauthorized:
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "unauthorized_peer",
                         f"{len(unauthorized)} selected element(s) of the container lie outside the expressly "
                         "authorized initial selection, so clearing them was never permitted",
                         unauthorized=len(unauthorized))
        missing = [key for key in members if key not in set(live)]
        if missing:
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "prestate_mismatch",
                         f"{len(missing)} member(s) of the authorized initial selection are no longer selected",
                         missing=len(missing))
        for key, element in inventory:
            try:
                name = element.CurrentName
            except Exception:
                name = None
            if not isinstance(name, (str, type(None))) or (name or "") != members[key]["name"]:
                raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "prestate_mismatch",
                             "a selected member no longer carries the name it was bound with")
        # 6. The native prerequisite: a contract that this inventory is complete and these identities hold.
        if support is None:
            raise refuse(authority.ROUTE_UNQUALIFIED, "provider_support_unestablished",
                         "no installed provider has a reviewed contract that its selection inventory is complete "
                         "and that its members' identities hold through Select entry, so the replacement is not "
                         "entered (fail closed)")
        try:
            holds = support.holds() is True
        except Exception:
            holds = False
        if not holds:
            raise refuse(authority.ROUTE_UNQUALIFIED, "provider_support_lost",
                         "the provider's selection contract did not hold through the gate's reads")
        # 7. Admission of the one Select: its effect row exists only from here.
        permit = _helpers._admit_leg(method, _SELECTION_DETAIL, material=self._selection_material(binding, live_target))
        # 8. Entry, exactly once; nothing else follows it.
        with _helpers._crossing(permit, method, _SELECTION_DETAIL):
            mark()
            item.Select()
            permit.uncertain("provider_reply_not_interpreted")
            raise InputError(
                "SelectionItemPattern.Select was entered once for the authorized selection replacement and "
                "returned without a qualified acknowledgement, so whether the target replaced the authorized "
                "initial selection is unknown; the call itself did not fail, and no other mechanism was tried. "
                "Re-observe before acting.",
                outcome="unknown",
            )

    def _selection_replacement_support(self, container: Any) -> Optional[Any]:
        """The provider contract under which ``container``'s complete selection
        inventory and its members' identities are held through
        ``SelectionItem.Select`` entry, or ``None``.

        Supported lifetime is a route's certified execution-boundary
        invariant, never repeated observation: a runtime id
        can be reissued to a recreated list item, a selection can change after
        the last read, and a provider's selection array is complete only by its
        own contract. No installed provider has a reviewed contract on this
        build,
        so this is ``None`` for
        every live container and the replacement refuses before entry. A
        contract answers ``holds()``: whether its invariant still held when the
        gate's last read was made."""
        del container
        return None

    def _selection_refusal(self, code: str, reason: str, detail: str, **facts: Any) -> AuthorityRefusedError:
        """A refusal of the protected selection replacement before Select was
        entered: typed ``not_applied``, naming its reason, recording nothing."""
        grant = authority.current_grant()
        receipt: Dict[str, Any] = {
            "effect": authority.UIA_SELECTION,
            "method": authority.SELECTION_REPLACEMENT_METHOD,
            "selection_replacement": {"reason": reason, **facts},
        }
        if grant is not None:
            receipt["grant"] = grant.summary()
        return AuthorityRefusedError(
            code,
            f"selection replacement refused before SelectionItem.Select was entered ({reason}): {detail}. "
            "Nothing was sent; re-observe before acting.",
            receipt=receipt,
        )

    @staticmethod
    def _selection_control_identity(control: Any) -> Optional[Tuple[int, int, Tuple[int, ...]]]:
        """The (pid, hwnd, runtime id) of one wrapper control, read as the scene walk reads it."""
        try:
            return authority.selection_identity_key({
                "pid": control.ProcessId,
                "hwnd": control.NativeWindowHandle or 0,
                "runtime_id": list(control.GetRuntimeId()),
            })
        except Exception:
            return None

    @staticmethod
    def _selection_element_identity(element: Any) -> Optional[Tuple[int, int, Tuple[int, ...]]]:
        """The (pid, hwnd, runtime id) of one raw ``IUIAutomationElement``,
        read without the wrapper's control conversion."""
        if not element:
            return None
        try:
            return authority.selection_identity_key({
                "pid": element.CurrentProcessId,
                "hwnd": element.CurrentNativeWindowHandle or 0,
                "runtime_id": list(element.GetRuntimeId()),
            })
        except Exception:
            return None

    @staticmethod
    def _selection_semantics(control: Any, peer: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
        """The live ``(name, control type)`` of a peer when it still carries the
        name and role its binding names, else ``None``."""
        try:
            name, control_type = str(control.Name or ""), str(control.ControlTypeName or "")
        except Exception:
            return None
        if name != peer["name"] or normalize_role_name(control_type) != normalize_role_name(str(peer["role"])):
            return None
        return name, control_type

    def _selection_peers(self, wanted: Mapping[Any, str]) -> Dict[str, List[Any]]:
        """Every control under the attached window whose identity is one of
        ``wanted`` (identity -> role), by role. Exact identity, no fallback."""
        found: Dict[str, List[Any]] = {role: [] for role in wanted.values()}

        def walk(control: Any, depth: int) -> None:
            if depth > 30:
                return
            try:
                children = control.GetChildren()
            except Exception:
                return
            for child in children:
                role = wanted.get(self._selection_control_identity(child))
                if role is not None:
                    found[role].append(child)
                walk(child, depth + 1)

        walk(getattr(self, "_window", None), 0)
        return found

    def _selection_inventory(self, container: Any) -> List[Tuple[Tuple[int, int, Tuple[int, ...]], Any]]:
        """The container's complete current selection: every element of the
        provider's own ``GetCurrentSelection`` array with its identity, read raw.
        An unavailable array, an unreadable length and any element or identity
        that cannot be read refuse (raise) - an omission is never a smaller set."""
        refuse = self._selection_refusal
        try:
            getter = getattr(container, "GetSelectionPattern", None)
            pattern = getter() if callable(getter) else None
            raw = getattr(pattern, "pattern", None) if pattern else None
            array = raw.GetCurrentSelection() if raw is not None else None
        except Exception:
            array = None
        if not array:
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "inventory_unavailable",
                         "the container reports no readable selection")
        try:
            length = array.Length
        except Exception:
            length = None
        if type(length) is not int or length < 0:
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "inventory_incomplete",
                         "the container's selection has no readable length")
        if length > authority.SELECTION_REPLACEMENT_MAX_MEMBERS:
            raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "unauthorized_peer",
                         f"the container reports {length} selected elements, more than any authorized initial "
                         "selection", unauthorized=length)
        inventory: List[Tuple[Tuple[int, int, Tuple[int, ...]], Any]] = []
        for index in range(length):
            try:
                element = array.GetElement(index)
            except Exception:
                element = None
            key = self._selection_element_identity(element)
            if key is None:
                raise refuse(authority.AUTHORITY_TARGET_MISMATCH, "inventory_incomplete",
                             f"selected element {index} of {length} cannot be read", index=index)
            inventory.append((key, element))
        return inventory

    @staticmethod
    def _selection_material(binding: Mapping[str, Any], target: Tuple[str, str]) -> Dict[str, Any]:
        """What the admitted Select acts on: the live target's name and role as
        the gate read them (compared against the admitted reference binding)
        and the authorized replacement it performs (recorded on its effect row,
        never compared)."""
        def peer(bound: Mapping[str, Any]) -> Dict[str, Any]:
            return {"node": bound["node"], "uia_identity": bound["uia_identity"]}

        return {
            "name": target[0],
            "role": target[1],
            authority.SELECTION_REPLACEMENT_KEY: {
                "schema": binding["schema"],
                "container": peer(binding["container"]),
                "target": peer(binding["target"]),
                "removes": [peer(member) for member in binding["initial_selection"]],
                "result": [peer(binding["target"])],
            },
        }

    # ── Protected scope: the recipient gate ────────

    def _protected_recipient(self, control: Any, route: str, effects: frozenset[str], *,
                             window: bool = False) -> Optional[_helpers.ProtectedRecipient]:
        """In an operation its session's protected-selection designation
        restricts, establish that ``control`` - and whatever the calling method
        acts on beneath it - lies outside the protected container and return
        the :class:`_helpers.ProtectedRecipient` the element legs acting on it
        present for ``effects``, or refuse before any mark, leg or effect. With
        ``window``, ``control`` is the attached top-level window the calling
        method acts on itself (its focus, its activation): the window holds the
        container, so no structural position is asked of it. In an ungoverned
        operation: ``None``, and nothing is decided here.

        The designation names its container by source locators only. Which
        live element that is, and for how long, is a provider fact only a
        reviewed provider contract can establish
        (:meth:`_protected_container_support`); nothing else is evidence - not
        the control's name, role, automation id or patterns, not the retained
        scene, nothing the request carries. Under unreliable protection, or
        without a contract, nothing is established (fail closed). A leg that
        presents no authority refuses at the primitive guard, so a sink that
        skips this gate executes nothing.

        The authority is one element's - an element the sink acts
        on next (an item an Expand revealed, a row, a realized peer, an edit
        child) is decided by a gate of its own - and it rests on ONE binding per
        operation: the operation's first gate adopts the contract's binding
        (``ExecutionContext.protected_binding``) and every later gate and entry
        reads that same binding, never a fresh one. A binding lost to the
        operation's own activity (an Expand, a scroll, a realization) is
        therefore never silently renewed: the operation can establish no
        further recipient, and renewal waits for a newly admitted operation.

        Where a control lies decides nothing about what the application
        does in response to an effect on it. An authority that permits effects
        therefore also rests on the operation's ONE effect boundary
        (:meth:`_protected_effect_support`, adopted for the operation's binding
        as ``ExecutionContext.protected_effect_boundary`` and never renewed
        within it), which the guard asks at each primitive's own entry whether
        that primitive's complete effects on the recipient are disjoint from
        the container. Without a supported boundary nothing is established
        (fail closed). A gate that authorizes no effect adopts none."""
        state = authority.protected_scope_in_force()
        if state is None:
            return None
        refuse = authority.protected_selection_refusal
        subject = "the attached top-level window" if window else "an element"
        if not state.valid or state.designation is None:
            detail = state.denial.message if state.denial is not None else "its protection state is unverifiable"
            raise refuse("protection_unverifiable", f"{route} would act on {subject}, and this governed session's "
                         f"protection state cannot be relied on ({detail}); unreliable protection is never read as "
                         "ungoverned", route=route)
        context = authority.current_context()
        assert context is not None, "a restricting state is read from the operation in force"
        binding = context.protected_binding
        if binding is None:
            try:
                binding = self._protected_container_support(state.designation.resource)
            except Exception:
                binding = None
            if binding is None:
                raise refuse("container_unbound", f"{route} would act on {subject}, and no installed provider has "
                             "a reviewed contract binding the designated container to its live identity and "
                             "lifetime, so nothing can be established against it (fail closed)", route=route)
            # Adopted once: every recipient authority of this operation rests on it.
            context.protected_binding = binding
        lapse = _helpers._binding_lapse(binding) if window else _helpers._recipient_lapse(binding, control)
        if lapse == "recipient_within_scope":
            raise refuse(lapse, f"{route} would act on an element the provider contract does not establish outside "
                         "the protected container", route=route)
        if lapse == "container_binding_lost":
            raise refuse(lapse, "the provider contract binding the protected container did not hold through "
                         f"{route}'s reads; this operation's binding is never renewed within it", route=route)
        boundary = context.protected_effect_boundary
        if effects and boundary is None:
            try:
                boundary = self._protected_effect_support(state.designation.resource, binding)
            except Exception:
                boundary = None
            if boundary is None:
                raise refuse("effect_boundary_unsupported", f"{route} would produce {', '.join(sorted(effects))} on "
                             f"{subject}, and no supported effect boundary establishes what the application does in "
                             "response as disjoint from the protected container; where it lands is not that "
                             "evidence (fail closed)", route=route)
            # Adopted once, for this binding: every effect of this operation is decided by it.
            context.protected_effect_boundary = boundary
        return _helpers.ProtectedRecipient(route=route, recipient=control, effects=frozenset(effects),
                                           binding=binding, context=context, plan_index=context.plan_index,
                                           effect_boundary=boundary, window=window)

    def _protected_container_support(self, resource: Any) -> Optional[Any]:
        """The provider contract that binds ``resource`` - the source locators
        of a governed session's designated container - to one live container
        and its supported lifetime, or ``None``.

        A contract answers ``excludes(control)``: whether neither ``control``
        nor anything beneath it is, or lies in, the bound container, so that
        nothing done on that subtree can replace the container's selection
        directly; and ``holds()``: whether its binding still held when the
        gate's last read was made. A name, resource id 6002, a role or an
        exposed pattern locates a candidate; none proves which live element is
        the container, or that a recycled one is not.
        What an effect on an excluded control causes indirectly is not its
        question (:meth:`_protected_effect_support`). No installed provider has
        a reviewed contract on this build, so this is ``None`` and every
        element effect of a restricting session refuses before entry."""
        del resource
        return None

    def _protected_effect_support(self, resource: Any, binding: Any) -> Optional[Any]:
        """The effect boundary for ``resource`` - a governed session's
        designated container, as this operation's provider contract
        ``binding`` binds it - or ``None``.

        A boundary answers ``disjoint(method, kind, recipient)``: whether the
        complete effects of the classified primitive ``method`` (of effect
        ``kind``) on ``recipient`` - an element, or the attached top-level
        window - including everything the application does in response to it
        (a button's command, a notification or activation handler, a dialog it
        opens), are established disjoint from the bound container's selection,
        so that it cannot replace that selection; and ``holds()``: whether that
        establishment is still within its supported lifetime. It is a reviewed
        contract about the application's behaviour, not about where a control
        lies: ``binding.excludes`` places an element outside the container and
        is never this evidence, and neither is a control's name, role,
        automation id or patterns, its window, the retained scene or anything
        the request carries. No installed provider or application has an
        effect boundary on this build, so this is ``None`` and every effect of
        a restricting session but the issuer-bound replacement refuses before
        entry."""
        del resource, binding
        return None

    def scroll_into_view(self, **sel: Any) -> str:
        """Realize and reveal one exact UIA item without coordinates."""
        ctrl = self._find_control(**sel)
        container_scrolled = False
        if ctrl is None and "uia_identity" not in sel:
            ctrl = self._scroll_find_control(self._window, sel)
            container_scrolled = ctrl is not None
        if ctrl is None:
            raise RuntimeError(f"Control not found: {sel}")
        verdict = self._protected_recipient(ctrl, "scroll_into_view", _SCROLLS)

        uia = self._uia()
        realized = realize_entered = False
        virtualized_id = getattr(
            getattr(uia, "PatternId", None), "VirtualizedItemPattern", None
        )
        if virtualized_id is not None:
            try:
                pattern = ctrl.GetPattern(virtualized_id)
                if pattern:
                    _helpers._dispatch_leg(YES, "uia.VirtualizedItemPattern.Realize", recipient=verdict,
                                           target=ctrl)
                    # Admitted: dispatched from here, never ahead of the guard.
                    mark()
                    realize_entered = True
                    if pattern.Realize(waitTime=0):
                        realized = True
            except Exception as exc:
                if _is_protected_refusal(exc):
                    raise

        if realized:
            ctrl = self._cascade_find(self._window, sel) or ctrl
        if realize_entered:
            # Realization can hand back another peer, and an entered Realize
            # can cost what established this one: decided afresh.
            verdict = self._protected_recipient(ctrl, "scroll_into_view", _SCROLLS)
        try:
            pattern = ctrl.GetScrollItemPattern()
            if pattern:
                _helpers._dispatch_leg(YES, "uia.ScrollItemPattern.ScrollIntoView", recipient=verdict, target=ctrl)
                # Admitted: dispatched from here, never ahead of the guard.
                mark()
                if pattern.ScrollIntoView(waitTime=0):
                    methods = ["pattern"]
                    if container_scrolled:
                        methods.append("scroll")
                    if realized:
                        methods.append("virtualized_item")
                    methods.append("scroll_item")
                    return ":".join((methods[0], "+".join(methods[1:])))
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise

        try:
            if not bool(ctrl.IsOffscreen):
                if container_scrolled:
                    return "pattern:scroll"
                return (
                    "pattern:virtualized_item"
                    if realized
                    else "already_visible"
                )
        except Exception:
            pass
        raise RuntimeError(
            "UIA item remained offscreen after semantic realization"
        )

    def hover(self, **sel: Any) -> str:
        """Hover over a control. Returns execution method."""
        visual_path = sel.pop("visual", None)
        confidence = sel.pop("confidence", 0.8)
        region = sel.pop("region", None)
        multiscale = sel.pop("multiscale", False)
        coords = sel.pop("coords", None)

        if coords is not None:
            x, y = self._parse_coords(coords)
            return self.hover_at(x, y)

        if region is not None and not visual_path:
            x = region["left"] + region["width"] // 2
            y = region["top"] + region["height"] // 2
            return self.hover_at(x, y)

        ctrl: Any = None
        tree_keys = {
            "automation_id", "name", "text", "role", "control_type",
            "class_name", "best_match", "index", "depth", "uia_identity",
        }
        if sel.keys() & tree_keys:
            try:
                ctrl = self._find_control(**sel)
            except Exception:
                pass
            if ctrl is None and "uia_identity" in sel:
                raise InputError("bound UIA control is absent or ambiguous", outcome="not_applied")

        if not ctrl and visual_path:
            # The tree search above is read-only, so a mixed selector whose
            # control exists still takes the semantic route. Only the
            # pixel-derived branch is refused, and before it captures a frame
            # or moves the pointer.
            require_unbound_visual_input(self)
            from ...vision import find_visual
            match = find_visual(
                visual_path,
                confidence=confidence,
                region=region,
                multiscale=multiscale,
            )
            if not match:
                raise RuntimeError(
                    f"Visual match not found: {visual_path} "
                    f"(confidence={confidence})"
                )
            setter = getattr(self, "set_coordinate_capture_authority", None)
            if callable(setter):
                setter(match.get("capture"))
            try:
                self.hover_at(match["center_x"], match["center_y"])
            finally:
                if callable(setter):
                    setter(None)
            return f"visual:{match['confidence']:.2f}"

        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")

        try:
            rect = ctrl.BoundingRectangle
            cx = (rect.left + rect.right) // 2
            cy = (rect.top + rect.bottom) // 2
            self.hover_at(cx, cy)
            return "pyautogui"
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            raise RuntimeError(f"hover fallback failed: {exc}") from exc

    def click_tab(self, value: str = "", **sel: Any) -> str:
        """Click a tab by name."""
        ctrl = self._find_control(**sel)
        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")
        for child in ctrl.GetChildren():
            try:
                if child.Name == value:
                    self._coord_click(child)
                    return "coordinate:tab_item"
            except Exception as exc:
                if _is_protected_refusal(exc):
                    raise
        raise RuntimeError(f"Tab '{value}' not found")

    def control_coords(self, **sel: Any) -> Dict[str, int]:
        """Resolve a semantic selector to a control's bbox center."""
        ctrl = self._find_control(**sel)
        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")
        rect = ctrl.BoundingRectangle
        return {
            "x": (rect.left + rect.right) // 2,
            "y": (rect.top + rect.bottom) // 2,
        }

    # ── Text / focus / toggle / value ────────────────────────────────

    def set_text(self, text: str = "", **sel: Any) -> str:
        """Set text on an edit control via ValuePattern or fallback. A
        ValuePattern write's return is no acknowledgement: it is ``applied``
        only when the control's ``Value``, read back for up to one second,
        reads the text (modulo the line separator the control stores) after
        reading something else before the call; otherwise it is ``unknown``.
        An entered write ends the method whatever it returned or raised - no
        keyboard tier follows a write that may have landed. A
        control that already reads the text is left alone. Only a control
        with no ValuePattern, or whose write was never admitted, is typed."""
        ctrl = self._find_control(**sel)
        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")
        verdict = self._protected_recipient(ctrl, "set_text", _VALUES)
        write = permit = None
        before: Optional[str] = None
        try:
            pattern = ctrl.GetValuePattern()
            if pattern:
                # The value this write is to change, read before its leg is
                # admitted: a provider read, not an effect.
                before = _value_reading(pattern)
                if before is not None and _win_text._same_text(before, text):
                    return "noop:already_set"
                permit = _helpers._admit_leg("uia.ValuePattern.SetValue", "set_text", material={"text": text},
                                             recipient=verdict, target=ctrl)
                write = pattern
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            # Not entered (no ValuePattern, or its admission refused): the
            # keyboard tier may still be tried.
        if write is not None and permit is not None:
            confirmed = False
            after: Optional[str] = None
            with _helpers._crossing(permit, "uia.ValuePattern.SetValue", "set_text"):
                # Crossed into the write: dispatched from here, never ahead of the guard.
                mark()
                write.SetValue(text)
                # Its return is not the effect: only the value read back is.
                reached, after = _read_back(lambda: _value_reading(write),
                                            lambda now: now is not None and _win_text._same_text(now, text))
                confirmed = reached and before is not None
                if confirmed:
                    permit.applied(_VALUE_READ_BACK)
            if not confirmed:
                raise InputError(_unconfirmed_value("ValuePattern.SetValue", text, before, after, act="text write"),
                                 outcome="unknown")
            return "value_pattern"

        self._coord_click(ctrl)
        time.sleep(0.1)
        try:
            import pyautogui
            # Marked at invocation: the keyboard tier may partially land
            # before any later step raises.
            mark()
            # One leg per primitive: the select-all chord, the typed text
            # and the paste are distinct effects with their own material.
            with _helpers._guarded_leg("pyautogui.hotkey", detail="set_text select all",
                                       material={"key": "ctrl+a"}):
                pyautogui.hotkey("ctrl", "a")
            if text.isascii():
                with _helpers._guarded_leg("pyautogui.typewrite", detail="set_text type",
                                           material={"text": text}):
                    pyautogui.typewrite(text, interval=0.01)
            else:
                # Non-ASCII: use clipboard.
                import subprocess
                with authority.effect(authority.CLIPBOARD_WRITE, detail="clip.exe",
                                      material={"text": text}) as permit:
                    subprocess.run(
                        ["clip.exe"], input=text.encode("utf-16le"),
                        timeout=5, check=True, capture_output=True,
                    )
                    # The clipboard now holds exactly what this operation
                    # wrote; that acquisition is what any later restore
                    # must prove ownership with.
                    permit.acquired("clipboard", "clipboard", state=text)
                with _helpers._guarded_leg("pyautogui.hotkey", detail="set_text paste",
                                           material={"key": "ctrl+v"}):
                    pyautogui.hotkey("ctrl", "v")
            return "type"
        except Exception as exc:
            raise RuntimeError(f"set_text fallback failed: {exc}") from exc

    def enter_text(
        self,
        text: str = "",
        *,
        replace: bool = True,
        verify: Any = "auto",
        timeout: float = 3.0,
        semantic_focus_only: bool = False,
        **sel: Any,
    ) -> Dict[str, Any]:
        """Write once and verify through the same exact native control."""
        self._ensure_window()
        control = self._find_control(**sel)
        verdict = None
        if control is not None:
            # The value tiers write this control, or its own
            # edit child under a gate of its own (text.py); the
            # keyboard tier is unaddressed input and refuses on its own.
            verdict = self._protected_recipient(control, "enter_text", _VALUES)
        return _win_text.enter_text(
            self, control, text, replace=replace,
            verify=verify, timeout=timeout, semantic_focus_only=semantic_focus_only,
            recipient=verdict,
        )

    def focus(self, **sel: Any) -> str:
        """Focus a control without invoking it. SetFocus's return is no
        acknowledgement: it is ``applied`` (``uia:focus``, the row
        acknowledged) only when the control's ``HasKeyboardFocus``, read back
        for up to one second, reads true after reading false before the call;
        otherwise it is ``unknown``. An entered SetFocus ends the method
        whatever it returned or raised - no coordinate click follows a call
        that may have landed. A control that already has the
        keyboard focus is left alone (``noop:already_focused``). Only a
        SetFocus that was never admitted hands over to the coordinate click."""
        ctrl = self._find_control(**sel)
        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")
        verdict = self._protected_recipient(ctrl, "focus", _FOCUSES)
        # The state this focus is to change, read before its leg is admitted:
        # a provider read, not an effect.
        before = _focus_reading(ctrl)
        if before is True:
            return "noop:already_focused"
        permit = None
        try:
            permit = _helpers._admit_leg("uia.SetFocus", "focus", recipient=verdict, target=ctrl)
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            # Not entered (its admission refused): the coordinate click may
            # still be tried.
        if permit is None:
            self._coord_click(ctrl)
            return "coordinate:focus"
        confirmed = False
        after: Optional[bool] = None
        with _helpers._crossing(permit, "uia.SetFocus", "focus"):
            # Crossed into the primitive: dispatched from here, never ahead of the guard.
            mark()
            ctrl.SetFocus()
            gained, after = _read_back(lambda: _focus_reading(ctrl), lambda now: now is True)
            confirmed = gained and before is False
            if confirmed:
                permit.applied(_FOCUS_GAINED)
        if not confirmed:
            # Not read going from unfocused to focused: the row stays
            # may-have-applied, and the focus is unknown.
            raise InputError(_unconfirmed_focus(before, after), outcome="unknown")
        return "uia:focus"

    def toggle(
        self,
        checked: Optional[bool] = None,
        **sel: Any,
    ) -> Dict[str, Any]:
        """Toggle a control through its TogglePattern, to ``checked`` when it
        names a state. An entered Toggle returns only when the control's own
        ``ToggleState``, read back, shows the requested transition - the state
        moved, and reads the named state when one was named - with its effect
        row acknowledged on that reading and ``confirmed: True`` in the
        result; otherwise it raises ``unknown``. Like a click's arms,
        an entered Toggle ends the method whatever it returned or raised: no
        coordinate click follows a call that may have landed. Only a
        Toggle that was never entered - no pattern, an unreadable state, a
        refused admission - hands over to the coordinate click, which reports
        the state read before it, if one was."""
        ctrl = self._find_control(**sel)
        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")
        verdict = self._protected_recipient(ctrl, "toggle", _INVOKES)
        toggle = permit = None
        before: Optional[int] = None
        try:
            pattern = ctrl.GetTogglePattern()
            if pattern:
                # The state this toggle is to change, read before its leg is
                # admitted: a provider read, not an effect.
                before = int(pattern.ToggleState)
                if checked is not None and (before == 1) == checked:
                    return {"method": "noop:already_set", "before": before == 1}
                permit = _helpers._admit_leg("uia.TogglePattern.Toggle", recipient=verdict, target=ctrl)
                toggle = pattern
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            # Not entered (no TogglePattern, an unreadable state, or a refused
            # admission): the coordinate click may still be tried.
        if toggle is not None and permit is not None and before is not None:
            # Entered: Toggle may have run whatever it raises, so its error
            # reaches the caller with the effect unresolved, and no coordinate
            # click may follow it. Its return is no acknowledgement either: the
            # requested transition is decided by reading the state back, and
            # only that reading interprets the reply.
            origin = before

            def reached(now: Optional[int]) -> bool:
                if now is None or now == origin:
                    return False
                return checked is None or (now == 1) == checked

            confirmed = False
            after: Optional[int] = None
            with _helpers._crossing(permit, "uia.TogglePattern.Toggle"):
                # Crossed into the primitive: dispatched from here, never ahead of the guard.
                mark()
                toggle.Toggle()
                confirmed, after = _read_back(lambda: _toggle_reading(toggle), reached)
                if confirmed:
                    permit.applied(_TOGGLE_CHANGED)
            if not confirmed:
                # Not read back: the row stays may-have-applied, and the toggle
                # is unknown - never applied, and never a clean miss.
                raise InputError(_unconfirmed_toggle(before, after, act="toggle", requested=checked),
                                 outcome="unknown")
            return {"method": "toggle_pattern", "before": before == 1, "confirmed": True}
        method = self._coord_click(ctrl)
        return {"method": method, "before": None if before is None else before == 1}

    def set_expanded(
        self,
        expanded: bool,
        **sel: Any,
    ) -> Dict[str, Any]:
        """Expand or collapse a control through its ExpandCollapsePattern. A
        control already in the requested state is left alone
        (``noop:already_set``). An entered Expand or Collapse is acknowledged
        on its row (``confirmed: True``) only when ``ExpandCollapseState``,
        read back for up to one second, reads the requested state; otherwise
        it is ``unknown``, and it ends the method whatever it returned or
        raised - no coordinate click follows a call that may have landed.
        Only a call that was never entered - no pattern, an unreadable
        state, a refused admission - hands over to the coordinate click."""
        ctrl = self._find_control(**sel)
        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")
        verdict = self._protected_recipient(ctrl, "set_expanded", _INVOKES)
        method = "uia.ExpandCollapsePattern.Expand" if expanded else "uia.ExpandCollapsePattern.Collapse"
        wanted = 1 if expanded else 0
        pattern = permit = None
        state: Optional[int] = None
        try:
            found = ctrl.GetExpandCollapsePattern()
            if found:
                # The state this call is to change, read before its leg is
                # admitted: a provider read, not an effect.
                state = int(found.ExpandCollapseState)
                before = state == 1
                if before == expanded:
                    return {"method": "noop:already_set", "before": before}
                permit = _helpers._admit_leg(method, recipient=verdict, target=ctrl)
                pattern = found
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            # Not entered (no pattern, an unreadable state, or a refused
            # admission): the coordinate click may still be tried.
        if pattern is not None and permit is not None:
            confirmed = False
            after: Optional[int] = None
            with _helpers._crossing(permit, method):
                # Crossed into the primitive: dispatched from here, never ahead of the guard.
                mark()
                if expanded:
                    pattern.Expand()
                else:
                    pattern.Collapse()
                confirmed, after = _read_back(lambda: _expand_reading(pattern), lambda now: now == wanted)
                if confirmed:
                    permit.applied(_EXPANDED if expanded else _COLLAPSED)
            if not confirmed:
                act = "expand" if expanded else "collapse"
                raise InputError(_unconfirmed_expansion(expanded, state, after, act=act), outcome="unknown")
            return {"method": "expand_collapse_pattern", "before": state == 1, "confirmed": True}
        clicked = self._coord_click(ctrl)
        return {"method": clicked, "before": None}

    def activate(self, **sel: Any) -> str:
        """Invoke a control's default action via InvokePattern (no mouse). As
        in a click's Invoke arm, an entered Invoke is ``unknown`` whatever it
        returned - nothing interprets its reply - and ends the method whatever
        it raised: no coordinate click follows a command that may have run.
        Only an Invoke that was never entered (no pattern, a refused
        admission) hands over to the coordinate click."""
        ctrl = self._find_control(**sel)
        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")
        verdict = self._protected_recipient(ctrl, "activate", _INVOKES)
        invoke = None
        try:
            pattern = ctrl.GetInvokePattern()
            if pattern:
                _helpers._dispatch_leg(YES, "uia.InvokePattern.Invoke", detail="activate", recipient=verdict,
                                       target=ctrl)
                invoke = pattern
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            # Not entered (no InvokePattern, or its admission refused): the
            # coordinate click may still be tried.
        if invoke is not None:
            # Admitted: dispatched from here, never ahead of the guard.
            mark()
            # Entered: its error reaches the caller with the effect unresolved;
            # its return is not an acknowledgement.
            invoke.Invoke()
            raise InputError(_UNACKNOWLEDGED_INVOKE.format(act="activation"), outcome="unknown")
        return self._coord_click(ctrl)

    def set_value(self, value: Any = None, **sel: Any) -> Dict[str, Any]:
        """Set a control's value via RangeValue / Value pattern. Returns
        ``{"method", "read_back"}`` with the value the control's own pattern
        read back. A write's return is no acknowledgement: it is ``applied``
        only when the value, read back for up to one second, is the requested
        one after reading something else before the call; otherwise it is
        ``unknown``. An entered write ends the method whatever it returned or
        raised: a RangeValue write that may have landed is never followed by a
        ValuePattern write. A control that already reads the value
        is left alone (``noop:already_set``). The ValuePattern write runs only
        when no RangeValue write was entered."""
        ctrl = self._find_control(**sel)
        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")
        verdict = self._protected_recipient(ctrl, "set_value", _VALUES)
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            numeric = None
        if numeric is not None:
            ranged = permit = None
            start: Optional[float] = None
            try:
                pattern = ctrl.GetRangeValuePattern()
                if pattern:
                    # The value this write is to change, read before its leg is
                    # admitted: a provider read, not an effect.
                    start = _range_reading(pattern)
                    if start is not None and start == numeric:
                        return {"method": "noop:already_set", "read_back": str(start)}
                    permit = _helpers._admit_leg("uia.RangeValuePattern.SetValue", "set_value", recipient=verdict,
                                                 target=ctrl)
                    ranged = pattern
            except Exception as exc:
                if _is_protected_refusal(exc):
                    raise
                # Not entered (no RangeValuePattern, or its admission
                # refused): the ValuePattern write may still be tried.
            if ranged is not None and permit is not None:
                confirmed = False
                reading: Optional[float] = None
                with _helpers._crossing(permit, "uia.RangeValuePattern.SetValue", "set_value"):
                    # Crossed into the write: dispatched from here, never ahead of the guard.
                    mark()
                    ranged.SetValue(numeric)
                    reached, reading = _read_back(lambda: _range_reading(ranged),
                                                  lambda now: now is not None and now == numeric)
                    confirmed = reached and start is not None
                    if confirmed:
                        permit.applied(_RANGE_READ_BACK)
                if not confirmed:
                    raise InputError(_unconfirmed_value("RangeValuePattern.SetValue", value, start, reading,
                                                        act="value write"), outcome="unknown")
                return {"method": "range_value_pattern", "read_back": str(reading)}
        write = permit = None
        before: Optional[str] = None
        try:
            pattern = ctrl.GetValuePattern()
            if pattern:
                # Decided afresh before its own leg.
                verdict = self._protected_recipient(ctrl, "set_value", _VALUES)
                before = _value_reading(pattern)
                if _value_holds(before, value):
                    return {"method": "noop:already_set", "read_back": before}
                permit = _helpers._admit_leg("uia.ValuePattern.SetValue", "set_value", recipient=verdict, target=ctrl)
                write = pattern
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
        if write is not None and permit is not None:
            confirmed = False
            after: Optional[str] = None
            with _helpers._crossing(permit, "uia.ValuePattern.SetValue", "set_value"):
                # Crossed into the write: dispatched from here, never ahead of the guard.
                mark()
                write.SetValue(str(value))
                reached, after = _read_back(lambda: _value_reading(write), lambda now: _value_holds(now, value))
                confirmed = reached and before is not None
                if confirmed:
                    permit.applied(_VALUE_READ_BACK)
            if not confirmed:
                raise InputError(_unconfirmed_value("ValuePattern.SetValue", value, before, after, act="value write"),
                                 outcome="unknown")
            return {"method": "value_pattern", "read_back": after}
        raise RuntimeError(f"Control exposes no value pattern: {sel}")

    @staticmethod
    def _is_menu_item(ctrl: Any) -> bool:
        ct = str(getattr(ctrl, "ControlTypeName", "") or "").lower().replace("control", "")
        return ct == "menuitem"

    @staticmethod
    def _is_menu_bar(ctrl: Any) -> bool:
        auto_id = getattr(ctrl, "AutomationId", "") or ""
        cls = getattr(ctrl, "ClassName", "") or ""
        ct = str(getattr(ctrl, "ControlTypeName", "") or "").lower().replace("control", "")
        return ct == "menubar" or (
            ct == "menu" and cls != "#32768" and auto_id.lower() in {"menubar", "standard"}
        )

    @classmethod
    def _is_popup_menu(cls, ctrl: Any) -> bool:
        cls_name = getattr(ctrl, "ClassName", "") or ""
        ct = str(getattr(ctrl, "ControlTypeName", "") or "").lower().replace("control", "")
        return cls_name == "#32768" or (ct == "menu" and not cls._is_menu_bar(ctrl))

    @staticmethod
    def _menu_label_matches(control_name: str, target_label: str) -> bool:
        if control_name == target_label:
            return True
        sc = (control_name or "").replace("&", "")
        st = (target_label or "").replace("&", "")
        if sc == st:
            return True
        if "\t" in st:
            return False
        return bool(sc and sc.split("\t")[0].strip() == st.strip())

    def invoke_menu_item(
        self,
        path: Optional[List[str]] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Invoke an exact hierarchical menu path, without coordinate fallback."""
        dispatched = False
        try:
            if (not isinstance(path, list) or not 1 <= len(path) <= 16
                    or any(not isinstance(label, str) or not label or len(label) > 512 for label in path)):
                raise ValueError("menu path requires 1..16 non-empty bounded labels")
            root = self._window
            if root is None:
                raise ValueError("no attached menu window")
            deadline = time.monotonic() + 10.0
            remaining_nodes = 512
            root_pid = int(root.ProcessId)
            generation = getattr(self, "window_generation", 0)
            identities: Dict[int, Any] = {}

            def identity(control: Any) -> Any:
                value = (int(control.ProcessId), tuple(control.GetRuntimeId()),
                         int(control.NativeWindowHandle or 0))
                if value[0] != root_pid or root_pid <= 0 or not value[1]:
                    raise RuntimeError("menu control has no exact attached-process identity")
                return value

            root_identity = identity(root)
            if not root_identity[2]:
                raise RuntimeError("attached menu window has no native identity")

            def check(control: Any) -> None:
                if time.monotonic() >= deadline:
                    raise TimeoutError("menu resolution deadline exceeded")
                if (getattr(self, "window_generation", 0) != generation
                        or identity(self._window) != root_identity):
                    raise RuntimeError("attached menu window identity changed")
                if root.IsEnabled is not True:
                    raise RuntimeError("attached menu window is blocked")
                current = identity(control)
                previous = identities.setdefault(id(control), (control, current))[1]
                if current != previous:
                    raise RuntimeError("menu control identity changed")

            def children(control: Any) -> List[Any]:
                nonlocal remaining_nodes
                check(control)
                result = control.GetChildren()
                remaining_nodes -= max(1, len(result))
                if remaining_nodes < 0:
                    raise RuntimeError("menu resolution node budget exceeded")
                check(control)
                return result

            def resolve(authority: Any, label: str) -> Any:
                matches = [
                    child for child in children(authority)
                    if self._is_menu_item(child) and self._menu_label_matches(child.Name, label)
                ]
                if len(matches) != 1:
                    raise RuntimeError(f"menu label is absent or ambiguous in its parent: {label!r}")
                check(matches[0])
                return matches[0]

            def popup(parent: Any, label: str) -> Any:
                nested = children(parent)
                containers = [child for child in nested if self._is_popup_menu(child)]
                if any(self._is_menu_item(child) for child in nested):
                    if containers:
                        raise RuntimeError("ambiguous child menu hierarchy")
                    return parent
                if len(containers) > 1:
                    raise RuntimeError("ambiguous child menu popups")
                if containers:
                    check(containers[0])
                    return containers[0]
                # Win32 exposes an open popup alongside the MenuBar, under the
                # same attached root. A unique parent label is required; neither
                # desktop-wide PID matching nor an unrelated sole popup suffices.
                siblings = [
                    child for child in children(root)
                    if self._is_popup_menu(child) and (
                        self._menu_label_matches(child.Name, label)
                        or self._menu_label_matches(child.Name, parent.Name)
                    )
                ]
                if len(siblings) > 1:
                    raise RuntimeError("ambiguous sibling menu popups")
                if siblings:
                    check(siblings[0])
                    return siblings[0]
                return None

            bars = [child for child in children(root) if self._is_menu_bar(child)]
            if len(bars) > 1:
                raise RuntimeError("ambiguous attached menu bars")
            authority = bars[0] if bars else root
            for depth, label in enumerate(path):
                item = resolve(authority, label)
                item_identity = identity(item)
                is_leaf = depth == len(path) - 1
                pattern = item.GetInvokePattern() if is_leaf else item.GetExpandCollapsePattern()
                if pattern is None:
                    raise RuntimeError("menu item has no required semantic pattern")
                # Re-resolve after provider getters: a live replacement must not
                # inherit the old item's pattern or path authority.
                if identity(resolve(authority, label)) != item_identity:
                    raise RuntimeError("menu item changed during pattern resolution")
                check(item)
                if item.IsEnabled is not True:
                    raise RuntimeError("menu item is disabled")
                # Each item is decided before its own leg - a
                # recipient of its own, revealed by the expansion before it.
                verdict = self._protected_recipient(item, "invoke_menu_item", _INVOKES)
                if is_leaf:
                    _helpers._dispatch_leg(YES, "uia.InvokePattern.Invoke", detail="invoke_menu_item",
                                           recipient=verdict, target=item)
                    # Admitted: dispatched from here, never ahead of the guard.
                    dispatched = True
                    mark()
                    pattern.Invoke()
                    return {"method": "pattern", "path": path}
                state = pattern.ExpandCollapseState
                check(item)
                if state != 1:
                    if state not in (0, 2):
                        raise RuntimeError("menu item is not expandable")
                    _helpers._dispatch_leg(YES, "uia.ExpandCollapsePattern.Expand", detail="invoke_menu_item",
                                           recipient=verdict, target=item)
                    # Admitted: dispatched from here, never ahead of the guard.
                    dispatched = True
                    mark()
                    pattern.Expand()
                authority = popup(item, label) if pattern.ExpandCollapseState == 1 else None
                while authority is None:
                    check(item)
                    time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))
                    authority = popup(item, label) if pattern.ExpandCollapseState == 1 else None
            raise RuntimeError("menu path did not reach an invokable item")
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            raise InputError(
                f"menu invocation failed: {exc}",
                outcome="unknown" if dispatched else "not_applied",
            ) from exc

    # ── DataGrid helpers ─────────────────────────────────────────────

    def select_combo(self, value: str = "", **sel: Any) -> Dict[str, Any]:
        """Select an item in a combo box by value. A combo whose own selection
        already reads exactly ``value`` is left alone
        (``noop:already_selected``). Otherwise the combo is expanded (unless it
        already reads expanded), the item named ``value`` is found among its
        children and selected. Each entered call is acknowledged on its row
        only by the state it was to change, read back for up to one second -
        the combo reading expanded after reading otherwise, the item reading
        selected after reading not selected (or, for an item clicked at its
        centre, the combo's selection reading ``value``) - and is ``unknown``
        otherwise, ending the method whatever it returned or raised: no
        coordinate click follows a Select that may have landed. An
        item that is not there leaves the combo collapsed again, if this
        operation expanded it."""
        if authority.selection_replacement_in_force():
            # This path expands the combo and picks an item by value; a
            # selection replacement authorizes neither, so it never starts here.
            raise self._selection_refusal(
                authority.AUTHORITY_OPERATION_MISMATCH, "carrier_unsupported",
                "a selection replacement enters Select only through a click of its bound target; select_combo "
                "and select_option would expand the combo and select by value, which the clause does not authorize")
        ctrl = self._find_control(**sel)
        if not ctrl:
            raise RuntimeError(f"Control not found: {sel}")
        # The combo itself, decided before it is expanded.
        verdict = self._protected_recipient(ctrl, "select_combo", _INVOKES)
        # What the combo already holds, read before anything is sent: a read.
        if _combo_selection_reading(ctrl) == [value]:
            return {"method": "noop:already_selected", "selected": value, "confirmed": True}
        expand = permit = None
        state: Optional[int] = None
        try:
            found = ctrl.GetExpandCollapsePattern()
            if found:
                state = _expand_reading(found)
                if state != 1:
                    permit = _helpers._admit_leg("uia.ExpandCollapsePattern.Expand", "select_combo",
                                                 recipient=verdict, target=ctrl)
                expand = found
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
        if expand is None:
            raise InputError(f"Combo item '{value}' not found: the combo exposes no usable ExpandCollapsePattern; "
                             "nothing was sent", outcome="not_applied")
        expanded_here = False
        if permit is not None:
            opened = False
            after: Optional[int] = None
            with _helpers._crossing(permit, "uia.ExpandCollapsePattern.Expand", "select_combo"):
                # Crossed into the primitive: dispatched from here, never ahead of the guard.
                mark()
                expand.Expand()
                opened, after = _read_back(lambda: _expand_reading(expand), lambda now: now == 1)
                opened = opened and state is not None
                if opened:
                    permit.applied(_EXPANDED)
            if not opened:
                raise InputError(_unconfirmed_expansion(True, state, after, act="combo selection")
                                 + " No item was selected.", outcome="unknown")
            expanded_here = True
            time.sleep(0.3)
        try:
            children = list(ctrl.GetChildren())
        except Exception:
            children = []
        item = next((child for child in children if getattr(child, "Name", None) == value), None)
        if item is not None:
            select = select_permit = None
            was_selected: Optional[bool] = None
            try:
                pattern = item.GetSelectionItemPattern()
                if pattern:
                    # The item is what the Expand this operation
                    # entered handed back - a recipient of its own, never
                    # covered by the combo's authority - so it is decided
                    # afresh, on the operation's binding, before its leg.
                    item_verdict = self._protected_recipient(item, "select_combo", _SELECTS)
                    was_selected = _selected_reading(pattern)
                    select_permit = _helpers._admit_leg("uia.SelectionItemPattern.Select", "select_combo",
                                                        recipient=item_verdict, target=item)
                    select = pattern
            except Exception as exc:
                if _is_protected_refusal(exc):
                    raise
                # Not entered (no SelectionItemPattern, or its admission
                # refused): the coordinate click may still be tried.
            if select is not None and select_permit is not None:
                confirmed = False
                now_selected: Optional[bool] = None
                with _helpers._crossing(select_permit, "uia.SelectionItemPattern.Select", "select_combo"):
                    # Crossed into the primitive: dispatched from here, never ahead of the guard.
                    mark()
                    select.Select()
                    reached, now_selected = _read_back(lambda: _selected_reading(select), lambda now: now is True)
                    confirmed = reached and was_selected is False
                    if confirmed:
                        select_permit.applied(_SELECTION_CONFIRMED)
                if not confirmed:
                    raise InputError(_unconfirmed_selection(was_selected, now_selected, act="combo selection"),
                                     outcome="unknown")
                return {"method": "selection_item_pattern", "selected": value, "confirmed": True}
            self._coord_click(item)
            reached, names = _read_back(lambda: _combo_selection_reading(ctrl), lambda now: now == [value])
            if not reached:
                raise InputError(
                    f"The combo item {value!r} was clicked at its centre, but the combo's selection reads "
                    f"{names!r} {_CLICK_READBACK_S:g} s after the click, not [{value!r}]; whether the click had any "
                    "other effect is unknown, so its outcome is unknown. Re-observe before acting.",
                    outcome="unknown")
            return {"method": "coordinate:list_item", "selected": value, "confirmed": True}
        if not expanded_here:
            raise InputError(f"Combo item '{value}' not found among the expanded combo's items; nothing was sent",
                             outcome="not_applied")
        # After the Expand, the combo is decided again. Only what
        # this operation expanded is collapsed again.
        verdict = self._protected_recipient(ctrl, "select_combo", _INVOKES)
        collapse = _helpers._admit_leg("uia.ExpandCollapsePattern.Collapse", "select_combo", recipient=verdict,
                                       target=ctrl)
        closed = False
        with _helpers._crossing(collapse, "uia.ExpandCollapsePattern.Collapse", "select_combo"):
            # Crossed into the primitive: dispatched from here, never ahead of the guard.
            mark()
            expand.Collapse()
            closed, _ = _read_back(lambda: _expand_reading(expand), lambda now: now == 0)
            if closed:
                collapse.applied(_COLLAPSED)
        raise InputError(
            f"Combo item {value!r} not found: this operation expanded the combo and "
            + ("collapsed it again" if closed else "its collapse could not be read back")
            + "; no item was selected. Re-observe before acting.", outcome="unknown")

    def select_option(self, value: str = "", **sel: Any) -> Dict[str, Any]:
        return self.select_combo(value=value, **sel)

    def select_row(
        self,
        where: Optional[Dict[str, Any]] = None,
        row_text: str = "",
        row_index: Optional[int] = None,
        **sel: Any,
    ) -> Dict[str, Any]:
        if authority.selection_replacement_in_force():
            # This path finds its row by grid lookup and falls back to a
            # coordinate click; a selection replacement authorizes neither.
            raise self._selection_refusal(
                authority.AUTHORITY_OPERATION_MISMATCH, "carrier_unsupported",
                "a selection replacement enters Select only through a click of its bound target; select_row "
                "addresses a row by grid lookup with a coordinate fallback, which the clause does not authorize")
        grid = self._find_control(**sel)
        if not grid:
            raise RuntimeError(f"DataGrid not found: {sel}")
        # The grid is decided before its rows are read; it
        # authorizes no leg: the row has a gate of its own.
        self._protected_recipient(grid, "select_row", _NO_EFFECT)
        index, row, text = self._find_row(
            grid, where=where, row_text=row_text, row_index=row_index
        )
        # A row that already reads selected is left alone; otherwise an entered
        # Select is acknowledged on its row only when the row, read back for
        # up to one second, reads selected after reading not selected before
        # the call, and otherwise is ``unknown`` - and it ends the method
        # whatever it returned or raised: no coordinate click follows a Select
        # that may have landed. Only a row with no SelectionItem,
        # or whose Select was never admitted, is clicked at its centre.
        method: Optional[str] = None
        select = permit = None
        was_selected: Optional[bool] = None
        try:
            pattern = row.GetSelectionItemPattern()
            if pattern:
                # The row the lookup resolved is the recipient,
                # decided itself - never under the grid's decision.
                verdict = self._protected_recipient(row, "select_row", _SELECTS)
                # The state this Select is to change, read before its leg is
                # admitted: a provider read, not an effect.
                was_selected = _selected_reading(pattern)
                if was_selected is True:
                    method = "noop:already_selected"
                else:
                    permit = _helpers._admit_leg("uia.SelectionItemPattern.Select", "select_row", recipient=verdict,
                                                 target=row)
                    select = pattern
        except Exception as exc:
            if _is_protected_refusal(exc):
                raise
            # Not entered (no SelectionItemPattern, or its admission refused):
            # the coordinate click may still be tried.
        if select is not None and permit is not None:
            confirmed = False
            now_selected: Optional[bool] = None
            with _helpers._crossing(permit, "uia.SelectionItemPattern.Select", "select_row"):
                # Crossed into the primitive: dispatched from here, never ahead of the guard.
                mark()
                select.Select()
                reached, now_selected = _read_back(lambda: _selected_reading(select), lambda now: now is True)
                confirmed = reached and was_selected is False
                if confirmed:
                    permit.applied(_SELECTION_CONFIRMED)
            if not confirmed:
                raise InputError(_unconfirmed_selection(was_selected, now_selected, act="row selection"),
                                 outcome="unknown")
            method = "selection_item_pattern"
        elif method is None:
            method = self._coord_click(row)
        selected: Optional[bool] = None
        try:
            verify_pattern = row.GetSelectionItemPattern()
            if verify_pattern:
                selected = bool(verify_pattern.IsSelected)
        except Exception:
            pass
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

    def select_cell(
        self,
        column: Optional[str] = None,
        column_index: Optional[int] = None,
        where: Optional[Dict[str, Any]] = None,
        row_text: str = "",
        row_index: Optional[int] = None,
        **sel: Any,
    ) -> Dict[str, Any]:
        grid = self._find_control(**sel)
        if not grid:
            raise RuntimeError(f"DataGrid not found: {sel}")
        index, row, text = self._find_row(
            grid, where=where, row_text=row_text, row_index=row_index
        )
        try:
            children = list(row.GetChildren())
        except Exception:
            children = []
        cells = [
            child
            for child in children
            if str(getattr(child, "ControlTypeName", "") or "").casefold()
            in {"customcontrol", "dataitemcontrol", "listitemcontrol"}
        ] or children
        if column_index is None:
            column_index = self._uia_column_index_for(grid, str(column or ""))
            if column_index is None:
                raise RuntimeError(f"DataGrid column not found: {column!r}")
        column_index = int(column_index)
        if not 0 <= column_index < len(cells):
            raise RuntimeError(
                f"DataGrid column index {column_index} out of range "
                f"({len(cells)} cells in row {index})"
            )
        cell = cells[column_index]
        method = self._coord_click(cell)
        return {
            "method": method,
            "row_index": index,
            "row_text": text,
            "column_index": column_index,
            "cell_text": self._uia_descendant_text(cell),
            "selected": None,
        }

    def _find_row(
        self,
        grid: Any,
        *,
        where: Optional[Dict[str, Any]] = None,
        row_text: str = "",
        row_index: Optional[int] = None,
    ) -> Tuple[int, Any, str]:
        """Locate a DataGrid row by visible descendant values.

        Returns ``(index, row_control, row_text)``; raises
        RuntimeError when no row matches.
        """
        rows: List[Any] = []
        queue: List[Tuple[Any, int]] = [(grid, 0)]
        while queue:
            current, depth = queue.pop(0)
            if depth > 8:
                continue
            if current is not grid:
                role = str(
                    getattr(current, "ControlTypeName", "") or ""
                ).casefold()
                if role in {"dataitemcontrol", "listitemcontrol", "treeitemcontrol"}:
                    rows.append(current)
                    continue
            try:
                queue.extend(
                    (child, depth + 1) for child in current.GetChildren()
                )
            except Exception:
                pass
        constraints: List[Tuple[str, int, str]] = []
        for column, value in (where or {}).items():
            column_index = self._uia_column_index_for(grid, str(column))
            if column_index is None:
                raise RuntimeError(f"DataGrid column not found: {column!r}")
            constraints.append(
                (str(column), column_index, str(value).casefold())
            )
        candidates: List[Tuple[int, Any, str]] = []
        for index, row in enumerate(rows):
            text = self._uia_descendant_text(row)
            try:
                children = list(row.GetChildren())
            except Exception:
                children = []
            cells = [
                child
                for child in children
                if str(getattr(child, "ControlTypeName", "") or "").casefold()
                in {"customcontrol", "dataitemcontrol", "listitemcontrol"}
            ] or children
            if constraints and any(
                column_index >= len(cells)
                or expected not in self._uia_descendant_text(
                    cells[column_index]
                ).casefold()
                for _, column_index, expected in constraints
            ):
                continue
            if row_text and row_text.casefold() not in text.casefold():
                continue
            candidates.append((index, row, text))
        if row_index is not None:
            candidates = [
                item for item in candidates if item[0] == int(row_index)
            ]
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

    def _uia_column_index_for(
        self,
        grid: Any,
        column: str,
    ) -> Optional[int]:
        """Unique column index matching ``column`` (exact, then substring)."""
        needle = column.casefold()
        if not needle:
            return None
        headers: List[str] = []
        queue: List[Tuple[Any, int]] = [(grid, 0)]
        while queue:
            current, depth = queue.pop(0)
            if depth > 8:
                continue
            if current is not grid:
                role = str(
                    getattr(current, "ControlTypeName", "") or ""
                ).casefold()
                if role == "headercontrol":
                    headers.append(str(getattr(current, "Name", "") or ""))
                    continue
            try:
                queue.extend(
                    (child, depth + 1) for child in current.GetChildren()
                )
            except Exception:
                pass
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

    @staticmethod
    def _uia_descendant_text(root: Any) -> str:
        """Concatenate the accessible names of ``root``'s descendants."""
        values: List[str] = []
        queue: List[Tuple[Any, int]] = [(root, 0)]
        while queue:
            current, depth = queue.pop(0)
            if depth > 5:
                continue
            try:
                name = current.Name or ""
                if name:
                    values.append(name)
                queue.extend(
                    (child, depth + 1) for child in current.GetChildren()
                )
            except Exception:
                pass
        return " | ".join(dict.fromkeys(values))

    # ── Control state queries (used by wait conditions) ──────────────

    def get_control_state(self, **sel: Any) -> Optional[Dict[str, Any]]:
        """Return {name, enabled, visible, value, selected, ...} or None."""
        ctrl = self._find_control(**sel)
        if not ctrl:
            return None

        state: Dict[str, Any] = {
            "name": "",
            "enabled": True,
            "visible": True,
            "value": "",
            "selected": None,
            "focused": None,
            "checked": None,
            "expanded": None,
        }
        try:
            # The executor's retained-target identity guard reads this back
            # before a default action fires: an index-addressed selector that
            # now names a different control is a drifted target.
            state["name"] = str(ctrl.Name or "")
        except Exception:
            pass
        try:
            rect = ctrl.BoundingRectangle
            state["bbox"] = {
                "left": rect.left,
                "top": rect.top,
                "width": rect.right - rect.left,
                "height": rect.bottom - rect.top,
            }
        except Exception:
            pass
        try:
            state["enabled"] = ctrl.IsEnabled
        except Exception:
            pass
        try:
            state["visible"] = not ctrl.IsOffscreen
        except Exception:
            pass
        try:
            vp = ctrl.GetValuePattern()
            if vp:
                state["value"] = vp.Value
        except Exception:
            pass
        try:
            tp = ctrl.GetTogglePattern()
            if tp:
                state["checked"] = tp.ToggleState == 1
        except Exception:
            pass
        try:
            sp = ctrl.GetSelectionItemPattern()
            if sp:
                state["selected"] = bool(sp.IsSelected)
        except Exception:
            pass
        try:
            state["focused"] = bool(ctrl.HasKeyboardFocus)
        except Exception:
            pass
        try:
            ep = ctrl.GetExpandCollapsePattern()
            if ep:
                state["expanded"] = int(ep.ExpandCollapseState) == 1
        except Exception:
            pass
        return state
