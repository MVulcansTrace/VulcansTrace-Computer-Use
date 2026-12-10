"""Input-mixin dispatch certainty for ``src/backends/linux/input.py``.

A ``click``/``hover`` that ends without dispatching anything must fail
typed as ``InputError(outcome="not_applied")``: exhausted tree/visual
lookups and ordinary zero-action controls without screen bounds. Paths
where earlier input may have been sent (swallowed grab_focus, refused
cell selection, mid-dispatch xdotool failures) stay untyped, and the
executor's failure classifier keeps those ``unknown``. AT-SPI controls,
xdotool, and vision are stubbed so the suite runs on any host.
"""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from src.backends.linux import _helpers
from src.backends.linux.atspi import AtspiMixin
from src.backends.linux.input import InputMixin, xdotool_chord
from src.platform import authority as _authority
from src.platform.contracts import (
    BUTTON_NOT_PRESSABLE,
    InputError,
    MENU_ITEM_KEYBOARD_ONLY,
    RouteUnavailableError,
)
from src.script.executor import _classify_failure_outcome
from tests.authority_helpers import best_effort_operation


class _Control:
    """Minimal AT-SPI accessible stand-in."""

    def __init__(self, role_name: str) -> None:
        self._role_name = role_name

    def get_role_name(self) -> str:
        return self._role_name


class _FakeTime:
    """Deterministic clock for click()'s retry deadline."""

    def __init__(self) -> None:
        self.now = 1000.0

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class _Host(InputMixin):
    """Minimal host so InputMixin methods run without a display."""

    def __init__(self, control: Any = None) -> None:
        self.control = control
        self.find_calls: list[dict[str, Any]] = []
        self.find_errors: list[Exception] = []
        self.click_at_calls: list[tuple[int, int]] = []
        self.hover_at_calls: list[tuple[int, int]] = []

    def _find_single(self, **kwargs: Any) -> Any:
        self.find_calls.append(kwargs)
        if self.find_errors:
            raise self.find_errors.pop(0)
        if self.control is not None:
            return self.control
        raise RuntimeError("control not found")

    def click_at(self, x: int, y: int, *args: Any, **kwargs: Any) -> str:
        self.click_at_calls.append((x, y))
        return "xdotool"

    def hover_at(self, x: int, y: int, *args: Any, **kwargs: Any) -> str:
        self.hover_at_calls.append((x, y))
        return "xdotool"

    def _authoritative_screen_bounds(self, acc: Any) -> dict[str, int] | None:
        return {"left": 10, "top": 20, "width": 30, "height": 40}


@pytest.fixture(autouse=True)
def _deterministic_retries(monkeypatch):
    """Step the retry deadline virtually instead of sleeping 5 real seconds."""
    fake = _FakeTime()
    monkeypatch.setattr("src.backends.linux.input.time", fake)
    return fake


@pytest.fixture
def xdotool_calls(monkeypatch):
    """Record native xdotool invocations; none may fire in these tests."""
    calls: list[tuple[Any, ...]] = []
    monkeypatch.setattr(
        _helpers, "_xdotool", lambda *args, **kwargs: calls.append(args),
    )
    return calls


# ── exhausted tree lookup: certain non-application ──────────────────


def test_click_exhausted_lookup_refuses_not_applied_without_native_input(
    xdotool_calls,
):
    """The live installed click(name='files', role='table cell') miss."""
    host = _Host()
    with pytest.raises(InputError) as error:
        host.click(name="files", role="table cell")
    assert error.value.outcome == "not_applied"
    assert not isinstance(error.value, RuntimeError)
    assert host.click_at_calls == []
    assert xdotool_calls == []
    # The retry window still ran to exhaustion before refusing.
    assert len(host.find_calls) > 1


def test_hover_exhausted_lookup_refuses_not_applied_without_native_input(
    xdotool_calls,
):
    host = _Host()
    with pytest.raises(InputError) as error:
        host.hover(name="files", role="table cell")
    assert error.value.outcome == "not_applied"
    assert host.hover_at_calls == []
    assert xdotool_calls == []
    assert len(host.find_calls) == 1


# ── visual search without a match: certain non-application ──────────


def test_click_visual_match_absent_refuses_not_applied_without_dispatch(
    xdotool_calls, monkeypatch
):
    monkeypatch.setattr("src.vision.find_visual_in", lambda *a, **k: None)
    host = _Host()
    host._capture_window_xwd = lambda: b"frame"
    host._fresh_window_geometry = lambda: {"x": 3, "y": 4}
    with pytest.raises(InputError) as error:
        host.click(visual="template.png")
    assert error.value.outcome == "not_applied"
    assert host.click_at_calls == []
    assert xdotool_calls == []


def test_hover_visual_match_absent_refuses_not_applied_after_search(
    xdotool_calls, monkeypatch
):
    monkeypatch.setattr("src.vision.find_visual_in", lambda *a, **k: None)
    host = _Host()
    host._capture_window_xwd = lambda: b"frame"
    host._fresh_window_geometry = lambda: {"x": 3, "y": 4}
    with pytest.raises(InputError) as error:
        host.hover(name="files", visual="template.png")
    assert error.value.outcome == "not_applied"
    # The tree search still ran first; only then did the visual search.
    assert len(host.find_calls) == 1
    assert host.hover_at_calls == []
    assert xdotool_calls == []


# ── ordinary control without actions and bounds: certain refusal ────


def test_click_zero_action_control_without_bounds_refuses_not_applied(
    xdotool_calls, monkeypatch
):
    """Live: native button resolved, zero actions, no screen bounds."""
    host = _Host(control=_Control("push button"))
    host._authoritative_screen_bounds = lambda acc: None
    monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 0)
    with pytest.raises(InputError) as error:
        host.click(name="Current Folder Menu", role="button")
    assert error.value.outcome == "not_applied"
    assert not isinstance(error.value, RuntimeError)
    assert host.click_at_calls == []
    assert xdotool_calls == []


def test_hover_control_without_bounds_refuses_not_applied(xdotool_calls):
    """Hover dispatches nothing before its cursor move, so a bounds miss
    is certain non-application."""
    host = _Host(control=_Control("push button"))
    host._authoritative_screen_bounds = lambda acc: None
    with pytest.raises(InputError) as error:
        host.hover(name="somewhere")
    assert error.value.outcome == "not_applied"
    assert host.hover_at_calls == []
    assert xdotool_calls == []


# ── earlier input may have happened: dispatch stays unknown ─────────


def test_click_swallowed_edit_focus_keeps_dispatch_unknown(monkeypatch):
    host = _Host(control=_Control("text"))  # "text" normalizes to "edit"
    host._authoritative_screen_bounds = lambda acc: None
    monkeypatch.setattr(_helpers, "_component_grab_focus", lambda acc: False)
    with pytest.raises(RuntimeError) as error:
        host.click(name="editor")
    assert not isinstance(error.value, InputError)


def test_click_refused_cell_selection_keeps_dispatch_unknown(monkeypatch):
    host = _Host(control=_Control("table cell"))
    host._authoritative_screen_bounds = lambda acc: None
    monkeypatch.setattr(_helpers, "_native_select", lambda acc: False)
    monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 0)
    with pytest.raises(RuntimeError) as error:
        host.click(name="files", role="table cell")
    assert not isinstance(error.value, InputError)


def test_dispatch_failure_after_found_control_stays_untyped(
    xdotool_calls, monkeypatch
):
    """A mid-dispatch xdotool failure must not become not_applied."""
    host = _Host(control=_Control("push button"))
    monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 1)
    monkeypatch.setattr(_helpers, "_primary_action_index", lambda acc: None)

    def die(x, y, *a, **k):
        raise RuntimeError("xdotool exited mid-dispatch")

    host.click_at = die
    with pytest.raises(RuntimeError) as error:
        host.click(name="ok")
    assert not isinstance(error.value, InputError)
    assert xdotool_calls == []


# ── retry/search behavior preserved ─────────────────────────────────


def test_click_retry_still_recovers_slow_controls(monkeypatch):
    host = _Host(control=_Control("push button"))
    host.find_errors = [RuntimeError("not yet"), RuntimeError("not yet")]
    monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 1)
    monkeypatch.setattr(_helpers, "_primary_action_index", lambda acc: 0)
    monkeypatch.setattr(_helpers, "_do_action", lambda acc, index: True)
    assert host.click(name="slow") == "atspi_action"
    assert len(host.find_calls) == 3
    assert host.click_at_calls == []


# ── the executor boundary separates the two classes ─────────────────


def test_executor_boundary_keeps_dispatch_unknown_and_refuses_absent_lookup():
    absent = InputError(
        "Control not found and no visual selector", outcome="not_applied",
    )
    dispatched = RuntimeError("xdotool exited mid-dispatch")

    assert _classify_failure_outcome(
        absent, None, action_type="click", handler_started=True,
    ) == "not_applied"
    assert _classify_failure_outcome(
        dispatched, None, action_type="click", handler_started=True,
    ) == "unknown"


# ── native-Wayland route advice names what the control supports ─────


def _wayland(host: _Host) -> _Host:
    """A native-Wayland attachment: no X11 id, an AT-SPI window title."""
    host._window_id = None
    host._atspi_window_title = "runbook.txt"
    host._authoritative_screen_bounds = lambda acc: None  # type: ignore[method-assign]
    return host


def test_wayland_zero_action_edit_is_advised_type_not_select_row(
    xdotool_calls, monkeypatch
):
    """Route-advice tier 2 finding (src/backends/linux/input.py).

    A text edit whose grab_focus is swallowed falls through to the
    coordinate tier. The single route sentence there advised
    ``select_row`` for every zero-action control, which on an edit is a
    dead route - ``select_row`` answers "this control is not in a row of
    its parent". The reason was wrong too: the edit branch never computes
    an action count, so "advertises no AT-SPI action" was unverified.
    """
    host = _wayland(_Host(control=_Control("text")))
    monkeypatch.setattr(_helpers, "_component_grab_focus", lambda acc: False)

    with pytest.raises(RouteUnavailableError) as refused:
        host.click(name="Document", role="edit")

    route, message = refused.value.route, str(refused.value)
    # The dead route is gone and the working one is named.
    assert "select_row" not in route
    assert "type with the same query" in route
    # The reason states what was actually attempted on this branch.
    assert "refuses AT-SPI focus" in message
    assert "advertises no AT-SPI action" not in message
    assert xdotool_calls == []


def test_wayland_zero_action_row_still_keeps_the_select_row_route(
    xdotool_calls, monkeypatch
):
    """The row arms keep the earlier route, and a list item
    counts: ``select_row``'s own row walk recognises it
    (src/backends/roles.py ROW_ADDRESSABLE_ROLES)."""
    for role in ("list item", "table cell", "data item"):
        host = _wayland(_Host(control=_Control(role)))
        monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 0)
        monkeypatch.setattr(_helpers, "_native_select", lambda acc: False)

        with pytest.raises(RouteUnavailableError) as refused:
            host.click(name="Documents", role=role)

        assert '"select_row"' in refused.value.route, role
    assert xdotool_calls == []


def test_wayland_press_key_never_advises_the_submit_that_re_enters_it(
    xdotool_calls,
):
    """Route-advice tier 2 finding (src/backends/linux/input.py).

    The refusal's final arm said "type with submit to enter text and
    activate in one call", but a ``submit: {"key": ...}`` is dispatched as
    ``{"type": "press_key"}`` (src/session_act.py), so that arm re-enters
    this very refusal. Only the button form activates. The context also
    claimed the session has "no consented portal RemoteDesktop stream"
    while the guard inspects attachment shape alone.
    """
    host = _wayland(_Host())

    with pytest.raises(RouteUnavailableError) as refused:
        host.press_key("Return")

    route, message = refused.value.route, str(refused.value)
    # The working submit form is named and the self-defeating one is called out.
    assert "submit.button" in route
    assert "submit.key re-enters this same refusal" in route
    # No claim about consent the guard never queried.
    assert "RemoteDesktop" not in message
    assert "consent" not in message
    assert xdotool_calls == []


def test_wayland_press_key_names_the_native_window_as_the_chord_route(xdotool_calls):
    """A frame binding has no keyboard route, and the menu advice is a dead
    end where menu items carry no accessible names (GNOME Text Editor).
    A real model followed that advice and never reached Save As; the
    working route on WSLg is the paired attach - the native window_id and
    the frame address in ONE binding - so the refusal names it first."""
    host = _wayland(_Host())

    with pytest.raises(RouteUnavailableError) as refused:
        host.press_key("ctrl+shift+s")

    route = refused.value.route
    assert route.index("attach {window_id:") < route.index("Otherwise")
    # The honesty contract travels with the route: the pairing is the
    # agent's choice, not a proven identity.
    assert "not proven to be the native window" in route
    assert xdotool_calls == []


def test_paired_binding_press_key_passes_the_wayland_guard(xdotool_calls):
    """The paired binding holds a native window_id BESIDE the frame, so the
    guard passes and the chord dispatches - exactly what a frame binding
    refuses in the test above. This is the keyboard half of the paired
    attach contract."""
    from tests.authority_helpers import best_effort_operation

    host = _wayland(_Host())
    host._window_id = 6291461  # the paired native half

    with best_effort_operation(
        request={"action": {"type": "press_key", "key": "ctrl+shift+s"}}
    ):
        assert host.press_key("ctrl+shift+s") == "xdotool"

    assert ("key", "ctrl+shift+s") in xdotool_calls


@pytest.mark.parametrize(("sent", "pressed"), [
    ("Ctrl+W", "Ctrl+w"),
    ("ctrl+w", "ctrl+w"),
    ("Ctrl+Shift+S", "Ctrl+Shift+s"),
    ("ctrl+Return", "ctrl+Return"),
    ("W", "W"),
    ("ctrl+plus", "ctrl+plus"),
])
def test_a_chord_presses_its_letter_key_without_an_unasked_shift(sent, pressed):
    """`Ctrl+W` went to xdotool as Ctrl+Shift+W: GNOME Text Editor kept the
    tab open, the reply said applied, and a model spent its budget looking
    for another way to close. Shift is pressed only when the chord says so."""
    assert xdotool_chord(sent) == pressed


@pytest.mark.parametrize(("sent", "pressed"), [
    ("*", "asterisk"),
    ("+", "plus"),
    ("ctrl++", "ctrl+plus"),
    ("ctrl+-", "ctrl+minus"),
    ("shift+=", "shift+equal"),
    ("/", "slash"),
    (".", "period"),
    ("1", "1"),
    ("Return", "Return"),
])
def test_a_printable_character_presses_its_keysym(sent, pressed):
    """xdotool takes keysym names only: KCalc's `*` was refused as
    `xdotool_bad_keystroke` while the digits after it went on, reading
    1234 for 12 × 34. The name the chord becomes passes the grammar the
    sink enforces."""
    assert xdotool_chord(sent) == pressed
    _helpers._check_keystroke("key", pressed)


def test_a_character_key_is_the_key_its_request_admitted_at_the_xdotool_sink():
    """The sink compares the key it presses with the admitted one: `*` was
    admitted and `asterisk` pressed, and the live press was refused. They
    are one key; another key is still refused."""
    pressed = _helpers._parse_xdotool(("key", xdotool_chord("*")))
    with best_effort_operation(request={"action": {"type": "press_key", "key": "*"}}):
        _authority.check_effect(pressed["kind"], detail="xdotool key",
                                material=pressed["effects"][0]["material"])
        with pytest.raises(_authority.AuthorityRefusedError):
            _authority.check_effect(pressed["kind"], detail="xdotool key", material={"key": "slash"})


class _PointerHost(InputMixin):
    """The real click_at over a bound window, on a display that says whether
    injected pointer input reaches windows."""

    _BUTTON_IDS = InputMixin._BUTTON_IDS

    def __init__(self, gap):
        self._window_id = 7
        self._gap = gap

    def _coordinate_pointer_gap(self):
        return self._gap


def test_a_coordinate_click_on_shared_xwayland_is_refused_before_anything_is_pressed(xdotool_calls):
    """On WSLg a header-bar Open button and a window's own close button both
    ignored xdotool clicks while the reply said applied."""
    with best_effort_operation("act", action_type="click"), pytest.raises(RouteUnavailableError) as refused:
        _PointerHost("shared_xwayland").click_at(10, 20)
    assert "do not reach windows on this display" in str(refused.value)
    assert "Ctrl+O" in refused.value.route
    assert xdotool_calls == []


class _ZeroActionHost(_PointerHost):
    """The real click() over a header-bar button with no AT-SPI action, on
    a display that does not deliver pointer clicks."""

    def __init__(self, control: Any) -> None:
        super().__init__("shared_xwayland")
        self.control = control

    def _find_single(self, **kwargs: Any) -> Any:
        return self.control

    def _authoritative_screen_bounds(self, acc: Any) -> dict[str, int]:
        return {"left": 1069, "top": 231, "width": 79, "height": 34}


def test_a_click_that_falls_to_the_pointer_names_the_control_and_the_keyboard_route(xdotool_calls):
    """GNOME Text Editor's header-bar Open button advertises no action, so
    click_target fell back to a pointer click; the refusal named neither,
    and its route offered click_target again."""
    with best_effort_operation("act", action_type="click"), pytest.raises(RouteUnavailableError) as refused:
        _ZeroActionHost(_Control("push button")).click(name="Open", role="button")
    message, route = str(refused.value), refused.value.route
    assert message.startswith("'Open' (button): this control advertises no AT-SPI action")
    assert "do not reach windows on this display" in message
    assert route.startswith("click_target cannot help")
    assert "Ctrl+O" in route
    assert xdotool_calls == []


class _StateSet:
    def __init__(self, states: list[str]) -> None:
        self.states = set(states)

    def contains(self, state: str) -> bool:
        return state in self.states


class _Tab(_Control):
    """A GTK 3 notebook page tab: Accessible, Collection and Component, and
    no Action, so asking it for an action count is a D-Bus Get that fails."""

    def __init__(self, name: str) -> None:
        super().__init__("page tab")
        self.name, self.selected, self.parent = name, False, None

    def get_interfaces(self) -> list[str]:
        return ["Accessible", "Collection", "Component"]

    def get_n_actions(self) -> int:
        raise RuntimeError("atspi_error: Get failed (1)")

    def get_name(self) -> str:
        return self.name

    def get_parent(self) -> Any:
        return self.parent

    def get_index_in_parent(self) -> int:
        return self.parent.tabs.index(self)

    def get_state_set(self) -> _StateSet:
        return _StateSet(["selected"] if self.selected else [])


class _TabList:
    def __init__(self, *tabs: _Tab) -> None:
        self.tabs = list(tabs)
        for tab in tabs:
            tab.parent = self

    def get_child_count(self) -> int:
        return len(self.tabs)

    def get_child_at_index(self, index: int) -> _Tab:
        return self.tabs[index]


def test_a_control_without_the_action_interface_has_no_action_and_one_with_it_keeps_its_failure():
    """Asking a Mousepad tab for its action count raised "Get failed": the
    tab lists no Action interface. That is a real zero; a failure on a
    control that does list the interface is still uncertain and raised."""
    assert _helpers._action_count_strict(_Tab("source-note.txt")) == 0

    class _ListsAction(_Tab):
        def get_interfaces(self) -> list[str]:
            return ["Accessible", "Action", "Component"]

    with pytest.raises(RuntimeError, match="Get failed"):
        _helpers._action_count_strict(_ListsAction("source-note.txt"))


@pytest.mark.parametrize(("selected", "clause"), [
    (1, ", and 'Untitled 1' is still the selected tab"),
    (0, ", and this tab is already the selected one"),
])
def test_a_refused_tab_click_says_nothing_was_clicked_and_which_tab_is_selected(
    monkeypatch, xdotool_calls, selected, clause,
):
    """After Ctrl+N a model clicked Mousepad's first tab: the tab's action
    count raised, the click was labelled unknown, and the harness stopped the
    run. A tab has no action and the pointer does not reach WSLg windows, so
    the refusal says nothing was clicked, which tab is selected, and that the
    keyboard selects another."""
    monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)
    monkeypatch.setattr(_helpers, "Atspi", SimpleNamespace(StateType=SimpleNamespace(SELECTED="selected")))
    tabs = _TabList(_Tab("source-note.txt"), _Tab("Untitled 1"))
    tabs.tabs[selected].selected = True
    with best_effort_operation("act", action_type="click"), pytest.raises(RouteUnavailableError) as refused:
        _ZeroActionHost(tabs.tabs[0]).click(name="source-note.txt", role="tab item")
    message = str(refused.value)
    assert message.startswith("'source-note.txt' (tab item): this control advertises no AT-SPI action")
    assert message.endswith("nothing was clicked" + clause)
    assert refused.value.route.startswith("click_target cannot select this tab")
    assert "Previous Tab or Next Tab menu item" in refused.value.route
    assert xdotool_calls == []


class _FakeX:
    def __init__(self, pids, comparable):
        self.pids, self.comparable = pids, comparable

    def client_pids(self):
        return self.pids

    def pids_comparable(self, pids):
        return self.comparable


@pytest.mark.parametrize(("pids", "comparable", "gap"), [
    ({1: 11}, False, "shared_xwayland"),
    ({1: 11}, True, None),
    (None, False, None),
])
def test_the_pointer_probe_refuses_only_where_pids_were_measured_in_another_namespace(
    monkeypatch, pids, comparable, gap,
):
    """A server that cannot measure pids says nothing either way."""
    import contextlib

    from src.backends.linux import windows

    monkeypatch.setattr(windows.x11_native, "connect",
                        contextlib.contextmanager(lambda: (yield _FakeX(pids, comparable))))

    class _Backend:
        pass
    backend = _Backend()
    assert windows.WindowMixin._coordinate_pointer_gap(backend) == gap


def test_the_pointer_probe_on_an_unreachable_display_refuses_nothing(monkeypatch):
    from src.backends.linux import windows

    def unavailable():
        raise windows.x11_native.X11Unavailable("no display")
    monkeypatch.setattr(windows.x11_native, "connect", unavailable)

    class _Backend:
        pass
    assert windows.WindowMixin._coordinate_pointer_gap(_Backend()) is None


# ── GTK 3 buttons: pressed with their keyboard focus and Space ──────


class _Toolkit:
    def __init__(self, toolkit: str) -> None:
        self.name, _, self.version = toolkit.partition(" ")

    def get_toolkit_name(self) -> str:
        return self.name

    def get_toolkit_version(self) -> str:
        return self.version


_PRESSABLE = ("enabled", "sensitive", "visible", "showing", "focusable")


class _Button(_Control):
    """A push button of an application that registers ``toolkit``."""

    def __init__(self, toolkit: str = "gtk 3.24.49", states: tuple = _PRESSABLE) -> None:
        super().__init__("push button")
        self.app = _Toolkit(toolkit)
        self.states = list(states)
        self.takes_focus = True

    def get_application(self) -> Any:
        return self.app

    def get_name(self) -> str:
        return "Save As..."


class _BoundHost(_Host, AtspiMixin):
    """The real click() and activate() over a binding to ``window_id``."""

    def __init__(self, control: Any, window_id: Any = 7) -> None:
        super().__init__(control)
        self._window_id = window_id


@pytest.fixture
def presses(monkeypatch):
    """What reaches the button, in order: its focus, a key, its action."""
    events: list[Any] = []
    monkeypatch.setattr("src.discover.linux._get_states", lambda acc: list(acc.states))
    monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 1)
    monkeypatch.setattr(_helpers, "_action_names", lambda acc: ["click"])
    monkeypatch.setattr(_helpers, "_primary_action_index", lambda acc, **kwargs: 0)
    monkeypatch.setattr(_helpers, "_do_action", lambda acc, index, **kwargs: events.append("action") or True)
    monkeypatch.setattr(_helpers, "_component_grab_focus", lambda acc: events.append("focus") or acc.takes_focus)
    monkeypatch.setattr(_helpers, "_component_is_focused", lambda acc: acc.takes_focus)
    monkeypatch.setattr(_helpers, "_xdotool", lambda *args, **kwargs: events.append(args))
    return events


@pytest.mark.parametrize("verb", ["click", "activate"])
def test_a_gtk3_button_is_pressed_with_its_keyboard_focus_and_space(presses, verb):
    """Clicked through its accessibility action, Mousepad's Save As button
    opened the Save dialog inside the accessibility call, and Mousepad froze
    for good once the dialog was dismissed (9 of 9 tries while a listener
    was present). It takes keyboard focus and Space instead, which runs its
    handler from Mousepad's own event loop; its action is never invoked."""
    host = _BoundHost(_Button())
    with best_effort_operation("act", action_type=verb):
        method = getattr(host, verb)(name="Save As...", role="button")
    assert method == "focus+xdotool_key:space"
    assert presses == ["focus", ("key", "space")]


@pytest.mark.parametrize(("states", "why"), [
    (("enabled", "sensitive", "visible", "focusable"), "is not showing"),
    (("enabled", "sensitive", "visible", "showing"), "cannot take keyboard focus"),
])
def test_a_gtk3_button_that_cannot_take_the_press_is_refused_before_anything_is_sent(presses, states, why):
    """Mousepad's toolbar is hidden, yet its Save As button is listed, and a
    model clicked it. Refused with the keyboard route that does the same,
    before any focus, key or action."""
    with best_effort_operation("act", action_type="click"), pytest.raises(RouteUnavailableError) as refused:
        _BoundHost(_Button(states=states)).click(name="Save As...", role="button")
    assert refused.value.code == BUTTON_NOT_PRESSABLE
    assert str(refused.value).startswith(f"'Save As...' (button) {why}")
    assert "menu item of the same name" in refused.value.route
    assert presses == []


def test_a_gtk3_button_that_does_not_take_focus_gets_no_space(presses):
    """Space reaches whatever holds focus, so it is sent only once the
    button reads focused."""
    button = _Button()
    button.takes_focus = False
    with best_effort_operation("act", action_type="click"), pytest.raises(InputError) as refused:
        _BoundHost(button).click(name="Save As...", role="button")
    assert refused.value.outcome == "not_applied"
    assert presses == ["focus"]


@pytest.mark.parametrize(("toolkit", "window_id"), [("GTK 4.22.1", 7), ("gtk 3.24.49", None)],
                         ids=["gtk4", "frame-binding"])
def test_a_button_no_key_route_covers_keeps_its_accessibility_action(presses, toolkit, window_id):
    """A GTK 4 button keeps its action: GTK 4 has no gtk_dialog_run to block
    inside a handler. A frame bound through accessibility alone, like the
    portal's Save dialog, has no native window for a key to reach, so its
    GTK 3 buttons keep the one route it has."""
    with best_effort_operation("act", action_type="click"):
        method = _BoundHost(_Button(toolkit), window_id=window_id).click(name="Save", role="button")
    assert method == "atspi_action"
    assert presses == ["action"]


# ── GTK 3 menu items: activated only from the keyboard ──────────────


class _Parent(_Control):
    def __init__(self, role_name: str, parent: Any = None) -> None:
        super().__init__(role_name)
        self.parent = parent

    def get_parent(self) -> Any:
        return self.parent


_SAVE_AS_BINDING = "s;<Alt>f:s;<Primary><Shift>s"


class _MenuItem(_Parent):
    """Mousepad's Save As menu item, its name padded as Mousepad pads it."""

    def __init__(self, toolkit: str = "gtk 3.24.52", binding: str = _SAVE_AS_BINDING,
                 parent: Any = None) -> None:
        super().__init__("menu item", parent or _Parent("menu", _Parent("menu bar")))
        self.app = _Toolkit(toolkit)
        self.binding = binding

    def get_application(self) -> Any:
        return self.app

    def get_name(self) -> str:
        return "Save As...      "

    def get_key_binding(self, index: int) -> str:
        return self.binding

    def get_child_count(self) -> int:
        return 0


@pytest.mark.parametrize("verb", ["click", "activate"])
@pytest.mark.parametrize(("binding", "route", "keys"), [
    (_SAVE_AS_BINDING, 'act with {"type": "press_key", "key": "Ctrl+Shift+S"}', ("Ctrl+Shift+S",)),
    ("", "F10 opens the menu bar", ()),
], ids=["its-shortcut", "no-shortcut"])
def test_a_gtk3_menu_item_is_refused_before_its_action_naming_the_keys_that_reach_it(
        presses, verb, binding, route, keys):
    """Activated through its accessibility action, Mousepad's File > Save
    As... opened the Save dialog inside the accessibility call, and Mousepad
    froze once the dialog was dismissed. A GTK 3 menu item is refused before
    anything is sent, naming its shortcut, or the menu bar's keys where it
    publishes none."""
    host = _BoundHost(_MenuItem(binding=binding))
    with best_effort_operation("act", action_type=verb), pytest.raises(RouteUnavailableError) as refused:
        getattr(host, verb)(name="Save As...", role="menu item")
    assert refused.value.code == MENU_ITEM_KEYBOARD_ONLY
    assert str(refused.value).startswith(
        "'Save As...' (menu item): a GTK 3 menu item is activated only from the keyboard")
    assert route in refused.value.route
    assert refused.value.keys == keys
    assert presses == []


@pytest.mark.parametrize(("toolkit", "window_id", "parent"), [
    ("gtk 3.24.52", 7, _Parent("menu", _Parent("combo box"))),
    ("gtk 3.24.52", None, None),
    ("Qt 6.10.2", 7, None),
], ids=["combo-option", "frame-binding", "qt"])
def test_a_menu_item_outside_the_refusal_keeps_its_accessibility_action(presses, toolkit, window_id, parent):
    """A GTK 3 combo box lists its options as menu items, and choosing one
    selects a value and runs no command; a frame bound through accessibility
    alone has no key route; a Qt menu item is not GTK 3."""
    host = _BoundHost(_MenuItem(toolkit=toolkit, parent=parent), window_id=window_id)
    with best_effort_operation("act", action_type="click"):
        assert host.click(name="Save As...", role="menu item") == "atspi_action"
    assert presses == ["action"]


class _FileMenu(_Parent):
    """A menu bar's File menu, listing its items while it is closed."""

    def __init__(self, toolkit: str, item: _MenuItem) -> None:
        super().__init__("menu", _Parent("menu bar"))
        self.app, self.item = _Toolkit(toolkit), item
        item.parent = self

    def get_application(self) -> Any:
        return self.app

    def get_name(self) -> str:
        return "File"

    def get_child_count(self) -> int:
        return 1

    def get_child_at_index(self, index: int) -> Any:
        return self.item


class _MenuBarHost(_BoundHost):
    def __init__(self, toolkit: str, window_id: Any = 7) -> None:
        super().__init__(None, window_id)
        self.menu = _FileMenu(toolkit, _MenuItem(toolkit=toolkit))

    def _walk_tree_entries(self) -> list[tuple[Any, str, str, str]]:
        return [(self.menu, "menu", self.menu.get_name(), "")]


@pytest.mark.parametrize(("toolkit", "window_id"), [("Qt 6.10.2", 7), ("gtk 3.24.52", None)],
                         ids=["qt", "frame-binding"])
def test_a_menu_path_names_its_items_as_they_read_without_their_padding(presses, toolkit, window_id):
    """invoke_menu_item ["File", "Save As..."] answered "Menu item not found"
    on Mousepad: its items are named "Save As...      ", padded for their
    keys, while the scene and the path name them without the padding."""
    host = _MenuBarHost(toolkit, window_id)
    with best_effort_operation("act", action_type="invoke_menu_item"):
        result = host.invoke_menu_item(["File", "Save As..."])
    assert result["path"] == ["File", "Save As..."]
    assert presses == ["action", "action"]


def test_a_menu_path_to_a_gtk3_item_is_refused_before_any_menu_opens(presses):
    """The same freeze as a click on the item, so the whole path is found
    first - GTK 3 lists a closed menu's items - and nothing is invoked, not
    even the File menu."""
    host = _MenuBarHost("gtk 3.24.52")
    with best_effort_operation("act", action_type="invoke_menu_item"), \
            pytest.raises(RouteUnavailableError) as refused:
        host.invoke_menu_item(["File", "Save As..."])
    assert refused.value.code == MENU_ITEM_KEYBOARD_ONLY
    assert "Ctrl+Shift+S" in refused.value.route
    assert presses == []


class _Menu(_Parent):
    """A menu of the menu bar, or the menu bar itself, holding ``children``."""

    def __init__(self, role_name: str, binding: str = "", children: Any = (), showing: bool = True) -> None:
        super().__init__(role_name)
        self.binding, self.children = binding, list(children)
        self.states = ["showing"] if showing else []
        for child in self.children:
            child.parent = self

    def get_key_binding(self, index: int) -> str:
        return self.binding

    def get_child_count(self) -> int:
        return len(self.children)

    def get_child_at_index(self, index: int) -> Any:
        return self.children[index]


def _toolbar_item(beside: str, showing: bool = True) -> _MenuItem:
    """Mousepad's Toolbar item, which publishes no shortcut, in its View menu
    beside an item that publishes ``beside``, under a menu bar ``showing``.
    The menus of the menu bar publish their mnemonic with its modifier."""
    toolbar = _MenuItem(binding="t;<Alt>v:t;")
    view = _Menu("menu", "<Alt>v;<Alt>v;", [_MenuItem(binding=beside), toolbar])
    _Menu("menu bar", children=[_Menu("menu", "<Alt>f;<Alt>f;"), view], showing=showing)
    return toolbar


@pytest.mark.parametrize(("beside", "showing", "route", "keys"), [
    ("a;<Alt>v:a;", True,
     'act with {"type": "press_key", "key": "Alt+V"}, then {"type": "press_key", "key": "t"}',
     ("Alt+V", "t")),
    ("t;<Alt>v:t;", True, "F10 opens the menu bar", ()),
    ("a;<Alt>v:a;", False, "F10 opens the menu bar", ()),
], ids=["its-menu-path", "a-letter-two-items-share", "menu-bar-hidden"])
def test_a_gtk3_menu_item_without_a_shortcut_is_refused_naming_its_menu_path(
        presses, beside, showing, route, keys):
    """Mousepad's Toolbar publishes no shortcut, and its refusal named F10 and
    the arrow keys, which moved one step per call; its menu path, Alt+V and
    then t, toggled it in two presses. A letter two items of one menu share
    only moves GTK's highlight, and a hidden menu bar takes no mnemonic, so
    those keep the menu bar's keys."""
    host = _BoundHost(_toolbar_item(beside, showing))
    with best_effort_operation("act", action_type="click"), pytest.raises(RouteUnavailableError) as refused:
        host.click(name="Toolbar", role="menu item")
    assert refused.value.code == MENU_ITEM_KEYBOARD_ONLY
    assert route in refused.value.route
    assert refused.value.keys == keys
    assert presses == []
