"""Functional completion.

Three bounded routes, each proved here with its refusals:

* S - object-addressed cell selection: ``Component.grab_focus`` on the
  admitted cell of a table that manages its descendants, counted only when
  that same object reads SELECTED as its table's one selected row. No index
  is ever presented; the withheld index route stays withheld.
* G - frame-binding scroll: containment in the bound AT-SPI frame's own
  extents, proved for the target's row, scrolled by the scroller's own
  scroll bar - never a wheel, never a native window.
* R - frame-binding recover: the dialog's own issuer-bound ``Cancel`` /
  ``Close`` button, proved dismissed on a window that was actually read.

Every positive case fails on the predecessor (route_unqualified,
scroll_geometry_unavailable, a refused Escape); every negative case shows
the route refusing where its proof is absent.
"""

from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import pytest

gi = pytest.importorskip("gi")
gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, GLib  # noqa: E402

from src.backends.linux import LinuxBackend, _helpers  # noqa: E402
from src.platform import a11y_worker, authority  # noqa: E402
from src.platform.contracts import (  # noqa: E402
    AuthorityRefusedError,
    CaptureUnavailableError,
    InputError,
)
from src.session_authority import SessionAuthorityMixin  # noqa: E402
from tests.test_b4_repair7_recipient_instance import (  # noqa: E402
    BUS,
    _act,
    _addr,
    _Desktop,
    _Issuer,
    _node,
)
from tests.test_session import FakeBackend, _session  # noqa: E402

COPY = "revised-note.txt"


@pytest.fixture(autouse=True)
def _worker_side_atspi(monkeypatch: pytest.MonkeyPatch) -> None:
    """The backend imports GI only inside its worker; these tests stand in
    that process, with the real state and coordinate enums."""
    monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)
    monkeypatch.setattr(_helpers, "Atspi", Atspi)


# -- S: object-addressed selection ------------------------------------------------------


class _States:
    def __init__(self, names: Any) -> None:
        self.values = {getattr(Atspi.StateType, name) for name in names}

    def contains(self, value: Any) -> bool:
        return value in self.values


class _GtkTable:
    """A GTK3 tree view's accessible: Table, managing its descendants, whose
    cell ``grab_focus`` moves the cursor - and so the selection - to the row
    the CELL OBJECT belongs to, wherever that row now sits."""

    def __init__(self, names: Any, *, manages: bool = True, mode: str = "select") -> None:
        self.app, self.path = SimpleNamespace(bus_name=BUS), "/table"
        self.manages, self.mode = manages, mode
        self.calls: List[tuple] = []
        self.rows = [_Cell(self, f"/table/cell{i}", name) for i, name in enumerate(names)]
        self.selected = {self.rows[0]}

    def get_name(self) -> str: return "Files"
    def get_role_name(self) -> str: return "table"
    def get_parent(self) -> Any: return None
    def get_table_iface(self) -> Any: return self
    def get_state_set(self) -> Any:
        return _States(["MANAGES_DESCENDANTS"] if self.manages else [])

    def get_selected_rows(self) -> List[int]:
        return sorted(self.rows.index(cell) for cell in self.selected)

    def add_row_selection(self, row: int) -> bool:
        self.calls.append(("add_row_selection", row))
        return True

    def grab(self, cell: "_Cell") -> bool:
        self.calls.append(("grab_focus", cell.path))
        if self.mode == "decline":
            return False
        if self.mode == "lost":
            raise RuntimeError("GLib.Error: Timeout was reached (grab reply lost)")
        self.selected = {cell if self.mode == "select" else self.rows[0]}
        return True


class _Cell:
    def __init__(self, table: _GtkTable, path: str, name: str) -> None:
        self.app, self.path = SimpleNamespace(bus_name=BUS), path
        self.table, self.name = table, name
        self.flags = {"SELECTABLE", "FOCUSABLE", "ENABLED", "SENSITIVE", "SHOWING"}
        self.performed: List[int] = []

    def get_name(self) -> str: return self.name
    def get_role_name(self) -> str: return "table cell"
    def get_parent(self) -> Any: return self.table
    def get_table_iface(self) -> Any: return None
    def get_n_actions(self) -> int: return 1
    def get_action_name(self, index: int) -> str: return "activate"
    def get_state_set(self) -> Any:
        return _States(self.flags | ({"SELECTED"} if self in self.table.selected else set()))

    def get_component_iface(self) -> Any:
        return SimpleNamespace(grab_focus=lambda: self.table.grab(self))

    def do_action(self, index: int) -> bool:
        self.performed.append(index)
        return True


SELECT_SCENE = {"nodes": {"tree:40": _node(COPY, [0, 0], 10, "table cell", "cell-1", y=100)}}


@pytest.fixture()
def chooser(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(_helpers, "_row_index_of_cell",
                        lambda acc: acc.table.rows.index(acc) if isinstance(acc, _Cell) else None)
    monkeypatch.setattr(_helpers, "_OBJECT_SELECTION_SETTLE_SECONDS", 0.05, raising=False)

    def build(**knobs: Any):
        table = _GtkTable(["aaa-other-files", COPY, "source-note.txt"], **knobs)
        return table, table.rows[1]
    return build


def _click_operation():
    op = _Issuer(SELECT_SCENE)._admit_operation("act", _act({"type": "click", "target": "tree:40"}))
    assert op.decision.grant is not None, op.decision.denial
    return op


def _effects(op: Any) -> List[tuple]:
    return [(e.kind, e.outcome) for e in op.context.execution.effects]


def test_s1_the_admitted_cell_is_selected_by_object_and_proved_on_it(chooser):
    table, cell = chooser()
    op = _click_operation()
    with authority.executing(op.context):
        assert _helpers._native_select(cell) is True
    assert table.calls == [("grab_focus", cell.path)]  # no index was ever presented
    assert table.selected == {cell}
    assert _effects(op) == [("atspi.selection", "applied")]


def test_s2_a_row_inserted_above_cannot_redirect_the_selection(chooser):
    """The index the admitting walk saw is stale by dispatch; the object is
    not. An index-addressed write to the old index would have hit the new
    row - the object-addressed one selects the admitted cell where it is."""
    table, cell = chooser()
    op = _click_operation()
    table.rows.insert(1, _Cell(table, "/table/decoy", COPY))  # same name, the old index
    with authority.executing(op.context):
        assert _helpers._native_select(cell) is True
    assert table.selected == {cell} and table.rows.index(cell) == 2
    assert ("add_row_selection", 1) not in table.calls


def test_s3_click_selects_and_never_activates_the_row(chooser, monkeypatch):
    table, cell = chooser()
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **kw: cell)
    op = _click_operation()
    with authority.executing(op.context):
        assert backend.click(name=COPY, role="table cell") == "atspi_selection"
    assert cell.performed == []  # `activate` would have opened the file
    assert table.selected == {cell}


@pytest.mark.parametrize("knobs, strip", [
    ({"manages": False}, set()),  # a GTK4 column view: focus is not its selection
    ({}, {"SELECTABLE"}),
    ({}, {"FOCUSABLE"}),
], ids=["table-does-not-manage-descendants", "cell-not-selectable", "cell-not-focusable"])
def test_s4_without_the_route_s_premise_the_index_route_stays_withheld(chooser, knobs, strip):
    table, cell = chooser(**knobs)
    cell.flags -= strip
    op = _click_operation()
    with authority.executing(op.context):
        with pytest.raises(AuthorityRefusedError) as refused:
            _helpers._native_select(cell)
    assert refused.value.code == authority.ROUTE_UNQUALIFIED
    assert refused.value.receipt["reason"] == "index_addressed_recipient_unbound"
    assert "object_addressed_route" not in refused.value.receipt
    assert table.calls == [] and table.selected == {table.rows[0]}
    assert _effects(op) == []


def test_s5_a_provider_that_declines_is_refused_and_never_written_by_index(chooser):
    table, cell = chooser(mode="decline")
    op = _click_operation()
    with authority.executing(op.context):
        with pytest.raises(AuthorityRefusedError) as refused:
            _helpers._native_select(cell)
    assert refused.value.code == authority.ROUTE_UNQUALIFIED
    assert refused.value.receipt["object_addressed_route"] == "declined"
    assert "nothing was selected" in str(refused.value) and "nothing was read" not in str(refused.value)
    assert table.calls == [("grab_focus", cell.path)]
    assert _effects(op) == [("atspi.selection", "not_applied")]  # the provider's own no


@pytest.mark.parametrize("mode", ["other", "lost"])
def test_s6_an_answer_without_the_same_object_proof_is_unknown_and_terminal(chooser, mode):
    """The provider answered (or may have received) the grab and another row
    is selected: never reported as a selection, and no second route runs."""
    table, cell = chooser(mode=mode)
    op = _click_operation()
    with authority.executing(op.context):
        with pytest.raises(InputError) as unproven:
            _helpers._native_select(cell)
        assert getattr(unproven.value, "outcome", None) == "unknown"
        assert not isinstance(unproven.value, AuthorityRefusedError)
        assert authority.execution_restriction() is not None
    assert ("add_row_selection", 1) not in table.calls
    assert cell not in table.selected


def test_s7_a_renamed_object_is_refused_at_the_sink_before_any_write(chooser):
    table, cell = chooser()
    op = _click_operation()
    cell.name = "source-note.txt"  # the slot's occupant is no longer what was admitted
    with authority.executing(op.context):
        with pytest.raises(AuthorityRefusedError) as refused:
            _helpers._native_select(cell)
    assert refused.value.code != authority.ROUTE_UNQUALIFIED
    assert table.calls == [] and _effects(op) == []


def test_s8_without_a_grant_the_refusal_is_authority_missing(chooser):
    table, cell = chooser()
    with pytest.raises(AuthorityRefusedError) as refused:
        _helpers._native_select(cell)
    assert refused.value.code == authority.AUTHORITY_MISSING
    assert table.calls == []


# -- G: frame-binding scroll -------------------------------------------------------------


QUEUE = {"left": 48, "top": 76, "width": 512, "height": 220}
TARGET = "Open MAINT-042"


class _FrameQueue(FakeBackend):
    """The work-order queue as an AT-SPI frame binding sees it: no
    native window, no capture, window-local extents. The button's reported
    extents sit 2 px above its row's padding - as GTK 4.22 reports them."""

    def __init__(self) -> None:
        super().__init__()
        self.window_id = None
        self.offset = 0
        self.step = 236          # what one backend scroll moves (the row's overhang)
        self.frame_box: Optional[Dict[str, int]] = {"left": 0, "top": 0, "width": 560, "height": 420}
        self.pane_box = dict(QUEUE)
        self.reveal_calls: List[Dict[str, Any]] = []
        self.state_calls: List[Dict[str, Any]] = []
        self.reveal_error: Optional[Exception] = None

    def get_window_info(self):
        return {"window_id": None, "title": "Maintenance Queue", "focused": True, "source": "atspi",
                "atspi_root": 0, "atspi_path": [0],
                "attach": {"title": "Maintenance Queue", "pid": 4242, "atspi_root": 0, "atspi_path": [0]}}

    def screenshot_region(self, bbox=None):
        raise CaptureUnavailableError("No capture provider binds pixels to this native Wayland window.",
                                      code="native_window_capture_unavailable", route="find")

    def snapshot_tree(self):
        top = 494 - self.offset
        button = {"name": TARGET, "role": "button", "actions": ["click"],
                  "states": ["visible", "showing", "enabled"],
                  "bbox": {"left": 48, "top": top, "width": 493, "height": 34},
                  "__atspi_root_index": 0, "__atspi_index_path": [0, 0, 0, 11, 0]}
        row = {"name": "", "role": "list item", "states": ["visible", "showing", "enabled"],
               "bbox": {"left": 48, "top": top, "width": 497, "height": 38},
               "__atspi_root_index": 0, "__atspi_index_path": [0, 0, 0, 11], "children": [button]}
        pane = {"name": "", "role": "pane", "raw_role": "scroll pane", "bbox": dict(self.pane_box),
                "__atspi_root_index": 0, "__atspi_index_path": [0, 0], "children": [row]}
        frame = {"name": "Maintenance Queue", "role": "window", "raw_role": "frame",
                 "__atspi_root_index": 0, "__atspi_index_path": [0], "children": [pane]}
        return {"controls": [frame]}

    def get_control_state(self, **selector):
        self.state_calls.append(selector)
        return {"bbox": dict(self.frame_box)} if self.frame_box else None

    def scroll_into_view(self, **selector):
        self.reveal_calls.append(selector)
        if self.reveal_error is not None:
            raise self.reveal_error
        self.offset += self.step
        return "atspi_scrollbar_value"

    def scroll(self, *args, **kwargs):
        raise AssertionError("a frame binding has no wheel route")


@pytest.fixture()
def queue(tmp_path):
    backend = _FrameQueue()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            yield backend, session
    finally:
        session.close()


def test_g1_a_frame_binding_scrolls_by_object_and_proves_containment(queue):
    backend, session = queue
    result = session.scroll_into_view(query={"name": TARGET, "role": "button"})
    assert result["status"] == "ok" and result["fully_visible"] is True and result["scrolled"] == 1
    (selector,) = backend.reveal_calls
    assert selector["atspi_index_path"] == [0, 0, 0, 11, 0] and selector["name"] == TARGET
    # The bound frame's own extents were read at its own position, by name and role.
    assert backend.state_calls[0]["atspi_index_path"] == [0] and backend.state_calls[0]["role"] == "window"
    again = session.scroll_into_view(query={"name": TARGET, "role": "button"})
    assert again["status"] == "noop" and again["scrolled"] == 0 and len(backend.reveal_calls) == 1


def test_g2_containment_is_proved_for_the_row_not_the_reported_button_extents(queue):
    """Scrolled by the button's reported overhang (232) the row is still 4 px
    clipped, and on the live fixture so are the button's pixels. Reporting
    fully_visible there is the false claim the row unit exists to prevent."""
    backend, session = queue
    backend.step = 232
    result = session.scroll_into_view(query={"name": TARGET, "role": "button"})
    assert result["fully_visible"] is False and result["status"] == "error"
    assert result["scrolled"] >= 1


@pytest.mark.parametrize("break_geometry", ["frame-unreadable", "scroller-outside-frame"])
def test_g3_unreadable_or_contradictory_frame_geometry_is_refused_before_any_scroll(queue, break_geometry):
    backend, session = queue
    if break_geometry == "frame-unreadable":
        backend.frame_box = None
    else:
        backend.pane_box = {"left": 900, "top": 900, "width": 512, "height": 220}
        session.observe()
    result = session.scroll_into_view(query={"name": TARGET, "role": "button"})
    assert result["error"] == "scroll_geometry_unavailable" and result["outcome"] == "not_applied"
    assert result["scrolled"] == 0 and result["fully_visible"] is False
    assert backend.reveal_calls == []


def test_g4_a_clean_miss_of_the_frame_route_is_not_applied_and_says_why(queue):
    backend, session = queue
    backend.reveal_error = InputError("its scroller exposes 0 vertical scroll bars, not exactly one",
                                      outcome="not_applied")
    result = session.scroll_into_view(query={"name": TARGET, "role": "button"})
    assert result["error"] == "not_scrollable" and result["outcome"] == "not_applied"
    assert result["scrolled"] == 0 and "scroll bars" in result["resolution"]["detail"]


class _Box:
    def __init__(self, box: Dict[str, int]) -> None:
        self.x, self.y, self.width, self.height = box["left"], box["top"], box["width"], box["height"]


class _Widget:
    """A live accessible with window-local extents and a parent chain."""

    def __init__(self, role: str, box: Any, parent: Any = None, name: str = "", states: Any = ()) -> None:
        self.role, self.box, self.parent, self.name = role, box, parent, name
        self.states, self.kids = set(states), []
        if parent is not None:
            parent.kids.append(self)

    def get_role_name(self) -> str: return self.role
    def get_name(self) -> str: return self.name
    def get_parent(self) -> Any: return self.parent
    def get_child_count(self) -> int: return len(self.kids)
    def get_child_at_index(self, index: int) -> Any: return self.kids[index]
    def get_state_set(self) -> Any: return _States(self.states)
    def get_extents(self, coord: Any) -> Any:
        box = self.box() if callable(self.box) else self.box
        return _Box(box)


class _Bar(_Widget):
    def __init__(self, parent: Any, *, high: float = 236.0, stuck: bool = False) -> None:
        super().__init__("scroll bar", {"left": 545, "top": 76, "width": 15, "height": 220}, parent,
                         states=["VERTICAL", "SHOWING"])
        self.value, self.high, self.stuck, self.writes = 0.0, high, stuck, []

    def get_value_iface(self) -> Any: return self
    def get_current_value(self) -> float: return self.value
    def get_minimum_value(self) -> float: return 0.0
    def get_maximum_value(self) -> float: return self.high

    def set_current_value(self, value: float) -> bool:
        self.writes.append(value)
        if not self.stuck:
            self.value = value
        return True


def _live_queue(**bar_knobs: Any):
    pane = _Widget("scroll pane", dict(QUEUE))
    bar = _Bar(pane, **bar_knobs)
    content = _Widget("list", lambda: {"left": 48, "top": 76 - int(bar.value), "width": 497, "height": 456}, pane)
    row = _Widget("list item", lambda: {"left": 48, "top": 494 - int(bar.value), "width": 497, "height": 38}, content)
    target = _Widget("button", lambda: {"left": 48, "top": 494 - int(bar.value), "width": 493, "height": 34},
                     row, name=TARGET)
    return pane, bar, target


def _scroll_backend(monkeypatch: pytest.MonkeyPatch, target: Any, *, window_id: Any = None) -> LinuxBackend:
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = window_id
    monkeypatch.setattr(backend, "_find_single", lambda **kw: target)
    return backend


def _scroll_operation():
    op = _Issuer(SELECT_SCENE)._admit_operation(
        "scroll_into_view", {"mode": "best_effort", "query": {"name": COPY, "role": "table cell"}})
    assert op.decision.grant is not None, op.decision.denial
    return op


def test_g5_the_scroller_s_own_bar_is_written_by_the_row_overhang_and_read_back(monkeypatch):
    pane, bar, target = _live_queue()
    backend = _scroll_backend(monkeypatch, target)
    op = _scroll_operation()
    with authority.executing(op.context):
        assert backend.scroll_into_view(name=TARGET, role="button") == "atspi_scrollbar_value"
    assert bar.writes == [236.0]  # the row's overhang; the button's reported extents asked for 232
    assert _effects(op) == [("atspi.scroll", "applied")]


def test_g6_a_bar_that_does_not_move_is_declined_never_an_applied_scroll(monkeypatch):
    """...and Component.scroll_to is not tried over it: it cannot pass a limit
    the bar could not, and on GTK 4.22 it turns a clean no into an
    unresolved provider error."""
    pane, bar, target = _live_queue(stuck=True)
    backend = _scroll_backend(monkeypatch, target)
    asked: List[Any] = []
    target.get_component = lambda: SimpleNamespace(scroll_to=lambda kind: asked.append(kind) or True)
    op = _scroll_operation()
    with authority.executing(op.context):
        with pytest.raises(InputError) as missed:
            backend.scroll_into_view(name=TARGET, role="button")
    assert getattr(missed.value, "outcome", None) == "not_applied"
    assert bar.writes == [236.0] and asked == []
    assert _effects(op) == [("atspi.scroll", "not_applied")]


def test_g6b_a_scroller_with_no_single_bar_keeps_component_scroll_to(monkeypatch):
    pane, bar, target = _live_queue()
    _Bar(pane)  # two vertical bars: no bar this route may choose
    backend = _scroll_backend(monkeypatch, target)
    asked: List[Any] = []
    target.get_component = lambda: SimpleNamespace(scroll_to=lambda kind: asked.append(kind) or True)
    op = _scroll_operation()
    with authority.executing(op.context):
        assert backend.scroll_into_view(name=TARGET, role="button") == "atspi_component_scroll"
    assert bar.writes == [] and len(asked) == 1


def test_g7_two_scroll_bars_are_an_ambiguity_not_a_choice(monkeypatch):
    pane, bar, target = _live_queue()
    _Bar(pane)
    backend = _scroll_backend(monkeypatch, target)
    step = backend._scrollbar_step(target)
    with pytest.raises(InputError) as missed:
        backend._scroll_by_scrollbar(target, {"name": TARGET}, step)
    assert getattr(missed.value, "outcome", None) == "not_applied" and "not exactly one" in str(missed.value)
    assert bar.writes == []


def test_g8_a_native_window_binding_keeps_component_scroll_to(monkeypatch):
    pane, bar, target = _live_queue()
    backend = _scroll_backend(monkeypatch, target, window_id="0x600005")
    asked: List[Any] = []
    target.get_component = lambda: SimpleNamespace(scroll_to=lambda kind: asked.append(kind) or True)
    op = _scroll_operation()
    with authority.executing(op.context):
        assert backend.scroll_into_view(name=TARGET, role="button") == "atspi_component_scroll"
    assert bar.writes == [] and len(asked) == 1


@pytest.mark.parametrize("named", ["its own", "another"])
@pytest.mark.parametrize("route", ["scroll bar", "Component.scroll_to"])
def test_g9_an_answer_that_no_object_is_at_the_path_called_ran_no_handler(monkeypatch, route, named):
    """libatspi raises a provider's answer that it has no object at a path as
    ``atspi_error`` 1. Naming the path the scroll was sent to, it says no
    handler ran (Qt 6.10.2 gives it to ScrollTo, which it does not implement):
    the scroll is declined, a clean miss, and the operation goes on. Naming
    another object, it came from a handler that ran: unresolved and terminal."""
    pane, bar, target = _live_queue()
    receiver = bar if route == "scroll bar" else target
    receiver.path, pane.path = "/org/a11y/atspi/accessible/2147483736", "/org/a11y/atspi/accessible/2147483700"
    path = receiver.path if named == "its own" else pane.path

    def answer(*args: Any) -> bool:
        raise GLib.Error(f"No such object path '{path}'", "atspi_error", 1)

    if route == "scroll bar":
        bar.set_current_value = answer
        backend = _scroll_backend(monkeypatch, target)
    else:
        target.get_component = lambda: SimpleNamespace(scroll_to=answer)
        backend = _scroll_backend(monkeypatch, target, window_id="0x600005")
    op = _scroll_operation()
    with authority.executing(op.context):
        with pytest.raises(InputError) as missed:
            backend.scroll_into_view(name=TARGET, role="button")
        terminal = authority.mutation_terminal()
    own = named == "its own"
    assert getattr(missed.value, "outcome", None) == ("not_applied" if own else "unknown")
    assert _effects(op) == [("atspi.scroll", "not_applied" if own else "may_have_applied")]
    assert terminal is not own
    assert ("so no handler ran and nothing scrolled" in str(missed.value)) is own


ENTRY = "Fixture Entry"


def _plain_window(*, entry: Any = None, panel: Any = None, top: str = "application") -> _Widget:
    """A text field in a window with no scroller, with the extents the GTK4
    fixture reports for its entry row."""
    root = _Widget(top, {"left": 0, "top": 0, "width": 0, "height": 0})
    frame = _Widget("frame", {"left": 0, "top": 0, "width": 420, "height": 320}, root)
    row = _Widget("panel", panel or {"left": 16, "top": 16, "width": 388, "height": 34}, frame)
    return _Widget("text", entry or {"left": 110, "top": 16, "width": 294, "height": 34}, row, name=ENTRY)


def _gtk_422_component(asked: List[Any]) -> Any:
    """GTK 4.22 answers every Component.scroll_to with a provider error."""
    def scroll_to(kind: Any) -> bool:
        asked.append(kind)
        raise RuntimeError("atspi_error:  (1)")
    return SimpleNamespace(scroll_to=scroll_to)


@pytest.mark.parametrize("window_id", [None, "0x600005"])
def test_g9_a_control_already_in_view_is_not_scrolled(monkeypatch, window_id):
    """Sent for a control that needs no reveal, GTK 4.22's error left the
    caller's text entry ``unknown`` before any text was written."""
    target = _plain_window()
    asked: List[Any] = []
    target.get_component = lambda: _gtk_422_component(asked)
    backend = _scroll_backend(monkeypatch, target, window_id=window_id)
    op = _scroll_operation()
    with authority.executing(op.context):
        assert backend.scroll_into_view(name=ENTRY, role="edit") == "noop:already_in_view"
    assert asked == [] and _effects(op) == []


def _unreadable() -> Dict[str, int]:
    raise RuntimeError("the accessible went away")


@pytest.mark.parametrize("unproved", [
    # Runs past the bottom edge of its window.
    {"entry": {"left": 110, "top": 300, "width": 294, "height": 34},
     "panel": {"left": 16, "top": 16, "width": 388, "height": 400}},
    # Sits outside an ancestor that fits the window: that ancestor clips it.
    {"entry": {"left": 110, "top": 60, "width": 294, "height": 34}},
    {"panel": _unreadable},
    # The parent chain ends without reaching an application.
    {"top": "panel"},
])
def test_g10_a_view_that_is_not_proved_keeps_component_scroll_to(monkeypatch, unproved):
    """...and a provider error after that dispatch still ends ``unknown``."""
    target = _plain_window(**unproved)
    asked: List[Any] = []
    target.get_component = lambda: _gtk_422_component(asked)
    backend = _scroll_backend(monkeypatch, target, window_id="0x600005")
    op = _scroll_operation()
    with authority.executing(op.context):
        with pytest.raises(InputError) as stopped:
            backend.scroll_into_view(name=ENTRY, role="edit")
    assert getattr(stopped.value, "outcome", None) == "unknown"
    assert len(asked) == 1 and _effects(op) == [("atspi.scroll", "may_have_applied")]


# -- R: frame-binding recover -------------------------------------------------------------


def _dialog_dismissal_button(scene: Dict[str, Any], dialog: str) -> Dict[str, Any]:
    # Imported per call: on the predecessor the resolver does not exist, and
    # each case should say so itself instead of failing the whole module.
    from src.session_act import _dialog_dismissal_button as resolve

    return resolve(scene, dialog)


def _scene_node(name: str, role: str, parent: Optional[str], *, states: Any = ("showing", "enabled"),
                dialog: bool = False) -> Dict[str, Any]:
    node: Dict[str, Any] = {"name": name, "role": role, "parent_id": parent, "states": list(states)}
    if dialog:
        node["dialog"] = {"purpose": "error"}
    return node


def _alert_scene(**extra: Dict[str, Any]) -> Dict[str, Any]:
    nodes = {
        "win": _scene_node("source-note.txt - Text Editor", "window", None),
        "win-close": _scene_node("Close", "button", "win"),
        "alert": _scene_node("Save Changes?", "alert", "win", dialog=True),
        "cancel": _scene_node("Cancel", "button", "alert"),
        "discard": _scene_node("Discard", "button", "alert"),
        "save": _scene_node("Save", "button", "alert"),
    }
    nodes.update(extra)
    return {"nodes": nodes}


def test_r1_the_dismissal_button_is_the_dialog_s_own_cancel_never_the_host_s_close():
    found = _dialog_dismissal_button(_alert_scene(), "alert")
    assert found == {"scope": "alert", "button": "cancel", "label": "Cancel"}


def test_r2_a_chooser_widget_is_dismissed_by_the_dialog_around_it():
    scene = {"nodes": {
        "dialog": _scene_node("Save a File", "file chooser", None, dialog=True),
        "cancel": _scene_node("Cancel", "button", "dialog"),
        "widget": _scene_node("File Chooser Widget", "file chooser", "dialog", dialog=True),
        "hidden": _scene_node("Cancel", "button", "widget", states=("enabled",)),  # a popover, not showing
    }}
    for dialog in ("widget", "dialog"):
        assert _dialog_dismissal_button(scene, dialog) == {"scope": "dialog", "button": "cancel",
                                                           "label": "Cancel"}


def test_r3_two_cancels_are_an_ambiguity_and_close_is_used_only_without_any_cancel():
    twice = _dialog_dismissal_button(
        _alert_scene(other=_scene_node("Cancel", "button", "alert")), "alert")
    assert twice["button"] is None and twice["ambiguous"] == 2
    scene = _alert_scene(close=_scene_node("Close", "button", "alert"))
    del scene["nodes"]["cancel"]
    assert _dialog_dismissal_button(scene, "alert")["button"] == "close"
    del scene["nodes"]["close"]
    assert _dialog_dismissal_button(scene, "alert")["button"] is None  # Discard/Save are decisions


class _FrameAlert(FakeBackend):
    """An editor bound by its AT-SPI frame, showing an in-window alert."""

    def __init__(self) -> None:
        super().__init__()
        self.window_id = None
        self._atspi_pid, self._atspi_root, self._atspi_path = 4242, 0, [0]
        self._atspi_frame_address = _addr("frame")
        self.alert_open, self.alert_sticky = True, False
        self.walk_fails_after_press = False
        self.frame_registered = True
        self.pressed = False

    def get_window_info(self):
        return {"window_id": None, "title": "Editor", "focused": True, "source": "atspi",
                "atspi_root": 0, "atspi_path": [0]}

    def screenshot_region(self, bbox=None):
        raise CaptureUnavailableError("no capture", code="native_window_capture_unavailable", route="find")

    def snapshot_tree(self):
        if self.pressed and self.walk_fails_after_press:
            raise RuntimeError("tree walk worker_snapshot_failed")

        def control(name: str, role: str, path: List[int], **more: Any) -> Dict[str, Any]:
            return {"name": name, "role": role, "states": ["visible", "showing", "enabled"],
                    "bbox": {"left": 10 + 40 * path[-1], "top": 10 * len(path), "width": 30, "height": 10},
                    "__atspi_root_index": 0, "__atspi_index_path": path,
                    "__atspi_object": _addr("-".join(map(str, path))), **more}
        kids = [control("Close", "button", [0, 0], actions=["click"])]
        if self.alert_open:
            kids.append(control("Save Changes?", "dialog", [0, 1], raw_role="alert", children=[
                control("Cancel", "button", [0, 1, 0], actions=["click"]),
                control("Discard", "button", [0, 1, 1], actions=["click"]),
                control("Save", "button", [0, 1, 2], actions=["click"])]))
        return {"controls": [control("Editor", "window", [0], raw_role="frame", children=kids)]}

    def _available_atspi_apps(self):
        tops = [{"atspi_root": 0, "atspi_path": [0], "title": "Editor",
                 "a11y_address": dict(self._atspi_frame_address)}] if self.frame_registered else []
        return [{"pid": 4242, "name": "editor", "top_levels": tops}]

    def invalidate_caches(self):
        return None

    def click(self, **selector):
        self.click_calls.append(selector)
        self.pressed = True
        if not self.alert_sticky:
            self.alert_open = False
        return "atspi_action"

    def press_key(self, key: str = ""):
        raise AssertionError("a frame binding has no keystroke route")


@pytest.fixture()
def alert(tmp_path, monkeypatch):
    monkeypatch.setattr("src.session_act.time.sleep", lambda seconds: None)
    backend = _FrameAlert()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            yield backend, session
    finally:
        session.close()


def test_r4_recover_on_a_frame_binding_presses_the_alert_s_own_cancel(alert):
    backend, session = alert
    assert session.status()["dialogs"][0]["title"] == "Save Changes?"
    result = session.recover()
    (entry,) = result["dialogs"]
    assert entry["reason"] == "in_window" and entry["method"] == "native_click:Cancel:atspi_action"
    assert entry["dismissed"] is True and result["recovered"] is True
    (pressed,) = backend.click_calls
    assert pressed["name"] == "Cancel" and pressed["atspi_index_path"] == [0, 1, 0]
    assert "bound_window_closed" not in result and result["observation"]["dialogs"] == []


def test_r5_a_dialog_still_listed_after_the_press_is_never_dismissed(alert):
    backend, session = alert
    backend.alert_sticky = True
    result = session.recover()
    (entry,) = result["dialogs"]
    assert entry["method"] and entry["dismissed"] is False and result["recovered"] is False


def test_r6_a_failed_walk_over_a_still_registered_window_proves_nothing(alert):
    """The observation after the press lists no dialog only because it could
    not read the window. The predecessor's rule would call that dismissed."""
    backend, session = alert
    backend.walk_fails_after_press = True
    result = session.recover()
    (entry,) = result["dialogs"]
    assert entry["dismissed"] is False and entry["outcome"] == "unknown" and "unverified" in entry["error"]
    assert result["recovered"] is False and result["outcome"] == "unknown"


def test_r7_when_the_bound_window_was_the_dialog_its_leaving_the_registry_is_the_proof(alert):
    backend, session = alert
    backend.walk_fails_after_press = True
    original = backend.click

    def press_and_close(**selector):
        backend.frame_registered = False
        return original(**selector)
    backend.click = press_and_close
    result = session.recover()
    (entry,) = result["dialogs"]
    assert entry["dismissed"] is True and result["recovered"] is True
    assert result["bound_window_closed"] is True and result["next"]["command"] == "windows"


def _press_closes_the_bound_frame(backend):
    original = backend.click

    def press_and_close(**selector):
        backend.frame_registered = False
        return original(**selector)
    backend.click = press_and_close


def _act_discard(session):
    with patch("src.vision.ocr.list_text", return_value=[]):
        return session.process({
            "command": "act", "mode": "best_effort",
            "action": {"type": "click_target", "query": {"name": "Discard", "role": "button"}},
        })


def test_r7b_an_act_that_closes_the_bound_window_says_so_and_offers_the_earlier_attach(alert):
    """Clicking Save in a dialog bound as a frame closed the window the
    session reads through; the reply still said the window was unchanged
    and offered nothing, so the model's next chord was refused and it
    spent calls finding its editor again."""
    from src.mcp_agent_results import _project_agent_result
    from src.session_dispatch import _remember_attach

    backend, session = alert
    editor = {"window_id": 77, "title": "notes.txt", "atspi_root": 0, "atspi_path": [0], "mode": "best_effort"}
    _remember_attach(session, {"command": "attach", **editor})
    _remember_attach(session, {"command": "attach", "pid": 4242, "title": "Editor",
                               "atspi_root": 0, "atspi_path": [0], "mode": "best_effort"})
    # Save As renamed the editor window: attach checks the title it is given.
    backend.list_desktop_windows = lambda: [{"window_id": 77, "title": "copy.txt"}]
    _press_closes_the_bound_frame(backend)

    result = _act_discard(session)

    assert result["bound_window_closed"] is True
    renamed = {**editor, "title": "copy.txt"}
    assert result["next"] == {
        "command": "attach",
        "attach": renamed,
        "reason": "the attached window closed with this action; this is the "
                  "attach you held before it, with that window's current "
                  "title, and attaching re-checks it in full",
    }
    projected = _project_agent_result("act", result, repeats={})
    assert projected["observation"]["window"] == {"closed": True}
    assert projected["next"]["attach"] == renamed


def test_r7e_an_earlier_window_that_is_gone_is_not_offered(alert):
    from src.session_dispatch import _remember_attach

    backend, session = alert
    _remember_attach(session, {"command": "attach", "window_id": 77, "title": "notes.txt",
                               "atspi_root": 0, "atspi_path": [0], "mode": "best_effort"})
    _remember_attach(session, {"command": "attach", "pid": 4242, "title": "Editor",
                               "atspi_root": 0, "atspi_path": [0], "mode": "best_effort"})
    backend.list_desktop_windows = lambda: []
    _press_closes_the_bound_frame(backend)
    result = _act_discard(session)
    assert result["bound_window_closed"] is True and result["next"]["command"] == "windows"


def test_r7c_without_an_earlier_attach_the_closed_window_points_at_windows(alert):
    backend, session = alert
    _press_closes_the_bound_frame(backend)
    result = _act_discard(session)
    assert result["bound_window_closed"] is True and result["next"]["command"] == "windows"


def test_r7d_an_act_whose_bound_window_stays_registered_claims_no_closure(alert):
    """Effects listing a closed dialog are not proof: only the bound frame
    leaving the accessibility registry is."""
    _, session = alert
    result = _act_discard(session)
    assert result["effects"]["windows_closed"]
    assert "bound_window_closed" not in result


def test_r7k_a_dialog_window_bound_by_its_id_that_closes_offers_the_earlier_attach(tmp_path, monkeypatch):
    """FeatherPad's Save dialog is a window of its own, bound by its id. Its
    Save button closed that window: the binding went stale, the reply's
    observation said to start a new session, and nothing pointed back to the
    editor, which was still open."""
    from src.session_dispatch import _remember_attach

    backend = FakeBackend()
    backend._window_id = 9001
    gone = {9001}
    backend.native_window_liveness = lambda window_id: "absent" if int(window_id) in gone else "live"
    backend.list_desktop_windows = lambda: [{"window_id": 77, "title": "copy.txt"}]
    session = _session(tmp_path, backend)
    editor = {"window_id": 77, "title": "notes.txt", "atspi_root": 0, "atspi_path": [0],
              "mode": "best_effort"}
    _remember_attach(session, {"command": "attach", **editor})
    _remember_attach(session, {"command": "attach", "window_id": 9001, "title": "Save as...",
                               "atspi_root": 0, "atspi_path": [1], "mode": "best_effort"})
    state = {"native_id": 9001, "attachment_epoch": 2, "status": "stale"}
    monkeypatch.setattr(session, "exact_binding_state", lambda: dict(state))

    result: Dict[str, Any] = {"status": "ok"}
    session.note_bound_window_closed(result)
    assert result["bound_window_closed"] is True
    assert result["next"]["attach"] == {**editor, "title": "copy.txt"}

    # A binding still live, or a stale one whose window still answers, claims nothing.
    for status, absent in (("live", {9001}), ("stale", set())):
        state["status"] = status
        gone.clear()
        gone.update(absent)
        quiet: Dict[str, Any] = {"status": "ok"}
        session.note_bound_window_closed(quiet)
        assert "bound_window_closed" not in quiet and "next" not in quiet
    session.close()


def test_r7m_a_dialog_attached_by_its_window_and_then_paired_offers_the_editor_not_itself(tmp_path, monkeypatch):
    """A FeatherPad run attached the Save dialog by its window_id, then took
    the paired attach it was offered. Its Save closed the dialog, and the
    reply offered the attach held just before - the closed dialog's own -
    where the editor was the window to go back to."""
    from src.session_dispatch import _remember_attach

    backend = FakeBackend()
    backend._window_id = 9001
    backend.native_window_liveness = lambda window_id: "absent" if int(window_id) == 9001 else "live"
    backend.list_desktop_windows = lambda: [{"window_id": 77, "title": "copy.txt"}]
    session = _session(tmp_path, backend)
    editor = {"window_id": 77, "title": "notes.txt", "atspi_root": 0, "atspi_path": [0],
              "mode": "best_effort"}
    _remember_attach(session, {"command": "attach", **editor})
    _remember_attach(session, {"command": "attach", "window_id": 9001, "mode": "best_effort"})
    _remember_attach(session, {"command": "attach", "window_id": 9001, "title": "Save as...",
                               "atspi_root": 0, "atspi_path": [1], "mode": "best_effort"})
    monkeypatch.setattr(session, "exact_binding_state",
                        lambda: {"native_id": 9001, "attachment_epoch": 3, "status": "stale"})

    result: Dict[str, Any] = {"status": "ok"}
    session.note_bound_window_closed(result)
    assert result["next"]["attach"] == {**editor, "title": "copy.txt"}
    session.close()


@pytest.mark.parametrize("dialog_open", [False, True], ids=["dialog-gone", "dialog-registered"])
def test_r7n_a_closed_dialog_is_never_offered_and_an_application_that_quit_is_named(
        tmp_path, monkeypatch, dialog_open):
    """Mousepad quits when its last tab closes. A run pressed Ctrl+W on the
    copy's only tab long after its Save dialog had closed: the reply offered
    the dialog's attach, a window gone with the dialog, while Mousepad itself
    had quit and nothing said so."""
    from src.session_dispatch import _remember_attach

    backend = FakeBackend()
    backend._window_id = 77
    backend._native_window_pid = 4242
    backend.native_window_liveness = lambda window_id: "absent"
    backend.list_desktop_windows = lambda: []
    dialog = {"title": "Save As", "atspi_root": 0, "atspi_path": [1]}
    backend._available_atspi_apps = lambda: (
        [{"pid": 4242, "name": "org.xfce.mousepad", "read": "complete", "top_levels": [dialog]}]
        if dialog_open else [])
    session = _session(tmp_path, backend)
    _remember_attach(session, {"command": "attach", "window_id": 77, "title": "notes.txt - Mousepad",
                               "atspi_root": 0, "atspi_path": [0], "mode": "best_effort"})
    _remember_attach(session, {"command": "attach", "pid": 4242, **dialog, "mode": "best_effort"})
    _remember_attach(session, {"command": "attach", "window_id": 77, "title": "copy.txt - Mousepad",
                               "atspi_root": 0, "atspi_path": [0], "mode": "best_effort"})
    monkeypatch.setattr(session, "exact_binding_state",
                        lambda: {"native_id": 77, "attachment_epoch": 3, "status": "stale"})

    result: Dict[str, Any] = {"status": "ok"}
    session.note_bound_window_closed(result)

    assert result["bound_window_closed"] is True
    if dialog_open:
        assert result["next"]["command"] == "attach"
        assert result["next"]["attach"] == {"pid": 4242, **dialog, "mode": "best_effort"}
    else:
        assert result["next"]["command"] == "windows"
        assert "(pid 4242) shows no window any more: it has quit" in result["next"]["reason"]
        # Launched again by its own request, paired as the launch's reply
        # would offer: the relaunch is one call, not two.
        assert ("launch it with attach {exe, arguments: [the file's path], pair: true}"
                in result["next"]["reason"])
    session.close()


def test_r7l_a_closed_save_dialog_window_names_the_application_s_own_close_and_open_keys(tmp_path, monkeypatch):
    """After FeatherPad's own Save dialog closed, the way to read the saved
    file is to close the document and open it again; FeatherPad's Close is
    Ctrl+Shift+Q, which its menu item published in an earlier observation,
    and GNOME Text Editor's Ctrl+W does nothing there. Told only
    "(Ctrl+Shift+Q)", 2 of 5 runs reasoned that it might quit FeatherPad and
    never closed the document, so each key is named with the menu item it
    comes from."""
    from src.session_dispatch import _remember_attach

    backend = FakeBackend()
    backend._window_id = 9001
    backend._atspi_pid, backend._atspi_app_name = 4242, "FeatherPad"
    backend.native_window_liveness = lambda window_id: "absent"
    backend.list_desktop_windows = lambda: [{"window_id": 77, "title": "copy.txt"}]
    session = _session(tmp_path, backend)
    _remember_attach(session, {"command": "attach", "window_id": 77, "title": "notes.txt",
                               "atspi_root": 0, "atspi_path": [0], "mode": "best_effort"})
    _remember_attach(session, {"command": "attach", "window_id": 9001, "title": "Save as...",
                               "atspi_root": 0, "atspi_path": [1], "mode": "best_effort"})
    editor = {"window_id": 77, "pid": 4242}
    session._remember_published_shortcuts({"coordinate_window": editor, "nodes": {
        "tree:close": {"name": "Close", "role": "menu item", "shortcut": "Ctrl+Shift+Q"},
        "tree:open": {"name": "Open", "role": "menu item", "shortcut": "Ctrl+O"},
    }})
    # The observation before Save closed it: the dialog, a window of its own.
    session.scene = {"coordinate_window": {"window_id": 9001, "pid": 4242}, "nodes": {
        "tree:save-as": {"role": "dialog", "name": "Save as...", "window_id": 9001,
                         "dialog": {"purpose": "prompt", "buttons": [{"label": "Save"}]}},
    }}
    monkeypatch.setattr(session, "exact_binding_state",
                        lambda: {"native_id": 9001, "attachment_epoch": 2, "status": "stale"})

    result: Dict[str, Any] = {"status": "ok"}
    session.note_bound_window_closed(result)
    then = result["next"]["then"]
    assert ("close its document after attaching (Ctrl+Shift+Q, the shortcut "
            "FeatherPad's own Close menu item lists)") in then
    assert "open it again with Ctrl+O, the shortcut its Open menu item lists:" in then
    assert "Ctrl+W" not in then
    session.close()


class _FrameChooser(_FrameAlert):
    """A portal file chooser bound by its AT-SPI frame, its affirmative
    button ``affirm`` (Save or Open); the press closes it."""

    def __init__(self, affirm: str) -> None:
        super().__init__()
        self.affirm = affirm

    def get_window_info(self):
        return {"window_id": None, "title": f"{self.affirm} a File", "focused": True,
                "source": "atspi", "atspi_root": 0, "atspi_path": [0]}

    def snapshot_tree(self):
        if self.pressed:
            return {"controls": []}

        def control(name: str, role: str, path: List[int], **more: Any) -> Dict[str, Any]:
            return {"name": name, "role": role, "states": ["visible", "showing", "enabled"],
                    "bbox": {"left": 10 + 40 * path[-1], "top": 10 * len(path), "width": 30, "height": 10},
                    "__atspi_root_index": 0, "__atspi_index_path": path,
                    "__atspi_object": _addr("-".join(map(str, path))), **more}
        return {"controls": [control(f"{self.affirm} a File", "dialog", [0], raw_role="file chooser", children=[
            control("Name", "edit", [0, 0], states=["visible", "showing", "enabled", "editable"]),
            control("Cancel", "button", [0, 1], actions=["click"]),
            control(self.affirm, "button", [0, 2], actions=["click"])])]}


@pytest.mark.parametrize(("affirm", "said"), [("Save", True), ("Open", False)])
def test_r7f_a_closed_save_dialog_says_to_close_the_document_before_reading_the_file(
        tmp_path, monkeypatch, affirm, said):
    """Nine of ninety DeepSeek runs opened the saved copy while its tab was
    still open: GNOME Text Editor only switched to the tab, and the read
    showed the buffer, not the file. The reply that closes a save dialog
    says to close the document first and names the way back, Ctrl+O and the
    Open dialog: two runs told only to open the file again tried the header
    bar's recent-files popover instead. Closing an Open dialog says nothing."""
    monkeypatch.setattr("src.session_act.time.sleep", lambda seconds: None)
    backend = _FrameChooser(affirm)
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            _press_closes_the_bound_frame(backend)
            result = session.process({
                "command": "act", "mode": "best_effort",
                "action": {"type": "click_target", "query": {"name": affirm, "role": "button"}},
            })
        assert result["bound_window_closed"] is True
        then = result["next"].get("then")
        if said:
            from src.mcp_agent_results import _project_agent_result

            assert "close its document" in then and "only switches to its tab" in then
            assert "Ctrl+O" in then and "the file's row" in then
            # GNOME Text Editor publishes no shortcuts: its keys are named,
            # never attributed to a menu item that does not list them.
            assert "(Ctrl+W)" in then and "menu item lists" not in then
            assert _project_agent_result("act", result, repeats={})["next"]["then"] == then
        else:
            assert then is None
    finally:
        session.close()


@pytest.mark.parametrize("affirm", ["Save", "Open"])
def test_r7g_a_save_chooser_s_proposed_type_names_the_file_and_saves_in_one_call(
        tmp_path, monkeypatch, affirm):
    """Every one of 90 DeepSeek save-copy runs typed the name and clicked
    Save as two calls. The attach of a save chooser proposes one `type`,
    leading its reply: with the name and the mode added it enters the name,
    presses Save and closes the dialog. An Open dialog gets no proposal."""
    from src.mcp_agent_results import _project_agent_result

    monkeypatch.setattr("src.session_act.time.sleep", lambda seconds: None)
    backend = _FrameChooser(affirm)
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            proposal = session.attach_save_route()
            if affirm == "Open":
                assert proposal is None
                return
            projected = _project_agent_result(
                "attach", {"status": "ok", "attached": True, "observation": {"status": "ok"},
                           "next": proposal}, repeats={})
            assert list(projected)[:3] == ["status", "attached", "next"]
            _press_closes_the_bound_frame(backend)
            result = session.process({"command": "type", "mode": "best_effort",
                                      **proposal["arguments"], "text": "revised-note.txt"})
        assert backend.text_value == "revised-note.txt"
        assert len(backend.click_calls) == 1 and backend.pressed is True
        assert result["bound_window_closed"] is True
        assert "close its document" in result["next"]["then"]
    finally:
        session.close()


@pytest.mark.parametrize(("verbosity", "dumped"), [("compact", False), ("full", True)])
def test_r7h_a_submit_stage_reports_its_effects_as_compactly_as_an_act(
        tmp_path, monkeypatch, verbosity, dumped):
    """The submit stage of `type` kept every removed control and text of
    the closed Save dialog, a kilobyte per save, where `act` at compact
    verbosity reports counts and the closed windows. At compact verbosity
    the stage now reads as that act does; asked for full, it keeps all."""
    monkeypatch.setattr("src.session_act.time.sleep", lambda seconds: None)
    backend = _FrameChooser("Save")
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            proposal = session.attach_save_route()
            _press_closes_the_bound_frame(backend)
            result = session.process({"command": "type", "mode": "best_effort", "verbosity": verbosity,
                                      **proposal["arguments"], "text": "revised-note.txt"})
        effects = result["submit"]["result"]["effects"]
        assert effects["counts"]["controls_removed"] > 0
        assert [row["title"] for row in effects["windows_closed"]] == ["Save a File"]
        assert ("controls_removed" in effects) is dumped
        assert result["bound_window_closed"] is True
    finally:
        session.close()


def _frame_control(name: str, role: str, path: List[int], **more: Any) -> Dict[str, Any]:
    return {"name": name, "role": role, "states": ["visible", "showing", "enabled"],
            "bbox": {"left": 10 + 40 * path[-1], "top": 10 * len(path), "width": 30, "height": 10},
            "__atspi_root_index": 0, "__atspi_index_path": path,
            "__atspi_object": _addr("-".join(map(str, path))), **more}


class _FrameChooserAroundItsWidget(_FrameChooser):
    """The portal's Save dialog as GTK builds it: the frame is a file chooser
    dialog, and the file chooser widget inside it reads as a second one."""

    def snapshot_tree(self):
        if self.pressed:
            return {"controls": []}
        control = _frame_control
        return {"controls": [control("Save a File", "dialog", [0], raw_role="file chooser", children=[
            control("File Chooser Widget", "dialog", [0, 0], raw_role="file chooser", children=[
                control("Name", "edit", [0, 0, 0], states=["visible", "showing", "enabled", "editable"])]),
            control("Cancel", "button", [0, 1], actions=["click"]),
            control("Save", "button", [0, 2], actions=["click"])])]}


def test_r7i_a_dialog_that_closed_with_the_one_recover_dismissed_is_not_remaining(
        tmp_path, monkeypatch):
    """With max_dismiss 1, recover pressed the Save dialog's Cancel for its
    file chooser widget, which closed the dialog's window, and still listed
    the dialog itself as remaining, recovered false, beside an observation
    showing the window closed and no dialog."""
    monkeypatch.setattr("src.session_act.time.sleep", lambda seconds: None)
    backend = _FrameChooserAroundItsWidget("Save")
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            _press_closes_the_bound_frame(backend)
            result = session.recover(max_dismiss=1)
        assert len(backend.click_calls) == 1
        assert result["bound_window_closed"] is True and result["observation"]["dialogs"] == []
        assert result["recovered"] is True and result["remaining"] == []
        pressed, closed_with_it = sorted(result["dialogs"], key=lambda entry: not entry.get("method"))
        assert pressed["dismissed"] is True
        assert closed_with_it["gone"] is True and not closed_with_it["method"]
    finally:
        session.close()


class _FrameTwoAlerts(_FrameAlert):
    """Two separate alerts in the bound frame; a press closes only its own."""

    def __init__(self) -> None:
        super().__init__()
        self.open_alerts = {1: "Save Changes?", 2: "Reload?"}

    def snapshot_tree(self):
        control = _frame_control
        kids = [control("Close", "button", [0, 0], actions=["click"])]
        for index, title in sorted(self.open_alerts.items()):
            kids.append(control(title, "dialog", [0, index], raw_role="alert", children=[
                control("Cancel", "button", [0, index, 0], actions=["click"])]))
        return {"controls": [control("Editor", "window", [0], raw_role="frame", children=kids)]}

    def click(self, **selector):
        self.click_calls.append(selector)
        self.open_alerts.pop(selector["atspi_index_path"][1], None)
        return "atspi_action"


def test_r7j_a_dialog_the_press_did_not_close_stays_remaining(tmp_path, monkeypatch):
    monkeypatch.setattr("src.session_act.time.sleep", lambda seconds: None)
    backend = _FrameTwoAlerts()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            result = session.recover(max_dismiss=1)
        assert len(backend.click_calls) == 1
        (left,) = result["remaining"]
        assert left["title"] in backend.open_alerts.values() and "gone" not in left
        assert result["recovered"] is False
    finally:
        session.close()


def test_r8_a_refused_native_press_says_authority_not_no_such_button(tmp_path):
    """A portal chooser's Cancel was showing and enabled,
    the worker refused the press (recipient mismatch), and recover reported
    that the dialog 'exposes no Cancel/Close button'. (A session attached
    to nothing: recover presses a native dialog's Cancel only there.)"""
    from tests.test_session import NativeDialogBackend

    backend = NativeDialogBackend(attached=False)

    def refuse(**selector):
        backend.click_calls.append(selector)
        raise AuthorityRefusedError(authority.AUTHORITY_TARGET_MISMATCH,
                                    "its recipient field pid=2343 does not match what the grant bound")
    backend.click = refuse
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.recover()
    (entry,) = result["dialogs"]
    assert "exposes no" not in entry["error"]
    assert "authority" in entry["error"] and "attach the dialog explicitly" in entry["error"]
    assert entry["dismissed"] is False and backend.dialog_open is True
    session.close()


# -- R: the dismissal button is the issuer's to bind, never the request's -----------------


FRAME_ADDRESS = _addr("save-dialog")
DIALOG_SCENE = {"nodes": {
    "tree:1": {**_node("Save a File", [0], 0, "dialog", "save-dialog"), "dialog": {"purpose": "file_chooser"},
               "states": ["showing", "enabled"], "parent_id": None},
    "tree:2": {**_node("Cancel", [0, 0], 10, "button", "cancel-1"), "states": ["showing", "enabled"],
               "parent_id": "tree:1"},
    "tree:3": {**_node("Save", [0, 1], 60, "button", "save-1"), "states": ["showing", "enabled"],
               "parent_id": "tree:1"},
}}
FRAME_RECIPIENT = {"pid": 777, "atspi_root": 0, "atspi_path": [0], "atspi_title": "Save a File",
                   "atspi_address": FRAME_ADDRESS}


class _FrameIssuer(SessionAuthorityMixin):
    def __init__(self, scene: Dict[str, Any], *, native: bool = False) -> None:
        self.scene, self._previous_targets = copy.deepcopy(scene), None
        self.backend = SimpleNamespace(
            _window_id="4242" if native else None, _pid=777,
            _atspi_root=None if native else 0, _atspi_path=None if native else [0],
            _atspi_window_title="" if native else "Save a File",
            _atspi_frame_address=None if native else dict(FRAME_ADDRESS),
            _a11y_client=SimpleNamespace(worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, generation=1))


def _recover_grant(**request: Any) -> authority.OperationGrant:
    op = _FrameIssuer(DIALOG_SCENE)._admit_operation("recover", {"mode": "best_effort", **request})
    assert op.decision.grant is not None, op.decision.denial
    return op.decision.grant


def test_r9_the_issuer_binds_the_dialog_s_cancel_and_ignores_a_request_s_own_target():
    forged = [{"target": "tree:3", "reference_binding": [{"name": "Save", "role": "button"}]}]
    bound = _FrameIssuer(DIALOG_SCENE)._bind_references_for_admission(
        "recover", {"mode": "best_effort", "dismissals": forged})
    (dismissal,) = bound["dismissals"]
    assert dismissal["target"] == "tree:2"
    assert any(p.get("name") == "Cancel" for p in dismissal[authority.REFERENCE_BINDING_KEY])
    # Not on a native-window binding, and not when the caller asked for detection only.
    native = _FrameIssuer(DIALOG_SCENE, native=True)._bind_references_for_admission(
        "recover", {"mode": "best_effort", "dismissals": forged})
    assert "dismissals" not in native
    detect = _FrameIssuer(DIALOG_SCENE)._bind_references_for_admission(
        "recover", {"mode": "best_effort", "dismiss": False})
    assert "dismissals" not in detect


def test_r10_an_unbound_dismissal_is_not_material():
    material = authority.effect_relevant_arguments(
        "recover", {"dismissals": [{"target": "tree:3"}, {"name": "Save", "role": "button"}]})
    assert "dismissals" not in material and material["key"] == "Escape"


def _frame_dispatch(desktop: _Desktop, grant: authority.OperationGrant, kwargs: Dict[str, Any]) -> Any:
    desktop.n += 1
    params = {"method": "click", **FRAME_RECIPIENT, "window_id": None, "args": [],
              "kwargs": copy.deepcopy(kwargs), "operation_grant": grant.to_wire(),
              "dispatch_id": f"tier-a-{desktop.n}"}
    return a11y_worker._op_backend_call(params)


@pytest.fixture()
def portal(monkeypatch: pytest.MonkeyPatch) -> _Desktop:
    desktop = _Desktop(monkeypatch)
    desktop.backend._window_id = None
    desktop.live([desktop.acc("cancel-1", "Cancel", "push button", x=10),
                  desktop.acc("save-1", "Save", "push button", x=60)])
    return desktop


def test_r11_the_worker_presses_the_bound_cancel_and_nothing_else_under_a_recover_grant(portal):
    from tests.test_b4_repair7_recipient_instance import _selector

    grant = _recover_grant()
    with pytest.raises((AuthorityRefusedError, InputError)):
        _frame_dispatch(portal, grant, _selector(DIALOG_SCENE, "tree:3"))  # Save: a decision
    with pytest.raises((AuthorityRefusedError, InputError)):
        _frame_dispatch(portal, grant, {"name": "Cancel", "role": "button"})  # unbound: found by search
    assert portal.effects == []
    _frame_dispatch(portal, grant, _selector(DIALOG_SCENE, "tree:2"))
    assert portal.effects == [("do_action", "cancel-1")]
