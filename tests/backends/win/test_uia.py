"""
Unit tests for ``src/backends/win/uia.py`` (UiaMixin).

The tests exercise the pure-Python helpers (``_cascade_find``
scoring, ``_uia_descendant_text``, ``_uia_column_index_for``,
``_find_row``) and the semantic-action fallback chain using
stubbed ``uiautomation.Control`` objects.

The mixin is mixed onto a tiny host class that supplies
``_window`` and ``_pid`` so ``_ensure_window`` passes.
"""
from __future__ import annotations

import contextlib
import dataclasses
import inspect
import io
import json
import subprocess
import sys
import traceback
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List, Optional

import numpy as np
import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.platform.contracts import AuthorityRefusedError, CoordinateAuthorityError, InputError  # noqa: E402
from src.backends.win import WinBackend  # noqa: E402
from src.backends.win import _helpers as win_helpers  # noqa: E402
from src.backends.win import uia as uia_module  # noqa: E402
from src.backends.win.uia import UiaMixin  # noqa: E402
from src.mcp_agent_results import _never_dispatched, _project_agent_result  # noqa: E402
from src.mcp_server import McpSessionServer  # noqa: E402
from src.platform import authority  # noqa: E402
from src.platform.dispatch_scope import (  # noqa: E402
    AUXILIARY, NO, PRIMARY, YES, auxiliary_scope, begin_request_scope, current_scope, end_request_scope,
    publish_execution, retry_safety,
)
from src.runjournal import RunJournalWriter  # noqa: E402
from src.script.executor import Executor  # noqa: E402
from src.script.jsonl import TraceLogger  # noqa: E402
from src.script.schema import validate_script  # noqa: E402
from src.session import DesktopSession  # noqa: E402
from src.session_authority import OperationAuthority, sink_refusal_envelope  # noqa: E402
from tests.authority_helpers import (
    admission_context,
    assert_published_never_dispatched,
    best_effort_grant,
    best_effort_operation,
)

# ── Stubs ────────────────────────────────────────────────────────


class _FakeRect:
    def __init__(self, left: int, top: int, right: int, bottom: int) -> None:
        self.left = left
        self.top = top
        self.right = right
        self.bottom = bottom


class _FakeControl:
    """Bare-bones ``uiautomation.Control`` stub."""

    def __init__(
        self,
        *,
        name: str = "",
        automation_id: str = "",
        control_type: str = "ButtonControl",
        class_name: str = "Button",
        children: Optional[List["_FakeControl"]] = None,
        rect: Optional[_FakeRect] = None,
        enabled: bool = True,
        offscreen: bool = False,
        pid: int = 42,
        hwnd: int = 1000,
        runtime_id: Optional[Any] = None,
    ) -> None:
        self.Name = name
        self.AutomationId = automation_id
        self.ControlTypeName = control_type
        self.ClassName = class_name
        self.IsEnabled = enabled
        self.IsOffscreen = offscreen
        self.HasKeyboardFocus = False
        self.ProcessId = pid
        self.NativeWindowHandle = hwnd
        self.RuntimeId = runtime_id if runtime_id is not None else [42, id(self)]
        self._children = children or []
        self._rect = rect or _FakeRect(0, 0, 100, 50)
        self.invoke_calls = 0
        self.toggle_calls = 0

    def GetRuntimeId(self) -> Any:
        return self.RuntimeId
    @property
    def BoundingRectangle(self) -> _FakeRect:
        return self._rect

    def GetChildren(self) -> List["_FakeControl"]:
        return list(self._children)

    def SetFocus(self) -> None:
        self.HasKeyboardFocus = True

    def GetInvokePattern(self) -> Optional[Any]:
        # Default: no InvokePattern. Tests can override.
        return None

    def GetTogglePattern(self) -> Optional[Any]:
        return None

    def GetValuePattern(self) -> Optional[Any]:
        return None

    def GetExpandCollapsePattern(self) -> Optional[Any]:
        return None

    def GetRangeValuePattern(self) -> Optional[Any]:
        return None

    def GetSelectionItemPattern(self) -> Optional[Any]:
        return None

    def GetWindowPattern(self) -> Any:
        raise RuntimeError("no WindowPattern")


class _Host(UiaMixin):
    """Minimal host so ``UiaMixin`` methods can run."""

    def __init__(self, window: Optional[_FakeControl] = None) -> None:
        self._window = window
        self._pid = 42


# ── Selector cascade scoring ────────────────────────────────────


class TestCascadeFind:
    def test_finds_by_automation_id_unique(self):
        target = _FakeControl(name="Target", automation_id="my-id")
        root = _FakeControl(children=[_FakeControl(), target])
        host = _Host(window=root)
        result = host._cascade_find(root, {"automation_id": "my-id"})
        assert result is target

    def test_finds_by_name(self):
        target = _FakeControl(name="Submit", automation_id="submit")
        root = _FakeControl(children=[target])
        host = _Host(window=root)
        result = host._cascade_find(root, {"name": "Submit"})
        assert result is target

    def test_finds_by_role(self):
        target = _FakeControl(name="OK", control_type="ButtonControl")
        root = _FakeControl(children=[target])
        host = _Host(window=root)
        result = host._cascade_find(root, {"role": "ButtonControl"})
        assert result is target

    def test_returns_none_when_no_match(self):
        root = _FakeControl(children=[_FakeControl(name="Other")])
        host = _Host(window=root)
        result = host._cascade_find(root, {"automation_id": "missing"})
        assert result is None

    def test_index_picks_nth_match(self):
        siblings = [
            _FakeControl(name="Submit", automation_id=f"id-{i}")
            for i in range(3)
        ]
        root = _FakeControl(children=siblings)
        host = _Host(window=root)
        result = host._cascade_find(root, {"name": "Submit", "index": 2})
        assert result is siblings[2]

    def test_recurse_depth_limited(self):
        """Deeper than 30 levels, the walk stops — no recursion error."""
        deepest = _FakeControl(name="Deep", automation_id="x")
        parent = deepest
        for _ in range(40):
            parent = _FakeControl(children=[parent])
        root = parent
        host = _Host(window=root)
        # Won't reach — depth capped at 30.
        result = host._cascade_find(root, {"automation_id": "x"})
        assert result is None


def _bound_indexed_controls(*, identical=False, role="EditControl"):
    from types import SimpleNamespace
    from src.discover.win import _control_to_dict
    from src.scene import build_scene_graph, resolve_query
    from src.session_act import _bind_semantic_selector
    from src.script.schema import extract_selector

    controls = [
        _FakeControl(
            name="Replace with:" if identical or i else "Find what:",
            automation_id="1001", control_type=role, class_name="CustomEdit",
            hwnd=101 + i, rect=_FakeRect(0, i * 40, 100, i * 40 + 30),
        )
        for i in range(2)
    ]
    for control in controls:
        value = SimpleNamespace(Value="", IsReadOnly=False)
        value.SetValue = lambda text, value=value: setattr(value, "Value", text)
        control.GetValuePattern = lambda value=value: value
        control.GetInvokePattern = lambda control=control: SimpleNamespace(
            Invoke=lambda: setattr(control, "invoke_calls", control.invoke_calls + 1)
        )
    host = _Host(_FakeControl(children=list(controls)))
    host.window_generation = 1
    scene = build_scene_graph([_control_to_dict(c, 1) for c in controls], [])
    query = {"automation_id": "1001", "index": 1}
    resolution = resolve_query(scene, query)
    assert resolution["status"] == "resolved"
    action = {"type": "click" if role == "MenuItemControl" else "enter_text"}
    _bind_semantic_selector(action, query, scene["nodes"][resolution["node_id"]])
    return host, controls, extract_selector(action)


@pytest.mark.parametrize("identical", [False, True])
@pytest.mark.parametrize("command", ["type", "click"])
def test_indexed_scene_binding_dispatches_same_peer_after_reorder(monkeypatch, identical, command):
    from src.backends.win import text as native

    host, controls, selector = _bound_indexed_controls(
        identical=identical, role="MenuItemControl" if command == "click" else "EditControl",
    )
    host._window._children = list(reversed(controls))
    monkeypatch.setattr(native, "_native_pid", lambda hwnd: 42)
    monkeypatch.setattr(native, "_USER32", None)
    if command == "type":
        with best_effort_operation("act", action_type="enter_text"):
            result = host.enter_text("approved\n", **selector)
        assert result["verified"] is True
        assert [c.GetValuePattern().Value for c in controls] == ["", "approved\n"]
    else:
        # The bound peer's Invoke returns; nothing acknowledges that as the click's effect.
        with best_effort_operation("act", action_type="click"), pytest.raises(InputError) as unacknowledged:
            host.click(**selector)
        assert unacknowledged.value.outcome == "unknown"
        assert [c.invoke_calls for c in controls] == [0, 1]


@pytest.mark.parametrize("drift", ["removed", "runtime_id", "hwnd", "pid", "name", "ambiguous"])
def test_bound_control_drift_refuses_without_fallback(monkeypatch, drift):
    host, controls, selector = _bound_indexed_controls(identical=True)
    if drift == "removed":
        host._window._children.remove(controls[1])
    elif drift == "runtime_id":
        controls[1].RuntimeId = [42, 999]
    elif drift == "hwnd":
        controls[1].NativeWindowHandle += 1
    elif drift == "pid":
        controls[1].ProcessId += 1
    elif drift == "name":
        controls[1].Name = "Unrelated field"
    else:
        controls[0].NativeWindowHandle = controls[1].NativeWindowHandle
        controls[0].RuntimeId = controls[1].RuntimeId

    def forbidden(*args, **kwargs):
        pytest.fail("a failed identity binding must not fall through to another backend")

    monkeypatch.setattr(host, "_find_virtualized_control", forbidden)
    monkeypatch.setattr(host, "_visual_click", forbidden)
    with pytest.raises(InputError) as error:
        host.enter_text("must not land", **selector)
    assert error.value.outcome == "not_applied"
    with pytest.raises(InputError) as error:
        host.click(visual="must-not-be-used.png", **selector)
    assert error.value.outcome == "not_applied"
    assert [c.GetValuePattern().Value for c in controls] == ["", ""]
    assert [c.invoke_calls for c in controls] == [0, 0]


def test_failed_native_identity_snapshot_cannot_become_name_only_dispatch(monkeypatch):
    from src.discover.win import _control_to_dict
    from src.scene import build_scene_graph
    from src.session_act import _bind_semantic_selector
    from src.script.schema import extract_selector

    control = _FakeControl(name="Only match")
    monkeypatch.setattr(control, "GetRuntimeId", lambda: (_ for _ in ()).throw(RuntimeError()))
    scene = build_scene_graph([_control_to_dict(control, 1)], [])
    action = {"type": "click"}
    _bind_semantic_selector(action, {"name": "Only match"}, next(iter(scene["nodes"].values())))
    host = _Host(_FakeControl(children=[control]))
    with pytest.raises(InputError) as error:
        host.click(**extract_selector(action))
    assert error.value.outcome == "not_applied"
    assert control.invoke_calls == 0


@pytest.mark.parametrize("provider_name,query", [
    ("", {"name": "SearchTextBox", "role": "EditControl"}),
    ("\ue925", {"name": "Open", "best_match": True}),
])
def test_provider_identity_narrowing_remains_executable(provider_name, query):
    from src.discover.win import _control_to_dict
    from src.scene import build_scene_graph
    from src.session_act import _bind_semantic_selector
    from src.script.schema import extract_selector

    control = _FakeControl(name=provider_name, automation_id="SearchTextBox", control_type="EditControl")
    scene = build_scene_graph([_control_to_dict(control, 1)], [])
    action = {"type": "click"}
    _bind_semantic_selector(action, query, next(iter(scene["nodes"].values())))
    host = _Host(_FakeControl(children=[control]))
    assert host._find_control(**extract_selector(action)) is control


@pytest.mark.parametrize("alternate", [
    {"coords": [10, 20]}, {"visual": "unrelated.png"},
    {"region": {"left": 0, "top": 0, "width": 40, "height": 40}},
])
def test_executor_cannot_replace_bound_peer_with_an_alternate_location(alternate):
    from src.script.executor import Executor

    host, controls, selector = _bound_indexed_controls()
    host._window._children = []
    executor = Executor.__new__(Executor)
    with pytest.raises(InputError) as error:
        executor._act_click({"type": "click", **selector, **alternate}, host)
    assert error.value.outcome == "not_applied"
    assert [c.invoke_calls for c in controls] == [0, 0]


def test_drag_keeps_the_bound_peer_after_tree_reorder():
    from src.script.executor import Executor

    host, controls, selector = _bound_indexed_controls(identical=True)
    host._window._children = list(reversed(controls))
    moves = []
    host.drag = lambda x1, y1, x2, y2, **kwargs: moves.append((x1, y1, x2, y2)) or "coordinate"
    executor = Executor.__new__(Executor)
    executor._act_drag({"type": "drag", **selector, "to": [300, 400]}, host)
    assert moves == [(50, 55, 300, 400)]


def test_scroll_refuses_replacement_peer_before_wheel_input(monkeypatch):
    from types import SimpleNamespace
    from src.backends.win.input import InputMixin

    host, controls, selector = _bound_indexed_controls(identical=True)
    replacement = _FakeControl(name="Replace with:", automation_id="1001", control_type="EditControl")
    host._window._children = [controls[0], replacement]
    wheel = []
    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(scroll=wheel.append))
    with pytest.raises(InputError) as error:
        InputMixin.scroll(host, **selector)
    assert error.value.outcome == "not_applied" and wheel == []


# ── DataGrid helpers ─────────────────────────────────────────────


class TestColumnIndex:
    def test_column_match_exact(self):
        header = _FakeControl(name="Name", control_type="HeaderControl")
        root = _FakeControl(children=[header])
        host = _Host(window=root)
        idx = host._uia_column_index_for(root, "Name")
        assert idx == 0

    def test_column_match_substring(self):
        headers = [
            _FakeControl(name="First Name", control_type="HeaderControl"),
            _FakeControl(name="Age", control_type="HeaderControl"),
        ]
        root = _FakeControl(children=headers)
        host = _Host(window=root)
        idx = host._uia_column_index_for(root, "age")
        assert idx == 1

    def test_column_ambiguous_raises(self):
        headers = [
            _FakeControl(name="Average", control_type="HeaderControl"),
            _FakeControl(name="Pager Age", control_type="HeaderControl"),
        ]
        root = _FakeControl(children=headers)
        host = _Host(window=root)
        # Neither header is exactly "age"; both substring-match.
        with pytest.raises(RuntimeError, match="ambiguous"):
            host._uia_column_index_for(root, "age")

    def test_column_not_found_returns_none(self):
        root = _FakeControl()
        host = _Host(window=root)
        assert host._uia_column_index_for(root, "missing") is None


class TestDescendantText:
    def test_concatenates_unique_names(self):
        a = _FakeControl(name="A")
        b = _FakeControl(name="B")
        c = _FakeControl(name="C")
        a._children = [b]
        b._children = [c]
        host = _Host(window=a)
        text = host._uia_descendant_text(a)
        # All three names are collected.
        assert "A" in text and "B" in text and "C" in text


# ── _find_row (DataGrid row resolver) ───────────────────────────


def _make_grid(rows: List[_FakeControl]) -> _FakeControl:
    return _FakeControl(
        children=rows,
        name="Grid",
        control_type="DataGridControl",
    )


class TestFindRow:
    def test_find_row_by_text(self):
        rows = [
            _FakeControl(name="Alice", control_type="DataItemControl"),
            _FakeControl(name="Bob", control_type="DataItemControl"),
        ]
        grid = _make_grid(rows)
        host = _Host(window=grid)
        idx, row, text = host._find_row(grid, row_text="bob")
        assert idx == 1
        assert row is rows[1]
        assert "Bob" in text

    def test_find_row_by_index(self):
        rows = [
            _FakeControl(name="A", control_type="DataItemControl"),
            _FakeControl(name="B", control_type="DataItemControl"),
            _FakeControl(name="C", control_type="DataItemControl"),
        ]
        grid = _make_grid(rows)
        host = _Host(window=grid)
        idx, _, _ = host._find_row(grid, row_index=2)
        assert idx == 2

    def test_find_row_not_found_raises(self):
        rows = [
            _FakeControl(name="A", control_type="DataItemControl"),
        ]
        grid = _make_grid(rows)
        host = _Host(window=grid)
        with pytest.raises(RuntimeError, match="DataGrid row not found"):
            host._find_row(grid, row_text="Z")

    def test_find_row_ambiguous_raises(self):
        rows = [
            _FakeControl(name="A", control_type="DataItemControl"),
            _FakeControl(name="A", control_type="DataItemControl"),
        ]
        grid = _make_grid(rows)
        host = _Host(window=grid)
        with pytest.raises(RuntimeError, match="ambiguous"):
            host._find_row(grid, row_text="A")

    def test_find_row_via_where_clause(self):
        """``where`` filters rows by descendant cell value."""
        cell_a = _FakeControl(name="42")
        cell_b = _FakeControl(name="99")
        rows = [
            _FakeControl(
                name="r0", control_type="DataItemControl", children=[cell_a]
            ),
            _FakeControl(
                name="r1", control_type="DataItemControl", children=[cell_b]
            ),
        ]
        headers = _FakeControl(name="Value", control_type="HeaderControl")
        grid = _FakeControl(
            children=[headers] + rows, control_type="DataGridControl"
        )
        host = _Host(window=grid)
        idx, row, _ = host._find_row(grid, where={"Value": "99"})
        assert idx == 1
        assert row is rows[1]


# ── _ensure_window guard ────────────────────────────────────────


class TestEnsureWindow:
    def test_ensure_window_raises_when_unset(self):
        host = _Host(window=None)
        with pytest.raises(RuntimeError, match="No window attached"):
            host._ensure_window()

    def test_ensure_window_passes_when_set(self):
        host = _Host(window=_FakeControl())
        host._ensure_window()  # no raise


class TestSemanticPatterns:
    def test_click_uses_selection_item_before_coordinate_fallback(self):
        class SelectionPattern:
            calls = 0
            IsSelected = False

            def Select(self) -> None:
                self.calls += 1
                self.IsSelected = True

        class InvokePattern:
            calls = 0

            def Invoke(self) -> None:
                self.calls += 1

        selection = SelectionPattern()
        invoke = InvokePattern()
        target = _FakeControl(
            name="pdfeditor.Models.LeftNavigations.NavigationModel",
            control_type="ListItemControl",
        )
        target.GetSelectionItemPattern = lambda: selection  # type: ignore[method-assign]
        target.GetInvokePattern = lambda: invoke  # type: ignore[method-assign]
        host = _Host(window=_FakeControl(children=[target]))

        with best_effort_operation("act", action_type="click"):
            method = host.click(
                name=target.Name,
                role="ListItemControl",
            )

        assert method == "pattern:selection"
        assert selection.calls == 1
        assert invoke.calls == 0

    def test_control_state_reads_selection_item_truth(self):
        class SelectionPattern:
            IsSelected = True

        target = _FakeControl(
            name=VIRTUAL_NAME,
            control_type="ListItemControl",
        )
        target.GetSelectionItemPattern = (  # type: ignore[method-assign]
            lambda: SelectionPattern()
        )
        host = _Host(window=_FakeControl(children=[target]))

        state = host.get_control_state(
            name=VIRTUAL_NAME,
            role="ListItemControl",
        )

        assert state is not None
        assert state["selected"] is True

    def test_virtualized_item_is_found_realized_and_scrolled(self):
        class PatternId:
            ItemContainerPattern = 10019
            VirtualizedItemPattern = 10020

        class PropertyId:
            NameProperty = 30005

        target = _FakeControl(
            name=VIRTUAL_NAME,
            control_type="ListItemControl",
            offscreen=True,
        )
        element = object()

        class ControlFactory:
            @staticmethod
            def CreateControlFromElement(raw: object) -> _FakeControl:
                assert raw is element
                return target

        class RawItemContainer:
            def FindItemByProperty(
                self, start: object, property_id: int, value: str
            ) -> object:
                assert start is None
                assert property_id == PropertyId.NameProperty
                assert value == VIRTUAL_NAME
                return element

        class ItemContainer:
            pattern = RawItemContainer()

        class Virtualized:
            def Realize(self, waitTime: float = 0) -> bool:
                assert waitTime == 0
                target.IsOffscreen = False
                return True

        class ScrollItem:
            def ScrollIntoView(self, waitTime: float = 0) -> bool:
                assert waitTime == 0
                return True

        container = _FakeControl(control_type="ListControl")
        container.GetPattern = (  # type: ignore[attr-defined]
            lambda pattern_id: (
                ItemContainer()
                if pattern_id == PatternId.ItemContainerPattern
                else None
            )
        )
        target.GetPattern = (  # type: ignore[attr-defined]
            lambda pattern_id: (
                Virtualized()
                if pattern_id == PatternId.VirtualizedItemPattern
                else None
            )
        )
        target.GetScrollItemPattern = lambda: ScrollItem()  # type: ignore[attr-defined]

        FakeUia = type(
            "FakeUia",
            (),
            {
                "PatternId": PatternId,
                "PropertyId": PropertyId,
                "Control": ControlFactory,
            },
        )

        host = _Host(window=_FakeControl(children=[container]))
        host.uia = FakeUia()

        with best_effort_operation("scroll_into_view"):
            method = host.scroll_into_view(
                name=VIRTUAL_NAME,
                role="ListItemControl",
            )

        assert method == "pattern:virtualized_item+scroll_item"

    def test_scroll_pattern_realizes_late_list_item(self):
        target = _FakeControl(
            name=VIRTUAL_NAME,
            control_type="ListItemControl",
            offscreen=False,
        )
        container = _FakeControl(
            name="Items View",
            control_type="ListControl",
        )

        class Scroll:
            VerticallyScrollable = True
            VerticalScrollPercent = 0.0
            calls = 0

            def SetScrollPercent(
                self, horizontal: int, vertical: int, waitTime: float = 0
            ) -> bool:
                assert horizontal == -1
                assert vertical == 0
                assert waitTime == 0
                return True

            def Scroll(
                self, horizontal: int, vertical: int, waitTime: float = 0
            ) -> bool:
                assert horizontal == 2
                assert vertical == 3
                assert waitTime == 0
                self.calls += 1
                self.VerticalScrollPercent = float(self.calls * 50)
                if self.calls == 2:
                    container._children.append(target)
                return True

        scroll = Scroll()
        container.GetScrollPattern = lambda: scroll  # type: ignore[attr-defined]
        target.GetScrollItemPattern = lambda: None  # type: ignore[attr-defined]
        fake_uia_type = type(
            "FakeUia",
            (),
            {
                "PatternId": type("PatternId", (), {}),
                "PropertyId": type("PropertyId", (), {}),
                "Control": type("Control", (), {}),
                "ScrollPattern": type(
                    "ScrollPattern", (), {"NoScrollValue": -1}
                ),
                "ScrollAmount": type(
                    "ScrollAmount",
                    (),
                    {"NoAmount": 2, "LargeIncrement": 3},
                ),
            },
        )
        host = _Host(window=_FakeControl(children=[container]))
        host.uia = fake_uia_type()

        with best_effort_operation("perform"):
            method = host.scroll_into_view(
                name=VIRTUAL_NAME,
                role="ListItemControl",
            )

        assert method == "pattern:scroll"
        assert scroll.calls == 2


VIRTUAL_NAME = "W2-VIRTUAL-070"

# ── Bounded hierarchical menu invocation ─────────────────────────


class _FakeInvokePattern:
    def __init__(self, throws: bool = False) -> None:
        self.calls = 0
        self.throws = throws

    def Invoke(self) -> None:
        self.calls += 1
        if self.throws:
            raise RuntimeError("UIA Invoke failed")


class _FakeExpandPattern:
    def __init__(self, throws: bool = False, state: int = 0) -> None:
        self.calls = 0
        self.throws = throws
        self.ExpandCollapseState = state

    def Expand(self) -> None:
        self.calls += 1
        if self.throws:
            raise RuntimeError("UIA Expand failed")
        self.ExpandCollapseState = 1


class TestInvokeMenuItem:
    @pytest.fixture(autouse=True)
    def no_provider_delay(self, monkeypatch):
        monkeypatch.setattr("src.backends.win.uia.time.sleep", lambda seconds: None)

    @pytest.fixture(autouse=True)
    def _grant(self):
        with best_effort_operation("act", action_type="invoke_menu_item"):
            yield

    def test_open_popup_same_label_as_menubar_item(self):
        """Native Win32 File popup (sibling of MenuBar) shares label with menubar item.

        Resolution must distinguish MenuItemControl from MenuControl, select the
        MenuItemControl on the MenuBar authority for segment 0, resolve 'Save As...'
        inside the popup container, and never invoke/coordinate-click the popup or Rename.
        """
        file_menu_item = _FakeControl(name="File", control_type="MenuItemControl")
        file_expand = _FakeExpandPattern()
        file_menu_item.GetExpandCollapsePattern = lambda: file_expand  # type: ignore[method-assign]
        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[file_menu_item])

        save_as_item = _FakeControl(name="Save As...", control_type="MenuItemControl")
        save_as_invoke = _FakeInvokePattern()
        save_as_item.GetInvokePattern = lambda: save_as_invoke  # type: ignore[method-assign]
        rename_item = _FakeControl(name="Rename...", control_type="MenuItemControl")

        popup_container = _FakeControl(
            name="File", control_type="MenuControl", class_name="#32768", children=[save_as_item, rename_item]
        )
        window = _FakeControl(control_type="WindowControl", children=[menubar, popup_container])
        host = _Host(window=window)

        host.invoke_menu_item(path=["File", "Save As..."])
        assert file_expand.calls == 1
        assert save_as_invoke.calls == 1
        assert rename_item.invoke_calls == 0
        assert popup_container.invoke_calls == 0

    def test_nested_path_ownership_duplicate_leaf_labels(self):
        """Duplicate leaf labels across submenus and external toolbars must not collide."""
        file_find = _FakeControl(name="Find", control_type="MenuItemControl")
        file_find_invoke = _FakeInvokePattern()
        file_find.GetInvokePattern = lambda: file_find_invoke  # type: ignore[method-assign]
        file_popup = _FakeControl(name="File", control_type="MenuControl", class_name="#32768", children=[file_find])

        search_find = _FakeControl(name="Find", control_type="MenuItemControl")
        search_find_invoke = _FakeInvokePattern()
        search_find.GetInvokePattern = lambda: search_find_invoke  # type: ignore[method-assign]
        search_popup = _FakeControl(name="Search", control_type="MenuControl", class_name="#32768", children=[search_find])

        file_item = _FakeControl(name="File", control_type="MenuItemControl")
        file_item.GetExpandCollapsePattern = lambda: _FakeExpandPattern()  # type: ignore[method-assign]
        search_item = _FakeControl(name="Search", control_type="MenuItemControl")
        search_expand = _FakeExpandPattern()
        search_item.GetExpandCollapsePattern = lambda: search_expand  # type: ignore[method-assign]

        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[file_item, search_item])
        toolbar_find = _FakeControl(name="Find", control_type="MenuItemControl")
        toolbar_find_invoke = _FakeInvokePattern()
        toolbar_find.GetInvokePattern = lambda: toolbar_find_invoke  # type: ignore[method-assign]
        toolbar = _FakeControl(automation_id="Toolbar", control_type="ToolBarControl", children=[toolbar_find])

        window = _FakeControl(control_type="WindowControl", children=[menubar, file_popup, search_popup, toolbar])
        host = _Host(window=window)

        host.invoke_menu_item(path=["Search", "Find"])
        assert search_expand.calls == 1
        assert search_find_invoke.calls == 1
        assert file_find_invoke.calls == 0
        assert toolbar_find_invoke.calls == 0

    def test_ambiguity_refusal_before_dispatch(self):
        """Duplicate matching labels at the same authority level refuse before dispatch."""
        item1 = _FakeControl(name="Tools", control_type="MenuItemControl")
        item2 = _FakeControl(name="Tools", control_type="MenuItemControl")
        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[item1, item2])
        host = _Host(window=_FakeControl(control_type="WindowControl", children=[menubar]))

        with pytest.raises(InputError) as exc_info:
            host.invoke_menu_item(path=["Tools", "Options"])
        assert exc_info.value.outcome == "not_applied"

    def test_partial_expansion_or_throw_cannot_retry(self):
        """Once any Expand/Invoke may have run, failures must be InputError(outcome='unknown')."""
        file_item = _FakeControl(name="File", control_type="MenuItemControl")
        file_expand = _FakeExpandPattern()
        file_item.GetExpandCollapsePattern = lambda: file_expand  # type: ignore[method-assign]
        file_popup = _FakeControl(name="File", control_type="MenuControl", class_name="#32768", children=[])
        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[file_item])
        host = _Host(window=_FakeControl(control_type="WindowControl", children=[menubar, file_popup]))

        with pytest.raises(InputError) as exc_info_a:
            host.invoke_menu_item(path=["File", "Save"])
        assert exc_info_a.value.outcome == "unknown"
        assert file_expand.calls == 1

        file_item_b = _FakeControl(name="File", control_type="MenuItemControl")
        file_expand_b = _FakeExpandPattern(throws=True)
        file_item_b.GetExpandCollapsePattern = lambda: file_expand_b  # type: ignore[method-assign]
        host_b = _Host(window=_FakeControl(children=[_FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[file_item_b])]))

        with pytest.raises(InputError) as exc_info_b:
            host_b.invoke_menu_item(path=["File", "Save"])
        assert exc_info_b.value.outcome == "unknown"
        assert file_expand_b.calls == 1

        leaf_item = _FakeControl(name="Exit", control_type="MenuItemControl")
        leaf_invoke = _FakeInvokePattern(throws=True)
        leaf_item.GetInvokePattern = lambda: leaf_invoke  # type: ignore[method-assign]
        host_c = _Host(window=_FakeControl(children=[_FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[leaf_item])]))

        with pytest.raises(InputError) as exc_info_c:
            host_c.invoke_menu_item(path=["Exit"])
        assert exc_info_c.value.outcome == "unknown"
        assert leaf_invoke.calls == 1

    def test_pre_dispatch_validation_refuses_not_applied(self):
        host_no_window = _Host(window=None)
        with pytest.raises(InputError) as exc_1:
            host_no_window.invoke_menu_item(path=["File"])
        assert exc_1.value.outcome == "not_applied"

        host = _Host(window=_FakeControl(children=[]))
        with pytest.raises(InputError) as exc_2:
            host.invoke_menu_item(path=[])
        assert exc_2.value.outcome == "not_applied"

        with pytest.raises(InputError) as exc_3:
            host.invoke_menu_item(path=["NonExistent"])
        assert exc_3.value.outcome == "not_applied"

    def test_unrelated_sole_popup_rejected(self):
        file_item = _FakeControl(name="File", control_type="MenuItemControl")
        file_item.GetExpandCollapsePattern = lambda: _FakeExpandPattern()  # type: ignore[method-assign]
        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[file_item])
        unrelated_popup = _FakeControl(name="Edit", control_type="MenuControl", class_name="#32768", children=[_FakeControl(name="Save", control_type="MenuItemControl")])
        host = _Host(window=_FakeControl(children=[menubar, unrelated_popup]))

        with pytest.raises(InputError) as exc_info:
            host.invoke_menu_item(path=["File", "Save"])
        assert exc_info.value.outcome == "unknown"

    def test_wrong_same_pid_root_rejected(self):
        wrong_pid_item = _FakeControl(name="File", control_type="MenuItemControl", pid=999)
        wrong_pid_item.GetInvokePattern = lambda: _FakeInvokePattern()  # type: ignore[method-assign]
        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[wrong_pid_item])
        host = _Host(window=_FakeControl(pid=42, children=[menubar]))

        with pytest.raises(InputError) as exc_info:
            host.invoke_menu_item(path=["File"])
        assert exc_info.value.outcome == "not_applied"

    def test_duplicate_menubars_refused(self):
        bar1 = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[_FakeControl(name="File", control_type="MenuItemControl")])
        bar2 = _FakeControl(control_type="MenuBarControl", children=[_FakeControl(name="File", control_type="MenuItemControl")])
        host = _Host(window=_FakeControl(children=[bar1, bar2]))

        with pytest.raises(InputError) as exc_info:
            host.invoke_menu_item(path=["File"])
        assert exc_info.value.outcome == "not_applied"

    def test_duplicate_popups_refused(self):
        file_item = _FakeControl(name="File", control_type="MenuItemControl")
        file_item.GetExpandCollapsePattern = lambda: _FakeExpandPattern()  # type: ignore[method-assign]
        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[file_item])
        popup1 = _FakeControl(name="File", control_type="MenuControl", class_name="#32768", children=[_FakeControl(name="Save", control_type="MenuItemControl")])
        popup2 = _FakeControl(name="File", control_type="MenuControl", class_name="#32768", children=[_FakeControl(name="Save", control_type="MenuItemControl")])
        host = _Host(window=_FakeControl(children=[menubar, popup1, popup2]))

        with pytest.raises(InputError) as exc_info:
            host.invoke_menu_item(path=["File", "Save"])
        assert exc_info.value.outcome == "unknown"

    def test_getter_failure_after_expansion_is_unknown(self):
        file_item = _FakeControl(name="File", control_type="MenuItemControl")
        file_item.GetExpandCollapsePattern = lambda: _FakeExpandPattern()  # type: ignore[method-assign]
        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[file_item])

        class FailingPopup(_FakeControl):
            def GetChildren(self):
                raise RuntimeError("UIA COM error reading popup children")

        popup = FailingPopup(name="File", control_type="MenuControl", class_name="#32768")
        host = _Host(window=_FakeControl(children=[menubar, popup]))

        with pytest.raises(InputError) as exc_info:
            host.invoke_menu_item(path=["File", "Save"])
        assert exc_info.value.outcome == "unknown"

    def test_root_or_control_identity_drift(self):
        leaf_item = _FakeControl(name="Exit", control_type="MenuItemControl")
        leaf_invoke = _FakeInvokePattern()
        def replace_root():
            host.window_generation += 1
            return leaf_invoke
        leaf_item.GetInvokePattern = replace_root
        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[leaf_item])
        host = _Host(window=_FakeControl(children=[menubar]))

        host.window_generation = 99
        with pytest.raises(InputError) as exc_info:
            host.invoke_menu_item(path=["Exit"])
        assert exc_info.value.outcome == "not_applied"
        assert leaf_invoke.calls == 0

    def test_already_expanded_state_is_not_dispatch(self):
        file_item = _FakeControl(name="File", control_type="MenuItemControl")
        expand_pattern = _FakeExpandPattern(state=1)
        file_item.GetExpandCollapsePattern = lambda: expand_pattern  # type: ignore[method-assign]
        file_popup = _FakeControl(name="File", control_type="MenuControl", class_name="#32768", children=[])
        menubar = _FakeControl(automation_id="MenuBar", control_type="MenuBarControl", children=[file_item])
        host = _Host(window=_FakeControl(children=[menubar, file_popup]))

        with pytest.raises(InputError) as exc_info:
            host.invoke_menu_item(path=["File", "Missing"])
        assert exc_info.value.outcome == "not_applied"
        assert expand_pattern.calls == 0

    def test_control_replaced_during_pattern_lookup_is_not_invoked(self):
        leaf = _FakeControl(name="Save", control_type="MenuItemControl")
        invoke = _FakeInvokePattern()

        def replace():
            leaf.RuntimeId = [42, 999]
            return invoke

        leaf.GetInvokePattern = replace
        host = _Host(_FakeControl(children=[leaf]))
        with pytest.raises(InputError) as error:
            host.invoke_menu_item(["Save"])
        assert error.value.outcome == "not_applied" and invoke.calls == 0

    def test_nested_child_menu_cannot_resolve_a_leaf_from_another_branch(self):
        wanted = _FakeControl(name="Options", control_type="MenuItemControl")
        wrong = _FakeControl(name="Options", control_type="MenuItemControl")
        wanted_invoke, wrong_invoke = _FakeInvokePattern(), _FakeInvokePattern()
        wanted.GetInvokePattern = lambda: wanted_invoke
        wrong.GetInvokePattern = lambda: wrong_invoke
        nested = _FakeControl(name="Advanced", control_type="MenuItemControl", children=[wanted])
        nested.GetExpandCollapsePattern = lambda: _FakeExpandPattern(state=1)
        top = _FakeControl(name="Tools", control_type="MenuItemControl", children=[nested, wrong])
        top.GetExpandCollapsePattern = lambda: _FakeExpandPattern(state=1)
        host = _Host(_FakeControl(children=[top]))
        host.invoke_menu_item(["Tools", "Advanced", "Options"])
        assert wanted_invoke.calls == 1 and wrong_invoke.calls == 0

    def test_explicit_stale_accelerator_does_not_match_another_shortcut(self):
        leaf = _FakeControl(name="Save As...\tCtrl+Alt+S", control_type="MenuItemControl")
        invoke = _FakeInvokePattern()
        leaf.GetInvokePattern = lambda: invoke
        host = _Host(_FakeControl(children=[leaf]))
        with pytest.raises(InputError) as error:
            host.invoke_menu_item(["Save As...\tCtrl+Shift+S"])
        assert error.value.outcome == "not_applied" and invoke.calls == 0


class TestSelectionStateReachesLandmarks:
    """A SelectionItem provider's IsSelected must survive the walk.

    Without it every Windows landmark defaults to unselected, so an agent
    cannot confirm from `brief` that its own click selected a tab or row.
    """

    @staticmethod
    def _tab(name: str, selected: bool, left: int) -> _FakeControl:
        from types import SimpleNamespace

        control = _FakeControl(
            name=name, control_type="TabItemControl", class_name="TabItem",
            rect=_FakeRect(left, 0, left + 100, 30),
        )
        control.GetSelectionItemPattern = lambda: SimpleNamespace(
            IsSelected=selected, Select=lambda: None,
        )
        return control

    def _landmarks(self, *controls: _FakeControl) -> dict[str, dict]:
        from src.discover.win import _control_to_dict
        from src.scene import build_scene_graph
        from src.sdk.navigation_brief import project_scene_landmarks

        scene = build_scene_graph(
            [_control_to_dict(c, 1) for c in controls], [],
        )
        return {row["label"]: row for row in project_scene_landmarks(scene)}

    def test_selected_tab_is_reported_selected_and_grouped_as_selection(self):
        rows = self._landmarks(
            self._tab("active.txt", True, 0),
            self._tab("other.txt", False, 200),
        )
        assert rows["active.txt"]["selected"] is True
        assert rows["active.txt"]["group"] == "selection"
        assert rows["other.txt"]["selected"] is False
        assert rows["other.txt"]["group"] != "selection"

    def test_provider_without_selection_pattern_omits_the_flag(self):
        from src.discover.win import _control_to_dict

        plain = _control_to_dict(_FakeControl(name="Open"), 1)
        assert "selected" not in plain

    def test_refusing_provider_does_not_claim_selection(self):
        from src.discover.win import _control_to_dict

        control = self._tab("broken.txt", True, 0)
        control.GetSelectionItemPattern = lambda: (_ for _ in ()).throw(
            RuntimeError("provider refused")
        )
        assert "selected" not in _control_to_dict(control, 1)


# ── set_text: the ValuePattern writer is dispatched only once invoked ─────
#
# ``set_text`` tries ``ValuePattern.SetValue`` first and, on any failure,
# falls through to a coordinate click and keyboard entry. The writer is
# dispatched when its admitted invocation is entered
# (``src.platform.dispatch_scope``): a guard refusal never reached the
# provider and leaves nothing in the request scope, while a write that was
# entered keeps its YES whatever it then answered. Each case runs an explicit
# ``set_text`` action through the executor into the real ``WinBackend``; only
# the UIA provider objects, pyautogui, clip.exe, the display model and the
# session's coordinate validator stand in. The scope is read again where the
# fallback begins - the first BoundingRectangle read of ``_coord_click`` - so
# the writer's own record is seen apart from whatever the fallback adds.

_TEXT = "hello"
_REFUSED = "must not arrive"
_WRITER = "uia.ValuePattern.SetValue"
_WRITER_ROW = "uia.ValuePattern.SetValue:set_text"
#: The writer's row once the value, read back, showed the text: the interpreted reply. Spelled here,
#: not imported, so this file still runs against the predecessor.
_VALUE_READ_BACK = "uia.ValuePattern.SetValue:value_read_back"
_CENTRE = ("click", 60, 45)  # the fresh bounding-box centre of the edit
_NOTHING = {PRIMARY: (0, 0), AUXILIARY: (0, 0)}


class _ValueProvider:
    """A UIA ValuePattern provider: ``entered`` counts calls into SetValue,
    ``fault`` fails it before it writes or loses its reply after writing, and
    ``mode`` makes it take the call and ``ignore`` it, write the text
    ``upper``-cased, or write it and refuse every later ``Value`` read
    (``unreadable_after``)."""

    def __init__(self) -> None:
        self._value = "old"
        self.entered = 0
        self.fault: Optional[str] = None
        self.mode: Optional[str] = None
        self.reads_fail = False

    @property
    def Value(self) -> str:
        if self.reads_fail:
            raise RuntimeError("UIA Value could not be read")
        return self._value

    @Value.setter
    def Value(self, value: str) -> None:
        self._value = value

    def SetValue(self, text: str) -> None:
        self.entered += 1
        if self.fault == "before_write":
            raise RuntimeError("the provider failed before writing")
        if self.mode != "ignore":
            self._value = text.upper() if self.mode == "upper" else text
        if self.mode == "unreadable_after":
            self.reads_fail = True
        if self.fault == "after_write":
            raise RuntimeError("the value was written and its reply was lost")


class _ValueEdit(_FakeControl):
    """An edit control exposing ``provider``. ``on_bounds`` runs on every
    BoundingRectangle read: the coordinate fallback's first statement."""

    def __init__(self, provider: _ValueProvider, on_bounds: Any) -> None:
        super().__init__(automation_id="Editor", control_type="EditControl", class_name="Edit",
                         rect=_FakeRect(10, 20, 110, 70))
        self._provider = provider
        self._on_bounds = on_bounds

    def GetValuePattern(self) -> Optional[Any]:
        return self._provider

    @property
    def BoundingRectangle(self) -> _FakeRect:
        self._on_bounds()
        return self._rect


def _scope_state(since: int) -> SimpleNamespace:
    """The request scope's slice from ``since`` - marks and legs per owner,
    the scoped evidence - beside the operation's effect rows and latch."""
    scope = current_scope()
    assert scope is not None
    context = authority.current_context()
    execution = context.execution if context is not None else None
    return SimpleNamespace(
        marks={owner: scope.peek_marks(owner, since=since) for owner in (PRIMARY, AUXILIARY)},
        legs=[(leg["method"], leg["dispatched"], leg["ownership"]) for leg in scope.provenance(since=since)],
        evidence=scope.evidence(since=since),
        ledger=[(e.detail, e.outcome) for e in execution.effects] if execution is not None else [],
        latched=execution is not None and execution.restriction is not None,
    )


def _value_edit_window(w: SimpleNamespace) -> _FakeControl:
    def at_fallback_ingress() -> None:
        if w.ingress is None:
            w.ingress = _scope_state(w.since)

    return _FakeControl(children=[_ValueEdit(w.provider, at_fallback_ingress)], hwnd=11)


def _input_seams(w: SimpleNamespace, monkeypatch: Any) -> None:
    """pyautogui and clip.exe, recording what would have reached the OS."""
    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(
        moveTo=lambda *a, **k: w.primitives.append(("moveTo",)),
        click=lambda *, x, y, **k: w.primitives.append(("click", x, y)),
        hotkey=lambda *keys: w.primitives.append(("hotkey", *keys)),
        typewrite=lambda text, **k: w.primitives.append(("typewrite", text)),
    ))

    real_run = subprocess.run

    def run(args: Any, *rest: Any, **kwargs: Any) -> Any:
        if list(args)[:1] != ["clip.exe"]:
            return real_run(args, *rest, **kwargs)
        w.clipboard.append((list(args), kwargs.get("input")))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", run)


def _unreadable_display() -> SimpleNamespace:
    """A display model that cannot be read: the shipped coordinate preflight
    then refuses the fallback's click (``coordinate_authority_unresolved``)
    before any pointer input, unless a case admits coordinates."""
    return SimpleNamespace(refresh_display_model=lambda: None, display_model=None, close=lambda: None)


def _admit_coordinates(backend: WinBackend) -> None:
    """The session's coordinate validator admits the fresh bbox centre."""
    backend.set_coordinate_authority_validator(
        lambda *, action, points, capture: {"display_generation": 1, "topology_fingerprint": "test",
                                            "qualified": False})


@pytest.fixture
def value_writer(tmp_path, monkeypatch):
    """An explicit ``set_text`` route: the executor over a real WinBackend whose
    attached window holds one edit control backed by ``_ValueProvider``."""
    w = SimpleNamespace(provider=_ValueProvider(), primitives=[], clipboard=[], ingress=None, since=0,
                        trace=tmp_path / "trace.jsonl", journal=tmp_path / "runjournal.jsonl")
    _input_seams(w, monkeypatch)
    w.backend = WinBackend()
    w.backend._window = _value_edit_window(w)
    w.backend._capture_broker = _unreadable_display()
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _set_text(w: SimpleNamespace, text: str, *, owner: Optional[str] = None) -> SimpleNamespace:
    """One explicit ``set_text`` action, validated and run by the executor as
    the session hands it over, inside the current request scope: its verdict
    (the trace entry) and the scope's slice after it."""
    action = validate_script({"actions": [{"type": "set_text", "automation_id": "Editor", "text": text}]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.ingress = len(scope), None
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(action, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, after=_scope_state(w.since))


def _publish(w: SimpleNamespace, run: SimpleNamespace, context: Any, scope: Any) -> Dict[str, Any]:
    """What the session publishes over the request: the receipt
    (``OperationAuthority.attach``), the measured execution facts
    (``publish_execution``, unconditionally, as the act attempt does) and
    the run journal's durable certainty."""
    response: Dict[str, Any] = {"status": "ok" if run.ok else "error", "outcome": run.entry["outcome"]}
    if context is not None:
        decision = authority.AuthorizationDecision(requested_mode="best_effort", grant=context.grant)
        OperationAuthority(decision, context, None, {}, {}, {}).attach(response)
    publish_execution(response, scope.evidence(), force=True)
    journal = RunJournalWriter(w.journal)
    request_id = journal.record_request("act", {"command": "act"})
    journal.record_response(request_id, "act", response, revision_before=0, revision_after=0, elapsed=0.0)
    journal.finish()
    rows = [json.loads(line) for line in w.journal.read_text(encoding="utf-8").splitlines()]
    response["journal_certainty"] = [r for r in rows if r.get("type") == "dispatch_finished"][-1][
        "outcome_certainty"]
    return response


def _operation(
    request: Optional[Dict[str, Any]],
) -> contextlib.AbstractContextManager[Optional[authority.ExecutionContext]]:
    return best_effort_operation("act", request=request) if request is not None else contextlib.nullcontext()


@contextlib.contextmanager
def _request() -> Iterator[Any]:
    """One request scope, as the session opens one per request."""
    scope, token = begin_request_scope()
    try:
        yield scope
    finally:
        end_request_scope(token)


def _set_text_request(text: str) -> Dict[str, Any]:
    return {"action": {"type": "set_text", "automation_id": "Editor", "text": text}}


_GUARD_REFUSALS = {
    "text_not_admitted": (_set_text_request("admitted"), authority.AUTHORITY_ARGUMENT_MISMATCH),
    "value_effect_not_granted": ({"action": {"type": "click", "automation_id": "Editor"}},
                                 authority.AUTHORITY_EFFECT_UNLISTED),
    "no_operation_grant": (None, authority.AUTHORITY_MISSING),
}


@pytest.mark.parametrize("refusal", sorted(_GUARD_REFUSALS))
def test_set_text_value_writer_refused_by_its_guard_is_never_dispatched(value_writer, refusal):
    """The guard refuses the write before SetValue is entered. Nothing was
    invoked, so where the fallback begins the request scope holds no mark,
    no leg and no effect for it; the shipped coordinate preflight then
    refuses the fallback's click before any input, and every consumer reads
    the clean refusal it is - the executor's verdict, the published execution
    facts, the receipt and the journal."""
    w = value_writer
    request, code = _GUARD_REFUSALS[refusal]
    with _operation(request) as context:
        with pytest.raises(AuthorityRefusedError) as guard:
            authority.check_effect(authority.UIA_VALUE, material={"text": _REFUSED})
        assert guard.value.code == code
        with _request() as scope:
            run = _set_text(w, _REFUSED)
        published = _publish(w, run, context, scope)
    assert (w.provider.entered, w.provider.Value) == (0, "old")
    # Where the fallback begins: nothing of the writer's.
    assert w.ingress is not None
    assert (w.ingress.marks, w.ingress.legs, w.ingress.ledger, w.ingress.latched) == (_NOTHING, [], [], False)
    assert (w.ingress.evidence.primary, w.ingress.evidence.auxiliary) == (NO, NO)
    # The fallback's click is refused by the shipped preflight before any input.
    assert w.primitives == [] and w.clipboard == []
    assert run.entry["input"]["dispatched"] is False
    assert run.entry["input"]["detail"].startswith("coordinate_authority_unresolved:")
    # So the request touched nothing, and every consumer says so.
    assert (run.after.marks, run.after.legs, run.after.ledger) == (_NOTHING, [], [])
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    assert (published["outcome"], published["dispatched"]) == ("not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by")) == (True, None)
    assert _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    if context is not None:
        receipt = published["authorization"]
        assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([], None)
        assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False


def test_set_text_value_writer_refused_under_an_auxiliary_owner_leaves_no_auxiliary_activity(value_writer):
    """A refused write invoked nothing, so even an auxiliary caller has no
    activity to answer for: no auxiliary mark, and no revalidation demanded
    over a desktop nothing touched."""
    w = value_writer
    request, _ = _GUARD_REFUSALS["text_not_admitted"]
    with best_effort_operation("act", request=request) as context:
        with _request() as scope:
            run = _set_text(w, _REFUSED, owner=AUXILIARY)
        published = _publish(w, run, context, scope)
    assert w.provider.entered == 0 and w.primitives == []
    assert w.ingress is not None and (w.ingress.marks, w.ingress.legs) == (_NOTHING, [])
    assert (run.after.marks, run.after.legs) == (_NOTHING, [])
    assert run.entry["outcome"] == "not_applied"
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by")) == (True, None)
    assert _never_dispatched(published) is True


@pytest.mark.parametrize("coordinates", ["refused", "admitted"])
@pytest.mark.parametrize("fault", ["before_write", "after_write"])
def test_set_text_value_writer_entered_then_failed_stays_dispatched_and_uncertain(value_writer, fault,
                                                                                  coordinates):
    """Past the guard the write is invoked, whatever the provider then does:
    failing before it writes or writing and losing its reply, the writer's
    leg and mark stand, its effect may have applied and the operation is
    latched. The write ends the method: its own error reaches
    the caller and the keyboard fallback is never asked, even where
    coordinates are admitted - earlier the fallback's click was asked
    and refused only by the latch, and the act published that refusal
    instead of the write's failure - and nothing reads as a clean or
    retryable miss."""
    w = value_writer
    w.provider.fault = fault
    if coordinates == "admitted":
        _admit_coordinates(w.backend)
    with best_effort_operation("act", request=_set_text_request(_TEXT)) as context:
        with _request() as scope:
            run = _set_text(w, _TEXT)
        published = _publish(w, run, context, scope)
    assert w.provider.entered == 1
    assert w.provider.Value == ("old" if fault == "before_write" else _TEXT)
    assert w.ingress is not None
    assert w.ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert w.ingress.legs == [(_WRITER, YES, PRIMARY)] and w.ingress.evidence.primary is YES
    assert w.ingress.ledger == [(_WRITER_ROW, authority.MAY_HAVE_APPLIED)] and w.ingress.latched
    assert w.primitives == [] and w.clipboard == []
    assert run.after.ledger == [(_WRITER_ROW, authority.MAY_HAVE_APPLIED)]
    assert run.entry["outcome"] == "unknown"
    assert ("failed before writing" if fault == "before_write" else "its reply was lost") in run.entry["error"]
    assert "pointer.button" not in run.entry["error"]
    execution = published["execution"]
    assert execution["primary"]["dispatched"] is True and execution["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert published["outcome"] == "unknown"
    assert (receipt["uncertainty"]["effects"], receipt["retry_safe"]) == ([1], False)
    assert published["journal_certainty"] == "unknown"


def test_set_text_value_writer_acknowledged_write_crosses_once_with_its_material(value_writer):
    """Success: one SetValue, one dispatched leg, one mark and one applied
    value effect carrying exactly the text written - acknowledged on the
    value read back (``uia.ValuePattern.SetValue:value_read_back``,
    where the return itself used to be read as the write) - and no
    fallback."""
    w = value_writer
    with best_effort_operation("act", request=_set_text_request(_TEXT)) as context:
        with _request() as scope:
            run = _set_text(w, _TEXT)
        assert context.execution is not None
        effects = [(e.detail, e.kind, e.role, e.outcome, e.material) for e in context.execution.effects]
        published = _publish(w, run, context, scope)
    assert run.ok and (run.entry["outcome"], run.entry["method"]) == ("applied", "value_pattern")
    assert (w.provider.entered, w.provider.Value) == (1, _TEXT)
    assert w.ingress is None and w.primitives == [] and w.clipboard == []
    assert run.after.legs == [(_WRITER, YES, PRIMARY)]
    assert run.after.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert effects == [(_VALUE_READ_BACK, authority.UIA_VALUE, authority.PRIMARY, authority.APPLIED,
                        {"text": _TEXT})]
    assert not run.after.latched
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["applied_prefix"], receipt["uncertainty"]) == (
        authority.APPLIED, [1], None)
    assert receipt["requested_mutation_applied"] is True


@pytest.mark.parametrize("mode", ["ignore", "upper", "unreadable_after"])
def test_set_text_value_writer_whose_value_does_not_read_back_is_unknown_never_applied(value_writer, monkeypatch,
                                                                                       mode):
    """``set_text``, the sink DEVELOPMENT.md lists beside
    the five: SetValue is entered once and returns, but the value read back
    is not the text - the provider took the call and ignored it, wrote
    another value (an upper-casing edit) or refuses every read afterwards.
    The act is a typed ``unknown`` over its may-have-applied row, latched,
    with no keyboard fallback. The predecessor read the return itself as the
    write: row ``value_pattern_set`` applied, the act ``applied``."""
    monkeypatch.setattr(uia_module, "_CLICK_READBACK_S", 0.0, raising=False)
    w = value_writer
    w.provider.mode = mode
    with best_effort_operation("act", request=_set_text_request(_TEXT)) as context:
        with _request() as scope:
            run = _set_text(w, _TEXT)
        published = _publish(w, run, context, scope)
    assert w.provider.entered == 1 and w.primitives == [] and w.clipboard == []
    assert not run.ok and (run.entry["status"], run.entry["outcome"]) == ("error", "unknown")
    assert ("could not be read back" if mode == "unreadable_after" else "not the requested") in run.entry["error"]
    assert run.after.ledger == [(_WRITER_ROW, authority.MAY_HAVE_APPLIED)] and run.after.latched
    receipt = published["authorization"]
    assert (published["outcome"], receipt["requested_mutation_applied"]) == ("unknown", None)
    assert receipt["primary_outcome"] == authority.PRIMARY_UNKNOWN_COMPLETION


def test_set_text_value_writer_already_holding_the_text_sends_nothing(value_writer):
    """A control that already reads the text is left alone: no SetValue, no
    leg, no effect row - the requested state holds and nothing claims a write
    happened (the receipt's ``requested_mutation_applied`` stays null,
    unsupported by effects). The predecessor wrote it again and acknowledged
    that write on its return."""
    w = value_writer
    w.provider.Value = _TEXT
    with best_effort_operation("act", request=_set_text_request(_TEXT)) as context:
        with _request() as scope:
            run = _set_text(w, _TEXT)
        published = _publish(w, run, context, scope)
    assert w.provider.entered == 0 and w.primitives == []
    assert run.ok and (run.entry["outcome"], run.entry["method"]) == ("applied", "noop:already_set")
    assert (run.after.legs, run.after.ledger) == ([], [])
    receipt = published["authorization"]
    assert (receipt["requested_mutation_applied"], receipt["completion_source"]) == (
        None, "operation_verdict:unsupported_by_effects")


def test_set_text_value_writer_under_an_auxiliary_owner_crosses_as_auxiliary(value_writer):
    """Ownership is the caller's: inside an auxiliary scope the crossing and
    its mark are AUXILIARY, while the grant - not the scope - still selects
    the effect's role."""
    w = value_writer
    with best_effort_operation("act", request=_set_text_request(_TEXT)) as context:
        with _request():
            run = _set_text(w, _TEXT, owner=AUXILIARY)
        assert context.execution is not None
        roles = [e.role for e in context.execution.effects]
    assert run.ok and w.provider.entered == 1
    assert run.after.legs == [(_WRITER, YES, AUXILIARY)]
    assert run.after.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)}
    assert roles == [authority.PRIMARY]


def _activation(fault: Optional[str] = None) -> None:
    """Preparation the operation really performed before the write: one
    auxiliary window activation through the shared guarded leg - applied on
    return, or left may_have_applied (the operation latched) by a raise."""
    from src.backends.win import _helpers

    with auxiliary_scope(), _helpers._guarded_leg("win32.SetForegroundWindow",
                                                  detail="prepare the text target"):
        if fault is not None:
            raise RuntimeError(fault)


def _earlier_auxiliary_uncertain(w: SimpleNamespace) -> None:
    with pytest.raises(RuntimeError):
        _activation("activation reply lost")


def _earlier_primary_applied(w: SimpleNamespace) -> None:
    assert _set_text(w, _TEXT).ok


#: earlier activity -> (how, its effect outcome, latched, retry blockers it leaves)
_EARLIER = {
    "auxiliary_applied": (lambda w: _activation(), authority.APPLIED, False,
                          ["revalidate_target_after_auxiliary_activity"]),
    "auxiliary_uncertain": (_earlier_auxiliary_uncertain, authority.MAY_HAVE_APPLIED, True,
                            ["revalidate_target_after_auxiliary_activity"]),
    "primary_applied": (_earlier_primary_applied, authority.APPLIED, False,
                        ["requested_mutation_effect_unmeasured"]),
}


@pytest.mark.parametrize("earlier", sorted(_EARLIER))
def test_set_text_value_writer_refusal_after_earlier_activity_keeps_that_activity(value_writer, earlier):
    """A write refused after the operation already acted is a clean miss for
    its own slice only. What came before - an auxiliary activation, applied
    or unresolved, or an earlier applied write - keeps its marks, legs,
    effect row, latch and retry blockers: the operation stays partial or
    uncertain, never clean."""
    w = value_writer
    prepare, outcome, latched, blockers = _EARLIER[earlier]
    with best_effort_operation("act", request=_set_text_request(_TEXT)) as context:
        with _request() as scope:
            prepare(w)
            before, entered = _scope_state(0), w.provider.entered
            run = _set_text(w, _REFUSED)
            whole = _scope_state(0)
        published = _publish(w, run, context, scope)
    # This write: never entered, never dispatched - a clean miss of its own.
    assert w.provider.entered == entered
    assert w.ingress is not None and (w.ingress.marks, w.ingress.legs) == (_NOTHING, [])
    assert (run.after.marks, run.after.legs) == (_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.entry["outcome"] == "not_applied"
    # What came before: kept exactly, and still deciding the operation.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert [effect for _, effect in whole.ledger] == [outcome] and whole.latched is latched
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence) == (False, blockers)
    receipt = published["authorization"]
    assert published["outcome"] == "unknown"
    assert (receipt["applied_prefix"], receipt["uncertainty"]["effects"], receipt["retry_safe"]) == (
        [1], [1], False)


def _value_effect_withdrawn(context: Any) -> None:
    """The set_text grant without its value effect - narrowed here; no shipped
    admission produces it - so the writer is refused and the whole fallback
    tier is admitted."""
    grant = context.grant
    context.grant = dataclasses.replace(grant, allowed_effects=tuple(
        e for e in grant.allowed_effects if e.kind != authority.UIA_VALUE))


_CLICK_ROW = ("pyautogui.click:click_at", authority.POINTER_BUTTON)
_SELECT_ALL_ROW = ("pyautogui.hotkey:set_text select all", authority.KEYBOARD_KEY, authority.PRIMARY,
                   authority.APPLIED, {"key": "ctrl+a"})

#: grant -> (request, narrowing, text, refusal of the writer, primitives sent,
#: effect rows left, clip.exe payloads, whether the tier completed)
_FALLBACK = {
    # The set_text grant binds the text: the writer's mismatch refuses the
    # typed text too, after the click and the select-all chord landed.
    "text_not_admitted": (
        _set_text_request("admitted"), None, _TEXT, authority.AUTHORITY_ARGUMENT_MISMATCH,
        [_CENTRE, ("hotkey", "ctrl", "a")],
        [(*_CLICK_ROW, authority.PREPARATION, authority.APPLIED, None), _SELECT_ALL_ROW], [], False),
    # A click grant lists the click as its own effect and no key at all.
    "value_effect_not_granted": (
        {"action": {"type": "click", "automation_id": "Editor"}}, None, _TEXT,
        authority.AUTHORITY_EFFECT_UNLISTED, [_CENTRE],
        [(*_CLICK_ROW, authority.PRIMARY, authority.APPLIED, None)], [], False),
    "value_effect_withdrawn": (
        _set_text_request(_TEXT), _value_effect_withdrawn, _TEXT, authority.AUTHORITY_EFFECT_UNLISTED,
        [_CENTRE, ("hotkey", "ctrl", "a"), ("typewrite", _TEXT)],
        [(*_CLICK_ROW, authority.PREPARATION, authority.APPLIED, None), _SELECT_ALL_ROW,
         ("pyautogui.typewrite:set_text type", authority.KEYBOARD_TEXT, authority.PRIMARY, authority.APPLIED,
          {"text": _TEXT})], [], True),
    "value_effect_withdrawn_non_ascii": (
        _set_text_request("wörld"), _value_effect_withdrawn, "wörld", authority.AUTHORITY_EFFECT_UNLISTED,
        [_CENTRE, ("hotkey", "ctrl", "a"), ("hotkey", "ctrl", "v")],
        [(*_CLICK_ROW, authority.PREPARATION, authority.APPLIED, None), _SELECT_ALL_ROW,
         ("clip.exe", authority.CLIPBOARD_WRITE, authority.PRIMARY, authority.APPLIED, {"text": "wörld"}),
         ("pyautogui.hotkey:set_text paste", authority.KEYBOARD_KEY, authority.PRIMARY, authority.APPLIED,
          {"key": "ctrl+v"})],
        [(["clip.exe"], "wörld".encode("utf-16le"))], True),
}


@pytest.mark.parametrize("grant", sorted(_FALLBACK))
def test_set_text_value_writer_refused_then_the_shipped_fallback_runs_in_order(value_writer, grant):
    """A refused writer hands over to the shipped fallback unchanged: the
    coordinate click, the select-all chord and the typed (or pasted) text,
    in that order, each its own admitted effect with its own material - for
    as far as the grant admits them. Where the fallback begins the writer has
    left nothing; what the request then holds is the fallback's own."""
    w = value_writer
    request, narrow, text, code, primitives, rows, clipboard, completed = _FALLBACK[grant]
    _admit_coordinates(w.backend)
    with best_effort_operation("act", request=request) as context:
        if narrow is not None:
            narrow(context)
        with pytest.raises(AuthorityRefusedError) as guard:
            authority.check_effect(authority.UIA_VALUE, material={"text": text})
        assert guard.value.code == code
        with _request():
            run = _set_text(w, text)
        assert context.execution is not None
        effects = [(e.detail, e.kind, e.role, e.outcome, e.material) for e in context.execution.effects]
    assert w.provider.entered == 0
    # The writer's prefix, where the fallback begins: empty.
    assert w.ingress is not None
    assert (w.ingress.marks, w.ingress.legs, w.ingress.ledger, w.ingress.latched) == (_NOTHING, [], [], False)
    # The fallback's own activity, in order, with its material.
    assert w.primitives == primitives and w.clipboard == clipboard
    assert effects == rows
    assert [method for method, _, _ in run.after.legs] == [
        {"click": "pyautogui.click", "hotkey": "pyautogui.hotkey", "typewrite": "pyautogui.typewrite"}[p[0]]
        for p in primitives]
    assert {(dispatched, owner) for _, dispatched, owner in run.after.legs} == {(YES, PRIMARY)}
    assert run.ok is completed
    if completed:
        assert (run.entry["outcome"], run.entry["method"]) == ("applied", "type")


# ── set_text through a whole session ──────────────────────────────────────


class _SessionWinBackend(WinBackend):
    """The real Windows backend under a real session. Only what the session
    reads around an action stands in: the window identity, the screenshot
    and the tree snapshot."""

    window_id = "11"

    def get_window_info(self) -> Dict[str, Any]:
        return {"window_id": "11", "title": "Editor", "focused": True}

    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((100, 120, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return {"controls": [{"automation_id": "Editor", "name": "", "role": "edit",
                              "bbox": {"left": 10, "top": 20, "width": 100, "height": 50}}]}


@pytest.mark.parametrize("fault", [None, "before_write", "after_write"],
                         ids=["acknowledged", "before_write", "after_write"])
def test_set_text_value_writer_through_a_session_act(tmp_path, monkeypatch, fault):
    """The whole shipped route: ``act`` admits the request, the attempt runs
    the executor into the backend, and the receipt, the published execution
    facts and the journal read what the writer did - one write applied, or
    one write entered whose effect is unknown and is never replayed."""
    w = SimpleNamespace(provider=_ValueProvider(), primitives=[], clipboard=[], ingress=None, since=0)
    w.provider.fault = fault
    _input_seams(w, monkeypatch)
    backend = _SessionWinBackend()
    backend._window = _value_edit_window(w)
    backend._capture_broker = _unreadable_display()
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    try:
        response = session.process({"command": "act", "mode": "best_effort", "observe": False,
                                    "action": {"type": "set_text", "automation_id": "Editor", "text": _TEXT}})
    finally:
        session.close()
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal if r.get("type") == "dispatch_finished"]
    receipt, execution = response["authorization"], response["execution"]
    assert w.provider.entered == 1 and w.primitives == [] and w.clipboard == []
    assert execution["primary"]["dispatched"] is True and execution["auxiliary"]["dispatched"] is False
    assert receipt["retry_safe"] is False
    if fault is None:
        assert (response["outcome"], certainty) == ("applied", ["applied"])
        assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([1], None)
        assert receipt["requested_mutation_applied"] is True and w.provider.Value == _TEXT
    else:
        assert (response["outcome"], certainty) == ("unknown", ["unknown"])
        assert receipt["uncertainty"]["effects"] == [1] and execution["unresolved_effects"] is True
        assert w.provider.Value == ("old" if fault == "before_write" else _TEXT)


# ── invoke_menu_item: the leaf Invoke is dispatched only once admitted ───────
#
# invoke_menu_item resolves an exact menu path and, at its leaf, admits the
# ``uia.InvokePattern.Invoke`` leg (``_dispatch_leg``) before the leaf's two
# invocation witnesses - the local ``dispatched`` flag that decides the
# raised outcome, then the ambient mark - and both before ``Invoke`` is
# entered. A refused leaf admission leaves no flag, mark, leg, effect row,
# unresolved record or ``unknown`` of its own, while genuine earlier activity
# (a parent item really expanded, earlier effects of the operation) keeps
# everything it recorded. The non-leaf Expand branch is NOT repaired: its
# own premature flag and mark are pinned as they are. Each case runs an
# ``invoke_menu_item`` action through the executor into a real WinBackend;
# only the UIA provider objects, host-observation reads and the authority
# clock stand in. A change "during the enabled read" happens inside that
# item's ``IsEnabled`` read - the last provider read before its admission.

_MI_EXIT = ["Exit"]  # a top-level leaf: its admission is the act's first
_MI_HELP = ["Help"]
_MI_SAVE_AS = ["File", "Save As..."]  # File is collapsed: reaching the leaf expands it
_MI_OPTIONS = ["Tools", "Advanced", "Options"]  # every parent already expanded: nothing dispatched on the way
_MI_INVOKE = "uia.InvokePattern.Invoke"
_MI_EXPAND = "uia.ExpandCollapsePattern.Expand"
_MI_ROW = "uia.InvokePattern.Invoke:invoke_menu_item"
_MI_EXPAND_ROW = "uia.ExpandCollapsePattern.Expand:invoke_menu_item"
_MI_UNREAD = "provider_reply_not_interpreted"  # the unchanged pre-classification of a UIA provider leg
_MI_NOTHING = {PRIMARY: (0, 0), AUXILIARY: (0, 0)}
_MI_ADMITTED = "admitted"
_MI_RESTRICTED = "restricted"  # refused by the operation's latch (an `unknown` InputError, no code)
_MI_ROUTE = ["Executor._run_one", "Executor._act_invoke_menu_item", "UiaMixin.invoke_menu_item"]
_MI_LATE = authority.DEFAULT_DEADLINE + 1.0  # authority clock offset: the act deadline has passed
_MI_LEGS = 4096  # provenance bound: every leg of a slice, never a truncated view


def _mi_local() -> Optional[bool]:
    """invoke_menu_item's local ``dispatched`` flag, read from its frame on
    the stack (``None`` outside invoke_menu_item)."""
    frame = inspect.currentframe()
    while frame is not None:
        if frame.f_code is UiaMixin.invoke_menu_item.__code__:
            return frame.f_locals["dispatched"]
        frame = frame.f_back
    return None


def _mi_order(scope: Any, since: int) -> list[str]:
    """The slice's legs and marks in the order they were recorded - every
    fact takes the scope's next slice coordinate - read back through the
    scope's own slicing."""
    order: list[str] = []
    for at in range(since, len(scope)):
        if len(scope.provenance(since=at, limit=_MI_LEGS)) > len(scope.provenance(since=at + 1, limit=_MI_LEGS)):
            order.append("leg")
        elif sum(scope.peek_marks(since=at)) > sum(scope.peek_marks(since=at + 1)):
            order.append("mark")
    return order


def _mi_state(since: int) -> SimpleNamespace:
    """The request scope's slice from ``since`` - marks and legs per owner,
    the scoped evidence and whether it holds anything unresolved - beside
    the operation's effect rows and latch."""
    scope = current_scope()
    assert scope is not None
    context = authority.current_context()
    execution = context.execution if context is not None else None
    return SimpleNamespace(
        marks={owner: scope.peek_marks(owner, since=since) for owner in (PRIMARY, AUXILIARY)},
        legs=[(leg["method"], leg["dispatched"], leg["ownership"])
              for leg in scope.provenance(since=since, limit=_MI_LEGS)],
        order=_mi_order(scope, since),
        evidence=scope.evidence(since=since),
        unresolved=scope.has_unresolved(since=since),
        ledger=[(e.detail, e.role, e.outcome, e.cause) for e in execution.effects] if execution is not None else [],
        latched=execution is not None and execution.restriction is not None,
    )


class _MiControl:
    """A ``uiautomation.Control`` of the attached menu window. Reading a menu
    item's ``IsEnabled`` runs the world's change for its label, once."""

    def __init__(self, w: SimpleNamespace, name: str, control_type: str = "MenuItemControl", *,
                 class_name: str = "", automation_id: str = "", children: Optional[List["_MiControl"]] = None,
                 hwnd: int = 0, invoke: Any = None, expand: Any = None) -> None:
        self._w = w
        self.Name = name
        self.ControlTypeName = control_type
        self.ClassName = class_name
        self.AutomationId = automation_id
        self.ProcessId = 42
        self.NativeWindowHandle = hwnd
        self.RuntimeId = [42, id(self)]
        self.IsOffscreen = False
        self.BoundingRectangle = _FakeRect(0, 0, 200, 200)
        self._children = list(children or [])
        self._invoke = invoke
        self._expand = expand

    @property
    def IsEnabled(self) -> bool:
        change = self._w.during.pop(self.Name, None) if self.ControlTypeName == "MenuItemControl" else None
        if change is not None:
            change(self._w)
        return True

    def GetRuntimeId(self) -> Any:
        return self.RuntimeId

    def GetChildren(self) -> List["_MiControl"]:
        return list(self._children)

    def GetInvokePattern(self) -> Any:
        return self._invoke

    def GetExpandCollapsePattern(self) -> Any:
        return self._expand


class _MiInvoke:
    """A UIA InvokePattern provider: records invoke_menu_item's local flag and
    the request scope at its ingress, then runs its command - unless the
    world fails it before the command ran, or after it ran (its reply lost)."""

    def __init__(self, w: SimpleNamespace, label: str) -> None:
        self._w, self._label = w, label

    def Invoke(self) -> None:
        w = self._w
        w.invokes.append(SimpleNamespace(label=self._label, local=_mi_local(), ingress=_mi_state(w.since)))
        fault = w.faults.get(self._label)
        if fault == "before_command":
            raise RuntimeError("UIA Invoke failed before its command ran")
        w.commands.append(self._label)
        if fault == "after_command":
            raise RuntimeError("UIA Invoke ran its command and its reply was lost")


class _MiExpand:
    """A UIA ExpandCollapsePattern provider in ``state``; Expand records its
    ingress like Invoke and opens the item."""

    def __init__(self, w: SimpleNamespace, label: str, state: int) -> None:
        self._w, self._label = w, label
        self.ExpandCollapseState = state

    def Expand(self) -> None:
        w = self._w
        w.expands.append(SimpleNamespace(label=self._label, local=_mi_local(), ingress=_mi_state(w.since)))
        self.ExpandCollapseState = 1
        w.commands.append(f"expand:{self._label}")


def _mi_window(w: SimpleNamespace) -> _MiControl:
    """The attached Editor window: a menu bar (File, Tools > Advanced >
    Options, Exit, Help) beside File's #32768 popup (Save As..., Rename...).
    File is collapsed; Tools and Advanced are already expanded."""
    def leaf(label: str) -> _MiControl:
        return _MiControl(w, label, invoke=_MiInvoke(w, label))

    advanced = _MiControl(w, "Advanced", children=[leaf("Options")], expand=_MiExpand(w, "Advanced", 1))
    tools = _MiControl(w, "Tools", children=[advanced], expand=_MiExpand(w, "Tools", 1))
    file_item = _MiControl(w, "File", expand=_MiExpand(w, "File", 0))
    bar = _MiControl(w, "", "MenuBarControl", automation_id="MenuBar",
                     children=[file_item, tools, leaf("Exit"), leaf("Help")])
    popup = _MiControl(w, "File", "MenuControl", class_name="#32768",
                       children=[leaf("Save As..."), leaf("Rename...")])
    return _MiControl(w, "Editor", "WindowControl", class_name="Window", children=[bar, popup], hwnd=11)


class _MiBackend(WinBackend):
    """The real Windows backend. Only host-observation reads stand in: the
    window identity, window list, screenshot and tree the executor's failure
    bundle and the session read around an action."""

    window_id = "11"

    def get_window_info(self) -> Dict[str, Any]:
        return {"window_id": "11", "title": "Editor", "focused": True}

    def list_windows(self) -> Any:
        return []

    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((100, 120, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return []


def _mi_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The seams: an authority clock offset by ``w.clock`` seconds, and an
    observer on every admission a sink asks for - its kind, detail, answer
    and invoke_menu_item's local flag when it was asked."""
    w = SimpleNamespace(backend=None, session=None, admissions=[], invokes=[], expands=[], commands=[], during={},
                        faults={}, raised=[], since=0, generation=1, provider_generation=1, clock=0.0,
                        trace=tmp_path / "trace.jsonl", journal=tmp_path / "runjournal.jsonl")
    now = authority.time.time
    monkeypatch.setattr(authority, "time", SimpleNamespace(time=lambda: now() + w.clock))
    require = authority.require_effect

    def observed(kind: str, **kwargs: Any) -> Any:
        if not kwargs.get("record", True):
            return require(kind, **kwargs)
        row = [kind, kwargs.get("detail", ""), _MI_ADMITTED, _mi_local()]
        w.admissions.append(row)
        try:
            return require(kind, **kwargs)
        except AuthorityRefusedError as refused:
            row[2] = refused.code
            raise
        except InputError:
            row[2] = _MI_RESTRICTED
            raise

    monkeypatch.setattr(authority, "require_effect", observed)
    return w


def _mi_attach(w: SimpleNamespace, backend: WinBackend) -> WinBackend:
    """Attach the menu window and keep what invoke_menu_item raised to its caller."""
    backend._window = _mi_window(w)
    backend.window_generation = 1
    invoke_menu_item = backend.invoke_menu_item

    def keeping_what_it_raised(*args: Any, **kwargs: Any) -> Any:
        try:
            return invoke_menu_item(*args, **kwargs)
        except BaseException as exc:
            w.raised.append(exc)
            raise

    setattr(backend, "invoke_menu_item", keeping_what_it_raised)
    w.backend = backend
    return backend


@pytest.fixture
def menu_route(tmp_path, monkeypatch):
    """An ``invoke_menu_item`` route: the executor over a real WinBackend
    attached to the menu window."""
    w = _mi_world(tmp_path, monkeypatch)
    _mi_attach(w, _MiBackend())
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _mi_act(w: SimpleNamespace, path: List[str], *, owner: Any = None) -> SimpleNamespace:
    """One ``invoke_menu_item`` action, validated and run by the executor as
    the session hands it over, inside the current request scope: its verdict
    (the trace entry), what invoke_menu_item raised, the admissions and
    provider calls it caused, and the scope's slice after it."""
    step = validate_script({"actions": [{"type": "invoke_menu_item", "path": list(path)}]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.raised = len(scope), []
    asked, invoked, expanded = len(w.admissions), len(w.invokes), len(w.expands)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(step, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[0] if w.raised else None,
                           admissions=[tuple(row) for row in w.admissions[asked:]],
                           invokes=w.invokes[invoked:], expands=w.expands[expanded:], after=_mi_state(w.since))


def _mi_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {Executor._run_one.__code__: "Executor._run_one",
             Executor._act_invoke_menu_item.__code__: "Executor._act_invoke_menu_item",
             UiaMixin.invoke_menu_item.__code__: "UiaMixin.invoke_menu_item"}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


@contextlib.contextmanager
def _mi_grant(w: SimpleNamespace, path: Optional[List[str]] = None, request: Optional[Dict[str, Any]] = None,
              operation: Optional[str] = "act", *, provider_bound: bool = False, **changes: Any) -> Iterator[Any]:
    """A shipped best-effort grant (the act invoke_menu_item grant for
    ``path`` unless a request is named), admitted at the live attachment
    (and, when bound, provider) generation and judged at every sink against
    it - with ``changes`` applied although admission never issues them (an
    exact mode, an ordered sequence). ``operation=None``: no grant at all."""
    if operation is None:
        yield None
        return
    ledger = authority.GrantLedger("test-session")
    facts = admission_context(issuer_instance_id=ledger.instance_id, binding_generation=w.generation,
                              provider_instance_generation=w.provider_generation if provider_bound else None)
    menu = {"action": {"type": "invoke_menu_item", "path": list(path or _MI_EXIT)}}
    grant = best_effort_grant(operation, request if request is not None else menu, context=facts)
    if changes:
        grant = dataclasses.replace(grant, **changes)
    context = authority.ExecutionContext(
        grant=grant, ledger=ledger, origin="session",
        provider_generation=(lambda: w.provider_generation) if provider_bound else (lambda: None),
        binding_generation=lambda: w.generation, environment=authority.environment_identity,
    )
    with authority.executing(context):
        yield context
    ledger.retire(grant.grant_id)


def _mi_retire(w: SimpleNamespace) -> None:
    context = authority.current_context()
    assert context is not None
    context.ledger.retire(context.grant.grant_id)


def _mi_reattach(w: SimpleNamespace) -> None:
    w.generation += 1


#: refusal -> (grant, what happens during the leaf's enabled read, the code its guard answers). The deadline
#: passing there is the shipped act route under a controlled clock; the re-attach, the provider replacement and
#: the retirement are staged there; a missing grant, grants that list no uia.invoke, an exact and an ordered
#: grant (whose first position is the activation) are constructed contexts reaching the same guard.
_MI_REFUSALS: Dict[str, tuple[Dict[str, Any], Any, str]] = {
    "deadline_passed": ({}, lambda w: setattr(w, "clock", _MI_LATE), authority.AUTHORITY_EXPIRED),
    "host_reattached": ({}, _mi_reattach, authority.AUTHORITY_DISPLACED),
    "provider_replaced": ({"provider_bound": True},
                          lambda w: setattr(w, "provider_generation", w.provider_generation + 1),
                          authority.AUTHORITY_STALE),
    "operation_retired": ({}, _mi_retire, authority.AUTHORITY_CONSUMED),
    "no_operation_grant": ({"operation": None}, None, authority.AUTHORITY_MISSING),
    "hover_grant": ({"request": {"action": {"type": "hover", "coords": [210, 140]}}}, None,
                    authority.AUTHORITY_EFFECT_UNLISTED),
    "resize_grant": ({"request": {"action": {"type": "resize", "width": 1280, "height": 800}}}, None,
                     authority.AUTHORITY_EFFECT_UNLISTED),
    "forged_exact_grant": ({"mode": authority.OperationMode.EXACT}, None, authority.ROUTE_UNQUALIFIED),
    "ordered_grant": ({"sequence_policy": authority.SEQUENCE_ORDERED}, None, authority.AUTHORITY_SEQUENCE_VIOLATION),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("refusal", sorted(_MI_REFUSALS))
def test_invoke_menu_item_leaf_refused_by_its_guard_is_never_dispatched(menu_route, refusal, owner):
    """The path is resolved and the leaf re-proved - identity, enabled - and
    then the guard refuses ``uia.invoke`` before Invoke is entered. Under
    either ambient owner nothing of the leaf exists: its local flag was never
    set, and there is no mark, leg, effect row or unresolved record - and
    every consumer reads the clean refusal it is. Clean is not a licence to
    replay: the envelope demands fresh admission and the spent grant refuses
    re-entry."""
    w = menu_route
    grant, change, code = _MI_REFUSALS[refusal]
    with _mi_grant(w, **grant) as context:
        with _request() as scope:
            if change is not None:
                w.during["Exit"] = change
            run = _mi_act(w, _MI_EXIT, owner=owner)
            evidence = scope.evidence()
        published = _publish(w, run, context, scope)
    # Refused at the guard: Invoke never entered, and the leaf raised as never dispatched -
    # its local flag was still unset when its admission was asked for.
    assert w.invokes == [] and w.commands == []
    error = run.error
    assert isinstance(error, InputError) and _mi_route(error) == _MI_ROUTE and error.outcome == "not_applied"
    assert isinstance(error.__cause__, AuthorityRefusedError) and error.__cause__.code == code
    assert run.admissions == [(authority.UIA_INVOKE, _MI_ROW, code, False)]
    # The request scope: nothing of this leaf, under either owner.
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_MI_NOTHING, [], [], False)
    assert run.after.unresolved is False
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert retry_safety(evidence) == (True, [])
    # Every consumer reads it as never dispatched.
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    envelope = sink_refusal_envelope(error.__cause__, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"]) == ("not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    if context is not None:
        authorization = published["authorization"]
        assert (authorization["effects"], authorization["applied_prefix"], authorization["uncertainty"]) == (
            [], [], None)
        assert authorization["retry_safe"] is True and authorization["requested_mutation_applied"] is False
        # Retry-safe evidence is not this admission again: it is spent.
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_invoke_menu_item_leaf_refused_under_already_expanded_parents_is_never_dispatched(menu_route, owner):
    """A nested path whose parents are already open dispatches nothing on
    its way down, so the leaf's admission is still the act's first: refused,
    the local flag stays unset, nothing is recorded and the act is a clean
    ``not_applied``, however deep the leaf."""
    w = menu_route
    with _mi_grant(w, _MI_OPTIONS) as context:
        with _request() as scope:
            w.during["Options"] = lambda w: setattr(w, "clock", _MI_LATE)
            run = _mi_act(w, _MI_OPTIONS, owner=owner)
        published = _publish(w, run, context, scope)
    assert (w.invokes, w.expands, w.commands) == ([], [], [])
    assert run.error.outcome == "not_applied" and run.entry["outcome"] == "not_applied"
    assert run.admissions == [(authority.UIA_INVOKE, _MI_ROW, authority.AUTHORITY_EXPIRED, False)]
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.unresolved) == (_MI_NOTHING, [], [], False)
    assert (published["outcome"], published["journal_certainty"]) == ("not_applied", "not_applied")
    assert published["execution"]["retry_safe"] is True and _never_dispatched(published) is True


def _mi_spend_budget(w: SimpleNamespace) -> None:
    """Earlier admitted key effects of the same operation spend its whole budget."""
    context = authority.current_context()
    assert context is not None
    for _ in range(context.grant.max_effects):
        with win_helpers._guarded_leg("pyautogui.press", detail="earlier key"):
            pass


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_invoke_menu_item_leaf_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(menu_route, owner):
    """Earlier key effects of the operation spent its whole effect budget, so
    the guard refuses the leaf. The leaf adds nothing - no flag, mark, leg or
    row - while the spent budget, its rows and the request-wide evidence stay
    exactly as they were: unknown, never retry-safe."""
    w = menu_route
    with _mi_grant(w) as context:
        with _request() as scope:
            _mi_spend_budget(w)
            before = _mi_state(0)
            run = _mi_act(w, _MI_EXIT, owner=owner)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    code = authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED
    assert w.invokes == []
    assert run.error.outcome == "not_applied" and run.error.__cause__.code == code
    assert run.admissions == [(authority.UIA_INVOKE, _MI_ROW, code, False)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_MI_NOTHING, [], False)
    assert run.entry["outcome"] == "not_applied"
    # The spent budget stays spent, with every row that spent it.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (before.marks, before.legs, before.ledger, False)
    assert len(whole.ledger) == context.grant.max_effects == authority.BEST_EFFORT_MAX_EFFECTS
    assert {row[2] for row in whole.ledger} == {authority.APPLIED}
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, False)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"] == {"cause": "refused_after_effect",
                                            "effects": list(range(1, len(whole.ledger) + 1))}
    assert authorization["retry_safe"] is False


def _mi_activation(owner: Any = AUXILIARY, fault: Optional[str] = None) -> None:
    """Preparation the operation really performed before the menu act - the
    invoke_menu_item grant lists the activation as preparation: one window
    activation through the shared guarded leg, applied on return, or left
    may_have_applied (the operation latched) by a raise."""
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        with win_helpers._guarded_leg("win32.SetForegroundWindow", detail="prepare the menu window"):
            if fault is not None:
                raise RuntimeError(fault)


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_invoke_menu_item_leaf_refused_by_the_operations_latch_adds_no_dispatch(menu_route, owner):
    """An activation that lost its reply latched the operation, so the guard
    refuses the leaf before Invoke. That refusal invoked nothing: no flag,
    mark or leg. The leaf's own verdict is a clean miss whose error keeps the
    restriction's typed ``unknown`` as its cause, while the restriction, the
    earlier activity and the request-wide uncertainty stay exactly as they
    were."""
    w = menu_route
    with _mi_grant(w) as context:
        with _request() as scope:
            with pytest.raises(RuntimeError):
                _mi_activation(owner, fault="activation reply lost")
            before = _mi_state(0)
            assert before.latched
            run = _mi_act(w, _MI_EXIT, owner=owner)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    assert w.invokes == []
    error = run.error
    assert isinstance(error, InputError) and error.outcome == "not_applied"
    assert type(error.__cause__) is InputError and error.__cause__.outcome == "unknown"
    assert run.admissions == [(authority.UIA_INVOKE, _MI_ROW, _MI_RESTRICTED, False)]
    assert run.entry["outcome"] == "not_applied"
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_MI_NOTHING, [], False)
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    # What came before stands, and still decides the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence)[0] is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"]["effects"] == [1] and authorization["retry_safe"] is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


def _mi_key() -> None:
    """An earlier key the operation sent - the grant lists the key as primary."""
    with win_helpers._guarded_leg("pyautogui.press", detail="earlier key"):
        pass


def _mi_earlier_menu(fault: Optional[str] = None) -> Any:
    """An earlier invoke_menu_item act of the same operation (Help), admitted
    and entered: its command run, or run with its reply lost."""
    def earlier(w: SimpleNamespace) -> None:
        if fault is not None:
            w.faults["Help"] = fault
        run = _mi_act(w, _MI_HELP)
        assert run.admissions[0][:3] == (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED) and run.invokes
        w.faults.clear()

    return earlier


_MI_REVALIDATE = ["revalidate_target_after_auxiliary_activity"]
_MI_UNMEASURED = ["requested_mutation_effect_unmeasured"]

#: earlier activity -> (how, its effect rows (role, outcome), request primary / auxiliary, retry blockers,
#: the receipt's uncertainty cause)
_MI_EARLIER = {
    "activation_applied": (lambda w: _mi_activation(), [(authority.PREPARATION, authority.APPLIED)], (NO, YES),
                           _MI_REVALIDATE, "refused_after_effect"),
    "key_applied": (lambda w: _mi_key(), [(authority.PRIMARY, authority.APPLIED)], (YES, NO), _MI_UNMEASURED,
                    "refused_after_effect"),
    "menu_leaf_invoked": (_mi_earlier_menu(), [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)], (YES, NO),
                          _MI_UNMEASURED, _MI_UNREAD),
    "menu_leaf_lost_its_reply": (_mi_earlier_menu("after_command"), [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)],
                                 (YES, NO), _MI_UNMEASURED, _MI_UNREAD),
}


@pytest.mark.parametrize("earlier", sorted(_MI_EARLIER))
def test_invoke_menu_item_leaf_refusal_after_earlier_activity_keeps_that_activity(menu_route, earlier):
    """A leaf refused after the operation already acted - the host re-attaches
    during its enabled read - is a clean miss for its own slice only. What
    came before - an applied activation, an applied key, or an earlier menu
    leaf that was invoked or lost its reply - keeps its marks, legs, rows and
    retry blockers: the request stays uncertain, never clean, never
    retry-safe."""
    w = menu_route
    prepare, rows, (primary, auxiliary), blockers, cause = _MI_EARLIER[earlier]
    with _mi_grant(w) as context:
        with _request() as scope:
            prepare(w)
            before, entered = _mi_state(0), len(w.invokes)
            w.during["Exit"] = _mi_reattach
            run = _mi_act(w, _MI_EXIT)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    # This leaf: never entered, its flag never set, a clean miss of its own.
    assert len(w.invokes) == entered and run.invokes == []
    assert run.error.outcome == "not_applied" and run.entry["outcome"] == "not_applied"
    assert run.admissions == [(authority.UIA_INVOKE, _MI_ROW, authority.AUTHORITY_DISPLACED, False)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_MI_NOTHING, [], False)
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (before.marks, before.legs, before.ledger, False)
    assert [(row[1], row[2]) for row in whole.ledger] == rows
    assert (whole.evidence.primary, whole.evidence.auxiliary) == (primary, auxiliary)
    assert retry_safety(whole.evidence) == (False, blockers)
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert (published["execution"]["retry_safe"], published["execution"]["retry_blocked_by"]) == (False, blockers)
    assert _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"] == {"cause": cause, "effects": [1]}
    assert authorization["applied_prefix"] == [1] and authorization["retry_safe"] is False


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_invoke_menu_item_leaf_refused_after_a_genuine_expansion_keeps_the_expansion(menu_route, owner):
    """File is collapsed, so reaching Save As... expands it - admitted,
    flagged, marked and entered - and then the host re-attaches during the
    leaf's enabled read and the leaf's guard refuses. The refused leaf adds
    nothing of its own - one mark, the expansion's - but the expansion it
    followed is real: the local flag it set stays set, so the act stays
    ``unknown``, the expansion's leg, mark and row stand, and the request is
    never retry-safe."""
    w = menu_route
    with _mi_grant(w, _MI_SAVE_AS) as context:
        with _request() as scope:
            w.during["Save As..."] = _mi_reattach
            run = _mi_act(w, _MI_SAVE_AS, owner=owner)
        published = _publish(w, run, context, scope)
    assert [e.label for e in run.expands] == ["File"] and run.invokes == [] and w.commands == ["expand:File"]
    # File's expansion is admitted before its flag is set; the leaf's admission finds the flag that expansion set.
    assert run.admissions == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED, False),
                              (authority.UIA_INVOKE, _MI_ROW, authority.AUTHORITY_DISPLACED, True)]
    assert run.error.outcome == "unknown" and run.entry["outcome"] == "unknown"
    assert run.after.legs == [(_MI_EXPAND, YES, owner)]
    assert run.after.marks == {**_MI_NOTHING, owner: (1, 0)}
    assert run.after.ledger == [(_MI_EXPAND_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert published["outcome"] == "unknown" and published["execution"]["retry_safe"] is False
    assert _never_dispatched(published) is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


#: path -> (the items expanded on its way, the commands the act runs)
_MI_PATHS = {
    "exit": (_MI_EXIT, [], ["Exit"]),
    "save_as_after_expanding_file": (_MI_SAVE_AS, ["File"], ["expand:File", "Save As..."]),
    "options_under_expanded_parents": (_MI_OPTIONS, [], ["Options"]),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_MI_PATHS))
def test_invoke_menu_item_leaf_admitted_is_marked_before_it_is_invoked(menu_route, case, owner):
    """Admitted, the leaf is dispatched from its admission on: when Invoke is
    entered the local flag is set, the scope already holds the leaf's
    admitted YES leg (beside any expansion's) and one ambient mark per
    dispatched leg, all the caller's, and the leaf's effect row stands in the
    role the grant lists - PRIMARY under either owner - pre-classified as
    the provider reply nobody interprets. Invoke runs once and the act
    returns the shipped result."""
    w = menu_route
    path, expanded, commands = _MI_PATHS[case]
    with _mi_grant(w, path):
        with _request():
            run = _mi_act(w, path, owner=owner)
    assert run.ok and run.error is None and run.entry["outcome"] == "applied"
    assert run.entry["detail"] == {"method": "pattern", "path": path}
    assert [e.label for e in run.expands] == expanded and w.commands == commands
    (invoked,) = run.invokes
    assert invoked.label == path[-1] and invoked.local is True
    legs = [(_MI_EXPAND, YES, owner)] * len(expanded) + [(_MI_INVOKE, YES, owner)]
    rows = [(_MI_EXPAND_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)] * len(expanded) + [
        (_MI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert (invoked.ingress.legs, invoked.ingress.ledger) == (legs, rows)
    assert invoked.ingress.marks == {**_MI_NOTHING, owner: (len(legs), 0)}
    assert [row[:3] for row in run.admissions] == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED)] * len(
        expanded) + [(authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED)]
    assert (run.after.legs, run.after.marks, run.after.ledger) == (
        invoked.ingress.legs, invoked.ingress.marks, invoked.ingress.ledger)


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_invoke_menu_item_leaf_admitted_records_its_mark_after_its_admitted_leg(menu_route, owner):
    """Representation only - the authorized source shape, not a
    consumer-visible fact: the leaf's local flag is still unset when its
    admission is asked for, and at Invoke's ingress the scope holds the
    leaf's admitted YES leg first and its ambient mark after it
    (``_dispatch_leg`` -> local flag -> mark -> Invoke), one of each, under
    the caller's ownership."""
    w = menu_route
    with _mi_grant(w):
        with _request():
            run = _mi_act(w, _MI_EXIT, owner=owner)
    assert run.ok
    assert run.admissions == [(authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED, False)]
    (invoked,) = run.invokes
    assert invoked.local is True and invoked.ingress.order == ["leg", "mark"]
    assert invoked.ingress.legs == [(_MI_INVOKE, YES, owner)]
    assert invoked.ingress.marks[owner] == (1, 0) and sum(map(sum, invoked.ingress.marks.values())) == 1


#: how Invoke answers the entered leaf -> (path, fault, the commands that ran)
_MI_ENTERED = {
    "exit_failed_before_its_command": (_MI_EXIT, "before_command", []),
    "exit_lost_its_reply": (_MI_EXIT, "after_command", ["Exit"]),
    "save_as_failed_before_its_command": (_MI_SAVE_AS, "before_command", ["expand:File"]),
    "save_as_lost_its_reply": (_MI_SAVE_AS, "after_command", ["expand:File", "Save As..."]),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_MI_ENTERED))
def test_invoke_menu_item_leaf_entered_then_failed_keeps_its_uncertainty(menu_route, case, owner):
    """Past the admission Invoke is entered, whatever it then answers:
    failing before its command ran or running it and losing its reply, the
    flag it was entered under makes the act ``unknown``, its leg, mark and
    may-have-applied row stand, nothing is replayed, and the request is
    never retry-safe."""
    w = menu_route
    path, fault, commands = _MI_ENTERED[case]
    w.faults[path[-1]] = fault
    with _mi_grant(w, path) as context:
        with _request() as scope:
            run = _mi_act(w, path, owner=owner)
        published = _publish(w, run, context, scope)
    assert [(i.label, i.local) for i in run.invokes] == [(path[-1], True)] and w.commands == commands
    error = run.error
    assert isinstance(error, InputError) and error.outcome == "unknown"
    assert isinstance(error.__cause__, RuntimeError) and run.entry["outcome"] == "unknown"
    assert run.after.legs[-1] == (_MI_INVOKE, YES, owner)
    assert run.after.ledger[-1] == (_MI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)
    assert run.after.marks == {**_MI_NOTHING, owner: (len(run.after.legs), 0)}
    assert published["outcome"] == "unknown" and published["execution"]["retry_safe"] is False
    assert _never_dispatched(published) is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


# ── invoke_menu_item through a whole session and the MCP transport ───────────


def _mi_session(w: SimpleNamespace, tmp_path: Any) -> DesktopSession:
    """A session over a real WinBackend attached to the menu window."""
    w.session = DesktopSession(_mi_attach(w, _MiBackend()), tmp_path / "session", settle=0, annotate=False)
    return w.session


def _mi_act_command(path: List[str]) -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False,
            "action": {"type": "invoke_menu_item", "path": list(path)}}


def _mi_journal(tmp_path: Any) -> list[str]:
    rows = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    return [r["outcome_certainty"] for r in rows if r.get("type") == "dispatch_finished" and r.get("command") == "act"]


def _mi_session_reattach(w: SimpleNamespace) -> None:
    w.session._attachment_epoch = int(getattr(w.session, "_attachment_epoch", 0)) + 1


#: what happens during the first act's leaf enabled read -> the code the leaf guard answers. The deadline
#: passing there is the shipped act route; the re-attach is staged there.
_MI_SESSION_REFUSALS = {
    "deadline_passed": (lambda w: setattr(w, "clock", _MI_LATE), authority.AUTHORITY_EXPIRED),
    "host_reattached": (_mi_session_reattach, authority.AUTHORITY_DISPLACED),
}


@pytest.mark.parametrize("case", sorted(_MI_SESSION_REFUSALS))
def test_invoke_menu_item_leaf_refused_through_a_session_act_leaves_the_next_acts_unblocked(
        tmp_path, monkeypatch, case):
    """The whole shipped route: ``act`` admits invoke_menu_item, the act
    deadline passes (or the host re-attaches) while the leaf is re-proved,
    and the leaf guard refuses. The response, its published execution facts,
    the receipt, the journal and the agent surface read a refusal that
    touched nothing; the identical act and a different one are each admitted
    afresh, under grants of their own, and each invokes its leaf once."""
    w = _mi_world(tmp_path, monkeypatch)
    change, code = _MI_SESSION_REFUSALS[case]
    session = _mi_session(w, tmp_path)
    w.during["Exit"] = change
    try:
        refused = session.process(_mi_act_command(_MI_EXIT))
        refusal = (list(w.invokes), [tuple(row) for row in w.admissions])
        identical = session.process(_mi_act_command(_MI_EXIT))
        different = session.process(_mi_act_command(_MI_HELP))
    finally:
        session.close()
    receipt, execution = refused["authorization"], refused["execution"]
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert refusal == ([], [(authority.UIA_INVOKE, _MI_ROW, code, False)])
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(refused) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(refused))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    # The identical and a different act: new admissions, one Invoke each.
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _MI_ROW, code, False),
                                                    (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED, False),
                                                    (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED, False)]
    assert len({r["authorization"]["grant_id"] for r in (refused, identical, different)}) == 3
    assert [i.label for i in w.invokes] == ["Exit", "Help"] and w.commands == ["Exit", "Help"]
    assert (identical["outcome"], different["outcome"]) == ("applied", "applied")
    assert _mi_journal(tmp_path) == ["not_applied", "applied", "applied"]


def _mi_mcp(server: McpSessionServer, calls: list[tuple[str, Dict[str, Any]]]) -> Dict[int, Dict[str, Any]]:
    """``calls`` as JSON-RPC lines (after ``initialize``) through the
    server's own ``serve`` loop over in-memory line streams; the frames it
    wrote, by request id."""
    lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}]
    lines += [{"jsonrpc": "2.0", "id": index, "method": "tools/call", "params": {"name": name, "arguments": args}}
              for index, (name, args) in enumerate(calls, 1)]
    out = io.StringIO()
    server.serve(io.StringIO("".join(json.dumps(line) + "\n" for line in lines)), out)
    return {frame["id"]: frame for frame in map(json.loads, out.getvalue().splitlines())}


def _mi_mcp_acts(w: SimpleNamespace, tmp_path: Any, surface: str,
                 actions: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
    """``act`` invoke_menu_item once per action, then ``close``, over the
    in-process MCP loop on ``surface``; the act replies."""
    session = _mi_session(w, tmp_path)
    server = McpSessionServer(session, tool_surface=surface)
    calls = [("act", {"mode": "best_effort", "action": {"type": "invoke_menu_item", **action}}) for action in actions]
    try:
        frames = _mi_mcp(server, calls + [("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == list(range(len(actions) + 2))
    return [json.loads(frames[index]["result"]["content"][0]["text"]) for index in range(1, len(actions) + 1)]


@pytest.mark.parametrize("case", sorted(_MI_SESSION_REFUSALS))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_invoke_menu_item_leaf_refused_over_the_mcp_transport_admits_the_identical_and_a_different_retry(
        tmp_path, monkeypatch, surface, case):
    """The in-process MCP JSON-RPC loop - ``McpSessionServer.serve`` over line
    streams, no subprocess or stdio pipe - on a WinBackend session: the leaf
    guard refuses the first act. The reply publishes a leaf that was never
    dispatched, so neither surface's replay guard keeps an unsafe mutation:
    the identical act and a different one are each admitted afresh, under
    grants of their own, and each invokes its leaf once."""
    w = _mi_world(tmp_path, monkeypatch)
    change, code = _MI_SESSION_REFUSALS[case]
    w.during["Exit"] = change
    refused, identical, different = _mi_mcp_acts(
        w, tmp_path, surface, [{"value": "Exit"}, {"value": "Exit"}, {"value": "Help"}])
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _MI_ROW, code, False),
                                                    (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED, False),
                                                    (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED, False)]
    assert [i.label for i in w.invokes] == ["Exit", "Help"] and w.commands == ["Exit", "Help"]
    assert_published_never_dispatched(refused, surface)
    for later in (identical, different):
        assert "replay" not in later
        assert (later["outcome"], later["dispatched"]) == ("applied", True)
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (refused, identical, different)}) == 3


def _mi_arm_lost_reply(w: SimpleNamespace) -> None:
    w.faults["Exit"] = "after_command"


def _mi_arm_reattach_at_save_as(w: SimpleNamespace) -> None:
    w.during["Save As..."] = _mi_session_reattach


#: the first act -> (the acts sent, how the first is answered, its admissions (kind, detail, answer), the
#: commands that ran)
_MI_MCP_UNSAFE = {
    # Entered: Exit ran its command and lost its reply.
    "leaf_entered_and_lost_its_reply": (
        [{"value": "Exit"}, {"value": "Exit"}, {"value": "Help"}], _mi_arm_lost_reply,
        [(authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED)], ["Exit"]),
    # File really expanded, then the host re-attached during Save As...'s enabled read.
    "leaf_refused_after_a_genuine_expansion": (
        [{"path": _MI_SAVE_AS}, {"path": _MI_SAVE_AS}, {"value": "Help"}], _mi_arm_reattach_at_save_as,
        [(authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED),
         (authority.UIA_INVOKE, _MI_ROW, authority.AUTHORITY_DISPLACED)], ["expand:File"]),
}


@pytest.mark.parametrize("case", sorted(_MI_MCP_UNSAFE))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_invoke_menu_item_entered_or_expanded_then_failed_over_the_mcp_transport_still_forbids_replay(
        tmp_path, monkeypatch, surface, case):
    """Genuine dispatch keeps its uncertainty: a leaf entered that lost its
    reply, or a refused leaf whose parent had really been expanded, leaves
    the act ``unknown``, and both surfaces still answer the identical act as
    a duplicate and a different one as following unknown input - neither is
    admitted and nothing more reaches the menu."""
    w = _mi_world(tmp_path, monkeypatch)
    actions, arm, admissions, commands = _MI_MCP_UNSAFE[case]
    arm(w)
    first, identical, different = _mi_mcp_acts(w, tmp_path, surface, actions)
    assert [tuple(row[:3]) for row in w.admissions] == admissions and w.commands == commands
    assert (first["outcome"], first["dispatched"], first["execution"]["retry_safe"]) == ("unknown", True, False)
    assert _never_dispatched(first) is False
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)


# ── invoke_menu_item's non-leaf expansion: dispatched only once admitted ──────


_MX_EXPORT = ["File", "Export", "PDF"]  # File and Export collapsed: File really expands before Export is asked
_MX_CONSOLE = ["Tools", "Advanced", "Developer", "Console"]  # Developer collapsed under already-expanded parents
_MX_ZOOM = ["View", "Zoom In"]  # View partially expanded (ExpandCollapseState 2): it is expanded all the same


class _MxControl(_MiControl):
    """A control of the expansion window: the world's change for its label
    runs during invoke_menu_item's own enabled read only, never during the
    observation a session or MCP surface makes around an act."""

    @property
    def IsEnabled(self) -> bool:
        if _mi_local() is None:
            return True
        return super().IsEnabled


class _MxExpand(_MiExpand):
    """An ExpandCollapsePattern provider the world may fail once Expand is
    entered (``w.faults`` by label): before its item opened, or after it
    opened with its reply lost. Unfailed, it is ``_MiExpand``."""

    def Expand(self) -> None:
        w = self._w
        fault = w.faults.get(self._label)
        if fault is None:
            super().Expand()
            return
        w.expands.append(SimpleNamespace(label=self._label, local=_mi_local(), ingress=_mi_state(w.since)))
        if fault == "before_command":
            raise RuntimeError("UIA Expand failed before its item opened")
        self.ExpandCollapseState = 1
        w.commands.append(f"expand:{self._label}")
        raise RuntimeError("UIA Expand opened its item and its reply was lost")


def _mx_window(w: SimpleNamespace) -> _MiControl:
    """The Editor window of ``_mi_window`` with more to expand: File's popup
    also holds Export (collapsed) > PDF, Advanced also holds Developer
    (collapsed) > Console, and the bar also holds View (partially expanded)
    > Zoom In."""
    def leaf(label: str) -> _MiControl:
        return _MxControl(w, label, invoke=_MiInvoke(w, label))

    def parent(label: str, state: int, children: Optional[List[_MiControl]] = None) -> _MiControl:
        return _MxControl(w, label, children=children, expand=_MxExpand(w, label, state))

    advanced = parent("Advanced", 1, [leaf("Options"), parent("Developer", 0, [leaf("Console")])])
    bar = _MxControl(w, "", "MenuBarControl", automation_id="MenuBar",
                     children=[parent("File", 0), parent("Tools", 1, [advanced]),
                               parent("View", 2, [leaf("Zoom In")]), leaf("Exit"), leaf("Help")])
    popup = _MxControl(w, "File", "MenuControl", class_name="#32768",
                       children=[leaf("Save As..."), leaf("Rename..."), parent("Export", 0, [leaf("PDF")])])
    return _MxControl(w, "Editor", "WindowControl", class_name="Window", children=[bar, popup], hwnd=11)


@pytest.fixture
def expansion_route(menu_route):
    """``menu_route`` attached to the expansion window."""
    menu_route.backend._window = _mx_window(menu_route)
    return menu_route


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("refusal", sorted(_MI_REFUSALS))
def test_invoke_menu_item_expansion_refused_by_its_guard_is_never_dispatched(expansion_route, refusal, owner):
    """File is collapsed, so reaching Save As... first expands it: the item
    is resolved and re-proved - identity, enabled, its collapsed state - and
    then the guard refuses its ``uia.invoke`` before Expand is entered. The
    refusal is the act's first and only word: under either ambient owner no
    local flag was set, and there is no mark, leg, effect row or unresolved
    record - and every consumer reads the clean refusal it is. Clean is not
    a licence to replay: the envelope demands fresh admission and the spent
    grant refuses re-entry."""
    w = expansion_route
    grant, change, code = _MI_REFUSALS[refusal]
    with _mi_grant(w, _MI_SAVE_AS, **grant) as context:
        with _request() as scope:
            if change is not None:
                w.during["File"] = change
            run = _mi_act(w, _MI_SAVE_AS, owner=owner)
            evidence = scope.evidence()
        published = _publish(w, run, context, scope)
    # Refused at the guard: Expand never entered, nothing invoked, and the act raised as never dispatched.
    assert (w.expands, w.invokes, w.commands) == ([], [], [])
    error = run.error
    assert isinstance(error, InputError) and _mi_route(error) == _MI_ROUTE and error.outcome == "not_applied"
    assert isinstance(error.__cause__, AuthorityRefusedError) and error.__cause__.code == code
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    # The request scope: nothing of this expansion, under either owner - its flag unset when it was asked for.
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_MI_NOTHING, [], [], False)
    assert run.after.unresolved is False
    assert run.admissions == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, code, False)]
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert retry_safety(evidence) == (True, [])
    # Every consumer reads it as never dispatched.
    envelope = sink_refusal_envelope(error.__cause__, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"]) == ("not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    if context is not None:
        authorization = published["authorization"]
        assert (authorization["effects"], authorization["applied_prefix"], authorization["uncertainty"]) == (
            [], [], None)
        assert authorization["retry_safe"] is True and authorization["requested_mutation_applied"] is False
        # Retry-safe evidence is not this admission again: it is spent.
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


#: case -> (path, the parent whose expansion is the act's first admission)
_MX_FIRST = {
    "collapsed_under_expanded_parents": (_MX_CONSOLE, "Developer"),
    "partially_expanded": (_MX_ZOOM, "View"),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_MX_FIRST))
def test_invoke_menu_item_nested_or_partially_expanded_expansion_refused_is_never_dispatched(
        expansion_route, case, owner):
    """Already-expanded parents dispatch nothing on the way down, and a
    partially expanded parent is expanded all the same, so either
    expansion's admission is the act's first: refused (the act deadline
    passes during its enabled read), its flag stays unset, nothing is
    recorded and the act is a clean ``not_applied``."""
    w = expansion_route
    path, parent = _MX_FIRST[case]
    with _mi_grant(w, path) as context:
        with _request() as scope:
            w.during[parent] = lambda w: setattr(w, "clock", _MI_LATE)
            run = _mi_act(w, path, owner=owner)
        published = _publish(w, run, context, scope)
    assert (w.expands, w.invokes, w.commands) == ([], [], [])
    assert run.error.outcome == "not_applied" and run.entry["outcome"] == "not_applied"
    assert run.admissions == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, authority.AUTHORITY_EXPIRED, False)]
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.unresolved) == (_MI_NOTHING, [], [], False)
    assert (published["outcome"], published["journal_certainty"]) == ("not_applied", "not_applied")
    assert published["execution"]["retry_safe"] is True and _never_dispatched(published) is True


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_invoke_menu_item_expansion_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(
        expansion_route, owner):
    """Earlier key effects of the operation spent its whole effect budget, so
    the guard refuses File's expansion. The expansion adds nothing - no
    flag, mark, leg or row - while the spent budget, its rows and the
    request-wide evidence stay exactly as they were: unknown, never
    retry-safe."""
    w = expansion_route
    with _mi_grant(w, _MI_SAVE_AS) as context:
        with _request() as scope:
            _mi_spend_budget(w)
            before = _mi_state(0)
            run = _mi_act(w, _MI_SAVE_AS, owner=owner)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    code = authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED
    assert (w.expands, w.invokes) == ([], [])
    assert run.error.outcome == "not_applied" and run.error.__cause__.code == code
    assert run.entry["outcome"] == "not_applied"
    assert run.admissions == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, code, False)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_MI_NOTHING, [], False)
    # The spent budget stays spent, with every row that spent it.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (before.marks, before.legs, before.ledger, False)
    assert len(whole.ledger) == context.grant.max_effects == authority.BEST_EFFORT_MAX_EFFECTS
    assert {row[2] for row in whole.ledger} == {authority.APPLIED}
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, False)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"] == {"cause": "refused_after_effect",
                                            "effects": list(range(1, len(whole.ledger) + 1))}
    assert authorization["retry_safe"] is False


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_invoke_menu_item_expansion_refused_by_the_operations_latch_adds_no_dispatch(expansion_route, owner):
    """An activation that lost its reply latched the operation, so the guard
    refuses File's expansion before Expand. That refusal dispatched nothing:
    no flag, mark or leg. The expansion's own verdict is a clean miss whose
    error keeps the restriction's typed ``unknown`` as its cause, while the
    restriction, the earlier activity and the request-wide uncertainty stay
    exactly as they were."""
    w = expansion_route
    with _mi_grant(w, _MI_SAVE_AS) as context:
        with _request() as scope:
            with pytest.raises(RuntimeError):
                _mi_activation(owner, fault="activation reply lost")
            before = _mi_state(0)
            assert before.latched
            run = _mi_act(w, _MI_SAVE_AS, owner=owner)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    assert (w.expands, w.invokes) == ([], [])
    error = run.error
    assert isinstance(error, InputError) and error.outcome == "not_applied"
    assert type(error.__cause__) is InputError and error.__cause__.outcome == "unknown"
    assert run.entry["outcome"] == "not_applied"
    assert run.admissions == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_RESTRICTED, False)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_MI_NOTHING, [], False)
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    # What came before stands, and still decides the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence)[0] is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"]["effects"] == [1] and authorization["retry_safe"] is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


def _mx_earlier_expansion(fault: Optional[str] = None, owner: Any = None) -> Any:
    """An earlier invoke_menu_item act of the same operation that really
    expanded Developer and invoked Console - or whose Expand opened
    Developer and lost its reply."""
    def earlier(w: SimpleNamespace) -> None:
        if fault is not None:
            w.faults["Developer"] = fault
        run = _mi_act(w, _MX_CONSOLE, owner=owner)
        assert [e.label for e in run.expands] == ["Developer"] and run.admissions[0][2] == _MI_ADMITTED
        w.faults.clear()

    return earlier


#: earlier activity -> (how, its effect rows (role, outcome), request primary / auxiliary, retry blockers,
#: the receipt's uncertainty cause, the effects that uncertainty covers): the leaf tests' earlier activity
#: (one effect each), and an earlier act that really expanded Developer (its Expand and Console's Invoke,
#: under either owner) or whose Expand lost its reply
_MX_EARLIER = {
    "activation_applied": (lambda w: _mi_activation(), [(authority.PREPARATION, authority.APPLIED)], (NO, YES),
                           _MI_REVALIDATE, "refused_after_effect", [1]),
    "key_applied": (lambda w: _mi_key(), [(authority.PRIMARY, authority.APPLIED)], (YES, NO), _MI_UNMEASURED,
                    "refused_after_effect", [1]),
    "menu_leaf_invoked": (_mi_earlier_menu(), [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)], (YES, NO),
                          _MI_UNMEASURED, _MI_UNREAD, [1]),
    "menu_leaf_lost_its_reply": (_mi_earlier_menu("after_command"), [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)],
                                 (YES, NO), _MI_UNMEASURED, _MI_UNREAD, [1]),
    "menu_expanded_and_invoked": (_mx_earlier_expansion(), [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)] * 2,
                                  (YES, NO), _MI_UNMEASURED, _MI_UNREAD, [1, 2]),
    "menu_expansion_lost_its_reply": (_mx_earlier_expansion("after_command"),
                                      [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)], (YES, NO), _MI_UNMEASURED,
                                      _MI_UNREAD, [1]),
    "auxiliary_menu_expanded_and_invoked": (_mx_earlier_expansion(owner=AUXILIARY),
                                            [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)] * 2, (NO, YES),
                                            _MI_REVALIDATE, _MI_UNREAD, [1, 2]),
}


@pytest.mark.parametrize("earlier", sorted(_MX_EARLIER))
def test_invoke_menu_item_expansion_refusal_after_earlier_activity_keeps_that_activity(expansion_route, earlier):
    """File's expansion refused after the operation already acted - the host
    re-attaches during File's enabled read - is a clean miss for its own
    slice only. What came before - an applied activation or key, an earlier
    menu leaf invoked or lost, an earlier act that really expanded a parent
    (under either owner) or whose Expand lost its reply - keeps its marks,
    legs, rows and retry blockers: the request stays uncertain, never clean,
    never retry-safe."""
    w = expansion_route
    prepare, rows, (primary, auxiliary), blockers, cause, effects = _MX_EARLIER[earlier]
    with _mi_grant(w, _MI_SAVE_AS) as context:
        with _request() as scope:
            prepare(w)
            before, expanded, invoked = _mi_state(0), len(w.expands), len(w.invokes)
            w.during["File"] = _mi_reattach
            run = _mi_act(w, _MI_SAVE_AS)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    # This expansion: never entered, its flag never set, a clean miss of its own.
    assert (len(w.expands), len(w.invokes), run.expands, run.invokes) == (expanded, invoked, [], [])
    assert run.error.outcome == "not_applied" and run.entry["outcome"] == "not_applied"
    assert run.admissions == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, authority.AUTHORITY_DISPLACED, False)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_MI_NOTHING, [], False)
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (before.marks, before.legs, before.ledger, False)
    assert [(row[1], row[2]) for row in whole.ledger] == rows
    assert (whole.evidence.primary, whole.evidence.auxiliary) == (primary, auxiliary)
    assert retry_safety(whole.evidence) == (False, blockers)
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert (published["execution"]["retry_safe"], published["execution"]["retry_blocked_by"]) == (False, blockers)
    assert _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"] == {"cause": cause, "effects": effects}
    assert authorization["applied_prefix"] == effects and authorization["retry_safe"] is False


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_invoke_menu_item_expansion_refused_after_a_genuine_expansion_keeps_the_genuine_one(expansion_route, owner):
    """File and Export are collapsed, so reaching PDF expands File -
    admitted, flagged, marked and entered - and then the host re-attaches
    during Export's enabled read and Export's guard refuses. The refused
    expansion adds nothing of its own - one mark, File's - but File's
    expansion is real: the local flag it set stays set, so the act stays
    ``unknown``, File's leg, mark and row stand, and the request is never
    retry-safe."""
    w = expansion_route
    with _mi_grant(w, _MX_EXPORT) as context:
        with _request() as scope:
            w.during["Export"] = _mi_reattach
            run = _mi_act(w, _MX_EXPORT, owner=owner)
        published = _publish(w, run, context, scope)
    assert [e.label for e in run.expands] == ["File"] and run.invokes == [] and w.commands == ["expand:File"]
    assert run.error.outcome == "unknown" and run.entry["outcome"] == "unknown"
    assert run.after.marks == {**_MI_NOTHING, owner: (1, 0)}
    assert run.after.legs == [(_MI_EXPAND, YES, owner)]
    assert run.after.ledger == [(_MI_EXPAND_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert run.admissions == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED, False),
                              (authority.UIA_INVOKE, _MI_EXPAND_ROW, authority.AUTHORITY_DISPLACED, True)]
    assert published["outcome"] == "unknown" and published["execution"]["retry_safe"] is False
    assert _never_dispatched(published) is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


#: path -> (the items it expands, in order, and the commands the act runs)
_MX_PATHS = {
    "save_as": (_MI_SAVE_AS, ["File"], ["expand:File", "Save As..."]),
    "export_pdf": (_MX_EXPORT, ["File", "Export"], ["expand:File", "expand:Export", "PDF"]),
    "console": (_MX_CONSOLE, ["Developer"], ["expand:Developer", "Console"]),
    "zoom_in": (_MX_ZOOM, ["View"], ["expand:View", "Zoom In"]),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_MX_PATHS))
def test_invoke_menu_item_expansion_admitted_is_marked_before_it_is_expanded(expansion_route, case, owner):
    """Admitted, an expansion is dispatched from its admission on: when
    Expand is entered the local flag is set, the scope already holds that
    expansion's admitted YES leg (after any earlier expansion's) and one
    ambient mark per dispatched leg, all the caller's, and its effect row
    stands in the role the grant lists - PRIMARY under either owner -
    pre-classified as the provider reply nobody interprets. Each Expand
    runs once, the leaf is invoked once and the act returns the shipped
    result."""
    w = expansion_route
    path, expanded, commands = _MX_PATHS[case]
    with _mi_grant(w, path):
        with _request():
            run = _mi_act(w, path, owner=owner)
    assert run.ok and run.error is None and run.entry["outcome"] == "applied"
    assert run.entry["detail"] == {"method": "pattern", "path": path}
    assert [e.label for e in run.expands] == expanded and [i.label for i in run.invokes] == [path[-1]]
    assert w.commands == commands
    row = (_MI_EXPAND_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)
    for done, entered in enumerate(run.expands, 1):
        assert entered.local is True
        assert (entered.ingress.legs, entered.ingress.ledger) == ([(_MI_EXPAND, YES, owner)] * done, [row] * done)
        assert entered.ingress.marks == {**_MI_NOTHING, owner: (done, 0)}
    assert [row[:3] for row in run.admissions] == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED)] * len(
        expanded) + [(authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED)]
    legs = [(_MI_EXPAND, YES, owner)] * len(expanded) + [(_MI_INVOKE, YES, owner)]
    assert (run.after.legs, run.after.marks) == (legs, {**_MI_NOTHING, owner: (len(legs), 0)})


#: path -> the local flag when each of its expansions is asked for
_MX_ORDER = {
    "first_expansion": (_MI_SAVE_AS, [False]),
    "after_a_genuine_expansion": (_MX_EXPORT, [False, True]),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_MX_ORDER))
def test_invoke_menu_item_expansion_admitted_records_its_mark_after_its_admitted_leg(expansion_route, case, owner):
    """Representation only - the authorized source shape, not a
    consumer-visible fact: the act's first expansion is asked for with the
    local flag still unset (a later one finds it set by the genuine
    expansion before it), and at each Expand's ingress the scope holds that
    expansion's admitted YES leg and then its ambient mark
    (``_dispatch_leg`` -> local flag -> mark -> Expand), one of each per
    expansion, under the caller's ownership."""
    w = expansion_route
    path, flags = _MX_ORDER[case]
    with _mi_grant(w, path):
        with _request():
            run = _mi_act(w, path, owner=owner)
    assert run.ok
    assert [row[3] for row in run.admissions[:-1]] == flags
    for done, entered in enumerate(run.expands, 1):
        assert entered.local is True and entered.ingress.order == ["leg", "mark"] * done
        assert entered.ingress.marks[owner] == (done, 0) and sum(map(sum, entered.ingress.marks.values())) == done


#: how Expand answers the entered expansion -> (path, the item it expands, fault, the commands that ran)
_MX_ENTERED = {
    "file_failed_before_it_opened": (_MI_SAVE_AS, "File", "before_command", []),
    "file_lost_its_reply": (_MI_SAVE_AS, "File", "after_command", ["expand:File"]),
    "export_failed_before_it_opened": (_MX_EXPORT, "Export", "before_command", ["expand:File"]),
    "export_lost_its_reply": (_MX_EXPORT, "Export", "after_command", ["expand:File", "expand:Export"]),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_MX_ENTERED))
def test_invoke_menu_item_expansion_entered_then_failed_keeps_its_uncertainty(expansion_route, case, owner):
    """Past the admission Expand is entered, whatever it then answers:
    failing before its item opened, or opening it and losing its reply, the
    flag it was entered under makes the act ``unknown``, its leg, mark and
    may-have-applied row stand beside any earlier expansion's, nothing more
    is dispatched and the request is never retry-safe."""
    w = expansion_route
    path, label, fault, commands = _MX_ENTERED[case]
    w.faults[label] = fault
    with _mi_grant(w, path) as context:
        with _request() as scope:
            run = _mi_act(w, path, owner=owner)
        published = _publish(w, run, context, scope)
    assert (run.expands[-1].label, run.expands[-1].local) == (label, True)
    assert run.invokes == [] and w.commands == commands
    error = run.error
    assert isinstance(error, InputError) and error.outcome == "unknown"
    assert type(error.__cause__) is RuntimeError and run.entry["outcome"] == "unknown"
    expansions = len(run.expands)
    assert run.after.legs == [(_MI_EXPAND, YES, owner)] * expansions
    assert run.after.ledger == [(_MI_EXPAND_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)] * expansions
    assert run.after.marks == {**_MI_NOTHING, owner: (expansions, 0)}
    assert published["outcome"] == "unknown" and published["execution"]["retry_safe"] is False
    assert _never_dispatched(published) is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


def _mx_session(w: SimpleNamespace, tmp_path: Any) -> DesktopSession:
    """A session over a real WinBackend attached to the expansion window."""
    backend = _mi_attach(w, _MiBackend())
    backend._window = _mx_window(w)
    w.session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    return w.session


@pytest.mark.parametrize("case", sorted(_MI_SESSION_REFUSALS))
def test_invoke_menu_item_expansion_refused_through_a_session_act_leaves_the_next_acts_unblocked(
        tmp_path, monkeypatch, case):
    """The whole shipped route: ``act`` admits invoke_menu_item for Save
    As..., the act deadline passes (or the host re-attaches) while File is
    re-proved, and File's expansion guard refuses. The response, its
    published execution facts, the receipt, the journal and the agent
    surface read a refusal that touched nothing; the identical act and a
    different one are each admitted afresh, under grants of their own - the
    identical one expands File and invokes Save As..., the different one
    invokes Help."""
    w = _mi_world(tmp_path, monkeypatch)
    change, code = _MI_SESSION_REFUSALS[case]
    session = _mx_session(w, tmp_path)
    w.during["File"] = change
    try:
        refused = session.process(_mi_act_command(_MI_SAVE_AS))
        refusal = (list(w.expands), list(w.invokes), [tuple(row[:3]) for row in w.admissions])
        identical = session.process(_mi_act_command(_MI_SAVE_AS))
        different = session.process(_mi_act_command(_MI_HELP))
    finally:
        session.close()
    receipt, execution = refused["authorization"], refused["execution"]
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert refusal == ([], [], [(authority.UIA_INVOKE, _MI_EXPAND_ROW, code)])
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(refused) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(refused))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    # The identical and a different act: new admissions, File expanded once, one Invoke each.
    assert [tuple(row[:3]) for row in w.admissions[1:]] == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED),
                                                            (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED),
                                                            (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED)]
    assert len({r["authorization"]["grant_id"] for r in (refused, identical, different)}) == 3
    assert [e.label for e in w.expands] == ["File"] and [i.label for i in w.invokes] == ["Save As...", "Help"]
    assert w.commands == ["expand:File", "Save As...", "Help"]
    assert (identical["outcome"], different["outcome"]) == ("applied", "applied")
    assert _mi_journal(tmp_path) == ["not_applied", "applied", "applied"]


def _mx_mcp_acts(w: SimpleNamespace, tmp_path: Any, surface: str,
                 actions: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
    """``act`` invoke_menu_item once per action, then ``close``, over the
    in-process MCP loop on ``surface`` against the expansion window; the act
    replies."""
    session = _mx_session(w, tmp_path)
    server = McpSessionServer(session, tool_surface=surface)
    calls = [("act", {"mode": "best_effort", "action": {"type": "invoke_menu_item", **action}}) for action in actions]
    try:
        frames = _mi_mcp(server, calls + [("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == list(range(len(actions) + 2))
    return [json.loads(frames[index]["result"]["content"][0]["text"]) for index in range(1, len(actions) + 1)]


@pytest.mark.parametrize("case", sorted(_MI_SESSION_REFUSALS))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_invoke_menu_item_expansion_refused_over_the_mcp_transport_admits_the_identical_and_a_different_retry(
        tmp_path, monkeypatch, surface, case):
    """The in-process MCP JSON-RPC loop - ``McpSessionServer.serve`` over line
    streams, no subprocess or stdio pipe - on a WinBackend session: File's
    expansion guard refuses the first act. The reply publishes an act that
    was never dispatched, so neither surface's replay guard keeps an unsafe
    mutation: the identical act and a different one are each admitted
    afresh, under grants of their own."""
    w = _mi_world(tmp_path, monkeypatch)
    change, code = _MI_SESSION_REFUSALS[case]
    w.during["File"] = change
    refused, identical, different = _mx_mcp_acts(
        w, tmp_path, surface, [{"path": _MI_SAVE_AS}, {"path": _MI_SAVE_AS}, {"value": "Help"}])
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert_published_never_dispatched(refused, surface)
    for later in (identical, different):
        assert "replay" not in later
        assert (later["outcome"], later["dispatched"]) == ("applied", True)
    assert [tuple(row[:3]) for row in w.admissions] == [(authority.UIA_INVOKE, _MI_EXPAND_ROW, code),
                                                        (authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED),
                                                        (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED),
                                                        (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED)]
    assert w.commands == ["expand:File", "Save As...", "Help"]
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (refused, identical, different)}) == 3


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_invoke_menu_item_expansion_refused_after_an_applied_act_over_the_mcp_transport_admits_the_identical_retry(
        tmp_path, monkeypatch, surface):
    """Genuine history first: Help is invoked and applied in the same MCP
    session, then Save As...'s act has File's expansion refused (the host
    re-attaches during File's enabled read), then the identical act is sent
    again. The applied act stays applied; the refused one publishes a clean,
    never-dispatched miss of its own, so neither surface keeps it as an
    unsafe mutation: the identical act is admitted afresh, expands File and
    invokes Save As... once."""
    w = _mi_world(tmp_path, monkeypatch)
    w.during["File"] = _mi_session_reattach
    applied, refused, identical = _mx_mcp_acts(
        w, tmp_path, surface, [{"value": "Help"}, {"path": _MI_SAVE_AS}, {"path": _MI_SAVE_AS}])
    assert (applied["outcome"], applied["dispatched"]) == ("applied", True)
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False) and "replay" not in refused
    assert_published_never_dispatched(refused, surface)
    assert "replay" not in identical and (identical["outcome"], identical["dispatched"]) == ("applied", True)
    assert [tuple(row[:3]) for row in w.admissions] == [
        (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED),
        (authority.UIA_INVOKE, _MI_EXPAND_ROW, authority.AUTHORITY_DISPLACED),
        (authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED),
        (authority.UIA_INVOKE, _MI_ROW, _MI_ADMITTED)]
    assert w.commands == ["Help", "expand:File", "Save As..."]
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (applied, refused, identical)}) == 3


def _mx_arm_lost_expansion_reply(w: SimpleNamespace) -> None:
    w.faults["File"] = "after_command"


def _mx_arm_reattach_at_export(w: SimpleNamespace) -> None:
    w.during["Export"] = _mi_session_reattach


#: the first act -> (the acts sent, how the first is answered, its admissions (kind, detail, answer), the
#: commands that ran)
_MX_MCP_UNSAFE = {
    # Entered: File's Expand opened it and lost its reply.
    "expansion_entered_and_lost_its_reply": (
        [{"path": _MI_SAVE_AS}, {"path": _MI_SAVE_AS}, {"value": "Help"}], _mx_arm_lost_expansion_reply,
        [(authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED)], ["expand:File"]),
    # File really expanded, then the host re-attached during Export's enabled read.
    "expansion_refused_after_a_genuine_expansion": (
        [{"path": _MX_EXPORT}, {"path": _MX_EXPORT}, {"value": "Help"}], _mx_arm_reattach_at_export,
        [(authority.UIA_INVOKE, _MI_EXPAND_ROW, _MI_ADMITTED),
         (authority.UIA_INVOKE, _MI_EXPAND_ROW, authority.AUTHORITY_DISPLACED)], ["expand:File"]),
}


@pytest.mark.parametrize("case", sorted(_MX_MCP_UNSAFE))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_invoke_menu_item_expansion_entered_or_after_a_genuine_one_over_the_mcp_transport_still_forbids_replay(
        tmp_path, monkeypatch, surface, case):
    """Genuine dispatch keeps its uncertainty: an expansion entered that lost
    its reply, or an expansion refused after File had really been expanded
    in the same act, leaves the act ``unknown``, and both surfaces still
    answer the identical act as a duplicate and a different one as following
    unknown input - neither is admitted and nothing more reaches the menu."""
    w = _mi_world(tmp_path, monkeypatch)
    actions, arm, admissions, commands = _MX_MCP_UNSAFE[case]
    arm(w)
    first, identical, different = _mx_mcp_acts(w, tmp_path, surface, actions)
    assert [tuple(row[:3]) for row in w.admissions] == admissions and w.commands == commands
    assert (first["outcome"], first["dispatched"], first["execution"]["retry_safe"]) == ("unknown", True, False)
    assert _never_dispatched(first) is False
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)


# ── toggle: the TogglePattern Toggle is dispatched only once admitted ─────────
#
# UiaMixin.toggle reads the box's ToggleState, keeps its no-op when the
# requested state already holds, and otherwise admits the
# ``uia.TogglePattern.Toggle`` leg before its ambient mark, both before Toggle
# is entered. A refused Toggle admission hands over to the shipped coordinate
# fallback (``_coord_click`` -> ``click_at``), which is admitted on its own,
# and leaves no mark, leg or effect row of its own: refused as well, the
# fallback leaves a clean ``not_applied``; admitted, it clicks once and holds
# exactly its own evidence. A Toggle genuinely entered ends the toggle:
# its return is acknowledged only by the box's own state read
# back - moved, and the named state when one was named - and otherwise the act
# is a typed ``unknown`` over its may-have-applied row; whatever it returned
# or raised, no coordinate click follows it. Each case runs a ``toggle``
# action through the executor into a real WinBackend; only the UIA provider
# objects, pyautogui, the coordinate validator (or the session's own
# preflight over a topology never refreshed), host-observation reads and the
# authority clock stand in. A change "during the state read" happens inside
# the ToggleState read made by UiaMixin.toggle's own frame - the last provider
# read before its admission; get_control_state's reads never stage one.

_TG_FLAG, _TG_SECOND = "Flag", "Second"
_TG_BOXES = {_TG_FLAG: ("flag", (10, 20, 30, 40)), _TG_SECOND: ("second", (50, 20, 70, 40))}
_TG_CENTRE = (20, 30)  # the fresh bounding-box centre of Flag
_TG_TOGGLE = "uia.TogglePattern.Toggle"
_TG_ROW = "uia.TogglePattern.Toggle:"
#: The Toggle row once the box's state, read back, showed the requested transition: the interpreted reply.
#: Spelled here, not imported, so this file still runs against the predecessor.
_TG_CHANGED = "uia.TogglePattern.Toggle:toggle_state_changed"
_TG_CLICK = "pyautogui.click"
_TG_CLICK_ROW = "pyautogui.click:click_at"
_TG_ON: Dict[str, Any] = {"type": "toggle", "automation_id": "flag", "checked": True}
_TG_OFF: Dict[str, Any] = {"type": "toggle", "automation_id": "flag", "checked": False}
_TG_FLIP: Dict[str, Any] = {"type": "toggle", "automation_id": "flag"}
_TG_SECOND_ON: Dict[str, Any] = {"type": "toggle", "automation_id": "second", "checked": True}
_TG_ROUTE = ["Executor._run_one", "Executor._act_toggle", "UiaMixin.toggle", "UiaMixin._coord_click",
             "InputMixin.click_at"]


def _tg_called_from(code: Any) -> bool:
    """Whether the caller of the function calling this helper runs ``code``."""
    frame = inspect.currentframe()
    reader = frame.f_back if frame is not None else None
    caller = reader.f_back if reader is not None else None
    return caller is not None and caller.f_code is code


class _TgPattern:
    """A UIA TogglePattern provider for one box. The ToggleState read made by
    UiaMixin.toggle runs the world's change for the box, once; Toggle records
    the request scope at its ingress, runs any change staged inside it, and
    may fail before toggling or toggle and lose its reply. A box the world
    holds ``stuck`` takes the call and keeps its state (WinForms
    ``AutoCheck=false``); one in ``unreadable`` raises on every ToggleState
    read - from the start, or (``unreadable_after``) once Toggle was entered.
    A box whose state is 2 is indeterminate and toggles to off."""

    def __init__(self, w: SimpleNamespace, label: str) -> None:
        self._w, self._label = w, label

    @property
    def ToggleState(self) -> int:
        if _tg_called_from(UiaMixin.toggle.__code__):
            change = self._w.during.pop(self._label, None)
            if change is not None:
                change(self._w)
        if self._label in self._w.unreadable:
            raise RuntimeError("UIA ToggleState could not be read")
        return int(self._w.checked[self._label])

    def Toggle(self) -> None:
        w = self._w
        w.toggles.append(SimpleNamespace(label=self._label, ingress=_mi_state(w.since)))
        change = w.in_toggle.pop(self._label, None)
        if change is not None:
            change(w)
        fault = w.faults.pop(self._label, None)
        if fault == "before_toggle":
            raise RuntimeError("UIA Toggle failed before toggling")
        if self._label in w.unreadable_after:
            w.unreadable.add(self._label)
        if self._label not in w.stuck:
            w.checked[self._label] = not w.checked[self._label]
        if fault == "after_toggle":
            raise RuntimeError("UIA Toggle toggled and its reply was lost")


class _TgBox(_FakeControl):
    """A CheckBoxControl backed by ``_TgPattern``. Its bounds read by
    UiaMixin._coord_click - the fallback's first statement - records the
    request scope where the fallback begins."""

    def __init__(self, w: SimpleNamespace, label: str) -> None:
        automation_id, (left, top, right, bottom) = _TG_BOXES[label]
        super().__init__(name=label, automation_id=automation_id, control_type="CheckBoxControl",
                         class_name="CheckBox", rect=_FakeRect(left, top, right, bottom))
        self._w = w
        self._pattern = _TgPattern(w, label)

    def GetTogglePattern(self) -> Optional[Any]:
        return self._pattern

    @property
    def BoundingRectangle(self) -> _FakeRect:
        if _tg_called_from(UiaMixin._coord_click.__code__):
            self._w.fallbacks.append(SimpleNamespace(label=self.Name, ingress=_mi_state(self._w.since)))
        return self._rect


def _tg_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The seams: Flag and Second unchecked; pyautogui, whose click toggles the
    box under the point (unless the box is ``stuck``) and whose every other
    call is stray input; an authority clock offset by ``w.clock`` seconds; and
    an observer on every admission a sink asks for - its kind, detail and
    answer. The backend's read-back window is closed (zero) unless a case
    widens it, so a state that has not moved is read once more after the call
    and left."""
    w = SimpleNamespace(backend=None, session=None, executor=None, checked={_TG_FLAG: False, _TG_SECOND: False},
                        during={}, in_toggle={}, faults={}, toggles=[], fallbacks=[], clicks=[], stray=[],
                        stuck=set(), unreadable=set(), unreadable_after=set(),
                        admissions=[], raised=[], since=0, generation=1, provider_generation=1, clock=0.0,
                        trace=tmp_path / "trace.jsonl", journal=tmp_path / "runjournal.jsonl")
    # raising=False: a tree without the read-back window must still run this file.
    monkeypatch.setattr(uia_module, "_CLICK_READBACK_S", 0.0, raising=False)

    def click(*, x: int, y: int, **options: Any) -> None:
        label = next((name for name, (_, (left, top, right, bottom)) in _TG_BOXES.items()
                      if left <= x <= right and top <= y <= bottom), None)
        w.clicks.append(SimpleNamespace(point=(x, y), label=label, ingress=_mi_state(w.since)))
        if label is not None and label not in w.stuck:
            w.checked[label] = not w.checked[label]

    def stray(name: str) -> Any:
        return lambda *args, **kwargs: w.stray.append(name)

    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(
        click=click, moveTo=stray("moveTo"), dragTo=stray("dragTo"), hotkey=stray("hotkey"),
        typewrite=stray("typewrite"), press=stray("press"), scroll=stray("scroll")))
    now = authority.time.time
    monkeypatch.setattr(authority, "time", SimpleNamespace(time=lambda: now() + w.clock))
    require = authority.require_effect

    def observed(kind: str, **kwargs: Any) -> Any:
        if not kwargs.get("record", True):
            return require(kind, **kwargs)
        row = [kind, kwargs.get("detail", ""), _MI_ADMITTED]
        w.admissions.append(row)
        try:
            return require(kind, **kwargs)
        except AuthorityRefusedError as refused:
            row[2] = refused.code
            raise
        except InputError:
            row[2] = _MI_RESTRICTED
            raise

    monkeypatch.setattr(authority, "require_effect", observed)
    return w


def _tg_attach(w: SimpleNamespace, backend: WinBackend) -> WinBackend:
    """Attach the Settings window (Flag, Second) and keep what toggle raised to its caller."""
    backend._window = _FakeControl(name="Settings", control_type="WindowControl", class_name="Window",
                                   children=[_TgBox(w, _TG_FLAG), _TgBox(w, _TG_SECOND)], hwnd=11)
    backend.window_generation = 1
    toggle = backend.toggle

    def keeping_what_it_raised(*args: Any, **kwargs: Any) -> Any:
        try:
            return toggle(*args, **kwargs)
        except BaseException as exc:
            w.raised.append(exc)
            raise

    setattr(backend, "toggle", keeping_what_it_raised)
    w.backend = backend
    return backend


@pytest.fixture
def toggle_route(tmp_path, monkeypatch):
    """A ``toggle`` route: the executor over a real WinBackend attached to the
    Settings window, whose coordinate validator admits the fresh bbox centre -
    so a fallback reaches its own pointer guard."""
    w = _tg_world(tmp_path, monkeypatch)
    _admit_coordinates(_tg_attach(w, _MiBackend()))
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _tg_act(w: SimpleNamespace, action: Dict[str, Any] = _TG_ON, *, owner: Any = None) -> SimpleNamespace:
    """One ``toggle`` action, validated and run by the executor as the session
    hands it over, inside the current request scope: its verdict (the trace
    entry), what toggle raised, the admissions, Toggle calls, fallback
    ingresses and clicks it caused, and the scope's slice after it."""
    step = validate_script({"actions": [dict(action)]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.raised = len(scope), []
    asked, toggled, fell, clicked = len(w.admissions), len(w.toggles), len(w.fallbacks), len(w.clicks)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(step, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[0] if w.raised else None,
                           admissions=[tuple(row) for row in w.admissions[asked:]], toggles=w.toggles[toggled:],
                           fallbacks=w.fallbacks[fell:], clicks=w.clicks[clicked:], after=_mi_state(w.since))


def _tg_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {fn.__code__: fn.__qualname__ for fn in (Executor._run_one, Executor._act_toggle, UiaMixin.toggle,
                                                      UiaMixin._coord_click, WinBackend.click_at)}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


def _tg_grant(w: SimpleNamespace, request: Optional[Dict[str, Any]] = None, **grant: Any) -> Any:
    """``_mi_grant`` for a toggle act: the act grant checking Flag unless a request is named."""
    return _mi_grant(w, request=request if request is not None else {"action": dict(_TG_ON)}, **grant)


#: refusal -> (grant, what happens during Flag's state read, the code its guard - and then the fallback's pointer
#: guard - answers). The deadline passing there is the shipped act route under a controlled clock; the re-attach,
#: the provider replacement and the retirement are staged there; a missing grant, a hover grant (listing neither
#: uia.invoke nor pointer.button), an exact and an ordered grant are constructed contexts reaching the same guards.
_TG_REFUSALS: Dict[str, tuple[Dict[str, Any], Any, str]] = {
    "deadline_passed": ({}, lambda w: setattr(w, "clock", _MI_LATE), authority.AUTHORITY_EXPIRED),
    "host_reattached": ({}, _mi_reattach, authority.AUTHORITY_DISPLACED),
    "provider_replaced": ({"provider_bound": True},
                          lambda w: setattr(w, "provider_generation", w.provider_generation + 1),
                          authority.AUTHORITY_STALE),
    "operation_retired": ({}, _mi_retire, authority.AUTHORITY_CONSUMED),
    "no_operation_grant": ({"operation": None}, None, authority.AUTHORITY_MISSING),
    "hover_grant": ({"request": {"action": {"type": "hover", "coords": [20, 30]}}}, None,
                    authority.AUTHORITY_EFFECT_UNLISTED),
    "forged_exact_grant": ({"mode": authority.OperationMode.EXACT}, None, authority.ROUTE_UNQUALIFIED),
    "ordered_grant": ({"sequence_policy": authority.SEQUENCE_ORDERED}, None, authority.AUTHORITY_SEQUENCE_VIOLATION),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("refusal", sorted(_TG_REFUSALS))
def test_toggle_refused_with_its_fallback_is_never_dispatched(toggle_route, refusal, owner):
    """Flag is resolved and its state read, and then the guard refuses
    ``uia.invoke`` before Toggle is entered; the swallowed refusal hands over
    to the shipped coordinate fallback, whose own pointer guard refuses for
    the same reason before the click. Under either ambient owner nothing of
    the Toggle exists where the fallback begins - no mark, leg or effect row -
    and the request holds nothing at all, so every consumer reads the clean
    refusal it is, and the fallback's refusal reaches the caller unchanged.
    Clean is not a licence to replay: the envelope demands fresh admission
    and the spent grant refuses re-entry."""
    w = toggle_route
    grant, change, code = _TG_REFUSALS[refusal]
    with _tg_grant(w, **grant) as context:
        with _request() as scope:
            if change is not None:
                w.during[_TG_FLAG] = change
            run = _tg_act(w, owner=owner)
            evidence = scope.evidence()
        published = _publish(w, run, context, scope)
    # Neither Toggle nor the click was entered, and no other input either.
    assert (w.toggles, w.clicks, w.stray, w.checked[_TG_FLAG]) == ([], [], [], False)
    assert run.admissions == [(authority.UIA_INVOKE, _TG_ROW, code), (authority.POINTER_BUTTON, _TG_CLICK_ROW, code)]
    error = run.error
    assert type(error) is AuthorityRefusedError and (error.code, error.outcome) == (code, "not_applied")
    assert _tg_route(error) == _TG_ROUTE
    # Where the fallback begins: nothing of the refused Toggle, under either owner.
    (fell,) = run.fallbacks
    assert (fell.label, fell.ingress.marks, fell.ingress.legs, fell.ingress.ledger) == (_TG_FLAG, _MI_NOTHING, [], [])
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_MI_NOTHING, [], [], False)
    assert run.after.unresolved is False
    assert (evidence.primary, evidence.auxiliary) == (NO, NO) and retry_safety(evidence) == (True, [])
    # Every consumer reads it as never dispatched.
    assert (run.entry["status"], run.entry["outcome"], run.entry["refusal"]["code"]) == ("error", "not_applied", code)
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "not_applied", False, "not_applied")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(published) is True
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    if context is not None:
        authorization = published["authorization"]
        assert (authorization["effects"], authorization["applied_prefix"], authorization["uncertainty"]) == (
            [], [], None)
        assert authorization["retry_safe"] is True and authorization["requested_mutation_applied"] is False
        # Retry-safe evidence is not this admission again: it is spent.
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_toggle_refused_with_its_fallback_refused_by_the_coordinate_preflight_is_never_dispatched(
        toggle_route, owner):
    """The display cannot be read, so after the deadline passes during Flag's
    state read and the Toggle guard refuses, the fallback's click is refused
    by the shipped coordinate preflight before its own admission is even
    asked: one admission, no input, and nothing of the refused Toggle
    anywhere - a clean ``not_applied`` carrying the preflight's refusal."""
    w = toggle_route
    w.backend.set_coordinate_authority_validator(None)
    w.backend._capture_broker = _unreadable_display()
    with _tg_grant(w) as context:
        with _request() as scope:
            w.during[_TG_FLAG] = lambda w: setattr(w, "clock", _MI_LATE)
            run = _tg_act(w, owner=owner)
        published = _publish(w, run, context, scope)
    assert (w.toggles, w.clicks, w.stray) == ([], [], [])
    assert run.admissions == [(authority.UIA_INVOKE, _TG_ROW, authority.AUTHORITY_EXPIRED)]
    error = run.error
    assert type(error) is CoordinateAuthorityError and error.code == "coordinate_authority_unresolved"
    (fell,) = run.fallbacks
    assert (fell.ingress.marks, fell.ingress.legs, fell.ingress.ledger) == (_MI_NOTHING, [], [])
    assert (run.after.marks, run.after.legs, run.after.ledger) == (_MI_NOTHING, [], [])
    assert run.entry["input"]["dispatched"] is False
    assert run.entry["input"]["detail"].startswith("coordinate_authority_unresolved:")
    assert run.entry["outcome"] == "not_applied"
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "not_applied", False, "not_applied")
    assert published["execution"]["retry_safe"] is True and _never_dispatched(published) is True
    assert published["authorization"]["uncertainty"] is None


def _tg_withdraw_uia_invoke(context: Any) -> None:
    """The toggle grant without uia.invoke - narrowed here; no shipped admission
    produces it - so the Toggle is refused and its fallback admitted."""
    grant = context.grant
    context.grant = dataclasses.replace(grant, allowed_effects=tuple(
        e for e in grant.allowed_effects if e.kind != authority.UIA_INVOKE))


#: grant -> (request, narrowing). A focus grant lists the pointer button and no uia.invoke.
_TG_FALLBACK_GRANTS: Dict[str, tuple[Optional[Dict[str, Any]], Any]] = {
    "focus_grant": ({"action": {"type": "focus", "automation_id": "flag"}}, None),
    "toggle_grant_without_uia_invoke": (None, _tg_withdraw_uia_invoke),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("grant", sorted(_TG_FALLBACK_GRANTS))
def test_toggle_refused_then_its_admitted_fallback_clicks_once_with_only_its_own_evidence(toggle_route, grant, owner):
    """The grant admits the pointer button but not uia.invoke: the Toggle
    guard refuses, and the shipped fallback - admitted on its own - clicks
    Flag's centre once and checks it. Where the fallback begins the refused
    Toggle has left nothing; what the request then holds is the click's own
    leg, mark and applied effect, under the caller's ownership, and the act
    returns the fallback's verified result - not the swallowed refusal."""
    w = toggle_route
    request, narrow = _TG_FALLBACK_GRANTS[grant]
    with _tg_grant(w, request) as context:
        if narrow is not None:
            narrow(context)
        with _request():
            run = _tg_act(w, owner=owner)
        assert context.execution is not None
        effects = [(e.detail, e.kind, e.role, e.outcome) for e in context.execution.effects]
    assert run.admissions == [(authority.UIA_INVOKE, _TG_ROW, authority.AUTHORITY_EFFECT_UNLISTED),
                              (authority.POINTER_BUTTON, _TG_CLICK_ROW, _MI_ADMITTED)]
    assert w.toggles == [] and w.stray == [] and [(c.point, c.label) for c in run.clicks] == [(_TG_CENTRE, _TG_FLAG)]
    (fell,) = run.fallbacks
    assert (fell.ingress.marks, fell.ingress.legs, fell.ingress.ledger) == (_MI_NOTHING, [], [])
    (clicked,) = run.clicks
    assert (clicked.ingress.legs, clicked.ingress.marks) == ([(_TG_CLICK, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert (run.after.legs, run.after.marks) == ([(_TG_CLICK, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert effects == [(_TG_CLICK_ROW, authority.POINTER_BUTTON, authority.PRIMARY, authority.APPLIED)]
    assert run.ok and run.error is None and w.checked[_TG_FLAG] is True
    assert (run.entry["outcome"], run.entry["method"]) == ("applied", "coordinate")
    assert (run.entry["detail"]["checked"], run.entry["detail"]["verified"]) == (True, True)


#: how an entered Toggle fails -> Flag's state after the act
_TG_ENTERED: Dict[str, tuple[str, bool]] = {
    "failed_before_toggling": ("before_toggle", False),
    "lost_its_reply": ("after_toggle", True),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_TG_ENTERED))
def test_toggle_entered_then_failed_ends_the_toggle_and_reaches_no_fallback(toggle_route, case, owner):
    """Past the admission Toggle is entered, whatever it then answers: failing
    before it toggles or toggling and losing its reply, it may have run, so its
    error reaches the caller with its leg, its one mark and its may-have-applied
    row standing and the operation latched - and Flag's coordinate fallback,
    admissible under this grant and validator, is never asked: one Toggle, no
    pointer admission, no click. The act is ``unknown``, terminal, never
    retry-safe. (Earlier the error was swallowed and Flag's centre was
    clicked over a Toggle that may already have landed: a reply lost after
    the box was checked unchecked it again, and the act was published
    ``applied``.)"""
    w = toggle_route
    fault, checked = _TG_ENTERED[case]
    w.faults[_TG_FLAG] = fault
    with _tg_grant(w) as context:
        with _request() as scope:
            run = _tg_act(w, owner=owner)
        published = _publish(w, run, context, scope)
    toggled = (_TG_TOGGLE, YES, owner)
    (entered,) = run.toggles
    assert (entered.label, w.checked[_TG_FLAG], w.stray) == (_TG_FLAG, checked, [])
    assert (entered.ingress.legs, entered.ingress.marks) == ([toggled], {**_MI_NOTHING, owner: (1, 0)})
    assert (run.fallbacks, run.clicks) == ([], [])
    assert run.admissions == [(authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED)]
    assert type(run.error) is RuntimeError and str(run.error).startswith("UIA Toggle")
    assert (run.after.legs, run.after.marks) == ([toggled], {**_MI_NOTHING, owner: (1, 0)})
    assert run.after.ledger == [
        (_TG_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, "RuntimeError after invocation")]
    assert run.after.latched is True
    assert not run.ok and run.entry["status"] == "error"
    assert run.entry["outcome"] == ("unknown" if owner == PRIMARY else "not_applied")
    authorization, execution = published["authorization"], published["execution"]
    assert authorization["uncertainty"] == {"cause": "RuntimeError after invocation", "effects": [1]}
    assert authorization["requested_mutation_applied"] is None
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "unknown", True, "unknown")
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("action", ["check", "flip"])
def test_toggle_admitted_is_marked_before_toggle_is_entered(toggle_route, action, owner):
    """Admitted, the Toggle is dispatched from its crossing on: when Toggle is
    entered the scope holds its admitted YES leg first and its ambient mark
    after it, one of each and the caller's, and its effect row stands in the
    role the grant lists - PRIMARY under either owner - not yet acknowledged.
    Toggle runs once, nothing falls back, and the act returns the verified
    result with its row acknowledged by the state read back."""
    w = toggle_route
    with _tg_grant(w):
        with _request():
            run = _tg_act(w, _TG_ON if action == "check" else _TG_FLIP, owner=owner)
    assert run.ok and run.error is None and (run.entry["outcome"], run.entry["method"]) == ("applied", "toggle_pattern")
    detail = run.entry["detail"]
    assert (detail["before"], detail["checked"], detail["verified"]) == (False, True, True)
    assert run.admissions == [(authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED)]
    (entered,) = run.toggles
    assert entered.label == _TG_FLAG and entered.ingress.order == ["leg", "mark"]
    assert entered.ingress.legs == [(_TG_TOGGLE, YES, owner)]
    assert entered.ingress.marks == {**_MI_NOTHING, owner: (1, 0)}
    ((row, role, acknowledged, _),) = entered.ingress.ledger
    assert (row, role) == (_TG_ROW, authority.PRIMARY) and acknowledged != authority.APPLIED
    assert (run.after.legs, run.after.marks) == (entered.ingress.legs, entered.ingress.marks)
    assert run.after.ledger == [(_TG_CHANGED, authority.PRIMARY, authority.APPLIED, None)]
    assert run.after.latched is False
    assert (run.fallbacks, run.clicks, w.stray, w.checked[_TG_FLAG]) == ([], [], [], True)


#: case -> (the action, Flag's state before it - already the one requested)
_TG_NOOPS: Dict[str, tuple[Dict[str, Any], bool]] = {
    "already_checked": (_TG_ON, True),
    "already_unchecked": (_TG_OFF, False),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_TG_NOOPS))
def test_toggle_already_in_the_requested_state_is_not_dispatched(toggle_route, case, owner):
    """Flag already holds the requested state: toggle keeps its no-op - nothing
    is admitted, marked, invoked or clicked - and the act is the verified
    no-op it always was."""
    w = toggle_route
    action, state = _TG_NOOPS[case]
    w.checked[_TG_FLAG] = state
    with _tg_grant(w, {"action": dict(action)}) as context:
        with _request() as scope:
            run = _tg_act(w, action, owner=owner)
        published = _publish(w, run, context, scope)
    assert run.ok and (run.entry["outcome"], run.entry["method"]) == ("applied", "noop:already_set")
    detail = run.entry["detail"]
    assert (detail["before"], detail["checked"], detail["verified"]) == (state, state, True)
    assert (run.admissions, run.toggles, run.fallbacks, run.clicks, w.stray) == ([], [], [], [], [])
    assert w.checked[_TG_FLAG] is state
    assert (run.after.marks, run.after.legs, run.after.ledger) == (_MI_NOTHING, [], [])
    assert published["dispatched"] is False and published["authorization"]["effects"] == []


def _tg_activation(fault: Optional[str] = None) -> None:
    """Preparation the operation really performed before the toggle - the toggle
    grant lists the activation as preparation: one auxiliary window activation
    through the shared guarded leg, applied on return, or left may_have_applied
    (the operation latched) by a raise."""
    with auxiliary_scope(), win_helpers._guarded_leg("win32.SetForegroundWindow", detail="prepare the toggle"):
        if fault is not None:
            raise RuntimeError(fault)


def _tg_lost_activation(w: SimpleNamespace) -> None:
    with pytest.raises(RuntimeError):
        _tg_activation("activation reply lost")


def _tg_click(w: SimpleNamespace) -> None:
    """An earlier click the operation sent - the toggle grant lists the pointer button as primary."""
    with win_helpers._guarded_leg(_TG_CLICK, detail="earlier click"):
        pass


def _tg_spend_budget(w: SimpleNamespace) -> None:
    """Earlier admitted clicks of the same operation spend its whole effect budget."""
    context = authority.current_context()
    assert context is not None
    for _ in range(context.grant.max_effects):
        _tg_click(w)


def _tg_earlier_toggle(w: SimpleNamespace) -> None:
    """An earlier toggle act of the same operation (Second), admitted and entered."""
    run = _tg_act(w, _TG_SECOND_ON)
    assert run.ok and [t.label for t in run.toggles] == [_TG_SECOND]


#: earlier activity -> (how, what happens during Flag's state read, the code both guards answer, the earlier rows
#: (role, outcome), whether the operation is latched, request primary / auxiliary, retry blockers, the receipt's
#: uncertainty cause)
_TG_EARLIER: Dict[str, tuple[Any, Any, str, list[tuple[str, str]], bool, tuple[Any, Any], list[str], str]] = {
    "activation_applied": (lambda w: _tg_activation(), _mi_reattach, authority.AUTHORITY_DISPLACED,
                           [(authority.PREPARATION, authority.APPLIED)], False, (NO, YES), _MI_REVALIDATE,
                           "refused_after_effect"),
    "click_applied": (_tg_click, _mi_reattach, authority.AUTHORITY_DISPLACED,
                      [(authority.PRIMARY, authority.APPLIED)], False, (YES, NO), _MI_UNMEASURED,
                      "refused_after_effect"),
    "toggle_entered": (_tg_earlier_toggle, _mi_reattach, authority.AUTHORITY_DISPLACED,
                       [(authority.PRIMARY, authority.APPLIED)], False, (YES, NO), _MI_UNMEASURED,
                       "refused_after_effect"),
    "activation_lost_its_reply": (_tg_lost_activation, None, _MI_RESTRICTED,
                                  [(authority.PREPARATION, authority.MAY_HAVE_APPLIED)], True, (NO, YES),
                                  _MI_REVALIDATE, "RuntimeError after invocation"),
    "effect_budget_spent": (_tg_spend_budget, None, authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED,
                            [(authority.PRIMARY, authority.APPLIED)] * authority.BEST_EFFORT_MAX_EFFECTS, False,
                            (YES, NO), _MI_UNMEASURED, "refused_after_effect"),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("earlier", sorted(_TG_EARLIER))
def test_toggle_refusal_after_earlier_activity_keeps_that_activity(toggle_route, earlier, owner):
    """A toggle refused - and its fallback with it - after the operation
    already acted is a clean miss for its own slice only: no mark, leg or row
    of its own. What came before - an applied activation or click, an earlier
    Toggle entered, an activation that lost its reply and latched the
    operation, or clicks that spent its whole effect budget - keeps its
    marks, legs, rows, latch and retry blockers exactly: the request stays
    uncertain, never clean, never retry-safe."""
    w = toggle_route
    prepare, change, code, rows, latched, (primary, auxiliary), blockers, cause = _TG_EARLIER[earlier]
    with _tg_grant(w) as context:
        with _request() as scope:
            prepare(w)
            before, entered = _mi_state(0), len(w.toggles)
            if change is not None:
                w.during[_TG_FLAG] = change
            run = _tg_act(w, owner=owner)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    # This toggle and its fallback: refused, never entered, nothing of their own.
    assert len(w.toggles) == entered and run.toggles == [] and run.clicks == []
    assert run.admissions == [(authority.UIA_INVOKE, _TG_ROW, code), (authority.POINTER_BUTTON, _TG_CLICK_ROW, code)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_MI_NOTHING, [], False)
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.entry["outcome"] == ("unknown" if latched else "not_applied")
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, latched)
    assert [(row[1], row[2]) for row in whole.ledger] == rows
    assert (whole.evidence.primary, whole.evidence.auxiliary) == (primary, auxiliary)
    assert retry_safety(whole.evidence) == (False, blockers)
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert published["execution"]["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"] == {"cause": cause, "effects": list(range(1, len(rows) + 1))}
    assert authorization["retry_safe"] is False


# ── toggle through a whole session and the MCP transport ─────────────────────


def _tg_session(w: SimpleNamespace, tmp_path: Any, monkeypatch: Any) -> DesktopSession:
    """A session over a real WinBackend attached to the Settings window. The
    session's own coordinate preflight decides any fallback click; its
    topology is never refreshed here, so it refuses
    (``coordinate_authority_unresolved``) before any input."""
    w.session = DesktopSession(_tg_attach(w, _MiBackend()), tmp_path / "session", settle=0, annotate=False)
    monkeypatch.setattr(w.session, "_update_topology_guard", lambda *, force=False: False)
    return w.session


def _tg_act_command(action: Dict[str, Any]) -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False, "action": dict(action)}


@pytest.mark.parametrize("case", sorted(_MI_SESSION_REFUSALS))
def test_toggle_refused_through_a_session_act_leaves_the_next_acts_unblocked(tmp_path, monkeypatch, case):
    """The whole shipped route: ``act`` admits the toggle, the act deadline
    passes (or the host re-attaches) during Flag's state read, the Toggle
    guard refuses and the fallback's click is refused by the session's own
    coordinate preflight. The response, its published execution facts, the
    receipt, the journal and the agent surface read a refusal that touched
    nothing; the identical act and a different one are each admitted afresh,
    under grants of their own, and each toggles its box once."""
    w = _tg_world(tmp_path, monkeypatch)
    change, code = _MI_SESSION_REFUSALS[case]
    session = _tg_session(w, tmp_path, monkeypatch)
    w.during[_TG_FLAG] = change
    try:
        refused = session.process(_tg_act_command(_TG_ON))
        refusal = (list(w.toggles), list(w.clicks), [tuple(row) for row in w.admissions], list(w.fallbacks))
        identical = session.process(_tg_act_command(_TG_ON))
        different = session.process(_tg_act_command(_TG_SECOND_ON))
    finally:
        session.close()
    toggles, clicks, admissions, fallbacks = refusal
    assert (toggles, clicks, admissions) == ([], [], [(authority.UIA_INVOKE, _TG_ROW, code)])
    (fell,) = fallbacks
    assert (fell.ingress.marks, fell.ingress.legs, fell.ingress.ledger) == (_MI_NOTHING, [], [])
    receipt, execution = refused["authorization"], refused["execution"]
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(refused) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(refused))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    # The identical and a different act: new admissions, one Toggle each.
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _TG_ROW, code),
                                                    (authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED),
                                                    (authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED)]
    assert len({r["authorization"]["grant_id"] for r in (refused, identical, different)}) == 3
    assert [t.label for t in w.toggles] == [_TG_FLAG, _TG_SECOND] and w.clicks == []
    assert w.checked == {_TG_FLAG: True, _TG_SECOND: True}
    assert (identical["outcome"], different["outcome"]) == ("applied", "applied")
    assert _mi_journal(tmp_path) == ["not_applied", "applied", "applied"]


def _tg_mcp_acts(w: SimpleNamespace, tmp_path: Any, monkeypatch: Any, surface: str,
                 actions: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
    """``act`` toggle once per action, then ``close``, over the in-process MCP
    loop on ``surface``; the act replies."""
    session = _tg_session(w, tmp_path, monkeypatch)
    server = McpSessionServer(session, tool_surface=surface)
    calls = [("act", {"mode": "best_effort", "action": dict(action)}) for action in actions]
    try:
        frames = _mi_mcp(server, calls + [("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == list(range(len(actions) + 2))
    return [json.loads(frames[index]["result"]["content"][0]["text"]) for index in range(1, len(actions) + 1)]


@pytest.mark.parametrize("case", sorted(_MI_SESSION_REFUSALS))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_toggle_refused_over_the_mcp_transport_admits_the_identical_and_a_different_retry(
        tmp_path, monkeypatch, surface, case):
    """The in-process MCP JSON-RPC loop - ``McpSessionServer.serve`` over line
    streams, no subprocess or stdio pipe - on a WinBackend session: the
    Toggle guard refuses the first act and the session's preflight refuses
    its fallback. The reply publishes an act that was never dispatched, so
    neither surface's replay guard keeps an unsafe mutation: the identical
    act and a different one are each admitted afresh, under grants of their
    own, and each toggles its box once."""
    w = _tg_world(tmp_path, monkeypatch)
    change, code = _MI_SESSION_REFUSALS[case]
    w.during[_TG_FLAG] = change
    refused, identical, different = _tg_mcp_acts(w, tmp_path, monkeypatch, surface,
                                                 [_TG_ON, _TG_ON, _TG_SECOND_ON])
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert_published_never_dispatched(refused, surface)
    for later in (identical, different):
        assert "replay" not in later
        assert (later["outcome"], later["dispatched"]) == ("applied", True)
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _TG_ROW, code),
                                                    (authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED),
                                                    (authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED)]
    assert [t.label for t in w.toggles] == [_TG_FLAG, _TG_SECOND] and w.clicks == []
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (refused, identical, different)}) == 3


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_toggle_refused_after_an_applied_act_over_the_mcp_transport_admits_the_identical_retry(
        tmp_path, monkeypatch, surface):
    """Genuine history first: Second is toggled and applied in the same MCP
    session, then Flag's act is refused (the host re-attaches during its state
    read, and its fallback is refused by the preflight), then the identical
    act is sent again. The applied act stays applied; the refused one
    publishes a clean, never-dispatched miss of its own, so neither surface
    keeps it as an unsafe mutation: the identical act is admitted afresh and
    toggles Flag once."""
    w = _tg_world(tmp_path, monkeypatch)
    w.during[_TG_FLAG] = _mi_session_reattach
    applied, refused, identical = _tg_mcp_acts(w, tmp_path, monkeypatch, surface, [_TG_SECOND_ON, _TG_ON, _TG_ON])
    assert (applied["outcome"], applied["dispatched"]) == ("applied", True)
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False) and "replay" not in refused
    assert_published_never_dispatched(refused, surface)
    assert "replay" not in identical and (identical["outcome"], identical["dispatched"]) == ("applied", True)
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED),
                                                    (authority.UIA_INVOKE, _TG_ROW, authority.AUTHORITY_DISPLACED),
                                                    (authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED)]
    assert [t.label for t in w.toggles] == [_TG_SECOND, _TG_FLAG] and w.clicks == []
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (applied, refused, identical)}) == 3


#: how Toggle fails on the first act -> Flag's state after it
_TG_MCP_ENTERED = {"failed_before_toggling": ("before_toggle", False), "lost_its_reply": ("after_toggle", True)}


@pytest.mark.parametrize("case", sorted(_TG_MCP_ENTERED))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_toggle_entered_then_failed_over_the_mcp_transport_still_forbids_replay(tmp_path, monkeypatch, surface, case):
    """Genuine dispatch keeps its uncertainty: Toggle admitted and entered,
    failing before it toggled or toggling and losing its reply, then its
    fallback refused by the preflight, leaves the act ``unknown``; both
    surfaces still answer the identical act as a duplicate and a different
    one as following unknown input - neither is admitted, and nothing more
    reaches the boxes."""
    w = _tg_world(tmp_path, monkeypatch)
    fault, checked = _TG_MCP_ENTERED[case]
    w.faults[_TG_FLAG] = fault
    first, identical, different = _tg_mcp_acts(w, tmp_path, monkeypatch, surface, [_TG_ON, _TG_ON, _TG_SECOND_ON])
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED)]
    assert [t.label for t in w.toggles] == [_TG_FLAG] and w.clicks == []
    assert w.checked == {_TG_FLAG: checked, _TG_SECOND: False}
    assert (first["outcome"], first["dispatched"], first["execution"]["retry_safe"]) == ("unknown", True, False)
    assert _never_dispatched(first) is False
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)


# ── toggle: applied only on the state transition read back ───────
#
# ``act toggle`` WITHOUT
# ``checked`` on a checkbox that takes the call and keeps its state (WinForms ``AutoCheck=false``) published
# ``applied`` / ``verified: true`` / ``requested_mutation_applied: true``: Executor._act_toggle stopped at the
# first state it could read and compared it with nothing. Three more consequences of the same structure:
# a verified toggle's receipt contradicted its
# own row (``applied`` beside ``may_have_applied`` / ``unknown_completion``); a Toggle that raised after it was
# entered was swallowed and the box's centre was clicked over it (a reply lost after the box was checked
# unchecked it again - and the act was published ``applied``); and a toggle that named its state, went through
# the coordinate click and read the opposite state was an error published ``applied``.
#
# UiaMixin.toggle now reads ToggleState back after an entered Toggle: a state that moved - and reads the named
# state when one was named - is the interpreted reply (row applied, ``confirmed`` in the result); anything else
# leaves the row may-have-applied and the act a typed ``unknown``; an entered Toggle ends the method. The
# executor verifies a toggle that named no state against the opposite of the state read before the call, and
# every verification failure is a typed ``unknown``.

_TG_UNCHECK: Dict[str, Any] = {"type": "toggle", "automation_id": "flag", "checked": False}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("state", [False, True], ids=["off", "on"])
def test_toggle_naming_no_state_on_a_box_that_keeps_its_state_is_unknown_never_applied(toggle_route, state, owner):
    """Flag takes the Toggle and keeps its state: Toggle
    is admitted, entered once and returns, and the state read back has not
    moved. The act is the typed unknown - not the applied, ``verified`` toggle
    published earlier, and not a clean miss: the refusal says the requested state
    change did not happen and that nothing else the toggle did is known. Its
    row stays may-have-applied, the operation is latched, nothing falls back
    or clicks, the receipt leaves the requested mutation unresolved, and the
    journal reads it unknown."""
    w = toggle_route
    w.checked[_TG_FLAG] = state
    w.stuck.add(_TG_FLAG)
    with _tg_grant(w, {"action": dict(_TG_FLIP)}) as context:
        with _request() as scope:
            run = _tg_act(w, _TG_FLIP, owner=owner)
        published = _publish(w, run, context, scope)
    assert ([t.label for t in run.toggles], run.fallbacks, run.clicks, w.stray) == ([_TG_FLAG], [], [], [])
    assert w.checked[_TG_FLAG] is state
    assert run.admissions == [(authority.UIA_INVOKE, _TG_ROW, _MI_ADMITTED)]
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert f"still reads {'on' if state else 'off'}" in str(run.error)
    assert "the requested state change did not happen" in str(run.error)
    assert "whether the toggle had any other effect is unknown" in str(run.error)
    assert not run.ok and (run.entry["status"], run.entry["outcome"], run.entry.get("method")) == (
        "error", "unknown", None)
    assert (run.after.legs, run.after.marks) == ([(_TG_TOGGLE, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert run.after.ledger == [(_TG_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert run.after.latched is True
    authorization = published["authorization"]
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert (authorization["requested_mutation_applied"], authorization["completion_source"]) == (
        None, "operation_verdict:unknown")
    assert authorization["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
    assert authorization["retry_safe"] is False and _never_dispatched(published) is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


#: case -> (the action, Flag's ToggleState before it, its state after it, the ``before`` and ``checked`` the act
#: reports). An indeterminate box (2) reads unchecked before and after its move to off: only the provider's own
#: state, read back by the backend, shows that move.
_TG_MOVES: Dict[str, tuple[Dict[str, Any], int, int, bool, bool]] = {
    "flip_off_to_on": (_TG_FLIP, 0, 1, False, True),
    "flip_on_to_off": (_TG_FLIP, 1, 0, True, False),
    "flip_indeterminate_to_off": (_TG_FLIP, 2, 0, False, False),
    "check": (_TG_ON, 0, 1, False, True),
    "uncheck": (_TG_UNCHECK, 1, 0, True, False),
}


@pytest.mark.parametrize("case", sorted(_TG_MOVES))
def test_toggle_whose_state_moves_is_applied_with_its_row_acknowledged(toggle_route, case):
    """An ordinary box: Toggle is entered once and returns, and the state read
    back shows the requested transition. That reading is the interpreted
    reply: the row is applied under the read-back detail, the act is the
    applied, verified toggle, and the receipt agrees with its own row - the
    requested mutation applied, the primary outcome applied, nothing
    uncertain, no latch. (Earlier the same act was ``applied`` beside a
    may-have-applied row and ``unknown_completion``.)"""
    w = toggle_route
    action, before, after, reported_before, reported_checked = _TG_MOVES[case]
    w.checked[_TG_FLAG] = before
    with _tg_grant(w, {"action": dict(action)}) as context:
        with _request() as scope:
            run = _tg_act(w, action)
        published = _publish(w, run, context, scope)
    assert ([t.label for t in run.toggles], run.fallbacks, run.clicks, w.stray) == ([_TG_FLAG], [], [], [])
    assert int(w.checked[_TG_FLAG]) == after
    assert run.ok and run.error is None and (run.entry["outcome"], run.entry["method"]) == ("applied", "toggle_pattern")
    detail = run.entry["detail"]
    assert (detail["before"], detail["checked"], detail["verified"], detail.get("confirmed")) == (
        reported_before, reported_checked, True, True)
    assert run.after.ledger == [(_TG_CHANGED, authority.PRIMARY, authority.APPLIED, None)]
    assert run.after.latched is False
    authorization = published["authorization"]
    assert (authorization["requested_mutation_applied"], authorization["completion_source"],
            authorization["primary_outcome"], authorization["uncertainty"]) == (
        True, "operation_verdict", authority.APPLIED, None)
    assert published["outcome"] == "applied"


#: case -> (the action, Flag's ToggleState before it, whether Flag keeps its state, the state after it, what the
#: refusal says was read)
_TG_UNREACHED: Dict[str, tuple[Dict[str, Any], int, bool, int, str]] = {
    "check_a_box_that_stays_off": (_TG_ON, 0, True, 0, "still reads off"),
    "uncheck_a_box_that_stays_on": (_TG_UNCHECK, 1, True, 1, "still reads on"),
    "check_an_indeterminate_box_that_goes_off": (_TG_ON, 2, False, 0, "reads off 0 s after it returned, not the requested on"),
}


@pytest.mark.parametrize("case", sorted(_TG_UNREACHED))
def test_toggle_to_a_named_state_the_box_does_not_reach_is_unknown(toggle_route, case):
    """A toggle that names its state keeps its verdict: a box that does not
    reach the named state - it kept its state, or it moved elsewhere - is
    ``unknown``, never applied and never a clean miss, with its row
    may-have-applied, one Toggle and no fallback."""
    w = toggle_route
    action, before, stuck, after, seen = _TG_UNREACHED[case]
    w.checked[_TG_FLAG] = before
    if stuck:
        w.stuck.add(_TG_FLAG)
    with _tg_grant(w, {"action": dict(action)}) as context:
        with _request() as scope:
            run = _tg_act(w, action)
        published = _publish(w, run, context, scope)
    assert ([t.label for t in run.toggles], run.fallbacks, run.clicks, w.stray) == ([_TG_FLAG], [], [], [])
    assert int(w.checked[_TG_FLAG]) == after
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert seen in str(run.error)
    assert not run.ok and run.entry["outcome"] == "unknown"
    assert run.after.ledger == [(_TG_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert (published["outcome"], published["authorization"]["requested_mutation_applied"]) == ("unknown", None)


@pytest.mark.parametrize("action", ["flip", "check"])
def test_toggle_whose_state_cannot_be_read_back_is_unknown(toggle_route, action):
    """No reading, no confirmation: Toggle is entered and the box does change,
    but its ToggleState cannot be read afterwards. The act is unknown with
    its row may-have-applied, and nothing falls back or clicks."""
    w = toggle_route
    w.unreadable_after.add(_TG_FLAG)
    step = _TG_FLIP if action == "flip" else _TG_ON
    with _tg_grant(w, {"action": dict(step)}) as context:
        with _request() as scope:
            run = _tg_act(w, step)
        published = _publish(w, run, context, scope)
    assert ([t.label for t in run.toggles], run.fallbacks, run.clicks, w.stray) == ([_TG_FLAG], [], [], [])
    assert w.checked[_TG_FLAG] is True
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert "could not be read back after it" in str(run.error)
    assert not run.ok and run.entry["outcome"] == "unknown"
    assert run.after.ledger == [(_TG_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert published["authorization"]["requested_mutation_applied"] is None


@pytest.mark.parametrize("action", ["flip", "check"])
def test_toggle_whose_state_cannot_be_read_at_all_is_clicked_once_and_published_unknown(toggle_route, action):
    """On the Windows coordinate route, a box whose ToggleState cannot
    be read is never entered through its pattern: the coordinate click runs
    once and holds its own applied row - the click was sent - but with no
    state read before or after it, nothing establishes that the toggle did
    what was asked. The act is a typed ``unknown``, never the applied toggle
    with ``verified: false`` / ``checked: null`` (the receipt
    then claimed the requested mutation applied on the strength of the click
    alone)."""
    w = toggle_route
    w.unreadable.add(_TG_FLAG)
    step = _TG_FLIP if action == "flip" else _TG_ON
    with _tg_grant(w, {"action": dict(step)}) as context:
        with _request() as scope:
            run = _tg_act(w, step)
        published = _publish(w, run, context, scope)
    assert (run.toggles, [(c.point, c.label) for c in run.clicks], w.stray) == ([], [(_TG_CENTRE, _TG_FLAG)], [])
    assert not run.ok and (run.entry["status"], run.entry["outcome"]) == ("error", "unknown")
    assert "toggle verification failed" in run.entry["error"]
    assert ("could not be read before the toggle" if action == "flip"
            else "could not be read after the toggle") in run.entry["error"]
    assert run.after.ledger == [(_TG_CLICK_ROW, authority.PRIMARY, authority.APPLIED, None)]
    authorization = published["authorization"]
    assert (published["outcome"], authorization["requested_mutation_applied"]) == ("unknown", None)
    assert authorization["completion_source"] == "operation_verdict:unknown"


@pytest.mark.parametrize("stuck", [True, False], ids=["box_kept_its_state", "ordinary_box"])
@pytest.mark.parametrize("action", ["flip", "check"])
def test_toggle_through_its_coordinate_fallback_is_verified_against_the_state_read_before_it(
        toggle_route, action, stuck):
    """The grant lists the pointer button and no uia.invoke, so the Toggle
    admission is refused - never entered - and the coordinate click runs once.
    The fallback reports the state read before it, and the executor verifies
    against it: a box that moved is the applied, verified toggle; a box that
    kept its state is a typed ``unknown`` - although the click's own row is
    applied, the act is neither applied (what the predecessor published for
    both actions: ``verified`` without a comparison, or an error whose
    outcome was the click's) nor a clean miss."""
    w = toggle_route
    step = _TG_FLIP if action == "flip" else _TG_ON
    if stuck:
        w.stuck.add(_TG_FLAG)
    with _tg_grant(w, {"action": dict(step)}) as context:
        _tg_withdraw_uia_invoke(context)
        with _request() as scope:
            run = _tg_act(w, step)
        published = _publish(w, run, context, scope)
    assert run.admissions == [(authority.UIA_INVOKE, _TG_ROW, authority.AUTHORITY_EFFECT_UNLISTED),
                              (authority.POINTER_BUTTON, _TG_CLICK_ROW, _MI_ADMITTED)]
    assert (run.toggles, [(c.point, c.label) for c in run.clicks], w.stray) == ([], [(_TG_CENTRE, _TG_FLAG)], [])
    assert run.after.ledger == [(_TG_CLICK_ROW, authority.PRIMARY, authority.APPLIED, None)]
    if not stuck:
        assert w.checked[_TG_FLAG] is True
        assert run.ok and (run.entry["outcome"], run.entry["method"]) == ("applied", "coordinate")
        detail = run.entry["detail"]
        assert (detail["before"], detail["checked"], detail["verified"]) == (False, True, True)
        assert published["authorization"]["requested_mutation_applied"] is True
        return
    assert w.checked[_TG_FLAG] is False
    assert not run.ok and (run.entry["status"], run.entry["outcome"]) == ("error", "unknown")
    assert "toggle verification failed" in run.entry["error"]
    assert ("still reads False, as it read before the toggle" if action == "flip"
            else "expected True, got False") in run.entry["error"]
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    authorization = published["authorization"]
    assert (authorization["requested_mutation_applied"], authorization["completion_source"]) == (
        None, "operation_verdict:unknown")
    assert authorization["retry_safe"] is False and _never_dispatched(published) is False


def test_toggle_read_back_waits_out_a_provider_that_applies_late(toggle_route, monkeypatch):
    """A provider that moves its state only after Toggle returned is read back
    until it moves, inside the window: the act is applied, its row
    interpreted, Toggle entered once and nothing sent again while waiting."""
    w = toggle_route
    monkeypatch.setattr(uia_module, "_CLICK_READBACK_S", 5.0, raising=False)
    monkeypatch.setattr(uia_module, "_CLICK_READBACK_INTERVAL_S", 0.0, raising=False)
    w.stuck.add(_TG_FLAG)
    reads = {"left": 3}
    state = _TgPattern.ToggleState.fget
    assert state is not None

    def late(self: Any) -> int:
        if self._label == _TG_FLAG and w.toggles and _TG_FLAG in w.stuck:
            reads["left"] -= 1
            if reads["left"] <= 0:
                w.stuck.discard(_TG_FLAG)
                w.checked[_TG_FLAG] = True
        return state(self)

    monkeypatch.setattr(_TgPattern, "ToggleState", property(late))
    with _tg_grant(w, {"action": dict(_TG_FLIP)}):
        with _request():
            run = _tg_act(w, _TG_FLIP)
    assert run.ok and (run.entry["outcome"], run.entry["method"]) == ("applied", "toggle_pattern")
    assert [t.label for t in run.toggles] == [_TG_FLAG] and (run.fallbacks, run.clicks) == ([], [])
    assert run.after.ledger == [(_TG_CHANGED, authority.PRIMARY, authority.APPLIED, None)]


@pytest.mark.parametrize("stuck", [True, False], ids=["box_kept_its_state", "ordinary_box"])
def test_toggle_naming_no_state_through_a_session_act_publishes_applied_only_for_a_moved_state(
        tmp_path, monkeypatch, stuck):
    """The whole shipped route with a retry budget.
    Flag is toggled once and nothing else reaches the window. A
    Flag that kept its state is unknown in the reply, in its receipt (the
    requested mutation unresolved, operation_verdict:unknown, the uncertain
    row) and in the journal, and the retry loop only observes; a Flag that
    moved is applied, its receipt agreeing with its interpreted row."""
    w = _tg_world(tmp_path, monkeypatch)
    session = _tg_session(w, tmp_path, monkeypatch)
    if stuck:
        w.stuck.add(_TG_FLAG)
    try:
        reply = session.process({**_tg_act_command(_TG_FLIP), "retry": {"max": 2, "recover": True}})
    finally:
        session.close()
    assert [t.label for t in w.toggles] == [_TG_FLAG] and (w.fallbacks, w.clicks, w.stray) == ([], [], [])
    assert w.checked[_TG_FLAG] is (not stuck)
    receipt = reply["authorization"]
    if stuck:
        assert (reply["status"], reply["outcome"], reply["dispatched"]) == ("error", "unknown", True)
        assert [attempt.get("replay_suppressed") for attempt in reply["attempts"]] == [True] and reply["retries"] == 0
        assert (receipt["requested_mutation_applied"], receipt["completion_source"]) == (
            None, "operation_verdict:unknown")
        assert receipt["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
        assert [(e["detail"], e["outcome"]) for e in receipt["effects"]] == [(_TG_ROW, authority.MAY_HAVE_APPLIED)]
        assert _mi_journal(tmp_path) == ["unknown"]
    else:
        assert (reply["status"], reply["outcome"]) == ("ok", "applied")
        assert (receipt["requested_mutation_applied"], receipt["completion_source"], receipt["primary_outcome"]) == (
            True, "operation_verdict", authority.APPLIED)
        assert receipt["uncertainty"] is None
        assert [(e["detail"], e["outcome"]) for e in receipt["effects"]] == [(_TG_CHANGED, authority.APPLIED)]


# ── click: the InvokePattern Invoke is dispatched only once admitted ──────────
#
# UiaMixin.click resolves the control and walks its pattern cascade -
# SelectionItem, then Invoke, then Toggle, then the shipped coordinate fallback
# (``_coord_click`` -> ``click_at``) - each pattern arm inside a ``try`` whose
# ``except Exception`` hands any failure, a refused admission included, to the
# next tier. The Invoke arm admits the ``uia.InvokePattern.Invoke`` leg
# (``_dispatch_leg``) before its ambient mark, both before Invoke is entered. A
# refused Invoke admission leaves no mark, leg or effect row of its own: with
# the fallback refused as well the act is a clean ``not_applied``; admitted,
# the fallback clicks once and holds exactly its own evidence; and an Invoke
# genuinely entered keeps its leg, mark and may-have-applied row and, whatever
# it answers, ends the cascade: no later tier is asked for the same click. Each
# case runs a ``click`` action through the executor
# into a real WinBackend; only the UIA provider objects, pyautogui, the
# coordinate validator (or the session's own preflight over a topology never
# refreshed), host-observation reads and the authority clock stand in. A
# change "while Save's InvokePattern is handed over" happens inside the
# GetInvokePattern read made by UiaMixin.click's own frame - the last provider
# read before the Invoke admission; reads by any other frame never stage one.

_CI_SAVE, _CI_OPEN = "Save", "Open"
_CI_ITEM, _CI_MUTE, _CI_FLAG, _CI_LOGO = "Item", "Mute", "Flag", "Logo"
#: control -> (automation id, control type, bounds, the patterns its provider exposes). Save and Open expose
#: Invoke alone, so a refused Invoke falls straight through to the coordinate fallback.
_CI_CONTROLS: Dict[str, tuple[str, str, tuple[int, int, int, int], tuple[str, ...]]] = {
    _CI_SAVE: ("save", "ButtonControl", (10, 20, 30, 40), ("invoke",)),
    _CI_OPEN: ("open", "ButtonControl", (50, 20, 70, 40), ("invoke",)),
    _CI_ITEM: ("item", "ListItemControl", (90, 20, 110, 40), ("select", "invoke")),
    _CI_MUTE: ("mute", "ButtonControl", (130, 20, 150, 40), ("invoke", "toggle")),
    _CI_FLAG: ("flag", "CheckBoxControl", (170, 20, 190, 40), ("toggle",)),
    _CI_LOGO: ("logo", "ImageControl", (210, 20, 230, 40), ()),
}
_CI_CENTRE = (20, 30)  # the fresh bounding-box centre of Save
_CI_INVOKE = "uia.InvokePattern.Invoke"
_CI_ROW = "uia.InvokePattern.Invoke:"
_CI_SELECT_ROW = "uia.SelectionItemPattern.Select:"
_CI_TOGGLE_ROW = "uia.TogglePattern.Toggle:"
#: A click's Toggle row once its state, read back, moved: the interpreted reply. Spelled here, not imported,
#: so this file still runs against the predecessor - where no such row exists.
_CI_TOGGLE_CHANGED = "uia.TogglePattern.Toggle:toggle_state_changed"
#: A click's Select row once the item, read back, is selected (the SelectionItem arm).
_CI_SELECTED = "uia.SelectionItemPattern.Select:item_selected"
_CI_ROUTE = ["Executor._run_one", "Executor._act_click", "UiaMixin.click", "UiaMixin._coord_click",
             "InputMixin.click_at"]


def _ci_click(label: str) -> Dict[str, Any]:
    return {"type": "click", "automation_id": _CI_CONTROLS[label][0]}


class _CiInvoke:
    """A UIA InvokePattern provider: Invoke records the request scope at its
    ingress, runs any change staged inside it, and then its command - unless
    the world fails it before the command ran, or after it ran (reply lost),
    or the control is ``quiet`` (it returns without running anything, once) -
    and returns what the world staged for it (nothing unless a case says)."""

    def __init__(self, w: SimpleNamespace, label: str) -> None:
        self._w, self._label = w, label

    def Invoke(self) -> Any:
        w = self._w
        w.invokes.append(SimpleNamespace(label=self._label, ingress=_mi_state(w.since)))
        change = w.in_invoke.pop(self._label, None)
        if change is not None:
            change(w)
        fault = w.faults.pop(self._label, None)
        if fault == "before_command":
            raise RuntimeError("UIA Invoke failed before its command ran")
        if self._label in w.quiet:
            w.quiet.discard(self._label)
        else:
            w.commands.append(f"invoke:{self._label}")
        if fault == "after_command":
            raise RuntimeError("UIA Invoke ran its command and its reply was lost")
        return w.returns.pop(self._label, None)


class _CiSelect:
    """A UIA SelectionItemPattern provider: Select records its ingress and
    selects the item - unless the application refuses it (``select_vetoed``:
    the call returns, the item does not stay selected), or the world fails it
    (``select_faults``: ``raise_after_select`` selects and then raises).
    ``IsSelected`` reads the live state, or raises for an item in
    ``select_unreadable`` - throughout, or (``select_unreadable_before``)
    only until Select was entered."""

    def __init__(self, w: SimpleNamespace, label: str) -> None:
        self._w, self._label = w, label

    @property
    def IsSelected(self) -> bool:
        if self._label in self._w.select_unreadable or self._label in self._w.select_unreadable_before:
            raise RuntimeError("UIA IsSelected could not be read")
        return self._label in self._w.selected_items

    def Select(self) -> None:
        w = self._w
        w.selects.append(SimpleNamespace(label=self._label, ingress=_mi_state(w.since)))
        w.commands.append(f"select:{self._label}")
        w.select_unreadable_before.discard(self._label)
        if self._label not in w.select_vetoed:
            w.selected_items.add(self._label)
        if w.select_faults.pop(self._label, None) == "raise_after_select":
            raise RuntimeError("UIA Select changed the selection and its reply was lost")


class _CiToggle:
    """A UIA TogglePattern provider: Toggle records its ingress and cycles the
    control's ``ToggleState`` (0 off, 1 on; 2 indeterminate goes to 0) - unless
    the world holds the control ``stuck`` (a checkbox that takes the click and
    keeps its state, WinForms ``AutoCheck=false``), or fails it
    (``toggle_faults``: ``raise_after_toggle`` changes the state and then
    raises, ``raise_before_toggle`` raises with the state untouched). A state
    staged in ``toggle_lag`` moves only after that many reads following the
    call (a provider that applies asynchronously). ``ToggleState`` reads the
    live state, or raises for a control in ``toggle_unreadable`` - from the
    start, or (``toggle_unreadable_after``) once Toggle was entered."""

    def __init__(self, w: SimpleNamespace, label: str) -> None:
        self._w, self._label = w, label

    @property
    def ToggleState(self) -> int:
        w = self._w
        w.toggle_reads.append(self._label)
        if self._label in w.toggle_unreadable:
            raise RuntimeError("UIA ToggleState could not be read")
        lag = w.toggle_lag.get(self._label)
        if isinstance(lag, tuple):  # armed by Toggle: (reads still to go, the state it moves to)
            if lag[0] <= 0:
                del w.toggle_lag[self._label]
                w.toggle_state[self._label] = lag[1]
            else:
                w.toggle_lag[self._label] = (lag[0] - 1, lag[1])
        return w.toggle_state.get(self._label, 0)

    def Toggle(self) -> None:
        w = self._w
        w.toggles.append(SimpleNamespace(label=self._label, ingress=_mi_state(w.since)))
        w.commands.append(f"toggle:{self._label}")
        fault = w.toggle_faults.pop(self._label, None)
        if fault == "raise_before_toggle":
            raise RuntimeError("UIA Toggle failed before the control changed")
        if self._label in w.toggle_unreadable_after:
            w.toggle_unreadable.add(self._label)
        if self._label not in w.stuck:
            moved = {0: 1, 1: 0, 2: 0}[w.toggle_state.get(self._label, 0)]
            if self._label in w.toggle_lag:
                w.toggle_lag[self._label] = (w.toggle_lag[self._label], moved)
            else:
                w.toggle_state[self._label] = moved
        if fault == "raise_after_toggle":
            raise RuntimeError("UIA Toggle changed the control and its reply was lost")


class _CiControl(_FakeControl):
    """A control of the Editor window exposing the providers ``_CI_CONTROLS``
    lists. The InvokePattern handed to UiaMixin.click's own frame first runs
    the world's change staged for the control, once; its bounds read by
    UiaMixin._coord_click - the fallback's first statement - records the
    request scope where the fallback begins."""

    def __init__(self, w: SimpleNamespace, label: str) -> None:
        automation_id, control_type, (left, top, right, bottom), patterns = _CI_CONTROLS[label]
        super().__init__(name=label, automation_id=automation_id, control_type=control_type,
                         class_name=control_type.removesuffix("Control"), rect=_FakeRect(left, top, right, bottom))
        self._w = w
        self._invoke = _CiInvoke(w, label) if "invoke" in patterns else None
        self._select = _CiSelect(w, label) if "select" in patterns else None
        self._toggle = _CiToggle(w, label) if "toggle" in patterns else None

    def GetInvokePattern(self) -> Optional[Any]:
        if self._invoke is not None and _tg_called_from(UiaMixin.click.__code__):
            change = self._w.during.pop(self.Name, None)
            if change is not None:
                change(self._w)
        return self._invoke

    def GetSelectionItemPattern(self) -> Optional[Any]:
        return self._select

    def GetTogglePattern(self) -> Optional[Any]:
        return self._toggle

    @property
    def BoundingRectangle(self) -> _FakeRect:
        if _tg_called_from(UiaMixin._coord_click.__code__):
            self._w.fallbacks.append(SimpleNamespace(label=self.Name, ingress=_mi_state(self._w.since)))
        return self._rect


def _ci_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The seams: pyautogui, whose click presses the control under the point
    and whose every other call is stray input; an authority clock offset by
    ``w.clock`` seconds; and an observer on every admission a sink asks for -
    its kind, detail and answer. ``w.commands`` is what reached the controls;
    ``w.toggle_state`` is each toggle control's live state (see _CiToggle).
    The click's read-back window is closed (zero) unless a case widens it, so
    a state that has not moved is read once more after the call and left."""
    w = SimpleNamespace(backend=None, session=None, executor=None, commands=[], during={}, in_invoke={}, faults={},
                        invokes=[], selects=[], toggles=[], fallbacks=[], clicks=[], stray=[], admissions=[],
                        raised=[], since=0, generation=1, provider_generation=1, clock=0.0, returns={}, quiet=set(),
                        toggle_state={}, stuck=set(), toggle_faults={}, toggle_lag={}, toggle_unreadable=set(),
                        toggle_unreadable_after=set(), toggle_reads=[],
                        selected_items=set(), select_vetoed=set(), select_faults={}, select_unreadable=set(),
                        select_unreadable_before=set(),
                        trace=tmp_path / "trace.jsonl", journal=tmp_path / "runjournal.jsonl")
    # raising=False: the predecessor has no read-back window, and its tests must still run.
    monkeypatch.setattr(uia_module, "_CLICK_READBACK_S", 0.0, raising=False)

    def click(*, x: int, y: int, **options: Any) -> None:
        label = next((name for name, (_, _, (left, top, right, bottom), _) in _CI_CONTROLS.items()
                      if left <= x <= right and top <= y <= bottom), None)
        w.clicks.append(SimpleNamespace(point=(x, y), label=label, ingress=_mi_state(w.since)))
        if label is not None:
            w.commands.append(f"click:{label}")

    def stray(name: str) -> Any:
        return lambda *args, **kwargs: w.stray.append(name)

    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(
        click=click, moveTo=stray("moveTo"), dragTo=stray("dragTo"), hotkey=stray("hotkey"),
        typewrite=stray("typewrite"), press=stray("press"), scroll=stray("scroll")))
    now = authority.time.time
    monkeypatch.setattr(authority, "time", SimpleNamespace(time=lambda: now() + w.clock))
    require = authority.require_effect

    def observed(kind: str, **kwargs: Any) -> Any:
        if not kwargs.get("record", True):
            return require(kind, **kwargs)
        row = [kind, kwargs.get("detail", ""), _MI_ADMITTED]
        w.admissions.append(row)
        try:
            return require(kind, **kwargs)
        except AuthorityRefusedError as refused:
            row[2] = refused.code
            raise
        except InputError:
            row[2] = _MI_RESTRICTED
            raise

    monkeypatch.setattr(authority, "require_effect", observed)
    return w


def _ci_attach(w: SimpleNamespace, backend: WinBackend) -> WinBackend:
    """Attach the Editor window (Save, Open, Item, Mute, Flag, Logo) and keep
    what click - or activate - raised to its caller."""
    backend._window = _FakeControl(name="Editor", control_type="WindowControl", class_name="Window",
                                   children=[_CiControl(w, label) for label in _CI_CONTROLS], hwnd=11)
    backend.window_generation = 1

    def keeping_what_it_raised(method: Any) -> Any:
        def call(*args: Any, **kwargs: Any) -> Any:
            try:
                return method(*args, **kwargs)
            except BaseException as exc:
                w.raised.append(exc)
                raise
        return call

    for name in ("click", "activate"):
        setattr(backend, name, keeping_what_it_raised(getattr(backend, name)))
    w.backend = backend
    return backend


@pytest.fixture
def click_route(tmp_path, monkeypatch):
    """A ``click`` route: the executor over a real WinBackend attached to the
    Editor window, whose coordinate validator admits the fresh bbox centre -
    so a fallback reaches its own pointer guard."""
    w = _ci_world(tmp_path, monkeypatch)
    _admit_coordinates(_ci_attach(w, _MiBackend()))
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _ci_act(w: SimpleNamespace, label: str = _CI_SAVE, *, owner: Any = None,
            action: Optional[Dict[str, Any]] = None) -> SimpleNamespace:
    """One ``click`` action on ``label`` - or ``action``, when one is named -
    validated and run by the executor as the session hands it over, inside the
    current request scope: its verdict (the trace entry), what the backend
    raised, the admissions, provider calls, fallback ingresses and clicks it
    caused, what reached the controls, and the scope's slice after it."""
    step = validate_script({"actions": [dict(action) if action is not None else _ci_click(label)]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.raised = len(scope), []
    seen = {name: len(getattr(w, name)) for name in
            ("admissions", "invokes", "selects", "toggles", "fallbacks", "clicks", "commands")}
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(step, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    taken = {name: getattr(w, name)[start:] for name, start in seen.items()}
    taken["admissions"] = [tuple(row) for row in taken["admissions"]]
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[0] if w.raised else None, after=_mi_state(w.since),
                           **taken)


def _ci_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {fn.__code__: fn.__qualname__ for fn in (Executor._run_one, Executor._act_click, UiaMixin.click,
                                                      UiaMixin._coord_click, WinBackend.click_at)}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


def _ci_grant(w: SimpleNamespace, request: Optional[Dict[str, Any]] = None, **grant: Any) -> Any:
    """``_mi_grant`` for a click act: the act grant clicking Save unless a request is named."""
    return _mi_grant(w, request=request if request is not None else {"action": _ci_click(_CI_SAVE)}, **grant)


#: refusal -> (grant, what happens while Save's InvokePattern is handed over, the code its guard - and then the
#: fallback's pointer guard - answers). The deadline passing there is the shipped act route under a controlled
#: clock; the re-attach, the provider replacement and the retirement are staged there; a missing grant, a hover
#: grant (listing neither uia.invoke nor pointer.button), an exact and an ordered grant are constructed contexts
#: reaching the same guards.
_CI_REFUSALS: Dict[str, tuple[Dict[str, Any], Any, str]] = {
    "deadline_passed": ({}, lambda w: setattr(w, "clock", _MI_LATE), authority.AUTHORITY_EXPIRED),
    "host_reattached": ({}, _mi_reattach, authority.AUTHORITY_DISPLACED),
    "provider_replaced": ({"provider_bound": True},
                          lambda w: setattr(w, "provider_generation", w.provider_generation + 1),
                          authority.AUTHORITY_STALE),
    "operation_retired": ({}, _mi_retire, authority.AUTHORITY_CONSUMED),
    "no_operation_grant": ({"operation": None}, None, authority.AUTHORITY_MISSING),
    "hover_grant": ({"request": {"action": {"type": "hover", "coords": [20, 30]}}}, None,
                    authority.AUTHORITY_EFFECT_UNLISTED),
    "forged_exact_grant": ({"mode": authority.OperationMode.EXACT}, None, authority.ROUTE_UNQUALIFIED),
    "ordered_grant": ({"sequence_policy": authority.SEQUENCE_ORDERED}, None, authority.AUTHORITY_SEQUENCE_VIOLATION),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("refusal", sorted(_CI_REFUSALS))
def test_click_invoke_refused_with_its_fallback_is_never_dispatched(click_route, refusal, owner):
    """Save is resolved and its InvokePattern handed over, and then the guard
    refuses ``uia.invoke`` before Invoke is entered; the swallowed refusal
    passes Save's absent TogglePattern to the shipped coordinate fallback,
    whose own pointer guard refuses for the same reason before the click.
    Under either ambient owner nothing of the Invoke exists where the
    fallback begins - no mark, leg or effect row - and the request holds
    nothing at all, so every consumer reads the clean refusal it is, and the
    fallback's refusal reaches the caller unchanged. Clean is not a licence
    to replay: the envelope demands fresh admission and the spent grant
    refuses re-entry."""
    w = click_route
    grant, change, code = _CI_REFUSALS[refusal]
    with _ci_grant(w, **grant) as context:
        with _request() as scope:
            if change is not None:
                w.during[_CI_SAVE] = change
            run = _ci_act(w, owner=owner)
            evidence = scope.evidence()
        published = _publish(w, run, context, scope)
    # Neither Invoke nor the click was entered, and nothing reached the window.
    assert (run.invokes, run.selects, run.toggles, run.clicks, w.stray, w.commands) == ([], [], [], [], [], [])
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, code), (authority.POINTER_BUTTON, _TG_CLICK_ROW, code)]
    error = run.error
    assert type(error) is AuthorityRefusedError and (error.code, error.outcome) == (code, "not_applied")
    assert _ci_route(error) == _CI_ROUTE
    # Where the fallback begins: nothing of the refused Invoke, under either owner.
    (fell,) = run.fallbacks
    assert (fell.label, fell.ingress.marks, fell.ingress.legs, fell.ingress.ledger) == (_CI_SAVE, _MI_NOTHING, [], [])
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_MI_NOTHING, [], [], False)
    assert run.after.unresolved is False
    assert (evidence.primary, evidence.auxiliary) == (NO, NO) and retry_safety(evidence) == (True, [])
    # Every consumer reads it as never dispatched.
    assert (run.entry["status"], run.entry["outcome"], run.entry["refusal"]["code"]) == ("error", "not_applied", code)
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "not_applied", False, "not_applied")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(published) is True
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    if context is not None:
        authorization = published["authorization"]
        assert (authorization["effects"], authorization["applied_prefix"], authorization["uncertainty"]) == (
            [], [], None)
        assert authorization["retry_safe"] is True and authorization["requested_mutation_applied"] is False
        # Retry-safe evidence is not this admission again: it is spent.
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_click_invoke_refused_with_its_fallback_refused_by_the_coordinate_preflight_is_never_dispatched(
        click_route, owner):
    """The display cannot be read, so after the deadline passes while Save's
    InvokePattern is handed over and the Invoke guard refuses, the
    fallback's click is refused by the shipped coordinate preflight before
    its own admission is even asked: one admission, no input, and nothing of
    the refused Invoke anywhere - a clean ``not_applied`` carrying the
    preflight's refusal."""
    w = click_route
    w.backend.set_coordinate_authority_validator(None)
    w.backend._capture_broker = _unreadable_display()
    with _ci_grant(w) as context:
        with _request() as scope:
            w.during[_CI_SAVE] = lambda w: setattr(w, "clock", _MI_LATE)
            run = _ci_act(w, owner=owner)
        published = _publish(w, run, context, scope)
    assert (run.invokes, run.clicks, w.stray, w.commands) == ([], [], [], [])
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, authority.AUTHORITY_EXPIRED)]
    error = run.error
    assert type(error) is CoordinateAuthorityError and error.code == "coordinate_authority_unresolved"
    (fell,) = run.fallbacks
    assert (fell.ingress.marks, fell.ingress.legs, fell.ingress.ledger) == (_MI_NOTHING, [], [])
    assert (run.after.marks, run.after.legs, run.after.ledger) == (_MI_NOTHING, [], [])
    assert run.entry["input"]["dispatched"] is False
    assert run.entry["input"]["detail"].startswith("coordinate_authority_unresolved:")
    assert run.entry["outcome"] == "not_applied"
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "not_applied", False, "not_applied")
    assert published["execution"]["retry_safe"] is True and _never_dispatched(published) is True
    assert published["authorization"]["uncertainty"] is None


#: grant -> (request, narrowing). A focus grant lists the pointer button and no uia.invoke; the click grant is
#: narrowed of uia.invoke here - no shipped admission produces it.
_CI_FALLBACK_GRANTS: Dict[str, tuple[Optional[Dict[str, Any]], Any]] = {
    "focus_grant": ({"action": {"type": "focus", "automation_id": "save"}}, None),
    "click_grant_without_uia_invoke": (None, _tg_withdraw_uia_invoke),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("grant", sorted(_CI_FALLBACK_GRANTS))
def test_click_invoke_refused_then_its_admitted_fallback_clicks_once_with_only_its_own_evidence(
        click_route, grant, owner):
    """The grant admits the pointer button but not uia.invoke: the Invoke
    guard refuses, and the shipped fallback - admitted on its own - clicks
    Save's centre once. Where the fallback begins the refused Invoke has left
    nothing; what the request then holds is the click's own leg, mark and
    applied effect, under the caller's ownership, and the act returns the
    fallback's result - not the swallowed refusal."""
    w = click_route
    request, narrow = _CI_FALLBACK_GRANTS[grant]
    with _ci_grant(w, request) as context:
        if narrow is not None:
            narrow(context)
        with _request():
            run = _ci_act(w, owner=owner)
        assert context.execution is not None
        effects = [(e.detail, e.kind, e.role, e.outcome) for e in context.execution.effects]
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, authority.AUTHORITY_EFFECT_UNLISTED),
                              (authority.POINTER_BUTTON, _TG_CLICK_ROW, _MI_ADMITTED)]
    assert (run.invokes, w.stray, run.commands) == ([], [], ["click:Save"])
    assert [(c.point, c.label) for c in run.clicks] == [(_CI_CENTRE, _CI_SAVE)]
    (fell,) = run.fallbacks
    assert (fell.ingress.marks, fell.ingress.legs, fell.ingress.ledger) == (_MI_NOTHING, [], [])
    (clicked,) = run.clicks
    assert (clicked.ingress.legs, clicked.ingress.marks) == ([(_TG_CLICK, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert (run.after.legs, run.after.marks) == ([(_TG_CLICK, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert effects == [(_TG_CLICK_ROW, authority.POINTER_BUTTON, authority.PRIMARY, authority.APPLIED)]
    assert run.ok and run.error is None
    assert (run.entry["outcome"], run.entry["method"]) == ("applied", "coordinate")


#: case -> (how Invoke fails, what its fallback would answer were it ever asked - its own guard, after the deadline
#: passes inside Invoke, or the coordinate preflight over an unreadable display - and what reached Save)
_CI_ENTERED: Dict[str, tuple[str, str, list[str]]] = {
    "failed_before_its_command_with_the_fallback_guard_expiring": ("before_command", "guard", []),
    "lost_its_reply_with_the_fallback_guard_expiring": ("after_command", "guard", ["invoke:Save"]),
    "lost_its_reply_with_the_coordinates_unreadable": ("after_command", "coordinates", ["invoke:Save"]),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_CI_ENTERED))
def test_click_invoke_entered_then_failed_keeps_its_dispatch_and_never_asks_the_fallback(click_route, case, owner):
    """Past the admission Invoke is entered, whatever it then answers:
    failing before its command ran or running it and losing its reply, its
    leg, its one mark and its may-have-applied row stand at its ingress and
    after. That effect is unresolved, so the cascade ends there: the
    fallback, which would have been refused here - by its own guard or by
    the coordinate preflight - is never asked, so no refusal of its own
    stands in for the stop. Invoke's own error reaches the caller, and the
    act is uncertain: ``unknown`` under a primary owner (under an auxiliary
    one the requested mutation itself was never invoked), published
    ``unknown``, terminal, never retry-safe."""
    w = click_route
    fault, fallback, commands = _CI_ENTERED[case]
    w.faults[_CI_SAVE] = fault
    if fallback == "guard":
        w.in_invoke[_CI_SAVE] = lambda w: setattr(w, "clock", _MI_LATE)
    else:
        w.backend.set_coordinate_authority_validator(None)
        w.backend._capture_broker = _unreadable_display()
    with _ci_grant(w) as context:
        with _request() as scope:
            run = _ci_act(w, owner=owner)
        published = _publish(w, run, context, scope)
    invoked = (_CI_INVOKE, YES, owner)
    row = (_CI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)
    (entered,) = run.invokes
    assert (entered.label, run.commands, w.stray) == (_CI_SAVE, commands, [])
    for state in (entered.ingress, run.after):
        assert (state.legs, state.marks, state.ledger) == ([invoked], {**_MI_NOTHING, owner: (1, 0)}, [row])
    # The fallback was never asked: no admission, no bounds read, no click.
    assert (run.admissions, run.fallbacks, run.clicks) == ([(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)], [], [])
    assert type(run.error) is RuntimeError and _ci_route(run.error) == _CI_ROUTE[:3]
    authorization, execution = published["authorization"], published["execution"]
    assert authorization["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
    assert (authorization["retry_safe"], authorization["requested_mutation_applied"]) == (False, None)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    assert run.entry["outcome"] == ("unknown" if owner == PRIMARY else "not_applied")
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "unknown", True, "unknown")
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


#: later tier -> the control whose later tier it is: Save exposes Invoke alone, so after Invoke comes the shipped
#: coordinate fallback; Mute exposes Invoke and Toggle, so after Invoke comes its TogglePattern. Each is admissible
#: under the click act's own grant (uia.invoke and the pointer button) and the admitting coordinate validator.
_CI_LATER_TIERS = {"coordinate_fallback": _CI_SAVE, "toggle_tier": _CI_MUTE}
#: later tier -> (its admission (kind, row), its leg, its effect row (detail, outcome) once it ran, what reaches the
#: control, the method click returns). Mute's Toggle moves its state, which the click reads back: its row is
#: applied under the interpreted detail.
_CI_LATER: Dict[str, tuple[tuple[str, str], str, tuple[str, str], str, str]] = {
    "coordinate_fallback": ((authority.POINTER_BUTTON, _TG_CLICK_ROW), _TG_CLICK, (_TG_CLICK_ROW, authority.APPLIED),
                            "click:Save", "coordinate"),
    "toggle_tier": ((authority.UIA_INVOKE, _CI_TOGGLE_ROW), _TG_TOGGLE, (_CI_TOGGLE_CHANGED, authority.APPLIED),
                    "toggle:Mute", "pattern:toggle"),
}
#: case -> (how the entered Invoke fails, how many of its commands reached the control before it failed)
_CI_UNRESOLVED: Dict[str, tuple[str, int]] = {
    "A_ran_its_command_and_lost_its_reply": ("after_command", 1),
    "B_failed_before_its_command": ("before_command", 0),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("tier", sorted(_CI_LATER_TIERS))
@pytest.mark.parametrize("case", sorted(_CI_UNRESOLVED))
def test_click_invoke_entered_and_unresolved_reaches_no_admissible_later_tier(click_route, case, tier, owner):
    """Invoke admitted and entered fails - in Case A after its command ran,
    so one command reached the control; in Case B before it, so none did.
    Its effect is unresolved either way, so the later tier - Save's
    coordinate fallback, Mute's TogglePattern, either one admissible here -
    is never asked or entered and nothing more reaches the window: the
    control holds one command in Case A and none in Case B, never one more.
    Production cannot tell the two apart and does not try: both keep the
    Invoke's leg, mark and may-have-applied row and read uncertain - never a
    clean refusal, never retry-safe, the requested mutation unresolved."""
    w = click_route
    label = _CI_LATER_TIERS[tier]
    fault, ran = _CI_UNRESOLVED[case]
    w.faults[label] = fault
    with _ci_grant(w, {"action": _ci_click(label)}) as context:
        with _request() as scope:
            run = _ci_act(w, label, owner=owner)
        published = _publish(w, run, context, scope)
    assert run.commands == [f"invoke:{label}"] * ran
    assert ([i.label for i in run.invokes], run.toggles, run.fallbacks, run.clicks, w.stray) == (
        [label], [], [], [], [])
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert type(run.error) is RuntimeError and _ci_route(run.error) == _CI_ROUTE[:3]
    assert (run.after.legs, run.after.marks) == ([(_CI_INVOKE, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert run.after.ledger == [(_CI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert run.entry["outcome"] == ("unknown" if owner == PRIMARY else "not_applied")
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "unknown", True, "unknown")
    authorization = published["authorization"]
    assert authorization["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
    assert (authorization["retry_safe"], authorization["requested_mutation_applied"]) == (False, None)
    assert published["execution"]["retry_safe"] is False and _never_dispatched(published) is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


def _ci_unreadable_invoke(w: SimpleNamespace) -> None:
    """Reading the control's InvokePattern fails: nothing of Invoke is admitted or entered."""
    raise RuntimeError("UIA InvokePattern could not be read")


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("prefix", ["no_earlier_activity", "after_an_applied_activation"])
@pytest.mark.parametrize("tier", sorted(_CI_LATER_TIERS))
def test_click_invoke_unreadable_before_its_admission_still_reaches_its_admissible_later_tier(
        click_route, tier, prefix, owner):
    """The control for the stop above, under the same grant and coordinate
    validator: the InvokePattern cannot be read, so nothing of Invoke is
    admitted or entered, and the later tier - Save's coordinate fallback,
    Mute's TogglePattern - still runs, once, holding only its own leg, mark
    and row. An activation the operation applied first stays in the ledger
    ahead of it, untouched."""
    w = click_route
    label = _CI_LATER_TIERS[tier]
    (kind, row), leg, (resolved, outcome), command, method = _CI_LATER[tier]
    with _ci_grant(w, {"action": _ci_click(label)}) as context:
        assert context.execution is not None
        with _request():
            if prefix == "after_an_applied_activation":
                _tg_activation()
            earlier = [(e.role, e.outcome) for e in context.execution.effects]
            w.during[label] = _ci_unreadable_invoke
            run = _ci_act(w, label, owner=owner)
        effects = [(e.detail, e.role, e.outcome) for e in context.execution.effects]
    assert run.invokes == [] and run.error is None and run.entry["method"] == method
    assert (run.commands, w.stray) == ([command], [])
    assert run.admissions == [(kind, row, _MI_ADMITTED)]
    assert (run.after.legs, run.after.marks) == ([(leg, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert earlier == ([(authority.PREPARATION, authority.APPLIED)] if prefix == "after_an_applied_activation" else [])
    assert [(e[1], e[2]) for e in effects[:len(earlier)]] == earlier
    assert effects[len(earlier):] == [(resolved, authority.PRIMARY, outcome)]


#: what an entered Invoke returns: nothing, either Boolean the pinned wrapper reports, or a raw status
_CI_RETURNS: Dict[str, Any] = {"nothing": None, "false": False, "true": True, "raw_status": -2147467259}


@pytest.mark.parametrize("returned", sorted(_CI_RETURNS))
@pytest.mark.parametrize("tier", sorted(_CI_LATER_TIERS))
def test_click_invoke_entered_and_returning_reaches_no_later_tier(click_route, tier, returned):
    """Invoke admitted, entered and returning - nothing, False, True or a raw
    status nothing here interprets - ends the cascade at the Invoke tier
    whatever came back: the later tier is never asked, the control received
    the one Invoke command, and the act holds exactly the Invoke's leg, mark
    and may-have-applied row. Nothing qualifies what came back as the
    click's effect, so the act ends ``unknown`` - never the applied
    ``pattern`` click."""
    w = click_route
    label = _CI_LATER_TIERS[tier]
    w.returns[label] = _CI_RETURNS[returned]
    with _ci_grant(w, {"action": _ci_click(label)}):
        with _request():
            run = _ci_act(w, label)
    assert type(run.error) is InputError and run.error.outcome == "unknown"
    assert (run.entry["outcome"], run.entry.get("method")) == ("unknown", None)
    assert (run.commands, run.toggles, run.fallbacks, run.clicks, w.stray) == ([f"invoke:{label}"], [], [], [], [])
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert (run.after.legs, run.after.marks) == ([(_CI_INVOKE, YES, PRIMARY)], {**_MI_NOTHING, PRIMARY: (1, 0)})
    assert run.after.ledger == [(_CI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]

@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_click_invoke_admitted_is_marked_before_invoke_is_entered(click_route, owner):
    """Admitted, the Invoke is dispatched from its admission on: when Invoke
    is entered the scope holds its admitted YES leg first and its ambient
    mark after it, one of each and the caller's, and its effect row stands in
    the role the grant lists - PRIMARY under either owner - pre-classified as
    the provider reply nobody interprets. Invoke runs once, nothing falls
    back, and the act is dispatched with its outcome unknown - what Invoke
    returned acknowledges nothing."""
    w = click_route
    with _ci_grant(w) as context:
        with _request() as scope:
            run = _ci_act(w, owner=owner)
        published = _publish(w, run, context, scope)
    assert not run.ok and type(run.error) is InputError
    assert (run.entry["outcome"], run.entry.get("method")) == ("unknown", None)
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    (entered,) = run.invokes
    assert entered.label == _CI_SAVE and entered.ingress.order == ["leg", "mark"]
    assert entered.ingress.legs == [(_CI_INVOKE, YES, owner)]
    assert entered.ingress.marks == {**_MI_NOTHING, owner: (1, 0)}
    assert entered.ingress.ledger == [(_CI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert (run.after.legs, run.after.marks, run.after.ledger) == (
        entered.ingress.legs, entered.ingress.marks, entered.ingress.ledger)
    assert (run.fallbacks, run.clicks, w.stray, run.commands) == ([], [], [], ["invoke:Save"])
    assert (published["outcome"], published["dispatched"]) == ("unknown", True)
    assert published["authorization"]["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
    assert _never_dispatched(published) is False


#: case -> (the control clicked, the admission its arm asks for (kind, row), what reached the control, the method
#: click returns - None for the invoked Mute: an entered Invoke returns none, its act ends unknown). Item exposes
#: SelectionItem and Invoke, Mute Invoke and Toggle, Flag Toggle alone, Logo nothing.
_CI_PRECEDENCE: Dict[str, tuple[str, tuple[str, str], str, Optional[str]]] = {
    "selection_before_invoke": (_CI_ITEM, (authority.UIA_SELECTION, _CI_SELECT_ROW), "select:Item",
                                "pattern:selection"),
    "invoke_before_toggle": (_CI_MUTE, (authority.UIA_INVOKE, _CI_ROW), "invoke:Mute", None),
    "toggle_without_invoke": (_CI_FLAG, (authority.UIA_INVOKE, _CI_TOGGLE_ROW), "toggle:Flag", "pattern:toggle"),
    "coordinate_without_a_pattern": (_CI_LOGO, (authority.POINTER_BUTTON, _TG_CLICK_ROW), "click:Logo", "coordinate"),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_CI_PRECEDENCE))
def test_click_keeps_its_selection_invoke_toggle_coordinate_precedence(click_route, case, owner):
    """The cascade order is unchanged: a control exposing SelectionItem is
    selected (its Invoke never asked for), one exposing Invoke is invoked
    before any Toggle, a Toggle alone is toggled, and a control with no
    pattern is clicked at its centre - each through exactly one admitted
    effect, one leg and one mark of the caller's, and nothing else reaches
    the window. The invoked control's act ends unknown: nothing acknowledges
    what its Invoke returned."""
    w = click_route
    label, (kind, row), command, method = _CI_PRECEDENCE[case]
    with _ci_grant(w, {"action": _ci_click(label)}):
        with _request():
            run = _ci_act(w, label, owner=owner)
    if method is None:
        assert not run.ok and type(run.error) is InputError and run.entry["outcome"] == "unknown"
    else:
        assert run.ok and run.error is None and (run.entry["outcome"], run.entry["method"]) == ("applied", method)
    assert run.admissions == [(kind, row, _MI_ADMITTED)]
    assert (run.commands, w.stray) == ([command], [])
    calls = {"select": [s.label for s in run.selects], "invoke": [i.label for i in run.invokes],
             "toggle": [t.label for t in run.toggles], "click": [c.label for c in run.clicks]}
    assert calls == {arm: [label] if command.startswith(f"{arm}:") else [] for arm in calls}
    assert [leg[1:] for leg in run.after.legs] == [(YES, owner)]
    assert run.after.marks == {**_MI_NOTHING, owner: (1, 0)}


#: case -> (the control clicked, the grant - a constructed context listing the effect of only a later tier - the
#: admissions in the order the cascade asks for them, what reached the control, the method click returns (None
#: when the tier that ran is an entered Invoke: its act ends unknown), and the one primitive that ran: its leg,
#: its effect row and that row's outcome)
_CI_FALLTHROUGH: Dict[str, tuple[str, Dict[str, Any], list[tuple[str, str, str]], str, Optional[str],
                                 tuple[str, str, str]]] = {
    "selection_refused_then_invoked": (
        _CI_ITEM, {"action": {"type": "double_click", "automation_id": "item"}},
        [(authority.UIA_SELECTION, _CI_SELECT_ROW, authority.AUTHORITY_EFFECT_UNLISTED),
         (authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)],
        "invoke:Item", None, (_CI_INVOKE, _CI_ROW, authority.MAY_HAVE_APPLIED)),
    "invoke_and_toggle_refused_then_clicked": (
        _CI_MUTE, {"action": {"type": "focus", "automation_id": "mute"}},
        [(authority.UIA_INVOKE, _CI_ROW, authority.AUTHORITY_EFFECT_UNLISTED),
         (authority.UIA_INVOKE, _CI_TOGGLE_ROW, authority.AUTHORITY_EFFECT_UNLISTED),
         (authority.POINTER_BUTTON, _TG_CLICK_ROW, _MI_ADMITTED)],
        "click:Mute", "coordinate", (_TG_CLICK, _TG_CLICK_ROW, authority.APPLIED)),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_CI_FALLTHROUGH))
def test_click_falls_through_its_refused_pattern_tiers_in_order(click_route, case, owner):
    """A refused tier still hands over to the next one, in the shipped order:
    a refused Select reaches the Invoke tier, which invokes - and ends
    unknown, as nothing acknowledges what Invoke returned; a refused Invoke
    reaches the Toggle tier - refused too - before the coordinate fallback
    clicks. Each refused tier is asked once and never entered, and what the
    act holds is exactly the one primitive that ran: its leg and its effect
    row."""
    w = click_route
    label, request, admissions, command, method, (leg, row, outcome) = _CI_FALLTHROUGH[case]
    with _ci_grant(w, request) as context:
        with _request():
            run = _ci_act(w, label, owner=owner)
        assert context.execution is not None
        effects = [(e.detail, e.outcome) for e in context.execution.effects]
    if method is None:
        assert not run.ok and type(run.error) is InputError and run.entry["outcome"] == "unknown"
    else:
        assert run.ok and run.error is None and (run.entry["outcome"], run.entry["method"]) == ("applied", method)
    assert run.admissions == admissions
    assert (run.selects, run.toggles, run.commands, w.stray) == ([], [], [command], [])
    calls = {"invoke": [i.label for i in run.invokes], "click": [c.label for c in run.clicks]}
    assert calls == {arm: [label] if command.startswith(f"{arm}:") else [] for arm in calls}
    assert run.after.legs == [(leg, YES, owner)] and effects == [(row, outcome)]


def _ci_earlier_invoke(w: SimpleNamespace) -> None:
    """An earlier click act of the same operation (Open), admitted and entered;
    its Invoke returned, acknowledging nothing, so that act is unknown."""
    run = _ci_act(w, _CI_OPEN)
    assert run.entry["outcome"] == "unknown" and [i.label for i in run.invokes] == [_CI_OPEN]


#: earlier activity -> (how, what happens while Save's InvokePattern is handed over, the code both guards answer,
#: the earlier rows (role, outcome), whether the operation is latched, request primary / auxiliary, retry
#: blockers, the receipt's uncertainty cause)
_CI_EARLIER: Dict[str, tuple[Any, Any, str, list[tuple[str, str]], bool, tuple[Any, Any], list[str], str]] = {
    "activation_applied": (lambda w: _tg_activation(), _mi_reattach, authority.AUTHORITY_DISPLACED,
                           [(authority.PREPARATION, authority.APPLIED)], False, (NO, YES), _MI_REVALIDATE,
                           "refused_after_effect"),
    "click_applied": (_tg_click, _mi_reattach, authority.AUTHORITY_DISPLACED,
                      [(authority.PRIMARY, authority.APPLIED)], False, (YES, NO), _MI_UNMEASURED,
                      "refused_after_effect"),
    "invoke_entered": (_ci_earlier_invoke, _mi_reattach, authority.AUTHORITY_DISPLACED,
                       [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)], False, (YES, NO), _MI_UNMEASURED,
                       _MI_UNREAD),
    "activation_lost_its_reply": (_tg_lost_activation, None, _MI_RESTRICTED,
                                  [(authority.PREPARATION, authority.MAY_HAVE_APPLIED)], True, (NO, YES),
                                  _MI_REVALIDATE, "RuntimeError after invocation"),
    "effect_budget_spent": (_tg_spend_budget, None, authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED,
                            [(authority.PRIMARY, authority.APPLIED)] * authority.BEST_EFFORT_MAX_EFFECTS, False,
                            (YES, NO), _MI_UNMEASURED, "refused_after_effect"),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("earlier", sorted(_CI_EARLIER))
def test_click_invoke_refusal_after_earlier_activity_keeps_that_activity(click_route, earlier, owner):
    """An Invoke refused - and its fallback with it - after the operation
    already acted is a clean miss for its own slice only: no mark, leg or row
    of its own. What came before - an applied activation or click, an earlier
    Invoke entered, an activation that lost its reply and latched the
    operation, or clicks that spent its whole effect budget - keeps its
    marks, legs, rows, latch and retry blockers exactly: the request stays
    uncertain, never clean, never retry-safe."""
    w = click_route
    prepare, change, code, rows, latched, (primary, auxiliary), blockers, cause = _CI_EARLIER[earlier]
    with _ci_grant(w) as context:
        with _request() as scope:
            prepare(w)
            before, entered = _mi_state(0), len(w.invokes)
            if change is not None:
                w.during[_CI_SAVE] = change
            run = _ci_act(w, owner=owner)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    # This Invoke and its fallback: refused, never entered, nothing of their own.
    assert len(w.invokes) == entered and (run.invokes, run.clicks, run.commands) == ([], [], [])
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, code), (authority.POINTER_BUTTON, _TG_CLICK_ROW, code)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_MI_NOTHING, [], False)
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.entry["outcome"] == ("unknown" if latched else "not_applied")
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, latched)
    assert [(row[1], row[2]) for row in whole.ledger] == rows
    assert (whole.evidence.primary, whole.evidence.auxiliary) == (primary, auxiliary)
    assert retry_safety(whole.evidence) == (False, blockers)
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert published["execution"]["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["uncertainty"] == {"cause": cause, "effects": list(range(1, len(rows) + 1))}
    assert authorization["retry_safe"] is False


#: earlier activity of the same operation -> (how, the rows (role, outcome) it left)
_CI_EARLIER_ENTERED: Dict[str, tuple[Any, list[tuple[str, str]]]] = {
    "activation_applied": (lambda w: _tg_activation(), [(authority.PREPARATION, authority.APPLIED)]),
    "click_applied": (_tg_click, [(authority.PRIMARY, authority.APPLIED)]),
    "invoke_entered": (_ci_earlier_invoke, [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)]),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_CI_UNRESOLVED))
@pytest.mark.parametrize("earlier", sorted(_CI_EARLIER_ENTERED))
def test_click_invoke_entered_and_unresolved_after_earlier_activity_stops_and_keeps_it(
        click_route, earlier, case, owner):
    """Genuine history first - an applied activation or click, or an earlier
    Invoke entered - then Save's Invoke entered and failing, with its
    fallback admissible: the act stops at the Invoke. What came before keeps
    its marks, legs and rows exactly, ahead of the Invoke's own and under
    the owners that recorded them; the request stays uncertain over all of
    it, never retry-safe, its requested mutation unresolved."""
    w = click_route
    prepare, rows = _CI_EARLIER_ENTERED[earlier]
    fault, ran = _CI_UNRESOLVED[case]
    with _ci_grant(w) as context:
        with _request() as scope:
            prepare(w)
            before, sent = _mi_state(0), list(w.commands)
            w.faults[_CI_SAVE] = fault
            run = _ci_act(w, owner=owner)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    assert (run.commands, run.fallbacks, run.clicks, w.stray) == (["invoke:Save"] * ran, [], [], [])
    assert w.commands == sent + run.commands
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    # What came before: kept exactly, ahead of the Invoke's own.
    assert [(r[1], r[2]) for r in before.ledger] == rows
    assert whole.ledger == before.ledger + [(_CI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert whole.legs == before.legs + [(_CI_INVOKE, YES, owner)]
    assert whole.marks == {o: (before.marks[o][0] + (o == owner), before.marks[o][1]) for o in (PRIMARY, AUXILIARY)}
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert published["execution"]["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["applied_prefix"] == list(range(1, len(whole.ledger) + 1))
    assert authorization["uncertainty"]["effects"] == [
        index for index, r in enumerate(whole.ledger, 1) if r[2] == authority.MAY_HAVE_APPLIED]
    assert (authorization["retry_safe"], authorization["requested_mutation_applied"]) == (False, None)


# ── click through a whole session and the MCP transport ──────────────────────


def _ci_session(w: SimpleNamespace, tmp_path: Any, monkeypatch: Any) -> DesktopSession:
    """A session over a real WinBackend attached to the Editor window. The
    session's own coordinate preflight decides any fallback click; its
    topology is never refreshed here, so it refuses
    (``coordinate_authority_unresolved``) before any input."""
    w.session = DesktopSession(_ci_attach(w, _MiBackend()), tmp_path / "session", settle=0, annotate=False)
    monkeypatch.setattr(w.session, "_update_topology_guard", lambda *, force=False: False)
    return w.session


def _ci_act_command(label: str) -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False, "action": _ci_click(label)}


#: the act sent after the refused Save act -> the control it clicks: the identical act, or a different one (Open)
_CI_RETRIES = {"identical": _CI_SAVE, "different": _CI_OPEN}


@pytest.mark.parametrize("retry", sorted(_CI_RETRIES))
@pytest.mark.parametrize("case", sorted(_MI_SESSION_REFUSALS))
def test_click_invoke_refused_through_a_session_act_leaves_the_next_acts_unblocked(tmp_path, monkeypatch, case,
                                                                                 retry):
    """The whole shipped route: ``act`` admits the click, the act deadline
    passes (or the host re-attaches) while Save's InvokePattern is handed
    over, the Invoke guard refuses and the fallback's click is refused by
    the session's own coordinate preflight. The response, its published
    execution facts, the receipt, the journal and the agent surface read a
    refusal that touched nothing; the next act - the identical one or a
    different one - is admitted afresh, under a grant of its own, and
    invokes its button once, its outcome unknown as nothing acknowledges
    what that Invoke returned."""
    w = _ci_world(tmp_path, monkeypatch)
    change, code = _MI_SESSION_REFUSALS[case]
    label = _CI_RETRIES[retry]
    session = _ci_session(w, tmp_path, monkeypatch)
    w.during[_CI_SAVE] = change
    try:
        refused = session.process(_ci_act_command(_CI_SAVE))
        refusal = (list(w.invokes), list(w.clicks), [tuple(row) for row in w.admissions], list(w.fallbacks))
        later = session.process(_ci_act_command(label))
    finally:
        session.close()
    invokes, clicks, admissions, fallbacks = refusal
    assert (invokes, clicks, admissions) == ([], [], [(authority.UIA_INVOKE, _CI_ROW, code)])
    (fell,) = fallbacks
    assert (fell.ingress.marks, fell.ingress.legs, fell.ingress.ledger) == (_MI_NOTHING, [], [])
    receipt, execution = refused["authorization"], refused["execution"]
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution.get("retry_blocked_by")) == (
        False, True, None)
    assert _never_dispatched(refused) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(refused))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    # The next act: a new admission, one Invoke.
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _CI_ROW, code),
                                                    (authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert len({r["authorization"]["grant_id"] for r in (refused, later)}) == 2
    assert [i.label for i in w.invokes] == [label] and w.clicks == []
    assert w.commands == [f"invoke:{label}"]
    assert (later["outcome"], later["dispatched"]) == ("unknown", True)
    assert _mi_journal(tmp_path) == ["not_applied", "unknown"]


def _ci_mcp_acts(w: SimpleNamespace, tmp_path: Any, monkeypatch: Any, surface: str,
                 labels: list[str], *, admit_coordinates: bool = False) -> list[Dict[str, Any]]:
    """``act`` click once per label, then ``close``, over the in-process MCP
    loop on ``surface``; the act replies. ``admit_coordinates``: the
    coordinate validator admits the fresh bbox centre, so a fallback click
    would run instead of being refused by the session's preflight."""
    session = _ci_session(w, tmp_path, monkeypatch)
    if admit_coordinates:
        _admit_coordinates(w.backend)
    server = McpSessionServer(session, tool_surface=surface)
    calls = [("act", {"mode": "best_effort", "action": _ci_click(label)}) for label in labels]
    try:
        frames = _mi_mcp(server, calls + [("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == list(range(len(labels) + 2))
    return [json.loads(frames[index]["result"]["content"][0]["text"]) for index in range(1, len(labels) + 1)]


@pytest.mark.parametrize("retry", sorted(_CI_RETRIES))
@pytest.mark.parametrize("case", sorted(_MI_SESSION_REFUSALS))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_click_invoke_refused_over_the_mcp_transport_admits_the_identical_and_a_different_retry(
        tmp_path, monkeypatch, surface, case, retry):
    """The in-process MCP JSON-RPC loop - ``McpSessionServer.serve`` over line
    streams, no subprocess or stdio pipe - on a WinBackend session: the
    Invoke guard refuses the first act and the session's preflight refuses
    its fallback. The reply publishes an act that was never dispatched, so
    neither surface's replay guard keeps an unsafe mutation: the next act -
    the identical one or a different one - is admitted afresh, under a grant
    of its own, and invokes its button once, its outcome unknown as nothing
    acknowledges what that Invoke returned."""
    w = _ci_world(tmp_path, monkeypatch)
    change, code = _MI_SESSION_REFUSALS[case]
    label = _CI_RETRIES[retry]
    w.during[_CI_SAVE] = change
    refused, later = _ci_mcp_acts(w, tmp_path, monkeypatch, surface, [_CI_SAVE, label])
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert_published_never_dispatched(refused, surface)
    assert "replay" not in later
    assert (later["outcome"], later["dispatched"]) == ("unknown", True)
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _CI_ROW, code),
                                                    (authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert [i.label for i in w.invokes] == [label] and w.clicks == []
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (refused, later)}) == 2


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_click_invoke_refused_after_an_applied_act_over_the_mcp_transport_admits_the_identical_retry(
        tmp_path, monkeypatch, surface):
    """Genuine history first: Logo - no pattern - is clicked at its centre by
    the coordinate tier and applied in the same MCP session (its coordinates
    admitted), then Save's act is refused (the host re-attaches while its
    InvokePattern is handed over, and its fallback's pointer guard refuses
    for the same reason), then the identical act is sent again. The applied
    act stays applied; the refused one publishes a clean, never-dispatched
    miss of its own, so neither surface keeps it as an unsafe mutation: the
    identical act is admitted afresh and invokes Save once, its outcome
    unknown as nothing acknowledges what that Invoke returned."""
    w = _ci_world(tmp_path, monkeypatch)
    w.during[_CI_SAVE] = _mi_session_reattach
    applied, refused, identical = _ci_mcp_acts(w, tmp_path, monkeypatch, surface, [_CI_LOGO, _CI_SAVE, _CI_SAVE],
                                               admit_coordinates=True)
    assert (applied["outcome"], applied["dispatched"]) == ("applied", True)
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False) and "replay" not in refused
    assert_published_never_dispatched(refused, surface)
    assert "replay" not in identical and (identical["outcome"], identical["dispatched"]) == ("unknown", True)
    assert [tuple(row) for row in w.admissions] == [
        (authority.POINTER_BUTTON, _TG_CLICK_ROW, _MI_ADMITTED),
        (authority.UIA_INVOKE, _CI_ROW, authority.AUTHORITY_DISPLACED),
        (authority.POINTER_BUTTON, _TG_CLICK_ROW, authority.AUTHORITY_DISPLACED),
        (authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert [i.label for i in w.invokes] == [_CI_SAVE] and [c.label for c in w.clicks] == [_CI_LOGO]
    assert w.commands == ["click:Logo", "invoke:Save"]
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (applied, refused, identical)}) == 3


#: how Invoke fails on the first act -> what reached Save
_CI_MCP_ENTERED = {"failed_before_its_command": ("before_command", []), "lost_its_reply": ("after_command",
                                                                                            ["invoke:Save"])}


@pytest.mark.parametrize("case", sorted(_CI_MCP_ENTERED))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_click_invoke_entered_then_failed_over_the_mcp_transport_still_forbids_replay(
        tmp_path, monkeypatch, surface, case):
    """Genuine dispatch keeps its uncertainty: Invoke admitted and entered,
    failing before its command ran or running it and losing its reply, then
    its fallback refused by the preflight, leaves the act ``unknown``; both
    surfaces still answer the identical act as a duplicate and a different
    one as following unknown input - neither is admitted, and nothing more
    reaches the window."""
    w = _ci_world(tmp_path, monkeypatch)
    fault, commands = _CI_MCP_ENTERED[case]
    w.faults[_CI_SAVE] = fault
    first, identical, different = _ci_mcp_acts(w, tmp_path, monkeypatch, surface, [_CI_SAVE, _CI_SAVE, _CI_OPEN])
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert [i.label for i in w.invokes] == [_CI_SAVE] and w.clicks == [] and w.commands == commands
    assert (first["outcome"], first["dispatched"], first["execution"]["retry_safe"]) == ("unknown", True, False)
    assert _never_dispatched(first) is False
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)


@pytest.mark.parametrize("case", sorted(_CI_UNRESOLVED))
def test_click_invoke_entered_and_unresolved_through_a_session_act_never_clicks_its_fallback(
        tmp_path, monkeypatch, case):
    """The whole shipped route, with Save's fallback admissible (the
    coordinate validator admits its centre): ``act`` admits the click and
    Invoke is entered and fails - after its command ran, or before. The act
    stops there and nothing more reaches Save; the reply, its execution
    facts, the receipt and the journal read the uncertain act it is."""
    w = _ci_world(tmp_path, monkeypatch)
    fault, ran = _CI_UNRESOLVED[case]
    session = _ci_session(w, tmp_path, monkeypatch)
    _admit_coordinates(w.backend)
    w.faults[_CI_SAVE] = fault
    try:
        reply = session.process(_ci_act_command(_CI_SAVE))
    finally:
        session.close()
    assert w.commands == ["invoke:Save"] * ran and (w.fallbacks, w.clicks, w.stray) == ([], [], [])
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert (reply["outcome"], reply["dispatched"], reply["execution"]["retry_safe"]) == ("unknown", True, False)
    assert _never_dispatched(reply) is False
    receipt = reply["authorization"]
    assert receipt["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
    assert (receipt["retry_safe"], receipt["requested_mutation_applied"]) == (False, None)
    assert _mi_journal(tmp_path) == ["unknown"]


@pytest.mark.parametrize("case", sorted(_CI_UNRESOLVED))
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_click_invoke_entered_and_unresolved_over_the_mcp_transport_never_clicks_its_fallback(
        tmp_path, monkeypatch, surface, case):
    """The in-process MCP JSON-RPC loop on a WinBackend session whose
    coordinate validator admits Save's centre: the first act's Invoke is
    entered and fails, and the act ends ``unknown`` without its fallback.
    The same mutation stays unsafe on both surfaces - the identical act is
    answered as a duplicate - and, under the surfaces' configured guard, a
    different act as following unknown input; neither is admitted, and
    nothing more reaches the window."""
    w = _ci_world(tmp_path, monkeypatch)
    fault, ran = _CI_UNRESOLVED[case]
    w.faults[_CI_SAVE] = fault
    first, identical, different = _ci_mcp_acts(w, tmp_path, monkeypatch, surface, [_CI_SAVE, _CI_SAVE, _CI_OPEN],
                                               admit_coordinates=True)
    assert w.commands == ["invoke:Save"] * ran and (w.fallbacks, w.clicks, w.stray) == ([], [], [])
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert (first["outcome"], first["dispatched"], first["execution"]["retry_safe"]) == ("unknown", True, False)
    assert _never_dispatched(first) is False
    if surface == "agent":
        assert (first["postcondition"]["mutation_outcome"], first["postcondition"]["terminal"]) == ("unknown", True)
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)


# ── an entered Invoke that RETURNS acknowledges nothing ──────────────────────
#
# Past its admission and mark, Invoke is entered and returns: nothing, the
# pinned wrapper's False or True, an S_OK-like or a failing raw status, or an
# opaque status object. No qualified acknowledgement contract gives any of
# them meaning, so whether the click took effect is unresolved: the act ends
# in a typed ``unknown`` - an InputError of UiaMixin.click's own, with no
# provider exception behind it - never the applied ``pattern`` click and never
# a clean miss. No later tier runs, and the Invoke's leg, mark and
# may-have-applied row, the grant's consumption and every retry restriction
# stand through the executor, the receipt, the journal, the session, its
# text entry and plans, and both MCP surfaces. What the staged provider
# really did is the private recorder's oracle only; production never sees it.


class _CiStatus:
    """An opaque provider status object nothing in the cascade interprets."""


#: what an entered Invoke returns -> the value: _CI_RETURNS, an S_OK-like raw status and an opaque status object
_CI_UNINTERPRETED: Dict[str, Any] = {**_CI_RETURNS, "s_ok_status": 0, "opaque_status": _CiStatus()}


def _ci_unacknowledged(error: Optional[BaseException]) -> bool:
    """``error`` is the typed unknown UiaMixin.click raises for a returned
    Invoke: its own InputError, with no provider exception chained behind it
    (a normal return, not a native failure), the click's effect unknown."""
    return (type(error) is InputError and getattr(error, "outcome", None) == "unknown"
            and error.__cause__ is None and error.__context__ is None)


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("tier", sorted(_CI_LATER_TIERS))
@pytest.mark.parametrize("returned", sorted(_CI_UNINTERPRETED))
def test_click_invoke_returning_normally_publishes_its_requested_mutation_unknown(click_route, returned, tier,
                                                                                  owner):
    """Invoke admitted, entered and returning a value nothing qualifies, with
    the later tier - Save's coordinate fallback, Mute's TogglePattern -
    admissible: one Invoke, its one command, and nothing more reaches the
    window. The act is the typed unknown, not the applied pattern click: its
    leg and mark stand under the caller's owner and its may-have-applied row
    in the role the grant lists, the receipt keeps the uncertainty with the
    requested mutation unresolved and nothing retry-safe, the journal and
    the agent surface read it uncertain and terminal, and the spent grant
    refuses re-entry."""
    w = click_route
    label = _CI_LATER_TIERS[tier]
    w.returns[label] = _CI_UNINTERPRETED[returned]
    with _ci_grant(w, {"action": _ci_click(label)}) as context:
        with _request() as scope:
            run = _ci_act(w, label, owner=owner)
        published = _publish(w, run, context, scope)
    assert [i.label for i in run.invokes] == [label]
    assert (run.commands, run.selects, run.toggles, run.fallbacks, run.clicks, w.stray) == (
        [f"invoke:{label}"], [], [], [], [], [])
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert (run.after.legs, run.after.marks) == ([(_CI_INVOKE, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert run.after.ledger == [(_CI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert _ci_unacknowledged(run.error) and _ci_route(run.error) == _CI_ROUTE[:3]
    assert not run.ok and (run.entry["status"], run.entry["outcome"], run.entry.get("method")) == (
        "error", "unknown", None)
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "unknown", True, "unknown")
    authorization, execution = published["authorization"], published["execution"]
    assert authorization["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
    assert (authorization["retry_safe"], authorization["requested_mutation_applied"]) == (False, None)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    postcondition = _project_agent_result("act", dict(published))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"], postcondition["retry_allowed"]) == (
        "unknown", True, False)
    with pytest.raises(AuthorityRefusedError) as spent:
        with authority.executing(context):
            pass
    assert spent.value.code == authority.AUTHORITY_CONSUMED


@pytest.mark.parametrize("returned", ["false", "true"])
def test_click_invoke_returning_normally_reads_the_same_whether_or_not_its_command_ran(click_route, returned):
    """The pinned wrapper's True from an Invoke that ran nothing, and its
    False from one that ran its command: what Invoke returns is a reply,
    never proof of the click's effect either way. Production sees the same
    return in both histories and publishes the same uncertainty - True is
    never applied, False never a clean miss - while only the private
    recorder knows one command reached Save in one history and none in the
    other."""
    w = click_route
    seen = {}
    for history in ("ran_its_command", "ran_nothing"):
        w.returns[_CI_SAVE] = _CI_RETURNS[returned]
        if history == "ran_nothing":
            w.quiet.add(_CI_SAVE)
        with _ci_grant(w) as context:
            with _request() as scope:
                run = _ci_act(w)
            published = _publish(w, run, context, scope)
        authorization = published["authorization"]
        seen[history] = (run.commands, (
            _ci_unacknowledged(run.error), run.entry["outcome"], run.after.ledger, published["outcome"],
            published["journal_certainty"], authorization["uncertainty"], authorization["retry_safe"],
            authorization["requested_mutation_applied"]))
    assert (seen["ran_its_command"][0], seen["ran_nothing"][0]) == (["invoke:Save"], [])
    assert seen["ran_its_command"][1] == seen["ran_nothing"][1] == (
        True, "unknown", [(_CI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)], "unknown",
        "unknown", {"cause": _MI_UNREAD, "effects": [1]}, False, None)


def _ci_earlier_lost_invoke(w: SimpleNamespace) -> None:
    """An earlier click act of the same operation (Open) whose Invoke ran its command and lost its reply."""
    w.faults[_CI_OPEN] = "after_command"
    run = _ci_act(w, _CI_OPEN)
    assert run.entry["outcome"] == "unknown" and run.commands == ["invoke:Open"]


#: earlier activity of the same operation -> (how, the rows (role, outcome) it left)
_CI_EARLIER_RETURNING: Dict[str, tuple[Any, list[tuple[str, str]]]] = {
    **_CI_EARLIER_ENTERED,
    "invoke_lost_its_reply": (_ci_earlier_lost_invoke, [(authority.PRIMARY, authority.MAY_HAVE_APPLIED)]),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("earlier", sorted(_CI_EARLIER_RETURNING))
def test_click_invoke_returning_normally_after_earlier_activity_keeps_it_and_stays_unknown(click_route, earlier,
                                                                                           owner):
    """Genuine history first - an applied activation or click, an earlier
    Invoke that returned, or one that lost its reply - then Save's Invoke
    entered and returning True with its fallback admissible: the act stops
    at the Invoke, unknown. What came before keeps its marks, legs and rows
    exactly, ahead of the Invoke's own and under the owners that recorded
    them, and no latch appears that the history did not set; the request
    stays uncertain over all of it - its requested mutation unresolved,
    never retry-safe - and no earlier applied row answers for this click."""
    w = click_route
    prepare, rows = _CI_EARLIER_RETURNING[earlier]
    with _ci_grant(w) as context:
        with _request() as scope:
            prepare(w)
            before, sent = _mi_state(0), list(w.commands)
            w.returns[_CI_SAVE] = True
            run = _ci_act(w, owner=owner)
            whole = _mi_state(0)
        published = _publish(w, run, context, scope)
    assert (run.commands, run.fallbacks, run.clicks, w.stray) == (["invoke:Save"], [], [], [])
    assert w.commands == sent + run.commands
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert _ci_unacknowledged(run.error) and run.entry["outcome"] == "unknown"
    # What came before: kept exactly, ahead of the Invoke's own; no new latch.
    assert [(r[1], r[2]) for r in before.ledger] == rows
    assert whole.ledger == before.ledger + [(_CI_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert whole.legs == before.legs + [(_CI_INVOKE, YES, owner)]
    assert whole.marks == {o: (before.marks[o][0] + (o == owner), before.marks[o][1]) for o in (PRIMARY, AUXILIARY)}
    assert (before.latched, whole.latched) == (False, False)
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert published["execution"]["retry_safe"] is False and _never_dispatched(published) is False
    authorization = published["authorization"]
    assert authorization["applied_prefix"] == list(range(1, len(whole.ledger) + 1))
    assert authorization["uncertainty"]["effects"] == [
        index for index, r in enumerate(whole.ledger, 1) if r[2] == authority.MAY_HAVE_APPLIED]
    assert (authorization["retry_safe"], authorization["requested_mutation_applied"]) == (False, None)


@pytest.mark.parametrize("returned", ["false", "nothing", "true"])
def test_click_invoke_returning_normally_through_a_session_act_is_unknown_and_never_replayed(
        tmp_path, monkeypatch, returned):
    """The whole shipped route with a retry budget and Save's fallback
    admissible: ``act`` admits the click, Invoke is entered and returns, and
    the act is unknown - so the retry loop suppresses any replay and only
    observes. Save is invoked once and nothing else reaches the window; the
    reply, its execution facts, the receipt and the journal read the
    uncertain act it is."""
    w = _ci_world(tmp_path, monkeypatch)
    session = _ci_session(w, tmp_path, monkeypatch)
    _admit_coordinates(w.backend)
    w.returns[_CI_SAVE] = _CI_RETURNS[returned]
    try:
        reply = session.process({**_ci_act_command(_CI_SAVE), "retry": {"max": 2, "recover": True}})
    finally:
        session.close()
    assert w.commands == ["invoke:Save"] and (w.fallbacks, w.clicks, w.stray) == ([], [], [])
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert (reply["outcome"], reply["dispatched"]) == ("unknown", True)
    assert [attempt.get("replay_suppressed") for attempt in reply["attempts"]] == [True] and reply["retries"] == 0
    assert reply["reconciliation"]["observed"] is True
    execution, receipt = reply["execution"], reply["authorization"]
    assert (execution["primary"]["dispatched"], execution["unresolved_effects"], execution["retry_safe"]) == (
        True, True, False)
    assert receipt["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
    assert (receipt["retry_safe"], receipt["requested_mutation_applied"]) == (False, None)
    assert _mi_journal(tmp_path) == ["unknown"]


@pytest.mark.parametrize("returned", ["false", "true"])
@pytest.mark.parametrize("surface", ["agent", "full"])
def test_click_invoke_returning_normally_over_the_mcp_transport_forbids_the_identical_and_a_different_act(
        tmp_path, monkeypatch, surface, returned):
    """The in-process MCP JSON-RPC loop on a WinBackend session whose
    coordinate validator admits Save's centre: the first act's Invoke is
    entered and returns, and the act ends unknown without its fallback. Both
    surfaces then answer the identical act as a duplicate and a different
    act as following unknown input - neither admitted, nothing more reaching
    the window - while read-only tools are still served, with no replay of
    their own, and close still closes. That wider stop is the surfaces'
    unchanged configured guard meeting a truthful unknown."""
    w = _ci_world(tmp_path, monkeypatch)
    w.returns[_CI_SAVE] = _CI_RETURNS[returned]
    session = _ci_session(w, tmp_path, monkeypatch)
    _admit_coordinates(w.backend)
    server = McpSessionServer(session, tool_surface=surface)
    acts = [("act", {"mode": "best_effort", "action": _ci_click(label)}) for label in (_CI_SAVE, _CI_SAVE, _CI_OPEN)]
    reads = [("brief", {}), ("find", {"query": {"name": _CI_SAVE}}), ("observe", {})]
    try:
        frames = _mi_mcp(server, acts + reads + [("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == list(range(len(acts) + len(reads) + 2))
    first, identical, different = (json.loads(frames[index]["result"]["content"][0]["text"]) for index in (1, 2, 3))
    assert (first["outcome"], first["dispatched"], first["execution"]["retry_safe"]) == ("unknown", True, False)
    assert _never_dispatched(first) is False
    if surface == "agent":
        assert (first["postcondition"]["mutation_outcome"], first["postcondition"]["terminal"]) == ("unknown", True)
    else:
        assert first["authorization"]["requested_mutation_applied"] is None
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)
    for index in range(len(acts) + 1, len(acts) + len(reads) + 1):
        result = frames[index]["result"]
        assert result.get("isError") is not True and "replay" not in json.loads(result["content"][0]["text"])
    assert "result" in frames[len(acts) + len(reads) + 1]
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_INVOKE, _CI_ROW, _MI_ADMITTED)]
    assert [i.label for i in w.invokes] == [_CI_SAVE] and w.commands == ["invoke:Save"]
    assert (w.fallbacks, w.clicks, w.stray) == ([], [], [])


class _CiNotesValue:
    """The Notes edit's UIA ValuePattern provider: SetValue writes, and what it wrote reaches the control."""

    def __init__(self, w: SimpleNamespace) -> None:
        self._w = w
        self.Value = ""
        self.IsReadOnly = False

    def SetValue(self, text: str) -> None:
        self.Value = text
        self._w.commands.append(f"set_value:Notes:{text}")


class _CiTypeBackend(_MiBackend):
    """The session backend whose tree snapshot - what an observation's scene is built from - holds the Notes
    edit and the Save button."""

    def snapshot_tree(self) -> Any:
        return {"controls": [
            {"automation_id": "notes", "name": "Notes", "role": "edit", "enabled": True,
             "bbox": {"left": 10, "top": 50, "width": 220, "height": 40}},
            {"automation_id": "save", "name": _CI_SAVE, "role": "button", "enabled": True,
             "bbox": {"left": 10, "top": 20, "width": 20, "height": 20}}]}


@pytest.mark.parametrize("returned", ["false", "true"])
def test_click_invoke_returning_normally_as_a_type_submit_keeps_the_text_written_before_it(
        tmp_path, monkeypatch, returned):
    """``type`` writes Notes through its ValuePattern, verified by readback,
    and submits with Save's button, whose Invoke is entered and returns. The
    written text stays applied in the receipt ahead of the Invoke's
    may-have-applied row; only the submit is unknown, so the whole type is
    uncertain - its requested mutation unresolved, never retry-safe, the
    journal and the agent surface reading it unknown and terminal."""
    from src.backends.win import text as native

    w = _ci_world(tmp_path, monkeypatch)
    notes = _FakeControl(name="Notes", automation_id="notes", control_type="EditControl", class_name="Edit",
                         rect=_FakeRect(10, 50, 230, 90), hwnd=0)
    value = _CiNotesValue(w)
    setattr(notes, "GetValuePattern", lambda: value)
    backend = _CiTypeBackend()
    backend._window = _FakeControl(name="Editor", control_type="WindowControl", class_name="Window",
                                   children=[_CiControl(w, _CI_SAVE), notes], hwnd=11)
    backend.window_generation = 1
    monkeypatch.setattr(native, "_native_pid", lambda hwnd: 42)
    monkeypatch.setattr(native, "_USER32", None)
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    monkeypatch.setattr(session, "_update_topology_guard", lambda *, force=False: False)
    w.returns[_CI_SAVE] = _CI_RETURNS[returned]
    try:
        session.process({"command": "observe"})
        reply = session.process({"command": "type", "mode": "best_effort", "query": {"name": "Notes", "role": "edit"},
                                 "text": "hello", "submit": {"button": {"name": _CI_SAVE, "role": "button"}},
                                 "settle": 0})
    finally:
        session.close()
    assert w.commands == ["set_value:Notes:hello", "invoke:Save"] and value.Value == "hello"
    assert reply["status"] == "error"
    enter, submit = reply["enter"], reply["submit"]
    assert (enter["status"], enter["outcome"], enter["verified"], enter["readback"]) == ("ok", "applied", True, "hello")
    assert (submit["kind"], submit["result"]["status"], submit["result"]["outcome"]) == ("button", "error", "unknown")
    receipt = reply["authorization"]
    assert [(e["kind"], e["role"], e["outcome"]) for e in receipt["effects"]] == [
        (authority.UIA_VALUE, authority.PRIMARY, authority.APPLIED),
        (authority.UIA_INVOKE, authority.PRIMARY, authority.MAY_HAVE_APPLIED)]
    assert receipt["uncertainty"] == {"cause": _MI_UNREAD, "effects": [2]}
    assert (receipt["retry_safe"], receipt["requested_mutation_applied"]) == (False, None)
    assert (reply["execution"]["unresolved_effects"], reply["execution"]["retry_safe"]) == (True, False)
    postcondition = _project_agent_result("type", dict(reply))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    assert [r["outcome_certainty"] for r in journal if r.get("type") == "dispatch_finished"
            and r.get("command") == "type"] == ["unknown"]


#: plan -> (its steps, the control whose Invoke returns True, what reached the window, the step it stopped at).
#: Logo's coordinate click is refused by the session's own preflight (its topology is never refreshed here).
_CI_PLANS: Dict[str, tuple[list[Dict[str, Any]], str, list[str], str]] = {
    "the_uncertain_step_stops_the_plan": (
        [{"step_id": "save", "action": _ci_click(_CI_SAVE)}, {"step_id": "open", "action": _ci_click(_CI_OPEN)}],
        _CI_SAVE, ["invoke:Save"], "save"),
    "an_uncertain_recovery_is_never_retried_over": (
        [{"step_id": "logo", "action": _ci_click(_CI_LOGO),
          "on_error": {"action": _ci_click(_CI_OPEN), "max_retries": 2, "re_observe": False}}],
        _CI_OPEN, ["invoke:Open"], "logo"),
}


@pytest.mark.parametrize("plan", sorted(_CI_PLANS))
def test_click_invoke_returning_normally_inside_a_plan_stops_it_without_a_retry(tmp_path, monkeypatch, plan):
    """``perform`` over the session: a click whose Invoke returns - a plan
    step itself, or the on_error recovery of a step whose coordinate click
    the preflight refused - is unknown, and that stops the plan where it is.
    No later step and no retry of the refused step runs over it, and the
    uncertain Invoke is never sent twice."""
    w = _ci_world(tmp_path, monkeypatch)
    steps, label, commands, stopped_at = _CI_PLANS[plan]
    w.returns[label] = True
    session = _ci_session(w, tmp_path, monkeypatch)
    try:
        reply = session.process({"command": "perform", "mode": "best_effort", "plan": {"steps": steps}})
    finally:
        session.close()
    assert w.commands == commands and (w.clicks, w.stray) == ([], [])
    assert [i.label for i in w.invokes] == [label]
    assert (reply["status"], reply["stopped_at"], reply["completed_steps"]) == ("unknown", stopped_at, [])
    assert reply["budget_used"]["steps_dispatched"] == 1
    (step,) = reply["steps"]
    assert (step["step_id"], step["status"]) == (stopped_at, "unknown")
    # The recovery ran once (Logo's plan) or never (Save's); no attempt retried the step over it.
    attempts = step.get("on_error_attempts") or []
    assert len(attempts) == (1 if label == _CI_OPEN else 0)
    assert all("retry_status" not in attempt for attempt in attempts)
    receipt = reply["authorization"]
    assert (receipt["retry_safe"], receipt["requested_mutation_applied"]) == (False, None)
    assert reply["execution"]["retry_safe"] is False


# ── a click's entered Toggle is applied only when its state reads back moved ──
#
# ``act click`` on a checkbox that takes the click and keeps
# its state (WinForms ``AutoCheck=false``) published ``applied`` and ``requested_mutation_applied: true`` while its
# own effect row said ``may_have_applied / provider_reply_not_interpreted``: the click cascade's TogglePattern arm
# returned ``pattern:toggle`` on any normal return, and the executor reads a normal return as applied. Toggle's
# return acknowledges nothing; the requested mutation of a click on a toggle control is its toggle state moving.
# The arm reads ``ToggleState`` before its leg is admitted and reads it back after the call: a reading that moved
# is the interpreted reply - its row applied, the act applied; a reading that did not move, or none at all, leaves
# the row may-have-applied and the act a typed ``unknown``, never applied and never a clean miss. As for the
# Invoke, an entered Toggle ends the cascade: no coordinate fallback runs after it, whatever it returned or raised.

#: a toggle state -> its name in the refusal
_CI_STATES = {0: "off", 1: "on", 2: "indeterminate"}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("state", sorted(_CI_STATES))
def test_click_toggle_whose_state_does_not_move_is_unknown_never_applied(click_route, state, owner):
    """Flag takes the click and keeps its state: Toggle is admitted, entered and
    returns, and the state read back has not moved. The act is the typed
    unknown - not the applied pattern click published earlier, and not a clean
    miss: the refusal says the requested state change did not happen and that
    nothing else the click did is known. Its row stays may-have-applied, the
    operation is latched, no fallback clicks, the receipt leaves the requested
    mutation unresolved and nothing retry-safe, and the journal reads it
    unknown."""
    w = click_route
    w.toggle_state[_CI_FLAG] = state
    w.stuck.add(_CI_FLAG)
    with _ci_grant(w, {"action": _ci_click(_CI_FLAG)}) as context:
        with _request() as scope:
            run = _ci_act(w, _CI_FLAG, owner=owner)
        published = _publish(w, run, context, scope)
    assert (run.commands, run.selects, run.invokes, run.fallbacks, run.clicks, w.stray) == (
        ["toggle:Flag"], [], [], [], [], [])
    assert w.toggle_state[_CI_FLAG] == state
    assert run.admissions == [(authority.UIA_INVOKE, _CI_TOGGLE_ROW, _MI_ADMITTED)]
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert f"still reads {_CI_STATES[state]}" in str(run.error)
    assert "the requested state change did not happen" in str(run.error)
    assert not run.ok and (run.entry["status"], run.entry["outcome"], run.entry.get("method")) == (
        "error", "unknown", None)
    assert (run.after.legs, run.after.marks) == ([(_TG_TOGGLE, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert run.after.ledger == [(_CI_TOGGLE_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert run.after.latched is True
    authorization = published["authorization"]
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert (authorization["requested_mutation_applied"], authorization["completion_source"]) == (
        None, "operation_verdict:unknown")
    assert authorization["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
    assert authorization["retry_safe"] is False and _never_dispatched(published) is False


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("state", sorted(_CI_STATES))
def test_click_toggle_whose_state_moves_is_applied_by_its_read_back(click_route, state, owner):
    """An ordinary checkbox: Toggle is entered and returns, and its state read
    back has moved (off to on, on to off, indeterminate to off). That reading
    is the interpreted reply: the row is applied under the read-back detail,
    the act is the applied pattern click, and the receipt agrees with its own
    row - the requested mutation applied, nothing uncertain, no latch."""
    w = click_route
    w.toggle_state[_CI_FLAG] = state
    with _ci_grant(w, {"action": _ci_click(_CI_FLAG)}) as context:
        with _request() as scope:
            run = _ci_act(w, _CI_FLAG, owner=owner)
        published = _publish(w, run, context, scope)
    assert (run.commands, run.fallbacks, run.clicks, w.stray) == (["toggle:Flag"], [], [], [])
    assert w.toggle_state[_CI_FLAG] == {0: 1, 1: 0, 2: 0}[state]
    assert run.ok and run.error is None and (run.entry["outcome"], run.entry["method"]) == (
        "applied", "pattern:toggle")
    assert (run.after.legs, run.after.marks) == ([(_TG_TOGGLE, YES, owner)], {**_MI_NOTHING, owner: (1, 0)})
    assert run.after.ledger == [(_CI_TOGGLE_CHANGED, authority.PRIMARY, authority.APPLIED, None)]
    assert run.after.latched is False
    authorization = published["authorization"]
    assert (authorization["requested_mutation_applied"], authorization["completion_source"],
            authorization["primary_outcome"], authorization["uncertainty"]) == (
        True, "operation_verdict", authority.APPLIED, None)


@pytest.mark.parametrize("when", ["before_the_click", "after_the_click"])
def test_click_toggle_whose_state_cannot_be_read_is_unknown(click_route, when):
    """No reading, no confirmation: ToggleState unreadable before the click
    (nothing to compare with) or only after it (nothing read back) leaves the
    act unknown - though here the control did change - its row
    may-have-applied, and no fallback clicks."""
    w = click_route
    (w.toggle_unreadable if when == "before_the_click" else w.toggle_unreadable_after).add(_CI_FLAG)
    with _ci_grant(w, {"action": _ci_click(_CI_FLAG)}) as context:
        with _request() as scope:
            run = _ci_act(w, _CI_FLAG)
        published = _publish(w, run, context, scope)
    assert (run.commands, run.fallbacks, run.clicks, w.stray) == (["toggle:Flag"], [], [], [])
    assert w.toggle_state[_CI_FLAG] == 1
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert ("could not be read before the click" if when == "before_the_click"
            else "could not be read back after it") in str(run.error)
    assert not run.ok and run.entry["outcome"] == "unknown"
    assert run.after.ledger == [(_CI_TOGGLE_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert published["authorization"]["requested_mutation_applied"] is None


@pytest.mark.parametrize("fault", ["raise_after_toggle", "raise_before_toggle"])
def test_click_toggle_entered_then_raising_reaches_no_coordinate_fallback(click_route, fault):
    """Toggle admitted and entered raises - after the control changed, or
    before: either way it may have run, so its error reaches the caller with
    its row may-have-applied and the operation latched, and Flag's coordinate
    fallback - admissible under the click's own grant and validator - is never
    asked: one command, no click. (The predecessor swallowed the error and
    clicked Flag's centre over a Toggle that may already have landed.)"""
    w = click_route
    w.toggle_faults[_CI_FLAG] = fault
    with _ci_grant(w, {"action": _ci_click(_CI_FLAG)}) as context:
        with _request() as scope:
            run = _ci_act(w, _CI_FLAG)
        published = _publish(w, run, context, scope)
    assert (run.commands, run.fallbacks, run.clicks, w.stray) == (["toggle:Flag"], [], [], [])
    assert type(run.error) is RuntimeError and str(run.error).startswith("UIA Toggle")
    assert not run.ok and run.entry["outcome"] == "unknown"
    assert run.after.ledger == [
        (_CI_TOGGLE_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, "RuntimeError after invocation")]
    assert run.after.latched is True
    assert published["authorization"]["requested_mutation_applied"] is None


def test_click_toggle_read_back_waits_out_a_provider_that_applies_late(click_route, monkeypatch):
    """A provider that moves its state only a few reads after Toggle returned
    (it applies asynchronously) is read back until it moves, inside the
    window: the act is applied, its row interpreted, Toggle entered once and
    nothing sent again while waiting."""
    w = click_route
    monkeypatch.setattr(uia_module, "_CLICK_READBACK_S", 5.0, raising=False)
    monkeypatch.setattr(uia_module, "_CLICK_READBACK_INTERVAL_S", 0.0, raising=False)
    w.toggle_lag[_CI_FLAG] = 3
    with _ci_grant(w, {"action": _ci_click(_CI_FLAG)}):
        with _request():
            run = _ci_act(w, _CI_FLAG)
    assert run.ok and (run.entry["outcome"], run.entry["method"]) == ("applied", "pattern:toggle")
    assert run.commands == ["toggle:Flag"] and [t.label for t in run.toggles] == [_CI_FLAG]
    # One read before the leg, then three that had not moved and the one that had.
    assert w.toggle_reads == [_CI_FLAG] * 5
    assert run.after.ledger == [(_CI_TOGGLE_CHANGED, authority.PRIMARY, authority.APPLIED, None)]


@pytest.mark.parametrize("stuck", [True, False], ids=["click_kept_its_state", "ordinary_checkbox"])
def test_click_toggle_through_a_session_act_publishes_applied_only_for_a_moved_state(tmp_path, monkeypatch, stuck):
    """The whole shipped route with a retry budget.
    Flag is toggled once and nothing else reaches the window. A
    Flag that kept its state is unknown in the reply, in its receipt (the
    requested mutation unresolved, operation_verdict:unknown, the uncertain
    row) and in the journal, and the retry loop only observes; a Flag that
    moved is applied, its receipt agreeing with its interpreted row."""
    w = _ci_world(tmp_path, monkeypatch)
    session = _ci_session(w, tmp_path, monkeypatch)
    _admit_coordinates(w.backend)
    if stuck:
        w.stuck.add(_CI_FLAG)
    try:
        reply = session.process({**_ci_act_command(_CI_FLAG), "retry": {"max": 2, "recover": True}})
    finally:
        session.close()
    assert w.commands == ["toggle:Flag"] and (w.fallbacks, w.clicks, w.stray) == ([], [], [])
    receipt = reply["authorization"]
    if stuck:
        assert (reply["status"], reply["outcome"], reply["dispatched"]) == ("error", "unknown", True)
        assert [attempt.get("replay_suppressed") for attempt in reply["attempts"]] == [True] and reply["retries"] == 0
        assert (receipt["requested_mutation_applied"], receipt["completion_source"]) == (
            None, "operation_verdict:unknown")
        assert receipt["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
        assert [(e["detail"], e["outcome"]) for e in receipt["effects"]] == [
            (_CI_TOGGLE_ROW, authority.MAY_HAVE_APPLIED)]
        assert _mi_journal(tmp_path) == ["unknown"]
    else:
        assert (reply["status"], reply["outcome"]) == ("ok", "applied")
        assert (receipt["requested_mutation_applied"], receipt["completion_source"], receipt["primary_outcome"]) == (
            True, "operation_verdict", authority.APPLIED)
        assert receipt["uncertainty"] is None
        assert [(e["detail"], e["outcome"]) for e in receipt["effects"]] == [
            (_CI_TOGGLE_CHANGED, authority.APPLIED)]


# ── a click's entered Select is applied only when the item reads back selected (SelectionItem arm) ──
#
# The same mechanism as the Toggle arm, shown live on the installed predecessor pair with a list that refuses one
# selection inside the provider call (`act click Cherry` published
# applied / requested_mutation_applied true while Cherry did not stay selected, on router and bridge). The arm now
# reads the item's IsSelected back after Select returned: selected is the interpreted reply - row and act applied;
# anything else leaves the row may-have-applied and the act unknown. An entered Select ends the cascade: Item's
# InvokePattern - its default action, a second command - is never asked after it.


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_click_select_whose_item_does_not_stay_selected_is_unknown_never_applied(click_route, owner):
    """Item's application refuses the selection: Select is admitted, entered
    and returns, and Item still reads not selected. The act is the typed
    unknown, not the applied selection click: its row stays may-have-applied,
    the operation is latched, Item's Invoke tier and the coordinate fallback
    are never asked, and the receipt leaves the requested mutation
    unresolved."""
    w = click_route
    w.select_vetoed.add(_CI_ITEM)
    with _ci_grant(w, {"action": _ci_click(_CI_ITEM)}) as context:
        with _request() as scope:
            run = _ci_act(w, _CI_ITEM, owner=owner)
        published = _publish(w, run, context, scope)
    assert (run.commands, run.invokes, run.toggles, run.fallbacks, run.clicks, w.stray) == (
        ["select:Item"], [], [], [], [], [])
    assert run.admissions == [(authority.UIA_SELECTION, _CI_SELECT_ROW, _MI_ADMITTED)]
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert "still reads not selected" in str(run.error) and "the requested selection did not take" in str(run.error)
    assert not run.ok and (run.entry["status"], run.entry["outcome"], run.entry.get("method")) == (
        "error", "unknown", None)
    assert run.after.ledger == [(_CI_SELECT_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert run.after.latched is True
    authorization = published["authorization"]
    assert (authorization["requested_mutation_applied"], authorization["completion_source"]) == (
        None, "operation_verdict:unknown")
    assert authorization["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_click_select_whose_item_reads_selected_is_applied_by_its_read_back(click_route, owner):
    """Item selects: Select is entered and returns, and Item reads back
    selected - the interpreted reply. The row is applied under the read-back
    detail, the act is the applied selection click, and the receipt agrees
    with its row; Item's Invoke is never asked."""
    w = click_route
    with _ci_grant(w, {"action": _ci_click(_CI_ITEM)}) as context:
        with _request() as scope:
            run = _ci_act(w, _CI_ITEM, owner=owner)
        published = _publish(w, run, context, scope)
    assert (run.commands, run.invokes, run.fallbacks, run.clicks, w.stray) == (["select:Item"], [], [], [], [])
    assert w.selected_items == {_CI_ITEM}
    assert run.ok and run.error is None and (run.entry["outcome"], run.entry["method"]) == (
        "applied", "pattern:selection")
    assert run.after.ledger == [(_CI_SELECTED, authority.PRIMARY, authority.APPLIED, None)]
    assert run.after.latched is False
    authorization = published["authorization"]
    assert (authorization["requested_mutation_applied"], authorization["completion_source"],
            authorization["primary_outcome"], authorization["uncertainty"]) == (
        True, "operation_verdict", authority.APPLIED, None)


def test_click_select_whose_item_cannot_be_read_back_is_unknown(click_route):
    """No reading, no confirmation: Item selects, but its IsSelected cannot be
    read, so the act is unknown with its row may-have-applied, and no later
    tier is asked."""
    w = click_route
    w.select_unreadable.add(_CI_ITEM)
    with _ci_grant(w, {"action": _ci_click(_CI_ITEM)}):
        with _request():
            run = _ci_act(w, _CI_ITEM)
    assert (run.commands, run.invokes, run.fallbacks, run.clicks) == (["select:Item"], [], [], [])
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert "could not be read back" in str(run.error)
    assert run.after.ledger == [(_CI_SELECT_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]


def test_click_select_entered_then_raising_reaches_no_later_tier(click_route):
    """Select admitted and entered raises after the selection changed: it may
    have run, so its error reaches the caller with its row may-have-applied
    and the operation latched, and Item's InvokePattern - admissible under the
    click's own grant - is never asked. (The predecessor swallowed the error
    and invoked Item: a second command over a Select that had landed.)"""
    w = click_route
    w.select_faults[_CI_ITEM] = "raise_after_select"
    with _ci_grant(w, {"action": _ci_click(_CI_ITEM)}):
        with _request():
            run = _ci_act(w, _CI_ITEM)
    assert (run.commands, run.invokes, run.toggles, run.fallbacks, run.clicks) == (["select:Item"], [], [], [], [])
    assert type(run.error) is RuntimeError and str(run.error).startswith("UIA Select")
    assert not run.ok and run.entry["outcome"] == "unknown"
    assert run.after.ledger == [
        (_CI_SELECT_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, "RuntimeError after invocation")]
    assert run.after.latched is True


@pytest.mark.parametrize("vetoed", [True, False], ids=["selection_refused", "item_selected"])
def test_click_select_through_a_session_act_publishes_applied_only_for_a_selected_item(tmp_path, monkeypatch,
                                                                                       vetoed):
    """The whole shipped route with a retry budget: Item is selected once and
    nothing else reaches the window. A refused selection is unknown in the
    reply, its receipt and the journal, and the retry loop only observes; a
    selection that took is applied, its receipt agreeing with its row."""
    w = _ci_world(tmp_path, monkeypatch)
    session = _ci_session(w, tmp_path, monkeypatch)
    _admit_coordinates(w.backend)
    if vetoed:
        w.select_vetoed.add(_CI_ITEM)
    try:
        reply = session.process({**_ci_act_command(_CI_ITEM), "retry": {"max": 2, "recover": True}})
    finally:
        session.close()
    assert w.commands == ["select:Item"] and (w.invokes, w.fallbacks, w.clicks, w.stray) == ([], [], [], [])
    receipt = reply["authorization"]
    if vetoed:
        assert (reply["status"], reply["outcome"], reply["dispatched"]) == ("error", "unknown", True)
        assert [attempt.get("replay_suppressed") for attempt in reply["attempts"]] == [True] and reply["retries"] == 0
        assert (receipt["requested_mutation_applied"], receipt["completion_source"]) == (
            None, "operation_verdict:unknown")
        assert [(e["detail"], e["outcome"]) for e in receipt["effects"]] == [
            (_CI_SELECT_ROW, authority.MAY_HAVE_APPLIED)]
        assert _mi_journal(tmp_path) == ["unknown"]
    else:
        assert (reply["status"], reply["outcome"]) == ("ok", "applied")
        assert (receipt["requested_mutation_applied"], receipt["primary_outcome"], receipt["uncertainty"]) == (
            True, authority.APPLIED, None)
        assert [(e["detail"], e["outcome"]) for e in receipt["effects"]] == [(_CI_SELECTED, authority.APPLIED)]


# ── a click's Select on an item that already reads selected confirms nothing ──
#
# The read-back accepted "the clicked item reads IsSelected" as the interpreted reply. An item that already
# read selected before the call reads selected after it whether the provider acted on the Select, ignored it or
# refused it: the reading shows no transition, so it interprets nothing
# (``applied`` with the row ``item_selected`` and no change). The arm
# now reads IsSelected before its leg is admitted and acknowledges its row only on not-selected -> selected.


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_click_select_on_an_item_that_already_reads_selected_is_unknown_never_applied(click_route, owner):
    """Item already reads selected: Select is admitted, entered once and
    returns, and Item still reads selected - as it did before the call. The
    act is the typed unknown, not the applied selection click: the refusal
    says the reading shows no change, the row stays may-have-applied, the
    operation is latched, and neither Item's Invoke nor the coordinate
    fallback is asked."""
    w = click_route
    w.selected_items.add(_CI_ITEM)
    with _ci_grant(w, {"action": _ci_click(_CI_ITEM)}) as context:
        with _request() as scope:
            run = _ci_act(w, _CI_ITEM, owner=owner)
        published = _publish(w, run, context, scope)
    assert (run.commands, run.invokes, run.toggles, run.fallbacks, run.clicks, w.stray) == (
        ["select:Item"], [], [], [], [], [])
    assert w.selected_items == {_CI_ITEM}
    assert run.admissions == [(authority.UIA_SELECTION, _CI_SELECT_ROW, _MI_ADMITTED)]
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert "already read selected before the click" in str(run.error)
    assert not run.ok and (run.entry["status"], run.entry["outcome"], run.entry.get("method")) == (
        "error", "unknown", None)
    assert run.after.ledger == [(_CI_SELECT_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert run.after.latched is True
    authorization = published["authorization"]
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert (authorization["requested_mutation_applied"], authorization["completion_source"]) == (
        None, "operation_verdict:unknown")
    assert authorization["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}


def test_click_select_whose_item_cannot_be_read_before_the_click_is_unknown(click_route):
    """Nothing to compare with: Item's IsSelected cannot be read before the
    click and reads selected after it. The act is unknown - though here the
    item was in fact selected by it - with its row may-have-applied, and no
    later tier is asked."""
    w = click_route
    w.select_unreadable_before.add(_CI_ITEM)
    with _ci_grant(w, {"action": _ci_click(_CI_ITEM)}):
        with _request():
            run = _ci_act(w, _CI_ITEM)
    assert (run.commands, run.invokes, run.fallbacks, run.clicks) == (["select:Item"], [], [], [])
    assert w.selected_items == {_CI_ITEM}
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert "could not be read before the click" in str(run.error)
    assert not run.ok and run.entry["outcome"] == "unknown"
    assert run.after.ledger == [(_CI_SELECT_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]


# ── activate: an entered Invoke acknowledges nothing and ends the activation ──
#
# The click's Invoke arm reports an entered Invoke ``unknown`` and ends the cascade. UiaMixin.activate ran the
# same InvokePattern.Invoke over the same pre-classified may-have-applied row and returned ``pattern`` on any
# normal return - published ``applied`` / ``requested_mutation_applied: true`` beside ``unknown_completion`` -
# and an Invoke that raised after it was entered was swallowed and the control's centre clicked over it
# (``invoke:Save`` then ``click:Save``). activate now
# treats an entered Invoke exactly as the click does.

_CI_ACTIVATE_ROW = "uia.InvokePattern.Invoke:activate"


def _ci_activate(label: str) -> Dict[str, Any]:
    return {"type": "activate", "automation_id": _CI_CONTROLS[label][0]}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("returned", sorted(_CI_RETURNS))
def test_activate_whose_invoke_returns_is_unknown_never_applied(click_route, returned, owner):
    """Save's Invoke is admitted, entered once and returns - whatever it
    returns. Nothing interprets that reply, so the activation is the typed
    unknown, not the applied ``pattern`` activation: its row stays
    may-have-applied, no coordinate click follows, and the receipt leaves the
    requested mutation unresolved."""
    w = click_route
    w.returns[_CI_SAVE] = _CI_RETURNS[returned]
    with _ci_grant(w, {"action": _ci_activate(_CI_SAVE)}) as context:
        with _request() as scope:
            run = _ci_act(w, action=_ci_activate(_CI_SAVE), owner=owner)
        published = _publish(w, run, context, scope)
    assert (run.commands, [i.label for i in run.invokes], run.fallbacks, run.clicks, w.stray) == (
        ["invoke:Save"], [_CI_SAVE], [], [], [])
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ACTIVATE_ROW, _MI_ADMITTED)]
    assert type(run.error) is InputError and getattr(run.error, "outcome", None) == "unknown"
    assert "without a qualified acknowledgement that the activation took effect" in str(run.error)
    assert not run.ok and (run.entry["status"], run.entry["outcome"], run.entry.get("method")) == (
        "error", "unknown", None)
    assert run.after.ledger == [(_CI_ACTIVATE_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    authorization = published["authorization"]
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    assert (authorization["requested_mutation_applied"], authorization["completion_source"]) == (
        None, "operation_verdict:unknown")
    assert authorization["uncertainty"] == {"cause": _MI_UNREAD, "effects": [1]}
    assert authorization["retry_safe"] is False and _never_dispatched(published) is False


#: how an entered Invoke fails -> what reached Save
_CI_ACTIVATE_FAULTS = {"before_command": [], "after_command": ["invoke:Save"]}


@pytest.mark.parametrize("fault", sorted(_CI_ACTIVATE_FAULTS))
def test_activate_entered_then_raising_reaches_no_coordinate_fallback(click_route, fault):
    """Invoke admitted and entered raises - before its command ran, or after:
    either way it may have run, so its error reaches the caller with its row
    may-have-applied, and Save's coordinate click - admissible under the
    activation's own grant and validator - is never asked: at most the one
    command, no click. (The predecessor swallowed the error and clicked
    Save's centre: a second command over an Invoke that had run.)"""
    w = click_route
    w.faults[_CI_SAVE] = fault
    with _ci_grant(w, {"action": _ci_activate(_CI_SAVE)}) as context:
        with _request() as scope:
            run = _ci_act(w, action=_ci_activate(_CI_SAVE))
        published = _publish(w, run, context, scope)
    assert (run.commands, [i.label for i in run.invokes], run.fallbacks, run.clicks, w.stray) == (
        _CI_ACTIVATE_FAULTS[fault], [_CI_SAVE], [], [], [])
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ACTIVATE_ROW, _MI_ADMITTED)]
    assert type(run.error) is RuntimeError and str(run.error).startswith("UIA Invoke")
    assert not run.ok and run.entry["outcome"] == "unknown"
    assert run.after.ledger == [(_CI_ACTIVATE_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _MI_UNREAD)]
    assert (published["outcome"], published["authorization"]["requested_mutation_applied"]) == ("unknown", None)


def test_activate_whose_invoke_was_never_entered_still_falls_back_to_its_coordinate_click(click_route):
    """Preserved: the grant lists the pointer button and no uia.invoke, so the
    Invoke admission is refused - nothing of it exists - and the coordinate
    click, admitted on its own, clicks Save's centre once and holds exactly
    its own applied evidence."""
    w = click_route
    with _ci_grant(w, {"action": _ci_activate(_CI_SAVE)}) as context:
        _tg_withdraw_uia_invoke(context)
        with _request():
            run = _ci_act(w, action=_ci_activate(_CI_SAVE))
    assert run.admissions == [(authority.UIA_INVOKE, _CI_ACTIVATE_ROW, authority.AUTHORITY_EFFECT_UNLISTED),
                              (authority.POINTER_BUTTON, _TG_CLICK_ROW, _MI_ADMITTED)]
    assert (run.commands, run.invokes, [(c.point, c.label) for c in run.clicks], w.stray) == (
        ["click:Save"], [], [(_CI_CENTRE, _CI_SAVE)], [])
    assert run.ok and run.error is None and (run.entry["outcome"], run.entry["method"]) == ("applied", "coordinate")
    assert run.after.ledger == [(_TG_CLICK_ROW, authority.PRIMARY, authority.APPLIED, None)]


# ── focus, expand/collapse, set_value, select_row, select_combo: applied only on the state read back ──
#
# These
# sinks admitted their UIA leg with ``_dispatch_leg``, which pre-classifies a provider-reply row ``may_have_applied``
# before the call, and returned on any normal reply - so an act whose effect nothing interpreted was published
# ``applied`` / ``requested_mutation_applied: true`` beside its own uninterpreted row (and, for a provider that took
# the call and changed nothing, or whose state could not be read, ``applied`` outright); and each wrapped its entered
# primitive in ``try / except`` and went on to the control's centre (focus, expand/collapse, a row, a combo item) or
# to a ValuePattern write (after an entered RangeValue write) when it raised - a second command over a call that may
# have landed. Each sink now reads the state it is to change before its leg (a provider read), leaves a control that
# already holds the requested state alone, crosses its leg with ``_admit_leg`` / ``_crossing``, and acknowledges the
# row only when that state, read back, shows the requested transition; anything else is a typed ``unknown`` over the
# may-have-applied row, with the operation latched, and an entered call ends the sink. Each case runs one action
# through the executor into a real WinBackend; only the UIA providers, pyautogui, the coordinate validator and the
# host-observation reads stand in. The coordinate validator admits the fresh bbox centre, so a fallback click would
# really reach the pointer.

_SN_FILTER, _SN_THEME = "filter", "theme"
#: The rows' interpreted replies. Spelled here, not imported, so this file still runs against the predecessor.
_SN_FOCUS_GAINED = "uia.SetFocus:keyboard_focus_gained"
_SN_EXPANDED = "uia.ExpandCollapsePattern.Expand:expanded"
_SN_COLLAPSED = "uia.ExpandCollapsePattern.Collapse:collapsed"
_SN_VALUE_READ_BACK = "uia.ValuePattern.SetValue:value_read_back"
_SN_RANGE_READ_BACK = "uia.RangeValuePattern.SetValue:value_read_back"
_SN_SELECTED = "uia.SelectionItemPattern.Select:item_selected"


def _sn_apply(w: SimpleNamespace, verb: str, unreadable: str, effect: Any, transformed: Any = None) -> None:
    """Run a provider call's effect as the world's ``modes`` say for ``verb``:
    ``normal`` (the default), ``ignored`` (the call returns, nothing changes),
    ``raised`` (the effect lands, then the call raises: its reply is lost),
    ``unobservable`` (the effect lands, then every read of ``unreadable``
    raises) or ``transformed`` (another value is written)."""
    mode = w.modes.get(verb, "normal")
    if mode == "ignored":
        return
    (transformed if mode == "transformed" and transformed is not None else effect)()
    if mode == "unobservable":
        w.unreadable.add(unreadable)
    if mode == "raised":
        raise RuntimeError(f"UIA {verb} failed after the call was entered")


class _SnValue:
    """The Filter edit's ValuePattern."""

    def __init__(self, w: SimpleNamespace, key: str) -> None:
        self._w, self._key = w, key

    @property
    def Value(self) -> str:
        if f"{self._key}:value" in self._w.unreadable:
            raise RuntimeError("UIA Value could not be read")
        return self._w.values.get(self._key, "")

    def SetValue(self, value: Any) -> None:
        w, key = self._w, self._key
        w.commands.append(f"set_value:{key}")
        _sn_apply(w, "set_value", f"{key}:value", lambda: w.values.__setitem__(key, str(value)),
                  lambda: w.values.__setitem__(key, str(value).upper()))


class _SnRange:
    """The Filter edit's RangeValuePattern (when the world stages one)."""

    def __init__(self, w: SimpleNamespace, key: str) -> None:
        self._w, self._key = w, key

    @property
    def Value(self) -> float:
        if f"{self._key}:range" in self._w.unreadable:
            raise RuntimeError("UIA RangeValue could not be read")
        return float(self._w.ranges.get(self._key, 0.0))

    def SetValue(self, value: Any) -> None:
        w, key = self._w, self._key
        w.commands.append(f"set_range:{key}")
        _sn_apply(w, "set_range", f"{key}:range", lambda: w.ranges.__setitem__(key, float(value)),
                  lambda: w.ranges.__setitem__(key, float(value) + 1.0))


class _SnExpand:
    """The Theme combo's ExpandCollapsePattern."""

    def __init__(self, w: SimpleNamespace, key: str) -> None:
        self._w, self._key = w, key

    @property
    def ExpandCollapseState(self) -> int:
        if f"{self._key}:expand" in self._w.unreadable:
            raise RuntimeError("UIA ExpandCollapseState could not be read")
        return int(self._w.expanded.get(self._key, 0))

    def Expand(self) -> None:
        w, key = self._w, self._key
        w.commands.append(f"expand:{key}")
        _sn_apply(w, "expand", f"{key}:expand", lambda: w.expanded.__setitem__(key, 1))

    def Collapse(self) -> None:
        w, key = self._w, self._key
        w.commands.append(f"collapse:{key}")
        _sn_apply(w, "collapse", f"{key}:expand", lambda: w.expanded.__setitem__(key, 0))


class _SnSelect:
    """A combo item's SelectionItemPattern: Select replaces the combo's selection."""

    def __init__(self, w: SimpleNamespace, name: str) -> None:
        self._w, self._name = w, name

    @property
    def IsSelected(self) -> bool:
        if f"{self._name}:select" in self._w.unreadable:
            raise RuntimeError("UIA IsSelected could not be read")
        return self._name in self._w.selected

    def Select(self) -> bool:
        w, name = self._w, self._name
        w.commands.append(f"select:{name}")
        _sn_apply(w, "select", f"{name}:select", lambda: (w.selected.clear(), w.selected.add(name)))
        return True


class _SnRawSelection:
    """The combo's raw ``GetCurrentSelection`` array."""

    def __init__(self, w: SimpleNamespace) -> None:
        self._w = w

    def GetCurrentSelection(self) -> Any:
        names = sorted(self._w.selected)
        return SimpleNamespace(Length=len(names),
                               GetElement=lambda index: SimpleNamespace(CurrentName=names[index]))


class _SnControl(_FakeControl):
    """A control of the Editor window: the Filter edit (Value, optional
    RangeValue, keyboard focus), the Theme combo (ExpandCollapse, Selection)
    or one of its items (SelectionItem unless the world withholds it)."""

    def __init__(self, w: SimpleNamespace, key: str, name: str, control_type: str, *, rect: _FakeRect,
                 children: Optional[List[_FakeControl]] = None) -> None:
        self._w, self.key = w, key
        super().__init__(name=name, automation_id=key, control_type=control_type, class_name=control_type,
                         rect=rect, children=children)

    @property  # type: ignore[override]
    def HasKeyboardFocus(self) -> bool:
        if f"{self.key}:focus" in self._w.unreadable:
            raise RuntimeError("UIA HasKeyboardFocus could not be read")
        return self._w.focus == self.key

    @HasKeyboardFocus.setter
    def HasKeyboardFocus(self, value: bool) -> None:
        if value:
            self._w.focus = self.key

    def SetFocus(self) -> None:
        w = self._w
        w.commands.append(f"set_focus:{self.key}")
        _sn_apply(w, "set_focus", f"{self.key}:focus", lambda: setattr(w, "focus", self.key))

    def GetValuePattern(self) -> Optional[Any]:
        return _SnValue(self._w, self.key) if self.ControlTypeName == "EditControl" else None

    def GetRangeValuePattern(self) -> Optional[Any]:
        return _SnRange(self._w, self.key) if self.ControlTypeName == "EditControl" and self._w.ranged else None

    def GetExpandCollapsePattern(self) -> Optional[Any]:
        return _SnExpand(self._w, self.key) if self.ControlTypeName == "ComboBoxControl" else None

    def GetSelectionPattern(self) -> Optional[Any]:
        return SimpleNamespace(pattern=_SnRawSelection(self._w)) if self.ControlTypeName == "ComboBoxControl" else None

    def GetSelectionItemPattern(self) -> Optional[Any]:
        if self.ControlTypeName != "ListItemControl" or self.Name in self._w.no_select_item:
            return None
        return _SnSelect(self._w, self.Name)


#: The fresh bounding-box centres of Filter, Theme and its Dark Mode item.
_SN_CENTRES = {(60, 45): _SN_FILTER, (60, 105): _SN_THEME, (60, 165): "Dark Mode"}


def _sn_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The seams: pyautogui, whose click lands on the control under the point
    (a combo item is selected by it) and whose every other call is stray
    input; the providers' live state; and the backend's read-back window
    closed (zero) unless a case widens it."""
    w = SimpleNamespace(backend=None, executor=None, commands=[], clicks=[], stray=[], modes={}, unreadable=set(),
                        focus=None, values={_SN_FILTER: ""}, ranges={_SN_FILTER: 0.0}, ranged=False, expanded={},
                        selected={"Default"}, no_select_item=set(), click_selects=True, since=0, generation=1,
                        provider_generation=1,
                        trace=tmp_path / "trace.jsonl", journal=tmp_path / "runjournal.jsonl")
    monkeypatch.setattr(uia_module, "_CLICK_READBACK_S", 0.0, raising=False)

    def click(*, x: int, y: int, **options: Any) -> None:
        target = _SN_CENTRES.get((x, y))
        w.clicks.append(target)
        if target == "Dark Mode" and w.click_selects:
            w.selected.clear()
            w.selected.add("Dark Mode")

    def stray(name: str) -> Any:
        return lambda *args, **kwargs: w.stray.append(name)

    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(
        click=click, moveTo=stray("moveTo"), dragTo=stray("dragTo"), hotkey=stray("hotkey"),
        typewrite=stray("typewrite"), press=stray("press"), scroll=stray("scroll")))
    items = [_SnControl(w, f"theme:{name}", name, "ListItemControl", rect=_FakeRect(10, 120 + 40 * i, 110, 130 + 40 * i))
             for i, name in enumerate(("Default", "Dark Mode"))]
    window = _FakeControl(name="Editor", control_type="WindowControl", class_name="Window", hwnd=11, children=[
        _SnControl(w, _SN_FILTER, "Filter", "EditControl", rect=_FakeRect(10, 20, 110, 70)),
        _SnControl(w, _SN_THEME, "Theme", "ComboBoxControl", rect=_FakeRect(10, 90, 110, 120), children=items)])
    backend = _MiBackend()
    backend._window = window
    backend.window_generation = 1
    _admit_coordinates(backend)
    w.backend = backend
    return w


@pytest.fixture
def sink_route(tmp_path, monkeypatch):
    """The executor over a real WinBackend attached to the Editor window."""
    w = _sn_world(tmp_path, monkeypatch)
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _sn_run(w: SimpleNamespace, action: Dict[str, Any]) -> tuple[SimpleNamespace, Dict[str, Any]]:
    """One action, validated and run by the executor inside its own act grant
    and request scope: its verdict, the commands and clicks it caused, the
    scope's slice after it - and what the session publishes for it."""
    step = validate_script({"actions": [dict(action)]})[0]
    commands, clicks = len(w.commands), len(w.clicks)
    with _mi_grant(w, request={"action": dict(action)}) as context:
        with _request() as scope:
            w.since = len(scope)
            ok = w.executor._run_one(step, 0)
            entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
            run = SimpleNamespace(ok=ok, entry=entry, commands=w.commands[commands:], clicks=w.clicks[clicks:],
                                  after=_mi_state(w.since))
        published = _publish(w, run, context, scope)
    return run, published


#: sink -> (the action, how the world is staged before it, the provider verb the arm acts on, the commands the act
#: sends when the call is entered, and the acknowledged rows of a confirmed act)
_SN_SINKS: Dict[str, tuple[Dict[str, Any], Any, str, List[str], List[str]]] = {
    "focus": ({"type": "focus", "automation_id": _SN_FILTER}, None, "set_focus", ["set_focus:filter"],
              [_SN_FOCUS_GAINED]),
    "expand": ({"type": "expand", "automation_id": _SN_THEME}, None, "expand", ["expand:theme"], [_SN_EXPANDED]),
    "collapse": ({"type": "collapse", "automation_id": _SN_THEME},
                 lambda w: w.expanded.__setitem__(_SN_THEME, 1), "collapse", ["collapse:theme"], [_SN_COLLAPSED]),
    "set_value": ({"type": "set_value", "automation_id": _SN_FILTER, "value": "x"}, None, "set_value",
                  ["set_value:filter"], [_SN_VALUE_READ_BACK]),
    "set_value_range": ({"type": "set_value", "automation_id": _SN_FILTER, "value": "5"},
                        lambda w: setattr(w, "ranged", True), "set_range", ["set_range:filter"],
                        [_SN_RANGE_READ_BACK]),
    "select_row": ({"type": "select_row", "automation_id": _SN_THEME, "row_text": "Dark Mode"}, None, "select",
                   ["select:Dark Mode"], [_SN_SELECTED]),
    "select_combo": ({"type": "select_combo", "automation_id": _SN_THEME, "value": "Dark Mode"}, None, "select",
                     ["expand:theme", "select:Dark Mode"], [_SN_EXPANDED, _SN_SELECTED]),
}


def _sn_stage(w: SimpleNamespace, sink: str) -> tuple[Dict[str, Any], str, List[str], List[str]]:
    action, stage, verb, commands, rows = _SN_SINKS[sink]
    if stage is not None:
        stage(w)
    return action, verb, commands, rows


@pytest.mark.parametrize("sink", sorted(_SN_SINKS))
def test_uia_sink_whose_state_reads_back_as_requested_is_applied_with_its_row_acknowledged(sink_route, sink):
    """The call is entered once and the state it was to change reads back as
    requested: that reading is the interpreted reply, so the row is applied
    under the read-back detail and the receipt agrees with it - the requested
    mutation applied, the primary outcome applied, nothing uncertain, no
    latch, no click. (Earlier: ``applied`` beside the uninterpreted
    may-have-applied row and ``unknown_completion``.)"""
    w = sink_route
    action, _, commands, rows = _sn_stage(w, sink)
    run, published = _sn_run(w, action)
    assert run.ok and run.entry["outcome"] == "applied", run.entry
    assert (run.commands, run.clicks, w.stray) == (commands, [], [])
    assert [(detail, outcome) for detail, _, outcome, _ in run.after.ledger] == [(r, authority.APPLIED) for r in rows]
    assert run.after.latched is False
    receipt = published["authorization"]
    assert (receipt["requested_mutation_applied"], receipt["primary_outcome"], receipt["uncertainty"]) == (
        True, authority.APPLIED, None)


@pytest.mark.parametrize("arm", ["ignored", "unobservable", "transformed"])
@pytest.mark.parametrize("sink", sorted(_SN_SINKS))
def test_uia_sink_whose_state_does_not_read_back_as_requested_is_unknown_never_applied(sink_route, sink, arm):
    """The call is entered once and returns, but the state it was to change
    does not read back as requested - the provider took the call and kept its
    state, wrote another value, or refuses every read afterwards. The act is a
    typed ``unknown`` over the call's may-have-applied row, the operation is
    latched, nothing else is sent and nothing is clicked. (Before: a
    provider that ignored a combo's Select, or whose focus, expansion or row
    selection could not be read back, was published ``applied``.)"""
    if arm == "transformed" and sink not in ("set_value", "set_value_range"):
        pytest.skip("only a value write can write another value")
    w = sink_route
    action, verb, commands, rows = _sn_stage(w, sink)
    w.modes[verb] = arm
    run, published = _sn_run(w, action)
    assert not run.ok and (run.entry["status"], run.entry["outcome"]) == ("error", "unknown"), run.entry
    assert (run.commands, run.clicks, w.stray) == (commands, [], [])
    assert run.after.ledger[-1][2] == authority.MAY_HAVE_APPLIED
    assert [outcome for _, _, outcome, _ in run.after.ledger[:-1]] == [authority.APPLIED] * (len(rows) - 1)
    assert run.after.latched is True
    receipt = published["authorization"]
    assert (published["outcome"], receipt["requested_mutation_applied"]) == ("unknown", None)
    assert receipt["retry_safe"] is False


@pytest.mark.parametrize("sink", sorted(_SN_SINKS))
def test_uia_sink_whose_call_raised_after_entry_ends_there(sink_route, sink):
    """The call is entered, its effect lands and it raises (its reply lost).
    It may have run, so its error reaches the caller and the sink ends: no
    coordinate click on the control's centre, no ValuePattern write after the
    RangeValue write, nothing else is sent. The act is ``unknown`` over the
    call's may-have-applied row, latched. (Earlier the error was
    swallowed and a second command followed.)"""
    w = sink_route
    action, verb, commands, rows = _sn_stage(w, sink)
    w.modes[verb] = "raised"
    run, published = _sn_run(w, action)
    assert not run.ok and run.entry["outcome"] == "unknown", run.entry
    assert f"UIA {verb} failed after the call was entered" in run.entry["error"]
    assert (run.commands, run.clicks, w.stray) == (commands, [], [])
    assert run.after.ledger[-1][2:] == (authority.MAY_HAVE_APPLIED, "RuntimeError after invocation")
    assert run.after.latched is True
    assert (published["outcome"], published["authorization"]["requested_mutation_applied"]) == ("unknown", None)


#: sink -> how the world already holds the requested state
_SN_ALREADY: Dict[str, Any] = {
    "focus": lambda w: setattr(w, "focus", _SN_FILTER),
    "expand": lambda w: w.expanded.__setitem__(_SN_THEME, 1),
    "collapse": lambda w: w.expanded.__setitem__(_SN_THEME, 0),
    "set_value": lambda w: w.values.__setitem__(_SN_FILTER, "x"),
    "set_value_range": lambda w: w.ranges.__setitem__(_SN_FILTER, 5.0),
    "select_row": lambda w: (w.selected.clear(), w.selected.add("Dark Mode")),
    "select_combo": lambda w: (w.selected.clear(), w.selected.add("Dark Mode")),
}


@pytest.mark.parametrize("sink", sorted(_SN_SINKS))
def test_uia_sink_already_in_the_requested_state_sends_nothing(sink_route, sink):
    """The control already holds the requested state: nothing is sent, no
    leg or row exists, and the act reports the state it read - a satisfied
    target state, not a demonstrated mutation (the receipt's
    ``requested_mutation_applied`` stays null, unsupported by effects), as a
    ``toggle checked=...`` whose state already holds always did. (Previously
    focus, set_value, select_row and select_combo sent their call again and
    published ``applied`` beside its uninterpreted row.)"""
    w = sink_route
    action, _, _, _ = _sn_stage(w, sink)
    _SN_ALREADY[sink](w)
    run, published = _sn_run(w, action)
    assert run.ok and run.entry["outcome"] == "applied", run.entry
    assert str(run.entry["method"]).startswith("noop:")
    assert (run.commands, run.clicks, w.stray, run.after.legs, run.after.ledger) == ([], [], [], [], [])
    receipt = published["authorization"]
    assert (receipt["requested_mutation_applied"], receipt["completion_source"]) == (
        None, "operation_verdict:unsupported_by_effects")


def test_select_combo_whose_item_is_missing_collapses_only_what_it_expanded(sink_route):
    """The value is not among the expanded combo's items: the Expand this
    operation entered is collapsed again, both rows acknowledged on their
    read-back state, and the act is ``unknown`` - effects applied, nothing
    selected - never a clean miss. A combo that was already expanded is
    neither expanded nor collapsed by the act."""
    w = sink_route
    run, published = _sn_run(w, {"type": "select_combo", "automation_id": _SN_THEME, "value": "Midnight"})
    assert run.commands == ["expand:theme", "collapse:theme"] and w.expanded[_SN_THEME] == 0
    assert [(d, o) for d, _, o, _ in run.after.ledger] == [(_SN_EXPANDED, authority.APPLIED),
                                                            (_SN_COLLAPSED, authority.APPLIED)]
    assert not run.ok and run.entry["outcome"] == "unknown" and "not found" in run.entry["error"]
    w.expanded[_SN_THEME] = 1
    run, _ = _sn_run(w, {"type": "select_combo", "automation_id": _SN_THEME, "value": "Midnight"})
    assert (run.commands, run.after.ledger, w.expanded[_SN_THEME]) == ([], [], 1)
    assert not run.ok and run.entry["outcome"] == "not_applied"


@pytest.mark.parametrize("selected", [True, False], ids=["the_click_selects", "the_click_selects_nothing"])
def test_select_combo_item_clicked_at_its_centre_is_applied_only_when_the_combo_reads_the_value(sink_route,
                                                                                               selected):
    """An item with no SelectionItemPattern - never entered - is clicked at
    its centre; the click's own row is applied, and the act is ``applied``
    only when the combo's selection then reads the value, else ``unknown``.
    (Earlier the click was published ``applied`` unread.)"""
    w = sink_route
    w.no_select_item.add("Dark Mode")
    if not selected:
        w.click_selects = False  # the click lands and selects nothing
    run, _ = _sn_run(w, {"type": "select_combo", "automation_id": _SN_THEME, "value": "Dark Mode"})
    assert run.commands == ["expand:theme"]
    if selected:
        assert run.clicks == ["Dark Mode"] and run.ok and run.entry["outcome"] == "applied"
        return
    assert not run.ok and run.entry["outcome"] == "unknown" and "clicked at its centre" in run.entry["error"]


def test_focus_whose_set_focus_was_never_admitted_still_falls_back_to_its_coordinate_click(sink_route):
    """Preserved: the grant lists the pointer button and no uia.focus, so the
    SetFocus admission is refused - nothing of it exists - and the coordinate
    click, admitted on its own, clicks Filter's centre once and holds exactly
    its own applied row."""
    w = sink_route
    action = {"type": "focus", "automation_id": _SN_FILTER}
    step = validate_script({"actions": [dict(action)]})[0]
    with _mi_grant(w, request={"action": dict(action)}) as context:
        context.grant = dataclasses.replace(context.grant, allowed_effects=tuple(
            e for e in context.grant.allowed_effects if e.kind != authority.UIA_FOCUS))
        with _request() as scope:
            w.since = len(scope)
            ok = w.executor._run_one(step, 0)
            after = _mi_state(w.since)
    assert (w.commands, w.clicks) == ([], [_SN_FILTER])
    assert [(d, o) for d, _, o, _ in after.ledger] == [(_TG_CLICK_ROW, authority.APPLIED)]
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    assert ok is False and entry["outcome"] == "unknown"  # the click moves no keyboard focus in this world
