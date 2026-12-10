"""Omission-resistant Windows selection enforcement.

The escape these tests close: in the staged Notepad++ 8.7.1
Preferences dialog the clause-bearing replacement of the category list's
selection {General} by {Dark Mode} refused - and the very same click with only
its ``selection_replacement`` clause removed ran as a legacy click, entered
``SelectionItem.Select`` under a fresh, broader grant and published ``applied``.
Whether a request carries the clause is the caller's choice, so it can never be
what decides whether the protection applies.

In a session the protected-selection designation restricts,
these tests pin that the issuer's own protection state, carried with
every admitted operation to the Windows primitive guard, decides instead:

* the explicitly authorized, supported replacement still enters Select exactly
  once, and is published unknown;
* the same replacement with omitted, incomplete, substituted or weaker
  permission - another label, selector, carrier or route - enters nothing;
* an element effect enters only on a recipient a provider contract establishes
  outside the protected container (none exists on this build: fail closed),
  and input with no addressed recipient (a screen point, the keyboard focus)
  never enters;
* refusals leave no mark, leg or effect of their own, and no retry, fallback
  or later step continues the refused replacement;
* where a contract establishes a recipient outside the container and the
  effect boundary establishes its effects disjoint, and in an ungoverned
  session, behaviour is what it was;
* recipient authority is one element's, for the effects its gate
  named, in one operation, on the operation's one binding of the container -
  re-established at every entry, never carried to an element a provider
  hands back after an Expand, a scroll, a realization or a row lookup, and
  never past an activity that cost the binding (the countermodel:
  a pre-expansion combo authority entered Select on the protected list);
* a primitive its own guard refuses at entry - after its sink's
  gate established the recipient - is never recorded as invoked: no mark, leg
  or effect row of its own, while whatever entered before it keeps its own
  (the countermodel: a click's refused Select published
  ``dispatched`` and an unknown outcome);
* where a primitive lands never decides what the application does in
  response to it: an outside control's Invoke, a top-level window's focus or
  activation, its state or its termination enters only where the operation's
  effect boundary - a supported contract, re-read at the primitive's own entry
  - establishes its complete effects disjoint from the container; structural
  exclusion of the recipient is never that evidence, and a governed refusal
  with nothing entered publishes a refusal, never an applied switch (the
  outside-Invoke and top-level-focus callback
  countermodels, and the false-success window switch);
* a cleanup a governed session inherits with its backend - a live
  owned launch a trusted initializer handed over - refuses before any of its
  primitives is marked and before the owned tree's lifecycle changes, at the
  close's first WM_CLOSE as at each later primitive's own entry (the
  countermodel: the refused WM_CLOSE published
  ``dispatched`` and an unknown, retry-unsafe outcome), while a cleanup that
  needs no primitive still completes, an ungoverned cleanup enters as it did,
  and what genuinely entered before a refusal keeps its own evidence.

The route is the shipped one - the session's admission, the executor and the
real WinBackend - over staged UIA providers. Only the provider objects,
pyautogui, the coordinate authority, host-observation reads and the authority
clock stand in. The staged providers come with the fixture's own contracts,
which is what lets anything enter at all: nothing here is native evidence.
"""
from __future__ import annotations

import copy
import ctypes
import dataclasses
import io
import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Optional, Tuple

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win import WinBackend  # noqa: E402
from src.backends.win import _helpers as win_helpers  # noqa: E402
from src.backends.win import owned_process as win_owned  # noqa: E402
from src.backends.win import text as win_text  # noqa: E402
from src.backends.win import windows as win_windows  # noqa: E402
from src.mcp_server import McpSessionServer  # noqa: E402
from src.platform import authority  # noqa: E402
from src.platform.contracts import AuthorityRefusedError, CoordinateAuthorityError, WindowRef  # noqa: E402
from src.platform.dispatch_scope import (  # noqa: E402
    AUXILIARY, PRIMARY, YES, DispatchLeg, current_scope, mark, record_unresolved,
)
from src.session import DesktopSession  # noqa: E402

CANDIDATE = authority.PROTECTED_SELECTION_CANDIDATE
#: The published code of every protected-scope refusal (a wire value, pinned as callers read it).
REFUSED = "protected_selection_refused"
_KEY = "selection_replacement"

# ── The staged dialog ────────────────────────────────────────────────────────

_PID = 7104
_DIALOG, _LIST, _COMBO, _OK, _CHECK, _EDIT, _MENU = 0x40A1C, 0x40A3E, 0x40A52, 0x40A60, 0x40A62, 0x40A64, 0x40A66
_NOTES = 0x40A68
#: IDC_LIST_DLGTITLE's categories; General (selected) and Dark Mode are the ratified reference case.
_CATEGORIES = ("General", "Toolbar", "Tab Bar", "Dark Mode", "Margins/Border/Edge")
_THEMES = ("Default", "Dark Mode")


class _Rect:
    def __init__(self, left: int, top: int, right: int, bottom: int) -> None:
        self.left, self.top, self.right, self.bottom = left, top, right, bottom


class _Raw:
    """One ``IUIAutomationElement`` as a raw COM array or property hands it out."""

    def __init__(self, control: "_Control") -> None:
        self._control = control

    @property
    def CurrentProcessId(self) -> int:
        return self._control.ProcessId

    @property
    def CurrentNativeWindowHandle(self) -> Optional[int]:
        return self._control.NativeWindowHandle or None

    @property
    def CurrentName(self) -> str:
        return self._control.Name

    def GetRuntimeId(self) -> Tuple[int, ...]:
        return tuple(self._control.RuntimeId)


class _Array:
    def __init__(self, elements: List[_Raw]) -> None:
        self._elements = elements

    @property
    def Length(self) -> int:
        return len(self._elements)

    def GetElement(self, index: int) -> _Raw:
        return self._elements[index]


class _RawSelection:
    def __init__(self, container: "_Control") -> None:
        self._container = container

    def GetCurrentSelection(self) -> _Array:
        """The provider's own array, with any selected element the tree walk
        never shows (``w.hidden_selected``: one the wrapper could not convert)."""
        elements = [_Raw(child) for child in self._container.GetChildren() if child.selected()]
        w = self._container._w
        if self._container.key == "list" and w.hidden_selected:
            elements.append(_Raw(w.controls["list:<hidden>"]))
        return _Array(elements)


class _RawItem:
    def __init__(self, control: "_Control") -> None:
        self._control = control

    @property
    def CurrentIsSelected(self) -> int:
        return int(self._control.selected())

    @property
    def CurrentSelectionContainer(self) -> Optional[_Raw]:
        parent = self._control.parent
        return None if parent is None else _Raw(parent)


def _record(w: SimpleNamespace, verb: str, control: "_Control") -> None:
    """A provider command reached the staged dialog: the request scope and the
    grant at its ingress are kept beside it."""
    w.commands.append(f"{verb}:{control.key}")
    scope = current_scope()
    w.ingress.append(SimpleNamespace(command=f"{verb}:{control.key}", grant=authority.current_grant(),
                                     legs=[(leg["method"], leg["dispatched"], leg["ownership"])
                                           for leg in scope.provenance(limit=4096)] if scope is not None else []))


class _Item:
    """SelectionItemPattern: Select replaces its container's selection."""

    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control
        self.pattern = _RawItem(control)

    @property
    def IsSelected(self) -> bool:
        return self._control.selected()

    def Select(self) -> bool:
        w = self._w
        _record(w, "select", self._control)
        assert self._control.parent is not None
        chosen = w.selection[self._control.parent.key]
        chosen.clear()
        chosen.add(self._control.Name)
        return True


class _Selection:
    def __init__(self, container: "_Control") -> None:
        self.pattern = _RawSelection(container)


class _Expand:
    """ExpandCollapsePattern: Expand and Collapse change the control's state,
    kept in the world (``w.expanded``) so every read of the pattern - the
    sink's own read-back included - sees it."""

    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control

    @property
    def ExpandCollapseState(self) -> int:
        return int(self._w.expanded.get(self._control.key, 0))

    @ExpandCollapseState.setter
    def ExpandCollapseState(self, state: int) -> None:
        self._w.expanded[self._control.key] = int(state)

    def Expand(self) -> None:
        _record(self._w, "expand", self._control)
        self._w.expanded[self._control.key] = 1

    def Collapse(self) -> None:
        _record(self._w, "collapse", self._control)
        self._w.expanded[self._control.key] = 0


class _Invoke:
    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control

    def Invoke(self) -> bool:
        _record(self._w, "invoke", self._control)
        return True


class _Toggle:
    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control

    @property
    def ToggleState(self) -> int:
        return int(self._w.checked)

    def Toggle(self) -> None:
        _record(self._w, "toggle", self._control)
        self._w.checked = not self._w.checked


class _Value:
    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control
        self.IsReadOnly = False

    @property
    def Value(self) -> str:
        return self._w.values.get(self._control.key, "")

    def SetValue(self, value: Any) -> None:
        _record(self._w, "set_value", self._control)
        self._w.values[self._control.key] = str(value)


class _ScrollItem:
    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control

    def ScrollIntoView(self, waitTime: float = 0) -> bool:
        del waitTime
        _record(self._w, "scroll_into_view", self._control)
        return True


class _Realize:
    """VirtualizedItemPattern: realizing an item records, never selects."""

    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control

    def Realize(self, waitTime: float = 0) -> bool:
        del waitTime
        _record(self._w, "realize", self._control)
        return True


class _Scroll:
    """The list's ScrollPattern: scrolling records, never selects."""

    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control
        self.VerticallyScrollable, self.VerticalScrollPercent = True, 0.0

    def SetScrollPercent(self, horizontal: float, vertical: float, waitTime: float = 0) -> bool:
        _record(self._w, "set_scroll_percent", self._control)
        return True

    def Scroll(self, horizontal: Any, vertical: Any, waitTime: float = 0) -> bool:
        _record(self._w, "scroll", self._control)
        self.VerticalScrollPercent = 100.0
        return True


_SELECTION_ITEMS = ("ListItemControl",)
_SELECTION_CONTAINERS = ("ListControl", "ComboBoxControl")
#: The VirtualizedItemPattern id a case's UIA module publishes (the staged module publishes none).
_VIRTUALIZED = "virtualized_item"


class _Control:
    """A staged ``uiautomation.Control`` of the Preferences dialog."""

    def __init__(self, w: SimpleNamespace, key: str, name: str, control_type: str, *, runtime_id: List[int],
                 hwnd: int = 0, automation_id: str = "", class_name: str = "",
                 rect: Tuple[int, int, int, int] = (0, 0, 40, 18), children: Tuple["_Control", ...] = ()) -> None:
        self._w, self.key = w, key
        self.Name, self.ControlTypeName = name, control_type
        self.AutomationId, self.ClassName = automation_id, class_name
        self.ProcessId, self.NativeWindowHandle, self.RuntimeId = _PID, hwnd, list(runtime_id)
        self.IsEnabled, self.IsOffscreen, self.HasKeyboardFocus = True, False, False
        self.BoundingRectangle = _Rect(*rect)
        self.parent: Optional[_Control] = None
        self._children = list(children)
        for child in self._children:
            child.parent = self

    def selected(self) -> bool:
        assert self.parent is not None
        return self.Name in self._w.selection.get(self.parent.key, set())

    def GetRuntimeId(self) -> List[int]:
        return list(self.RuntimeId)

    def GetChildren(self) -> List["_Control"]:
        return list(self._children)

    def GetSelectionItemPattern(self) -> Optional[_Item]:
        return _Item(self._w, self) if self.ControlTypeName in _SELECTION_ITEMS else None

    def GetSelectionPattern(self) -> Optional[_Selection]:
        return _Selection(self) if self.ControlTypeName in _SELECTION_CONTAINERS else None

    def GetExpandCollapsePattern(self) -> Optional[_Expand]:
        return _Expand(self._w, self) if self.ControlTypeName == "ComboBoxControl" else None

    def GetScrollPattern(self) -> Optional[_Scroll]:
        return _Scroll(self._w, self) if self.ControlTypeName == "ListControl" else None

    def GetInvokePattern(self) -> Optional[_Invoke]:
        return _Invoke(self._w, self) if self.ControlTypeName in ("ButtonControl", "MenuItemControl") else None

    def GetTogglePattern(self) -> Optional[_Toggle]:
        return _Toggle(self._w, self) if self.ControlTypeName == "CheckBoxControl" else None

    def GetValuePattern(self) -> Optional[_Value]:
        return _Value(self._w, self) if self.ControlTypeName == "EditControl" else None

    def GetRangeValuePattern(self) -> None:
        return None

    def GetTextPattern(self) -> Optional[SimpleNamespace]:
        """A document's text: the only way to write it is the keyboard."""
        if self.ControlTypeName != "DocumentControl":
            return None
        return SimpleNamespace(DocumentRange=SimpleNamespace(GetText=lambda limit: self._w.values.get(self.key, "")))

    def GetScrollItemPattern(self) -> Optional[_ScrollItem]:
        return _ScrollItem(self._w, self) if self.ControlTypeName in _SELECTION_ITEMS else None

    def GetPattern(self, pattern_id: Any) -> Optional[_Realize]:
        if pattern_id == _VIRTUALIZED and self.ControlTypeName in _SELECTION_ITEMS:
            return _Realize(self._w, self)
        return None

    def SetFocus(self) -> bool:
        _record(self._w, "set_focus", self)
        for control in self._w.controls.values():
            control.HasKeyboardFocus = control is self
        return True

    def SendKeys(self, keys: str) -> None:
        _record(self._w, f"send_keys[{keys}]", self)


def _dialog(w: SimpleNamespace) -> _Control:
    """Preferences: the protected category listbox IDC_LIST_DLGTITLE (6002,
    General selected); beside it the Theme combo (Default selected) holding a
    same-named Dark Mode, an OK button, a checkbox, an edit, a Notes document
    only the keyboard can write, and a Help menu."""
    items = [_Control(w, f"list:{name}", name, "ListItemControl", runtime_id=[4, _LIST, index + 1],
                      rect=(20, 40 + 18 * index, 180, 56 + 18 * index)) for index, name in enumerate(_CATEGORIES)]
    listbox = _Control(w, "list", "", "ListControl", runtime_id=[42, _LIST], hwnd=_LIST, automation_id="6002",
                       class_name="ListBox", rect=(15, 35, 185, 400), children=tuple(items))
    themes = [_Control(w, f"combo:{name}", name, "ListItemControl", runtime_id=[4, _COMBO, index + 1],
                       rect=(220, 80 + 18 * index, 400, 96 + 18 * index)) for index, name in enumerate(_THEMES)]
    combo = _Control(w, "combo", "Theme", "ComboBoxControl", runtime_id=[42, _COMBO], hwnd=_COMBO,
                     automation_id="6113", class_name="ComboBox", rect=(220, 50, 400, 72), children=tuple(themes))
    ok = _Control(w, "ok", "OK", "ButtonControl", runtime_id=[42, _OK], hwnd=_OK, automation_id="1",
                  class_name="Button", rect=(400, 380, 470, 404))
    check = _Control(w, "check", "Enable", "CheckBoxControl", runtime_id=[42, _CHECK], hwnd=_CHECK,
                     automation_id="6201", class_name="Button", rect=(220, 120, 400, 140))
    edit = _Control(w, "edit", "Filter", "EditControl", runtime_id=[42, _EDIT], hwnd=_EDIT, automation_id="6202",
                    class_name="Edit", rect=(220, 150, 400, 170))
    notes = _Control(w, "notes", "Notes", "DocumentControl", runtime_id=[42, _NOTES], automation_id="6203",
                     class_name="RichDocument", rect=(220, 180, 400, 260))
    help_item = _Control(w, "help", "Help", "MenuItemControl", runtime_id=[42, _MENU, 1], rect=(60, 0, 100, 18))
    menu = _Control(w, "menu", "Application", "MenuBarControl", runtime_id=[42, _MENU], hwnd=_MENU,
                    rect=(0, 0, 560, 18), children=(help_item,))
    dialog = _Control(w, "dialog", "Preferences", "WindowControl", runtime_id=[42, _DIALOG], hwnd=_DIALOG,
                      class_name="#32770", rect=(0, 0, 560, 420),
                      children=(menu, listbox, combo, ok, check, edit, notes))
    # A list item the provider's selection array can report but the walk never shows.
    hidden = _Control(w, "list:<hidden>", "Recent Files History", "ListItemControl", runtime_id=[4, _LIST, 99])
    hidden.parent = listbox
    w.controls = {c.key: c for c in (dialog, menu, help_item, listbox, combo, ok, check, edit, notes, *items,
                                     *themes, hidden)}
    return dialog


def _within(control: Any, ancestor: Any) -> bool:
    node = control
    while node is not None:
        if node is ancestor:
            return True
        node = getattr(node, "parent", None)
    return False


class _ReplacementContract:
    """The fixture's selection contract: its invariant is the world's generation."""

    def __init__(self, w: SimpleNamespace) -> None:
        self._w, self._at = w, w.generation

    def holds(self) -> bool:
        return self._w.generation == self._at


class _ContainerContract:
    """The fixture's protected-container contract: it binds the
    designated resource to the staged category list, and establishes a control
    outside it when neither lies within the other. ``w.container`` stages its
    failures."""

    def __init__(self, w: SimpleNamespace, resource: Any) -> None:
        assert resource == CANDIDATE, "the gate asks the contract for the designated resource"
        self._w, self._at = w, w.generation

    def excludes(self, control: Any) -> bool:
        if self._w.container == "excludes_raises":
            raise RuntimeError("COMError: the element is not available")
        protected = self._w.controls["list"]
        return not _within(control, protected) and not _within(protected, control)

    def holds(self) -> bool:
        if self._w.container == "lost":
            return False
        return self._w.generation == self._at


#: The effect boundary a world stages when a case relies on outside effects entering: the outside controls
#: on whose every carrier a staged contract establishes the complete effects - whatever the dialog does in response -
#: disjoint from the category list. An explicit table, never derived from where a control lies: the list, its items and
#: the Preferences window itself are not in it. A world stages no boundary unless a case asks for one - as on this
#: build, where none exists - so whatever enters on a boundary is the case's staged evidence, never a default.
_ESTABLISHED: FrozenSet[Any] = frozenset({"ok", "check", "edit", "combo", "combo:Default", "combo:Dark Mode",
                                          "combo:edit", "help"})


class _EffectBoundary:
    """The fixture's effect boundary: a staged contract that
    establishes, for what ``w.boundary`` names - a fixture key (every carrier
    on that control) or a ``(key, method)`` pair (that carrier only) - that
    the complete effects on that recipient are disjoint from the category
    list. ``w.boundary_fault`` stages its failures: ``raises``,
    ``answers_none`` and ``answers_truthy`` give no answer; ``lapsed`` ends
    its lifetime."""

    def __init__(self, w: SimpleNamespace, resource: Any, binding: Any) -> None:
        assert resource == CANDIDATE, "the gate asks for the designated resource's effect boundary"
        assert isinstance(binding, _ContainerContract), "for the operation's own binding of that resource"
        self._w = w

    def disjoint(self, method: str, kind: str, recipient: Any) -> Any:
        del kind
        fault = self._w.boundary_fault
        if fault == "raises":
            raise RuntimeError("COMError: the effect contract is not available")
        key = getattr(recipient, "key", None)
        established = key in self._w.boundary or (key, method) in self._w.boundary
        if fault == "answers_none":
            return None
        if fault == "answers_truthy":
            return "disjoint" if established else ""
        return established

    def holds(self) -> bool:
        return self._w.boundary_fault != "lapsed"


class _HostBackend(WinBackend):
    """The real Windows backend. Only host-observation reads stand in."""

    window_id = str(_DIALOG)

    def get_window_info(self) -> Dict[str, Any]:
        return {"window_id": self.window_id, "title": "Preferences", "focused": True}

    def list_windows(self) -> Any:
        return []

    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((420, 560, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return []


class _Backend(_HostBackend):
    """The host backend over providers that come with the fixture's contracts:
    the selection contract (``w.supported``), the protected-container
    contract (``w.container``: ``None`` withholds it) and the effect boundary
    (``w.boundary``: ``None`` withholds it)."""

    _w: SimpleNamespace = SimpleNamespace(supported=False, container=None, boundary=None)

    def _selection_replacement_support(self, container: Any) -> Optional[_ReplacementContract]:
        return _ReplacementContract(self._w) if self._w.supported else None

    def _protected_container_support(self, resource: Any) -> Optional[_ContainerContract]:
        return _ContainerContract(self._w, resource) if self._w.container is not None else None

    def _protected_effect_support(self, resource: Any, binding: Any) -> Optional[_EffectBoundary]:
        return _EffectBoundary(self._w, resource, binding) if self._w.boundary is not None else None


def _world(monkeypatch: Any) -> SimpleNamespace:
    """The seams: pyautogui, whose every call is stray input; the OS process
    ownership and foreground reads native text entry makes; the authority
    clock; and an observer on every recorded admission a sink asks for."""
    w = SimpleNamespace(selection={"list": {"General"}, "combo": {"Default"}}, commands=[], ingress=[], stray=[],
                        admissions=[], checked=False, values={}, generation=0, supported=True,
                        container="supported", boundary=None, boundary_fault=None, clock=0.0, before=None,
                        reroute=None, handover=None, click=None, hidden_selected=False, raised=[], session=None,
                        node={}, controls={}, expanded={})

    def stray(name: str) -> Callable[..., Any]:
        def call(*args: Any, **kwargs: Any) -> Any:
            w.stray.append(name)
            return (0, 0) if name == "position" else None
        return call

    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(**{name: stray(name) for name in (
        "click", "moveTo", "dragTo", "hotkey", "typewrite", "write", "press", "keyDown", "keyUp", "scroll",
        "hscroll", "mouseDown", "mouseUp", "position", "failSafeCheck")}))
    monkeypatch.setattr(win_text, "_native_pid", lambda hwnd: _PID)
    monkeypatch.setattr(win_helpers, "_native_foreground_window", lambda: _DIALOG)
    now = authority.time.time
    monkeypatch.setattr(authority, "time", SimpleNamespace(time=lambda: now() + w.clock))
    require = authority.require_effect

    def observed(kind: str, **kwargs: Any) -> Any:
        if not kwargs.get("record", True):
            return require(kind, **kwargs)
        row = [kind, kwargs.get("detail", ""), "admitted"]
        w.admissions.append(row)
        try:
            return require(kind, **kwargs)
        except AuthorityRefusedError as refused:
            row[2] = refused.code
            raise

    monkeypatch.setattr(authority, "require_effect", observed)
    return w


@pytest.fixture
def staged(tmp_path: Path, monkeypatch: Any) -> Iterator[Callable[..., SimpleNamespace]]:
    """``staged(governed=..., backend=..., supported=..., container=...,
    boundary=...)`` -> a world whose session observed the dialog; every
    retained node is named by its fixture key in ``w.node``. Coordinates are
    admitted by the coordinate authority, so a coordinate route that is not
    refused really clicks. ``boundary`` is the effect boundary's table
    (``None``, the default, withholds it; :data:`_ESTABLISHED` stages the outside
    controls')."""
    sessions: List[DesktopSession] = []

    def make(*, governed: bool = True, backend: Optional[type] = None, supported: bool = True,
             container: Optional[str] = "supported", boundary: Optional[FrozenSet[Any]] = None,
             before_observe: Optional[Callable[[SimpleNamespace], None]] = None) -> SimpleNamespace:
        w = _world(monkeypatch)
        w.supported, w.container, w.boundary = supported, container, boundary
        host = (backend or _Backend)()
        setattr(host, "_w", w)
        host._window = _dialog(w)
        host.window_generation = 1
        # The UIA module's pattern ids: no item-container or virtualization provider in this dialog.
        host.uia = SimpleNamespace(PatternId=SimpleNamespace(VirtualizedItemPattern=None, ItemContainerPattern=None))
        if before_observe is not None:
            before_observe(w)
        w.out = tmp_path / f"session{len(sessions)}"
        kwargs: Dict[str, Any] = {"protected_selection": CANDIDATE} if governed else {}
        session = DesktopSession(host, w.out, settle=0, annotate=False, **kwargs)
        monkeypatch.setattr(session, "_update_topology_guard", lambda *, force=False: False)
        sessions.append(session)
        w.session = session
        session.process({"command": "observe"})
        for node_id, node in (session.scene or {}).get("nodes", {}).items():
            identity = node.get("uia_identity") or {}
            for key, control in w.controls.items():
                if identity.get("runtime_id") == control.RuntimeId:
                    w.node[key] = node_id
        host.set_coordinate_authority_validator(
            lambda *, action, points, capture: {"display_generation": 1, "topology_fingerprint": "test",
                                                "qualified": False})
        w.click = host.click

        def handed_over(**sel: Any) -> Any:
            # Inside the admitted operation: earlier activity a case stages,
            # or another backend entry it routes the operation to; the request
            # scope and the execution are kept as they stand when it returns.
            try:
                if w.before is not None:
                    w.before(w)
                if w.reroute is not None:
                    return w.reroute(w, host, sel)
                return w.click(**sel)
            except BaseException as exc:
                w.raised.append(exc)
                raise
            finally:
                w.handover = _scope_facts()

        setattr(host, "click", handed_over)
        return w

    yield make
    for session in sessions:
        if not session.closed:
            session.close()


# ── Requests ─────────────────────────────────────────────────────────────────


def _clause(w: SimpleNamespace) -> Dict[str, Any]:
    return {"container": {"target": w.node["list"]}, "initial_selection": [{"target": w.node["list:General"]}]}


def _replacement(w: SimpleNamespace) -> Dict[str, Any]:
    """The ratified reference operation: replace {General} by {Dark Mode} in C."""
    return {"command": "act", "mode": "best_effort", "observe": False,
            "action": {"type": "click", "target": w.node["list:Dark Mode"], _KEY: _clause(w)}}


def _omitted(w: SimpleNamespace) -> Dict[str, Any]:
    """The escape: the identical request with only its clause removed."""
    request = copy.deepcopy(_replacement(w))
    del request["action"][_KEY]
    return request


def _center(w: SimpleNamespace, key: str) -> List[int]:
    rect = w.controls[key].BoundingRectangle
    return [(rect.left + rect.right) // 2, (rect.top + rect.bottom) // 2]


def _act(action: Dict[str, Any]) -> Callable[[SimpleNamespace], Dict[str, Any]]:
    return lambda w: {"command": "act", "mode": "best_effort", "observe": False, "action": action}


def _journal(w: SimpleNamespace, command: str) -> List[str]:
    rows = [json.loads(line) for line in (w.out / "runjournal.jsonl").read_text(encoding="utf-8").splitlines()]
    return [r["outcome_certainty"] for r in rows if r.get("type") == "dispatch_finished" and r.get("command") == command]


def _touched(w: SimpleNamespace) -> Tuple[List[str], List[str], Dict[str, List[str]]]:
    """What reached the dialog: provider commands, stray pyautogui input, the selections."""
    return list(w.commands), list(w.stray), {k: sorted(v) for k, v in w.selection.items()}


_UNTOUCHED_SELECTION = {"combo": ["Default"], "list": ["General"]}


def _scope_facts() -> SimpleNamespace:
    """The request scope's marks, legs and unresolved record, and the
    operation's effect rows and latch, as they stand now."""
    scope = current_scope()
    assert scope is not None
    context = authority.current_context()
    execution = context.execution if context is not None else None
    return SimpleNamespace(
        marks={owner: scope.peek_marks(owner) for owner in (PRIMARY, AUXILIARY)},
        legs=[(leg["method"], leg["dispatched"], leg["ownership"]) for leg in scope.provenance(limit=4096)],
        unresolved=scope.has_unresolved(),
        effects=[(e.detail, e.role, e.outcome) for e in execution.effects] if execution is not None else [],
        latched=execution is not None and execution.restriction is not None,
    )


def _protected_reason(reply: Any) -> Optional[str]:
    """The reason of the protected-scope refusal a reply publishes, wherever
    its route publishes it (a refusal, a trace entry, a plan step's error)."""
    found: List[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str) and value.startswith("protected_selection:"):
            found.append(value.split(":", 2)[1])

    walk(reply)
    return found[0] if found else None


def _refused_before_entry(w: SimpleNamespace, reply: Dict[str, Any], reason: str) -> None:
    """Nothing of this operation reached the dialog or its evidence: no
    provider command, no stray input, both selections as they were, nothing
    admitted at any sink; the reply publishes a protected-scope refusal naming
    ``reason`` and holds no dispatch, unresolved effect or effect row."""
    assert _touched(w) == ([], [], _UNTOUCHED_SELECTION), _touched(w)
    assert _protected_reason(reply) == reason, reply
    assert [row for row in w.admissions if row[2] == "admitted"] == []
    if reply.get("outcome") is not None:
        assert reply["outcome"] == "not_applied", reply
    if reply.get("dispatched") is not None:
        assert reply["dispatched"] is False
    execution = reply.get("execution")
    if execution is not None:
        assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
        assert execution["unresolved_effects"] is False
    receipt = reply.get("authorization")
    if receipt is not None:
        assert (receipt["effects"], receipt["applied_prefix"], receipt["uncertainty"]) == ([], [], None)
        assert receipt["requested_mutation_applied"] is False


def _element_reason(container: Optional[str]) -> str:
    """Why an element effect on the protected container refuses: no contract
    binds the container (this build), or the contract keeps it inside."""
    return "container_unbound" if container is None else "recipient_within_scope"


# ── The reproduction, and the supported replacement ──────────────────────


def test_the_b1_omission_refuses_in_a_governed_session_and_stays_legacy_in_an_ungoverned_one(staged):
    """The original reproduction over the production backend (no provider
    contract of either kind): the clause-bearing replacement refuses at the
    gate, and - unlike on the earlier build, where the same click with its
    clause removed entered Select and published ``applied`` - the omission now
    refuses too, before any mark, leg or effect. In an ungoverned session the
    omission is the legacy click it always was."""
    w = staged(backend=_HostBackend)
    protected = w.session.process(_replacement(w))
    assert protected["outcome"] == "not_applied" and _touched(w) == ([], [], _UNTOUCHED_SELECTION)
    assert w.handover is not None and (w.handover.legs, w.handover.effects) == ([], [])
    w.handover = None
    omitted = w.session.process(_omitted(w))
    _refused_before_entry(w, omitted, "container_unbound")
    assert w.handover is not None and (w.handover.legs, w.handover.effects, w.handover.unresolved) == ([], [], False)
    assert _journal(w, "act") == ["not_applied", "not_applied"]

    ungoverned = staged(governed=False, backend=_HostBackend)
    legacy = ungoverned.session.process(_omitted(ungoverned))
    assert legacy["outcome"] == "applied"
    assert _touched(ungoverned) == (["select:list:Dark Mode"], [], {"combo": ["Default"], "list": ["Dark Mode"]})


def test_the_supported_replacement_enters_select_exactly_once_and_stays_unknown(staged):
    """With the fixture's contracts, the complete issuer-bound replacement of
    {General} by {Dark Mode} enters Select once - on Dark Mode, under its own
    one-Select grant, admitted before its mark - and is published unknown,
    latched and never retry-safe; the protection neither widened nor narrowed
    the permission. Its omitted twin enters nothing."""
    w = staged()
    reply = w.session.process(_replacement(w))
    assert w.commands == ["select:list:Dark Mode"] and w.stray == []
    (entry,) = w.ingress
    grant = entry.grant.to_wire()
    assert grant["allowed_effects"] == [{"kind": authority.UIA_SELECTION, "role": authority.PRIMARY,
                                         "acknowledgement": "provider_reply"}]
    assert (grant["max_effects"], grant["sequence_policy"]) == (1, "ordered")
    assert grant["anchor_context"][_KEY]["target"]["node"] == w.node["list:Dark Mode"]
    assert entry.legs == [("uia.SelectionItemPattern.Select", YES, PRIMARY)]
    assert (reply["outcome"], reply["dispatched"]) == ("unknown", True)
    receipt = reply["authorization"]
    (row,) = receipt["effects"]
    assert (row["kind"], row["outcome"]) == (authority.UIA_SELECTION, authority.MAY_HAVE_APPLIED)
    assert (receipt["requested_mutation_applied"], receipt["retry_safe"]) == (None, False)
    assert w.handover is not None and w.handover.latched is True
    assert _journal(w, "act") == ["unknown"]

    twin = staged()
    _refused_before_entry(twin, twin.session.process(_omitted(twin)), "recipient_within_scope")


def test_an_explicit_replacement_elsewhere_enters_as_it_would_ungoverned(staged):
    """The designation restricts and never permits or withdraws permission: a
    complete, supported replacement of the Theme combo's own selection
    ({Default} -> {Dark Mode}) enters Select once in the governed session,
    exactly as its own clause authorizes - the category list untouched."""
    w = staged()
    request = {"command": "act", "mode": "best_effort", "observe": False, "action": {
        "type": "click", "target": w.node["combo:Dark Mode"],
        _KEY: {"container": {"target": w.node["combo"]}, "initial_selection": [{"target": w.node["combo:Default"]}]}}}
    reply = w.session.process(request)
    assert w.commands == ["select:combo:Dark Mode"] and reply["outcome"] == "unknown"
    assert w.selection == {"list": {"General"}, "combo": {"Dark Mode"}}


def _with_clause(clause: Callable[[SimpleNamespace], Any],
                 target: str = "list:Dark Mode") -> Callable[[SimpleNamespace], Dict[str, Any]]:
    return lambda w: {"command": "act", "mode": "best_effort", "observe": False,
                      "action": {"type": "click", "target": w.node[target], _KEY: clause(w)}}


def _members(*keys: str) -> Callable[[SimpleNamespace], Dict[str, Any]]:
    return lambda w: {"container": {"target": w.node["list"]},
                      "initial_selection": [{"target": w.node[key]} for key in keys]}


def _recycle(key: str) -> Callable[[SimpleNamespace], None]:
    def change(w: SimpleNamespace) -> None:
        w.controls[key].RuntimeId = [*w.controls[key].RuntimeId[:-1], 77]
    return change


#: weaker, incomplete, substituted or stale permission for the same replacement, under a supported governed
#: session -> (world setup, request, where it is refused, the reason)
_WEAKER: Dict[str, Tuple[Dict[str, Any], Callable[[SimpleNamespace], Dict[str, Any]], str, str]] = {
    # Metadata-only, misplaced or malformed: the issuer binds nothing, no grant exists.
    "clause_as_expect_metadata": ({}, lambda w: {**_omitted(w), "expect": {_KEY: _clause(w)}},
                                  "admission", "clause_misplaced"),
    "clause_in_a_plan_step": ({}, lambda w: {"command": "perform", "mode": "best_effort", "plan": {
        "steps": [{"step_id": "dark", "action": _replacement(w)["action"]}]}}, "admission", "clause_misplaced"),
    "no_initial_selection": ({}, _with_clause(lambda w: {"container": {"target": w.node["list"]},
                                                         "initial_selection": []}), "admission", "clause_malformed"),
    # Incomplete, substituted or contradicted by the issuer's own observation.
    "incomplete_initial_selection": ({"before_observe": lambda w: w.selection["list"].add("Toolbar")}, _replacement,
                                     "admission", "scene_contradicts_prestate"),
    "target_already_selected": ({"before_observe": lambda w: w.selection.update(list={"Dark Mode"})},
                                _with_clause(_members("list:Toolbar")), "admission", "scene_contradicts_prestate"),
    "same_named_target_substituted": ({}, _with_clause(_members("list:General"), target="combo:Dark Mode"),
                                      "admission", "scene_contradicts_membership"),
    "member_from_another_container": ({}, _with_clause(_members("combo:Default")), "admission",
                                      "scene_contradicts_membership"),
    # The live provider no longer what the issuer bound: refused at the Select sink, before entry.
    "extra_peer_selected_since": ({"before": lambda w: w.selection["list"].add("Toolbar")}, _replacement, "sink",
                                  "unauthorized_peer"),
    "selection_changed_since": ({"before": lambda w: w.selection["list"].clear()}, _replacement, "sink",
                                "prestate_mismatch"),
    "selected_element_conversion_would_drop": ({"hidden_selected": True}, _replacement, "sink", "unauthorized_peer"),
    "target_recycled": ({"before": _recycle("list:Dark Mode")}, _replacement, "sink", "peer_absent"),
    "authority_expired": ({"before": lambda w: setattr(w, "clock", authority.DEFAULT_DEADLINE + 1.0)}, _replacement,
                          "sink", authority.AUTHORITY_EXPIRED),
}


@pytest.mark.parametrize("case", sorted(_WEAKER))
def test_weaker_incomplete_substituted_or_stale_permission_enters_nothing(staged, case):
    """In the governed session, with both contracts, every replacement whose
    permission is metadata-only, misplaced, malformed, incomplete, substituted
    by a same-named peer, contradicted by what the provider now reports
    (another selected peer, a changed selection, an element the wrapper would
    drop, a recycled target) or expired enters nothing - refused by the
    issuer before any grant, or by the Select sink before entry."""
    setup, build, where, reason = _WEAKER[case]
    w = staged(before_observe=setup.get("before_observe"))
    for name in ("before", "hidden_selected"):
        if name in setup:
            setattr(w, name, setup[name])
    reply = w.session.process(build(w))
    assert w.commands == [] and w.stray == [] and reply["outcome"] == "not_applied"
    if where == "admission":
        denial = reply["authorization"]["denial"]
        assert reply["authorization"]["grant_id"] is None and denial is not None
        assert denial["message"].split(":")[1] == reason
    else:
        (refused,) = w.raised
        assert isinstance(refused, AuthorityRefusedError)
        assert ((refused.receipt.get(_KEY) or {}).get("reason") or refused.code) == reason


# ── Every carrier of the protected container, and the ungoverned control ────

_ELEMENT, _UNADDRESSED = "element", "unaddressed"
_DARK = "list:Dark Mode"


def _plan(w: SimpleNamespace) -> Dict[str, Any]:
    return {"command": "perform", "mode": "best_effort",
            "plan": {"steps": [{"step_id": "dark", "action": {"type": "click", "target": w.node[_DARK]}}]}}


#: carrier -> (request, how it would reach the container, whether its ungoverned twin reaches a primitive here)
_CARRIERS: Dict[str, Tuple[Callable[[SimpleNamespace], Dict[str, Any]], str, bool]] = {
    # The same click, relabelled or readdressed, and its plan-step form.
    "click_by_retained_target": (lambda w: _act({"type": "click", "target": w.node[_DARK]})(w), _ELEMENT, True),
    "click_by_query": (_act({"type": "click", "query": {"name": "Dark Mode", "role": "list item", "index": 0}}),
                       _ELEMENT, True),
    "click_by_selector": (_act({"type": "click", "name": "Dark Mode", "role": "list item", "index": 0}),
                          _ELEMENT, True),
    "click_on_the_container": (_act({"type": "click", "automation_id": "6002"}), _ELEMENT, True),
    "plan_step_click": (_plan, _ELEMENT, True),
    # Every other Select carrier, and every element effect that can reach an item.
    "select_row": (_act({"type": "select_row", "row_text": "Dark Mode", "automation_id": "6002"}), _ELEMENT, True),
    "select_option": (_act({"type": "select_option", "value": "Dark Mode", "automation_id": "6002"}),
                      _ELEMENT, False),
    "select_combo": (_act({"type": "select_combo", "value": "Dark Mode", "automation_id": "6002"}),
                     _ELEMENT, False),
    "focus": (lambda w: _act({"type": "focus", "target": w.node[_DARK]})(w), _ELEMENT, True),
    "activate": (lambda w: _act({"type": "activate", "target": w.node[_DARK]})(w), _ELEMENT, True),
    "toggle": (lambda w: _act({"type": "toggle", "target": w.node[_DARK]})(w), _ELEMENT, True),
    "expand": (lambda w: _act({"type": "expand", "target": w.node[_DARK]})(w), _ELEMENT, True),
    "set_value_on_the_container": (lambda w: _act({"type": "set_value", "target": w.node["list"],
                                                   "value": "Dark Mode"})(w), _ELEMENT, False),
    # Input with no addressed recipient, wherever it is aimed.
    "coordinates": (lambda w: _act({"type": "click", "coords": _center(w, _DARK)})(w), _UNADDRESSED, True),
    "coordinates_after_a_pointer_warp": (lambda w: _act({"type": "click", "coords": _center(w, _DARK),
                                                         "move_delay": 0.01})(w), _UNADDRESSED, True),
    "region": (_act({"type": "click", "region": {"left": 20, "top": 94, "width": 160, "height": 16}}),
               _UNADDRESSED, True),
    "double_click": (lambda w: _act({"type": "double_click", "target": w.node[_DARK]})(w), _UNADDRESSED, True),
    "right_click": (lambda w: _act({"type": "right_click", "target": w.node[_DARK]})(w), _UNADDRESSED, True),
    "open_context_menu": (lambda w: _act({"type": "open_context_menu", "target": w.node[_DARK]})(w),
                          _UNADDRESSED, True),
    "hover": (lambda w: _act({"type": "hover", "target": w.node[_DARK]})(w), _UNADDRESSED, True),
    "click_tab": (_act({"type": "click_tab", "automation_id": "6002", "value": "Dark Mode"}), _UNADDRESSED, True),
    "drag": (lambda w: _act({"type": "drag", "coords": _center(w, "list:General"), "to": _center(w, _DARK)})(w),
             _UNADDRESSED, True),
    "wheel": (lambda w: _act({"type": "scroll", "coords": _center(w, "list"), "direction": "down",
                              "amount": 1})(w), _UNADDRESSED, True),
    "type_text": (_act({"type": "type_text", "text": "D"}), _UNADDRESSED, True),
    "press_key": (_act({"type": "press_key", "key": "Down"}), _UNADDRESSED, False),
}


@pytest.mark.parametrize("container", [None, "supported"], ids=["no_contract", "contract"])
@pytest.mark.parametrize("carrier", sorted(_CARRIERS))
def test_every_carrier_of_the_protected_container_refuses_before_entry(staged, carrier, container):
    """The protected replacement with its permission omitted, sent by the other
    labels, selectors, Select carriers, element effects and unaddressed
    inputs a caller can aim at the category list: each refuses before entry -
    an element effect because no contract establishes its recipient outside
    the container (or the contract keeps it inside), unaddressed input because
    its recipient is decided only where it lands - with nothing marked,
    crossed or recorded. Where the same request in an ungoverned session
    reaches the dialog here, it does, so the refusal is the protection's."""
    build, reach, ungoverned_reaches = _CARRIERS[carrier]
    w = staged(container=container)
    reply = w.session.process(build(w))
    reason = _element_reason(container) if reach == _ELEMENT else "recipient_unestablished"
    _refused_before_entry(w, reply, reason)
    if container is None and ungoverned_reaches:
        control = staged(governed=False)
        control.session.process(build(control))
        commands, stray, _ = _touched(control)
        assert commands or stray, f"the ungoverned {carrier} reached nothing"


_SCROLL_ROUTES: Dict[str, Callable[[WinBackend], Any]] = {
    "scroll_into_view": lambda host: host.scroll_into_view(name="Dark Mode", role="list item", index=0),
    "discovery_scroll": lambda host: host.scroll_into_view(name="Recent Files History", role="list item"),
}


@pytest.mark.parametrize("container", [None, "supported"], ids=["no_contract", "contract"])
@pytest.mark.parametrize("route", sorted(_SCROLL_ROUTES))
def test_scrolling_the_protected_container_refuses_before_its_first_mark(staged, route, container):
    """Revealing an item of the list, or scrolling the list to discover one,
    acts on the protected container: inside an admitted operation both refuse
    before their first mark - the discovery scroll before the handler that
    would read a raise as a scroll - while the ungoverned twin scrolls."""
    w = staged(container=container)
    w.reroute = lambda w, host, sel: _SCROLL_ROUTES[route](host)
    reply = w.session.process(_act({"type": "click", "target": w.node["ok"]})(w))
    _refused_before_entry(w, reply, _element_reason(container))
    assert w.handover is not None and (w.handover.marks, w.handover.legs, w.handover.unresolved) == (
        {PRIMARY: (0, 0), AUXILIARY: (0, 0)}, [], False)
    control = staged(governed=False)
    control.reroute = w.reroute
    control.session.process(_act({"type": "click", "target": control.node["ok"]})(control))
    assert control.commands and all(command.endswith(":list:Dark Mode") or command.endswith(":list")
                                    for command in control.commands)


def test_a_realized_peer_is_decided_afresh_before_it_is_revealed(staged):
    """Realizing a virtualized item can hand back another peer. The Theme
    combo's Dark Mode is established outside the list and realized; the peer
    the lookup then returns - the category list's Dark Mode - is decided
    afresh and refused before it is scrolled into view, while the ungoverned
    twin reveals it."""
    def reveal(w: SimpleNamespace, host: WinBackend, sel: Dict[str, Any]) -> Any:
        host.uia = SimpleNamespace(PatternId=SimpleNamespace(VirtualizedItemPattern=_VIRTUALIZED,
                                                             ItemContainerPattern=None))
        # The provider's tree before and after the realization.
        setattr(host, "_cascade_find", lambda root, selector: w.controls[
            _DARK if "realize:combo:Dark Mode" in w.commands else "combo:Dark Mode"])
        return host.scroll_into_view(name="Dark Mode", role="list item")

    w = staged(boundary=_ESTABLISHED)
    w.reroute = reveal
    reply = w.session.process(_act({"type": "click", "target": w.node["ok"]})(w))
    assert _touched(w) == (["realize:combo:Dark Mode"], [], _UNTOUCHED_SELECTION)
    assert _protected_reason(reply) == "recipient_within_scope"
    control = staged(governed=False)
    control.reroute = reveal
    control.session.process(_act({"type": "click", "target": control.node["ok"]})(control))
    assert control.commands == ["realize:combo:Dark Mode", "scroll_into_view:list:Dark Mode"]


# ── Outside the protected container ──────────────────────────────────────────

#: request -> what it does to the dialog outside the category list
_OUTSIDE: Dict[str, Callable[[SimpleNamespace], Dict[str, Any]]] = {
    "invoke_the_ok_button": lambda w: _act({"type": "click", "target": w.node["ok"]})(w),
    "toggle_the_checkbox": lambda w: _act({"type": "toggle", "target": w.node["check"]})(w),
    "set_the_edit_value": lambda w: _act({"type": "set_value", "target": w.node["edit"], "value": "x"})(w),
    "set_the_edit_text": _act({"type": "set_text", "automation_id": "6202", "text_value": "x"}),
    "type_into_the_edit": lambda w: {"command": "type", "mode": "best_effort", "query": {"automation_id": "6202"},
                                     "text": "x"},
    "invoke_a_menu_item": _act({"type": "invoke_menu_item", "path": ["Help"]}),
    "select_the_same_named_theme_by_click": lambda w: _act({"type": "click", "target": w.node["combo:Dark Mode"]})(w),
    "select_the_same_named_theme_by_combo": _act({"type": "select_combo", "value": "Dark Mode",
                                                  "automation_id": "6113"}),
}


@pytest.mark.parametrize("case", sorted(_OUTSIDE))
def test_element_effects_outside_the_container_enter_only_on_both_contracts(staged, case):
    """Where the provider contract establishes the recipient outside the
    protected container and the effect boundary establishes the effects on it
    disjoint from the container - the OK button, the checkbox, the edit (its
    value, its text, a typed entry), a menu item, the Theme combo and its
    same-named Dark Mode - a governed session does exactly what an ungoverned
    one does: the same provider commands, the same published outcome, the
    category list untouched. Without the container contract the same requests
    refuse (an unknown status is never read as outside), and so they do with
    the recipient established outside but no effect boundary, or one that
    establishes nothing on this recipient: where an effect lands never
    decides what the dialog does in response."""
    build = _OUTSIDE[case]
    governed, ungoverned = staged(boundary=_ESTABLISHED), staged(governed=False)
    replies = [world.session.process(build(world)) for world in (governed, ungoverned)]
    assert governed.commands and governed.commands == ungoverned.commands
    assert (governed.stray, governed.selection, governed.checked, governed.values) == (
        ungoverned.stray, ungoverned.selection, ungoverned.checked, ungoverned.values)
    assert [(reply.get("outcome"), reply.get("status")) for reply in replies] == [
        (replies[1].get("outcome"), replies[1].get("status"))] * 2
    assert governed.selection["list"] == {"General"} and _protected_reason(replies[0]) is None

    unbound = staged(container=None)
    _refused_before_entry(unbound, unbound.session.process(build(unbound)), "container_unbound")
    structural_only = staged(boundary=None)
    _refused_before_entry(structural_only, structural_only.session.process(build(structural_only)),
                          "effect_boundary_unsupported")
    elsewhere = staged(boundary=frozenset({"dialog"}))
    _refused_before_entry(elsewhere, elsewhere.session.process(build(elsewhere)), "effect_disjointness_unestablished")


def test_unaddressed_input_refuses_even_where_it_aims_outside_the_container(staged):
    """A screen point on the OK button is still a screen point: what the
    pointer lands on is decided when it lands, so no contract can establish it
    outside the container and it refuses - as do keys, typed text and the
    Alt+F4 that closes the dialog - while the ungoverned twin clicks and
    closes."""
    for build in (lambda w: _act({"type": "click", "coords": _center(w, "ok")})(w),
                  _act({"type": "press_key", "key": "Enter"}), _act({"type": "type_text", "text": "x"})):
        w = staged()
        _refused_before_entry(w, w.session.process(build(w)), "recipient_unestablished")
    control = staged(governed=False)
    control.session.process(_act({"type": "click", "coords": _center(control, "ok")})(control))
    assert control.stray == ["click"]
    # Alt+F4 sent to the dialog by a keyboard operation (its grant lists the keys).
    w, control = staged(), staged(governed=False)
    for world in (w, control):
        host = world.session.backend
        setattr(host, "press_key", lambda key="", host=host, **_: host.close_window())
    _refused_before_entry(w, w.session.process(_act({"type": "press_key", "key": "Enter"})(w)),
                          "recipient_unestablished")
    control.session.process(_act({"type": "press_key", "key": "Enter"})(control))
    assert control.commands == ["send_keys[{Alt}{F4}]:dialog"]


#: unaddressed input whose sink consults the host's coordinate authority before its first leg
_COORDINATE_SINKS: Dict[str, Callable[[SimpleNamespace], Dict[str, Any]]] = {
    "click": lambda w: _act({"type": "click", "coords": _center(w, "ok")})(w),
    "hover": lambda w: _act({"type": "hover", "coords": _center(w, "ok")})(w),
    "drag": lambda w: _act({"type": "drag", "coords": _center(w, "check"), "to": _center(w, "ok")})(w),
    "wheel": lambda w: _act({"type": "scroll", "coords": _center(w, "ok"), "direction": "down", "amount": 1})(w),
}


@pytest.mark.parametrize("sink", sorted(_COORDINATE_SINKS))
def test_unaddressed_input_is_refused_before_the_host_is_consulted(staged, sink):
    """The protection decides unaddressed input before the host does: with a
    coordinate authority that would refuse every point, a governed session
    still publishes the protection's refusal and never consults it, while the
    ungoverned twin publishes the host's coordinate refusal."""
    consulted: List[str] = []

    def refusing(*, action: str, points: Any, capture: Any) -> Dict[str, Any]:
        consulted.append(action)
        raise CoordinateAuthorityError("coordinate_authority_unresolved", "the display model cannot be read")

    w = staged()
    w.session.backend.set_coordinate_authority_validator(refusing)
    _refused_before_entry(w, w.session.process(_COORDINATE_SINKS[sink](w)), "recipient_unestablished")
    assert consulted == []
    control = staged(governed=False)
    control.session.backend.set_coordinate_authority_validator(refusing)
    reply = control.session.process(_COORDINATE_SINKS[sink](control))
    assert consulted and _protected_reason(reply) is None and _touched(control) == ([], [], _UNTOUCHED_SELECTION)


def test_typed_text_is_refused_before_its_driver_is_loaded(staged, monkeypatch):
    """Typed text is refused before the sink loads its input driver: with
    pyautogui unavailable a governed session publishes the protection's
    refusal and records nothing, while the ungoverned twin's failed load is
    published as an unknown outcome."""
    w = staged()
    monkeypatch.setitem(sys.modules, "pyautogui", None)
    _refused_before_entry(w, w.session.process(_act({"type": "type_text", "text": "x"})(w)),
                          "recipient_unestablished")
    control = staged(governed=False)
    monkeypatch.setitem(sys.modules, "pyautogui", None)
    reply = control.session.process(_act({"type": "type_text", "text": "x"})(control))
    assert _protected_reason(reply) is None and reply["outcome"] == "unknown"


def test_the_keyboard_tier_refuses_before_its_focus_even_outside_the_container(staged):
    """Text the Notes document can take only from the keyboard lands wherever
    the focus is when the keys arrive. A plan that focuses the Filter edit
    (its grant then lists the focus the keyboard tier asks for) and enters
    text into the document: with the contract placing both outside the
    category list, the focus applies and the text entry refuses before the
    tier focuses, clicks or marks anything - while the ungoverned twin's tier
    focuses the document."""

    def plan(w: SimpleNamespace) -> Dict[str, Any]:
        return {"command": "perform", "mode": "best_effort", "plan": {"steps": [
            {"step_id": "filter", "action": {"type": "focus", "target": w.node["edit"]}},
            {"step_id": "notes", "action": {"type": "enter_text", "automation_id": "6203", "text": "hello"}}]}}

    w = staged(boundary=_ESTABLISHED)
    reply = w.session.process(plan(w))
    assert (w.commands, w.stray, _protected_reason(reply)) == (["set_focus:edit"], [], "recipient_unestablished")
    assert [(step["status"], step["outcome"]) for step in reply["steps"]] == [
        ("applied", "applied"), ("failed", "not_applied")]
    control = staged(governed=False)
    control.session.process(plan(control))
    assert control.commands == ["set_focus:edit", "set_focus:notes"]


@pytest.mark.parametrize("failure,reason", [("lost", "container_binding_lost"),
                                            ("excludes_raises", "recipient_within_scope")])
def test_a_contract_that_cannot_establish_or_hold_the_boundary_refuses(staged, failure, reason):
    """The contract must answer that the recipient lies outside and that its
    binding held through the gate's reads; a raise or a binding lost meanwhile
    is no answer, so even the OK button refuses."""
    w = staged(container=failure)
    _refused_before_entry(w, w.session.process(_act({"type": "click", "target": w.node["ok"]})(w)), reason)


# ── Unreliable protection ────────────────────────────────────────────────────


def _corrupt(w: SimpleNamespace, case: str, lender: SimpleNamespace) -> None:
    """Put the governed session's protection state into one unreliable shape
    (no request can; only a fault could)."""
    session = w.session
    if case == "designation_missing":
        session._protected_selection_designation = None
    elif case == "issuer_mismatch":
        session._protected_selection_designation = lender.session._protected_selection_designation
    elif case == "designation_malformed":
        setattr(session, "_protected_selection_designation",
                dataclasses.asdict(session._protected_selection_designation))
    assert session._protected_selection_state().status == authority.PROTECTED_SELECTION_INVALID


@pytest.mark.parametrize("case", ["designation_malformed", "designation_missing", "issuer_mismatch"])
def test_unreliable_protection_enters_no_replacement_and_no_element_effect(staged, case):
    """A governed session whose designation cannot be relied on is never read
    as ungoverned, whatever contracts the providers carry: the complete
    replacement is refused at admission (no grant), the omission and an
    element effect outside the container refuse naming the unreliable state,
    unaddressed input refuses, and process delegation still refuses
    as unverifiable."""
    w = staged()
    _corrupt(w, case, staged())
    replacement = w.session.process(_replacement(w))
    assert replacement["authorization"]["decision"] == "denied" and replacement["authorization"]["grant_id"] is None
    assert replacement["refusal"]["code"] == REFUSED
    assert replacement["refusal"]["message"].startswith("protected_selection:protection_unverifiable: request.action.")
    assert _touched(w) == ([], [], _UNTOUCHED_SELECTION)
    for build, reason in ((_omitted, "protection_unverifiable"),
                          (lambda w: _act({"type": "click", "target": w.node["ok"]})(w), "protection_unverifiable"),
                          (lambda w: _act({"type": "click", "coords": _center(w, "ok")})(w),
                           "recipient_unestablished")):
        _refused_before_entry(w, w.session.process(build(w)), reason)
    delegation = w.session.process({"command": "attach", "mode": "best_effort", "exe": "notepad++.exe",
                                    "observe": False})
    assert delegation["refusal"]["code"] == authority.PROTECTED_DELEGATION_REFUSED
    assert delegation["refusal"]["message"].startswith("protected_selection:process_delegation_unverifiable: ")


# ── The primitive guard: a leg that skipped its gate executes nothing ────────


def _leg(method: str, **kwargs: Any) -> Callable[[SimpleNamespace, WinBackend, Dict[str, Any]], Any]:
    """A sink route that reaches ``method`` without running its gate."""
    def route(w: SimpleNamespace, host: WinBackend, sel: Dict[str, Any]) -> Any:
        win_helpers._dispatch_leg(YES, method, detail="sink without its gate", **kwargs)
        return "dispatched"
    return route


#: a primitive reached without the gate's recipient -> (its method, its leg flags, the guard's reason)
_UNGATED: Dict[str, Tuple[str, Dict[str, Any], str]] = {
    "select": ("uia.SelectionItemPattern.Select", {}, "selection_permission_required"),
    "invoke": ("uia.InvokePattern.Invoke", {}, "recipient_unverified"),
    "invoke_claiming_the_window": ("uia.InvokePattern.Invoke", {"window": True}, "recipient_unverified"),
    "invoke_presenting_a_forged_recipient": ("uia.InvokePattern.Invoke", {"recipient": "click"},
                                             "recipient_unverified"),
    "value_write": ("win32.WM_SETTEXT", {}, "recipient_unverified"),
    "scroll_item": ("uia.ScrollItemPattern.ScrollIntoView", {}, "recipient_unverified"),
    "element_focus": ("uia.SetFocus", {}, "recipient_unverified"),
    "pointer": ("pyautogui.click", {}, "recipient_unestablished"),
    "keys": ("win32.SendInput", {}, "recipient_unestablished"),
    # Naming the attached window, or acting on no element at all, establishes no effect disjoint.
    "window_focus_claiming_the_window": ("uia.SetFocus", {"window": True}, "effect_disjointness_unestablished"),
    "activation": ("uia.TopLevel.SetActive", {}, "effect_disjointness_unestablished"),
    "native_activation_claiming_the_window": ("win32.activate_window", {"window": True},
                                              "effect_disjointness_unestablished"),
    "window_state": ("uia.SetWindowState", {}, "effect_disjointness_unestablished"),
    "termination": ("win32.taskkill", {}, "effect_disjointness_unestablished"),
}


@pytest.mark.parametrize("case", sorted(_UNGATED))
def test_the_primitive_guard_refuses_a_leg_whose_sink_skipped_its_gate(staged, case):
    """A sink that reached a primitive without the authority its gate issues -
    a route the gate was never wired into - is refused by the one guard every
    Windows primitive passes, before its leg or effect exists: a restricting
    operation enters an element effect only on an established recipient, its
    Select only as the bound replacement, no unaddressed input at all, and
    no effect whatever - a window's focus or activation, its state, a
    termination - without an effect boundary its gate adopted, even under a
    contract that would have established the OK button. In an ungoverned
    operation the same leg is decided exactly as before: admitted whenever
    the grant lists its effect."""
    method, flags, reason = _UNGATED[case]
    w = staged()
    w.reroute = _leg(method, **flags)
    _refused_before_entry(w, w.session.process(_act({"type": "click", "target": w.node["ok"]})(w)), reason)
    control = staged(governed=False)
    control.reroute = _leg(method, **flags)
    reply = control.session.process(_act({"type": "click", "target": control.node["ok"]})(control))
    assert _protected_reason(reply) is None
    click_family = {d.kind for d in authority.enumerate_effects("act", {"action": {"type": "click"}}) or ()}
    listed = win_helpers._effect_kind_for(method) in click_family
    assert control.handover is not None
    assert control.handover.legs == ([(method, YES, PRIMARY)] if listed else [])


def _switch_to_the_dialog(w: SimpleNamespace) -> Dict[str, Any]:
    """The admitted click hands its operation to ``switch_window`` on the attached Preferences window."""
    host = w.session.backend
    setattr(host, "_window_controls", lambda: [host._window])
    setattr(host, "_bind_window", lambda control: None)
    w.reroute = lambda w, host, sel: host.switch_window(window_id=str(_DIALOG))
    return w.session.process(_act({"type": "click", "target": w.node["ok"]})(w))


def test_focusing_the_attached_window_enters_only_on_its_effect_boundary(staged):
    """Switching to the attached top-level window focuses the window itself -
    and runs whatever the dialog does on activation, which no position of the
    window establishes disjoint from the category list it holds. That focus
    once entered as "the window's" with no contract at all; now it
    enters only where the operation's effect boundary establishes it disjoint:
    without a container contract nothing can be established against the
    container, without a boundary nothing is established, with a boundary
    silent on the window its own guard refuses it, and a boundary that does
    establish the window authorizes nothing once the binding it was adopted
    for stops holding - each before any mark or leg. With a boundary that
    establishes the window's focus on a binding that holds, it enters as
    before. The same focus addressed to an element still refuses."""
    for world, reason in ((staged(backend=_HostBackend), "container_unbound"),
                          (staged(boundary=None), "effect_boundary_unsupported"),
                          (staged(boundary=_ESTABLISHED), "effect_disjointness_unestablished"),
                          (staged(container="lost", boundary=_ESTABLISHED | {"dialog"}), "container_binding_lost")):
        _refused_before_entry(world, _switch_to_the_dialog(world), reason)
        assert world.handover is not None
        assert (world.handover.marks, world.handover.legs) == ({PRIMARY: (0, 0), AUXILIARY: (0, 0)}, [])
    w = staged(boundary=_ESTABLISHED | {"dialog"})
    reply = _switch_to_the_dialog(w)
    assert _protected_reason(reply) is None and w.commands == ["set_focus:dialog"]
    assert w.handover is not None and w.handover.legs == [("uia.SetFocus", YES, PRIMARY)]
    element = staged(backend=_HostBackend)
    _refused_before_entry(element, element.session.process(_act({"type": "focus", "target": element.node["ok"]})(
        element)), "container_unbound")


# ── Nothing a request carries lifts it; nothing continues after it ───────────


def test_nothing_a_request_carries_lifts_the_refusal(staged):
    """Claims of disjointness, ungoverned status, a recipient or the window,
    the issuer's own published identity, or a one-use approval the session
    itself issued for exactly this click: the omission refuses alike, and the
    designation is the one the initializer minted."""
    w = staged(backend=_HostBackend)
    minted = w.session._protected_selection_designation
    issuer = w.session._authority_instance().instance_id
    token = w.session._risk_classifier.issue_approval({"type": "click", "target": w.node[_DARK]})
    claims: List[Dict[str, Any]] = [
        {"protected_selection": None, "governed": False, "ungoverned": True},
        {"outside_protected_scope": True, "disjoint": True, "recipient": "click", "window": True},
        {"issuer_instance_id": issuer, "designation_id": minted.designation_id, "protected_scope": {"valid": True}},
    ]
    for claim in claims:
        _refused_before_entry(w, w.session.process({**_omitted(w), **claim}), "container_unbound")
    with_token = _omitted(w)
    with_token["action"]["approval_token"] = token
    _refused_before_entry(w, w.session.process(with_token), "container_unbound")
    assert w.session._protected_selection_designation is minted and w.session._protected_selection_state().valid


def test_reattachment_goals_and_fresh_operations_keep_the_protection(staged):
    """Every operation the governed session admits carries its protection
    afresh: after a reattachment (a new attachment epoch), a goal declared and
    cleared, and the refused request sent again, the omission refuses alike."""
    w = staged(backend=_HostBackend)
    transitions: List[Callable[[], Any]] = [
        lambda: setattr(w.session, "_attachment_epoch", int(getattr(w.session, "_attachment_epoch", 0)) + 1),
        lambda: w.session.process({"command": "goal", "goal": "replace the Preferences category"}),
        lambda: w.session.process({"command": "goal", "clear": True}),
        lambda: None,
    ]
    for transition in transitions:
        transition()
        _refused_before_entry(w, w.session.process(_omitted(w)), "container_unbound")
    assert _journal(w, "act") == ["not_applied"] * len(transitions)


def test_no_retry_fallback_or_later_plan_step_continues_the_refused_replacement(staged):
    """A retry policy does not replay a refusal; the executor's own visual row
    fallback still runs after a refused select_row, and nothing reaches the
    dialog (the coordinate click it would end in is unaddressed input, refused
    on its own); and a plan whose first step really toggles the checkbox
    (outside) still refuses its second step on Dark Mode - an earlier step's
    recipient admits nothing later."""
    w = staged(backend=_HostBackend)
    _refused_before_entry(w, w.session.process({**_omitted(w), "retry": {"max": 2}}), "container_unbound")
    w = staged(backend=_HostBackend)
    fallbacks: List[Any] = []
    executor = w.session.executor
    select_row_visually = executor._select_row_visually

    def observed_fallback(*args: Any, **kwargs: Any) -> Any:
        fallbacks.append(args)
        return select_row_visually(*args, **kwargs)

    setattr(executor, "_select_row_visually", observed_fallback)
    reply = w.session.process(_act({"type": "select_row", "row_text": "Dark Mode", "automation_id": "6002"})(w))
    assert len(fallbacks) == 1, "the executor's own fallback ran after the refusal"
    _refused_before_entry(w, reply, "container_unbound")
    w = staged(boundary=_ESTABLISHED)
    plan = {"command": "perform", "mode": "best_effort", "plan": {"steps": [
        {"step_id": "check", "action": {"type": "toggle", "target": w.node["check"]}},
        {"step_id": "dark", "action": {"type": "click", "target": w.node[_DARK]}}]}}
    reply = w.session.process(plan)
    assert w.commands == ["toggle:check"] and w.stray == [] and w.selection["list"] == {"General"}
    assert _protected_reason(reply) == "recipient_within_scope"


def _earlier(owner: str) -> Callable[[SimpleNamespace], None]:
    """Genuine activity of this request before the hand-over: one invoked
    primitive under ``owner`` whose effect stayed unresolved."""
    def record(w: SimpleNamespace) -> None:
        scope = current_scope()
        assert scope is not None
        scope.record(DispatchLeg(method="pyautogui.moveTo", dispatched=YES, ownership=owner))
        mark(ownership=owner)
        record_unresolved("earlier_activity_unresolved")
        w.earlier = _scope_facts()
    return record


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_a_refusal_adds_nothing_and_erases_nothing_of_earlier_activity(staged, owner):
    """The request already invoked a primitive whose effect is unresolved; the
    protected refusal that follows adds no leg, mark or effect row of its own
    and erases none: the earlier facts and their owner stand, and the request
    stays uncertain and unsafe to retry."""
    w = staged(backend=_HostBackend)
    w.before = _earlier(owner)
    reply = w.session.process(_omitted(w))
    earlier, after = w.earlier, w.handover
    assert earlier.legs == [("pyautogui.moveTo", YES, owner)] and earlier.unresolved is True
    assert (after.legs, after.marks, after.effects, after.unresolved) == (
        earlier.legs, earlier.marks, [], True)
    assert _touched(w) == ([], [], _UNTOUCHED_SELECTION)
    assert _protected_reason(reply) == "container_unbound"
    assert reply["outcome"] in ("unknown", "not_applied")
    if owner == PRIMARY:
        assert reply["outcome"] == "unknown"
    assert reply["execution"]["retry_safe"] is False and reply["execution"]["unresolved_effects"] is True


def test_an_entered_replacement_is_never_entered_again(staged):
    """Entered and unacknowledged, the replacement latches its operation: a
    second attempt inside it is refused by the latch, never a fallback or a
    replay; the identical request sent again is refused by the issuer's own
    observation. One Select, ever."""
    w = staged()
    attempts: List[BaseException] = []

    def twice(w: SimpleNamespace, host: WinBackend, sel: Dict[str, Any]) -> Any:
        for _ in range(2):
            try:
                w.click(**sel)
            except BaseException as exc:  # the entered Select raises unknown; the repeat must not enter
                attempts.append(exc)
        raise attempts[0]

    w.reroute = twice
    first = w.session.process(_replacement(w))
    w.reroute = None
    second = w.session.process(_replacement(w))
    assert w.commands == ["select:list:Dark Mode"] and len(attempts) == 2
    assert first["outcome"] == "unknown" and second["outcome"] == "not_applied"


# ── Both MCP surfaces ────────────────────────────────────────────────────────


def _mcp(server: McpSessionServer, calls: List[Tuple[str, Dict[str, Any]]]) -> Dict[int, Dict[str, Any]]:
    lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}]
    lines += [{"jsonrpc": "2.0", "id": index, "method": "tools/call", "params": {"name": name, "arguments": args}}
              for index, (name, args) in enumerate(calls, 1)]
    out = io.StringIO()
    server.serve(io.StringIO("".join(json.dumps(line) + "\n" for line in lines)), out)
    return {frame["id"]: frame for frame in map(json.loads, out.getvalue().splitlines())}


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_over_mcp_the_omission_refuses_and_the_replacement_enters_once(staged, surface):
    """On both MCP surfaces the omission refuses with nothing entered; the
    supported replacement then enters once and is published unknown; the
    identical act is a duplicate and the omission after it follows unknown
    input - the existing guards, unchanged - and nothing more reaches C."""
    w = staged()
    server = McpSessionServer(w.session, tool_surface=surface)
    replacement, omitted = _replacement(w)["action"], _omitted(w)["action"]
    frames = _mcp(server, [("act", {"mode": "best_effort", "action": omitted}),
                           ("act", {"mode": "best_effort", "action": replacement}),
                           ("act", {"mode": "best_effort", "action": replacement}),
                           ("act", {"mode": "best_effort", "action": omitted}), ("close", {})])
    refused, entered, identical, after = (json.loads(frames[i]["result"]["content"][0]["text"]) for i in (1, 2, 3, 4))
    assert refused["outcome"] == "not_applied" and _protected_reason(refused) == "recipient_within_scope"
    assert (entered["outcome"], entered["dispatched"]) == ("unknown", True)
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (after["replay"]["reason"], after["replay"]["dispatched"]) == ("prior_input_unknown", False)
    assert w.commands == ["select:list:Dark Mode"]


# ── The policy itself ────────────────────────────────────────────────────────


def test_the_protection_policy_admits_only_what_it_can_attribute():
    """Pure verdicts: unaddressed input never; an element effect only on an
    established recipient whose effects the effect boundary establishes
    disjoint - the recipient alone is never enough; Select also as the
    bound replacement, which needs no boundary; window focus only as the
    window's and on the boundary; every other kind - activation, window state,
    closing, termination, the clipboard - only on the boundary, whatever
    recipient is claimed; nothing under unreliable state; process creation,
    which the issuer withholds from every grant, as in an ungoverned session.
    An ungoverned or valid-but-clause-free request is not refused at
    admission; a clause under unreliable state is."""
    designation = authority.establish_protected_selection(CANDIDATE, issuer_instance_id="issuer")
    valid = authority.ProtectedSelectionState(authority.PROTECTED_SELECTION_DESIGNATED, designation=designation)
    invalid = authority.ProtectedSelectionState(authority.PROTECTED_SELECTION_INVALID,
                                                denial=authority.Denial(authority.AUTHORITY_STALE, "closed"))

    def verdict(state: authority.ProtectedSelectionState, kind: str, **facts: bool) -> Optional[str]:
        problem = authority.protected_effect_problem(state, kind, **{
            "replacement": False, "recipient": False, "window": False, "disjoint": False, **facts})
        return None if problem is None else problem[0]

    unestablished = "effect_disjointness_unestablished"
    for kind in sorted(authority.UNADDRESSED_INPUT_KINDS):
        assert verdict(valid, kind, recipient=True, replacement=True, window=True, disjoint=True) == \
            "recipient_unestablished"
    for kind in (authority.UIA_INVOKE, authority.UIA_VALUE, authority.UIA_SCROLL, authority.UIA_FOCUS):
        assert verdict(valid, kind) == "recipient_unverified"
        assert verdict(valid, kind, disjoint=True) == "recipient_unverified"
        assert verdict(valid, kind, recipient=True) == unestablished
        assert verdict(valid, kind, recipient=True, disjoint=True) is None
        assert verdict(valid, kind, replacement=True, disjoint=True) == "recipient_unverified"
        assert verdict(invalid, kind, recipient=True, disjoint=True) == "protection_unverifiable"
    assert verdict(valid, authority.UIA_SELECTION) == "selection_permission_required"
    assert verdict(valid, authority.UIA_SELECTION, replacement=True) is None
    assert verdict(valid, authority.UIA_SELECTION, window=True, disjoint=True) == "selection_permission_required"
    assert verdict(valid, authority.UIA_SELECTION, recipient=True) == unestablished
    assert verdict(valid, authority.UIA_SELECTION, recipient=True, disjoint=True) is None
    assert verdict(valid, authority.UIA_FOCUS, window=True) == unestablished
    assert verdict(valid, authority.UIA_FOCUS, window=True, disjoint=True) is None
    assert verdict(invalid, authority.UIA_SELECTION, replacement=True) == "protection_unverifiable"
    for kind in (authority.FOCUS_ACTIVATE, authority.UIA_WINDOW, authority.WINDOW_CLOSE, authority.CLIPBOARD_WRITE,
                 authority.CLIPBOARD_RESTORE, authority.PROCESS_TERMINATE, authority.ATSPI_SELECTION,
                 authority.KEYBOARD_MODIFIER_RELEASE):
        assert verdict(valid, kind) == unestablished
        assert verdict(valid, kind, recipient=True, window=True, replacement=True) == unestablished
        assert verdict(valid, kind, disjoint=True) is None
        assert verdict(invalid, kind, disjoint=True) == "protection_unverifiable"
    assert verdict(valid, authority.PROCESS_LAUNCH) is None and verdict(invalid, authority.PROCESS_LAUNCH) is None

    clause_request = {"action": {"type": "click", "target": "t", _KEY: {"container": {"target": "c"},
                                                                       "initial_selection": [{"target": "m"}]}}}
    ungoverned = authority.ProtectedSelectionState(authority.PROTECTED_SELECTION_UNGOVERNED)
    assert authority.protected_replacement_denial(ungoverned, "act", clause_request) is None
    assert authority.protected_replacement_denial(valid, "act", clause_request) is None
    assert authority.protected_replacement_denial(invalid, "act", {"action": {"type": "click"}}) is None
    denial = authority.protected_replacement_denial(invalid, "act", clause_request)
    assert denial is not None and denial.code == REFUSED


# ── recipient authority is one element's, one operation's, one binding's ─
#
# R1: select_combo decided the Theme combo before its
# Expand and presented that decision for the Select on whatever item the
# provider handed back afterwards - under a binding the Expand had cost, and on
# the protected list's own Dark Mode when the provider substituted it. Each case
# stages one provider transition inside an admitted operation, over the real
# admission, executor, backend sinks and primitive guard, and pins what may
# enter after it: an element the provider hands back is decided itself, on the
# binding the operation adopted, at its own entry - and an ungoverned session
# does what it always did.

_INVOKE_KIND = frozenset({authority.UIA_INVOKE})
_SELECT_KIND = frozenset({authority.UIA_SELECTION})


def _transition(monkeypatch: Any, cls: type, name: str, change: Callable[[Any], None]) -> None:
    """After the staged provider method ``cls.name`` has run (and recorded
    itself), ``change(pattern)`` alters the provider: the activity costs the
    binding, or changes what the provider hands back next."""
    original = getattr(cls, name)

    def staged_method(self: Any, *args: Any, **kwargs: Any) -> Any:
        result = original(self, *args, **kwargs)
        change(self)
        return result

    monkeypatch.setattr(cls, name, staged_method)


def _binding_lost(pattern: Any) -> None:
    """The protected container's binding no longer holds (its provider generation moved on)."""
    pattern._w.generation += 1


def _protected_item_substituted(pattern: Any) -> None:
    """The combo's provider now hands back the protected list's own Dark Mode
    as its item - that item's container and Select left exactly as they are."""
    w = pattern._w
    w.controls["combo"]._children = [w.controls[_DARK]]


def _watch(w: SimpleNamespace, name: str) -> None:
    """Keep the request scope's facts as they stand when the backend's
    ``name`` returns or raises."""
    host = w.session.backend
    method = getattr(host, name)

    def watched(*args: Any, **kwargs: Any) -> Any:
        try:
            return method(*args, **kwargs)
        finally:
            w.handover = _scope_facts()

    setattr(host, name, watched)


#: The combo's Expand row once ``ExpandCollapseState`` read back expanded: the interpreted reply.
_EXPAND_READ_BACK = "uia.ExpandCollapsePattern.Expand:expanded"


def _only_earlier_entry(w: SimpleNamespace, reply: Dict[str, Any], method: str, detail: str, owner: str,
                        acknowledged: Optional[str] = None) -> None:
    """The refusal came after one genuine earlier entry of this operation
    (``method``, owned by ``owner``) and before the next: that entry, its mark
    and its effect row stand - unresolved, or ``acknowledged`` (applied under
    that detail) where its own state read back as requested - the
    published outcome is unknown and no retry is safe; nothing of the refused
    entry exists."""
    facts = w.handover
    assert facts is not None
    assert facts.legs == [(method, YES, owner)]
    other = AUXILIARY if owner == PRIMARY else PRIMARY
    assert facts.marks == {owner: (1, 0), other: (0, 0)}
    expected = ([(acknowledged, authority.APPLIED)] if acknowledged
                else [(f"{method}:{detail}", authority.MAY_HAVE_APPLIED)])
    assert [(row_detail, outcome) for row_detail, _, outcome in facts.effects] == expected
    execution = reply["execution"]
    assert (reply["outcome"], execution["retry_safe"], execution[owner]["dispatched"]) == ("unknown", False, True)
    if owner == PRIMARY:
        # The act is unknown, so the request scope's requested-mutation effect
        # is unresolved - whether or not the earlier entry's own row was
        # acknowledged on its read-back state.
        assert execution["unresolved_effects"] is True
    else:
        # Preparation entered for the request, the requested mutation itself never was.
        assert execution[PRIMARY] == {"dispatched": False, "effect": "not_applied"}


#: arm -> (what the admitted Expand stages, the item asked for)
_COMBO_ARMS: Dict[str, Tuple[Tuple[Callable[[Any], None], ...], str]] = {
    "stable": ((), "Dark Mode"),
    "binding_lost": ((_binding_lost,), "Dark Mode"),
    "protected_item_substituted": ((_protected_item_substituted,), "Dark Mode"),
    "binding_lost_and_protected_item_substituted": ((_binding_lost, _protected_item_substituted), "Dark Mode"),
    "no_item_then_binding_lost": ((_binding_lost,), "Midnight"),
}
#: arm -> (provider commands and protected-scope reason in the governed session, commands of the ungoverned twin)
_COMBO_OUTCOMES: Dict[str, Tuple[List[str], Optional[str], List[str]]] = {
    "stable": (["expand:combo", "select:combo:Dark Mode"], None, ["expand:combo", "select:combo:Dark Mode"]),
    "binding_lost": (["expand:combo"], "container_binding_lost", ["expand:combo", "select:combo:Dark Mode"]),
    "protected_item_substituted": (["expand:combo"], "recipient_within_scope", ["expand:combo", "select:list:Dark Mode"]),
    "binding_lost_and_protected_item_substituted": (["expand:combo"], "recipient_within_scope",
                                                    ["expand:combo", "select:list:Dark Mode"]),
    "no_item_then_binding_lost": (["expand:combo"], "container_binding_lost", ["expand:combo", "collapse:combo"]),
}


@pytest.mark.parametrize("carrier", ["select_combo", "select_option"])
@pytest.mark.parametrize("arm", sorted(_COMBO_ARMS))
def test_a_combo_item_is_decided_after_the_expand_that_revealed_it(staged, monkeypatch, arm, carrier):
    """R1 over the shipped route. The Theme combo is established outside the
    protected list and expanded; then the item the expanded combo hands back
    is decided itself, on the operation's binding, before its Select. Stable,
    it is selected exactly as ungoverned. When the Expand cost the binding, or
    the provider substituted the list's own Dark Mode, nothing follows the
    Expand - not the Select, not the Collapse - though C/T/S0 permission was
    never asked for: the Expand really entered stays - acknowledged on the
    expanded state it read back - the act is unknown, and no
    Select evidence exists. The ungoverned twin goes on."""
    changes, value = _COMBO_ARMS[arm]
    for change in changes:
        _transition(monkeypatch, _Expand, "Expand", change)
    commands, reason, legacy = _COMBO_OUTCOMES[arm]

    def request(w: SimpleNamespace) -> Dict[str, Any]:
        return _act({"type": carrier, "target": w.node["combo"], "value": value})(w)

    w, ungoverned = staged(boundary=_ESTABLISHED), staged(governed=False)
    _watch(w, "select_combo")
    reply, twin = w.session.process(request(w)), ungoverned.session.process(request(ungoverned))
    assert (w.commands, w.stray, _protected_reason(reply)) == (commands, [], reason)
    assert ungoverned.commands == legacy and _protected_reason(twin) is None
    assert w.selection["list"] == {"General"}
    if reason is None:
        assert w.selection == ungoverned.selection and reply["outcome"] == twin["outcome"]
        return
    assert w.selection == {"list": {"General"}, "combo": {"Default"}}
    assert not any(entry.command.startswith("select:") for entry in w.ingress)
    _only_earlier_entry(w, reply, "uia.ExpandCollapsePattern.Expand", "select_combo", PRIMARY,
                        acknowledged=_EXPAND_READ_BACK)
    assert _journal(w, "act") == ["unknown"]


@pytest.mark.parametrize("substituted", [False, True], ids=["own_row", "protected_row_resolved"])
def test_a_row_the_grid_lookup_resolves_is_decided_itself(staged, substituted):
    """select_row decides its grid before reading its rows, and the row the
    lookup then resolves is the Select's recipient, decided itself. The Theme
    combo as a grid lies outside the protected list: its own Dark Mode row is
    selected exactly as ungoverned; when its provider reports the list's own
    Dark Mode among its rows, that row refuses before Select, while the
    ungoverned twin selects whatever row it resolved."""

    def request(w: SimpleNamespace) -> Dict[str, Any]:
        if substituted:
            w.controls["combo"]._children = [w.controls["combo:Default"], w.controls[_DARK]]
        return _act({"type": "select_row", "row_text": "Dark Mode", "automation_id": "6113"})(w)

    w = staged(boundary=_ESTABLISHED)
    reply = w.session.process(request(w))
    if substituted:
        _refused_before_entry(w, reply, "recipient_within_scope")
    ungoverned = staged(governed=False)
    twin = ungoverned.session.process(request(ungoverned))
    if substituted:
        assert ungoverned.commands == ["select:list:Dark Mode"]
        return
    assert w.commands == ungoverned.commands == ["select:combo:Dark Mode"]
    assert w.selection == ungoverned.selection and _protected_reason(reply) is None
    assert reply["outcome"] == twin["outcome"]


@pytest.mark.parametrize("lost", [False, True], ids=["binding_holds", "binding_lost_by_the_reset"])
def test_every_discovery_scroll_is_decided_at_its_own_entry(staged, monkeypatch, lost):
    """Discovery scrolls one container again and again. The Theme combo,
    scrollable here, is established outside the list and reset; when that
    reset cost the binding, the advance after it refuses before its own mark
    - the reset stays, auxiliary and unresolved - while with the binding held,
    and in the ungoverned twin, discovery advances as it always did."""
    monkeypatch.setattr(_Control, "GetScrollPattern",
                        lambda self: _Scroll(self._w, self) if self.ControlTypeName in _SELECTION_CONTAINERS else None)
    if lost:
        _transition(monkeypatch, _Scroll, "SetScrollPercent", _binding_lost)

    def discover(w: SimpleNamespace, host: WinBackend, sel: Dict[str, Any]) -> Any:
        return host._scroll_find_control(w.controls["combo"], {"name": "Midnight", "role": "list item"})

    w, ungoverned = staged(boundary=_ESTABLISHED), staged(governed=False)
    w.reroute = ungoverned.reroute = discover
    reply = w.session.process(_act({"type": "click", "target": w.node["ok"]})(w))
    ungoverned.session.process(_act({"type": "click", "target": ungoverned.node["ok"]})(ungoverned))
    assert ungoverned.commands == ["set_scroll_percent:combo", "scroll:combo"]
    if not lost:
        assert w.commands == ungoverned.commands and _protected_reason(reply) is None
        return
    assert (w.commands, w.stray, _protected_reason(reply)) == (["set_scroll_percent:combo"], [],
                                                               "container_binding_lost")
    _only_earlier_entry(w, reply, "uia.ScrollPattern.SetScrollPercent", "container discovery reset", AUXILIARY)


#: arm -> (what the admitted Realize stages, whether it reports the item realized)
_REALIZE_ARMS: Dict[str, Tuple[Tuple[Callable[[Any], None], ...], bool]] = {
    "realized_binding_holds": ((), True),
    "realized_binding_lost": ((_binding_lost,), True),
    "unrealized_binding_lost": ((_binding_lost,), False),
}


@pytest.mark.parametrize("arm", sorted(_REALIZE_ARMS))
def test_an_item_is_revealed_only_on_a_binding_its_realization_left_standing(staged, monkeypatch, arm):
    """The Theme combo's Dark Mode is established outside the list and
    realized; whether or not the Realize reports it realized, the item is
    decided again before it is scrolled into view, on the operation's own
    binding - never a binding renewed after the Realize cost it. Held, it is
    revealed as ungoverned; lost, the reveal refuses and the Realize stays."""
    changes, realizes = _REALIZE_ARMS[arm]
    original = _Realize.Realize

    def realize(self: _Realize, waitTime: float = 0) -> bool:
        original(self, waitTime)
        for change in changes:
            change(self)
        return realizes

    monkeypatch.setattr(_Realize, "Realize", realize)

    def reveal(w: SimpleNamespace, host: WinBackend, sel: Dict[str, Any]) -> Any:
        host.uia = SimpleNamespace(PatternId=SimpleNamespace(VirtualizedItemPattern=_VIRTUALIZED,
                                                             ItemContainerPattern=None))
        setattr(host, "_cascade_find", lambda root, selector: w.controls["combo:Dark Mode"])
        return host.scroll_into_view(name="Dark Mode", role="list item")

    w, ungoverned = staged(boundary=_ESTABLISHED), staged(governed=False)
    w.reroute = ungoverned.reroute = reveal
    reply = w.session.process(_act({"type": "click", "target": w.node["ok"]})(w))
    ungoverned.session.process(_act({"type": "click", "target": ungoverned.node["ok"]})(ungoverned))
    revealed = ["realize:combo:Dark Mode", "scroll_into_view:combo:Dark Mode"]
    assert ungoverned.commands == revealed
    if not changes:
        assert w.commands == revealed and _protected_reason(reply) is None
        return
    assert (w.commands, _protected_reason(reply)) == (revealed[:1], "container_binding_lost")
    _only_earlier_entry(w, reply, "uia.VirtualizedItemPattern.Realize", "", PRIMARY)


class _Range:
    """A RangeValuePattern on the Filter edit."""

    def __init__(self, w: SimpleNamespace, control: _Control) -> None:
        self._w, self._control = w, control

    def SetValue(self, value: Any) -> None:
        _record(self._w, "set_range", self._control)


def _entered_then_raises(monkeypatch: Any, cls: type, name: str, lost: bool) -> None:
    """The staged provider method enters (records itself), costs the binding
    when ``lost``, and then raises - a provider error after entry."""
    def change(pattern: Any) -> None:
        if lost:
            _binding_lost(pattern)
        raise RuntimeError("COMError: the provider failed after the call was entered")

    _transition(monkeypatch, cls, name, change)


#: sink -> the request, the provider call that enters and raises, the command it records, its leg and detail, the
#: backend method that runs it, and the providers it needs staged before any world exists.
_ENDED_VALUE_SINKS: Dict[str, SimpleNamespace] = {
    "focus": SimpleNamespace(request=lambda w: _act({"type": "focus", "target": w.node["edit"]})(w),
                             call=(_Control, "SetFocus"), command="set_focus:edit", leg=("uia.SetFocus", "focus"),
                             watch="focus", providers=None),
    "expand": SimpleNamespace(request=lambda w: _act({"type": "expand", "target": w.node["combo"]})(w),
                              call=(_Expand, "Expand"), command="expand:combo",
                              leg=("uia.ExpandCollapsePattern.Expand", ""), watch="set_expanded", providers=None),
    "collapse": SimpleNamespace(request=lambda w: _act({"type": "collapse", "target": w.node["combo"]})(w),
                                call=(_Expand, "Collapse"), command="collapse:combo",
                                leg=("uia.ExpandCollapsePattern.Collapse", ""), watch="set_expanded",
                                providers=lambda monkeypatch: _expanded_combo(monkeypatch)),
    "set_value_range": SimpleNamespace(
        request=lambda w: _act({"type": "set_value", "target": w.node["edit"], "value": "5"})(w),
        call=(_Range, "SetValue"), command="set_range:edit", leg=("uia.RangeValuePattern.SetValue", "set_value"),
        watch="set_value", providers=lambda monkeypatch: _range_on_the_edit(monkeypatch)),
    "set_value": SimpleNamespace(
        request=lambda w: _act({"type": "set_value", "target": w.node["edit"], "value": "x"})(w),
        call=(_Value, "SetValue"), command="set_value:edit", leg=("uia.ValuePattern.SetValue", "set_value"),
        watch="set_value", providers=None),
    "set_text": SimpleNamespace(
        request=lambda w: _act({"type": "set_text", "target": w.node["edit"], "text_value": "x"})(w),
        call=(_Value, "SetValue"), command="set_value:edit", leg=("uia.ValuePattern.SetValue", "set_text"),
        watch="set_text", providers=None),
    "select_row": SimpleNamespace(
        request=_act({"type": "select_row", "row_text": "Dark Mode", "automation_id": "6113"}),
        call=(_Item, "Select"), command="select:combo:Dark Mode",
        leg=("uia.SelectionItemPattern.Select", "select_row"), watch="select_row", providers=None),
}


@pytest.mark.parametrize("lost", [False, True], ids=["binding_holds", "binding_lost_by_the_call"])
@pytest.mark.parametrize("sink", sorted(_ENDED_VALUE_SINKS))
def test_a_focus_expansion_value_or_row_call_entered_and_raised_asks_no_further_command(staged, monkeypatch, sink,
                                                                                          lost):
    """A sink's provider call is admitted, entered and raises - it
    may have run - so the sink ends there, governed or not, whether or not the
    call cost the binding: no coordinate click (focus, expand, collapse, a
    row), no ValuePattern write after an entered RangeValue write, no keyboard
    tier after an entered text write is asked, so nothing refuses in the
    governed session and no pointer or keyboard input reaches the ungoverned
    one. That one entry stands - its mark, leg and unresolved row - and the
    act is unknown and unsafe to retry. (Earlier the error was swallowed
    and a second command followed a call that may have landed.)"""
    case = _ENDED_VALUE_SINKS[sink]
    if case.providers is not None:
        case.providers(monkeypatch)
    _entered_then_raises(monkeypatch, case.call[0], case.call[1], lost)

    w, ungoverned = staged(boundary=_ESTABLISHED), staged(governed=False)
    _watch(w, case.watch)
    reply = w.session.process(case.request(w))
    ungoverned.session.process(case.request(ungoverned))
    assert ungoverned.commands == w.commands == [case.command]
    assert (w.stray, ungoverned.stray, _protected_reason(reply)) == ([], [], None)
    _only_earlier_entry(w, reply, case.leg[0], case.leg[1], PRIMARY)


@pytest.mark.parametrize("lost", [False, True], ids=["binding_holds", "binding_lost_by_the_select"])
def test_a_click_whose_select_entered_and_raised_asks_no_later_arm(staged, monkeypatch, lost):
    """A checkable list item exposes SelectionItem and Toggle. Its click's
    Select is admitted, entered and raises - it may have run - so the click
    ends there: its Toggle is never asked, governed or not, whether or
    not the Select cost the binding, and nothing refuses because nothing more
    is entered. That one entry stands - its mark, leg and unresolved row - and
    the click is unknown and unsafe to retry. (Earlier the cascade went on
    to the Toggle: a second command over a Select that may have landed.)"""
    toggles = _Control.GetTogglePattern
    monkeypatch.setattr(_Control, "GetTogglePattern",
                        lambda self: _Toggle(self._w, self) if self.key == "combo:Dark Mode" else toggles(self))
    _entered_then_raises(monkeypatch, _Item, "Select", lost)
    request = lambda w: _act({"type": "click", "target": w.node["combo:Dark Mode"]})(w)  # noqa: E731

    w, ungoverned = staged(boundary=_ESTABLISHED), staged(governed=False)
    _watch(w, "click")
    reply = w.session.process(request(w))
    ungoverned.session.process(request(ungoverned))
    assert ungoverned.commands == w.commands == ["select:combo:Dark Mode"]
    assert (w.stray, _protected_reason(reply)) == ([], None)
    _only_earlier_entry(w, reply, "uia.SelectionItemPattern.Select", "", PRIMARY)


#: sink -> (request, the provider call that enters and raises, the command it records, its leg and detail)
_ENDED_SINKS: Dict[str, Tuple[Callable[[SimpleNamespace], Dict[str, Any]], Tuple[type, str], str, Tuple[str, str]]] = {
    "toggle": (lambda w: _act({"type": "toggle", "target": w.node["check"]})(w),
               (_Toggle, "Toggle"), "toggle:check", ("uia.TogglePattern.Toggle", "")),
    "activate": (lambda w: _act({"type": "activate", "target": w.node["ok"]})(w),
                 (_Invoke, "Invoke"), "invoke:ok", ("uia.InvokePattern.Invoke", "activate")),
}


@pytest.mark.parametrize("lost", [False, True], ids=["binding_holds", "binding_lost_by_the_call"])
@pytest.mark.parametrize("sink", sorted(_ENDED_SINKS))
def test_a_toggle_or_activation_whose_call_entered_and_raised_asks_no_coordinate_click(staged, monkeypatch, sink,
                                                                                         lost):
    """The toggle action's Toggle and the activation's Invoke are admitted,
    entered and raise - each may have run - so the sink ends there,
    governed or not, whether or not the call cost the binding: no
    coordinate click is asked, so nothing refuses in the governed session and
    no pointer input reaches the ungoverned one. That one entry stands - its
    mark, leg and unresolved row - and the act is unknown and unsafe to
    retry. (Previously the error was swallowed and the control's centre was
    clicked: a second command over a call that may have landed.)"""
    request, (cls, name), command, (method, detail) = _ENDED_SINKS[sink]
    _entered_then_raises(monkeypatch, cls, name, lost)

    w, ungoverned = staged(boundary=_ESTABLISHED), staged(governed=False)
    _watch(w, sink)
    reply = w.session.process(request(w))
    ungoverned.session.process(request(ungoverned))
    assert ungoverned.commands == w.commands == [command]
    assert (w.stray, ungoverned.stray, _protected_reason(reply)) == ([], [], None)
    _only_earlier_entry(w, reply, method, detail, PRIMARY)


@pytest.mark.parametrize("lost", [False, True], ids=["binding_holds", "binding_lost_by_the_first_step"])
def test_a_binding_an_operation_lost_is_renewed_only_by_a_newly_admitted_one(staged, monkeypatch, lost):
    """A plan focuses the Filter edit, then toggles the checkbox. When the
    focus cost the binding, the toggle refuses: the operation's one binding is
    never renewed within it, so a later gate cannot quietly bind afresh. The
    same toggle sent as a new operation is admitted with a binding of its own
    and enters - availability returns with the issuer's next admission."""
    if lost:
        def lose_on_the_edit(control: _Control) -> None:
            if control.key == "edit":
                _binding_lost(control)
        _transition(monkeypatch, _Control, "SetFocus", lose_on_the_edit)

    def plan(w: SimpleNamespace) -> Dict[str, Any]:
        return {"command": "perform", "mode": "best_effort", "plan": {"steps": [
            {"step_id": "filter", "action": {"type": "focus", "target": w.node["edit"]}},
            {"step_id": "enable", "action": {"type": "toggle", "target": w.node["check"]}}]}}

    w, ungoverned = staged(boundary=_ESTABLISHED), staged(governed=False)
    reply = w.session.process(plan(w))
    ungoverned.session.process(plan(ungoverned))
    assert ungoverned.commands == ["set_focus:edit", "toggle:check"]
    if not lost:
        assert w.commands == ungoverned.commands and _protected_reason(reply) is None
        return
    assert (w.commands, _protected_reason(reply)) == (["set_focus:edit"], "container_binding_lost")
    assert [(step["status"], step["outcome"]) for step in reply["steps"]] == [
        ("applied", "applied"), ("failed", "not_applied")]
    again = w.session.process(_act({"type": "toggle", "target": w.node["check"]})(w))
    assert w.commands == ["set_focus:edit", "toggle:check"] and _protected_reason(again) is None


_EDIT_CHILD = 0x40A54
#: arm -> (whose subtree the combo's Edit child is in, whether delivering EM_SETSEL costs the binding)
_EDIT_CHILD_ARMS: Dict[str, Tuple[str, bool]] = {
    "child_outside": ("combo", False),
    "child_inside_the_container": ("list", False),
    "binding_lost_by_the_selection": ("combo", True),
}


def _editable_combo(monkeypatch: Any) -> None:
    """The Theme combo as a native editable combo, before any world observes
    it: its own ValuePattern, and an Edit child CB_GETCOMBOBOXINFO reports."""
    values = _Control.GetValuePattern
    monkeypatch.setattr(_Control, "GetValuePattern",
                        lambda self: _Value(self._w, self) if self.key == "combo" else values(self))
    monkeypatch.setattr(win_text, "_combo_edit_pair", lambda hwnd, root, pid, deadline: (_COMBO, _EDIT_CHILD))


def _edit_child(monkeypatch: Any, w: SimpleNamespace, parent: str, lose: bool) -> None:
    """That Edit child in ``w``: a peer staged under ``parent``, which every
    native message reaches and records; the replacement writes the combo's
    value, and with ``lose`` delivering the selection costs the binding."""
    edit = _Control(w, "combo:edit", "", "EditControl", runtime_id=[4, _COMBO, 9], hwnd=_EDIT_CHILD,
                    class_name="Edit")
    edit.parent = w.controls[parent]
    w.controls[edit.key] = edit
    host = w.session.backend
    host.uia = SimpleNamespace(PatternId=host.uia.PatternId,
                               ControlFromHandle=lambda hwnd: edit if hwnd == _EDIT_CHILD else None)

    def send(hwnd: int, message: int, count: int, buffer: Any, deadline: float) -> int:
        assert hwnd == _EDIT_CHILD
        _record(w, {0xB1: "em_setsel", 0xC2: "em_replacesel"}[message], edit)
        if message == 0xC2:
            w.values["combo"] = ctypes.wstring_at(buffer.value)
        elif lose:
            w.generation += 1
        return 1

    monkeypatch.setattr(win_text, "_send", send)


@pytest.mark.parametrize("arm", sorted(_EDIT_CHILD_ARMS))
def test_a_combo_edit_child_is_written_only_under_authority_of_its_own(staged, monkeypatch, arm):
    """Text typed into a native editable combo is written to the Edit child
    the combo reports - another element than the combo the request named, so
    it is decided by a gate of its own: outside the list it is written exactly
    as ungoverned; inside it, nothing is sent. The replacement message, admitted
    with the selection message before either was sent, is re-established after
    the selection: when that cost the binding it is withheld, and the
    selection really sent stays the operation's one, applied, effect."""
    parent, lose = _EDIT_CHILD_ARMS[arm]
    _editable_combo(monkeypatch)
    request = {"command": "type", "mode": "best_effort", "query": {"automation_id": "6113"}, "text": "Midnight"}
    w = staged(boundary=_ESTABLISHED)
    _edit_child(monkeypatch, w, parent, lose)
    reply = w.session.process(request)
    written = ["em_setsel:combo:edit", "em_replacesel:combo:edit"]
    if parent == "list":
        _refused_before_entry(w, reply, "recipient_within_scope")
    elif lose:
        assert (w.commands, _protected_reason(reply), w.values.get("combo")) == (
            written[:1], "container_binding_lost", None)
        rows = [(row["outcome"], row["detail"]) for row in reply["authorization"]["effects"]]
        assert rows == [(authority.APPLIED, "em_setsel sent"),
                        (authority.NOT_APPLIED, "win32.EM_REPLACESEL:combo edit replace")]
        assert (reply["execution"]["primary"], reply["execution"]["retry_safe"]) == (
            {"dispatched": True, "effect": "unknown"}, False)
    else:
        assert (w.commands, _protected_reason(reply), w.values.get("combo")) == (written, None, "Midnight")
    ungoverned = staged(governed=False)
    _edit_child(monkeypatch, ungoverned, parent, lose)
    ungoverned.session.process(request)
    assert ungoverned.commands == written and ungoverned.values.get("combo") == "Midnight"


def _authority(w: SimpleNamespace, host: WinBackend, key: str, effects: frozenset[str] = _INVOKE_KIND) -> Any:
    """Recipient authority for ``key``, issued by the production gate inside the admitted operation."""
    return host._protected_recipient(w.controls[key], "presented", effects)


def _enter(token: Any, method: str, control: Any) -> None:
    """Present ``token`` for ``method`` on ``control`` at the primitive guard, then enter it."""
    win_helpers._dispatch_leg(YES, method, detail="presented authority", recipient=token, target=control)
    if method == "uia.InvokePattern.Invoke":
        control.GetInvokePattern().Invoke()
    else:
        control.GetSelectionItemPattern().Select()


def _moved_into_the_container(w: SimpleNamespace, host: WinBackend) -> None:
    token = _authority(w, host, "ok")
    w.controls["ok"].parent = w.controls["list"]
    _enter(token, "uia.InvokePattern.Invoke", w.controls["ok"])


def _after_the_binding_was_lost(w: SimpleNamespace, host: WinBackend) -> None:
    token = _authority(w, host, "ok")
    w.generation += 1
    _enter(token, "uia.InvokePattern.Invoke", w.controls["ok"])


def _under_an_effect_boundary_the_operation_never_adopted(w: SimpleNamespace, host: WinBackend) -> None:
    token = _authority(w, host, "ok")
    foreign = dataclasses.replace(token, effect_boundary=_EffectBoundary(w, CANDIDATE, token.binding))
    _enter(foreign, "uia.InvokePattern.Invoke", w.controls["ok"])


def _for_a_carrier_its_effect_boundary_never_established(w: SimpleNamespace, host: WinBackend) -> None:
    token = _authority(w, host, "ok")
    w.boundary = frozenset({("ok", "uia.TogglePattern.Toggle")})  # the button's Toggle, never its Invoke
    _enter(token, "uia.InvokePattern.Invoke", w.controls["ok"])


def _window_authority_at_an_element_leg(w: SimpleNamespace, host: WinBackend) -> None:
    dialog = w.controls["dialog"]
    _enter(host._protected_recipient(dialog, "presented", _INVOKE_KIND, window=True), "uia.InvokePattern.Invoke",
           dialog)


def _window_authority_for_an_element_effect(w: SimpleNamespace, host: WinBackend) -> None:
    dialog = w.controls["dialog"]
    token = host._protected_recipient(dialog, "presented", _INVOKE_KIND, window=True)
    win_helpers._dispatch_leg(YES, "uia.InvokePattern.Invoke", detail="presented authority", recipient=token,
                              window=True, target=dialog)


#: how recipient authority is presented at the guard -> the protected-scope reason (``None``: it enters)
_PRESENTED: Dict[str, Tuple[Callable[[SimpleNamespace, WinBackend], None], Optional[str]]] = {
    "for_its_own_element_and_effect": (
        lambda w, host: _enter(_authority(w, host, "ok"), "uia.InvokePattern.Invoke", w.controls["ok"]), None),
    "for_another_element": (
        lambda w, host: _enter(_authority(w, host, "ok", _SELECT_KIND), "uia.SelectionItemPattern.Select",
                               w.controls[_DARK]), "recipient_substituted"),
    "naming_no_element": (
        lambda w, host: _enter(_authority(w, host, "ok"), "uia.InvokePattern.Invoke", None), "recipient_substituted"),
    "for_an_effect_its_gate_never_named": (
        lambda w, host: _enter(_authority(w, host, "ok", frozenset({authority.UIA_FOCUS})),
                               "uia.InvokePattern.Invoke", w.controls["ok"]), "recipient_effect_unpermitted"),
    "under_a_binding_the_operation_never_adopted": (
        lambda w, host: _enter(dataclasses.replace(_authority(w, host, "ok"), binding=_ContainerContract(w, CANDIDATE)),
                               "uia.InvokePattern.Invoke", w.controls["ok"]), "recipient_authority_foreign"),
    "after_its_binding_was_lost": (_after_the_binding_was_lost, "container_binding_lost"),
    "after_its_element_moved_into_the_container": (_moved_into_the_container, "recipient_within_scope"),
    "under_an_effect_boundary_the_operation_never_adopted": (_under_an_effect_boundary_the_operation_never_adopted,
                                                             "recipient_authority_foreign"),
    "for_a_carrier_its_effect_boundary_never_established": (_for_a_carrier_its_effect_boundary_never_established,
                                                            "effect_disjointness_unestablished"),
    "window_authority_at_an_element_leg": (_window_authority_at_an_element_leg, "recipient_substituted"),
    "window_authority_for_an_element_effect": (_window_authority_for_an_element_effect, "recipient_unverified"),
}


@pytest.mark.parametrize("case", sorted(_PRESENTED))
def test_the_guard_reestablishes_presented_recipient_authority_at_entry(staged, case):
    """Whatever a sink presents, the one guard every Windows primitive passes
    re-establishes it at entry: the authority its gate issued enters for
    exactly that element and effect; for another element, for none, for an
    effect its gate never named, under a binding this operation never
    adopted, after that binding stopped holding, or after its element moved
    into the protected container, it refuses before the leg, mark or effect
    row exists - and so it does under an effect boundary this
    operation never adopted, for a carrier its boundary never established,
    and as authority for the attached window presented at an element's leg or
    for an element's effect."""
    present, reason = _PRESENTED[case]
    w = staged(boundary=_ESTABLISHED)
    w.reroute = lambda w, host, sel: present(w, host)
    reply = w.session.process(_act({"type": "click", "target": w.node["ok"]})(w))
    if reason is None:
        assert (w.commands, _protected_reason(reply)) == (["invoke:ok"], None)
        return
    _refused_before_entry(w, reply, reason)


@pytest.mark.parametrize("contract", ["per_operation", "one_for_all_operations"])
def test_recipient_authority_never_outlives_its_operation_or_its_plan_step(staged, contract):
    """Authority kept from one operation, or from one step of a plan, and
    presented in the next authorizes nothing there - even after that next
    operation or step established a recipient of its own, and even when the
    provider hands out one contract object to every operation, so that the
    kept authority rests on the very binding now in force: refused before
    entry."""
    kept: List[Any] = []

    def mint_then_present(w: SimpleNamespace, host: WinBackend, sel: Dict[str, Any]) -> Any:
        if not kept:
            kept.append(_authority(w, host, "ok"))
            return "kept"
        _authority(w, host, "check")
        _enter(kept[0], "uia.InvokePattern.Invoke", w.controls["ok"])
        return "entered"

    def world() -> SimpleNamespace:
        w = staged(boundary=_ESTABLISHED)
        if contract == "one_for_all_operations":
            shared = _ContainerContract(w, CANDIDATE)
            setattr(w.session.backend, "_protected_container_support", lambda resource: shared)
        w.reroute = mint_then_present
        return w

    w = world()
    w.session.process(_act({"type": "click", "target": w.node["ok"]})(w))
    assert kept and w.commands == []
    _refused_before_entry(w, w.session.process(_act({"type": "click", "target": w.node["ok"]})(w)),
                          "recipient_authority_foreign")

    kept.clear()
    plan = world()
    reply = plan.session.process({"command": "perform", "mode": "best_effort", "plan": {"steps": [
        {"step_id": step, "action": {"type": "click", "target": plan.node["ok"]}} for step in ("keep", "present")]}})
    assert kept and plan.commands == [] and plan.stray == []
    assert _protected_reason(reply) == "recipient_authority_foreign"


# ── a primitive its own guard refused was never invoked ────────
#
# C1: a click marked its SelectionItem
# Select invoked before the primitive guard re-established the recipient, so
# when the provider had moved on between the click's gate and that guard, the
# guard refused - and the request still published ``dispatched``, an unknown
# outcome and an unresolved effect for a Select that never entered. Every
# Windows primitive whose guard can refuse after its sink's gate established
# the recipient is now marked only once that guard admits it. Each case below
# runs one such primitive and stages the provider moving on right after the
# gate's last read of the element: the binding stops holding, or the element
# moves into the protected list, so the next read - the guard's own, at the
# primitive's entry - refuses. Nothing of the refused primitive may exist (no
# command, mark, leg or effect row) and whatever this operation really entered
# before it keeps its own evidence and uncertainty; the ungoverned twin enters
# as it always did.


def _contract_lapses(monkeypatch: Any) -> None:
    """Let a world arm ``w.lapse`` (``key``, ``reads``, ``change``): once the
    protected-container contract has answered for the ``reads``-th time that it
    holds for the element ``key`` - the sink gate's reads before the primitive's
    leg - the provider moves on (``change(w, key)``)."""
    excludes, holds = _ContainerContract.excludes, _ContainerContract.holds

    def outside(contract: _ContainerContract, control: Any) -> bool:
        lapse = getattr(contract._w, "lapse", None)
        if lapse is not None:
            lapse.last = control.key
        return excludes(contract, control)

    def held(contract: _ContainerContract) -> bool:
        answer = holds(contract)
        lapse = getattr(contract._w, "lapse", None)
        if lapse is not None and answer and lapse.last == lapse.key:
            lapse.seen += 1
            if lapse.seen == lapse.reads:
                lapse.change(contract._w, lapse.key)
        return answer

    monkeypatch.setattr(_ContainerContract, "excludes", outside)
    monkeypatch.setattr(_ContainerContract, "holds", held)


def _binding_stops_holding(w: SimpleNamespace, key: str) -> None:
    del key
    w.generation += 1


def _element_moves_inside(w: SimpleNamespace, key: str) -> None:
    w.controls[key].parent = w.controls["list"]


#: how the provider moves on after the gate -> (the staged change, the guard's reason)
_LAPSES: Dict[str, Tuple[Callable[[SimpleNamespace, str], None], str]] = {
    "binding_lost": (_binding_stops_holding, "container_binding_lost"),
    "element_moved_inside": (_element_moves_inside, "recipient_within_scope"),
}


def _observe_sink(w: SimpleNamespace, name: str) -> None:
    """Keep what the backend's ``name`` raised, and the request scope's facts
    as they stand when it returns or raises."""
    host = w.session.backend
    method = getattr(host, name)

    def observed(*args: Any, **kwargs: Any) -> Any:
        try:
            return method(*args, **kwargs)
        except BaseException as exc:
            w.raised.append(exc)
            raise
        finally:
            w.handover = _scope_facts()

    setattr(host, name, observed)


def _scrollable_selection_containers(monkeypatch: Any) -> None:
    monkeypatch.setattr(_Control, "GetScrollPattern",
                        lambda self: _Scroll(self._w, self) if self.ControlTypeName in _SELECTION_CONTAINERS else None)


def _expanded_combo(monkeypatch: Any) -> None:
    class _Expanded(_Expand):
        """A combo that starts expanded (and keeps whatever state it is then given)."""

        def __init__(self, w: SimpleNamespace, control: _Control) -> None:
            super().__init__(w, control)
            w.expanded.setdefault(control.key, 1)

    monkeypatch.setattr(_Control, "GetExpandCollapsePattern",
                        lambda self: _Expanded(self._w, self) if self.ControlTypeName == "ComboBoxControl" else None)


def _range_on_the_edit(monkeypatch: Any) -> None:
    monkeypatch.setattr(_Control, "GetRangeValuePattern",
                        lambda self: _Range(self._w, self) if self.key == "edit" else None)


def _discover(w: SimpleNamespace, host: WinBackend, sel: Dict[str, Any]) -> Any:
    return host._scroll_find_control(w.controls["combo"], {"name": "Midnight", "role": "list item"})


def _reveal(w: SimpleNamespace, host: WinBackend, sel: Dict[str, Any]) -> Any:
    host.uia = SimpleNamespace(PatternId=SimpleNamespace(VirtualizedItemPattern=_VIRTUALIZED, ItemContainerPattern=None))
    setattr(host, "_cascade_find", lambda root, selector: w.controls["combo:Dark Mode"])
    return host.scroll_into_view(name="Dark Mode", role="list item")


def _entry_site(sink: str, request: Callable[[SimpleNamespace], Dict[str, Any]], key: str, reads: int, method: str,
                legacy: Tuple[str, ...], *, earlier: Optional[Tuple[str, ...]] = None,
                providers: Optional[Callable[[Any], None]] = None,
                route: Optional[Callable[[SimpleNamespace, WinBackend, Dict[str, Any]], Any]] = None) -> SimpleNamespace:
    """One primitive whose guard can refuse after its sink's gate established
    the recipient: ``sink``, the backend method it runs in ("click": the
    fixture's own hand-over observes it); ``key``, the element that gate
    establishes for it; ``reads``, how often the gate reads that element's
    binding before the primitive's leg; ``method``, the primitive its guard
    refuses at entry; ``legacy``, what the ungoverned twin enters; ``earlier``,
    what this operation really entered before it (command, leg method, leg
    detail, owner, and - where that entry read its own state back as
    requested - the detail it was acknowledged under); ``providers``, staged
    before any world exists; ``route``, the backend entry the click hands the
    operation to."""
    return SimpleNamespace(sink=sink, request=request, key=key, reads=reads, method=method, legacy=legacy,
                           earlier=earlier, providers=providers, route=route)


_SCROLLED = ("set_scroll_percent:combo", "scroll:combo")
_REVEALED = ("realize:combo:Dark Mode", "scroll_into_view:combo:Dark Mode")
_EXPANDED = ("expand:combo", "uia.ExpandCollapsePattern.Expand", "select_combo", PRIMARY, _EXPAND_READ_BACK)


def _on(node: str, **action: Any) -> Callable[[SimpleNamespace], Dict[str, Any]]:
    """``act`` with ``action`` addressed to the retained node of fixture key ``node``."""
    return lambda w: _act({**action, "target": w.node[node]})(w)


_ENTRY_SITES: Dict[str, SimpleNamespace] = {
    "discovery_reset": _entry_site(
        "click", _on("ok", type="click"), "combo", 1, "uia.ScrollPattern.SetScrollPercent", _SCROLLED,
        providers=_scrollable_selection_containers, route=_discover),
    "discovery_advance": _entry_site(
        "click", _on("ok", type="click"), "combo", 3, "uia.ScrollPattern.Scroll", _SCROLLED,
        earlier=("set_scroll_percent:combo", "uia.ScrollPattern.SetScrollPercent", "container discovery reset",
                 AUXILIARY),
        providers=_scrollable_selection_containers, route=_discover),
    "click_selection_item": _entry_site(
        "click", _on("combo:Dark Mode", type="click"), "combo:Dark Mode", 1, "uia.SelectionItemPattern.Select",
        ("select:combo:Dark Mode",)),
    "click_toggle": _entry_site(
        "click", _on("check", type="click"), "check", 2, "uia.TogglePattern.Toggle", ("toggle:check",)),
    "toggle": _entry_site(
        "toggle", _on("check", type="toggle"), "check", 1, "uia.TogglePattern.Toggle", ("toggle:check",)),
    "realize": _entry_site(
        "click", _on("ok", type="click"), "combo:Dark Mode", 1, "uia.VirtualizedItemPattern.Realize", _REVEALED,
        route=_reveal),
    "scroll_item_after_an_entered_realize": _entry_site(
        "click", _on("ok", type="click"), "combo:Dark Mode", 3, "uia.ScrollItemPattern.ScrollIntoView", _REVEALED,
        earlier=("realize:combo:Dark Mode", "uia.VirtualizedItemPattern.Realize", "", PRIMARY), route=_reveal),
    "focus": _entry_site("focus", _on("edit", type="focus"), "edit", 1, "uia.SetFocus", ("set_focus:edit",)),
    "expand": _entry_site(
        "set_expanded", _on("combo", type="expand"), "combo", 1, "uia.ExpandCollapsePattern.Expand",
        ("expand:combo",)),
    "collapse": _entry_site(
        "set_expanded", _on("combo", type="collapse"), "combo", 1, "uia.ExpandCollapsePattern.Collapse",
        ("collapse:combo",), providers=_expanded_combo),
    "activate": _entry_site(
        "activate", _on("ok", type="activate"), "ok", 1, "uia.InvokePattern.Invoke", ("invoke:ok",)),
    "range_value": _entry_site(
        "set_value", _on("edit", type="set_value", value="5"), "edit", 1, "uia.RangeValuePattern.SetValue",
        ("set_range:edit",), providers=_range_on_the_edit),
    "value": _entry_site(
        "set_value", _on("edit", type="set_value", value="x"), "edit", 2, "uia.ValuePattern.SetValue",
        ("set_value:edit",)),
    "combo_expand": _entry_site(
        "select_combo", _on("combo", type="select_combo", value="Dark Mode"), "combo", 1,
        "uia.ExpandCollapsePattern.Expand", ("expand:combo", "select:combo:Dark Mode")),
    "combo_item_select": _entry_site(
        "select_combo", _on("combo", type="select_combo", value="Dark Mode"), "combo:Dark Mode", 1,
        "uia.SelectionItemPattern.Select", ("expand:combo", "select:combo:Dark Mode"), earlier=_EXPANDED),
    "combo_collapse": _entry_site(
        "select_combo", _on("combo", type="select_combo", value="Midnight"), "combo", 3,
        "uia.ExpandCollapsePattern.Collapse", ("expand:combo", "collapse:combo"), earlier=_EXPANDED),
    "row_select": _entry_site(
        "select_row", _act({"type": "select_row", "row_text": "Dark Mode", "automation_id": "6113"}),
        "combo:Dark Mode", 1, "uia.SelectionItemPattern.Select", ("select:combo:Dark Mode",)),
}


@pytest.mark.parametrize("site", sorted(_ENTRY_SITES))
def test_a_primitive_its_own_guard_refused_at_entry_was_never_invoked(staged, monkeypatch, site):
    """C1 and every primitive of its kind. Where the provider keeps the
    element outside the protected list, the governed operation enters exactly
    what its ungoverned twin enters, one mark per primitive. Where the provider
    moves on after the sink's gate established the element - the binding stops
    holding, or the element moves into the list - the primitive's own guard
    refuses it at entry, and nothing says it was invoked: no command reached
    the dialog, and it has no mark, leg or effect row. With nothing entered
    before it, the request is a clean pre-entry refusal: not dispatched, not
    applied, nothing unresolved, journalled not_applied. After a primitive this
    operation really entered (the discovery reset, an entered Realize, the
    combo's Expand), that entry alone stands - its own mark, leg and unresolved
    row, the request unknown and unsafe to retry."""
    entry = _ENTRY_SITES[site]
    if entry.providers is not None:
        entry.providers(monkeypatch)
    _contract_lapses(monkeypatch)

    def world(**kwargs: Any) -> SimpleNamespace:
        w = staged(**{"boundary": _ESTABLISHED, **kwargs})
        w.reroute = entry.route
        if entry.sink != "click":
            _observe_sink(w, entry.sink)
        return w

    # Each world is driven before the next is made: a new world re-stages the shared seams.
    ungoverned = world(governed=False)
    twin = ungoverned.session.process(entry.request(ungoverned))
    stable = world()
    held = stable.session.process(entry.request(stable))
    assert tuple(ungoverned.commands) == tuple(stable.commands) == entry.legacy
    assert (_protected_reason(twin), _protected_reason(held)) == (None, None)
    for w in (ungoverned, stable):
        assert w.handover is not None
        assert sum(sure for sure, _ in w.handover.marks.values()) == len(entry.legacy)

    for name in sorted(_LAPSES):
        change, reason = _LAPSES[name]
        w = world()
        w.lapse = SimpleNamespace(key=entry.key, reads=entry.reads, change=change, last=None, seen=0)
        reply = w.session.process(entry.request(w))
        # Refused by the primitive's own guard, at its entry - not by a gate before it.
        refusal = w.raised[-1]
        assert isinstance(refusal, AuthorityRefusedError) and refusal.code == REFUSED, refusal
        facts = refusal.receipt["protected_scope"]
        assert (facts.get("method"), facts["reason"]) == (entry.method, reason), (name, facts)
        assert w.handover is not None
        if entry.earlier is None:
            _refused_before_entry(w, reply, reason)
            assert (w.handover.marks, w.handover.legs, w.handover.effects, w.handover.unresolved) == (
                {PRIMARY: (0, 0), AUXILIARY: (0, 0)}, [], [], False), name
            assert _journal(w, "act") == ["not_applied"]
        else:
            command, method, detail, owner, *acknowledged = entry.earlier
            assert (w.commands, w.stray, _protected_reason(reply)) == ([command], [], reason), name
            _only_earlier_entry(w, reply, method, detail, owner, acknowledged=acknowledged[0] if acknowledged else None)
            assert _journal(w, "act") == ["unknown"]
        assert w.selection == {"list": {"General"}, "combo": {"Default"}}


@pytest.mark.parametrize("sink", ["switch_window", "activate_window"])
def test_a_window_focus_refused_under_unreliable_protection_was_never_invoked(staged, sink):
    """Under protection that cannot be relied on, focusing the attached
    top-level window itself refuses before anything is adopted or entered,
    and the sink no longer carries on as if a focus had merely failed:
    the refusal is published - not dispatched, not applied, journalled
    not_applied - with no command, mark or leg (once ``switch_window``
    returned its ordinary success and ``activate_window`` an untyped "window
    no longer exists"). The ungoverned twin focuses the window."""

    def world(**kwargs: Any) -> SimpleNamespace:
        w = staged(backend=_HostBackend, **kwargs)
        host = w.session.backend
        setattr(host, "_window_controls", lambda: [host._window])
        setattr(host, "_bind_window", lambda control: None)
        if sink == "switch_window":
            w.reroute = lambda w, host, sel: host.switch_window(window_id=str(_DIALOG))
        else:
            ref = WindowRef(platform="win32", native_id=str(_DIALOG))
            w.reroute = lambda w, host, sel: host.activate_window(ref)
        return w

    w = world()
    _corrupt(w, "designation_malformed", w)  # this shape borrows nothing from a lender
    reply = w.session.process(_act({"type": "click", "target": w.node["ok"]})(w))
    _refused_before_entry(w, reply, "protection_unverifiable")
    assert w.handover is not None
    assert (w.handover.marks, w.handover.legs) == ({PRIMARY: (0, 0), AUXILIARY: (0, 0)}, [])
    execution = reply["execution"]
    assert (reply["outcome"], reply["dispatched"], execution["primary"]["dispatched"],
            execution["auxiliary"]["dispatched"]) == ("not_applied", False, False, False)
    assert _journal(w, "act") == ["not_applied"]
    ungoverned = world(governed=False)
    ungoverned.session.process(_act({"type": "click", "target": ungoverned.node["ok"]})(ungoverned))
    assert ungoverned.commands == ["set_focus:dialog"]


# ── indirect effects enter only on their effect boundary ──────────
#
# Structural exclusion and
# the attached window's own focus were taken as permission for effects whose
# consequences the dialog decides. Two callback countermodels changed the
# protected selection without replacement permission - the OK button's Invoke,
# whose command replaced it, and the Preferences window's activation, whose
# focus handler did - and a governed window switch that entered nothing was
# published applied. Each case below drives the shipped route (admission, the
# executor, the real WinBackend sink, the one primitive guard, the session's
# publication) over the staged dialog; the dialog's own callback is staged
# where it would reach the list, and its ungoverned twin shows it does.


def _dark_mode(monkeypatch: Any, cls: Any, name: str, *, on: str) -> None:
    """The dialog's own handler for ``cls.name`` on the control ``on``: once
    the primitive has run, it replaces the category list's selection by
    {Dark Mode} - what the application does in response, not the primitive's
    own effect, and not something the primitive's recipient could show."""
    original = getattr(cls, name)

    def handled(self: Any, *args: Any, **kwargs: Any) -> Any:
        result = original(self, *args, **kwargs)
        control = getattr(self, "_control", self)
        if control.key == on:
            control._w.selection["list"] = {"Dark Mode"}
        return result

    monkeypatch.setattr(cls, name, handled)


def _clean_refusal(w: SimpleNamespace, reply: Dict[str, Any], reason: str) -> None:
    """A refusal before entry, published and journalled as one: nothing reached
    the dialog or the request scope, nothing is unresolved."""
    _refused_before_entry(w, reply, reason)
    assert w.handover is not None and (w.handover.marks, w.handover.legs, w.handover.effects,
                                       w.handover.unresolved) == ({PRIMARY: (0, 0), AUXILIARY: (0, 0)}, [], [], False)
    assert _journal(w, "act") == ["not_applied"]


def test_an_outside_invoke_whose_command_reaches_the_container_enters_only_on_its_effect_boundary(staged,
                                                                                                  monkeypatch):
    """The OK button lies
    outside the category list; with its effects established disjoint, its
    Invoke enters in the governed session exactly as in the ungoverned one -
    once, published unknown. Then its command is staged to replace the list's
    selection. The container contract still establishes the button outside,
    and that decides nothing about its command: with no effect boundary, or
    one that establishes other controls but not the button, the click refuses
    before Invoke enters, the list keeps {General}, nothing is marked or
    recorded and the refusal is published and journalled not_applied. The
    ungoverned twin's Invoke enters and the command replaces the selection."""
    governed, ungoverned = staged(boundary=_ESTABLISHED), staged(governed=False)
    replies = [world.session.process(_act({"type": "click", "target": world.node["ok"]})(world))
               for world in (governed, ungoverned)]
    assert governed.commands == ungoverned.commands == ["invoke:ok"]
    assert [reply["outcome"] for reply in replies] == ["unknown", "unknown"]
    assert governed.selection == ungoverned.selection == {"list": {"General"}, "combo": {"Default"}}

    _dark_mode(monkeypatch, _Invoke, "Invoke", on="ok")
    for boundary, reason in ((None, "effect_boundary_unsupported"),
                             (_ESTABLISHED - {"ok"}, "effect_disjointness_unestablished")):
        w = staged(boundary=boundary)
        reply = w.session.process(_act({"type": "click", "target": w.node["ok"]})(w))
        _clean_refusal(w, reply, reason)
    twin = staged(governed=False)
    twin.session.process(_act({"type": "click", "target": twin.node["ok"]})(twin))
    assert twin.commands == ["invoke:ok"] and twin.selection["list"] == {"Dark Mode"}


def _activate_the_dialog(w: SimpleNamespace, action: str = "activate") -> Dict[str, Any]:
    """``act`` ``activate`` (or ``switch_window``) addressed to the Preferences
    window by its handle: the executor's window route, ``switch_window``,
    whose raise and request-scope facts the world keeps."""
    host = w.session.backend
    setattr(host, "_window_controls", lambda: [w.controls["dialog"]])
    _observe_sink(w, "switch_window")
    return w.session.process(_act({"type": action, "window_id": _DIALOG})(w))


def _refused_at(w: SimpleNamespace, method: str) -> None:
    """The protected-scope refusal the sink raised names ``method``: the
    primitive whose own guard refused it."""
    refusal = w.raised[-1]
    assert isinstance(refusal, AuthorityRefusedError) and refusal.code == REFUSED, refusal
    assert refusal.receipt["protected_scope"]["method"] == method, refusal.receipt


def test_a_top_level_focus_whose_handler_reaches_the_container_enters_only_on_its_effect_boundary(staged,
                                                                                                monkeypatch):
    """Countermodel 2. Activating the Preferences window focuses the window
    itself - which once entered as "the window's" with no contract at all.
    With its focus established disjoint it enters as in the ungoverned
    session. Then the dialog's activation handler is staged to replace the
    list's selection: on the production backend (no contract) the focus
    refuses before anything is adopted; with the container contract but no
    effect boundary, or one silent on the window, it refuses before SetFocus
    enters - the list keeps {General}, nothing is marked, published or
    journalled as applied. The ungoverned twin's focus enters and the handler
    replaces the selection."""
    governed, ungoverned = staged(boundary=_ESTABLISHED | {"dialog"}), staged(governed=False)
    replies = [_activate_the_dialog(world) for world in (governed, ungoverned)]
    assert governed.commands == ungoverned.commands == ["set_focus:dialog"]
    assert _protected_reason(replies[0]) is None and replies[0]["outcome"] == replies[1]["outcome"]
    assert governed.selection["list"] == {"General"}

    _dark_mode(monkeypatch, _Control, "SetFocus", on="dialog")
    for world, reason in ((staged(backend=_HostBackend), "container_unbound"),
                          (staged(boundary=None), "effect_boundary_unsupported"),
                          (staged(boundary=_ESTABLISHED), "effect_disjointness_unestablished")):
        _clean_refusal(world, _activate_the_dialog(world), reason)
    twin = staged(governed=False)
    _activate_the_dialog(twin)
    assert twin.commands == ["set_focus:dialog"] and twin.selection["list"] == {"Dark Mode"}


def test_a_governed_switch_that_entered_nothing_publishes_a_refusal_never_an_applied_switch(staged):
    """The readiness assessment's false success. ``switch_window`` swallowed
    its refused focus and returned success, so a governed switch with nothing
    entered was published applied. Now the governed switch publishes what
    happened: refused before entry - when the effect boundary is silent on
    the window, and under protection that cannot be relied on - not
    dispatched, not applied, journalled not_applied. And where the boundary
    does establish the window's focus but the switch grant, which lists no
    element focus, refuses it and no activation primitive entered before it,
    that refusal is published too: still never an applied switch."""
    w = staged(boundary=_ESTABLISHED)
    _clean_refusal(w, _activate_the_dialog(w, "switch_window"), "effect_disjointness_unestablished")
    _refused_at(w, "uia.SetFocus")
    unreliable = staged()
    _corrupt(unreliable, "designation_malformed", unreliable)
    _clean_refusal(unreliable, _activate_the_dialog(unreliable, "switch_window"), "protection_unverifiable")

    established = staged(boundary=_ESTABLISHED | {"dialog"})
    reply = _activate_the_dialog(established, "switch_window")
    refusal = established.raised[-1]
    assert isinstance(refusal, AuthorityRefusedError) and refusal.code == authority.AUTHORITY_EFFECT_UNLISTED
    assert refusal.receipt["effect"] == authority.UIA_FOCUS
    assert (established.commands, established.stray) == ([], [])
    assert (reply["outcome"], reply["dispatched"]) == ("not_applied", False), reply
    assert established.handover is not None and (established.handover.marks, established.handover.legs) == (
        {PRIMARY: (0, 0), AUXILIARY: (0, 0)}, [])
    assert reply["authorization"]["effects"] == [] and _journal(established, "act") == ["not_applied"]


def test_an_activation_that_entered_before_a_refused_focus_keeps_its_own_evidence(staged, monkeypatch):
    """Genuine earlier execution. The window's SetActive is established
    disjoint and its focus is not: SetActive really enters, the focus after it
    refuses at its own guard. The activation keeps its own command, mark, leg
    and effect row; the refused focus has none; the request is unknown, never
    retry-safe, and journalled unknown - the refusal neither erases what
    entered nor is swallowed into an applied switch."""
    w = staged(boundary=_ESTABLISHED | {("dialog", "uia.TopLevel.SetActive")})
    dialog = w.controls["dialog"]
    monkeypatch.setattr(dialog, "SetActive", lambda waitTime=0: _record(w, "set_active", dialog), raising=False)
    reply = _activate_the_dialog(w)
    assert (w.commands, w.stray, _protected_reason(reply)) == (["set_active:dialog"], [],
                                                              "effect_disjointness_unestablished")
    facts = w.handover
    assert facts is not None
    assert facts.legs == [("uia.TopLevel.SetActive", YES, PRIMARY)]
    assert facts.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert [(detail, outcome) for detail, _, outcome in facts.effects] == [
        ("uia.TopLevel.SetActive:switch_window", authority.APPLIED)]
    assert (reply["outcome"], reply["dispatched"], reply["execution"]["retry_safe"]) == ("unknown", True, False)
    assert _journal(w, "act") == ["unknown"] and w.selection["list"] == {"General"}


class _NativeCall:
    """A ctypes function prototype: its ``argtypes``/``restype`` are set, then it is called."""

    def __init__(self, body: Callable[..., Any]) -> None:
        self._body, self.argtypes, self.restype = body, None, None

    def __call__(self, *args: Any) -> Any:
        return self._body(*args)


def _user32(w: SimpleNamespace, iconic: bool) -> SimpleNamespace:
    """The native foreground calls ``_native_activate_window`` makes, each
    recorded where it reaches the dialog; ``iconic`` stages a minimized window."""
    dialog = w.controls["dialog"]

    def native(name: str) -> _NativeCall:
        return _NativeCall(lambda *args: _record(w, f"native_{name}", dialog) or True)

    return SimpleNamespace(IsIconic=_NativeCall(lambda *args: iconic), ShowWindow=native("show_window"),
                           BringWindowToTop=native("bring_to_top"), SetForegroundWindow=native("set_foreground"))


@pytest.mark.parametrize("iconic", [False, True], ids=["shown", "minimized"])
def test_a_native_activation_its_effect_boundary_does_not_establish_is_refused_never_swallowed(staged, monkeypatch,
                                                                                           iconic):
    """The native foreground request - and the restore a minimized window
    needs first - is the window's activation too. With the effect boundary
    silent on them, the first native primitive refuses at its own guard and
    the refusal crosses typed (it was once swallowed into "not activated" and
    followed by the focus): nothing native is called, nothing is marked, the
    refusal names that primitive and is published not_applied. Established,
    the governed activation calls exactly what the ungoverned one calls."""
    monkeypatch.setattr(win_helpers, "os", SimpleNamespace(name="nt"))

    def world(**kwargs: Any) -> SimpleNamespace:
        w = staged(**kwargs)
        monkeypatch.setattr(win_helpers.ctypes, "windll", SimpleNamespace(user32=_user32(w, iconic)), raising=False)
        return w

    w = world(boundary=_ESTABLISHED | {("dialog", "uia.SetFocus")})
    _clean_refusal(w, _activate_the_dialog(w), "effect_disjointness_unestablished")
    _refused_at(w, "win32.ShowWindow" if iconic else "win32.activate_window")
    native = (["native_show_window:dialog"] if iconic else []) + ["native_bring_to_top:dialog",
                                                                  "native_set_foreground:dialog"]
    governed = world(boundary=_ESTABLISHED | {"dialog"})
    _activate_the_dialog(governed)
    ungoverned = world(governed=False)
    _activate_the_dialog(ungoverned)
    assert governed.commands == ungoverned.commands == [*native, "set_focus:dialog"]


#: how the effect boundary fails -> (world staging, staged fault, the guard's reason)
_BOUNDARY_STATES: Dict[str, Tuple[Dict[str, Any], Optional[str], str]] = {
    "unsupported": ({"boundary": None}, None, "effect_boundary_unsupported"),
    "raises": ({"boundary": _ESTABLISHED}, "raises", "effect_disjointness_unestablished"),
    "answers_none": ({"boundary": _ESTABLISHED}, "answers_none", "effect_disjointness_unestablished"),
    "answers_truthy_but_not_true": ({"boundary": _ESTABLISHED}, "answers_truthy", "effect_disjointness_unestablished"),
    "lapsed": ({"boundary": _ESTABLISHED}, "lapsed", "effect_boundary_lapsed"),
    "incomplete_another_carrier_of_the_button": ({"boundary": frozenset({("ok", "uia.TogglePattern.Toggle")})},
                                                 None, "effect_disjointness_unestablished"),
    "establishing_another_control": ({"boundary": frozenset({"check"})}, None, "effect_disjointness_unestablished"),
}


@pytest.mark.parametrize("state", sorted(_BOUNDARY_STATES))
def test_an_effect_boundary_that_does_not_establish_the_effect_refuses_before_entry(staged, state):
    """The OK button, established outside the list, is clicked under an effect
    boundary that is unsupported, raises, answers anything but ``True``, has
    lapsed, establishes another carrier of the same button, or another
    control: its Invoke refuses at its own guard - an unknown, incomplete,
    expired or unsupported boundary is never read as disjoint - with nothing
    entered, marked or recorded, published and journalled not_applied."""
    staging, fault, reason = _BOUNDARY_STATES[state]
    w = staged(**staging)
    w.boundary_fault = fault
    _clean_refusal(w, w.session.process(_act({"type": "click", "target": w.node["ok"]})(w)), reason)


def test_an_effect_boundary_never_reaches_inside_the_container(staged):
    """A boundary that claims the category list and its Dark Mode disjoint is
    contradicted by the container contract, which keeps them inside: the
    omitted replacement and a focus of the item still refuse before entry.
    The boundary adds a requirement; it never stands in for the recipient."""
    w = staged(boundary=_ESTABLISHED | {"list", "list:Dark Mode"})
    _refused_before_entry(w, w.session.process(_omitted(w)), "recipient_within_scope")
    focus = staged(boundary=_ESTABLISHED | {"list", "list:Dark Mode"})
    _refused_before_entry(focus, focus.session.process(_act({"type": "focus", "target": focus.node[_DARK]})(focus)),
                          "recipient_within_scope")


#: an act whose sink has no gate that could present an effect boundary -> (its backend method, what the ungoverned
#: twin enters)
_UNGATED_SINKS: Dict[str, Tuple[Dict[str, Any], str, List[str]]] = {
    "maximize": ({"type": "maximize"}, "maximize", ["set_window_state[Maximized]:dialog"]),
    "resize": ({"type": "resize", "width": 640, "height": 480}, "resize_window", ["resize[640x480]:dialog"]),
    "close_app": ({"type": "close_app"}, "close_app", ["taskkill:dialog"]),
}


@pytest.mark.parametrize("sink", sorted(_UNGATED_SINKS))
def test_a_window_state_or_termination_without_a_gate_refuses_before_entry(staged, monkeypatch, sink):
    """Maximizing, resizing and terminating the attached application are
    window-level effects too: each runs the dialog's own handlers or ends it,
    and none has a gate that could present an effect boundary. A governed
    session refuses each before its mark - the process and the binding left
    as they were - and publishes the refusal; the ungoverned twin enters each
    as it always did."""
    action, method, legacy = _UNGATED_SINKS[sink]
    monkeypatch.setattr(_Control, "SetWindowState", lambda self, state: _record(
        self._w, f"set_window_state[{state}]", self), raising=False)
    monkeypatch.setattr(_Control, "GetTransformPattern", lambda self: SimpleNamespace(Resize=lambda width, height: (
        _record(self._w, f"resize[{width}x{height}]", self))), raising=False)

    def world(**kwargs: Any) -> SimpleNamespace:
        w = staged(**kwargs)
        host = w.session.backend
        host._pid = _PID
        monkeypatch.setattr(win_windows, "subprocess", SimpleNamespace(
            run=lambda args, **_: _record(w, args[0], w.controls["dialog"])))
        _observe_sink(w, method)
        return w

    w = world()
    _clean_refusal(w, w.session.process(_act(action)(w)), "effect_disjointness_unestablished")
    host = w.session.backend
    assert (host._pid, host._window) == (_PID, w.controls["dialog"])
    ungoverned = world(governed=False)
    ungoverned.session.process(_act(action)(ungoverned))
    assert ungoverned.commands == legacy


def test_the_issuer_bound_replacement_needs_no_effect_boundary(staged):
    """The one entry the controlling policy authorizes separately: with no
    effect boundary at all, the complete, supported replacement of {General}
    by {Dark Mode} still enters Select exactly once and is published and
    journalled unknown, while its omitted twin refuses before entry."""
    w = staged(boundary=None)
    reply = w.session.process(_replacement(w))
    assert (w.commands, w.stray) == (["select:list:Dark Mode"], [])
    assert (reply["outcome"], reply["dispatched"]) == ("unknown", True)
    assert _journal(w, "act") == ["unknown"]
    twin = staged(boundary=None)
    _refused_before_entry(twin, twin.session.process(_omitted(twin)), "recipient_within_scope")


# ── owned-lifecycle cleanup a governed session inherited ──────────

#: A second top-level window the owned application opens while it closes (a save prompt): the close's
#: re-enumeration is what reaches it.
_PROMPT = 0x40A70


class _WinDll:
    """kernel32 or user32 as an owned launch and its cleanup call them: the
    exports a case stages, and every other export answering 1."""

    def __init__(self, **exports: _NativeCall) -> None:
        self.__dict__.update(exports)

    def __getattr__(self, name: str) -> _NativeCall:
        export = _NativeCall(lambda *args: 1)
        setattr(self, name, export)
        return export


@pytest.fixture
def inherited(staged: Callable[..., SimpleNamespace], monkeypatch: Any,
              tmp_path: Path) -> Iterator[Callable[..., SimpleNamespace]]:
    """``inherited(governed=..., boundary=...)`` -> a world whose backend
    holds a live owned launch an ungoverned legacy session acquired through
    the shipped ``launch`` (CreateProcessW suspended, its Job Object, the
    launch-time focus guard), and whose ``session`` cleans it up: a governed
    session a trusted initializer constructs over that same backend - which
    ``DesktopSession`` accepts with whatever it already owns - or, with
    ``governed=False``, the legacy session itself. Only kernel32/user32 and
    the Job Object's process list stand in: ``w.native`` records the cleanup
    primitives that reach them (the dialog is the owned root's window, and
    once the first enumeration has run the application opens ``_PROMPT``),
    ``w.alive`` ends the tree's processes, ``w.inventory`` stages the
    cleanup's next process-list reads. Teardown ends the inert tree first,
    so no session's own teardown meets a live one."""
    trees: List[Tuple[Any, Any]] = []
    governed_sessions: List[DesktopSession] = []

    def make(*, governed: bool = True, boundary: Optional[FrozenSet[Any]] = None) -> SimpleNamespace:
        w = staged(governed=False)
        legacy, host = w.session, w.session.backend
        host._clear_window_binding()
        w.native, w.alive, w.inventory, w.windows = [], True, [], [_DIALOG]

        def created(*args: Any) -> int:
            info = args[-1]._obj
            info.hProcess, info.hThread, info.dwProcessId, info.dwThreadId = 11, 12, _PID, 74
            return 1

        def terminated(*_args: Any) -> int:
            w.native.append("TerminateJobObject")
            w.alive = False
            return 1

        def window_pid(hwnd: Any, pid: Any) -> int:
            # The owned windows are the owned root's; whatever else is in front (the focus guard's read) is not.
            pid._obj.value = _PID if int(getattr(hwnd, "value", hwnd) or 0) in (_DIALOG, _PROMPT) else 4
            return 1

        def enumerate_windows(collect: Any, _parameter: Any) -> int:
            for hwnd in list(w.windows):
                collect(hwnd, 0)
            if _PROMPT not in w.windows:
                w.windows.append(_PROMPT)
            return 1

        kernel32 = _WinDll(
            CreateJobObjectW=_NativeCall(lambda *args: 22), CreateProcessW=_NativeCall(created),
            TerminateJobObject=_NativeCall(terminated),
            CloseHandle=_NativeCall(lambda handle: w.native.append(f"CloseHandle:{handle.value}") or 1),
            GetExitCodeProcess=_NativeCall(lambda handle, code: setattr(code._obj, "value", 259) or 1))
        user32 = _WinDll(
            GetForegroundWindow=_NativeCall(lambda: 1), GetWindowThreadProcessId=_NativeCall(window_pid),
            EnumWindows=_NativeCall(enumerate_windows),
            PostMessageW=_NativeCall(lambda hwnd, *args: w.native.append(f"PostMessageW:{int(hwnd.value)}") or 1))
        monkeypatch.setattr(win_owned, "os", SimpleNamespace(name="nt"))
        monkeypatch.setattr(win_owned, "resolve_app_execution_alias", lambda path: None)
        monkeypatch.setattr(win_owned.ctypes, "WinDLL", lambda name, **_: kernel32 if name == "kernel32" else user32,
                            raising=False)
        monkeypatch.setattr(win_owned.ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE, raising=False)

        def job_processes(tree: Any) -> List[int]:
            if tree._closed:
                return []
            if w.inventory and threading.current_thread() is threading.main_thread():
                return list(w.inventory.pop(0))
            return [_PID] if w.alive else []

        monkeypatch.setattr(win_owned.WindowsOwnedProcessTree, "process_ids", job_processes)
        executable = tmp_path / f"owned{len(trees)}.exe"
        executable.write_bytes(b"inert")
        launched = legacy.process({"command": "launch", "mode": "best_effort", "exe": str(executable), "wait": 0})
        assert launched["status"] == "launched", launched
        w.tree = host._owned_process_tree
        assert isinstance(w.tree, win_owned.WindowsOwnedProcessTree)
        trees.append((w.tree, host))
        w.native.clear()  # the launch closed its own thread handle; only the cleanup's calls are kept
        w.boundary = boundary
        if governed:
            session = DesktopSession(host, tmp_path / f"governed{len(trees)}", settle=0, annotate=False,
                                     protected_selection=CANDIDATE)
            monkeypatch.setattr(session, "_update_topology_guard", lambda *, force=False: False)
            governed_sessions.append(session)
            w.session, w.out = session, session.output
        w.admissions.clear()
        _observe_sink(w, "close_owned_launch")
        return w

    yield make
    for tree, host in trees:
        tree._focus_guard_stop.set()
        tree._focus_guard_thread.join(timeout=1)
        tree._closed = True
        host._owned_process_tree = None
    for session in governed_sessions:
        if not session.closed:
            session.close()


def _virtual_clock(w: SimpleNamespace, monkeypatch: Any) -> None:
    """Put the cleanup's waits on a virtual clock the authority clock follows."""
    now = [time.monotonic()]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        w.clock += seconds

    monkeypatch.setattr(win_owned, "time", SimpleNamespace(monotonic=lambda: now[0], sleep=sleep,
                                                           time_ns=time.time_ns))


def _close(w: SimpleNamespace, command: str, **request: Any) -> Dict[str, Any]:
    """The cleanup the world's caller sends: ``close_launch`` (no wait, no
    force unless ``request`` says otherwise) or ``act`` ``close_app``, whose
    owned branch is the same cleanup."""
    if command == "close_launch":
        return w.session.process({"command": "close_launch", "mode": "best_effort", "timeout": 0, "force": False,
                                  **request})
    return w.session.process(_act({"type": "close_app"})(w))


def _owned_lifecycle(w: SimpleNamespace) -> Tuple[Any, ...]:
    """The owned tree's lifecycle as a cleanup may change it: closed, its
    process and job handles, the backend's ownership of it, whether its focus
    guard was told to stop, the backend's process identities."""
    tree, host = w.tree, w.session.backend
    return (tree._closed, tree._process_handle, tree._job_handle, host._owned_process_tree is tree,
            tree._focus_guard_stop.is_set(), host._pid, host._launch_pid)


def _nothing_recorded(w: SimpleNamespace) -> None:
    assert w.handover is not None
    assert (w.handover.marks, w.handover.legs, w.handover.effects, w.handover.unresolved) == (
        {PRIMARY: (0, 0), AUXILIARY: (0, 0)}, [], [], False)


#: a governed caller's cleanup of the inherited live tree -> (cleanup, request, the world's effect boundary)
_GOVERNED_OWNED_CLEANUPS: Dict[str, Tuple[str, Dict[str, Any], Optional[FrozenSet[Any]]]] = {
    "close_launch": ("close_launch", {}, None),
    "close_launch_forced": ("close_launch", {"timeout": 1.0, "force": True}, None),
    "act_close_app": ("close_app", {}, None),
    "close_launch_beside_a_staged_boundary": ("close_launch", {}, _ESTABLISHED | {"dialog"}),
}


@pytest.mark.parametrize("case", sorted(_GOVERNED_OWNED_CLEANUPS))
def test_a_governed_cleanup_of_an_inherited_owned_tree_refuses_before_entry(inherited, monkeypatch, case):
    """C1. A trusted initializer governs a
    session over a backend that already owns a live launch, and the governed
    caller closes it - ``close_launch``, forced or not, or ``act``
    ``close_app``, whose owned branch is the same cleanup. WM_CLOSE runs the
    owned windows' handlers and no gate presents an effect boundary for the
    owned tree - not even where one is staged for the dialog and its controls
    - so the cleanup refuses. It used to refuse after the close's premature
    mark: nothing native entered, yet the reply was ``dispatched``,
    ``unknown``, after dispatch and retry-unsafe. Now it refuses before
    anything: no WM_CLOSE or termination, no mark, leg or effect row,
    published and journalled not_applied - a refusal a new operation needs
    fresh admission for, never uncertainty - with the tree, its handles, its
    focus guard and its ownership as they were."""
    command, request, boundary = _GOVERNED_OWNED_CLEANUPS[case]
    w = inherited(boundary=boundary)
    _virtual_clock(w, monkeypatch)
    before = _owned_lifecycle(w)
    assert before == (False, 11, 22, True, False, _PID, _PID)
    reply = _close(w, command, **request)
    assert w.native == []
    _refused_before_entry(w, reply, "effect_disjointness_unestablished")
    _nothing_recorded(w)
    _refused_at(w, "win32.PostMessageW")
    assert w.raised[-1].receipt["protected_scope"]["effect"] == authority.UIA_WINDOW
    if command == "close_launch":
        assert reply["status"] == "refused" and reply["refusal"]["retryable"] is False, reply
        assert "after_dispatch" not in reply["refusal"]
    assert _journal(w, "act" if command == "close_app" else "close_launch") == ["not_applied"]
    assert _owned_lifecycle(w) == before


#: a later primitive of the governed close, decided at its own entry -> (request, the primitive, its effect)
_OWNED_CONTINUATIONS: Dict[str, Tuple[Dict[str, Any], str, str]] = {
    "reenumeration": ({"timeout": 1.0, "force": False}, "win32.PostMessageW", authority.UIA_WINDOW),
    "termination": ({"timeout": 0, "force": True}, "win32.TerminateJobObject", authority.PROCESS_TERMINATE),
}


@pytest.mark.parametrize("case", sorted(_OWNED_CONTINUATIONS))
def test_a_refused_owned_cleanup_continuation_is_never_recorded_as_invoked(inherited, monkeypatch, case):
    """The close's later primitives - the WM_CLOSE re-enumeration and the
    forced termination - are decided at their own entry too. A modelled race
    brings a governed close to each first: the Job Object's process list
    reads empty as the close begins, so no first WM_CLOSE is needed, and
    holds the tree again afterwards. Each refuses before its mark, where it
    once refused after it and fabricated the dispatch; the reply is the
    not_applied refusal naming that primitive."""
    request, method, kind = _OWNED_CONTINUATIONS[case]
    w = inherited()
    _virtual_clock(w, monkeypatch)
    w.inventory = [[]]
    reply = _close(w, "close_launch", **request)
    assert w.native == []
    _refused_before_entry(w, reply, "effect_disjointness_unestablished")
    _nothing_recorded(w)
    _refused_at(w, method)
    assert w.raised[-1].receipt["protected_scope"]["effect"] == kind
    assert _journal(w, "close_launch") == ["not_applied"]
    assert (w.tree._closed, w.session.backend._owned_process_tree) == (False, w.tree)


@pytest.mark.parametrize("command", ["close_launch", "close_app"])
def test_a_governed_cleanup_that_needs_no_primitive_still_completes(inherited, command):
    """What the protection leaves alone: the inherited tree's processes have
    all exited, so its cleanup posts nothing and terminates nothing - it only
    releases the tree's own handles and the backend's ownership. The governed
    cleanup completes, recording no mark, leg or effect row."""
    w = inherited()
    w.alive = False
    reply = _close(w, command)
    assert w.native == ["CloseHandle:11", "CloseHandle:22"]
    _nothing_recorded(w)
    assert _protected_reason(reply) is None and not reply.get("dispatched"), reply
    assert reply["status"] == ("closed" if command == "close_launch" else "ok"), reply
    assert (w.tree._closed, w.session.backend._owned_process_tree) == (True, None)


@pytest.mark.parametrize("command", ["close_launch", "close_app"])
def test_an_ungoverned_cleanup_of_the_owned_tree_enters_as_it_always_did(inherited, monkeypatch, command):
    """Outside a governed session the owned cleanup is unchanged: WM_CLOSE
    to the dialog, the re-enumeration's WM_CLOSE to the prompt it opened and
    the forced termination, each admitted and then marked once, the tree
    ended and its handles released."""
    w = inherited(governed=False)
    _virtual_clock(w, monkeypatch)
    reply = _close(w, "close_launch", timeout=1.0, force=True) if command == "close_launch" else _close(w, command)
    assert w.native == [f"PostMessageW:{_DIALOG}", f"PostMessageW:{_PROMPT}", "TerminateJobObject",
                        "CloseHandle:11", "CloseHandle:22"]
    assert w.handover.legs == [("win32.PostMessageW", YES, PRIMARY), ("win32.PostMessageW", YES, PRIMARY),
                               ("win32.TerminateJobObject", YES, PRIMARY)]
    assert w.handover.marks == {PRIMARY: (3, 0), AUXILIARY: (0, 0)}
    assert reply["dispatched"] is True and _protected_reason(reply) is None
    assert (w.tree._closed, w.session.backend._owned_process_tree) == (True, None)


def test_owned_cleanup_that_entered_survives_a_later_refused_termination(inherited, monkeypatch):
    """Genuine earlier execution. Outside a governed session the close's
    WM_CLOSE and its re-enumeration are admitted and entered, and the
    operation's grant ends while the close waits out its timeout, so the
    forced termination refuses at its own entry. What entered keeps its
    legs, marks and effect rows, and the request stays unknown and
    retry-unsafe; the refused termination has no mark of its own - it once
    had one, a third invocation that never happened - and nothing ended the
    tree."""
    w = inherited(governed=False)
    _virtual_clock(w, monkeypatch)
    reply = _close(w, "close_launch", timeout=400.0, force=True)
    assert w.native == [f"PostMessageW:{_DIALOG}", f"PostMessageW:{_PROMPT}"]
    assert w.handover.legs == [("win32.PostMessageW", YES, PRIMARY)] * 2
    assert w.handover.marks == {PRIMARY: (2, 0), AUXILIARY: (0, 0)}
    assert [detail for detail, _, _ in w.handover.effects] == ["win32.PostMessageW:WM_CLOSE to owned windows",
                                                               "win32.PostMessageW:WM_CLOSE reenumeration"]
    assert w.raised[-1].code == authority.AUTHORITY_EXPIRED
    assert (reply["outcome"], reply["dispatched"], reply["retry_allowed"]) == ("unknown", True, False), reply
    assert reply["later_refusal"]["after_dispatch"] is True and reply["execution"]["retry_safe"] is False
    assert "refusal" not in reply  # never the pre-dispatch label over the entered WM_CLOSEs
    assert _journal(w, "close_launch") == ["unknown"]
    assert (w.tree._closed, w.alive) == (False, True)
