"""Selection replacement: one issuer-bound Select, mediated at every Windows entry.

The operation: replace the COMPLETE, expressly authorized
initial selection S0 of a container C with exactly {T} - T initially
unselected, every member of S0 expressly cleared - carried by one typed clause,
``act.action.selection_replacement``, on a click of T. The caller's clause is a
request for permission; the session issuer binds C, T and S0 to exact Windows
identities; admission narrows the grant to the one Select; and every Windows
``SelectionItem.Select`` entry re-proves that binding against the live provider
or refuses before entry.

These tests drive the shipped route - the session's admission (the issuer),
the executor and the real WinBackend - over a staged Notepad++ 8.7.1
Preferences dialog: the category listbox IDC_LIST_DLGTITLE (resource id 6002)
with General selected and Dark Mode unselected, beside a Theme combo that holds
a same-named Dark Mode item. Only the UIA provider objects, pyautogui,
host-observation reads and the authority clock stand in. The staged providers
come with their own selection contract (nothing but the fixture writes their
selection), which is what lets the gate enter at all: a live provider has no
such contract on this build, and refuses (fail closed). Entering Select here
proves that the authorization admits exactly the one permitted entry - never
that a native provider supports, completes or acknowledges it.
"""
from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win import WinBackend  # noqa: E402
from src.mcp_agent_results import _never_dispatched  # noqa: E402
from src.mcp_server import McpSessionServer  # noqa: E402
from src.platform import authority  # noqa: E402
from src.platform.contracts import AuthorityRefusedError, InputError  # noqa: E402
from src.platform.dispatch_scope import (  # noqa: E402
    AUXILIARY, PRIMARY, YES, DispatchLeg, auxiliary_scope, current_scope, mark, record_unresolved,
)
from src.script.schema import ScriptError, validate_script  # noqa: E402
from src.session import DesktopSession  # noqa: E402
from tests.authority_helpers import admission_context  # noqa: E402

# ── The staged dialog ────────────────────────────────────────────────────────

_PID = 7104
_DIALOG_HWND, _LIST_HWND, _COMBO_HWND = 0x40A1C, 0x40A3E, 0x40A52
#: IDC_LIST_DLGTITLE's categories: General (index 0) and Dark Mode (index 3) are the
#: source-backed candidates; the others only fill the list.
_CATEGORIES = ("General", "Toolbar", "Tab Bar", "Dark Mode", "Margins/Border/Edge")
_THEMES = ("Default", "Dark Mode")
_SELECT = "uia.SelectionItemPattern.Select"
_ROW = f"{_SELECT}:selection_replacement"
_UNREAD = "provider_reply_not_interpreted"
_KEY = "selection_replacement"
_NOTHING = {PRIMARY: (0, 0), AUXILIARY: (0, 0)}
_LATE = authority.DEFAULT_DEADLINE + 1.0


def _state(since: int = 0) -> SimpleNamespace:
    """The request scope's slice from ``since`` - marks and legs per owner, in
    the order recorded - beside the operation's effect rows and latch."""
    scope = current_scope()
    assert scope is not None
    order: List[str] = []
    for at in range(since, len(scope)):
        if len(scope.provenance(since=at, limit=4096)) > len(scope.provenance(since=at + 1, limit=4096)):
            order.append("leg")
        elif sum(scope.peek_marks(since=at)) > sum(scope.peek_marks(since=at + 1)):
            order.append("mark")
    context = authority.current_context()
    execution = context.execution if context is not None else None
    return SimpleNamespace(
        marks={owner: scope.peek_marks(owner, since=since) for owner in (PRIMARY, AUXILIARY)},
        legs=[(leg["method"], leg["dispatched"], leg["ownership"]) for leg in scope.provenance(since=since, limit=4096)],
        order=order,
        unresolved=scope.has_unresolved(since=since),
        ledger=[(e.detail, e.role, e.outcome, e.cause) for e in execution.effects] if execution is not None else [],
        latched=execution is not None and execution.restriction is not None,
    )


class _Rect:
    def __init__(self, left: int, top: int, right: int, bottom: int) -> None:
        self.left, self.top, self.right, self.bottom = left, top, right, bottom


class _Raw:
    """One ``IUIAutomationElement`` as a raw COM selection array hands it out.
    ``convertible=False`` is an element the pinned wrapper's ``GetSelection``
    would drop (its control type converts to no Control), though it is selected."""

    def __init__(self, w: SimpleNamespace, control: "_Control", *, convertible: bool = True) -> None:
        self._w, self._control, self._convertible = w, control, convertible

    @property
    def CurrentProcessId(self) -> int:
        return self._control.ProcessId

    @property
    def CurrentNativeWindowHandle(self) -> Optional[int]:
        return self._control.NativeWindowHandle or None

    @property
    def CurrentControlType(self) -> int:
        return 50007 if self._convertible else 0

    @property
    def CurrentName(self) -> str:
        return self._control.Name

    def GetRuntimeId(self) -> Tuple[int, ...]:
        if self._w.faults.get(f"runtime_id:{self._control.key}"):
            raise RuntimeError("COMError: the element is not available")
        return tuple(self._control.RuntimeId)


class _Array:
    """An ``IUIAutomationElementArray``."""

    def __init__(self, w: SimpleNamespace, elements: List[_Raw]) -> None:
        self._w, self._elements = w, elements

    @property
    def Length(self) -> int:
        fault = self._w.faults.get("length")
        if fault == "raise":
            raise RuntimeError("COMError: the selection length is unavailable")
        return len(self._elements) + (1 if fault == "overstate" else 0)

    def GetElement(self, index: int) -> Optional[_Raw]:
        fault = self._w.faults.get(f"element:{index}")
        if fault == "raise":
            raise RuntimeError("COMError: the element is not available")
        if fault == "null":
            return None
        return self._elements[index]


class _RawSelection:
    """A container's ``IUIAutomationSelectionPattern``; reading its selection
    first runs the world's change staged for that read, once."""

    def __init__(self, w: SimpleNamespace, container: "_Control") -> None:
        self._w, self._container = w, container

    def GetCurrentSelection(self) -> Optional[_Array]:
        w = self._w
        change = w.during.pop("selection", None)
        if change is not None:
            change(w)
        fault = w.faults.get("selection")
        if fault == "null":
            return None
        elements = [_Raw(w, child) for child in self._container.GetChildren() if child.selected()]
        if fault == "duplicate":
            elements.append(elements[0])
        if fault == "unconvertible_extra":
            elements.append(_Raw(w, w.hidden, convertible=False))
        return _Array(w, elements)


class _Selection:
    def __init__(self, raw: _RawSelection) -> None:
        self.pattern = raw


class _RawItem:
    """A list item's ``IUIAutomationSelectionItemPattern``."""

    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control

    @property
    def CurrentIsSelected(self) -> Any:
        fault = self._w.faults.get("is_selected")
        if fault == "raise":
            raise RuntimeError("COMError: IsSelected is unavailable")
        if fault == "unreadable":
            return None
        if fault == "claims_selected":
            return 1
        return int(self._control.selected())

    @property
    def CurrentSelectionContainer(self) -> Optional[_Raw]:
        fault = self._w.faults.get("container")
        if fault == "raise":
            raise RuntimeError("COMError: the selection container is unavailable")
        if fault == "other":
            return _Raw(self._w, self._w.controls["combo"])
        parent = self._control.parent
        return None if parent is None else _Raw(self._w, parent)


class _Item:
    """The wrapper's SelectionItemPattern: ``Select`` records the request scope
    and the grant at its ingress, then replaces its container's selection -
    unless the world fails it before that, or after it (its reply lost) - and
    returns what the world staged (True unless a case says)."""

    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control
        self.pattern = _RawItem(w, control)

    @property
    def IsSelected(self) -> bool:
        return self._control.selected()

    def Select(self) -> Any:
        w = self._w
        w.entries.append(SimpleNamespace(key=self._control.key, ingress=_state(), grant=authority.current_grant()))
        fault = w.faults.get("select")
        if fault == "before":
            raise RuntimeError("UIA Select failed before it changed the selection")
        parent = self._control.parent
        assert parent is not None, f"{self._control.key} is in no container"
        chosen = w.selection[parent.key]
        chosen.clear()
        chosen.add(self._control.Name)
        w.commands.append(f"select:{self._control.key}")
        if fault == "after":
            raise RuntimeError("UIA Select changed the selection and its reply was lost")
        return w.returns.get("select", True)


class _Expand:
    def __init__(self, w: SimpleNamespace, control: "_Control") -> None:
        self._w, self._control = w, control
        self.ExpandCollapseState = 0

    def Expand(self) -> None:
        self._w.commands.append(f"expand:{self._control.key}")

    def Collapse(self) -> None:
        self._w.commands.append(f"collapse:{self._control.key}")


class _Control:
    """A staged ``uiautomation.Control`` of the Preferences dialog."""

    def __init__(self, w: SimpleNamespace, key: str, name: str, control_type: str, *, runtime_id: List[int],
                 hwnd: int = 0, automation_id: str = "", class_name: str = "",
                 rect: Tuple[int, int, int, int] = (0, 0, 40, 18), children: Tuple[_Control, ...] = ()) -> None:
        self._w, self.key = w, key
        self.Name, self.ControlTypeName = name, control_type
        self.AutomationId, self.ClassName = automation_id, class_name
        self.ProcessId, self.NativeWindowHandle, self.RuntimeId = _PID, hwnd, list(runtime_id)
        self.IsEnabled, self.IsOffscreen = True, False
        self.BoundingRectangle = _Rect(*rect)
        self.parent: Optional[_Control] = None
        self._children = list(children)
        for child in self._children:
            child.parent = self

    def selected(self) -> bool:
        assert self.parent is not None
        return self.Name in self._w.selection[self.parent.key]

    def GetRuntimeId(self) -> List[int]:
        if self._w.faults.get(f"walk_runtime_id:{self.key}"):
            raise RuntimeError("COMError: the element is not available")
        return list(self.RuntimeId)

    def GetChildren(self) -> List["_Control"]:
        return list(self._children)

    def GetSelectionItemPattern(self) -> Optional[_Item]:
        if self.ControlTypeName != "ListItemControl" or self._w.faults.get(f"no_item:{self.key}"):
            return None
        return _Item(self._w, self)

    def GetSelectionPattern(self) -> Optional[_Selection]:
        if self.ControlTypeName not in ("ListControl", "ComboBoxControl"):
            return None
        return _Selection(_RawSelection(self._w, self))

    def GetExpandCollapsePattern(self) -> Optional[_Expand]:
        return _Expand(self._w, self) if self.ControlTypeName == "ComboBoxControl" else None

    def GetInvokePattern(self) -> None:
        return None

    def GetTogglePattern(self) -> None:
        return None

    def GetValuePattern(self) -> None:
        return None


def _dialog(w: SimpleNamespace) -> _Control:
    """Preferences: the category listbox (General selected) and the Theme combo
    (Default selected) whose items include a same-named Dark Mode."""
    items = [_Control(w, f"list:{name}", name, "ListItemControl", runtime_id=[4, _LIST_HWND, index + 1],
                      rect=(20, 40 + 18 * index, 180, 56 + 18 * index)) for index, name in enumerate(_CATEGORIES)]
    listbox = _Control(w, "list", "", "ListControl", runtime_id=[42, _LIST_HWND], hwnd=_LIST_HWND,
                       automation_id="6002", class_name="ListBox", rect=(15, 35, 185, 400), children=tuple(items))
    themes = [_Control(w, f"combo:{name}", name, "ListItemControl", runtime_id=[4, _COMBO_HWND, index + 1],
                       rect=(220, 80 + 18 * index, 400, 96 + 18 * index)) for index, name in enumerate(_THEMES)]
    combo = _Control(w, "combo", "Theme", "ComboBoxControl", runtime_id=[42, _COMBO_HWND], hwnd=_COMBO_HWND,
                     automation_id="6113", class_name="ComboBox", rect=(220, 50, 400, 72), children=tuple(themes))
    dialog = _Control(w, "dialog", "Preferences", "WindowControl", runtime_id=[42, _DIALOG_HWND], hwnd=_DIALOG_HWND,
                      class_name="#32770", rect=(0, 0, 560, 420), children=(listbox, combo))
    dialog.parent = None
    w.controls = {control.key: control for control in (dialog, listbox, combo, *items, *themes)}
    # A selected element the provider reports but the walk never shows (and the wrapper cannot convert).
    w.hidden = _Control(w, "list:<hidden>", "Recent Files History", "ListItemControl",
                        runtime_id=[4, _LIST_HWND, 99])
    w.hidden.parent = listbox
    return dialog


class _Contract:
    """The fixture's own selection contract: its invariant is the world's
    generation, which a case that stages concurrent activity bumps."""

    def __init__(self, w: SimpleNamespace) -> None:
        self._w, self._at = w, w.generation

    def holds(self) -> bool:
        return self._w.generation == self._at


class _HostBackend(WinBackend):
    """The real Windows backend. Only host-observation reads stand in."""

    window_id = str(_DIALOG_HWND)

    def get_window_info(self) -> Dict[str, Any]:
        return {"window_id": self.window_id, "title": "Preferences", "focused": True}

    def list_windows(self) -> Any:
        return []

    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((420, 560, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return []


class _Backend(_HostBackend):
    """The host backend over providers that come with the fixture's contract
    (withheld when ``w.supported`` is false)."""

    #: The world ``_attach`` hands every backend; a backend no world was handed withholds the contract.
    _w: SimpleNamespace = SimpleNamespace(supported=False)

    def _selection_replacement_support(self, container: Any) -> Optional[_Contract]:
        return _Contract(self._w) if self._w.supported else None


def _world(monkeypatch: Any) -> SimpleNamespace:
    """The seams: pyautogui, whose every call is stray input; an authority
    clock offset by ``w.clock`` seconds; and an observer on every recorded
    admission a sink asks for - its kind, detail and answer."""
    w = SimpleNamespace(selection={"list": {"General"}, "combo": {"Default"}}, entries=[], commands=[], stray=[],
                        admissions=[], raised=[], handover_state=None, faults={}, during={}, returns={},
                        generation=0, supported=True, clock=0.0, before_click=None, substitute=None,
                        reroute=None, repeat=False, owner=None, again=[], session=None, node={})

    def stray(name: str) -> Callable[..., None]:
        return lambda *args, **kwargs: w.stray.append(name)

    monkeypatch.setitem(sys.modules, "pyautogui", SimpleNamespace(**{name: stray(name) for name in (
        "click", "moveTo", "dragTo", "hotkey", "typewrite", "write", "press", "keyDown", "keyUp", "scroll",
        "hscroll", "mouseDown", "mouseUp")}))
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


def _attach(w: SimpleNamespace, backend: WinBackend) -> WinBackend:
    """Attach the dialog. The executor's hand-over to ``click`` first runs the
    world's staged change, may substitute what it presents or route it to
    another Select entry path, and keeps what it raised and the request scope
    at that moment."""
    setattr(backend, "_w", w)
    backend._window = _dialog(w)
    backend.window_generation = 1
    click = backend.click

    def handed_over(**sel: Any) -> Any:
        if w.before_click is not None:
            w.before_click(w)
        if w.substitute is not None:
            sel = w.substitute(w, dict(sel))
        try:
            with auxiliary_scope() if w.owner == AUXILIARY else contextlib.nullcontext():
                if w.reroute is not None:
                    return w.reroute(w, backend)
                return click(**sel)
        except BaseException as exc:
            w.raised.append(exc)
            if w.repeat:
                try:
                    click(**sel)
                except BaseException as again:
                    w.again.append(again)
            raise
        finally:
            w.handover_state = _state()

    setattr(backend, "click", handed_over)
    return backend


@pytest.fixture
def staged(tmp_path: Path, monkeypatch: Any) -> Iterator[Callable[..., SimpleNamespace]]:
    """``staged(...)`` -> a world whose session observed the dialog; every
    retained node is named by its fixture key in ``w.node``."""
    sessions: List[DesktopSession] = []

    def make(*, backend: Optional[type] = None, list_selection: Tuple[str, ...] = ("General",),
             before_observe: Optional[Callable[[SimpleNamespace], None]] = None) -> SimpleNamespace:
        w = _world(monkeypatch)
        w.selection["list"] = set(list_selection)
        attached = _attach(w, (backend or _Backend)())
        if before_observe is not None:
            before_observe(w)
        w.out = tmp_path / f"session{len(sessions)}"
        session = DesktopSession(attached, w.out, settle=0, annotate=False)
        monkeypatch.setattr(session, "_update_topology_guard", lambda *, force=False: False)
        sessions.append(session)
        w.session = session
        session.process({"command": "observe"})
        for node_id, node in (session.scene or {}).get("nodes", {}).items():
            identity = node.get("uia_identity") or {}
            for key, control in w.controls.items():
                if identity.get("runtime_id") == control.RuntimeId:
                    w.node[key] = node_id
        w.faults.clear()
        return w

    yield make
    for session in sessions:
        if not session.closed:
            session.close()


def _clause(w: SimpleNamespace, *, container: str = "list", members: Tuple[str, ...] = ("list:General",)
            ) -> Dict[str, Any]:
    return {"container": {"target": w.node[container]},
            "initial_selection": [{"target": w.node[member]} for member in members]}


def _act_request(w: SimpleNamespace, *, target: str = "list:Dark Mode", clause: Any = None,
                 action: Optional[Dict[str, Any]] = None, request: Optional[Dict[str, Any]] = None
                 ) -> Dict[str, Any]:
    body: Dict[str, Any] = {"type": "click", "target": w.node[target],
                            _KEY: _clause(w) if clause is None else clause}
    body.update(action or {})
    out: Dict[str, Any] = {"command": "act", "mode": "best_effort", "observe": False, "action": body}
    out.update(request or {})
    return out


def _act(w: SimpleNamespace, **kwargs: Any) -> Dict[str, Any]:
    return w.session.process(_act_request(w, **kwargs))


def _journal(w: SimpleNamespace, command: str = "act") -> List[str]:
    rows = [json.loads(line) for line in (w.out / "runjournal.jsonl").read_text(encoding="utf-8").splitlines()]
    return [r["outcome_certainty"] for r in rows if r.get("type") == "dispatch_finished" and r.get("command") == command]


def _identity(w: SimpleNamespace, key: str) -> Dict[str, Any]:
    control = w.controls[key]
    return {"pid": _PID, "hwnd": control.NativeWindowHandle, "runtime_id": list(control.RuntimeId)}


def _sink_refusal(w: SimpleNamespace) -> Tuple[str, Optional[str]]:
    """The code and reason of the one refusal ``click`` raised."""
    assert len(w.raised) == 1, f"click raised {w.raised!r}, not one refusal"
    (refused,) = w.raised
    assert isinstance(refused, AuthorityRefusedError), refused
    return refused.code, (refused.receipt.get(_KEY) or {}).get("reason")


def _denial(reply: Dict[str, Any]) -> Tuple[str, str]:
    """The code and reason of an admission denial: no grant was issued."""
    denial = reply["authorization"]["denial"]
    assert reply["authorization"]["grant_id"] is None and reply["authorization"]["decision"] == "denied"
    prefix = f"{_KEY}:"
    assert denial["message"].startswith(prefix), denial["message"]
    return denial["code"], denial["message"][len(prefix):].split(":", 1)[0]


def _untouched(w: SimpleNamespace, reply: Dict[str, Any], *, granted: bool = True) -> None:
    """Nothing of this operation's own reached the dialog or the evidence: no
    Select (or any other provider command), no stray input, no mark, leg or
    effect row - a clean, retry-safe not-applied. A sink refusal inside a
    granted operation publishes its execution facts (all known NO); a denied
    admission has none to publish, because nothing was granted to execute."""
    assert (w.entries, w.commands, w.stray) == ([], [], [])
    assert reply["outcome"] == "not_applied"
    if granted:
        assert reply["dispatched"] is False and _never_dispatched(reply) is True
        execution = reply["execution"]
        assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
        assert execution["unresolved_effects"] is False
    else:
        assert reply.get("execution") is None and reply.get("dispatched") is None
    receipt = reply["authorization"]
    assert (receipt["effects"], receipt["applied_prefix"], receipt["uncertainty"]) == ([], [], None)
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    assert [row for row in w.admissions if row[0] == authority.UIA_SELECTION and row[2] == "admitted"] == []
    if w.handover_state is not None:
        state = w.handover_state
        assert (state.marks, state.legs, state.ledger, state.unresolved) == (_NOTHING, [], [], False)


# ── The positive control ─────────────────────────────────────────────────────


def test_the_authorized_replacement_enters_select_once_admitted_before_its_mark_and_stays_unknown(staged):
    """The complete authorization over the staged dialog: General is the
    complete selection of IDC_LIST_DLGTITLE, Dark Mode is unselected, the
    issuer bound all three, the fixture's contract holds. Exactly one Select is
    entered - on Dark Mode, with its effect row admitted and its leg recorded
    before its mark - and nothing else runs. Its return is uninterpreted, so the
    operation is unknown, latched and never retry-safe; the row records the
    replacement it was admitted for."""
    w = staged()
    reply = _act(w)
    (entry,) = w.entries
    assert entry.key == "list:Dark Mode" and w.commands == ["select:list:Dark Mode"] and w.stray == []
    # At ingress: admitted (its row, not yet resolved), crossed (its leg), then marked.
    ingress = entry.ingress
    assert ingress.ledger == [(_ROW, authority.PRIMARY, authority.NOT_APPLIED, None)]
    assert (ingress.legs, ingress.marks, ingress.order) == (
        [(_SELECT, YES, PRIMARY)], {PRIMARY: (1, 0), AUXILIARY: (0, 0)}, ["leg", "mark"])
    assert [tuple(row) for row in w.admissions] == [(authority.UIA_SELECTION, _ROW, "admitted")]
    # The grant: the one ordered Select, bound by the issuer to exact identities.
    grant = entry.grant.to_wire()
    assert grant["allowed_effects"] == [{"kind": authority.UIA_SELECTION, "role": authority.PRIMARY,
                                         "acknowledgement": "provider_reply"}]
    assert (grant["max_effects"], grant["sequence_policy"]) == (1, "ordered")
    binding = grant["anchor_context"][_KEY]
    nodes = w.session.scene["nodes"]

    def peer(key: str) -> Dict[str, Any]:
        return {"reference": {"target": w.node[key]}, "node": w.node[key], "uia_identity": _identity(w, key),
                "name": w.controls[key].Name, "role": nodes[w.node[key]]["role"]}

    assert binding == {"schema": "vtcu.selection_replacement/1",
                       "effect": {"kind": authority.UIA_SELECTION, "method": _SELECT},
                       "container": peer("list"), "target": peer("list:Dark Mode"),
                       "initial_selection": [peer("list:General")]}
    # Published: one may-have-applied Select carrying its replacement; unknown everywhere.
    assert (reply["outcome"], reply["dispatched"]) == ("unknown", True)
    receipt = reply["authorization"]
    (row,) = receipt["effects"]
    assert (row["kind"], row["role"], row["outcome"], row["cause"]) == (
        authority.UIA_SELECTION, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _UNREAD)

    def fact(key: str) -> Dict[str, Any]:
        return {"node": w.node[key], "uia_identity": _identity(w, key)}

    assert row["material"][_KEY] == {"schema": "vtcu.selection_replacement/1", "container": fact("list"),
                                     "target": fact("list:Dark Mode"), "removes": [fact("list:General")],
                                     "result": [fact("list:Dark Mode")]}
    assert (receipt["requested_mutation_applied"], receipt["retry_safe"]) == (None, False)
    assert receipt["uncertainty"] == {"cause": _UNREAD, "effects": [1]}
    assert (reply["execution"]["unresolved_effects"], reply["execution"]["retry_safe"]) == (True, False)
    assert _journal(w) == ["unknown"]
    (raised,) = w.raised
    assert isinstance(raised, InputError) and raised.outcome == "unknown" and raised.__cause__ is None
    # The fixture's own selection moved; that is the fixture's semantics, not native evidence.
    assert w.selection["list"] == {"Dark Mode"} and w.selection["combo"] == {"Default"}


def test_query_references_bind_the_same_exact_elements_and_enter_once(staged):
    """C, T and S0 named by semantic queries instead of retained ids: the
    issuer resolves each to exactly one current element and binds it by
    identity, so the replacement of General by Toolbar enters Select once, on
    Toolbar, and is published unknown like any other entered replacement."""
    w = staged()
    reply = w.session.process({
        "command": "act", "mode": "best_effort", "observe": False,
        "action": {"type": "click", "query": {"name": "Toolbar", "role": "list item"},
                   _KEY: {"container": {"query": {"role": "list"}},
                          "initial_selection": [{"query": {"name": "General"}}]}}})
    assert [entry.key for entry in w.entries] == ["list:Toolbar"] and w.commands == ["select:list:Toolbar"]
    assert (reply["outcome"], reply["dispatched"]) == ("unknown", True)
    binding = w.entries[0].grant.to_wire()["anchor_context"][_KEY]
    assert [(peer["node"], peer["uia_identity"]) for peer in (binding["container"], binding["target"],
                                                                *binding["initial_selection"])] == [
        (w.node[key], _identity(w, key)) for key in ("list", "list:Toolbar", "list:General")]
    assert w.selection["list"] == {"Toolbar"}


def test_a_live_provider_without_a_selection_contract_refuses_before_entry_and_the_legacy_click_stays(staged):
    """The production backend has no reviewed provider contract for a complete
    selection inventory and member lifetime through entry, so the otherwise
    complete authorization refuses before Select (route_unqualified) and leaves
    nothing behind. The same click without the clause is not this operation:
    it still runs the legacy cascade it always did, neither disabled nor
    upgraded by the clause's existence."""
    w = staged(backend=_HostBackend)
    refused = _act(w)
    _untouched(w, refused)
    assert _sink_refusal(w) == (authority.ROUTE_UNQUALIFIED, "provider_support_unestablished")
    assert w.selection["list"] == {"General"}
    w.raised, w.handover_state = [], None
    legacy = w.session.process({"command": "act", "mode": "best_effort", "observe": False,
                                "action": {"type": "click", "target": w.node["list:Dark Mode"]}})
    assert [entry.key for entry in w.entries] == ["list:Dark Mode"] and legacy["outcome"] == "applied"
    assert _journal(w) == ["not_applied", "applied"]


# ── Admission: the issuer interprets, validates and binds - or nothing is granted ──


def _beside_action(w: SimpleNamespace) -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False, _KEY: _clause(w),
            "action": {"type": "click", "target": w.node["list:Dark Mode"]}}


def _in_expect(w: SimpleNamespace) -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False, "expect": {_KEY: _clause(w)},
            "action": {"type": "click", "target": w.node["list:Dark Mode"]}}


def _other_spelling(w: SimpleNamespace) -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False,
            "action": {"type": "click", "target": w.node["list:Dark Mode"], "selectionReplacement": _clause(w)}}


def _in_recovery(w: SimpleNamespace) -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False,
            "action": {"type": "click", "target": w.node["list:Toolbar"],
                       "on_error": {"action": {"type": "click", "target": w.node["list:Dark Mode"],
                                               _KEY: _clause(w)}}}}


def _in_plan(w: SimpleNamespace) -> Dict[str, Any]:
    return {"command": "perform", "mode": "best_effort",
            "plan": {"steps": [{"step_id": "dark", "action": {"type": "click", "target": w.node["list:Dark Mode"],
                                                              _KEY: _clause(w)}}]}}


def _in_submit(w: SimpleNamespace) -> Dict[str, Any]:
    return {"command": "type", "mode": "best_effort", "target": w.node["list:Dark Mode"], "text": "x",
            "submit": {"button": {"target": w.node["list:Dark Mode"], _KEY: _clause(w)}}}


def _carried_by(action_type: str, **fields: Any) -> Callable[[SimpleNamespace], Dict[str, Any]]:
    def build(w: SimpleNamespace) -> Dict[str, Any]:
        body = {"type": action_type, "target": w.node["list:Dark Mode"], _KEY: _clause(w), **fields}
        return {"command": "act", "mode": "best_effort", "observe": False, "action": body}
    return build


def _with_action(**fields: Any) -> Callable[[SimpleNamespace], Dict[str, Any]]:
    return lambda w: _act_request(w, action=fields)


def _addressed_by_handle(w: SimpleNamespace) -> Dict[str, Any]:
    request = _act_request(w, target="list:Toolbar")
    del request["action"]["target"]
    request["action"]["handle"] = {"query": {"name": "Toolbar", "role": "list item"}}
    return request


def _shaped(clause: Callable[[SimpleNamespace], Any]) -> Callable[[SimpleNamespace], Dict[str, Any]]:
    return lambda w: _act_request(w, clause=clause(w))


#: request -> (the code, the reason) admission refuses it with; nothing is granted, nothing runs.
_UNADMITTABLE: Dict[str, Tuple[Callable[[SimpleNamespace], Dict[str, Any]], str, str]] = {
    # Missing, metadata-only, misplaced: a clause anywhere but its one position, under any spelling.
    "clause_beside_the_action": (_beside_action, authority.AUTHORITY_MALFORMED, "clause_misplaced"),
    "clause_inside_expect_metadata": (_in_expect, authority.AUTHORITY_MALFORMED, "clause_misplaced"),
    "clause_under_another_spelling": (_other_spelling, authority.AUTHORITY_MALFORMED, "clause_misplaced"),
    "clause_in_an_on_error_recovery": (_in_recovery, authority.AUTHORITY_MALFORMED, "clause_misplaced"),
    "clause_in_a_plan_step": (_in_plan, authority.AUTHORITY_MALFORMED, "clause_misplaced"),
    "clause_in_a_type_submit": (_in_submit, authority.AUTHORITY_MALFORMED, "clause_misplaced"),
    # Another carrier, alias or mechanism: no path but a click of T, and nothing beside it.
    "carried_by_double_click": (_carried_by("double_click"), authority.AUTHORITY_MALFORMED, "action_conflicts"),
    "carried_by_the_tap_alias": (_carried_by("tap"), authority.AUTHORITY_MALFORMED, "action_conflicts"),
    "carried_by_select_option": (_carried_by("select_option", value="Dark Mode"), authority.AUTHORITY_MALFORMED,
                                 "action_conflicts"),
    "carried_by_select_row": (_carried_by("select_row", row_text="Dark Mode"), authority.AUTHORITY_MALFORMED,
                              "action_conflicts"),
    "beside_coordinates": (_with_action(coords={"x": 100, "y": 103}), authority.AUTHORITY_MALFORMED,
                           "action_conflicts"),
    "beside_a_semantic_selector": (_with_action(name="Dark Mode"), authority.AUTHORITY_MALFORMED,
                                   "action_conflicts"),
    "target_by_find_handle": (_addressed_by_handle, authority.AUTHORITY_MALFORMED, "action_conflicts"),
    "with_a_retry_policy": (lambda w: _act_request(w, request={"retry": {"max": 1}}), authority.AUTHORITY_MALFORMED,
                            "retry_conflicts"),
    # Malformed, forged or contradictory clauses.
    "caller_written_issuer_binding": (_shaped(lambda w: {**_clause(w), "binding": {"schema": "forged"}}),
                                      authority.AUTHORITY_MALFORMED, "clause_malformed"),
    "no_initial_selection": (_shaped(lambda w: {"container": {"target": w.node["list"]}, "initial_selection": []}),
                             authority.AUTHORITY_MALFORMED, "clause_malformed"),
    "container_not_a_reference": (_shaped(lambda w: {"container": w.node["list"],
                                                     "initial_selection": [{"target": w.node["list:General"]}]}),
                                  authority.AUTHORITY_MALFORMED, "clause_malformed"),
    "target_named_as_a_member": (_shaped(lambda w: _clause(w, members=("list:General", "list:Dark Mode"))),
                                 authority.AUTHORITY_MALFORMED, "clause_malformed"),
    "container_named_as_the_target": (_shaped(lambda w: {"container": {"target": w.node["list:Dark Mode"]},
                                                         "initial_selection": [{"target": w.node["list:General"]}]}),
                                      authority.AUTHORITY_MALFORMED, "clause_malformed"),
    # References the issuer cannot bind to one current Windows element each.
    "container_not_retained": (_shaped(lambda w: {"container": {"target": "tree:9999"},
                                                  "initial_selection": [{"target": w.node["list:General"]}]}),
                               authority.AUTHORITY_TARGET_MISMATCH, "reference_unresolved"),
    "member_query_ambiguous": (_shaped(lambda w: {"container": {"target": w.node["list"]},
                                                  "initial_selection": [{"query": {"role": "list item"}}]}),
                               authority.AUTHORITY_TARGET_MISMATCH, "reference_unresolved"),
    "one_element_named_twice": (_shaped(lambda w: {"container": {"target": w.node["list"]},
                                                   "initial_selection": [{"query": {"role": "list"}}]}),
                                authority.AUTHORITY_TARGET_MISMATCH, "identity_conflict"),
    # The caller's assertion against the issuer's own observation.
    "member_outside_the_container": (_shaped(lambda w: _clause(w, members=("combo:Default",))),
                                     authority.AUTHORITY_TARGET_MISMATCH, "scene_contradicts_membership"),
    "target_in_another_container": (lambda w: _act_request(w, target="combo:Dark Mode"),
                                    authority.AUTHORITY_TARGET_MISMATCH, "scene_contradicts_membership"),
    "member_not_selected": (_shaped(lambda w: _clause(w, members=("list:Toolbar",))),
                            authority.AUTHORITY_TARGET_MISMATCH, "scene_contradicts_prestate"),
}


@pytest.mark.parametrize("case", sorted(_UNADMITTABLE))
def test_a_clause_the_issuer_cannot_bind_is_refused_before_any_grant(staged, case):
    """Missing, metadata-only, misplaced, malformed, forged, ambiguous or
    contradictory permission - or a clause on another carrier, alias or
    mechanism - is refused at admission. No grant exists, so nothing reaches
    any sink: no Select, no other mechanism, no evidence of its own."""
    build, code, reason = _UNADMITTABLE[case]
    w = staged()
    reply = w.session.process(build(w))
    assert _denial(reply) == (code, reason)
    assert w.raised == [] and w.admissions == []
    _untouched(w, reply, granted=False)


#: the prestate the session observes -> the reason the issuer refuses the clause naming only General
_SCENE_PRESTATES = {
    "a_second_selected_member_not_named": (("General", "Toolbar"), "scene_contradicts_prestate"),
    "target_already_selected": (("Dark Mode",), "scene_contradicts_prestate"),
}


@pytest.mark.parametrize("case", sorted(_SCENE_PRESTATES))
def test_the_issuer_refuses_an_initial_selection_its_own_observation_contradicts(staged, case):
    """The observed listbox shows more selected than the clause names, or T
    itself selected: the caller's S0 is not the complete initial selection the
    issuer sees, so no grant is issued and nothing reaches the dialog."""
    prestate, reason = _SCENE_PRESTATES[case]
    w = staged(list_selection=prestate)
    reply = _act(w)
    assert _denial(reply) == (authority.AUTHORITY_TARGET_MISMATCH, reason)
    _untouched(w, reply, granted=False)
    assert w.selection["list"] == set(prestate)


def test_an_element_without_a_windows_identity_is_never_bound(staged):
    """A member whose UIA identity could not be read when the scene was walked
    carries none, so the issuer cannot bind it: refused, nothing granted."""
    w = staged(list_selection=("General", "Tab Bar"),
               before_observe=lambda w: w.faults.update({"walk_runtime_id:list:Tab Bar": True}))
    tab_bar = next(node_id for node_id, node in w.session.scene["nodes"].items() if node.get("name") == "Tab Bar")
    reply = _act(w, clause={"container": {"target": w.node["list"]},
                            "initial_selection": [{"target": w.node["list:General"]}, {"target": tab_bar}]})
    assert _denial(reply) == (authority.AUTHORITY_TARGET_MISMATCH, "node_unbindable")
    _untouched(w, reply, granted=False)


def test_only_the_issuer_can_bind_a_selection_replacement():
    """Admission outside the session issuer (any admission context that carries
    no issuer binding) grants nothing for a clause; an issuer binding for
    another clause, or one without its clause, is refused too."""
    clause = {"container": {"target": "tree:2"}, "initial_selection": [{"target": "tree:4"}]}
    request: Dict[str, Any] = {"mode": "best_effort", "action": {"type": "click", "target": "tree:7", _KEY: clause}}
    missing = authority.admit("act", request, admission_context())
    assert missing.grant is None and missing.denial is not None
    assert (missing.denial.code, missing.denial.message.split(":")[1]) == (
        authority.AUTHORITY_MISSING, "issuer_binding_absent")

    def peer(reference: Dict[str, Any], node: str, runtime_id: List[int]) -> Dict[str, Any]:
        return {"reference": reference, "node": node, "name": node, "role": "list item",
                "uia_identity": {"pid": _PID, "hwnd": 0, "runtime_id": runtime_id}}

    binding = {"schema": "vtcu.selection_replacement/1", "effect": {"kind": authority.UIA_SELECTION,
                                                                    "method": _SELECT},
               "container": peer({"target": "tree:2"}, "tree:2", [42, 2]),
               "target": peer({"target": "tree:7"}, "tree:7", [4, 2, 7]),
               "initial_selection": [peer({"target": "tree:4"}, "tree:4", [4, 2, 4])]}
    bound = authority.admit("act", request, admission_context(anchor_context={_KEY: binding}))
    assert bound.grant is not None and [d.kind for d in bound.grant.allowed_effects] == [authority.UIA_SELECTION]
    other = {**clause, "initial_selection": [{"target": "tree:5"}]}
    borrowed = authority.admit("act", {**request, "action": {**request["action"], _KEY: other}},
                               admission_context(anchor_context={_KEY: binding}))
    assert borrowed.grant is None and borrowed.denial is not None
    assert borrowed.denial.message.split(":")[1] == "binding_incoherent"
    unclaused = authority.admit("act", {"mode": "best_effort", "action": {"type": "click", "target": "tree:7"}},
                                admission_context(anchor_context={_KEY: binding}))
    assert unclaused.grant is None and unclaused.denial is not None
    assert unclaused.denial.message.split(":")[1] == "binding_without_clause"


def test_a_decoded_grant_whose_binding_was_edited_is_refused():
    """A clause grant serialized and decoded keeps its narrowed authority; one
    whose binding, footprint or clause was edited on the wire is refused at
    decode - the grant record admits no other replacement."""
    clause = {"container": {"target": "tree:2"}, "initial_selection": [{"target": "tree:4"}]}
    request = {"mode": "best_effort", "action": {"type": "click", "target": "tree:7", _KEY: clause}}
    binding = {"schema": "vtcu.selection_replacement/1", "effect": {"kind": authority.UIA_SELECTION,
                                                                    "method": _SELECT},
               "container": {"reference": {"target": "tree:2"}, "node": "tree:2", "name": "", "role": "list",
                             "uia_identity": {"pid": _PID, "hwnd": 9, "runtime_id": [42, 9]}},
               "target": {"reference": {"target": "tree:7"}, "node": "tree:7", "name": "Dark Mode",
                          "role": "list item", "uia_identity": {"pid": _PID, "hwnd": 0, "runtime_id": [4, 9, 4]}},
               "initial_selection": [{"reference": {"target": "tree:4"}, "node": "tree:4", "name": "General",
                                      "role": "list item",
                                      "uia_identity": {"pid": _PID, "hwnd": 0, "runtime_id": [4, 9, 1]}}]}
    decision = authority.admit("act", request, admission_context(anchor_context={_KEY: binding}))
    assert decision.grant is not None
    wire = decision.grant.to_wire()
    assert authority.grant_from_wire(json.loads(json.dumps(wire))).max_effects == 1
    edits: Dict[str, Callable[[Dict[str, Any]], None]] = {
        "binding_dropped": lambda r: r["anchor_context"].pop(_KEY),
        "member_reference_swapped": lambda r: r["anchor_context"][_KEY]["initial_selection"][0].update(
            reference={"target": "tree:5"}),
        "footprint_widened": lambda r: r.update(max_effects=2),
        "clause_dropped": lambda r: r["effect_relevant_arguments"].pop(_KEY),
        "container_identity_from_another_process": lambda r: r["anchor_context"][_KEY]["container"].update(
            uia_identity={"pid": _PID + 1, "hwnd": 9, "runtime_id": [42, 9]}),
    }
    for name, edit in edits.items():
        record = json.loads(json.dumps(wire))
        edit(record)
        with pytest.raises(authority.GrantValidation):
            authority.grant_from_wire(record)
            pytest.fail(name)


def test_the_script_schema_types_the_clause_on_click_only():
    clause = {"container": {"target": "tree:2"}, "initial_selection": [{"target": "tree:4"}]}
    validate_script({"actions": [{"type": "click", "target": "tree:7", _KEY: clause}]})
    with pytest.raises(ScriptError, match="only valid on 'click'"):
        validate_script({"actions": [{"type": "select_option", "value": "Dark Mode", _KEY: clause}]})
    with pytest.raises(ScriptError, match="must be an object"):
        validate_script({"actions": [{"type": "click", "target": "tree:7", _KEY: "General"}]})


# ── The sink: every condition re-proved against the live provider, before entry ──


def _reattach(w: SimpleNamespace) -> None:
    w.session._attachment_epoch = int(getattr(w.session, "_attachment_epoch", 0)) + 1


def _retire(w: SimpleNamespace) -> None:
    context = authority.current_context()
    assert context is not None
    context.ledger.retire(context.grant.grant_id)


def _recreate(key: str) -> Callable[[SimpleNamespace], None]:
    def change(w: SimpleNamespace) -> None:
        w.controls[key].RuntimeId = [*w.controls[key].RuntimeId[:-1], 77]
    return change


def _rename(key: str, name: str) -> Callable[[SimpleNamespace], None]:
    return lambda w: setattr(w.controls[key], "Name", name)


def _twin_container(w: SimpleNamespace) -> None:
    w.controls["combo"].RuntimeId = list(w.controls["list"].RuntimeId)
    w.controls["combo"].NativeWindowHandle = w.controls["list"].NativeWindowHandle


def _present(**changes: Any) -> Callable[[SimpleNamespace, Dict[str, Any]], Dict[str, Any]]:
    def substitute(w: SimpleNamespace, sel: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(sel)
        for key, value in changes.items():
            if value is None:
                out.pop(key, None)
            else:
                out[key] = value(w) if callable(value) else value
        return out
    return substitute


def _bump(w: SimpleNamespace) -> None:
    w.generation += 1


#: staged change -> (world setup, the code and reason ``click`` refuses with; the authority's own lifetime
#: refusals come before the gate and name no gate reason)
_SINK_REFUSALS: Dict[str, Tuple[Dict[str, Any], str, Optional[str]]] = {
    # The live selection is not the authorized prestate.
    "selection_cleared_since_admission": (
        {"before_click": lambda w: w.selection["list"].clear()},
        authority.AUTHORITY_TARGET_MISMATCH, "prestate_mismatch"),
    "unauthorized_peer_selected_since_admission": (
        {"before_click": lambda w: w.selection["list"].add("Toolbar")},
        authority.AUTHORITY_TARGET_MISMATCH, "unauthorized_peer"),
    "target_selected_since_admission": (
        {"before_click": lambda w: w.selection.update(list={"Dark Mode"})},
        authority.AUTHORITY_TARGET_MISMATCH, "target_selected"),
    "member_recycled_under_another_name": (
        {"before_click": _rename("list:General", "Editing")},
        authority.AUTHORITY_TARGET_MISMATCH, "prestate_mismatch"),
    # The inventory is not complete, readable or unambiguous.
    "no_selection_array": ({"faults": {"selection": "null"}}, authority.AUTHORITY_TARGET_MISMATCH,
                           "inventory_unavailable"),
    "length_unreadable": ({"faults": {"length": "raise"}}, authority.AUTHORITY_TARGET_MISMATCH,
                          "inventory_incomplete"),
    "length_overstates_the_elements": ({"faults": {"length": "overstate"}}, authority.AUTHORITY_TARGET_MISMATCH,
                                       "inventory_incomplete"),
    "element_null": ({"faults": {"element:0": "null"}}, authority.AUTHORITY_TARGET_MISMATCH,
                     "inventory_incomplete"),
    "element_conversion_fails": ({"faults": {"runtime_id:list:General": True}},
                                 authority.AUTHORITY_TARGET_MISMATCH, "inventory_incomplete"),
    "selected_element_the_wrapper_would_drop": ({"faults": {"selection": "unconvertible_extra"}},
                                                authority.AUTHORITY_TARGET_MISMATCH, "unauthorized_peer"),
    "element_reported_twice": ({"faults": {"selection": "duplicate"}}, authority.AUTHORITY_TARGET_MISMATCH,
                               "inventory_ambiguous"),
    "target_state_contradicts_inventory": ({"faults": {"is_selected": "claims_selected"}},
                                           authority.AUTHORITY_TARGET_MISMATCH, "inventory_contradictory"),
    "target_state_unreadable": ({"faults": {"is_selected": "raise"}}, authority.AUTHORITY_TARGET_MISMATCH,
                                "target_state_unreadable"),
    # Wrong, stale, recycled or ambiguous recipients.
    "container_unreadable": ({"faults": {"container": "raise"}}, authority.AUTHORITY_TARGET_MISMATCH,
                             "container_unreadable"),
    "target_belongs_to_another_container": ({"faults": {"container": "other"}},
                                            authority.AUTHORITY_TARGET_MISMATCH, "container_mismatch"),
    "target_recreated": ({"before_click": _recreate("list:Dark Mode")}, authority.AUTHORITY_TARGET_MISMATCH,
                         "peer_absent"),
    "target_identity_reissued_to_another_item": ({"before_click": _rename("list:Dark Mode", "Toolbar")},
                                                 authority.AUTHORITY_TARGET_MISMATCH, "peer_drifted"),
    "container_recreated": ({"before_click": _recreate("list")}, authority.AUTHORITY_TARGET_MISMATCH,
                            "peer_absent"),
    "container_identity_ambiguous": ({"before_click": _twin_container}, authority.AUTHORITY_TARGET_MISMATCH,
                                     "peer_ambiguous"),
    "target_lost_its_selection_item": ({"before_click": lambda w: w.faults.update({"no_item:list:Dark Mode": True}),
                                        "coordinates_admitted": True},
                                       authority.AUTHORITY_TARGET_MISMATCH, "target_unselectable"),
    # What the dispatch presents must be the bound T, by identity, and nothing else.
    "same_named_peer_presented": ({"substitute": _present(uia_identity=lambda w: _identity(w, "combo:Dark Mode"))},
                                  authority.AUTHORITY_ARGUMENT_MISMATCH, "presented_target_mismatch"),
    "identity_omitted_from_dispatch": ({"substitute": _present(uia_identity=None)},
                                       authority.AUTHORITY_ARGUMENT_MISMATCH, "presented_target_mismatch"),
    "coordinates_presented": ({"substitute": _present(coords=[100, 103]), "coordinates_admitted": True},
                              authority.AUTHORITY_ARGUMENT_MISMATCH, "locator_not_bound"),
    # The native prerequisite and its lifetime.
    "no_provider_contract": ({"supported": False}, authority.ROUTE_UNQUALIFIED, "provider_support_unestablished"),
    "contract_broken_during_the_reads": ({"during": {"selection": _bump}}, authority.ROUTE_UNQUALIFIED,
                                         "provider_support_lost"),
    # The authority's own lifetime: refused before any provider read.
    "deadline_passed": ({"before_click": lambda w: setattr(w, "clock", _LATE)}, authority.AUTHORITY_EXPIRED, None),
    "host_reattached": ({"before_click": _reattach}, authority.AUTHORITY_DISPLACED, None),
    "operation_retired": ({"before_click": _retire}, authority.AUTHORITY_CONSUMED, None),
}


@pytest.mark.parametrize("case", sorted(_SINK_REFUSALS))
def test_the_select_sink_refuses_anything_but_the_exact_authorized_prestate_before_entry(staged, case):
    """Admission bound the replacement; between it and the provider the dialog,
    the inventory, the identities, the presented addressing, the contract or
    the authority itself changed. The sink re-proves every one of them and
    refuses before Select, with nothing of its own recorded: no mark, no leg,
    no effect row, a clean not-applied."""
    setup, code, reason = _SINK_REFUSALS[case]
    w = staged()
    for name, value in setup.items():
        if name == "coordinates_admitted":
            # The session's coordinate validator admits a fresh point, so a coordinate tier would really click.
            w.session.backend.set_coordinate_authority_validator(
                lambda *, action, points, capture: {"display_generation": 1, "topology_fingerprint": "test",
                                                    "qualified": False})
        elif isinstance(getattr(w, name), dict):
            getattr(w, name).update(value)
        else:
            setattr(w, name, value)
    reply = _act(w)
    _untouched(w, reply)
    assert _sink_refusal(w) == (code, reason)
    assert w.selection["combo"] == {"Default"}
    assert _journal(w) == ["not_applied"]


def _tampered(monkeypatch: Any, change: Callable[[authority.OperationGrant], authority.OperationGrant]) -> None:
    """Edit each granted record after the issuer admitted it, before any sink."""
    admit = authority.admit

    def edited(operation: str, request: Any, context: Any, **kwargs: Any) -> Any:
        decision = admit(operation, request, context, **kwargs)
        if decision.grant is None:
            return decision
        return dataclasses.replace(decision, grant=change(decision.grant))

    monkeypatch.setattr(authority, "admit", edited)


def _anchor(change: Callable[[Dict[str, Any]], None]) -> Callable[[authority.OperationGrant], authority.OperationGrant]:
    def edit(grant: authority.OperationGrant) -> authority.OperationGrant:
        anchor = grant.to_wire()["anchor_context"]
        change(anchor)
        return dataclasses.replace(grant, anchor_context=anchor)
    return edit


def _material(change: Callable[[Dict[str, Any]], None]) -> Callable[[authority.OperationGrant], authority.OperationGrant]:
    def edit(grant: authority.OperationGrant) -> authority.OperationGrant:
        material = grant.to_wire()["effect_relevant_arguments"]
        change(material)
        return dataclasses.replace(grant, effect_relevant_arguments=material)
    return edit


def _widened(grant: authority.OperationGrant) -> authority.OperationGrant:
    family = authority.enumerate_effects("act", {"action": {"type": "click"}}) or ()
    return dataclasses.replace(grant, allowed_effects=tuple(family), sequence_policy="enumerated", max_effects=512)


def _retarget(anchor: Dict[str, Any]) -> None:
    anchor.setdefault(_KEY, {}).setdefault("target", {})["uia_identity"] = {
        "pid": _PID, "hwnd": 0, "runtime_id": [4, _COMBO_HWND, 2]}


_GrantEdit = Callable[[authority.OperationGrant], authority.OperationGrant]
#: edit after admission -> (the code and reason the sink refuses with). An incoherent grant is refused by the
#: sink's whole-grant validation before the gate reads any binding, so that refusal names no gate reason.
_EDITED_GRANTS: Dict[str, Tuple[_GrantEdit, str, Optional[str]]] = {
    "footprint_widened_to_the_click_family": (_widened, authority.AUTHORITY_INCOMPATIBLE, None),
    "budget_raised": (lambda g: dataclasses.replace(g, max_effects=2), authority.AUTHORITY_INCOMPATIBLE, None),
    "issuer_binding_dropped": (_anchor(lambda a: a.pop(_KEY, None)), authority.AUTHORITY_MISSING, None),
    "binding_bound_for_another_clause": (
        _anchor(lambda a: a.setdefault(_KEY, {}).setdefault("container", {}).update(reference={"target": "tree:1"})),
        authority.AUTHORITY_MALFORMED, None),
    "clause_dropped_binding_kept": (_material(lambda m: m.pop(_KEY, None)), authority.AUTHORITY_MALFORMED, None),
    "binding_retargeted_to_the_same_named_peer": (_anchor(_retarget), authority.AUTHORITY_ARGUMENT_MISMATCH,
                                                  "presented_target_mismatch"),
}


@pytest.mark.parametrize("case", sorted(_EDITED_GRANTS))
def test_a_grant_edited_after_admission_executes_nothing(staged, monkeypatch, case):
    """Omitted, altered, borrowed or widened authorization material - the
    binding dropped or rebound, the clause stripped, the footprint or budget
    widened, the target swapped for its same-named peer - is refused at the
    sink by the grant's own coherence or the mandatory comparison; never a
    legacy click in its place."""
    change, code, reason = _EDITED_GRANTS[case]
    w = staged()
    _tampered(monkeypatch, change)
    reply = _act(w)
    _untouched(w, reply)
    assert _sink_refusal(w) == (code, reason)


# ── Every Select entry path, and no fallback ─────────────────────────────────


#: entry path -> how the protected operation is routed to it inside its own grant
_ENTRY_PATHS: Dict[str, Callable[[SimpleNamespace, WinBackend], Any]] = {
    "select_option": lambda w, b: b.select_option(value="Dark Mode", automation_id="6113"),
    "select_combo": lambda w, b: b.select_combo(value="Dark Mode", automation_id="6113"),
    "select_row": lambda w, b: b.select_row(row_text="Dark Mode", automation_id="6002"),
}


@pytest.mark.parametrize("path", sorted(_ENTRY_PATHS))
def test_every_other_select_entry_refuses_the_protected_operation_before_any_mark(staged, path):
    """The protected replacement handed to select_option, select_combo or
    select_row - Select entry paths whose expansion, value lookup, grid lookup
    and coordinate fallback the clause never authorized - refuses before its
    first mark: no expansion, no Select, no coordinate click."""
    w = staged()
    w.reroute = _ENTRY_PATHS[path]
    reply = _act(w)
    _untouched(w, reply)
    assert _sink_refusal(w) == (authority.AUTHORITY_OPERATION_MISMATCH, "carrier_unsupported")


# ── Entered and unacknowledged: unknown, latched, never replayed ─────────────


_OPAQUE = object()
#: what the entered Select gives back -> (staged return or fault, whether the provider's own error propagates)
_ENTERED: Dict[str, Tuple[Dict[str, Any], bool]] = {
    "returns_none": ({"returns": {"select": None}}, False),
    "returns_false": ({"returns": {"select": False}}, False),
    "returns_true": ({"returns": {"select": True}}, False),
    "returns_zero": ({"returns": {"select": 0}}, False),
    "returns_s_ok_text": ({"returns": {"select": "S_OK"}}, False),
    "returns_an_opaque_object": ({"returns": {"select": _OPAQUE}}, False),
    "fails_before_changing": ({"faults": {"select": "before"}}, True),
    "reply_lost_after_changing": ({"faults": {"select": "after"}}, True),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_ENTERED))
def test_an_entered_select_is_unknown_latched_and_never_followed_or_repeated(staged, case, owner):
    """Whatever the entered Select returns, or however it fails, nothing
    interprets it: the operation is unknown, its one row may-have-applied, the
    operation latched - and a second attempt in the same operation is refused
    by that latch, so no fallback, peer emulation or replay ever follows. The
    leg and the mark follow the caller's owner."""
    setup, propagates = _ENTERED[case]
    w = staged()
    for name, value in setup.items():
        getattr(w, name).update(value)
    w.owner, w.repeat = owner, True
    reply = _act(w)
    assert [entry.key for entry in w.entries] == ["list:Dark Mode"] and w.stray == []
    assert w.commands == ([] if case == "fails_before_changing" else ["select:list:Dark Mode"])
    assert reply["outcome"] == "unknown" and reply["authorization"]["requested_mutation_applied"] is None
    assert len(w.raised) == 1, f"click raised {w.raised!r}"
    (raised,) = w.raised
    if propagates:
        assert isinstance(raised, RuntimeError) and not isinstance(raised, InputError)
    else:
        assert isinstance(raised, InputError) and raised.outcome == "unknown" and raised.__cause__ is None
    (again,) = w.again
    assert isinstance(again, InputError) and again.outcome == "unknown"
    state = w.handover_state
    assert state.legs == [(_SELECT, YES, owner)] and state.latched is True
    assert state.marks[owner] == (1, 0) and state.marks[PRIMARY if owner == AUXILIARY else AUXILIARY] == (0, 0)
    (row,) = state.ledger
    assert row[:3] == (_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED)
    assert row[3] == ("RuntimeError after invocation" if propagates else _UNREAD)
    assert [tuple(r) for r in w.admissions] == [(authority.UIA_SELECTION, _ROW, "admitted")]
    assert reply["authorization"]["retry_safe"] is False and _journal(w) == ["unknown"]


def test_the_identical_replacement_sent_again_is_never_entered_twice(staged):
    """A bare session holds no replay guard, so the identical clause sent again
    after an unknown one is a new operation that must be admitted afresh. The
    unknown act was reconciled by observation, and the issuer's own retained
    scene now shows Dark Mode selected - a prestate the clause never authorized
    - so no grant is issued and nothing is entered twice."""
    w = staged()
    first = _act(w)
    second = _act(w)
    assert first["outcome"] == "unknown" and [entry.key for entry in w.entries] == ["list:Dark Mode"]
    assert _denial(second) == (authority.AUTHORITY_TARGET_MISMATCH, "scene_contradicts_prestate")
    assert (second["outcome"], second.get("dispatched")) == ("not_applied", None)
    assert w.commands == ["select:list:Dark Mode"] and len(w.raised) == 1
    assert _journal(w) == ["unknown", "not_applied"]


def _mcp(server: McpSessionServer, calls: List[Tuple[str, Dict[str, Any]]]) -> Dict[int, Dict[str, Any]]:
    lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}]
    lines += [{"jsonrpc": "2.0", "id": index, "method": "tools/call", "params": {"name": name, "arguments": args}}
              for index, (name, args) in enumerate(calls, 1)]
    out = io.StringIO()
    server.serve(io.StringIO("".join(json.dumps(line) + "\n" for line in lines)), out)
    return {frame["id"]: frame for frame in map(json.loads, out.getvalue().splitlines())}


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_over_the_mcp_transport_an_unknown_replacement_is_never_replayed(staged, surface):
    """Both MCP surfaces, on the in-process JSON-RPC loop: the replacement is
    entered once and published unknown; the identical act is answered as a
    duplicate and a different act as following unknown input - the existing
    guards, unchanged - and nothing more reaches the dialog."""
    w = staged()
    server = McpSessionServer(w.session, tool_surface=surface)
    replacement = _act_request(w)["action"]
    other = {"type": "click", "target": w.node["list:Toolbar"]}
    frames = _mcp(server, [("act", {"mode": "best_effort", "action": replacement}),
                           ("act", {"mode": "best_effort", "action": replacement}),
                           ("act", {"mode": "best_effort", "action": other}), ("close", {})])
    first, identical, different = (json.loads(frames[i]["result"]["content"][0]["text"]) for i in (1, 2, 3))
    assert (first["outcome"], first["dispatched"]) == ("unknown", True)
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)
    assert [entry.key for entry in w.entries] == ["list:Dark Mode"] and w.commands == ["select:list:Dark Mode"]


# ── Genuine earlier activity of the request survives, refused or entered ──────


def _earlier(owner: str) -> Callable[[SimpleNamespace], None]:
    """Genuine activity of this request before the hand-over: one invoked
    primitive under ``owner`` whose effect stayed unresolved."""
    def record(w: SimpleNamespace) -> None:
        scope = current_scope()
        assert scope is not None
        scope.record(DispatchLeg(method="pyautogui.moveTo", dispatched=YES, ownership=owner))
        mark(ownership=owner)
        record_unresolved("earlier_activity_unresolved")
        w.earlier = _state()
    return record


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("outcome", ["refused", "entered"])
def test_genuine_earlier_activity_keeps_its_facts_and_owner_whatever_the_gate_decides(staged, outcome, owner):
    """The request already invoked a primitive (under PRIMARY or AUXILIARY
    ownership) whose effect is unresolved. A refused replacement adds nothing
    and erases nothing: the earlier leg, mark and unresolved record stay
    exactly, and the request stays uncertain and unsafe to retry. An entered
    one appends only its own row, leg and mark after them."""
    w = staged()
    w.before_click = _earlier(owner)
    if outcome == "refused":
        w.supported = False
    reply = _act(w)
    earlier, after = w.earlier, w.handover_state
    assert earlier.legs == [("pyautogui.moveTo", YES, owner)] and earlier.unresolved is True
    if outcome == "refused":
        assert w.entries == []
        assert _sink_refusal(w) == (authority.ROUTE_UNQUALIFIED, "provider_support_unestablished")
        assert (after.legs, after.marks, after.ledger) == (earlier.legs, earlier.marks, [])
    else:
        assert reply["outcome"] == "unknown" and after.latched is True
        assert after.legs == earlier.legs + [(_SELECT, YES, PRIMARY)]
        assert after.marks[PRIMARY] == (earlier.marks[PRIMARY][0] + 1, 0)
        assert after.marks[AUXILIARY] == earlier.marks[AUXILIARY]
        assert [row[:3] for row in after.ledger] == [(_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED)]
        assert [entry.key for entry in w.entries] == ["list:Dark Mode"]
    assert after.unresolved is True
    assert reply["outcome"] in ("unknown", "not_applied")
    if owner == PRIMARY or outcome == "entered":
        assert reply["outcome"] == "unknown"
    assert reply["execution"]["retry_safe"] is False and reply["execution"]["unresolved_effects"] is True
