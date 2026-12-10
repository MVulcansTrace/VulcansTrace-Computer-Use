"""
Unit tests for ``src/backends/win/input.py`` (InputMixin).

The mixin parses ``coords``, forwards raw mouse and legacy
text actions to ``pyautogui``, and runs the vision-driven flow.
Guarded keyboard behavior is covered in ``test_native_keyboard.py``.

Tests stub ``pyautogui`` and ``src.vision`` so the suite
runs on any host.

``hover_at`` is dispatched only once its admission returns: a
refused ``pyautogui.moveTo`` leaves no dispatch evidence (the
executor and a whole session over a real ``WinBackend``). So is
``drag``'s auxiliary origin warp; its separate drag-action mark is
pinned as it is, not repaired.

``click_at``'s requested click is likewise marked only once its
admission returns (the executor, a whole session and the in-process
MCP JSON-RPC loop); its optional ``move_delay`` pointer warp keeps its
own pre-admission mark, pinned as it is, not repaired.

``scroll``'s target preparation - the AUXILIARY pointer positioning
before the wheel - is likewise marked only once its admission returns
(the executor, a whole session and the in-process MCP JSON-RPC loop,
where the agent surface admits the identical retry of a refused scroll
afresh). So is the requested wheel itself: its own refused admission
leaves no mark, leg, row, unresolved record or replay block, while a
wheel entered and then failed keeps its legacy uncertainty.

``type_text``'s raw typing is likewise marked only once its
``pyautogui.typewrite`` admission returns, outside the catch that
escalates a failed ``typewrite``: a refused admission leaves no mark, leg,
row, unresolved record or replay block and reaches the executor as its
typed refusal (the executor, a whole session and the in-process MCP
JSON-RPC loop on both surfaces), while typing entered and then failed
keeps its legacy uncertainty. The lazy ``pyautogui`` acquisition ahead of
that admission keeps its own shipped escalation, pinned as it is.
"""
from __future__ import annotations

import builtins
import contextlib
import dataclasses
import inspect
import io
import json
import sys
import traceback
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Optional
from unittest.mock import MagicMock

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win import WinBackend  # noqa: E402
from src.backends.win import _helpers as win_helpers  # noqa: E402
from src.backends.win import input as win_input  # noqa: E402
from src.backends.win.input import InputMixin  # noqa: E402
from src.backends.win.uia import UiaMixin  # noqa: E402
from src.mcp_agent_results import _never_dispatched, _project_agent_result  # noqa: E402
from src.mcp_server import McpSessionServer  # noqa: E402
from src.platform import authority  # noqa: E402
from src.platform.contracts import AuthorityRefusedError, CoordinateAuthorityError, InputError  # noqa: E402
from src.platform.contracts import InputResult  # noqa: E402
from src.platform.dispatch_scope import (  # noqa: E402
    AUXILIARY, NO, PRIMARY, YES, auxiliary_scope, begin_request_scope, current_scope, end_request_scope,
    publish_execution, retry_safety,
)
from src.platform.display_contracts import DisplayMode, DisplayModel, DisplayOutput  # noqa: E402
from src.platform.windows_display_provider import WindowsWindowContext  # noqa: E402
from src.runjournal import RunJournalWriter  # noqa: E402
from src.script.executor import Executor  # noqa: E402
from src.script.jsonl import TraceLogger  # noqa: E402
from src.script.schema import validate_script  # noqa: E402
from src.session import DesktopSession  # noqa: E402
from src.session_authority import OperationAuthority, sink_refusal_envelope  # noqa: E402
from src.vision.ocr import safe_click_point  # noqa: E402
from tests.authority_helpers import (
    admission_context,
    assert_published_never_dispatched,
    best_effort_grant,
    best_effort_operation,
    live_execution,
)


class _Host(InputMixin):
    """Minimal host so InputMixin methods can run."""


# ── _parse_coords ───────────────────────────────────────────────


class TestParseCoords:
    def test_list_two_ints(self):
        host = _Host()
        assert host._parse_coords([100, 200]) == (100, 200)

    def test_tuple_two_ints(self):
        host = _Host()
        assert host._parse_coords((50, 75)) == (50, 75)

    def test_dict_with_x_y(self):
        host = _Host()
        assert host._parse_coords({"x": 10, "y": 20}) == (10, 20)

    def test_invalid_list_length_raises(self):
        host = _Host()
        with pytest.raises(ValueError, match="Invalid coords"):
            host._parse_coords([100])

    def test_dict_missing_keys_raises(self):
        host = _Host()
        with pytest.raises(ValueError, match="Invalid coords"):
            host._parse_coords({"left": 0, "top": 0})


# ── click_at / hover_at / type_text forwarding ─────────────────


class TestClickAt:
    def test_click_at_forwards_to_pyautogui(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.click = lambda **kwargs: calls.setdefault(
            "click", kwargs
        )
        pyautogui_stub.moveTo = lambda **kwargs: calls.setdefault(
            "moveTo", kwargs
        )
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="click"):
            method = host.click_at(100, 200)
        assert method == "pyautogui"
        assert calls["click"]["x"] == 100
        assert calls["click"]["y"] == 200
        assert calls["click"]["button"] == "left"

    def test_click_at_double_click_default_interval(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.click = lambda **kwargs: calls.setdefault(
            "click", kwargs
        )
        pyautogui_stub.moveTo = lambda **kwargs: None
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="click"):
            host.click_at(0, 0, clicks=2)
        # 50 ms default interval for double-clicks.
        assert calls["click"]["interval"] == 0.05

    def test_click_at_respects_explicit_interval(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.click = lambda **kwargs: calls.setdefault(
            "click", kwargs
        )
        pyautogui_stub.moveTo = lambda **kwargs: None
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="click"):
            host.click_at(0, 0, clicks=2, interval=0.2)
        assert calls["click"]["interval"] == 0.2

    def test_click_at_moves_first_when_move_delay(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.click = lambda **kwargs: calls.setdefault(
            "click", kwargs
        )
        pyautogui_stub.moveTo = lambda **kwargs: calls.setdefault(
            "moveTo", kwargs
        )
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="click"):
            host.click_at(50, 60, move_delay=0.3)
        assert calls["moveTo"]["duration"] == 0.3
        assert calls["click"]["x"] == 50

    def test_click_at_without_pyautogui_raises(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "pyautogui", None)
        host = _Host()
        with pytest.raises(RuntimeError, match="pip install pyautogui"):
            host.click_at(0, 0)


class TestHoverAt:
    def test_hover_at_moves_cursor(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.moveTo = lambda **kwargs: calls.setdefault(
            "moveTo", kwargs
        )
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="hover"):
            method = host.hover_at(15, 25)
        assert method == "pyautogui"
        assert calls["moveTo"]["x"] == 15
        assert calls["moveTo"]["y"] == 25




class TestTypeText:
    def test_type_text_forwards_text(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.typewrite = lambda text, interval: calls.setdefault(
            "typewrite", (text, interval)
        )
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="type_text"):
            method = host.type_text("hello")
        assert method == "type"
        assert calls["typewrite"][0] == "hello"


# ── scroll ──────────────────────────────────────────────────────


class TestScroll:
    def test_scroll_down(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.scroll = lambda delta: calls.setdefault("scroll", delta)
        pyautogui_stub.hscroll = lambda delta: calls.setdefault(
            "hscroll", delta
        )
        pyautogui_stub.moveTo = lambda *args, **kwargs: None
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="scroll"):
            method = host.scroll(direction="down", amount=3)
        assert method == "pyautogui"
        assert calls["scroll"] == 3

    def test_scroll_up(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.scroll = lambda delta: calls.setdefault("scroll", delta)
        pyautogui_stub.hscroll = lambda delta: None
        pyautogui_stub.moveTo = lambda *args, **kwargs: None
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="scroll"):
            host.scroll(direction="up", amount=2)
        assert calls["scroll"] == -2

    def test_scroll_right_horizontal(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.scroll = lambda delta: None
        pyautogui_stub.hscroll = lambda delta: calls.setdefault(
            "hscroll", delta
        )
        pyautogui_stub.moveTo = lambda *args, **kwargs: None
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="scroll"):
            host.scroll(direction="right", amount=4)
        assert calls["hscroll"] == 4

    def test_scroll_invalid_direction_raises(self, monkeypatch):
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.moveTo = lambda *args, **kwargs: None
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with pytest.raises(ValueError, match="Unsupported scroll direction"):
            host.scroll(direction="diagonal")

    def test_scroll_moves_to_coords_first(self, monkeypatch):
        moves: list = []
        scrolls: list = []
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.moveTo = lambda x, y: moves.append((x, y))
        pyautogui_stub.scroll = lambda d: scrolls.append(d)
        pyautogui_stub.hscroll = lambda d: None
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        host = _Host()
        with best_effort_operation("act", action_type="scroll"):
            host.scroll(direction="down", amount=1, coords=[10, 20])
        assert moves == [(10, 20)]
        assert scrolls == [1]


# ── ocr_click / hover_text ─────────────────────────────────────


class TestOcrClick:
    def test_ocr_click_locates_and_clicks(self, monkeypatch):
        calls: dict = {}
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.click = lambda **kwargs: calls.setdefault(
            "click", kwargs
        )
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        # Stub the OCR + screen-capture modules.
        import numpy as np
        vision_stub = types.ModuleType("src.vision")
        vision_stub._capture_screen = lambda: np.zeros((100, 100, 3), dtype=np.uint8)
        monkeypatch.setitem(sys.modules, "src.vision", vision_stub)

        ocr_stub = types.ModuleType("src.vision.ocr")
        ocr_stub.OcrTextNotFoundError = RuntimeError
        ocr_stub.safe_click_point = safe_click_point
        ocr_stub.find_text = lambda *args, **kwargs: {
            "left": 0,
            "top": 10,
            "right": 22,
            "bottom": 34,
            "width": 22,
            "height": 24,
            "center_x": 11,
            "center_y": 22,
            "confidence": 0.9,
        }
        monkeypatch.setitem(sys.modules, "src.vision.ocr", ocr_stub)

        host = _Host()
        with best_effort_operation("act", action_type="click"):
            result = host.ocr_click(text="Save")
        assert calls["click"]["x"] == 11
        assert calls["click"]["y"] == 22
        assert result["center_x"] == 11
        assert result["center_y"] == 22
        assert "ocr:" in result["method"]

    def test_ocr_click_when_text_missing_raises(self, monkeypatch):
        import numpy as np
        vision_stub = types.ModuleType("src.vision")
        vision_stub._capture_screen = lambda: np.zeros((100, 100, 3), dtype=np.uint8)
        monkeypatch.setitem(sys.modules, "src.vision", vision_stub)

        ocr_stub = types.ModuleType("src.vision.ocr")
        ocr_stub.OcrTextNotFoundError = RuntimeError
        ocr_stub.safe_click_point = safe_click_point
        ocr_stub.find_text = lambda *args, **kwargs: None
        monkeypatch.setitem(sys.modules, "src.vision.ocr", ocr_stub)
        host = _Host()
        with pytest.raises(RuntimeError, match="OCR text not found"):
            host.ocr_click(text="Nonexistent")


class TestHoverText:
    def test_hover_text_locates_and_hovers(self, monkeypatch):
        moves: list = []
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.moveTo = lambda **kwargs: moves.append(
            (kwargs.get("x"), kwargs.get("y"))
        )
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        import numpy as np
        vision_stub = types.ModuleType("src.vision")
        vision_stub._capture_screen = lambda: np.zeros((100, 100, 3), dtype=np.uint8)
        monkeypatch.setitem(sys.modules, "src.vision", vision_stub)

        ocr_stub = types.ModuleType("src.vision.ocr")
        ocr_stub.safe_click_point = safe_click_point
        ocr_stub.find_text = lambda *args, **kwargs: {
            "left": 0,
            "top": 0,
            "right": 10,
            "bottom": 14,
            "width": 10,
            "height": 14,
            "center_x": 5,
            "center_y": 7,
            "confidence": 0.8,
        }
        monkeypatch.setitem(sys.modules, "src.vision.ocr", ocr_stub)

        host = _Host()
        with best_effort_operation("act", action_type="hover_text"):
            result = host.hover_text(text="Hello")
        assert moves == [(5, 7)]
        assert result["center_x"] == 5

    def test_hover_text_with_offset(self, monkeypatch):
        moves: list = []
        pyautogui_stub = types.ModuleType("pyautogui")
        pyautogui_stub.moveTo = lambda **kwargs: moves.append(
            (kwargs.get("x"), kwargs.get("y"))
        )
        monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

        import numpy as np
        vision_stub = types.ModuleType("src.vision")
        vision_stub._capture_screen = lambda: np.zeros((100, 100, 3), dtype=np.uint8)
        monkeypatch.setitem(sys.modules, "src.vision", vision_stub)

        ocr_stub = types.ModuleType("src.vision.ocr")
        ocr_stub.safe_click_point = safe_click_point
        ocr_stub.find_text = lambda *args, **kwargs: {
            "left": 0,
            "top": 0,
            "right": 20,
            "bottom": 20,
            "width": 20,
            "height": 20,
            "center_x": 10,
            "center_y": 10,
            "confidence": 0.8,
        }
        monkeypatch.setitem(sys.modules, "src.vision.ocr", ocr_stub)

        host = _Host()
        with best_effort_operation("act", action_type="hover_text"):
            host.hover_text(text="X", offset={"x": 3, "y": -2})
        assert moves == [(13, 8)]


# ── hover_at: dispatched only once its admission returns ──────
#
# ``hover_at`` admits its one primitive through the legacy
# ``_helpers._dispatch_leg`` (effect kind ``pointer.motion``, acknowledged on
# dispatch), which records the YES leg and settles the effect row ``applied``
# before it returns. The request-scope mark that says the pointer primitive
# was invoked belongs after that admission, immediately before
# ``pyautogui.moveTo``: a refused admission never reached the OS input
# boundary, so it leaves nothing in the request scope, while an admitted
# hover keeps exactly the legacy record whatever ``moveTo`` then does. Each
# case runs a ``hover`` action through the executor into a real
# ``WinBackend``. Only the OS input boundary (a ``pyautogui`` module whose
# ``moveTo`` records the call and never touches the host pointer), the
# session's coordinate validator (the native topology read behind the
# coordinate preflight) and the host-observation reads of the failure bundle
# stand in. ``admissions`` observes, without changing it, every effect
# admission requested; the request scope is also read at the OS boundary,
# inside ``moveTo``.

_HV_POINT = (210, 140)
_HV_START = (5, 5)
_HV_METHOD = "pyautogui.moveTo"
_HV_ROW = "pyautogui.moveTo:hover_at"
_HV_NOTHING = {PRIMARY: (0, 0), AUXILIARY: (0, 0)}
_HV_ADMITTED = "admitted"
_HV_RESTRICTED = "restricted"  # refused by the operation's latch (an `unknown` InputError, no code)
_HV_ROUTE = ["Executor._run_one", "Executor._act_hover", "Executor._dispatch_coordinate_with_capture",
             "InputMixin.hover_at"]
_HV_LEGS = 4096  # provenance bound: every leg of a slice, never a truncated view


def _hv_action(**selector: Any) -> Dict[str, Any]:
    return {"type": "hover", **(selector or {"coords": list(_HV_POINT)})}


def _hv_order(scope: Any, since: int) -> list[str]:
    """The slice's legs and marks in the order they were recorded - every
    fact takes the scope's next slice coordinate - read back through the
    scope's own slicing."""
    order: list[str] = []
    for at in range(since, len(scope)):
        if len(scope.provenance(since=at, limit=_HV_LEGS)) > len(scope.provenance(since=at + 1, limit=_HV_LEGS)):
            order.append("leg")
        elif sum(scope.peek_marks(since=at)) > sum(scope.peek_marks(since=at + 1)):
            order.append("mark")
    return order


def _hv_state(since: int, *, ordered: bool = False) -> SimpleNamespace:
    """The request scope's slice from ``since`` - marks and legs per owner,
    the scoped evidence - beside the operation's effect rows and latch."""
    scope = current_scope()
    assert scope is not None
    context = authority.current_context()
    execution = context.execution if context is not None else None
    return SimpleNamespace(
        marks={owner: scope.peek_marks(owner, since=since) for owner in (PRIMARY, AUXILIARY)},
        legs=[(leg["method"], leg["dispatched"], leg["ownership"])
              for leg in scope.provenance(since=since, limit=_HV_LEGS)],
        order=_hv_order(scope, since) if ordered else None,
        evidence=scope.evidence(since=since),
        ledger=[(e.detail, e.role, e.outcome, e.cause) for e in execution.effects] if execution is not None else [],
        latched=execution is not None and execution.restriction is not None,
    )


def _hv_pyautogui(w: SimpleNamespace) -> types.ModuleType:
    """The OS input boundary. ``moveTo`` records each call, reads the request
    scope at ingress, and moves the pointer - or fails before the pointer
    moved, or moves it and loses its reply."""
    module = types.ModuleType("pyautogui")

    def move_to(**kwargs: Any) -> None:
        w.moves.append((kwargs["x"], kwargs["y"]))
        if w.ingress is None:
            w.ingress = _hv_state(w.since, ordered=True)
        if w.fault == "before_pointer_moved":
            raise RuntimeError("moveTo failed before the pointer moved")
        w.pointer = (kwargs["x"], kwargs["y"])
        if w.fault == "moved_reply_lost":
            raise RuntimeError("the pointer moved and the moveTo reply was lost")

    setattr(module, "moveTo", move_to)
    return module


class _HvBackend(WinBackend):
    """The real Windows backend. Only host-observation reads stand in: the
    window identity, window list, screenshot and tree the executor's failure
    bundle and the session read around an action."""

    window_id = "11"

    def get_window_info(self) -> Any:
        return {"window_id": "11", "title": "Editor", "focused": True}

    def list_windows(self) -> Any:
        return []

    def screenshot_region(self, bbox: Any = None) -> Any:
        import numpy as np

        return np.zeros((100, 120, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return []


def _hv_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The OS seams, recording what would have reached the desktop."""
    w = SimpleNamespace(moves=[], pointer=_HV_START, fault=None, ingress=None, since=0, generation=1,
                        provider_generation=1, preflighting=None, coordinates="admitted", coordinate_checks=[],
                        admissions=[], raised=[], trace=tmp_path / "trace.jsonl",
                        journal=tmp_path / "runjournal.jsonl")
    monkeypatch.setitem(sys.modules, "pyautogui", _hv_pyautogui(w))
    require = authority.require_effect

    def observed(kind: str, **kwargs: Any) -> Any:
        if kwargs.get("record", True):
            row = [kind, kwargs.get("detail", ""), _HV_ADMITTED]
            w.admissions.append(row)
            try:
                return require(kind, **kwargs)
            except AuthorityRefusedError as refused:
                row[2] = refused.code
                raise
            except InputError:
                row[2] = _HV_RESTRICTED
                raise
        return require(kind, **kwargs)

    monkeypatch.setattr(authority, "require_effect", observed)
    return w


def _hv_validator(w: SimpleNamespace) -> Any:
    """The session's coordinate validator: the native topology read behind
    the coordinate preflight. It admits the point - letting the host
    re-attach while it runs when a case says so - or refuses it."""
    def validator(*, action: str, points: Any, capture: Any) -> Dict[str, Any]:
        w.coordinate_checks.append((action, [dict(point) for point in points]))
        if w.preflighting is not None:
            w.preflighting()
        if w.coordinates == "refused":
            raise CoordinateAuthorityError(
                "stale_topology", "the display topology changed since the coordinate was read; re-observe",
                generation=2)
        return {"display_generation": 1, "topology_fingerprint": "test", "qualified": False}

    return validator


def _hv_keep(w: SimpleNamespace, backend: WinBackend, name: str) -> None:
    """Keep what the backend method ``name`` raised to its caller."""
    method = getattr(backend, name)

    def keeping_what_it_raised(*args: Any, **kwargs: Any) -> Any:
        try:
            return method(*args, **kwargs)
        except BaseException as exc:
            w.raised.append(exc)
            raise

    setattr(backend, name, keeping_what_it_raised)


@pytest.fixture
def hover_route(tmp_path, monkeypatch):
    """A ``hover`` route: the executor over a real WinBackend whose
    coordinate preflight runs through the session's validator."""
    w = _hv_world(tmp_path, monkeypatch)
    w.backend = _HvBackend()
    w.backend.set_coordinate_authority_validator(_hv_validator(w))
    _hv_keep(w, w.backend, "hover_at")
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _hv_hover(w: SimpleNamespace, *, owner: Any = None, **selector: Any) -> SimpleNamespace:
    """One ``hover`` action, validated and run by the executor as the session
    hands it over, inside the current request scope: its verdict (the trace
    entry), what ``hover_at`` raised, the admissions and OS calls it caused,
    and the scope's slice after it."""
    action = validate_script({"actions": [_hv_action(**selector)]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.ingress, w.raised = len(scope), None, []
    asked, moved, checked = len(w.admissions), len(w.moves), len(w.coordinate_checks)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(action, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[0] if w.raised else None,
                           admissions=[tuple(row) for row in w.admissions[asked:]], moves=w.moves[moved:],
                           coordinate_checks=w.coordinate_checks[checked:], ingress=w.ingress,
                           after=_hv_state(w.since))


def _hv_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {Executor._run_one.__code__: "Executor._run_one",
             Executor._act_hover.__code__: "Executor._act_hover",
             Executor._dispatch_coordinate_with_capture.__code__: "Executor._dispatch_coordinate_with_capture",
             UiaMixin.hover.__code__: "UiaMixin.hover",
             InputMixin.hover_at.__code__: "InputMixin.hover_at"}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


def _hv_publish(w: SimpleNamespace, run: SimpleNamespace, context: Any, scope: Any) -> Dict[str, Any]:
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


@contextlib.contextmanager
def _hv_request() -> Any:
    """One request scope, as the session opens one per request."""
    scope, token = begin_request_scope()
    try:
        yield scope
    finally:
        end_request_scope(token)


@contextlib.contextmanager
def _hv_installed(grant: authority.OperationGrant, ledger: authority.GrantLedger, w: SimpleNamespace,
                  provider_bound: bool = False) -> Any:
    """Run the body under ``grant``, judged at every sink against the live
    attachment generation ``w.generation`` (the session's binding supplier)
    and, when bound, the live provider generation ``w.provider_generation``."""
    context = authority.ExecutionContext(
        grant=grant, ledger=ledger, origin="session",
        provider_generation=(lambda: w.provider_generation) if provider_bound else (lambda: None),
        binding_generation=lambda: w.generation, environment=authority.environment_identity,
    )
    with authority.executing(context):
        yield context
    ledger.retire(grant.grant_id)


@contextlib.contextmanager
def _hv_grant(w: SimpleNamespace, operation: Optional[str] = "act", request: Optional[Dict[str, Any]] = None,
              *, generation: int = 1, provider_generation: Optional[int] = None) -> Any:
    """A shipped best-effort grant (the act hover grant unless a request is
    named), admitted while the attachment is at ``generation`` (and, when
    given, the provider at ``provider_generation``). ``operation=None``:
    no grant at all."""
    if operation is None:
        yield None
        return
    w.generation = generation
    if provider_generation is not None:
        w.provider_generation = provider_generation
    ledger = authority.GrantLedger("test-session")
    facts = admission_context(issuer_instance_id=ledger.instance_id, binding_generation=generation,
                              provider_instance_generation=provider_generation)
    grant = best_effort_grant(operation, request if request is not None else {"action": _hv_action()},
                              context=facts)
    with _hv_installed(grant, ledger, w, provider_bound=provider_generation is not None) as context:
        yield context


@contextlib.contextmanager
def _hv_forged_exact(w: SimpleNamespace) -> Any:
    """A grant admission never issues - the act hover grant re-labelled
    exact - installed anyway: global pointer input has no exact route, so the
    sink refuses it before any listing, budget or sequence check."""
    ledger = authority.GrantLedger("test-session")
    base = best_effort_grant("act", {"action": _hv_action()},
                             context=admission_context(issuer_instance_id=ledger.instance_id))
    grant = dataclasses.replace(base, mode=authority.OperationMode.EXACT)
    with _hv_installed(grant, ledger, w) as context:
        yield context


def _hv_reattach_during_preflight(w: SimpleNamespace, *, stale: bool = False) -> None:
    """The next coordinate preflight is when the host re-attaches (or the
    provider instance is replaced): the live generation advances once while
    the preflight runs, and the preflight itself succeeds."""
    def reattached() -> None:
        if stale:
            w.provider_generation += 1
        else:
            w.generation += 1
        w.preflighting = None

    w.preflighting = reattached


def _hv_assert_never_dispatched(w: SimpleNamespace, run: SimpleNamespace, evidence: Any,
                                published: Dict[str, Any], code: str) -> None:
    """A refused admission after a successful coordinate preflight: nothing
    reached the OS boundary, the request scope holds nothing of it, no input
    receipt claims success, and every consumer reads the clean refusal."""
    assert run.moves == [] and w.pointer == _HV_START and run.ingress is None
    assert run.coordinate_checks == [("hover_at", [{"x": _HV_POINT[0], "y": _HV_POINT[1]}])]
    assert run.admissions == [(authority.POINTER_MOTION, _HV_ROW, code)]
    error = run.error
    assert isinstance(error, AuthorityRefusedError) and error.code == code and _hv_route(error) == _HV_ROUTE
    assert error.outcome == "not_applied"
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_HV_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert retry_safety(evidence) == (True, [])
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    assert run.entry["refusal"]["code"] == code and run.entry["input"] is None
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["outcome"], envelope["refusal"]["retryable"]) == ("not_applied", False)
    assert (published["outcome"], published["dispatched"]) == ("not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by")) == (True, None)
    assert _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"


#: refusal -> (grant context, the code the hover guard answers)
_HV_REFUSALS = {
    "no_operation_grant": (lambda w: _hv_grant(w, None), authority.AUTHORITY_MISSING),
    "press_key_grant": (lambda w: _hv_grant(w, "act", {"action": {"type": "press_key", "key": "ctrl+s"}}),
                        authority.AUTHORITY_EFFECT_UNLISTED),
    "resize_grant": (lambda w: _hv_grant(w, "act", {"action": {"type": "resize", "width": 1280, "height": 800}}),
                     authority.AUTHORITY_EFFECT_UNLISTED),
    "forged_exact_grant": (_hv_forged_exact, authority.ROUTE_UNQUALIFIED),
}


@pytest.mark.parametrize("refusal", sorted(_HV_REFUSALS))
def test_hover_refused_by_its_guard_is_never_dispatched(hover_route, refusal):
    """The coordinate preflight admits the point, then the guard refuses
    ``pointer.motion`` before moveTo is entered - outside an operation there
    is no grant, the press_key and resize grants list no pointer motion, and
    no exact grant may produce global pointer input. Nothing was invoked, so
    the request scope holds no mark and no leg for it, no input receipt
    claims success, and the executor's verdict, the published execution
    facts, the agent surface, the journal and the receipt all read the clean
    refusal it is. Clean is not a licence to replay: the envelope still
    demands fresh admission, and the spent grant refuses re-entry."""
    w = hover_route
    grant, code = _HV_REFUSALS[refusal]
    with grant(w) as context:
        with _hv_request() as scope:
            run = _hv_hover(w)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    _hv_assert_never_dispatched(w, run, evidence, published, code)
    if context is not None:
        receipt = published["authorization"]
        assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([], None)
        assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
        # Retry-safe evidence is not this admission again: it is spent.
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


#: generation that moves while the preflight runs -> (refusal code, whether the provider is bound and replaced)
_HV_DISPLACEMENTS = {
    "attachment_reattached": (authority.AUTHORITY_DISPLACED, False),
    "provider_replaced": (authority.AUTHORITY_STALE, True),
}


@pytest.mark.parametrize("moved", sorted(_HV_DISPLACEMENTS))
def test_hover_displaced_during_a_successful_coordinate_preflight_is_never_dispatched(hover_route, moved):
    """The shipped hover grant was admitted for attachment (or provider)
    generation 1; while the coordinate preflight runs - and succeeds - the
    host re-attaches (or the provider is replaced). The real guard then
    refuses and moveTo is never entered: no dispatch evidence of any kind.
    Proving that does not revive the grant - a second hover under it is
    refused again, and once closed it refuses re-entry; only a fresh
    admission bound to the generation as it now is reaches the pointer."""
    w = hover_route
    code, stale = _HV_DISPLACEMENTS[moved]
    _hv_reattach_during_preflight(w, stale=stale)
    with _hv_grant(w, generation=1, provider_generation=1 if stale else None) as context:
        with _hv_request() as scope:
            run = _hv_hover(w)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
        assert (w.provider_generation if stale else w.generation) == 2
        with _hv_request():
            again = _hv_hover(w)
    _hv_assert_never_dispatched(w, run, evidence, published, code)
    receipt = published["authorization"]
    assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([], None)
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    # The displaced grant stays displaced: dispatch truth confers no authority.
    assert again.moves == [] and again.admissions == [(authority.POINTER_MOTION, _HV_ROW, code)]
    assert (again.after.marks, again.after.legs, again.after.ledger) == (_HV_NOTHING, [], [])
    with pytest.raises(AuthorityRefusedError) as spent:
        with authority.executing(context):
            pass
    assert spent.value.code == authority.AUTHORITY_CONSUMED
    # A fresh admission, bound to the generation as it now is, is what moves.
    with _hv_grant(w, generation=1 if stale else 2, provider_generation=2 if stale else None):
        with _hv_request():
            fresh = _hv_hover(w)
    assert fresh.moves == [_HV_POINT] and w.pointer == _HV_POINT and fresh.entry["outcome"] == "applied"


def test_hover_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(hover_route):
    """The hover grant's effect budget was spent by earlier pointer motion of
    the same operation, each through the shared guarded leg. The guard
    refuses the hover before moveTo: this slice adds no mark, no leg and no
    effect row, while the earlier activity - every leg, every applied row -
    stays exactly as it was and still decides the request."""
    w = hover_route
    with _hv_grant(w) as context:
        with _hv_request() as scope:
            for _ in range(context.grant.max_effects):
                with win_helpers._guarded_leg(_HV_METHOD, detail="earlier pointer motion"):
                    pass
            before = _hv_state(0)
            run = _hv_hover(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert len(before.ledger) == context.grant.max_effects
    assert run.moves == [] and run.ingress is None
    assert run.admissions == [(authority.POINTER_MOTION, _HV_ROW, authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED)]
    assert isinstance(run.error, AuthorityRefusedError) and run.error.outcome == "not_applied"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.entry["outcome"] == "not_applied" and run.entry["input"] is None
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert {row[2] for row in whole.ledger} == {authority.APPLIED}
    assert whole.evidence.primary is YES and retry_safety(whole.evidence)[0] is False
    assert _never_dispatched(published) is False and published["execution"]["retry_safe"] is False


@pytest.mark.parametrize("refusal", ["no_operation_grant", "press_key_grant"])
def test_hover_refused_under_an_auxiliary_owner_leaves_no_auxiliary_activity(hover_route, refusal):
    """A refused hover invoked nothing, so even an auxiliary caller has no
    activity to answer for: no auxiliary mark, no PRIMARY one either, and no
    revalidation demanded over a desktop nothing touched."""
    w = hover_route
    grant, code = _HV_REFUSALS[refusal]
    with grant(w) as context:
        with _hv_request() as scope:
            run = _hv_hover(w, owner=AUXILIARY)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    _hv_assert_never_dispatched(w, run, evidence, published, code)
    assert "revalidate_target_after_auxiliary_activity" not in retry_safety(evidence)[1]


def test_hover_admitted_and_returned_keeps_the_legacy_settlement(hover_route):
    """Under the shipped hover grant the admission returns and moveTo is
    entered once. The legacy ``_dispatch_leg`` settlement is exactly as
    shipped: one YES leg and one mark at the OS boundary, the
    dispatch-acknowledged effect row ``applied`` before moveTo runs, NOT
    latched, and the coordinate receipt applied. A second hover of the same
    operation still reaches the pointer."""
    w = hover_route
    with _hv_grant(w) as context:
        with _hv_request() as scope:
            run = _hv_hover(w)
            published = _hv_publish(w, run, context, scope)
            again = _hv_hover(w)
    assert run.ok and run.entry["status"] == "ok" and run.entry["outcome"] == "applied"
    assert run.moves == [_HV_POINT] and w.pointer == _HV_POINT
    assert run.admissions == [(authority.POINTER_MOTION, _HV_ROW, _HV_ADMITTED)]
    ingress = run.ingress
    assert ingress is not None
    assert ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert ingress.legs == [(_HV_METHOD, YES, PRIMARY)] and ingress.evidence.primary is YES
    assert ingress.ledger == [(_HV_ROW, authority.PRIMARY, authority.APPLIED, None)]
    assert ingress.latched is False
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (
        ingress.marks, ingress.legs, ingress.ledger, False)
    receipt_in = run.entry["detail"]["input"]
    assert (receipt_in["action"], receipt_in["outcome"], receipt_in["dispatched"]) == ("hover_at", "applied", True)
    assert receipt_in["resolved_screen"] == {"x": _HV_POINT[0], "y": _HV_POINT[1]}
    assert (published["outcome"], published["journal_certainty"]) == ("applied", "applied")
    execution = published["execution"]
    assert execution["primary"]["dispatched"] is True and execution["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["primary_outcome"] == "applied" and receipt["uncertainty"] is None
    assert (receipt["applied_prefix"], receipt["requested_mutation_applied"]) == ([1], True)
    # Not latched: the same operation's next hover is admitted and entered.
    assert again.ok and again.moves == [_HV_POINT]
    assert again.admissions == [(authority.POINTER_MOTION, _HV_ROW, _HV_ADMITTED)]
    assert again.after.ledger == [(_HV_ROW, authority.PRIMARY, authority.APPLIED, None)] * 2
    assert again.after.latched is False


_HV_FAULTS = {"before_pointer_moved": _HV_START, "moved_reply_lost": _HV_POINT}  # fault -> pointer after


@pytest.mark.parametrize("fault", sorted(_HV_FAULTS))
def test_hover_entered_then_failed_keeps_the_legacy_settlement(hover_route, fault):
    """Past the guard moveTo is invoked, whatever it then does: failing
    before the pointer moved, or moving it and losing its reply, the leg and
    its mark stand, the effect row keeps the legacy dispatch-time
    ``applied`` (unlatched), and no coordinate receipt claims success. It is
    never a clean refusal: the verdict is ``unknown`` and nothing reads it as
    a retryable miss."""
    w = hover_route
    w.fault = fault
    with _hv_grant(w) as context:
        with _hv_request() as scope:
            run = _hv_hover(w)
        published = _hv_publish(w, run, context, scope)
    assert run.moves == [_HV_POINT] and w.pointer == _HV_FAULTS[fault]
    assert run.admissions == [(authority.POINTER_MOTION, _HV_ROW, _HV_ADMITTED)]
    error = run.error
    assert type(error) is RuntimeError and _hv_route(error) == _HV_ROUTE
    assert run.ingress is not None and run.ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert run.after.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert run.after.legs == [(_HV_METHOD, YES, PRIMARY)] and run.after.evidence.primary is YES
    assert run.after.ledger == [(_HV_ROW, authority.PRIMARY, authority.APPLIED, None)]
    assert run.after.latched is False and retry_safety(run.after.evidence)[0] is False
    assert run.entry["outcome"] == "unknown" and run.entry.get("refusal") is None
    assert run.entry["input"] is None
    execution = published["execution"]
    assert execution["primary"]["dispatched"] is True and execution["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert published["outcome"] == "unknown" and published["journal_certainty"] == "unknown"
    assert receipt["primary_outcome"] == "unknown_completion"
    assert receipt["uncertainty"] == {"cause": "operation_reported_unknown", "effects": []}
    assert receipt["retry_safe"] is False and receipt["requested_mutation_applied"] is None


#: owner, grant -> (marks at ingress, leg owner, effect role the grant selects)
_HV_OWNERSHIP = {
    "auxiliary_owner_hover_grant": (AUXILIARY, None, {PRIMARY: (0, 0), AUXILIARY: (1, 0)}, AUXILIARY,
                                    authority.PRIMARY),
    "primary_owner_type_grant": (None, ("type", {"query": {"name": "OK"}, "text": "hello"}),
                                 {PRIMARY: (1, 0), AUXILIARY: (0, 0)}, PRIMARY, authority.PREPARATION),
}


@pytest.mark.parametrize("case", sorted(_HV_OWNERSHIP))
def test_hover_admitted_keeps_ambient_ownership_and_the_grants_effect_role(hover_route, case):
    """Ownership is the caller's: inside an auxiliary scope the hover leg and
    its mark are AUXILIARY, otherwise PRIMARY - never hardcoded. The grant,
    not the scope, selects the effect's role: pointer motion is the hover
    grant's primary effect and the type grant's preparation."""
    w = hover_route
    owner, grant, marks, leg_owner, role = _HV_OWNERSHIP[case]
    with _hv_grant(w, *(grant or ("act", None))) as context:
        with _hv_request() as scope:
            run = _hv_hover(w, owner=owner)
        published = _hv_publish(w, run, context, scope)
    assert run.moves == [_HV_POINT] and run.ok
    ingress = run.ingress
    assert ingress is not None
    assert ingress.marks == marks
    assert ingress.legs == [(_HV_METHOD, YES, leg_owner)]
    assert ingress.ledger == [(_HV_ROW, role, authority.APPLIED, None)]
    assert ingress.latched is False
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        leg_owner == PRIMARY, leg_owner == AUXILIARY)


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_hover_admitted_records_its_mark_after_its_admitted_leg(hover_route, owner):
    """Representation only - the authorized source shape, not a
    consumer-visible fact: at the OS boundary the scope holds the admitted
    YES leg first and the ambient mark after it (``_dispatch_leg`` -> mark
    -> moveTo), one of each, under the caller's ownership. Every consumer
    reads the same evidence whichever of the two was recorded first."""
    w = hover_route
    with _hv_grant(w):
        with _hv_request():
            run = _hv_hover(w, owner=owner)
    assert run.moves == [_HV_POINT] and run.ok
    ingress = run.ingress
    assert ingress is not None and ingress.order == ["leg", "mark"]
    assert ingress.legs == [(_HV_METHOD, YES, owner)]
    assert ingress.marks[owner] == (1, 0) and sum(map(sum, ingress.marks.values())) == 1


class _HvBroker:
    """A capture broker whose display model cannot be read: the shipped
    preflight then refuses the coordinate before any input."""

    display_model = None

    def refresh_display_model(self) -> None:
        return None

    def close(self) -> None:
        return None


#: how the preflight refuses -> (coordinate checks the validator saw, refusal code)
_HV_COORDINATE_REFUSALS = {
    "validator_refuses": (1, "stale_topology"),
    "topology_unreadable": (0, "coordinate_authority_unresolved"),
}


@pytest.mark.parametrize("case", sorted(_HV_COORDINATE_REFUSALS))
def test_hover_refused_by_its_coordinate_preflight_asks_nothing_and_dispatches_nothing(hover_route, case):
    """The coordinate preflight refuses - the session's validator, or with
    no validator the shipped topology route over an unreadable display
    model - before the sink is reached, as shipped: no effect is asked for,
    moveTo is never entered, the request scope holds nothing, and the
    coordinate receipt says not applied, never dispatched."""
    w = hover_route
    checks, code = _HV_COORDINATE_REFUSALS[case]
    if case == "validator_refuses":
        w.coordinates = "refused"
    else:
        w.backend.set_coordinate_authority_validator(None)
        w.backend._capture_broker = _HvBroker()
    with _hv_grant(w) as context:
        with _hv_request() as scope:
            run = _hv_hover(w)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.admissions, len(run.coordinate_checks), w.pointer) == ([], [], checks, _HV_START)
    error = run.error
    assert type(error) is CoordinateAuthorityError and error.code == code and _hv_route(error) == _HV_ROUTE
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_HV_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    receipt_in = run.entry["input"]
    assert (receipt_in["driver"], receipt_in["outcome"], receipt_in["dispatched"]) == (
        "coordinate_authority", "not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert execution["retry_safe"] is True and _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    receipt = published["authorization"]
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["retry_safe"]) == ([], None, True)


def _hv_activation(owner: Any = AUXILIARY, fault: Optional[str] = None) -> None:
    """Preparation the operation really performed before the hover: one
    window activation through the shared guarded leg - applied on return, or
    left may_have_applied (the operation latched) by a raise."""
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        with win_helpers._guarded_leg("win32.SetForegroundWindow", detail="prepare the window"):
            if fault is not None:
                raise RuntimeError(fault)


def _hv_earlier_auxiliary_applied(w: SimpleNamespace) -> None:
    _hv_activation()


def _hv_earlier_auxiliary_uncertain(w: SimpleNamespace) -> None:
    with pytest.raises(RuntimeError):
        _hv_activation(fault="activation reply lost")


def _hv_earlier_primary_key(w: SimpleNamespace) -> None:
    """An earlier requested key press of the same operation, through the
    shared guarded leg: dispatch-acknowledged, so applied on return."""
    with win_helpers._guarded_leg("pyautogui.press", detail="earlier requested key"):
        pass


def _hv_earlier_hover(fault: Optional[str]) -> Any:
    """An earlier hover of the same operation, admitted and entered (and, with
    ``fault``, failed after entry); the host then re-attaches during the next
    hover's coordinate preflight."""
    def earlier(w: SimpleNamespace) -> None:
        w.fault = fault
        run = _hv_hover(w)
        w.fault = None
        assert run.moves == [_HV_POINT] and run.entry["outcome"] == ("unknown" if fault else "applied")
        _hv_reattach_during_preflight(w)

    return earlier


_HV_PRESS_KEY = {"action": {"type": "press_key", "key": "ctrl+s"}}

#: earlier activity -> (grant, how, refusal code, its effect outcomes, latched, retry blockers, request outcome)
_HV_EARLIER = {
    "auxiliary_applied": (
        ("act", _HV_PRESS_KEY), _hv_earlier_auxiliary_applied, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, ["revalidate_target_after_auxiliary_activity"]),
    "auxiliary_uncertain": (
        ("act", _HV_PRESS_KEY), _hv_earlier_auxiliary_uncertain, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.MAY_HAVE_APPLIED], True, ["revalidate_target_after_auxiliary_activity"]),
    "primary_key_applied": (
        ("act", _HV_PRESS_KEY), _hv_earlier_primary_key, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, ["requested_mutation_effect_unmeasured"]),
    "primary_hover_applied": (
        ("act", None), _hv_earlier_hover(None), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, ["requested_mutation_effect_unmeasured"]),
    "primary_hover_uncertain": (
        ("act", None), _hv_earlier_hover("moved_reply_lost"), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, ["requested_mutation_effect_unmeasured"]),
}


@pytest.mark.parametrize("earlier", sorted(_HV_EARLIER))
def test_hover_refusal_after_earlier_activity_keeps_that_activity(hover_route, earlier):
    """A hover refused after the operation already acted is a clean miss for
    its own slice only. What came before - an auxiliary activation, applied
    or unresolved, an applied requested key press, or an earlier entered
    hover that returned or lost its reply - keeps its marks, legs, effect
    row, latch and retry blockers: the request stays partial or uncertain,
    never clean and never retry-safe."""
    w = hover_route
    grant, prepare, code, outcomes, latched, blockers = _HV_EARLIER[earlier]
    with _hv_grant(w, *grant) as context:
        with _hv_request() as scope:
            prepare(w)
            before, moved = _hv_state(0), len(w.moves)
            run = _hv_hover(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    # This hover: never entered, never dispatched - a clean miss of its own.
    assert len(w.moves) == moved and run.moves == [] and run.ingress is None
    assert run.admissions == [(authority.POINTER_MOTION, _HV_ROW, code)]
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert isinstance(run.error, AuthorityRefusedError) and run.entry["outcome"] == "not_applied"
    assert run.entry["input"] is None
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert [row[2] for row in whole.ledger] == outcomes and whole.latched is latched
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence) == (False, blockers)
    execution = published["execution"]
    assert (execution["retry_safe"], execution["retry_blocked_by"]) == (False, blockers)
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["retry_safe"] is False and receipt["applied_prefix"] == [1]


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_hover_refused_by_the_operations_latch_adds_no_dispatch(hover_route, owner):
    """Under the shipped hover grant, an operation already latched by an
    unresolved activation refuses the hover before moveTo. That refusal
    invoked nothing: no new mark and no new leg - the restriction, the
    earlier activity and the request-wide uncertainty stay exactly as they
    were, and the raised restriction keeps its own ``unknown``."""
    w = hover_route
    with _hv_grant(w) as context:
        with _hv_request() as scope:
            with pytest.raises(RuntimeError):
                _hv_activation(owner, fault="activation reply lost")
            before = _hv_state(0)
            assert before.latched
            run = _hv_hover(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert w.moves == [] and run.ingress is None
    assert run.admissions == [(authority.POINTER_MOTION, _HV_ROW, _HV_RESTRICTED)]
    assert isinstance(run.error, InputError) and run.error.outcome == "unknown"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence)[0] is False
    assert run.entry["outcome"] == "unknown"
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    receipt = published["authorization"]
    assert published["execution"]["retry_safe"] is False
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False


def test_hover_semantic_tree_route_still_wraps_a_refusal_as_untyped(hover_route):
    """Inherited and NOT repaired: ``UiaMixin.hover``'s tree fallback wraps
    whatever ``hover_at`` raises, a typed sink refusal included, in an
    untyped ``RuntimeError``. The refused hover still invokes nothing - no
    mark, no leg, no effect row, nothing reaches the pointer - but the
    executor reads the untyped wrapper as ``unknown``, not ``not_applied``:
    this route does not publish the clean refusal the coordinate routes do."""
    w = hover_route
    control = SimpleNamespace(BoundingRectangle=SimpleNamespace(left=200, top=130, right=220, bottom=150))
    setattr(w.backend, "_find_control", lambda **selector: control)
    _hv_keep(w, w.backend, "hover")
    _hv_reattach_during_preflight(w)
    with _hv_grant(w) as context:
        with _hv_request() as scope:
            run = _hv_hover(w, name="OK")
            evidence = scope.evidence()
        _hv_publish(w, run, context, scope)
    assert run.moves == [] and run.ingress is None
    assert run.admissions == [(authority.POINTER_MOTION, _HV_ROW, authority.AUTHORITY_DISPLACED)]
    refused, wrapped = w.raised
    assert isinstance(refused, AuthorityRefusedError) and refused.code == authority.AUTHORITY_DISPLACED
    assert type(wrapped) is RuntimeError and str(wrapped).startswith("hover fallback failed:")
    assert wrapped.__cause__ is refused
    assert _hv_route(wrapped) == ["Executor._run_one", "Executor._act_hover", "UiaMixin.hover"]
    assert (run.after.marks, run.after.legs, run.after.ledger) == (_HV_NOTHING, [], [])
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert run.entry["outcome"] == "unknown" and run.entry.get("refusal") is None


def _hv_topology(session: DesktopSession, monkeypatch: Any, reattach: Any) -> None:
    """The native reads behind the session's own coordinate preflight: one
    resolved 1920x1080 output, and the attached HWND's window context - whose
    probe is where the host re-attaches, when ``reattach`` says so."""
    output = DisplayOutput(
        provider_id="primary", name="primary", logical_x=0, logical_y=0, logical_width=1920, logical_height=1080,
        physical_x=0, physical_y=0, physical_width=1920, physical_height=1080, scale=1.0, primary=True,
        mode=DisplayMode(width=1920, height=1080, refresh_hz=60.0), source="win32_displayconfig", generation=4,
        effective_dpi_x=96, effective_dpi_y=96, work_area={"left": 0, "top": 0, "width": 1920, "height": 1040})
    model = DisplayModel(
        outputs=(output,), global_bounds={"left": 0, "top": 0, "width": 1920, "height": 1080}, topology_generation=4,
        source="win32_displayconfig", topology_fingerprint="a" * 64, provider_status="resolved", layout="single",
        dpi_awareness={"resolved": True, "observed_after": "per_monitor_v2"})
    context = WindowsWindowContext(
        status="resolved", window_id="99", window_generation=0,
        window_rect={"left": 100, "top": 100, "width": 800, "height": 600}, output_id="primary",
        output_bounds=output.physical_bounds, output_dpi_x=96, output_dpi_y=96, window_dpi=96,
        window_awareness="per_monitor_v2", tool_awareness="per_monitor_v2",
        topology_fingerprint=model.topology_fingerprint, topology_generation=4,
        global_bounds=dict(model.global_bounds))
    session._topology_guard.update(model)
    session._topology_guard.clear_stale()
    monkeypatch.setattr(session, "_update_topology_guard", lambda *, force=False: False)

    def probe(*_args: Any, **_kwargs: Any) -> WindowsWindowContext:
        reattach()
        return context

    monkeypatch.setattr("src.platform.windows_display_provider.probe_windows_window_context", probe)


def test_hover_displaced_through_a_session_act(tmp_path, monkeypatch):
    """The whole shipped route: ``act`` admits the hover against the
    session's attachment epoch, the session's own coordinate preflight
    succeeds while the host re-attaches inside its HWND probe, and the sink
    refuses ``authority_displaced``. The response, its published execution
    facts, the receipt, the journal and the agent surface all read a
    refusal that touched nothing; the next ``act`` is admitted afresh
    against the new epoch and moves the pointer."""
    w = _hv_world(tmp_path, monkeypatch)
    backend = _HvBackend()
    backend._window = SimpleNamespace(NativeWindowHandle=99)
    _hv_keep(w, backend, "hover_at")
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    state = {"reattach": True}

    def reattach() -> None:
        if state["reattach"]:
            session._attachment_epoch = int(getattr(session, "_attachment_epoch", 0)) + 1
            state["reattach"] = False

    _hv_topology(session, monkeypatch, reattach)
    request = {"command": "act", "mode": "best_effort", "observe": False, "action": _hv_action()}
    try:
        response = session.process(dict(request))
        refused = (list(w.moves), list(w.admissions), list(w.raised))
        fresh = session.process(dict(request))
    finally:
        session.close()
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal if r.get("type") == "dispatch_finished"]
    moves, admissions, raised = refused
    assert moves == [] and admissions == [[authority.POINTER_MOTION, _HV_ROW, authority.AUTHORITY_DISPLACED]]
    assert raised and isinstance(raised[-1], AuthorityRefusedError)
    assert _hv_route(raised[-1])[-1] == "InputMixin.hover_at"
    receipt, execution = response["authorization"], response["execution"]
    assert response["outcome"] == "not_applied" and certainty[0] == "not_applied"
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert execution["unresolved_effects"] is False
    assert execution["retry_safe"] is True and execution.get("retry_blocked_by") is None
    assert _never_dispatched(response) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(response))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    # The next act is a new admission at the new epoch: it reaches the pointer.
    assert w.moves == [_HV_POINT] and w.pointer == _HV_POINT
    assert [row[2] for row in w.admissions] == [authority.AUTHORITY_DISPLACED, _HV_ADMITTED]
    assert (fresh["outcome"], certainty[1:]) == ("applied", ["applied"])


# -- drag: the origin pointer preparation is dispatched only once admitted --

_DG_FROM = (210, 140)
_DG_TO = (300, 160)
_DG_ACTION = {"type": "drag", "coords": list(_DG_FROM), "to": list(_DG_TO)}
_DG_ORIGIN = "pyautogui.moveTo:drag origin preparation"
_DG_DRAG = "pyautogui.dragTo:drag"
_DG_DRAGGED = (_DG_TO[0], _DG_TO[1], "left")
_DG_ROUTE = ["Executor._run_one", "Executor._act_drag", "InputMixin.drag"]
_DG_TYPE = ("type", {"query": {"name": "OK"}, "text": "hello"})
_DG_ORIGIN_LEG = (_HV_METHOD, YES, AUXILIARY)


def _dg_pyautogui(w: SimpleNamespace) -> types.ModuleType:
    """The OS input boundary for a drag. ``moveTo`` and ``dragTo`` record
    each call and read the request scope at their own ingress; ``moveTo``
    may fail before the pointer moved or move it and lose its reply,
    ``dragTo`` may fail once entered, and ``w.after_origin`` runs once the
    pointer reached the origin."""
    module = types.ModuleType("pyautogui")

    def move_to(**kwargs: Any) -> None:
        w.moves.append((kwargs["x"], kwargs["y"]))
        if w.ingress is None:
            w.ingress = _hv_state(w.since, ordered=True)
        if w.fault == "before_pointer_moved":
            raise RuntimeError("moveTo failed before the pointer moved")
        w.pointer = (kwargs["x"], kwargs["y"])
        if w.fault == "moved_reply_lost":
            raise RuntimeError("the pointer moved and the moveTo reply was lost")
        if w.after_origin is not None:
            w.after_origin()

    def drag_to(**kwargs: Any) -> None:
        w.drags.append((kwargs["x"], kwargs["y"], kwargs["button"]))
        if w.drag_ingress is None:
            w.drag_ingress = _hv_state(w.since, ordered=True)
        if w.fault == "drag_failed_after_entry":
            raise RuntimeError("dragTo failed after the button went down")
        w.pointer = (kwargs["x"], kwargs["y"])

    setattr(module, "moveTo", move_to)
    setattr(module, "dragTo", drag_to)
    return module


def _dg_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The hover seams (admission observer, recording pointer), with a
    ``pyautogui`` that also drags."""
    w = _hv_world(tmp_path, monkeypatch)
    w.drags, w.drag_ingress, w.after_origin, w.resized = [], None, None, []
    monkeypatch.setitem(sys.modules, "pyautogui", _dg_pyautogui(w))
    return w


@pytest.fixture
def drag_route(tmp_path, monkeypatch):
    """A ``drag`` route: the executor over a real WinBackend whose
    coordinate preflight runs through the session's validator."""
    w = _dg_world(tmp_path, monkeypatch)
    w.backend = _HvBackend()
    w.backend.set_coordinate_authority_validator(_hv_validator(w))
    _hv_keep(w, w.backend, "drag")
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _dg_drag(w: SimpleNamespace, *, owner: Any = None) -> SimpleNamespace:
    """One ``drag`` action, validated and run by the executor as the session
    hands it over, inside the current request scope: its verdict (the trace
    entry), what ``drag`` raised, the admissions and OS calls it caused, the
    scope at each primitive's ingress, and the scope's slice after it."""
    action = validate_script({"actions": [dict(_DG_ACTION)]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.ingress, w.drag_ingress, w.raised = len(scope), None, None, []
    asked, moved, dragged, checked = len(w.admissions), len(w.moves), len(w.drags), len(w.coordinate_checks)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(action, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[0] if w.raised else None,
                           admissions=[tuple(row) for row in w.admissions[asked:]], moves=w.moves[moved:],
                           drags=w.drags[dragged:], coordinate_checks=w.coordinate_checks[checked:],
                           ingress=w.ingress, drag_ingress=w.drag_ingress, after=_hv_state(w.since))


def _dg_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {Executor._run_one.__code__: "Executor._run_one",
             Executor._act_drag.__code__: "Executor._act_drag",
             InputMixin.drag.__code__: "InputMixin.drag"}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


def _dg_grant(w: SimpleNamespace, request: Optional[Dict[str, Any]] = None, operation: str = "act", **kw: Any) -> Any:
    """The shipped best-effort drag grant, unless another request is named."""
    return _hv_grant(w, operation, request if request is not None else {"action": dict(_DG_ACTION)}, **kw)


@contextlib.contextmanager
def _dg_forged_exact(w: SimpleNamespace) -> Any:
    """The drag grant re-labelled exact, installed although admission never
    issues one: global pointer input has no exact route, so the sink refuses
    it before any listing, budget or sequence check."""
    ledger = authority.GrantLedger("test-session")
    base = best_effort_grant("act", {"action": dict(_DG_ACTION)},
                             context=admission_context(issuer_instance_id=ledger.instance_id))
    grant = dataclasses.replace(base, mode=authority.OperationMode.EXACT)
    with _hv_installed(grant, ledger, w) as context:
        yield context


def _dg_assert_never_dispatched(w: SimpleNamespace, run: SimpleNamespace, evidence: Any,
                                published: Dict[str, Any], code: str) -> None:
    """A refused origin admission after a successful coordinate preflight:
    neither primitive was entered, the request scope holds nothing of the
    drag, no input receipt claims success, and every consumer reads the
    clean refusal - no auxiliary activity, so no revalidation is owed."""
    assert (run.moves, run.drags, run.ingress, run.drag_ingress) == ([], [], None, None)
    assert w.pointer == _HV_START
    assert run.coordinate_checks == [("drag", [{"x": _DG_FROM[0], "y": _DG_FROM[1]},
                                               {"x": _DG_TO[0], "y": _DG_TO[1]}])]
    assert run.admissions == [(authority.POINTER_MOTION, _DG_ORIGIN, code)]
    error = run.error
    assert isinstance(error, AuthorityRefusedError) and error.code == code and _dg_route(error) == _DG_ROUTE
    assert error.outcome == "not_applied"
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_HV_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary, evidence.dispatched) == (NO, NO, NO)
    assert retry_safety(evidence) == (True, [])
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    assert run.entry["refusal"]["code"] == code and run.entry["input"] is None
    # The request's own slice says nothing left, so the sink's refusal is
    # the pre-dispatch envelope: not applied, never retryable as such.
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "after_dispatch" not in envelope["refusal"] and "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"]) == ("not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by")) == (True, None)
    assert execution["unresolved_effects"] is False
    assert _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)


def _dg_assert_clean_receipt(published: Dict[str, Any]) -> None:
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["applied_prefix"], receipt["uncertainty"]) == ("not_applied", [], None)
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False


#: refusal -> (grant context, the code the origin guard answers)
_DG_REFUSALS = {
    "no_operation_grant": (lambda w: _hv_grant(w, None), authority.AUTHORITY_MISSING),
    "press_key_grant": (lambda w: _dg_grant(w, _HV_PRESS_KEY), authority.AUTHORITY_EFFECT_UNLISTED),
    "resize_grant": (lambda w: _dg_grant(w, {"action": {"type": "resize", "width": 1280, "height": 800}}),
                     authority.AUTHORITY_EFFECT_UNLISTED),
    "forged_exact_grant": (_dg_forged_exact, authority.ROUTE_UNQUALIFIED),
}


@pytest.mark.parametrize("refusal", sorted(_DG_REFUSALS))
def test_drag_origin_refused_by_its_guard_is_never_dispatched(drag_route, refusal):
    """The coordinate preflight admits both points, then the guard refuses
    the origin's ``pointer.motion`` before moveTo is entered - outside an
    operation there is no grant, the press_key and resize grants list no
    pointer motion, and no exact grant may produce global pointer input.
    The origin warp was never invoked, so the request scope holds no
    auxiliary mark for it, and every consumer reads a clean refusal that
    owes no revalidation. Clean is not a licence to replay: the envelope
    still demands fresh admission and the spent grant refuses re-entry."""
    w = drag_route
    grant, code = _DG_REFUSALS[refusal]
    with grant(w) as context:
        with _hv_request() as scope:
            run = _dg_drag(w)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    _dg_assert_never_dispatched(w, run, evidence, published, code)
    if context is not None:
        _dg_assert_clean_receipt(published)
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


@pytest.mark.parametrize("moved", sorted(_HV_DISPLACEMENTS))
def test_drag_origin_displaced_during_a_successful_coordinate_preflight_is_never_dispatched(drag_route, moved):
    """The shipped drag grant was admitted for attachment (or provider)
    generation 1; while the coordinate preflight runs - and succeeds - the
    host re-attaches (or the provider is replaced). The real guard refuses
    the origin warp and neither primitive is entered. That does not revive
    the grant: a second drag under it is refused again, once closed it
    refuses re-entry, and only a fresh admission bound to the generation as
    it now is reaches the pointer."""
    w = drag_route
    code, stale = _HV_DISPLACEMENTS[moved]
    _hv_reattach_during_preflight(w, stale=stale)
    with _dg_grant(w, generation=1, provider_generation=1 if stale else None) as context:
        with _hv_request() as scope:
            run = _dg_drag(w)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
        assert (w.provider_generation if stale else w.generation) == 2
        with _hv_request():
            again = _dg_drag(w)
    _dg_assert_never_dispatched(w, run, evidence, published, code)
    _dg_assert_clean_receipt(published)
    assert (again.moves, again.drags) == ([], [])
    assert again.admissions == [(authority.POINTER_MOTION, _DG_ORIGIN, code)]
    assert (again.after.marks, again.after.legs, again.after.ledger) == (_HV_NOTHING, [], [])
    with pytest.raises(AuthorityRefusedError) as spent:
        with authority.executing(context):
            pass
    assert spent.value.code == authority.AUTHORITY_CONSUMED
    with _dg_grant(w, generation=1 if stale else 2, provider_generation=2 if stale else None):
        with _hv_request():
            fresh = _dg_drag(w)
    assert (fresh.moves, fresh.drags, w.pointer) == ([_DG_FROM], [_DG_DRAGGED], _DG_TO)
    assert fresh.entry["outcome"] == "applied"


def test_drag_origin_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(drag_route):
    """The drag grant's effect budget was spent by earlier pointer motion of
    the same operation, each through the shared guarded leg. The guard
    refuses the origin warp: this slice adds no mark, leg or effect row,
    while every earlier leg and applied row stays and still decides the
    request."""
    w = drag_route
    with _dg_grant(w) as context:
        with _hv_request() as scope:
            for _ in range(context.grant.max_effects):
                with win_helpers._guarded_leg(_HV_METHOD, detail="earlier pointer motion"):
                    pass
            before = _hv_state(0)
            run = _dg_drag(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert len(before.ledger) == context.grant.max_effects
    assert (run.moves, run.drags, run.ingress) == ([], [], None)
    assert run.admissions == [(authority.POINTER_MOTION, _DG_ORIGIN, authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED)]
    assert isinstance(run.error, AuthorityRefusedError) and run.error.outcome == "not_applied"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.entry["outcome"] == "not_applied" and run.entry["input"] is None
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert {row[2] for row in whole.ledger} == {authority.APPLIED}
    assert (whole.evidence.primary, whole.evidence.auxiliary) == (YES, NO)
    assert retry_safety(whole.evidence) == (False, ["requested_mutation_effect_unmeasured"])
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, False)
    assert _never_dispatched(published) is False and execution["retry_safe"] is False


@pytest.mark.parametrize("refusal", ["no_operation_grant", "press_key_grant"])
def test_drag_origin_refused_under_an_auxiliary_owner_leaves_no_auxiliary_activity(drag_route, refusal):
    """The origin warp is auxiliary whoever calls; refused, it invoked
    nothing, so an auxiliary caller has no activity to answer for either:
    no mark of any owner, and no revalidation over an untouched desktop."""
    w = drag_route
    grant, code = _DG_REFUSALS[refusal]
    with grant(w) as context:
        with _hv_request() as scope:
            run = _dg_drag(w, owner=AUXILIARY)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    _dg_assert_never_dispatched(w, run, evidence, published, code)
    assert "revalidate_target_after_auxiliary_activity" not in retry_safety(evidence)[1]


def test_drag_origin_refusal_envelope_follows_the_request_evidence(drag_route):
    """``sink_refusal_envelope`` classifies by the existential dispatch fact
    it is handed. Given the refused drag's own request evidence it is the
    pre-dispatch refusal; the post-dispatch ``unknown`` branch is reached
    only when that fact says something left - which a refused origin warp
    no longer claims. (On the executor-handled ``act`` route the session
    never calls it: the executor's trace entry carries the typed refusal.)"""
    w = drag_route
    with _dg_grant(w, _HV_PRESS_KEY):
        with _hv_request() as scope:
            run = _dg_drag(w)
            evidence = scope.evidence()
    error = run.error
    assert isinstance(error, AuthorityRefusedError) and error.code == authority.AUTHORITY_EFFECT_UNLISTED
    assert evidence.dispatched is NO
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["error"]) == (
        "refused", "not_applied", authority.AUTHORITY_EFFECT_UNLISTED)
    assert envelope["refusal"]["retryable"] is False and "retry_allowed" not in envelope
    after = sink_refusal_envelope(error, dispatched=YES)
    assert (after["status"], after["outcome"], after["retry_allowed"], after["later_refusal"]["after_dispatch"]) == (
        "error", "unknown", False, True)
    # The refusal after dispatch describes the remainder, never the
    # pre-dispatch label: a post-dispatch result must not wear `refusal`.
    assert "refusal" not in after


def test_drag_refused_by_its_coordinate_preflight_asks_nothing_and_dispatches_nothing(drag_route):
    """The coordinate preflight refuses both points before the sink, as
    shipped: no effect is asked for, neither primitive is entered, and the
    coordinate receipt says not applied, never dispatched."""
    w = drag_route
    w.coordinates = "refused"
    with _dg_grant(w) as context:
        with _hv_request() as scope:
            run = _dg_drag(w)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.drags, run.admissions, len(run.coordinate_checks)) == ([], [], [], 1)
    error = run.error
    assert type(error) is CoordinateAuthorityError and error.code == "stale_topology"
    assert _dg_route(error) == _DG_ROUTE
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_HV_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert run.entry["outcome"] == "not_applied"
    receipt_in = run.entry["input"]
    assert (receipt_in["driver"], receipt_in["outcome"], receipt_in["dispatched"]) == (
        "coordinate_authority", "not_applied", False)
    execution = published["execution"]
    assert execution["retry_safe"] is True and _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    _dg_assert_clean_receipt(published)


def test_drag_admitted_and_returned_keeps_the_legacy_settlement(drag_route):
    """Both admissions return and each primitive is entered once. At the
    origin warp the scope holds its AUXILIARY leg and mark and its row
    ``applied``; at ``dragTo`` it also holds the drag's own leg, its
    (pre-admission) mark and its row - the legacy ``_dispatch_leg``
    settlement, unlatched, and the coordinate receipt applied."""
    w = drag_route
    with _dg_grant(w) as context:
        with _hv_request() as scope:
            run = _dg_drag(w)
        published = _hv_publish(w, run, context, scope)
    assert run.ok and run.entry["status"] == "ok" and run.entry["outcome"] == "applied"
    assert (run.moves, run.drags, w.pointer) == ([_DG_FROM], [_DG_DRAGGED], _DG_TO)
    assert run.admissions == [(authority.POINTER_MOTION, _DG_ORIGIN, _HV_ADMITTED),
                              (authority.POINTER_BUTTON, _DG_DRAG, _HV_ADMITTED)]
    origin = run.ingress
    assert origin is not None
    assert origin.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)} and origin.legs == [_DG_ORIGIN_LEG]
    assert origin.ledger == [(_DG_ORIGIN, authority.PRIMARY, authority.APPLIED, None)] and not origin.latched
    assert (origin.evidence.primary, origin.evidence.auxiliary) == (NO, YES)
    drag = run.drag_ingress
    assert drag is not None
    assert drag.marks == {PRIMARY: (1, 0), AUXILIARY: (1, 0)}
    assert drag.legs == [_DG_ORIGIN_LEG, ("pyautogui.dragTo", YES, PRIMARY)]
    assert drag.ledger == [(_DG_ORIGIN, authority.PRIMARY, authority.APPLIED, None),
                           (_DG_DRAG, authority.PRIMARY, authority.APPLIED, None)]
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (
        drag.marks, drag.legs, drag.ledger, False)
    receipt_in = run.entry["detail"]["input"]
    assert (receipt_in["action"], receipt_in["outcome"], receipt_in["dispatched"]) == ("drag", "applied", True)
    assert receipt_in["resolved_screen"] == {"x": _DG_TO[0], "y": _DG_TO[1]}
    assert (published["outcome"], published["journal_certainty"]) == ("applied", "applied")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, True)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["uncertainty"]) == ("applied", None)
    assert (receipt["applied_prefix"], receipt["requested_mutation_applied"]) == ([1, 2], True)


_DG_ORIGIN_FAULTS = {"before_pointer_moved": _HV_START, "moved_reply_lost": _DG_FROM}  # fault -> pointer after


@pytest.mark.parametrize("fault", sorted(_DG_ORIGIN_FAULTS))
def test_drag_origin_entered_then_failed_keeps_the_legacy_settlement(drag_route, fault):
    """Past the guard the origin warp is invoked, whatever it then does:
    failing before the pointer moved, or moving it and losing its reply, its
    AUXILIARY leg and mark stand, its row keeps the legacy ``applied``, the
    unresolved pointer position is recorded, no button goes down and no
    coordinate receipt claims success. The executor's own verdict reads the
    drag itself as never pressed (``not_applied``, as shipped), but the
    published request carries the unresolved auxiliary warp: ``unknown``,
    terminal, never a clean or retryable refusal."""
    w = drag_route
    w.fault = fault
    with _dg_grant(w) as context:
        with _hv_request() as scope:
            run = _dg_drag(w)
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.drags, w.pointer) == ([_DG_FROM], [], _DG_ORIGIN_FAULTS[fault])
    assert run.admissions == [(authority.POINTER_MOTION, _DG_ORIGIN, _HV_ADMITTED)]
    error = run.error
    assert type(error) is RuntimeError and _dg_route(error) == _DG_ROUTE
    assert run.ingress is not None and run.ingress.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)}
    assert run.after.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)} and run.after.legs == [_DG_ORIGIN_LEG]
    assert run.after.ledger == [(_DG_ORIGIN, authority.PRIMARY, authority.APPLIED, None)]
    assert run.after.latched is False
    evidence = run.after.evidence
    assert (evidence.primary, evidence.auxiliary, evidence.unresolved_effects) == (NO, YES, True)
    assert retry_safety(evidence)[0] is False
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    assert run.entry.get("refusal") is None and run.entry["input"] is None
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, True)
    assert execution["unresolved_effects"] is True
    assert (execution["retry_safe"], execution["retry_blocked_by"]) == (False, ["unresolved_effects"])
    assert _never_dispatched(published) is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["applied_prefix"]) == ("applied", [1])
    assert receipt["uncertainty"] == {"cause": "refused_after_effect", "effects": [1]}
    assert receipt["retry_safe"] is False and receipt["requested_mutation_applied"] is None
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


def test_drag_entered_then_failed_keeps_the_legacy_settlement(drag_route):
    """The origin warp returns; ``dragTo`` is admitted, entered and raises.
    Both legs, the origin's AUXILIARY mark and the drag's marks stand - the
    gesture escalates to unknown, never to not-dispatched - and no
    coordinate receipt claims success."""
    w = drag_route
    w.fault = "drag_failed_after_entry"
    with _dg_grant(w) as context:
        with _hv_request() as scope:
            run = _dg_drag(w)
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.drags, w.pointer) == ([_DG_FROM], [_DG_DRAGGED], _DG_FROM)
    assert run.admissions == [(authority.POINTER_MOTION, _DG_ORIGIN, _HV_ADMITTED),
                              (authority.POINTER_BUTTON, _DG_DRAG, _HV_ADMITTED)]
    assert type(run.error) is RuntimeError and _dg_route(run.error) == _DG_ROUTE
    assert run.after.marks == {PRIMARY: (1, 1), AUXILIARY: (1, 0)}
    assert run.after.legs == [_DG_ORIGIN_LEG, ("pyautogui.dragTo", YES, PRIMARY)]
    assert run.after.ledger == [(_DG_ORIGIN, authority.PRIMARY, authority.APPLIED, None),
                                (_DG_DRAG, authority.PRIMARY, authority.APPLIED, None)]
    assert run.after.latched is False
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (YES, YES)
    assert run.after.evidence.unresolved_effects is True
    assert run.entry["outcome"] == "unknown" and run.entry["input"] is None
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, True)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["applied_prefix"]) == ("unknown_completion", [1, 2])
    assert receipt["uncertainty"] == {"cause": "operation_reported_unknown", "effects": []}
    assert receipt["retry_safe"] is False and receipt["requested_mutation_applied"] is None


def _dg_displace_after_origin(w: SimpleNamespace) -> None:
    """The host re-attaches once the pointer reached the origin."""
    def reattached() -> None:
        w.generation += 1
        w.after_origin = None

    w.after_origin = reattached


#: second admission refused -> (grant request, how, refusal code)
_DG_SECOND_REFUSALS = {
    "hover_grant_lists_no_button": ({"action": {"type": "hover", "coords": list(_DG_FROM)}}, None,
                                    authority.AUTHORITY_EFFECT_UNLISTED),
    "displaced_after_the_origin": (None, _dg_displace_after_origin, authority.AUTHORITY_DISPLACED),
}


@pytest.mark.parametrize("case", sorted(_DG_SECOND_REFUSALS))
def test_drag_second_admission_refused_after_the_origin_keeps_its_own_premature_mark(drag_route, case):
    """NOT repaired here: the origin warp is admitted and entered, then the
    drag's own admission refuses before ``dragTo`` - a grant that lists no
    button, or a re-attach once the pointer reached the origin. The origin's
    AUXILIARY leg, mark and applied row stand; the drag-action ``mark()``
    still precedes its admission, so the slice keeps one PRIMARY mark with
    no PRIMARY leg - the separate residual, pinned as it is."""
    w = drag_route
    request, prepare, code = _DG_SECOND_REFUSALS[case]
    if prepare is not None:
        prepare(w)
    with _dg_grant(w, request) as context:
        with _hv_request() as scope:
            run = _dg_drag(w)
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.drags, w.pointer) == ([_DG_FROM], [], _DG_FROM)
    assert run.admissions == [(authority.POINTER_MOTION, _DG_ORIGIN, _HV_ADMITTED),
                              (authority.POINTER_BUTTON, _DG_DRAG, code)]
    assert isinstance(run.error, AuthorityRefusedError) and run.error.code == code
    assert run.ingress is not None and run.ingress.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)}
    assert run.after.marks == {PRIMARY: (1, 0), AUXILIARY: (1, 0)}
    assert run.after.legs == [_DG_ORIGIN_LEG]
    assert run.after.ledger == [(_DG_ORIGIN, authority.PRIMARY, authority.APPLIED, None)]
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (YES, YES)
    assert run.entry["outcome"] == "unknown" and run.entry["refusal"]["code"] == code and run.entry["input"] is None
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["applied_prefix"]) == ("unknown_completion", [1])
    assert receipt["uncertainty"] == {"cause": "operation_reported_unknown", "effects": []}
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, True)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False


#: ambient owner, grant -> (origin row role, drag leg owner, drag row role)
_DG_OWNERSHIP = {
    "primary_owner_drag_grant": (PRIMARY, None, authority.PRIMARY, PRIMARY, authority.PRIMARY),
    "auxiliary_owner_drag_grant": (AUXILIARY, None, authority.PRIMARY, AUXILIARY, authority.PRIMARY),
    "primary_owner_type_grant": (PRIMARY, _DG_TYPE, authority.PREPARATION, PRIMARY, authority.PREPARATION),
    "auxiliary_owner_type_grant": (AUXILIARY, _DG_TYPE, authority.PREPARATION, AUXILIARY, authority.PREPARATION),
}


@pytest.mark.parametrize("case", sorted(_DG_OWNERSHIP))
def test_drag_admitted_keeps_explicit_auxiliary_preparation_and_the_grants_effect_role(drag_route, case):
    """The origin warp is AUXILIARY by its call site under either ambient
    owner; the drag itself follows the caller. The grant - never the
    dispatch ownership - selects each effect's role: pointer motion and the
    button are the drag grant's primary effects (an AUXILIARY-owned warp
    still settles a primary-role row) and the type grant's preparation."""
    w = drag_route
    owner, grant, origin_role, drag_owner, drag_role = _DG_OWNERSHIP[case]
    with _dg_grant(w, grant[1], grant[0]) if grant else _dg_grant(w) as context:
        with _hv_request() as scope:
            run = _dg_drag(w, owner=owner)
        published = _hv_publish(w, run, context, scope)
    assert run.ok and (run.moves, run.drags) == ([_DG_FROM], [_DG_DRAGGED])
    origin = run.ingress
    assert origin is not None
    assert origin.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)} and origin.legs == [_DG_ORIGIN_LEG]
    assert origin.ledger == [(_DG_ORIGIN, origin_role, authority.APPLIED, None)]
    assert run.after.legs == [_DG_ORIGIN_LEG, ("pyautogui.dragTo", YES, drag_owner)]
    assert run.after.marks == ({PRIMARY: (1, 0), AUXILIARY: (1, 0)} if drag_owner == PRIMARY
                               else {PRIMARY: (0, 0), AUXILIARY: (2, 0)})
    assert run.after.ledger == [(_DG_ORIGIN, origin_role, authority.APPLIED, None),
                                (_DG_DRAG, drag_role, authority.APPLIED, None)]
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        drag_owner == PRIMARY, True)


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_drag_admitted_records_its_origin_mark_after_its_admitted_leg(drag_route, owner):
    """Representation only - the authorized source shape, not a
    consumer-visible fact: at the origin warp the scope holds the admitted
    AUXILIARY leg first and its AUXILIARY mark after it (``_dispatch_leg`` ->
    mark -> moveTo), one of each, under either ambient owner."""
    w = drag_route
    with _dg_grant(w):
        with _hv_request():
            run = _dg_drag(w, owner=owner)
    assert run.ok and run.moves == [_DG_FROM]
    origin = run.ingress
    assert origin is not None and origin.order == ["leg", "mark"]
    assert origin.legs == [_DG_ORIGIN_LEG] and origin.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)}


class _DgResizable:
    """An attached UIA window whose TransformPattern answers ``Resize``."""

    def __init__(self, w: SimpleNamespace) -> None:
        self._w = w

    def GetTransformPattern(self) -> Any:
        return SimpleNamespace(CanResize=True, Resize=lambda width, height: self._w.resized.append((width, height)))


def _dg_run(w: SimpleNamespace, action: Dict[str, Any]) -> str:
    """Another act of the same operation, run by the executor; its verdict."""
    w.raised = []
    w.executor._run_one(validate_script({"actions": [action]})[0], 0)
    return json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])["outcome"]


def _dg_earlier_resize(w: SimpleNamespace) -> None:
    """An earlier admitted ``resize`` of the same operation."""
    w.backend._window = _DgResizable(w)
    assert _dg_run(w, {"type": "resize", "width": 1280, "height": 800}) == "applied"
    assert w.resized == [(1280, 800)]


def _dg_earlier_hover(fault: Optional[str]) -> Any:
    """An earlier admitted ``hover`` of the same drag operation (and, with
    ``fault``, failed after entry); the host then re-attaches during the
    drag's coordinate preflight."""
    def earlier(w: SimpleNamespace) -> None:
        w.fault = fault
        outcome = _dg_run(w, _hv_action())
        w.fault = None
        assert w.moves == [_HV_POINT] and outcome == ("unknown" if fault else "applied")
        _hv_reattach_during_preflight(w)

    return earlier


def _dg_earlier_drag(w: SimpleNamespace) -> None:
    """An earlier admitted drag of the same operation, origin warp and drag;
    the host then re-attaches during the next drag's coordinate preflight."""
    assert _dg_run(w, dict(_DG_ACTION)) == "applied" and w.drags == [_DG_DRAGGED]
    _hv_reattach_during_preflight(w)


_DG_RESIZE = {"action": {"type": "resize", "width": 1280, "height": 800}}
_DG_UNMEASURED = ["requested_mutation_effect_unmeasured"]
_DG_REVALIDATE = ["revalidate_target_after_auxiliary_activity"]

#: earlier activity -> (grant, how, refusal code, its effect outcomes, latched, request auxiliary YES,
#:                      retry blockers, applied prefix)
_DG_EARLIER = {
    "auxiliary_applied": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_applied, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, True, _DG_REVALIDATE, [1]),
    "auxiliary_uncertain": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_uncertain, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.MAY_HAVE_APPLIED], True, True, _DG_REVALIDATE, [1]),
    "primary_key_applied": (
        _HV_PRESS_KEY, _hv_earlier_primary_key, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, False, _DG_UNMEASURED, [1]),
    "primary_hover_applied": (
        None, _dg_earlier_hover(None), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, False, _DG_UNMEASURED, [1]),
    "primary_hover_uncertain": (
        None, _dg_earlier_hover("moved_reply_lost"), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, False, _DG_UNMEASURED, [1]),
    "primary_resize_admitted": (
        _DG_RESIZE, _dg_earlier_resize, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.MAY_HAVE_APPLIED], False, False, _DG_UNMEASURED, [1]),
    "earlier_drag_applied": (
        None, _dg_earlier_drag, authority.AUTHORITY_DISPLACED,
        [authority.APPLIED, authority.APPLIED], False, True, _DG_UNMEASURED, [1, 2]),
}


@pytest.mark.parametrize("earlier", sorted(_DG_EARLIER))
def test_drag_origin_refusal_after_earlier_activity_keeps_that_activity(drag_route, earlier):
    """A drag whose origin warp is refused after the operation already
    acted is a clean miss for its own slice only: it adds no auxiliary
    activity to the request. What came before - an auxiliary activation,
    applied or unresolved, an applied key press, an earlier hover that
    returned or lost its reply, an admitted resize, an earlier full drag -
    keeps its marks, legs, rows, latch, prefix and retry blockers, and the
    request stays partial or uncertain, never clean or retry-safe."""
    w = drag_route
    grant, prepare, code, outcomes, latched, auxiliary, blockers, prefix = _DG_EARLIER[earlier]
    with _dg_grant(w, grant) as context:
        with _hv_request() as scope:
            prepare(w)
            before, moved, dragged = _hv_state(0), len(w.moves), len(w.drags)
            run = _dg_drag(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    # This drag: never entered, never dispatched - a clean miss of its own.
    assert (len(w.moves), len(w.drags)) == (moved, dragged) and (run.moves, run.drags, run.ingress) == ([], [], None)
    assert run.admissions == [(authority.POINTER_MOTION, _DG_ORIGIN, code)]
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert isinstance(run.error, AuthorityRefusedError) and run.entry["outcome"] == "not_applied"
    assert run.entry["input"] is None
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert [row[2] for row in whole.ledger] == outcomes and whole.latched is latched
    assert whole.evidence.dispatched is YES and (whole.evidence.auxiliary is YES) is auxiliary
    assert retry_safety(whole.evidence) == (False, blockers)
    execution = published["execution"]
    assert execution["auxiliary"]["dispatched"] is auxiliary
    assert (execution["retry_safe"], execution["retry_blocked_by"]) == (False, blockers)
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["retry_safe"] is False and receipt["applied_prefix"] == prefix


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_drag_origin_refused_by_the_operations_latch_adds_no_dispatch(drag_route, owner):
    """Under the shipped drag grant, an operation already latched by an
    unresolved activation refuses the origin warp. That refusal invoked
    nothing: no new mark and no new leg - the restriction, the earlier
    activity and its uncertainty stay exactly as they were, the raised
    restriction keeps its own ``unknown``, and the request reads auxiliary
    activity only where the earlier activation really was auxiliary."""
    w = drag_route
    with _dg_grant(w) as context:
        with _hv_request() as scope:
            with pytest.raises(RuntimeError):
                _hv_activation(owner, fault="activation reply lost")
            before = _hv_state(0)
            assert before.latched
            run = _dg_drag(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert (w.moves, w.drags, run.ingress) == ([], [], None)
    assert run.admissions == [(authority.POINTER_MOTION, _DG_ORIGIN, _HV_RESTRICTED)]
    assert isinstance(run.error, InputError) and run.error.outcome == "unknown"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert run.entry["outcome"] == "unknown"
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert execution["retry_safe"] is False
    receipt = published["authorization"]
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False


def test_drag_origin_displaced_through_a_session_act(tmp_path, monkeypatch):
    """The whole shipped route: ``act`` admits the drag against the
    session's attachment epoch, the session's own coordinate preflight
    succeeds while the host re-attaches inside its HWND probe, and the sink
    refuses the origin warp ``authority_displaced``. The executor carries
    the typed refusal to the session, whose response, published execution
    facts, receipt, journal and agent surface all read a refusal that
    touched nothing; the next ``act`` is admitted afresh against the new
    epoch and drags."""
    w = _dg_world(tmp_path, monkeypatch)
    backend = _HvBackend()
    backend._window = SimpleNamespace(NativeWindowHandle=99)
    _hv_keep(w, backend, "drag")
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    state = {"reattach": True}

    def reattach() -> None:
        if state["reattach"]:
            session._attachment_epoch = int(getattr(session, "_attachment_epoch", 0)) + 1
            state["reattach"] = False

    _hv_topology(session, monkeypatch, reattach)
    envelopes: list[Any] = []

    def session_envelope(exc: AuthorityRefusedError, *, dispatched: Any) -> Dict[str, Any]:
        envelopes.append((exc.code, dispatched))
        return sink_refusal_envelope(exc, dispatched=dispatched)

    monkeypatch.setattr("src.session.sink_refusal_envelope", session_envelope)
    request = {"command": "act", "mode": "best_effort", "observe": False, "action": dict(_DG_ACTION)}
    try:
        response = session.process(dict(request))
        refused = (list(w.moves), list(w.drags), list(w.admissions), list(w.raised))
        fresh = session.process(dict(request))
    finally:
        session.close()
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal if r.get("type") == "dispatch_finished"]
    moves, drags, admissions, raised = refused
    assert (moves, drags) == ([], [])
    assert admissions == [[authority.POINTER_MOTION, _DG_ORIGIN, authority.AUTHORITY_DISPLACED]]
    assert raised and isinstance(raised[-1], AuthorityRefusedError)
    assert _dg_route(raised[-1])[-1] == "InputMixin.drag"
    # Executor-handled: the typed refusal reached the session as the
    # executor's verdict, so the session's own sink-refusal envelope never ran.
    assert envelopes == []
    receipt, execution = response["authorization"], response["execution"]
    assert response["outcome"] == "not_applied" and certainty[0] == "not_applied"
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert execution["unresolved_effects"] is False
    assert execution["retry_safe"] is True and execution.get("retry_blocked_by") is None
    assert _never_dispatched(response) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(response))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    # The next act is a new admission at the new epoch: it drags.
    assert (w.moves, w.drags, w.pointer) == ([_DG_FROM], [_DG_DRAGGED], _DG_TO)
    assert [row[2] for row in w.admissions] == [authority.AUTHORITY_DISPLACED, _HV_ADMITTED, _HV_ADMITTED]
    assert (fresh["outcome"], certainty[1:]) == ("applied", ["applied"])


# -- click_at: the requested click is dispatched only once admitted --------
#
# ``click_at`` admits its requested click through the legacy
# ``_helpers._dispatch_leg(YES, "pyautogui.click", detail="click_at")``
# (effect kind ``pointer.button``, acknowledged on dispatch), which records
# the YES leg and settles the effect row ``applied`` before it returns. The
# bare ambient mark that says the click was invoked belongs after that
# admission, before ``clicked = True`` and ``pyautogui.click``: a refused
# admission never reached the OS input boundary, so the requested-click slice
# leaves nothing in the request scope. The optional ``move_delay`` warp before
# it is separate AUXILIARY preparation - real pointer input once it runs -
# pinned here as shipped (its own mark still precedes its admission), not
# repaired. The seams are the hover ones: the executor over a real
# ``WinBackend``, a ``pyautogui`` whose ``moveTo`` and ``click`` record each
# call and read the request scope at their own ingress, the session's
# coordinate validator, the admission observer - and, for a deadline, the
# authority clock.

_CK_POINT = _HV_POINT
_CK_ACTION = {"type": "click", "coords": list(_CK_POINT)}
_CK_GRANT = {"action": dict(_CK_ACTION)}
_CK_WARP = {**_CK_ACTION, "move_delay": 0.2}
_CK_ROW = "pyautogui.click:click_at"
_CK_WARP_ROW = "pyautogui.moveTo:click_at pointer preparation"
_CK_LEG = ("pyautogui.click", YES, PRIMARY)
_CK_WARP_LEG = (_HV_METHOD, YES, AUXILIARY)
_CK_LEFT = (_CK_POINT[0], _CK_POINT[1], "left", 1, 0.0)
_CK_HOVER = {"action": {"type": "hover", "coords": list(_CK_POINT)}}
_CK_TYPE = ("type", {"query": {"name": "OK"}, "text": "hello"})
_CK_ROUTE = ["Executor._run_one", "Executor._act_click", "Executor._dispatch_coordinate_with_capture",
             "InputMixin.click_at"]
_CK_LATE = authority.DEFAULT_DEADLINE + 1.0  # authority clock offset: the act deadline has passed


def _ck_pyautogui(w: SimpleNamespace) -> types.ModuleType:
    """The OS input boundary for a click. ``moveTo`` (the optional warp) and
    ``click`` record each call and read the request scope at their own
    ingress; the warp may lose its reply after the pointer moved, the click
    may fail once entered, and ``w.during_warp`` runs while the pointer
    warps."""
    module = types.ModuleType("pyautogui")

    def move_to(**kwargs: Any) -> None:
        w.moves.append((kwargs["x"], kwargs["y"]))
        w.durations.append(kwargs["duration"])
        if w.ingress is None:
            w.ingress = _hv_state(w.since, ordered=True)
        w.pointer = (kwargs["x"], kwargs["y"])
        if w.during_warp is not None:
            w.during_warp()
        if w.fault == "warp_reply_lost":
            raise RuntimeError("the pointer moved and the moveTo reply was lost")

    def click(**kwargs: Any) -> None:
        w.clicks.append((kwargs["x"], kwargs["y"], kwargs["button"], kwargs["clicks"], kwargs["interval"]))
        if w.click_ingress is None:
            w.click_ingress = _hv_state(w.since, ordered=True)
        w.pointer = (kwargs["x"], kwargs["y"])
        if w.fault == "click_failed_after_entry":
            raise RuntimeError("click failed after the button went down")

    setattr(module, "moveTo", move_to)
    setattr(module, "click", click)
    return module


def _ck_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The hover seams with a ``pyautogui`` that also clicks, and an
    authority clock offset by ``w.clock`` seconds."""
    w = _hv_world(tmp_path, monkeypatch)
    w.clicks, w.durations, w.click_ingress, w.during_warp, w.clock = [], [], None, None, 0.0
    w.monkeypatch = monkeypatch
    monkeypatch.setitem(sys.modules, "pyautogui", _ck_pyautogui(w))
    now = authority.time.time
    monkeypatch.setattr(authority, "time", SimpleNamespace(time=lambda: now() + w.clock))
    return w


@pytest.fixture
def click_route(tmp_path, monkeypatch):
    """A ``click`` route: the executor over a real WinBackend whose
    coordinate preflight runs through the session's validator."""
    w = _ck_world(tmp_path, monkeypatch)
    w.backend = _HvBackend()
    w.backend.set_coordinate_authority_validator(_hv_validator(w))
    _hv_keep(w, w.backend, "click_at")
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _ck_click(w: SimpleNamespace, *, owner: Any = None, action: Optional[Dict[str, Any]] = None) -> SimpleNamespace:
    """One click action, validated and run by the executor as the session
    hands it over, inside the current request scope: its verdict (the trace
    entry), what ``click_at`` raised, the admissions and OS calls it caused,
    the scope at each primitive's ingress, and the scope's slice after it."""
    step = validate_script({"actions": [dict(action or _CK_ACTION)]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.ingress, w.click_ingress, w.raised = len(scope), None, None, []
    asked, moved, clicked, checked = len(w.admissions), len(w.moves), len(w.clicks), len(w.coordinate_checks)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(step, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[0] if w.raised else None,
                           admissions=[tuple(row) for row in w.admissions[asked:]], moves=w.moves[moved:],
                           clicks=w.clicks[clicked:], coordinate_checks=w.coordinate_checks[checked:],
                           ingress=w.ingress, click_ingress=w.click_ingress, after=_hv_state(w.since))


def _ck_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {Executor._run_one.__code__: "Executor._run_one",
             Executor._act_click.__code__: "Executor._act_click",
             Executor._dispatch_coordinate_with_capture.__code__: "Executor._dispatch_coordinate_with_capture",
             InputMixin.click_at.__code__: "InputMixin.click_at"}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


def _ck_grant(w: SimpleNamespace, request: Optional[Dict[str, Any]] = None, operation: str = "act", **kw: Any) -> Any:
    """The shipped best-effort act click grant, unless another request is named."""
    return _hv_grant(w, operation, request if request is not None else dict(_CK_GRANT), **kw)


@contextlib.contextmanager
def _ck_altered_grant(w: SimpleNamespace, **changes: Any) -> Any:
    """The act click grant with ``changes`` applied, installed although
    admission never issues it (an exact mode, an ordered sequence)."""
    ledger = authority.GrantLedger("test-session")
    base = best_effort_grant("act", dict(_CK_GRANT), context=admission_context(issuer_instance_id=ledger.instance_id))
    with _hv_installed(dataclasses.replace(base, **changes), ledger, w) as context:
        yield context


def _ck_while_preflighting(w: SimpleNamespace, change: Any) -> None:
    """``change`` happens once, while the next coordinate preflight runs -
    and the preflight itself succeeds."""
    def once() -> None:
        change()
        w.preflighting = None

    w.preflighting = once


def _ck_while_warping(w: SimpleNamespace, change: Any) -> None:
    """``change`` happens once, while the optional pointer warp runs."""
    def once() -> None:
        change()
        w.during_warp = None

    w.during_warp = once


def _ck_operation_retired(w: SimpleNamespace) -> None:
    context = authority.current_context()
    assert context is not None
    context.ledger.retire(context.grant.grant_id)


def _ck_assert_never_dispatched(w: SimpleNamespace, run: SimpleNamespace, evidence: Any,
                                published: Dict[str, Any], code: str) -> None:
    """A refused click admission after a successful coordinate preflight:
    nothing reached the OS boundary, the request scope holds nothing of the
    click, no input receipt claims success, and every consumer - executor,
    published execution, envelope, journal, agent projection - reads the
    clean refusal it is."""
    assert (run.moves, run.clicks, run.ingress, run.click_ingress) == ([], [], None, None)
    assert w.pointer == _HV_START
    assert run.coordinate_checks == [("click_at", [{"x": _CK_POINT[0], "y": _CK_POINT[1]}])]
    assert run.admissions == [(authority.POINTER_BUTTON, _CK_ROW, code)]
    error = run.error
    assert isinstance(error, AuthorityRefusedError) and error.code == code and _ck_route(error) == _CK_ROUTE
    assert error.outcome == "not_applied"
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_HV_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary, evidence.dispatched) == (NO, NO, NO)
    assert evidence.unresolved_effects is False and retry_safety(evidence) == (True, [])
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    assert run.entry["refusal"]["code"] == code and run.entry["input"] is None
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "after_dispatch" not in envelope["refusal"] and "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"]) == ("not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by")) == (True, None)
    assert execution["unresolved_effects"] is False
    assert _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)


def _ck_assert_clean_receipt(published: Dict[str, Any]) -> None:
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["applied_prefix"], receipt["uncertainty"]) == ("not_applied", [], None)
    assert receipt["effects"] == [] and receipt["retry_safe"] is True
    assert receipt["requested_mutation_applied"] is False


#: refusal -> (grant context, what happens while the coordinate preflight runs, the code the click guard answers)
#: Reachability: the deadline passing during the preflight is the shipped act route; a retired operation, a
#: drifted environment, a missing grant, the hover grant (no button), an exact or ordered click grant are
#: constructed contexts reaching the same guard.
_CK_REFUSALS = {
    "deadline_passed": (_ck_grant, lambda w: _ck_while_preflighting(w, lambda: setattr(w, "clock", _CK_LATE)),
                        authority.AUTHORITY_EXPIRED),
    "operation_retired": (_ck_grant, lambda w: _ck_while_preflighting(w, lambda: _ck_operation_retired(w)),
                          authority.AUTHORITY_CONSUMED),
    "environment_drifted": (
        _ck_grant, lambda w: _ck_while_preflighting(w, lambda: w.monkeypatch.setenv("DISPLAY", "vtcu-drifted:9")),
        authority.ENVIRONMENT_UNQUALIFIED),
    "no_operation_grant": (lambda w: _hv_grant(w, None), None, authority.AUTHORITY_MISSING),
    "hover_grant": (lambda w: _ck_grant(w, _CK_HOVER), None, authority.AUTHORITY_EFFECT_UNLISTED),
    "forged_exact_grant": (lambda w: _ck_altered_grant(w, mode=authority.OperationMode.EXACT), None,
                           authority.ROUTE_UNQUALIFIED),
    "ordered_grant": (lambda w: _ck_altered_grant(w, sequence_policy=authority.SEQUENCE_ORDERED), None,
                      authority.AUTHORITY_SEQUENCE_VIOLATION),
}


@pytest.mark.parametrize("refusal", sorted(_CK_REFUSALS))
def test_click_refused_by_its_guard_is_never_dispatched(click_route, refusal):
    """The coordinate preflight admits the point, then the click guard
    refuses ``pointer.button`` before click() is entered (``move_delay`` 0,
    so nothing else runs): the act deadline passed while the preflight ran,
    the operation was retired, the environment drifted, there is no grant,
    the grant lists no button, or it is exact or ordered. The click was
    never invoked, so the request scope holds no mark and no leg for it and
    every consumer reads the clean refusal it is - ``not_applied``, never
    dispatched, retry-safe evidence. Clean is not a licence to replay: the
    envelope demands fresh admission and the spent grant refuses re-entry."""
    w = click_route
    grant, meanwhile, code = _CK_REFUSALS[refusal]
    if meanwhile is not None:
        meanwhile(w)
    with grant(w) as context:
        with _hv_request() as scope:
            run = _ck_click(w)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    _ck_assert_never_dispatched(w, run, evidence, published, code)
    if context is not None:
        _ck_assert_clean_receipt(published)
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


@pytest.mark.parametrize("moved", sorted(_HV_DISPLACEMENTS))
def test_click_displaced_during_a_successful_coordinate_preflight_is_never_dispatched(click_route, moved):
    """The act click grant was admitted for attachment (or provider)
    generation 1; while the coordinate preflight runs - and succeeds - the
    host re-attaches (or the provider is replaced, a constructed provider
    binding). The guard refuses and click() is never entered. That does not
    revive the grant: a second click under it is refused again, once closed
    it refuses re-entry, and only a fresh admission bound to the generation
    as it now is reaches the pointer."""
    w = click_route
    code, stale = _HV_DISPLACEMENTS[moved]
    _hv_reattach_during_preflight(w, stale=stale)
    with _ck_grant(w, generation=1, provider_generation=1 if stale else None) as context:
        with _hv_request() as scope:
            run = _ck_click(w)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
        assert (w.provider_generation if stale else w.generation) == 2
        with _hv_request():
            again = _ck_click(w)
    _ck_assert_never_dispatched(w, run, evidence, published, code)
    _ck_assert_clean_receipt(published)
    # The displaced grant stays displaced: dispatch truth confers no authority.
    assert (again.clicks, again.admissions) == ([], [(authority.POINTER_BUTTON, _CK_ROW, code)])
    assert (again.after.marks, again.after.legs, again.after.ledger) == (_HV_NOTHING, [], [])
    with pytest.raises(AuthorityRefusedError) as spent:
        with authority.executing(context):
            pass
    assert spent.value.code == authority.AUTHORITY_CONSUMED
    with _ck_grant(w, generation=1 if stale else 2, provider_generation=2 if stale else None):
        with _hv_request():
            fresh = _ck_click(w)
    assert fresh.clicks == [_CK_LEFT] and w.pointer == _CK_POINT and fresh.entry["outcome"] == "applied"


def test_click_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(click_route):
    """The click grant's effect budget was spent by earlier clicks of the
    same operation, each through the shared guarded leg. The guard refuses
    this click before click() is entered: its slice adds no mark, leg or
    effect row, while every earlier leg and applied row stays and still
    decides the request."""
    w = click_route
    with _ck_grant(w) as context:
        with _hv_request() as scope:
            for _ in range(context.grant.max_effects):
                with win_helpers._guarded_leg("pyautogui.click", detail="earlier click"):
                    pass
            before = _hv_state(0)
            run = _ck_click(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert len(before.ledger) == context.grant.max_effects
    assert (run.clicks, run.click_ingress) == ([], None)
    assert run.admissions == [(authority.POINTER_BUTTON, _CK_ROW, authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED)]
    assert isinstance(run.error, AuthorityRefusedError) and run.error.outcome == "not_applied"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.entry["outcome"] == "not_applied" and run.entry["input"] is None
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert {row[2] for row in whole.ledger} == {authority.APPLIED}
    assert whole.evidence.primary is YES
    assert retry_safety(whole.evidence) == (False, ["requested_mutation_effect_unmeasured"])
    assert _never_dispatched(published) is False and published["execution"]["retry_safe"] is False
    receipt = published["authorization"]
    assert receipt["uncertainty"] == {"cause": "refused_after_effect",
                                      "effects": list(range(1, context.grant.max_effects + 1))}
    assert receipt["retry_safe"] is False


@pytest.mark.parametrize("refusal", ["deadline_passed", "hover_grant"])
def test_click_refused_under_an_auxiliary_owner_leaves_no_auxiliary_activity(click_route, refusal):
    """A constructed AUXILIARY caller: a refused click invoked nothing, so
    the auxiliary owner has no activity to answer for - no auxiliary mark,
    no PRIMARY one either, and no revalidation demanded over a desktop the
    click never touched."""
    w = click_route
    grant, meanwhile, code = _CK_REFUSALS[refusal]
    if meanwhile is not None:
        meanwhile(w)
    with grant(w) as context:
        with _hv_request() as scope:
            run = _ck_click(w, owner=AUXILIARY)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    _ck_assert_never_dispatched(w, run, evidence, published, code)
    assert "revalidate_target_after_auxiliary_activity" not in retry_safety(evidence)[1]


def _ck_earlier_click(fault: Optional[str]) -> Any:
    """An earlier click of the same operation, admitted and entered (and,
    with ``fault``, failed after entry); the host then re-attaches during
    the next click's coordinate preflight."""
    def earlier(w: SimpleNamespace) -> None:
        w.fault = fault
        run = _ck_click(w)
        w.fault = None
        assert run.clicks == [_CK_LEFT] and run.entry["outcome"] == ("unknown" if fault else "applied")
        _hv_reattach_during_preflight(w)

    return earlier


def _ck_earlier_warp_unresolved(w: SimpleNamespace) -> None:
    """An earlier click of the same operation whose ``move_delay`` warp ran
    and whose own admission was then refused - the host re-attached while
    the pointer warped. The warp's AUXILIARY leg and row stand, and the
    shipped catch left the pointer position unresolved: a recorded
    unresolved effect, not an unknown mark."""
    _ck_while_warping(w, lambda: setattr(w, "generation", w.generation + 1))
    run = _ck_click(w, action=_CK_WARP)
    assert (run.moves, run.clicks) == ([_CK_POINT], []) and run.after.evidence.unresolved_effects is True


#: earlier activity -> (grant request, how, refusal code, its effect outcomes, latched, request auxiliary YES,
#:                      retry blockers, applied prefix)
_CK_EARLIER = {
    "auxiliary_applied": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_applied, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, True, _DG_REVALIDATE, [1]),
    "auxiliary_uncertain": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_uncertain, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.MAY_HAVE_APPLIED], True, True, _DG_REVALIDATE, [1]),
    "primary_key_applied": (
        _HV_PRESS_KEY, _hv_earlier_primary_key, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, False, _DG_UNMEASURED, [1]),
    "primary_click_applied": (
        None, _ck_earlier_click(None), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, False, _DG_UNMEASURED, [1]),
    "primary_click_uncertain": (
        None, _ck_earlier_click("click_failed_after_entry"), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, False, _DG_UNMEASURED + ["unresolved_effects"], [1]),
    "earlier_warp_unresolved": (
        None, _ck_earlier_warp_unresolved, authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, True, ["unresolved_effects"], [1]),
}


@pytest.mark.parametrize("earlier", sorted(_CK_EARLIER))
def test_click_refusal_after_earlier_activity_keeps_that_activity(click_route, earlier):
    """A click refused after the operation already acted is a clean miss
    for its own slice only. What came before - an auxiliary activation,
    applied or unresolved, an applied key press, an earlier click that
    returned or failed after entry, an earlier warp whose click was refused
    and whose pointer position stayed unresolved - keeps its marks, legs,
    rows, latch, unresolved records, prefix and retry blockers: the request
    stays partial or uncertain, never clean and never retry-safe."""
    w = click_route
    grant, prepare, code, outcomes, latched, auxiliary, blockers, prefix = _CK_EARLIER[earlier]
    with _ck_grant(w, grant) as context:
        with _hv_request() as scope:
            prepare(w)
            before, clicked = _hv_state(0), len(w.clicks)
            run = _ck_click(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    # This click: never entered, never dispatched - a clean miss of its own.
    assert len(w.clicks) == clicked and (run.clicks, run.click_ingress) == ([], None)
    assert run.admissions == [(authority.POINTER_BUTTON, _CK_ROW, code)]
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert isinstance(run.error, AuthorityRefusedError) and run.entry["outcome"] == "not_applied"
    assert run.entry["input"] is None
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert [row[2] for row in whole.ledger] == outcomes and whole.latched is latched
    assert whole.evidence.dispatched is YES and (whole.evidence.auxiliary is YES) is auxiliary
    assert retry_safety(whole.evidence) == (False, blockers)
    execution = published["execution"]
    assert execution["auxiliary"]["dispatched"] is auxiliary
    assert (execution["retry_safe"], execution["retry_blocked_by"]) == (False, blockers)
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["retry_safe"] is False and receipt["applied_prefix"] == prefix


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_click_refused_by_the_operations_latch_adds_no_dispatch(click_route, owner):
    """Under the act click grant, an operation already latched by an
    unresolved activation refuses the click before click() is entered. That
    refusal invoked nothing: no new mark and no new leg - the restriction,
    the earlier activity and its uncertainty stay exactly as they were, the
    raised restriction keeps its own ``unknown``, and the request reads
    PRIMARY or auxiliary activity only where the activation really was."""
    w = click_route
    with _ck_grant(w) as context:
        with _hv_request() as scope:
            with pytest.raises(RuntimeError):
                _hv_activation(owner, fault="activation reply lost")
            before = _hv_state(0)
            assert before.latched
            run = _ck_click(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert (w.clicks, run.click_ingress) == ([], None)
    assert run.admissions == [(authority.POINTER_BUTTON, _CK_ROW, _HV_RESTRICTED)]
    assert isinstance(run.error, InputError) and run.error.outcome == "unknown"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert run.entry["outcome"] == "unknown"
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert execution["retry_safe"] is False
    receipt = published["authorization"]
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False


#: refusal after the warp -> (grant request, what happens while the pointer warps, refusal code, warp row role)
#: The hover grant lists motion but no button (constructed); a re-attach or the deadline passing during a real
#: ``move_delay`` warp reaches the same guard on the act click route.
_CK_WARP_REFUSALS = {
    "hover_grant_lists_no_button": (_CK_HOVER, None, authority.AUTHORITY_EFFECT_UNLISTED, authority.PRIMARY),
    "host_reattached_during_the_warp": (
        None, lambda w: _ck_while_warping(w, lambda: setattr(w, "generation", w.generation + 1)),
        authority.AUTHORITY_DISPLACED, authority.PREPARATION),
    "deadline_passed_during_the_warp": (
        None, lambda w: _ck_while_warping(w, lambda: setattr(w, "clock", _CK_LATE)),
        authority.AUTHORITY_EXPIRED, authority.PREPARATION),
}


@pytest.mark.parametrize("case", sorted(_CK_WARP_REFUSALS))
def test_click_refused_after_its_pointer_preparation_keeps_the_warp(click_route, case):
    """With ``move_delay`` the warp is admitted and entered - real AUXILIARY
    pointer input - then the requested click's own admission refuses. The
    requested click adds nothing: no PRIMARY mark, no click leg or row, and
    the executor reads the click itself as ``not_applied``. The request is
    NOT clean, and nothing here says it is: the warp's AUXILIARY mark, leg
    and applied row stand, the shipped catch records the pointer position
    unresolved, and the published request stays ``unknown``, terminal and
    never retry-safe."""
    w = click_route
    request, meanwhile, code, role = _CK_WARP_REFUSALS[case]
    if meanwhile is not None:
        meanwhile(w)
    with _ck_grant(w, request) as context:
        with _hv_request() as scope:
            run = _ck_click(w, action=_CK_WARP)
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, w.durations, run.clicks, w.pointer) == ([_CK_POINT], [0.2], [], _CK_POINT)
    assert run.admissions == [(authority.POINTER_MOTION, _CK_WARP_ROW, _HV_ADMITTED),
                              (authority.POINTER_BUTTON, _CK_ROW, code)]
    error = run.error
    assert isinstance(error, AuthorityRefusedError) and error.code == code and error.outcome == "not_applied"
    assert _ck_route(error) == _CK_ROUTE
    warp = run.ingress
    assert warp is not None and warp.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)}
    assert warp.legs == [_CK_WARP_LEG] and warp.ledger == [(_CK_WARP_ROW, role, authority.APPLIED, None)]
    # The requested click: nothing of it. The warp: all of it.
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (
        warp.marks, warp.legs, warp.ledger, False)
    evidence = run.after.evidence
    assert (evidence.primary, evidence.auxiliary, evidence.unresolved_effects) == (NO, YES, True)
    assert retry_safety(evidence) == (False, ["unresolved_effects"])
    assert run.entry["outcome"] == "not_applied" and run.entry["refusal"]["code"] == code
    assert run.entry["input"] is None
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, True)
    assert execution["unresolved_effects"] is True and execution["retry_safe"] is False
    assert _never_dispatched(published) is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    receipt = published["authorization"]
    assert receipt["applied_prefix"] == [1] and receipt["uncertainty"] == {"cause": "refused_after_effect",
                                                                          "effects": [1]}
    assert receipt["retry_safe"] is False and receipt["requested_mutation_applied"] is None
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


def _ck_session(w: SimpleNamespace, tmp_path: Any, monkeypatch: Any, meanwhile: Any) -> DesktopSession:
    """A session over a real WinBackend attached to HWND 99, its own
    coordinate preflight over the native reads ``_hv_topology`` stands in
    for; ``meanwhile(session)`` happens once, inside the first HWND probe."""
    backend = _HvBackend()
    backend._window = SimpleNamespace(NativeWindowHandle=99)
    _hv_keep(w, backend, "click_at")
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    pending = [meanwhile]

    def probe() -> None:
        while pending:
            pending.pop()(session)

    _hv_topology(session, monkeypatch, probe)
    return session


def _ck_reattached(session: DesktopSession) -> None:
    session._attachment_epoch = int(getattr(session, "_attachment_epoch", 0)) + 1


#: what happens inside the session's HWND probe -> the code the click guard answers.
#: The deadline passing there is the shipped act route; the re-attach is staged inside the probe and does not
#: show that an ordinary concurrent re-attach can land between the preflight and the guard.
_CK_SESSION_REFUSALS = {
    "deadline_passed": (lambda w, session: setattr(w, "clock", _CK_LATE), authority.AUTHORITY_EXPIRED),
    "host_reattached": (lambda w, session: _ck_reattached(session), authority.AUTHORITY_DISPLACED),
}


@pytest.mark.parametrize("case", sorted(_CK_SESSION_REFUSALS))
def test_click_refused_through_a_session_act(tmp_path, monkeypatch, case):
    """The whole shipped route: ``act`` admits the click, the session's own
    coordinate preflight succeeds while the act deadline passes (or the
    host re-attaches) inside its HWND probe, and the click guard refuses.
    The response, its published execution facts, the receipt, the journal
    and the agent surface all read a refusal that touched nothing; the next
    ``act`` is admitted afresh and clicks."""
    w = _ck_world(tmp_path, monkeypatch)
    meanwhile, code = _CK_SESSION_REFUSALS[case]
    session = _ck_session(w, tmp_path, monkeypatch, lambda s: meanwhile(w, s))
    request = {"command": "act", "mode": "best_effort", "observe": False, "action": dict(_CK_ACTION)}
    try:
        response = session.process(dict(request))
        refused = (list(w.clicks), list(w.admissions), list(w.raised))
        fresh = session.process(dict(request))
    finally:
        session.close()
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal if r.get("type") == "dispatch_finished"]
    clicks, admissions, raised = refused
    assert clicks == [] and admissions == [[authority.POINTER_BUTTON, _CK_ROW, code]]
    assert raised and isinstance(raised[-1], AuthorityRefusedError) and raised[-1].code == code
    assert _ck_route(raised[-1])[-1] == "InputMixin.click_at"
    receipt, execution = response["authorization"], response["execution"]
    assert (response["outcome"], response["dispatched"], certainty[0]) == ("not_applied", False, "not_applied")
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert execution["unresolved_effects"] is False
    assert execution["retry_safe"] is True and execution.get("retry_blocked_by") is None
    assert _never_dispatched(response) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(response))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    # The next act is a new admission: it reaches the pointer.
    assert w.clicks == [_CK_LEFT] and w.pointer == _CK_POINT
    assert [row[2] for row in w.admissions] == [code, _HV_ADMITTED]
    assert (fresh["outcome"], certainty[1:]) == ("applied", ["applied"])


def _ck_mcp(server: McpSessionServer, calls: list[tuple[str, Dict[str, Any]]]) -> Dict[int, Dict[str, Any]]:
    """``calls`` as JSON-RPC lines (after ``initialize``) through the
    server's own ``serve`` loop over in-memory line streams; the frames it
    wrote, by request id."""
    lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}]
    lines += [{"jsonrpc": "2.0", "id": index, "method": "tools/call", "params": {"name": name, "arguments": args}}
              for index, (name, args) in enumerate(calls, 1)]
    out = io.StringIO()
    server.serve(io.StringIO("".join(json.dumps(line) + "\n" for line in lines)), out)
    return {frame["id"]: frame for frame in map(json.loads, out.getvalue().splitlines())}


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_click_refused_over_the_mcp_transport_leaves_the_next_mutation_unblocked(tmp_path, monkeypatch, surface):
    """The in-process MCP JSON-RPC loop - ``McpSessionServer.serve`` over
    line streams, no subprocess or stdio pipe - on a WinBackend session: the
    act deadline passes inside the session's HWND probe and the click guard
    refuses. The reply publishes a click that was never dispatched, so the
    server's replay guard keeps no unsafe mutation, and the next, different
    click is admitted afresh and reaches the pointer - it is not answered as
    a replay of ``prior_input_unknown`` without being run."""
    w = _ck_world(tmp_path, monkeypatch)
    session = _ck_session(w, tmp_path, monkeypatch, lambda s: setattr(w, "clock", _CK_LATE))
    server = McpSessionServer(session, tool_surface=surface)
    other = {"type": "click", "coords": [300, 160]}
    try:
        frames = _ck_mcp(server, [("act", {"mode": "best_effort", "action": dict(_CK_ACTION)}),
                                  ("act", {"mode": "best_effort", "action": other}),
                                  ("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == [0, 1, 2, 3]
    refused, later = (json.loads(frames[i]["result"]["content"][0]["text"]) for i in (1, 2))
    assert [tuple(row) for row in w.admissions] == [
        (authority.POINTER_BUTTON, _CK_ROW, authority.AUTHORITY_EXPIRED),
        (authority.POINTER_BUTTON, _CK_ROW, _HV_ADMITTED)]
    assert w.clicks == [(300, 160, "left", 1, 0.0)]
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert_published_never_dispatched(refused, surface)
    assert "replay" not in later
    assert (later["outcome"], later["dispatched"]) == ("applied", True)


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_click_admitted_records_its_mark_after_its_admitted_leg(click_route, owner):
    """Representation only - the authorized source shape, not a
    consumer-visible fact: at the OS boundary the scope holds the admitted
    YES leg first and the ambient mark after it (``_dispatch_leg`` -> mark
    -> click), one of each, under the caller's ownership."""
    w = click_route
    with _ck_grant(w):
        with _hv_request():
            run = _ck_click(w, owner=owner)
    assert run.ok and run.clicks == [_CK_LEFT]
    ingress = run.click_ingress
    assert ingress is not None and ingress.order == ["leg", "mark"]
    assert ingress.legs == [("pyautogui.click", YES, owner)]
    assert ingress.marks[owner] == (1, 0) and sum(map(sum, ingress.marks.values())) == 1


#: action -> what pyautogui.click receives (button, clicks, interval)
_CK_KINDS = {
    "click": ("left", 1, 0.0),
    "right_click": ("right", 1, 0.0),
    "double_click": ("left", 2, 0.05),
}


@pytest.mark.parametrize("kind", sorted(_CK_KINDS))
def test_click_admitted_and_returned_keeps_the_legacy_settlement(click_route, kind):
    """Under the shipped grant for the action the admission returns and
    click() is entered once, with the button, count and (default double-
    click) interval as shipped. The legacy ``_dispatch_leg`` settlement is
    exactly as shipped: one YES leg and one mark at the OS boundary, the
    dispatch-acknowledged row ``applied`` before click() runs, not latched,
    and the coordinate receipt applied. A second click of the same
    operation still reaches the pointer."""
    w = click_route
    button, clicks, interval = _CK_KINDS[kind]
    action = {"type": kind, "coords": list(_CK_POINT)}
    with _ck_grant(w, {"action": action}) as context:
        with _hv_request() as scope:
            run = _ck_click(w, action=action)
            published = _hv_publish(w, run, context, scope)
            again = _ck_click(w, action=action)
    assert run.ok and run.entry["status"] == "ok" and run.entry["outcome"] == "applied"
    assert (run.moves, run.clicks) == ([], [(_CK_POINT[0], _CK_POINT[1], button, clicks, interval)])
    assert run.admissions == [(authority.POINTER_BUTTON, _CK_ROW, _HV_ADMITTED)]
    ingress = run.click_ingress
    assert ingress is not None
    assert ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert ingress.legs == [_CK_LEG] and ingress.evidence.primary is YES
    assert ingress.ledger == [(_CK_ROW, authority.PRIMARY, authority.APPLIED, None)] and not ingress.latched
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (
        ingress.marks, ingress.legs, ingress.ledger, False)
    receipt_in = run.entry["detail"]["input"]
    assert (receipt_in["action"], receipt_in["outcome"], receipt_in["dispatched"]) == ("click_at", "applied", True)
    assert receipt_in["requested"] == {"x": _CK_POINT[0], "y": _CK_POINT[1], "button": button, "clicks": clicks}
    assert receipt_in["resolved_screen"] == {"x": _CK_POINT[0], "y": _CK_POINT[1]}
    assert w.backend._last_input_result is None  # the executor took this click's receipt
    assert (published["outcome"], published["journal_certainty"]) == ("applied", "applied")
    execution = published["execution"]
    assert execution["primary"]["dispatched"] is True and execution["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["primary_outcome"] == "applied" and receipt["uncertainty"] is None
    assert (receipt["applied_prefix"], receipt["requested_mutation_applied"]) == ([1], True)
    # Not latched: the same operation's next click is admitted and entered.
    assert again.ok and again.clicks == run.clicks
    assert again.admissions == [(authority.POINTER_BUTTON, _CK_ROW, _HV_ADMITTED)]
    assert again.after.ledger == [(_CK_ROW, authority.PRIMARY, authority.APPLIED, None)] * 2


def test_click_entered_then_failed_keeps_the_legacy_settlement(click_route):
    """Past the guard click() is invoked, whatever it then does: failing
    after the button went down, its leg and mark stand, the shipped catch
    escalates the mark to unknown and records the click unresolved, the row
    keeps the legacy dispatch-time ``applied`` (unlatched), and no coordinate
    receipt claims success. It is never a clean refusal: the verdict is
    ``unknown``, terminal, and nothing reads it as a retryable miss."""
    w = click_route
    w.fault = "click_failed_after_entry"
    with _ck_grant(w) as context:
        with _hv_request() as scope:
            run = _ck_click(w)
        published = _hv_publish(w, run, context, scope)
    assert run.clicks == [_CK_LEFT] and run.admissions == [(authority.POINTER_BUTTON, _CK_ROW, _HV_ADMITTED)]
    error = run.error
    assert type(error) is RuntimeError and _ck_route(error) == _CK_ROUTE
    assert run.click_ingress is not None and run.click_ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert run.after.marks == {PRIMARY: (1, 1), AUXILIARY: (0, 0)} and run.after.legs == [_CK_LEG]
    assert run.after.ledger == [(_CK_ROW, authority.PRIMARY, authority.APPLIED, None)]
    assert run.after.latched is False
    evidence = run.after.evidence
    assert (evidence.primary, evidence.auxiliary, evidence.unresolved_effects) == (YES, NO, True)
    assert run.entry["outcome"] == "unknown" and run.entry.get("refusal") is None
    assert run.entry["input"] is None
    execution = published["execution"]
    assert execution["primary"]["dispatched"] is True and execution["unresolved_effects"] is True
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    receipt = published["authorization"]
    assert receipt["primary_outcome"] == "unknown_completion" and receipt["applied_prefix"] == [1]
    assert receipt["uncertainty"] == {"cause": "operation_reported_unknown", "effects": []}
    assert receipt["retry_safe"] is False and receipt["requested_mutation_applied"] is None
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


#: ambient owner, grant -> the click row's role. The type grant lists the button as preparation: a constructed
#: act click under it, not the shipped type route.
_CK_OWNERSHIP = {
    "primary_owner_click_grant": (PRIMARY, None, authority.PRIMARY),
    "auxiliary_owner_click_grant": (AUXILIARY, None, authority.PRIMARY),
    "primary_owner_type_grant": (PRIMARY, _CK_TYPE, authority.PREPARATION),
    "auxiliary_owner_type_grant": (AUXILIARY, _CK_TYPE, authority.PREPARATION),
}


@pytest.mark.parametrize("case", sorted(_CK_OWNERSHIP))
def test_click_admitted_keeps_ambient_ownership_and_the_grants_effect_role(click_route, case):
    """Ownership is the caller's: inside an auxiliary scope the click leg and
    its mark are AUXILIARY, otherwise PRIMARY - never hardcoded. The grant,
    not the scope, selects the effect's role: the button is the click
    grant's primary effect and the type grant's preparation."""
    w = click_route
    owner, grant, role = _CK_OWNERSHIP[case]
    with (_ck_grant(w, grant[1], grant[0]) if grant else _ck_grant(w)) as context:
        with _hv_request() as scope:
            run = _ck_click(w, owner=owner)
        published = _hv_publish(w, run, context, scope)
    assert run.ok and run.clicks == [_CK_LEFT]
    ingress = run.click_ingress
    assert ingress is not None
    assert ingress.marks == {PRIMARY: (int(owner == PRIMARY), 0), AUXILIARY: (int(owner == AUXILIARY), 0)}
    assert ingress.legs == [("pyautogui.click", YES, owner)]
    assert ingress.ledger == [(_CK_ROW, role, authority.APPLIED, None)] and not ingress.latched
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert [effect["role"] for effect in published["authorization"]["effects"]] == [role]


@pytest.mark.parametrize("case", sorted(_HV_COORDINATE_REFUSALS))
def test_click_refused_by_its_coordinate_preflight_asks_nothing_and_dispatches_nothing(click_route, case):
    """The coordinate preflight refuses - the session's validator, or with
    no validator the shipped topology route over an unreadable display
    model - before any warp or admission, as shipped: no effect is asked
    for, neither moveTo nor click() is entered, the request scope holds
    nothing, and the coordinate receipt says not applied, never
    dispatched."""
    w = click_route
    checks, code = _HV_COORDINATE_REFUSALS[case]
    if case == "validator_refuses":
        w.coordinates = "refused"
    else:
        w.backend.set_coordinate_authority_validator(None)
        w.backend._capture_broker = _HvBroker()
    with _ck_grant(w) as context:
        with _hv_request() as scope:
            run = _ck_click(w, action=_CK_WARP)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.clicks, run.admissions, len(run.coordinate_checks)) == ([], [], [], checks)
    error = run.error
    assert type(error) is CoordinateAuthorityError and error.code == code and _ck_route(error) == _CK_ROUTE
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_HV_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    receipt_in = run.entry["input"]
    assert (receipt_in["driver"], receipt_in["action"], receipt_in["outcome"], receipt_in["dispatched"]) == (
        "coordinate_authority", "click_at", "not_applied", False)
    execution = published["execution"]
    assert execution["retry_safe"] is True and _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"
    _ck_assert_clean_receipt(published)


def test_click_pointer_preparation_admitted_keeps_its_auxiliary_warp(click_route):
    """NOT repaired here: with ``move_delay`` the pointer first warps as
    AUXILIARY preparation - its own mark still recorded ahead of its own
    admission (the separate residual, pinned as it is) - then the requested
    click is admitted, marked and entered. Both legs, both marks and both
    rows stand, the warp's as the click grant's preparation."""
    w = click_route
    with _ck_grant(w) as context:
        with _hv_request() as scope:
            run = _ck_click(w, action=_CK_WARP)
        published = _hv_publish(w, run, context, scope)
    assert run.ok and run.entry["outcome"] == "applied"
    assert (run.moves, w.durations, run.clicks) == ([_CK_POINT], [0.2], [_CK_LEFT])
    assert run.admissions == [(authority.POINTER_MOTION, _CK_WARP_ROW, _HV_ADMITTED),
                              (authority.POINTER_BUTTON, _CK_ROW, _HV_ADMITTED)]
    warp = run.ingress
    assert warp is not None and warp.order == ["mark", "leg"]
    assert warp.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)} and warp.legs == [_CK_WARP_LEG]
    assert warp.ledger == [(_CK_WARP_ROW, authority.PREPARATION, authority.APPLIED, None)]
    click = run.click_ingress
    assert click is not None
    assert click.marks == {PRIMARY: (1, 0), AUXILIARY: (1, 0)} and click.legs == [_CK_WARP_LEG, _CK_LEG]
    assert click.ledger == [(_CK_WARP_ROW, authority.PREPARATION, authority.APPLIED, None),
                            (_CK_ROW, authority.PRIMARY, authority.APPLIED, None)]
    assert (run.after.marks, run.after.legs, run.after.ledger) == (click.marks, click.legs, click.ledger)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, True)
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["applied_prefix"]) == ("applied", [1, 2])


#: how the warp fails -> (grant request, fault, the warp admission's answer, pointer after, warp legs, warp rows)
_CK_WARP_FAILURES = {
    "warp_refused": (_HV_PRESS_KEY, None, authority.AUTHORITY_EFFECT_UNLISTED, _HV_START, [], []),
    "warp_reply_lost": (None, "warp_reply_lost", _HV_ADMITTED, _CK_POINT, [_CK_WARP_LEG],
                        [(_CK_WARP_ROW, authority.PREPARATION, authority.APPLIED, None)]),
}


@pytest.mark.parametrize("case", sorted(_CK_WARP_FAILURES))
def test_click_pointer_preparation_that_fails_keeps_its_shipped_record(click_route, case):
    """NOT repaired here: the optional warp's own failure. Refused at its
    own admission, its AUXILIARY mark - recorded before that guard - stands
    with no leg (the separate residual); entered and then failing, its leg,
    mark and applied row stand. Either way the shipped catch records the
    pointer position unresolved, the requested click is never asked for,
    and the request is uncertain, never clean."""
    w = click_route
    request, fault, answer, pointer, legs, rows = _CK_WARP_FAILURES[case]
    w.fault = fault
    with _ck_grant(w, request) as context:
        with _hv_request() as scope:
            run = _ck_click(w, action=_CK_WARP)
        published = _hv_publish(w, run, context, scope)
    assert (run.clicks, w.pointer) == ([], pointer)
    assert run.admissions == [(authority.POINTER_MOTION, _CK_WARP_ROW, answer)]
    assert (run.after.marks, run.after.legs, run.after.ledger) == (
        {PRIMARY: (0, 0), AUXILIARY: (1, 0)}, legs, rows)
    evidence = run.after.evidence
    assert (evidence.primary, evidence.auxiliary, evidence.unresolved_effects) == (NO, YES, True)
    assert run.entry["outcome"] == "not_applied" and run.entry["input"] is None
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, True)
    assert execution["unresolved_effects"] is True and execution["retry_safe"] is False
    assert published["journal_certainty"] == "unknown" and _never_dispatched(published) is False


@pytest.mark.parametrize("case", ["refused", "admitted"])
def test_click_leaves_an_earlier_input_receipt_alone_until_it_returns(click_route, case):
    """``_last_input_result`` belongs to the operation that wrote it: a
    direct click refused at its admission leaves an earlier operation's
    receipt exactly as it was; only a click that returned replaces it with
    its own applied receipt."""
    w = click_route
    prior = InputResult(driver="pyautogui", action="hover_at", outcome="applied", dispatched=YES)
    w.backend._last_input_result = prior
    with _ck_grant(w, _CK_HOVER if case == "refused" else None):
        with _hv_request() as scope:
            if case == "refused":
                with pytest.raises(AuthorityRefusedError):
                    w.backend.click_at(*_CK_POINT)
            else:
                assert w.backend.click_at(*_CK_POINT) == "pyautogui"
            evidence = scope.evidence()
    receipt = w.backend._last_input_result
    if case == "refused":
        assert receipt is prior and (prior.outcome, prior.dispatched, prior.action) == ("applied", YES, "hover_at")
        assert (w.clicks, evidence.primary) == ([], NO)
    else:
        assert receipt is not prior and (receipt.action, receipt.outcome, receipt.dispatched) == (
            "click_at", "applied", YES)
        assert (w.clicks, evidence.primary) == ([_CK_LEFT], YES)


# -- scroll: the target preparation is dispatched only once admitted --
#
# A scroll with a target first positions the pointer there - AUXILIARY
# preparation admitted through the legacy ``_dispatch_leg`` (effect kind
# ``pointer.motion``, acknowledged on dispatch), then ``pyautogui.moveTo`` -
# and only then turns the wheel under its own, separate admission. The
# positioning mark belongs after that admission, immediately before
# ``moveTo``: a refused admission never reached the OS input boundary, so it
# leaves nothing in the request scope - no auxiliary activity, no
# revalidation owed, nothing for the agent MCP replay guard to hold against
# the identical retry - while an admitted positioning keeps exactly the
# legacy record whatever ``moveTo`` then does. Cases run a ``scroll`` action
# through the executor into a real ``WinBackend``, through whole session
# acts and through the in-process MCP JSON-RPC loop. Only the OS input
# boundary (a ``pyautogui`` whose positional ``moveTo``, wheel and
# ``position`` record and never touch the host), the coordinate validator /
# native topology reads, the host-observation reads and the authority clock
# stand in. The wheel's own mark and catch are not exercised for refusal.

_SC_POINT = _HV_POINT
_SC_ACTION = {"type": "scroll", "coords": list(_SC_POINT), "direction": "down", "amount": 3}
_SC_PREP_ROW = "pyautogui.moveTo:scroll target preparation"
_SC_PREP_LEG = (_HV_METHOD, YES, AUXILIARY)
_SC_WHEEL_ROW = "pyautogui.scroll:"
_SC_WHEELED = ("scroll", 3, _SC_POINT)  # (primitive, signed delta, pointer when the wheel turned)
_SC_ROUTE = ["Executor._run_one", "Executor._act_scroll", "InputMixin.scroll"]
_SC_AUXILIARY_ONLY = {PRIMARY: (0, 0), AUXILIARY: (1, 0)}
#: A constructed alternate-role grant: select_row lists pointer motion and the wheel as primary effects.
_SC_SELECT_ROW = {"action": {"type": "select_row", "row_text": "Row 1"}}


def _sc_pyautogui(w: SimpleNamespace) -> types.ModuleType:
    """The OS input boundary for a scroll. ``moveTo`` (called positionally)
    and the wheel record each call and read the request scope at their own
    ingress; ``moveTo`` may fail before the pointer moved, or move it and
    lose its reply; ``position`` reads the pointer."""
    module = types.ModuleType("pyautogui")

    def move_to(x: int, y: int) -> None:
        w.moves.append((x, y))
        if w.ingress is None:
            w.ingress = _hv_state(w.since)
        if w.fault == "before_pointer_moved":
            raise RuntimeError("moveTo failed before the pointer moved")
        w.pointer = (x, y)
        if w.fault == "moved_reply_lost":
            raise RuntimeError("the pointer moved and the moveTo reply was lost")

    def wheel(name: str) -> Any:
        def turn(delta: int) -> None:
            w.wheels.append((name, delta, w.pointer))
            if w.wheel_ingress is None:
                w.wheel_ingress = _hv_state(w.since)

        return turn

    setattr(module, "moveTo", move_to)
    setattr(module, "scroll", wheel("scroll"))
    setattr(module, "hscroll", wheel("hscroll"))
    setattr(module, "position", lambda: w.pointer)
    return module


def _sc_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The click seams (admission observer, authority clock) with a
    ``pyautogui`` that positions and scrolls."""
    w = _ck_world(tmp_path, monkeypatch)
    w.wheels, w.wheel_ingress = [], None
    monkeypatch.setitem(sys.modules, "pyautogui", _sc_pyautogui(w))
    return w


@pytest.fixture
def scroll_route(tmp_path, monkeypatch):
    """A ``scroll`` route: the executor over a real WinBackend whose
    coordinate preflight runs through the session's validator."""
    w = _sc_world(tmp_path, monkeypatch)
    w.backend = _HvBackend()
    w.backend.set_coordinate_authority_validator(_hv_validator(w))
    _hv_keep(w, w.backend, "scroll")
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _sc_scroll(w: SimpleNamespace, *, owner: Any = None, action: Optional[Dict[str, Any]] = None) -> SimpleNamespace:
    """One scroll action, validated and run by the executor as the session
    hands it over, inside the current request scope: its verdict (the trace
    entry), what ``scroll`` raised, the admissions and OS calls it caused,
    the scope at each primitive's ingress, and the scope's slice after it."""
    step = validate_script({"actions": [dict(action or _SC_ACTION)]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.ingress, w.wheel_ingress, w.raised = len(scope), None, None, []
    asked, moved, turned, checked = len(w.admissions), len(w.moves), len(w.wheels), len(w.coordinate_checks)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(step, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[0] if w.raised else None,
                           admissions=[tuple(row) for row in w.admissions[asked:]], moves=w.moves[moved:],
                           wheels=w.wheels[turned:], coordinate_checks=w.coordinate_checks[checked:],
                           ingress=w.ingress, wheel_ingress=w.wheel_ingress, after=_hv_state(w.since))


def _sc_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {Executor._run_one.__code__: "Executor._run_one",
             Executor._act_scroll.__code__: "Executor._act_scroll",
             InputMixin.scroll.__code__: "InputMixin.scroll"}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


def _sc_grant(w: SimpleNamespace, request: Optional[Dict[str, Any]] = None, operation: str = "act", **kw: Any) -> Any:
    """The shipped best-effort act scroll grant, unless another request is named."""
    return _hv_grant(w, operation, request if request is not None else {"action": dict(_SC_ACTION)}, **kw)


def _sc_session(w: SimpleNamespace, tmp_path: Any, monkeypatch: Any, meanwhile: Any) -> DesktopSession:
    """The click session (a real WinBackend at HWND 99, its own coordinate
    preflight over the native reads ``_hv_topology`` stands in for;
    ``meanwhile(session)`` happens once, inside the first HWND probe),
    keeping what ``scroll`` raised."""
    session = _ck_session(w, tmp_path, monkeypatch, meanwhile)
    _hv_keep(w, session.backend, "scroll")
    return session


def _sc_reply(frames: Dict[int, Dict[str, Any]], index: int) -> Dict[str, Any]:
    return json.loads(frames[index]["result"]["content"][0]["text"])


#: refusal -> (grant context, what happens while the coordinate preflight runs, the code the positioning guard
#: answers). The deadline passing during the preflight is the shipped act route; the re-attach is staged inside
#: the validator; a missing grant and the press_key grant (no pointer motion) are constructed contexts.
_SC_REFUSALS = {
    "deadline_passed": (_sc_grant, lambda w: _ck_while_preflighting(w, lambda: setattr(w, "clock", _CK_LATE)),
                        authority.AUTHORITY_EXPIRED),
    "host_reattached": (_sc_grant, _hv_reattach_during_preflight, authority.AUTHORITY_DISPLACED),
    "no_operation_grant": (lambda w: _hv_grant(w, None), None, authority.AUTHORITY_MISSING),
    "press_key_grant": (lambda w: _sc_grant(w, _HV_PRESS_KEY), None, authority.AUTHORITY_EFFECT_UNLISTED),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("refusal", sorted(_SC_REFUSALS))
def test_scroll_target_preparation_refused_by_its_guard_is_never_dispatched(scroll_route, refusal, owner):
    """The coordinate preflight admits the target, then the positioning
    guard refuses ``pointer.motion`` before moveTo is entered. Neither
    moveTo nor the wheel ran, so - under either ambient owner - the request
    scope holds no mark, leg or row of it, and every consumer reads the
    clean refusal it is: ``not_applied``, never dispatched, no auxiliary
    activity and so no target revalidation owed. Clean is not a licence to
    replay: the envelope still demands fresh admission."""
    w = scroll_route
    grant, meanwhile, code = _SC_REFUSALS[refusal]
    if meanwhile is not None:
        meanwhile(w)
    with grant(w) as context:
        with _hv_request() as scope:
            run = _sc_scroll(w, owner=owner)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.wheels, run.ingress, run.wheel_ingress, w.pointer) == ([], [], None, None, _HV_START)
    assert run.coordinate_checks == [("scroll", [{"x": _SC_POINT[0], "y": _SC_POINT[1]}])]
    assert run.admissions == [(authority.POINTER_MOTION, _SC_PREP_ROW, code)]
    error = run.error
    assert isinstance(error, AuthorityRefusedError) and error.code == code and error.outcome == "not_applied"
    assert _sc_route(error) == _SC_ROUTE
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_HV_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary, evidence.dispatched) == (NO, NO, NO)
    assert evidence.unresolved_effects is False and retry_safety(evidence) == (True, [])
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    assert run.entry["refusal"]["code"] == code and run.entry["input"] is None
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "after_dispatch" not in envelope["refusal"] and "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "not_applied", False, "not_applied")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by"), execution["unresolved_effects"]) == (
        True, None, False)
    assert _never_dispatched(published) is True
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    if context is not None:
        receipt = published["authorization"]
        assert (receipt["primary_outcome"], receipt["applied_prefix"], receipt["uncertainty"]) == (
            "not_applied", [], None)
        assert receipt["effects"] == [] and receipt["retry_safe"] is True


def test_scroll_target_preparation_refused_through_a_session_act(tmp_path, monkeypatch):
    """The whole shipped route: ``act`` admits the scroll, the session's own
    coordinate preflight succeeds while the act deadline passes inside its
    HWND probe, and the positioning guard refuses. The response, its
    published execution facts, the receipt, the journal and the agent
    surface all read a refusal that touched nothing; the next, identical
    ``act`` is admitted afresh, positions the pointer and turns the wheel
    once."""
    w = _sc_world(tmp_path, monkeypatch)
    session = _sc_session(w, tmp_path, monkeypatch, lambda s: setattr(w, "clock", _CK_LATE))
    request = {"command": "act", "mode": "best_effort", "observe": False, "action": dict(_SC_ACTION)}
    try:
        response = session.process(dict(request))
        refused = (list(w.moves), list(w.wheels), [tuple(row) for row in w.admissions], list(w.raised))
        fresh = session.process(dict(request))
    finally:
        session.close()
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal if r.get("type") == "dispatch_finished"]
    moves, wheels, admissions, raised = refused
    assert (moves, wheels) == ([], [])
    assert admissions == [(authority.POINTER_MOTION, _SC_PREP_ROW, authority.AUTHORITY_EXPIRED)]
    assert raised and isinstance(raised[-1], AuthorityRefusedError)
    assert raised[-1].code == authority.AUTHORITY_EXPIRED and _sc_route(raised[-1])[-1] == "InputMixin.scroll"
    receipt, execution = response["authorization"], response["execution"]
    assert (response["outcome"], response["dispatched"], certainty[0]) == ("not_applied", False, "not_applied")
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by"), execution["unresolved_effects"]) == (
        True, None, False)
    assert _never_dispatched(response) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(response))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    assert (w.moves, w.wheels) == ([_SC_POINT], [_SC_WHEELED])
    assert [tuple(row) for row in w.admissions[1:]] == [
        (authority.POINTER_MOTION, _SC_PREP_ROW, _HV_ADMITTED),
        (authority.POINTER_WHEEL, _SC_WHEEL_ROW, _HV_ADMITTED)]
    assert (fresh["outcome"], certainty[1:]) == ("applied", ["applied"])


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_scroll_target_preparation_refused_over_the_mcp_transport_admits_the_identical_retry(
        tmp_path, monkeypatch, surface):
    """The in-process MCP JSON-RPC loop - ``McpSessionServer.serve`` over
    line streams, no subprocess or stdio pipe - on a WinBackend session: the
    act deadline passes inside the session's HWND probe and the positioning
    guard refuses. The reply publishes a scroll that touched nothing, so the
    agent surface's replay guard keeps no unsafe mutation: the identical
    retry is admitted afresh - not answered as a ``duplicate_mutation`` -
    and positions the pointer and turns the wheel exactly once. The full
    surface, which has no such guard, admits it afresh as it always did."""
    w = _sc_world(tmp_path, monkeypatch)
    session = _sc_session(w, tmp_path, monkeypatch, lambda s: setattr(w, "clock", _CK_LATE))
    server = McpSessionServer(session, tool_surface=surface)
    scroll = ("act", {"mode": "best_effort", "action": dict(_SC_ACTION)})
    try:
        frames = _ck_mcp(server, [scroll, scroll, ("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == [0, 1, 2, 3]
    refused, again = _sc_reply(frames, 1), _sc_reply(frames, 2)
    assert [tuple(row) for row in w.admissions] == [
        (authority.POINTER_MOTION, _SC_PREP_ROW, authority.AUTHORITY_EXPIRED),
        (authority.POINTER_MOTION, _SC_PREP_ROW, _HV_ADMITTED),
        (authority.POINTER_WHEEL, _SC_WHEEL_ROW, _HV_ADMITTED)]
    assert (w.moves, w.wheels) == ([_SC_POINT], [_SC_WHEELED])
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert_published_never_dispatched(refused, surface)
    assert "replay" not in again
    assert (again["outcome"], again["dispatched"]) == ("applied", True)


#: direction -> (wheel primitive, signed delta)
_SC_DIRECTIONS = {
    "down": ("scroll", 3),
    "up": ("scroll", -3),
    "right": ("hscroll", 3),
    "left": ("hscroll", -3),
}


@pytest.mark.parametrize("direction", sorted(_SC_DIRECTIONS))
def test_scroll_with_its_target_prepared_keeps_the_legacy_settlement(scroll_route, direction):
    """Both admissions return. moveTo is entered once at the target, with
    the scope at its ingress holding the admitted AUXILIARY leg and mark and
    the row ``applied`` as the scroll grant's preparation; then the wheel
    turns once at that position with its direction's signed delta, its row
    the grant's primary effect - the legacy ``_dispatch_leg`` settlement,
    unlatched - and the coordinate receipt applied."""
    w = scroll_route
    primitive, delta = _SC_DIRECTIONS[direction]
    wheel = f"pyautogui.{primitive}"
    action = {**_SC_ACTION, "direction": direction}
    with _sc_grant(w, {"action": action}) as context:
        with _hv_request() as scope:
            run = _sc_scroll(w, action=action)
        published = _hv_publish(w, run, context, scope)
    assert run.ok and run.entry["status"] == "ok" and run.entry["outcome"] == "applied"
    assert (run.moves, run.wheels, w.pointer) == ([_SC_POINT], [(primitive, delta, _SC_POINT)], _SC_POINT)
    assert run.admissions == [(authority.POINTER_MOTION, _SC_PREP_ROW, _HV_ADMITTED),
                              (authority.POINTER_WHEEL, f"{wheel}:", _HV_ADMITTED)]
    preparation = run.ingress
    assert preparation is not None
    assert preparation.marks == _SC_AUXILIARY_ONLY and preparation.legs == [_SC_PREP_LEG]
    assert (preparation.evidence.primary, preparation.evidence.auxiliary) == (NO, YES)
    assert preparation.ledger == [(_SC_PREP_ROW, authority.PREPARATION, authority.APPLIED, None)]
    assert not preparation.latched
    turned = run.wheel_ingress
    assert turned is not None
    assert turned.legs == [_SC_PREP_LEG, (wheel, YES, PRIMARY)]
    assert turned.ledger == [(_SC_PREP_ROW, authority.PREPARATION, authority.APPLIED, None),
                             (f"{wheel}:", authority.PRIMARY, authority.APPLIED, None)]
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (
        {PRIMARY: (1, 0), AUXILIARY: (1, 0)}, turned.legs, turned.ledger, False)
    receipt_in = run.entry["detail"]["input"]
    assert (receipt_in["action"], receipt_in["outcome"], receipt_in["dispatched"]) == ("scroll", "applied", True)
    assert receipt_in["resolved_screen"] == {"x": _SC_POINT[0], "y": _SC_POINT[1]}
    assert (published["outcome"], published["journal_certainty"]) == ("applied", "applied")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, True)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["uncertainty"]) == ("applied", None)
    assert (receipt["applied_prefix"], receipt["requested_mutation_applied"]) == ([1, 2], True)


#: ambient owner, grant request -> (positioning row role, wheel row role). The select_row grant is a
#: constructed alternate-role context: it lists pointer motion and the wheel as primary effects.
_SC_OWNERSHIP = {
    "primary_owner_scroll_grant": (PRIMARY, None, authority.PREPARATION, authority.PRIMARY),
    "auxiliary_owner_scroll_grant": (AUXILIARY, None, authority.PREPARATION, authority.PRIMARY),
    "primary_owner_select_row_grant": (PRIMARY, _SC_SELECT_ROW, authority.PRIMARY, authority.PRIMARY),
    "auxiliary_owner_select_row_grant": (AUXILIARY, _SC_SELECT_ROW, authority.PRIMARY, authority.PRIMARY),
}


@pytest.mark.parametrize("case", sorted(_SC_OWNERSHIP))
def test_scroll_target_preparation_keeps_explicit_auxiliary_ownership_and_the_grants_effect_role(scroll_route, case):
    """The positioning is AUXILIARY by its call site under either ambient
    owner - before moveTo the request reads auxiliary activity and no
    primary one - while the wheel follows the caller. The grant, never the
    dispatch ownership, selects each row's role: the scroll grant's
    preparation and primary wheel, the select_row grant's primary motion."""
    w = scroll_route
    owner, request, preparation_role, wheel_role = _SC_OWNERSHIP[case]
    with _sc_grant(w, request) as context:
        with _hv_request() as scope:
            run = _sc_scroll(w, owner=owner)
        published = _hv_publish(w, run, context, scope)
    assert run.ok and (run.moves, run.wheels) == ([_SC_POINT], [_SC_WHEELED])
    preparation = run.ingress
    assert preparation is not None
    assert preparation.marks == _SC_AUXILIARY_ONLY and preparation.legs == [_SC_PREP_LEG]
    assert (preparation.evidence.primary, preparation.evidence.auxiliary) == (NO, YES)
    assert preparation.ledger == [(_SC_PREP_ROW, preparation_role, authority.APPLIED, None)]
    assert run.after.legs == [_SC_PREP_LEG, ("pyautogui.scroll", YES, owner)]
    assert run.after.ledger == [(_SC_PREP_ROW, preparation_role, authority.APPLIED, None),
                                (_SC_WHEEL_ROW, wheel_role, authority.APPLIED, None)]
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (owner == PRIMARY, True)
    assert [effect["role"] for effect in published["authorization"]["effects"]] == [preparation_role, wheel_role]


_SC_FAULTS = {"before_pointer_moved": _HV_START, "moved_reply_lost": _SC_POINT}  # fault -> pointer after


@pytest.mark.parametrize("fault", sorted(_SC_FAULTS))
def test_scroll_target_preparation_entered_then_failed_keeps_its_uncertainty(scroll_route, fault):
    """Past the guard moveTo is invoked, whatever it then does: failing
    before the pointer moved, or moving it and losing its reply, its
    AUXILIARY leg and mark stand, its row keeps the legacy ``applied``, the
    shipped catch records the pointer position unresolved, and the wheel
    never turns. That is never a clean refusal: the published request is
    ``unknown``, journalled ``unknown``, terminal and not retry-safe."""
    w = scroll_route
    w.fault = fault
    with _sc_grant(w) as context:
        with _hv_request() as scope:
            run = _sc_scroll(w)
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.wheels, w.pointer) == ([_SC_POINT], [], _SC_FAULTS[fault])
    assert run.admissions == [(authority.POINTER_MOTION, _SC_PREP_ROW, _HV_ADMITTED)]
    error = run.error
    assert type(error) is RuntimeError and _sc_route(error) == _SC_ROUTE
    assert run.ingress is not None and run.ingress.marks == _SC_AUXILIARY_ONLY
    assert (run.after.marks, run.after.legs, run.after.latched) == (_SC_AUXILIARY_ONLY, [_SC_PREP_LEG], False)
    assert run.after.ledger == [(_SC_PREP_ROW, authority.PREPARATION, authority.APPLIED, None)]
    evidence = run.after.evidence
    assert (evidence.primary, evidence.auxiliary, evidence.unresolved_effects) == (NO, YES, True)
    assert retry_safety(evidence) == (False, ["unresolved_effects"])
    assert run.entry["status"] == "error" and run.entry.get("refusal") is None and run.entry["input"] is None
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, True)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution["retry_blocked_by"]) == (
        True, False, ["unresolved_effects"])
    assert _never_dispatched(published) is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    receipt = published["authorization"]
    assert receipt["applied_prefix"] == [1] and receipt["retry_safe"] is False
    assert receipt["uncertainty"] == {"cause": "refused_after_effect", "effects": [1]}
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"], postcondition["retry_allowed"]) == (
        "unknown", True, False)


def test_scroll_target_preparation_entered_then_failed_over_the_mcp_transport_still_forbids_replay(
        tmp_path, monkeypatch):
    """On the agent MCP surface a positioning that was entered and lost its
    reply stays an unsafe mutation: the identical retry is answered as a
    ``duplicate_mutation`` and a different scroll as ``prior_input_unknown``,
    neither admitted nor run."""
    w = _sc_world(tmp_path, monkeypatch)
    w.fault = "moved_reply_lost"
    session = _sc_session(w, tmp_path, monkeypatch, lambda s: None)
    server = McpSessionServer(session, tool_surface="agent")
    scroll = ("act", {"mode": "best_effort", "action": dict(_SC_ACTION)})
    other = ("act", {"mode": "best_effort", "action": {**_SC_ACTION, "direction": "up", "amount": 1}})
    try:
        frames = _ck_mcp(server, [scroll, scroll, other, ("close", {})])
    finally:
        if not session.closed:
            session.close()
    entered, identical, different = (_sc_reply(frames, index) for index in (1, 2, 3))
    assert [tuple(row) for row in w.admissions] == [(authority.POINTER_MOTION, _SC_PREP_ROW, _HV_ADMITTED)]
    assert (w.moves, w.wheels) == ([_SC_POINT], [])
    execution = entered["execution"]
    assert (entered["outcome"], execution["auxiliary"]["dispatched"], execution["unresolved_effects"]) == (
        "unknown", True, True)
    assert execution["retry_safe"] is False
    assert (entered["postcondition"]["mutation_outcome"], entered["postcondition"]["terminal"]) == ("unknown", True)
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)


def _sc_earlier_scroll(fault: Optional[str]) -> Any:
    """An earlier scroll of the same operation, its positioning admitted and
    entered (the wheel turning, or, with ``fault``, moveTo losing its reply);
    the host then re-attaches during the next scroll's coordinate
    preflight."""
    def earlier(w: SimpleNamespace) -> None:
        w.fault = fault
        run = _sc_scroll(w)
        w.fault = None
        assert run.moves == [_SC_POINT] and run.wheels == ([] if fault else [_SC_WHEELED])
        _hv_reattach_during_preflight(w)

    return earlier


#: earlier activity -> (grant request, how, refusal code, its effect outcomes, latched, request auxiliary YES,
#:                      retry blockers)
_SC_EARLIER = {
    "auxiliary_applied": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_applied, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, True, _DG_REVALIDATE),
    "auxiliary_uncertain": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_uncertain, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.MAY_HAVE_APPLIED], True, True, _DG_REVALIDATE),
    "primary_key_applied": (
        _HV_PRESS_KEY, _hv_earlier_primary_key, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, False, _DG_UNMEASURED),
    "earlier_scroll_applied": (
        None, _sc_earlier_scroll(None), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED, authority.APPLIED], False, True, _DG_UNMEASURED),
    "earlier_preparation_unresolved": (
        None, _sc_earlier_scroll("moved_reply_lost"), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, True, ["unresolved_effects"]),
}


@pytest.mark.parametrize("earlier", sorted(_SC_EARLIER))
def test_scroll_target_preparation_refusal_after_earlier_activity_keeps_that_activity(scroll_route, earlier):
    """A positioning refused after the operation already acted is a clean
    miss for its own slice only. What came before - an auxiliary
    activation, applied or unresolved, an applied key press, an earlier
    scroll that turned the wheel, or one whose positioning lost its reply -
    keeps its marks, legs, rows, latch, unresolved records and retry
    blockers: the request stays partial or uncertain, never clean and never
    retry-safe."""
    w = scroll_route
    request, prepare, code, outcomes, latched, auxiliary, blockers = _SC_EARLIER[earlier]
    with _sc_grant(w, request) as context:
        with _hv_request() as scope:
            prepare(w)
            before, moved, turned = _hv_state(0), len(w.moves), len(w.wheels)
            run = _sc_scroll(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    # This scroll: never positioned, never turned - a clean miss of its own.
    assert (len(w.moves), len(w.wheels), run.ingress, run.wheel_ingress) == (moved, turned, None, None)
    assert run.admissions == [(authority.POINTER_MOTION, _SC_PREP_ROW, code)]
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert isinstance(run.error, AuthorityRefusedError) and run.entry["outcome"] == "not_applied"
    assert run.entry["input"] is None
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert [row[2] for row in whole.ledger] == outcomes and whole.latched is latched
    assert whole.evidence.dispatched is YES and (whole.evidence.auxiliary is YES) is auxiliary
    assert retry_safety(whole.evidence) == (False, blockers)
    execution = published["execution"]
    assert execution["auxiliary"]["dispatched"] is auxiliary
    assert (execution["retry_safe"], execution["retry_blocked_by"]) == (False, blockers)
    assert _never_dispatched(published) is False and published["authorization"]["retry_safe"] is False


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_scroll_target_preparation_refused_by_the_operations_latch_adds_no_dispatch(scroll_route, owner):
    """Under the shipped scroll grant, an operation already latched by an
    unresolved activation refuses the positioning before moveTo. That
    refusal invoked nothing: no new mark and no new leg - the restriction,
    the earlier activity and its uncertainty stay exactly as they were, the
    raised restriction keeps its own ``unknown``, and the request reads
    PRIMARY or auxiliary activity only where the activation really was."""
    w = scroll_route
    with _sc_grant(w) as context:
        with _hv_request() as scope:
            with pytest.raises(RuntimeError):
                _hv_activation(owner, fault="activation reply lost")
            before = _hv_state(0)
            assert before.latched
            run = _sc_scroll(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert (w.moves, w.wheels, run.ingress) == ([], [], None)
    assert run.admissions == [(authority.POINTER_MOTION, _SC_PREP_ROW, _HV_RESTRICTED)]
    assert isinstance(run.error, InputError) and run.error.outcome == "unknown"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert run.entry["outcome"] == "unknown"
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert execution["retry_safe"] is False
    receipt = published["authorization"]
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False


def test_scroll_at_the_current_pointer_position_prepares_no_target(scroll_route):
    """Without a target the wheel turns where the pointer already is: the
    coordinate preflight checks that position, no positioning is admitted,
    moveTo is never entered, and the request holds the wheel's own PRIMARY
    record and no auxiliary activity at all."""
    w = scroll_route
    action = {"type": "scroll", "direction": "down", "amount": 3}
    with _sc_grant(w, {"action": action}) as context:
        with _hv_request() as scope:
            run = _sc_scroll(w, action=action)
        published = _hv_publish(w, run, context, scope)
    assert run.ok and run.entry["outcome"] == "applied"
    assert (run.moves, run.ingress, run.wheels) == ([], None, [("scroll", 3, _HV_START)])
    assert run.coordinate_checks == [("scroll", [{"x": _HV_START[0], "y": _HV_START[1]}])]
    assert run.admissions == [(authority.POINTER_WHEEL, _SC_WHEEL_ROW, _HV_ADMITTED)]
    assert run.after.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert run.after.legs == [("pyautogui.scroll", YES, PRIMARY)]
    assert run.after.ledger == [(_SC_WHEEL_ROW, authority.PRIMARY, authority.APPLIED, None)]
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (YES, NO)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, False)


# -- scroll: the requested wheel is dispatched only once admitted ----------
#
# Whether or not a target was prepared, ``scroll`` turns the wheel under its
# own admission - the legacy ``_helpers._dispatch_leg(YES, wheel)`` (effect
# kind ``pointer.wheel``, acknowledged on dispatch), which records the YES
# leg and settles the effect row ``applied`` before it returns. The bare
# ambient mark that says the wheel was invoked belongs after that admission,
# immediately before ``pyautogui.scroll``/``hscroll``, and the native-only
# catch that escalates a failure to ``unknown`` and records the wheel
# unresolved belongs around the wheel alone: a refused admission never
# reached the OS input boundary, so the wheel slice leaves nothing in the
# request scope - no PRIMARY (or, under an auxiliary caller, auxiliary)
# activity, no unresolved wheel, no manufactured receipt uncertainty and
# nothing for an MCP replay guard to hold against the next admission - while
# a real target preparation before it, earlier activity of the operation,
# its latch and its spent budget all stay exactly as they were. An admitted
# wheel is marked before it is entered, never on its return, and one that
# fails once entered keeps the legacy uncertainty and replay prohibition.
# The seams are the scroll ones, with a ``pyautogui`` whose ``moveTo`` may
# let something happen while the pointer moves and whose wheel may fail
# once entered (its event perhaps already queued, its reply lost).

_WH_CURRENT = {"type": "scroll", "direction": "down", "amount": 3}
_WH_OTHER = {"type": "scroll", "direction": "up", "amount": 1}
_WH_HOVER = {"action": {"type": "hover", "coords": list(_SC_POINT)}}
_WH_INSIDE = (400, 300)  # a current pointer position inside the session's attached window
_WH_REVALIDATE = ["revalidate_target_after_auxiliary_activity"]


def _wh_pyautogui(w: SimpleNamespace) -> types.ModuleType:
    """The scroll OS boundary (``_sc_pyautogui``) whose ``moveTo`` also lets
    ``w.during_move`` happen once while the pointer moves, and whose wheel,
    once entered, fails when ``w.wheel_fault`` says so (one-shot)."""
    module = _sc_pyautogui(w)
    move_to = getattr(module, "moveTo")

    def moving(x: int, y: int) -> None:
        move_to(x, y)
        change, w.during_move = w.during_move, None
        if change is not None:
            change()

    def entered(turn: Any) -> Any:
        def wheel(delta: int) -> None:
            turn(delta)
            fault, w.wheel_fault = w.wheel_fault, None
            if fault is not None:
                raise RuntimeError(f"the wheel was entered and its reply was lost: {fault}")

        return wheel

    setattr(module, "moveTo", moving)
    for name in ("scroll", "hscroll"):
        setattr(module, name, entered(getattr(module, name)))
    return module


def _wh_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    w = _sc_world(tmp_path, monkeypatch)
    w.during_move, w.wheel_fault = None, None
    monkeypatch.setitem(sys.modules, "pyautogui", _wh_pyautogui(w))
    return w


@pytest.fixture
def wheel_route(tmp_path, monkeypatch):
    """The ``scroll`` route of ``scroll_route`` over the wheel seams."""
    w = _wh_world(tmp_path, monkeypatch)
    w.backend = _HvBackend()
    w.backend.set_coordinate_authority_validator(_hv_validator(w))
    _hv_keep(w, w.backend, "scroll")
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


@contextlib.contextmanager
def _wh_altered_grant(w: SimpleNamespace, **changes: Any) -> Any:
    """The act scroll grant at the current position with ``changes`` applied,
    installed although admission never issues it (an exact mode, an ordered
    sequence)."""
    ledger = authority.GrantLedger("test-session")
    base = best_effort_grant("act", {"action": dict(_WH_CURRENT)},
                             context=admission_context(issuer_instance_id=ledger.instance_id))
    with _hv_installed(dataclasses.replace(base, **changes), ledger, w) as context:
        yield context


def _wh_retire_while_preflighting(w: SimpleNamespace) -> None:
    _ck_while_preflighting(w, lambda: _ck_operation_retired(w))


def _wh_session(w: SimpleNamespace, tmp_path: Any, monkeypatch: Any, meanwhile: Any) -> DesktopSession:
    """The scroll session, its pointer resting inside the attached window."""
    w.pointer = _WH_INSIDE
    return _sc_session(w, tmp_path, monkeypatch, meanwhile)


#: refusal -> (grant context, what happens while the coordinate preflight runs, the code the wheel guard answers).
#: With no target the wheel is the scroll's first admission. The deadline passing during the preflight is the
#: shipped act route; the re-attach and the retirement are staged inside the validator; a missing grant, the
#: press_key grant (no wheel), an exact or ordered scroll grant are constructed contexts reaching the same guard.
_WH_REFUSALS = {
    "deadline_passed": (lambda w: _sc_grant(w, {"action": dict(_WH_CURRENT)}),
                        lambda w: _ck_while_preflighting(w, lambda: setattr(w, "clock", _CK_LATE)),
                        authority.AUTHORITY_EXPIRED),
    "host_reattached": (lambda w: _sc_grant(w, {"action": dict(_WH_CURRENT)}), _hv_reattach_during_preflight,
                        authority.AUTHORITY_DISPLACED),
    "operation_retired": (lambda w: _sc_grant(w, {"action": dict(_WH_CURRENT)}), _wh_retire_while_preflighting,
                          authority.AUTHORITY_CONSUMED),
    "no_operation_grant": (lambda w: _hv_grant(w, None), None, authority.AUTHORITY_MISSING),
    "press_key_grant": (lambda w: _sc_grant(w, _HV_PRESS_KEY), None, authority.AUTHORITY_EFFECT_UNLISTED),
    "forged_exact_grant": (lambda w: _wh_altered_grant(w, mode=authority.OperationMode.EXACT), None,
                           authority.ROUTE_UNQUALIFIED),
    "ordered_grant": (lambda w: _wh_altered_grant(w, sequence_policy=authority.SEQUENCE_ORDERED), None,
                      authority.AUTHORITY_SEQUENCE_VIOLATION),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("refusal", sorted(_WH_REFUSALS))
def test_scroll_wheel_refused_by_its_guard_is_never_dispatched(wheel_route, refusal, owner):
    """No target, so nothing is prepared: the coordinate preflight admits the
    current pointer position, then the wheel guard refuses ``pointer.wheel``
    before the wheel is entered. Under either ambient owner the request scope
    holds no mark, leg, row or unresolved record of it - no PRIMARY activity,
    no auxiliary activity and so no target revalidation owed - and every
    consumer reads the clean refusal it is: ``not_applied``, never
    dispatched, a receipt without uncertainty, a non-terminal agent
    postcondition. Clean is not a licence to replay: the envelope demands
    fresh admission and the spent grant refuses re-entry."""
    w = wheel_route
    grant, meanwhile, code = _WH_REFUSALS[refusal]
    if meanwhile is not None:
        meanwhile(w)
    with grant(w) as context:
        with _hv_request() as scope:
            run = _sc_scroll(w, owner=owner, action=_WH_CURRENT)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.wheels, run.ingress, run.wheel_ingress, w.pointer) == ([], [], None, None, _HV_START)
    assert run.coordinate_checks == [("scroll", [{"x": _HV_START[0], "y": _HV_START[1]}])]
    assert run.admissions == [(authority.POINTER_WHEEL, _SC_WHEEL_ROW, code)]
    error = run.error
    assert isinstance(error, AuthorityRefusedError) and error.code == code and error.outcome == "not_applied"
    assert _sc_route(error) == _SC_ROUTE
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_HV_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary, evidence.dispatched) == (NO, NO, NO)
    assert evidence.unresolved_effects is False and retry_safety(evidence) == (True, [])
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    assert run.entry["refusal"]["code"] == code and run.entry["input"] is None
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "after_dispatch" not in envelope["refusal"] and "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "not_applied", False, "not_applied")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by"), execution["unresolved_effects"]) == (
        True, None, False)
    assert _never_dispatched(published) is True
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    if context is not None:
        _ck_assert_clean_receipt(published)
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


#: refusal after a real target preparation -> (grant request, what happens while the pointer moves, refusal code,
#: positioning row role). The hover grant lists motion but no wheel (constructed); a re-attach or the deadline
#: passing during a real positioning reaches the wheel guard on the act scroll route.
_WH_PREFIX_REFUSALS = {
    "hover_grant_lists_no_wheel": (_WH_HOVER, None, authority.AUTHORITY_EFFECT_UNLISTED, authority.PRIMARY),
    "host_reattached_during_the_move": (
        None, lambda w: setattr(w, "generation", w.generation + 1), authority.AUTHORITY_DISPLACED,
        authority.PREPARATION),
    "deadline_passed_during_the_move": (
        None, lambda w: setattr(w, "clock", _CK_LATE), authority.AUTHORITY_EXPIRED, authority.PREPARATION),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_WH_PREFIX_REFUSALS))
def test_scroll_wheel_refused_after_its_target_preparation_keeps_only_the_real_prefix(wheel_route, case, owner):
    """The positioning is admitted and entered - real AUXILIARY pointer
    input - then the wheel's own admission refuses. The wheel adds nothing:
    no PRIMARY mark, no wheel leg or row, no unresolved wheel. The request is
    NOT clean, and nothing here says it is: the positioning's AUXILIARY mark,
    leg and applied row stand, the target must be revalidated, and the
    published request stays ``unknown`` over that one effect, terminal and
    never retry-safe."""
    w = wheel_route
    request, during, code, role = _WH_PREFIX_REFUSALS[case]
    if during is not None:
        w.during_move = lambda: during(w)
    with _sc_grant(w, request) as context:
        with _hv_request() as scope:
            run = _sc_scroll(w, owner=owner)
        published = _hv_publish(w, run, context, scope)
    assert (run.moves, run.wheels, run.wheel_ingress, w.pointer) == ([_SC_POINT], [], None, _SC_POINT)
    assert run.admissions == [(authority.POINTER_MOTION, _SC_PREP_ROW, _HV_ADMITTED),
                              (authority.POINTER_WHEEL, _SC_WHEEL_ROW, code)]
    error = run.error
    assert isinstance(error, AuthorityRefusedError) and error.code == code and error.outcome == "not_applied"
    assert _sc_route(error) == _SC_ROUTE
    preparation = run.ingress
    assert preparation is not None and preparation.marks == _SC_AUXILIARY_ONLY
    # The wheel: nothing of it. The positioning: all of it.
    assert (run.after.marks, run.after.legs, run.after.latched) == (_SC_AUXILIARY_ONLY, [_SC_PREP_LEG], False)
    assert run.after.ledger == [(_SC_PREP_ROW, role, authority.APPLIED, None)]
    evidence = run.after.evidence
    assert (evidence.primary, evidence.auxiliary, evidence.unresolved_effects) == (NO, YES, False)
    assert retry_safety(evidence) == (False, _WH_REVALIDATE)
    assert run.entry["outcome"] == "not_applied" and run.entry["refusal"]["code"] == code
    assert run.entry["input"] is None
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, True)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution["retry_blocked_by"]) == (
        False, False, _WH_REVALIDATE)
    assert _never_dispatched(published) is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    receipt = published["authorization"]
    assert receipt["applied_prefix"] == [1] and receipt["retry_safe"] is False
    assert receipt["uncertainty"] == {"cause": "refused_after_effect", "effects": [1]}
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("unknown", True)


def test_scroll_wheel_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(wheel_route):
    """The scroll grant's effect budget was spent by earlier wheel effects of
    the same operation, each through the shared guarded leg. The guard
    refuses this wheel before it is entered: its slice adds no mark, leg,
    row or unresolved record and spends nothing, while every earlier leg
    and applied row stays and still decides the request."""
    w = wheel_route
    with _sc_grant(w, {"action": dict(_WH_CURRENT)}) as context:
        with _hv_request() as scope:
            for _ in range(context.grant.max_effects):
                with win_helpers._guarded_leg("pyautogui.scroll", detail="earlier wheel"):
                    pass
            before = _hv_state(0)
            run = _sc_scroll(w, action=_WH_CURRENT)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert len(before.ledger) == context.grant.max_effects
    assert (run.wheels, run.wheel_ingress) == ([], None)
    assert run.admissions == [(authority.POINTER_WHEEL, _SC_WHEEL_ROW, authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED)]
    assert isinstance(run.error, AuthorityRefusedError) and run.error.outcome == "not_applied"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.after.evidence.unresolved_effects is False
    assert run.entry["outcome"] == "not_applied" and run.entry["input"] is None
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert {row[2] for row in whole.ledger} == {authority.APPLIED}
    assert whole.evidence.primary is YES and whole.evidence.unresolved_effects is False
    assert retry_safety(whole.evidence) == (False, ["requested_mutation_effect_unmeasured"])
    assert _never_dispatched(published) is False and published["execution"]["retry_safe"] is False
    receipt = published["authorization"]
    assert receipt["uncertainty"] == {"cause": "refused_after_effect",
                                      "effects": list(range(1, context.grant.max_effects + 1))}
    assert receipt["retry_safe"] is False


def _wh_earlier_scroll(action: Dict[str, Any], *, wheel_fault: Optional[str] = None,
                       move_fault: Optional[str] = None) -> Any:
    """An earlier scroll of the same operation that turned the wheel (or,
    with ``wheel_fault``, whose wheel failed once entered; or, with
    ``move_fault``, whose target positioning lost its reply - an unresolved
    record with no unknown mark - so the wheel never turned); the host then
    re-attaches during the next scroll's coordinate preflight."""
    def earlier(w: SimpleNamespace) -> None:
        w.wheel_fault, w.fault = wheel_fault, move_fault
        run = _sc_scroll(w, action=action)
        w.fault = None
        assert len(run.wheels) == (0 if move_fault else 1)
        assert run.ok is (wheel_fault is None and move_fault is None)
        _hv_reattach_during_preflight(w)

    return earlier


_WH_UNMEASURED = ["requested_mutation_effect_unmeasured"]

#: earlier activity -> (grant request, how, refusal code, its effect outcomes, latched, request auxiliary YES,
#:                      request unresolved, retry blockers, applied prefix)
_WH_EARLIER = {
    "auxiliary_applied": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_applied, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, True, False, _WH_REVALIDATE, [1]),
    "auxiliary_uncertain": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_uncertain, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.MAY_HAVE_APPLIED], True, True, False, _WH_REVALIDATE, [1]),
    "primary_key_applied": (
        _HV_PRESS_KEY, _hv_earlier_primary_key, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, False, False, _WH_UNMEASURED, [1]),
    "earlier_wheel_applied": (
        {"action": dict(_WH_CURRENT)}, _wh_earlier_scroll(_WH_CURRENT), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, False, False, _WH_UNMEASURED, [1]),
    "earlier_wheel_unresolved": (
        {"action": dict(_WH_CURRENT)}, _wh_earlier_scroll(_WH_CURRENT, wheel_fault="reply_lost"),
        authority.AUTHORITY_DISPLACED, [authority.APPLIED], False, False, True,
        _WH_UNMEASURED + ["unresolved_effects"], [1]),
    "earlier_targeted_scroll_applied": (
        None, _wh_earlier_scroll(_SC_ACTION), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED, authority.APPLIED], False, True, False, _WH_UNMEASURED, [1, 2]),
    "earlier_preparation_unresolved": (
        None, _wh_earlier_scroll(_SC_ACTION, move_fault="moved_reply_lost"), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, True, True, ["unresolved_effects"], [1]),
}


@pytest.mark.parametrize("earlier", sorted(_WH_EARLIER))
def test_scroll_wheel_refusal_after_earlier_activity_keeps_that_activity(wheel_route, earlier):
    """A wheel refused after the operation already acted is a clean miss
    for its own slice only. What came before - an auxiliary activation,
    applied or unresolved, an applied key press, an earlier scroll whose
    wheel turned or failed once entered, an earlier scroll that positioned
    the pointer too, or one whose positioning lost its reply - keeps its
    marks, legs, rows, latch, unresolved records, prefix and retry blockers:
    the request stays partial or uncertain, never clean and never
    retry-safe."""
    w = wheel_route
    request, prepare, code, outcomes, latched, auxiliary, unresolved, blockers, prefix = _WH_EARLIER[earlier]
    with _sc_grant(w, request) as context:
        with _hv_request() as scope:
            prepare(w)
            before, turned = _hv_state(0), len(w.wheels)
            run = _sc_scroll(w, action=_WH_CURRENT)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    # This wheel: never entered, never dispatched - a clean miss of its own.
    assert len(w.wheels) == turned and (run.wheels, run.wheel_ingress) == ([], None)
    assert run.admissions == [(authority.POINTER_WHEEL, _SC_WHEEL_ROW, code)]
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.after.evidence.unresolved_effects is False
    assert isinstance(run.error, AuthorityRefusedError) and run.entry["outcome"] == "not_applied"
    assert run.entry["input"] is None
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert [row[2] for row in whole.ledger] == outcomes and whole.latched is latched
    assert whole.evidence.dispatched is YES and (whole.evidence.auxiliary is YES) is auxiliary
    assert whole.evidence.unresolved_effects is unresolved
    assert retry_safety(whole.evidence) == (False, blockers)
    execution = published["execution"]
    assert (execution["auxiliary"]["dispatched"], execution["unresolved_effects"]) == (auxiliary, unresolved)
    assert (execution["retry_safe"], execution["retry_blocked_by"]) == (False, blockers)
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["retry_safe"] is False and receipt["applied_prefix"] == prefix


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_scroll_wheel_refused_by_the_operations_latch_adds_no_dispatch(wheel_route, owner):
    """Under the act scroll grant, an operation already latched by an
    unresolved activation refuses the wheel before it is entered. That
    refusal invoked nothing: no new mark, leg or unresolved record - the
    restriction, the earlier activity and its uncertainty stay exactly as
    they were, the raised restriction keeps its own ``unknown``, and the
    request reads PRIMARY or auxiliary activity only where the activation
    really was."""
    w = wheel_route
    with _sc_grant(w, {"action": dict(_WH_CURRENT)}) as context:
        with _hv_request() as scope:
            with pytest.raises(RuntimeError):
                _hv_activation(owner, fault="activation reply lost")
            before = _hv_state(0)
            assert before.latched
            run = _sc_scroll(w, action=_WH_CURRENT)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert (w.wheels, run.wheel_ingress) == ([], None)
    assert run.admissions == [(authority.POINTER_WHEEL, _SC_WHEEL_ROW, _HV_RESTRICTED)]
    assert isinstance(run.error, InputError) and run.error.outcome == "unknown"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.after.evidence.unresolved_effects is False
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert run.entry["outcome"] == "unknown"
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert (execution["retry_safe"], execution["unresolved_effects"]) == (False, False)
    receipt = published["authorization"]
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False


#: direction -> (amount asked, wheel primitive, signed delta): below one click the wheel still turns one.
_WH_DIRECTIONS = {
    "down": (3, "scroll", 3),
    "up": (2, "scroll", -2),
    "right": (4, "hscroll", 4),
    "left": (0, "hscroll", -1),
}


@pytest.mark.parametrize("prepared", [False, True])
@pytest.mark.parametrize("direction", sorted(_WH_DIRECTIONS))
def test_scroll_wheel_admitted_is_marked_before_it_is_entered(wheel_route, direction, prepared):
    """The wheel's admission returns: the wheel is entered exactly once with
    its direction's primitive and signed delta, where the pointer is (or at
    the prepared target), and at its ingress the scope already holds the
    admitted PRIMARY leg, its applied row and the PRIMARY mark - marked at
    invocation, never conditioned on the wheel's return. The legacy
    settlement and the coordinate receipt follow."""
    w = wheel_route
    amount, primitive, delta = _WH_DIRECTIONS[direction]
    base = _SC_ACTION if prepared else _WH_CURRENT
    action = {**base, "direction": direction, "amount": amount}
    wheel, point = f"pyautogui.{primitive}", _SC_POINT if prepared else _HV_START
    with _sc_grant(w, {"action": action}) as context:
        with _hv_request() as scope:
            run = _sc_scroll(w, action=action)
        published = _hv_publish(w, run, context, scope)
    assert run.ok and run.entry["status"] == "ok" and run.entry["outcome"] == "applied"
    assert run.wheels == [(primitive, delta, point)] and run.moves == ([_SC_POINT] if prepared else [])
    assert run.admissions[-1] == (authority.POINTER_WHEEL, f"{wheel}:", _HV_ADMITTED)
    turned = run.wheel_ingress
    assert turned is not None
    prefix_legs, prefix_rows = ([_SC_PREP_LEG], [(_SC_PREP_ROW, authority.PREPARATION, authority.APPLIED, None)]
                                ) if prepared else ([], [])
    assert turned.marks == {PRIMARY: (1, 0), AUXILIARY: (1, 0) if prepared else (0, 0)}
    assert turned.legs == prefix_legs + [(wheel, YES, PRIMARY)]
    assert turned.ledger == prefix_rows + [(f"{wheel}:", authority.PRIMARY, authority.APPLIED, None)]
    assert (turned.evidence.primary, turned.evidence.unresolved_effects) == (YES, False)
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (
        turned.marks, turned.legs, turned.ledger, False)
    receipt_in = run.entry["detail"]["input"]
    assert (receipt_in["action"], receipt_in["outcome"], receipt_in["dispatched"]) == ("scroll", "applied", True)
    assert receipt_in["resolved_screen"] == {"x": point[0], "y": point[1]}
    assert (published["outcome"], published["journal_certainty"]) == ("applied", "applied")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (True, prepared)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    receipt = published["authorization"]
    assert (receipt["uncertainty"], receipt["requested_mutation_applied"]) == (None, True)
    assert receipt["applied_prefix"] == ([1, 2] if prepared else [1])


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("prepared", [False, True])
def test_scroll_wheel_entered_then_failed_keeps_its_uncertainty(wheel_route, prepared, owner):
    """Past the guard the wheel is invoked, whatever it then does: when it
    fails once entered - its event perhaps already queued, its reply lost -
    its leg, its applied row and the mark taken before it was entered
    stand, the shipped catch escalates the wheel to ``unknown`` and records
    it unresolved, and the request is published ``unknown``, journalled
    ``unknown``, terminal and never retry-safe."""
    w = wheel_route
    action = _SC_ACTION if prepared else _WH_CURRENT
    w.wheel_fault = "reply_lost"
    with _sc_grant(w, {"action": dict(action)}) as context:
        with _hv_request() as scope:
            run = _sc_scroll(w, owner=owner, action=action)
        published = _hv_publish(w, run, context, scope)
    assert run.wheels == [("scroll", 3, _SC_POINT if prepared else _HV_START)]
    assert run.admissions[-1] == (authority.POINTER_WHEEL, _SC_WHEEL_ROW, _HV_ADMITTED)
    error = run.error
    assert type(error) is RuntimeError and _sc_route(error) == _SC_ROUTE
    # Marked at invocation: the mark is in the scope before the wheel is
    # entered; the catch adds the owner's unknown on top of it.
    ingress = {PRIMARY: (0, 0), AUXILIARY: (1 if prepared else 0, 0)}
    ingress[owner] = (ingress[owner][0] + 1, 0)
    turned = run.wheel_ingress
    assert turned is not None and turned.marks == ingress
    assert run.after.marks == {**ingress, owner: (ingress[owner][0], 1)} and not run.after.latched
    assert run.after.legs == ([_SC_PREP_LEG] if prepared else []) + [("pyautogui.scroll", YES, owner)]
    assert run.after.ledger[-1] == (_SC_WHEEL_ROW, authority.PRIMARY, authority.APPLIED, None)
    evidence = run.after.evidence
    assert evidence.dispatched is YES and evidence.unresolved_effects is True
    assert retry_safety(evidence)[0] is False and "unresolved_effects" in retry_safety(evidence)[1]
    assert run.entry["status"] == "error" and run.entry.get("refusal") is None
    execution = published["execution"]
    assert (execution["unresolved_effects"], execution["retry_safe"]) == (True, False)
    assert _never_dispatched(published) is False
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    receipt = published["authorization"]
    assert receipt["retry_safe"] is False and receipt["uncertainty"] is not None
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"], postcondition["retry_allowed"]) == (
        "unknown", True, False)


def test_scroll_wheel_refused_through_a_session_act_leaves_the_next_acts_unblocked(tmp_path, monkeypatch):
    """The whole shipped route: ``act`` admits a scroll at the current
    pointer position, the session's own coordinate preflight succeeds while
    the act deadline passes inside its HWND probe, and the wheel guard
    refuses. The response, its published execution facts, the receipt, the
    journal and the agent surface all read a refusal that touched nothing;
    the identical next ``act`` and a different one are each admitted afresh
    and turn the wheel once."""
    w = _wh_world(tmp_path, monkeypatch)
    session = _wh_session(w, tmp_path, monkeypatch, lambda s: setattr(w, "clock", _CK_LATE))
    request = {"command": "act", "mode": "best_effort", "observe": False, "action": dict(_WH_CURRENT)}
    try:
        response = session.process(dict(request))
        refused = (list(w.wheels), [tuple(row) for row in w.admissions], list(w.raised))
        identical = session.process(dict(request))
        different = session.process({**request, "action": dict(_WH_OTHER)})
    finally:
        session.close()
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal if r.get("type") == "dispatch_finished"]
    wheels, admissions, raised = refused
    assert wheels == [] and admissions == [(authority.POINTER_WHEEL, _SC_WHEEL_ROW, authority.AUTHORITY_EXPIRED)]
    assert raised and isinstance(raised[-1], AuthorityRefusedError)
    assert raised[-1].code == authority.AUTHORITY_EXPIRED and _sc_route(raised[-1])[-1] == "InputMixin.scroll"
    receipt, execution = response["authorization"], response["execution"]
    assert (response["outcome"], response["dispatched"], certainty[0]) == ("not_applied", False, "not_applied")
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by"), execution["unresolved_effects"]) == (
        True, None, False)
    assert _never_dispatched(response) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(response))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    assert w.wheels == [("scroll", 3, _WH_INSIDE), ("scroll", -1, _WH_INSIDE)]
    assert [tuple(row)[2] for row in w.admissions[1:]] == [_HV_ADMITTED, _HV_ADMITTED]
    assert (identical["outcome"], different["outcome"], certainty[1:]) == ("applied", "applied",
                                                                          ["applied", "applied"])


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_scroll_wheel_refused_over_the_mcp_transport_admits_the_identical_and_a_different_retry(
        tmp_path, monkeypatch, surface):
    """The in-process MCP JSON-RPC loop - ``McpSessionServer.serve`` over
    line streams, no subprocess or stdio pipe - on a WinBackend session: the
    act deadline passes inside the session's HWND probe and the wheel guard
    refuses. The reply publishes a scroll that touched nothing, so the
    server's replay guard keeps no unsafe mutation: the identical retry and a
    different scroll are each admitted afresh - neither is answered as a
    ``duplicate_mutation`` or ``prior_input_unknown`` replay - and each turns
    the wheel exactly once."""
    w = _wh_world(tmp_path, monkeypatch)
    session = _wh_session(w, tmp_path, monkeypatch, lambda s: setattr(w, "clock", _CK_LATE))
    server = McpSessionServer(session, tool_surface=surface)
    scroll = ("act", {"mode": "best_effort", "action": dict(_WH_CURRENT)})
    other = ("act", {"mode": "best_effort", "action": dict(_WH_OTHER)})
    try:
        frames = _ck_mcp(server, [scroll, scroll, other, ("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == [0, 1, 2, 3, 4]
    refused, identical, different = (_sc_reply(frames, index) for index in (1, 2, 3))
    assert [tuple(row) for row in w.admissions] == [
        (authority.POINTER_WHEEL, _SC_WHEEL_ROW, authority.AUTHORITY_EXPIRED),
        (authority.POINTER_WHEEL, _SC_WHEEL_ROW, _HV_ADMITTED),
        (authority.POINTER_WHEEL, _SC_WHEEL_ROW, _HV_ADMITTED)]
    assert w.wheels == [("scroll", 3, _WH_INSIDE), ("scroll", -1, _WH_INSIDE)]
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert_published_never_dispatched(refused, surface)
    assert "replay" not in identical and "replay" not in different
    assert (identical["outcome"], identical["dispatched"]) == ("applied", True)
    assert (different["outcome"], different["dispatched"]) == ("applied", True)


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_scroll_wheel_entered_then_failed_over_the_mcp_transport_still_forbids_replay(tmp_path, monkeypatch, surface):
    """A wheel that was entered and lost its reply stays an unsafe mutation
    on either MCP surface: the identical retry is answered as a
    ``duplicate_mutation`` and a different scroll as ``prior_input_unknown``,
    neither admitted nor run."""
    w = _wh_world(tmp_path, monkeypatch)
    w.wheel_fault = "reply_lost"
    session = _wh_session(w, tmp_path, monkeypatch, lambda s: None)
    server = McpSessionServer(session, tool_surface=surface)
    scroll = ("act", {"mode": "best_effort", "action": dict(_WH_CURRENT)})
    other = ("act", {"mode": "best_effort", "action": dict(_WH_OTHER)})
    try:
        frames = _ck_mcp(server, [scroll, scroll, other, ("close", {})])
    finally:
        if not session.closed:
            session.close()
    entered, identical, different = (_sc_reply(frames, index) for index in (1, 2, 3))
    assert [tuple(row) for row in w.admissions] == [(authority.POINTER_WHEEL, _SC_WHEEL_ROW, _HV_ADMITTED)]
    assert w.wheels == [("scroll", 3, _WH_INSIDE)]
    execution = entered["execution"]
    assert (entered["outcome"], execution["primary"]["dispatched"], execution["unresolved_effects"]) == (
        "unknown", True, True)
    assert execution["retry_safe"] is False
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)


def test_scroll_wheel_refused_after_a_real_target_preparation_over_the_agent_mcp_transport_still_forbids_replay(
        tmp_path, monkeypatch):
    """On the agent MCP surface a scroll whose positioning really moved the
    pointer before the deadline refused its wheel is not a clean miss: the
    reply stays ``unknown`` over that positioning, so the identical retry is
    answered as a ``duplicate_mutation`` and a different scroll as
    ``prior_input_unknown``, neither admitted nor run."""
    w = _wh_world(tmp_path, monkeypatch)
    w.during_move = lambda: setattr(w, "clock", _CK_LATE)
    session = _wh_session(w, tmp_path, monkeypatch, lambda s: None)
    server = McpSessionServer(session, tool_surface="agent")
    scroll = ("act", {"mode": "best_effort", "action": dict(_SC_ACTION)})
    other = ("act", {"mode": "best_effort", "action": dict(_WH_OTHER)})
    try:
        frames = _ck_mcp(server, [scroll, scroll, other, ("close", {})])
    finally:
        if not session.closed:
            session.close()
    refused, identical, different = (_sc_reply(frames, index) for index in (1, 2, 3))
    assert [tuple(row) for row in w.admissions] == [
        (authority.POINTER_MOTION, _SC_PREP_ROW, _HV_ADMITTED),
        (authority.POINTER_WHEEL, _SC_WHEEL_ROW, authority.AUTHORITY_EXPIRED)]
    assert (w.moves, w.wheels) == ([_SC_POINT], [])
    assert (refused["outcome"], refused["dispatched"]) == ("unknown", True)
    postcondition = refused["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["retry_allowed"], postcondition["terminal"]) == (
        "unknown", False, True)
    # The receipt behind that verdict - the positioning dispatched, the
    # wheel not - is whole on the session journal.
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    execution = next(row["response_projection"]["execution"] for row in journal
                     if row.get("command") == "act" and "response_projection" in row)
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, True)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution["retry_blocked_by"]) == (
        False, False, _WH_REVALIDATE)
    receipt = live_execution(refused, execution, "agent")
    assert receipt is None or receipt == execution
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)


# ── type_text: the raw typing admission ─────────────────────────


_TT_TEXT = "hello"
_TT_ACTION = {"type": "type_text", "text": _TT_TEXT}
_TT_OTHER = {"type": "type_text", "text": "world"}
_TT_GRANT = {"action": dict(_TT_ACTION)}
_TT_HOVER = {"action": {"type": "hover", "coords": list(_HV_POINT)}}
_TT_TYPE = ("type", {"query": {"name": "Editor"}, "text": _TT_TEXT})
_TT_LEG = "pyautogui.typewrite"
_TT_ROW = "pyautogui.typewrite:type_text"
_TT_FAILED = "type_text_failed_after_invocation"
_TT_INTERVAL = 0.01
_TT_ROUTE = ["Executor._run_one", "Executor._act_type_text", "InputMixin.type_text"]
_TT_UNMEASURED = ["requested_mutation_effect_unmeasured"]


def _tt_pyautogui(w: SimpleNamespace) -> types.ModuleType:
    """The OS keyboard boundary. ``typewrite`` records each call (text,
    interval), reads the request scope at its ingress and delivers the text
    key by key - or, once entered, fails (``w.type_fault``, one-shot) before
    any key was delivered, after a partial delivery, or after every key with
    its reply lost."""
    module = types.ModuleType("pyautogui")

    def typewrite(text: str, interval: float = 0.0) -> None:
        w.typed.append((text, interval))
        if w.type_ingress is None and current_scope() is not None:
            w.type_ingress = _hv_state(w.since, ordered=True)
        fault, w.type_fault = w.type_fault, None
        if fault == "before_delivery":
            raise RuntimeError("typewrite failed before any key was delivered")
        if fault == "partial_delivery":
            w.delivered += text[:2]
            raise RuntimeError("typewrite failed after a partial delivery")
        w.delivered += text
        if fault == "delivered_reply_lost":
            raise RuntimeError("typewrite delivered every key and its reply was lost")

    setattr(module, "typewrite", typewrite)
    return module


def _tt_acquiring(w: SimpleNamespace, monkeypatch: Any) -> None:
    """``InputMixin.type_text`` acquires ``pyautogui`` lazily, by an import
    in its own frame. Each such acquisition is recorded with the admissions
    asked before it and the request scope at that moment; then
    ``w.during_acquisition`` happens (one-shot), and ``w.acquisition_fault``
    is raised (one-shot) as a failing import would raise it."""
    importing = builtins.__import__

    def acquiring(name: str, *args: Any, **kwargs: Any) -> Any:
        frame = inspect.currentframe()
        caller = frame.f_back if frame is not None else None
        if name == "pyautogui" and caller is not None and caller.f_code is InputMixin.type_text.__code__:
            w.acquisitions.append((len(w.admissions), _hv_state(w.since) if current_scope() is not None else None))
            change, w.during_acquisition = w.during_acquisition, None
            if change is not None:
                change()
            fault, w.acquisition_fault = w.acquisition_fault, None
            if fault is not None:
                raise fault
        return importing(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", acquiring)


def _tt_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The click seams (admission observer, authority clock offset by
    ``w.clock``) with a ``pyautogui`` that types, its observed lazy
    acquisition, and the unresolved records ``input.py`` writes, by reason."""
    w = _ck_world(tmp_path, monkeypatch)
    w.typed, w.delivered, w.type_fault, w.type_ingress, w.unresolved = [], "", None, None, []
    w.acquisitions, w.during_acquisition, w.acquisition_fault = [], None, None
    monkeypatch.setitem(sys.modules, "pyautogui", _tt_pyautogui(w))
    _tt_acquiring(w, monkeypatch)
    record = win_input.record_unresolved

    def recording(reason: str) -> None:
        w.unresolved.append(reason)
        record(reason)

    monkeypatch.setattr(win_input, "record_unresolved", recording)
    return w


@pytest.fixture
def type_text_route(tmp_path, monkeypatch):
    """A ``type_text`` route: the executor over a real WinBackend."""
    w = _tt_world(tmp_path, monkeypatch)
    w.backend = _HvBackend()
    _hv_keep(w, w.backend, "type_text")
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _tt_type(w: SimpleNamespace, *, owner: Any = None, action: Optional[Dict[str, Any]] = None) -> SimpleNamespace:
    """One ``type_text`` action, validated and run by the executor as the
    session hands it over, inside the current request scope: its verdict (the
    trace entry), what ``type_text`` raised, the acquisitions, admissions,
    keyboard calls and unresolved records it caused, the scope at
    ``typewrite``'s ingress, and the scope's slice after it."""
    step = validate_script({"actions": [dict(action or _TT_ACTION)]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.type_ingress, w.raised = len(scope), None, []
    asked, typed, acquired, unresolved = len(w.admissions), len(w.typed), len(w.acquisitions), len(w.unresolved)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(step, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[0] if w.raised else None,
                           acquisitions=[(before - asked, at) for before, at in w.acquisitions[acquired:]],
                           admissions=[tuple(row) for row in w.admissions[asked:]], typed=w.typed[typed:],
                           unresolved=w.unresolved[unresolved:], ingress=w.type_ingress, after=_hv_state(w.since))


def _tt_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {Executor._run_one.__code__: "Executor._run_one",
             Executor._act_type_text.__code__: "Executor._act_type_text",
             InputMixin.type_text.__code__: "InputMixin.type_text"}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


def _tt_grant(w: SimpleNamespace, request: Optional[Dict[str, Any]] = None, operation: str = "act", **kw: Any) -> Any:
    """The shipped best-effort act type_text grant, unless another request is named."""
    return _hv_grant(w, operation, request if request is not None else dict(_TT_GRANT), **kw)


@contextlib.contextmanager
def _tt_altered_grant(w: SimpleNamespace, **changes: Any) -> Any:
    """The act type_text grant with ``changes`` applied, installed although
    admission never issues it (an exact mode, an ordered sequence)."""
    ledger = authority.GrantLedger("test-session")
    base = best_effort_grant("act", dict(_TT_GRANT), context=admission_context(issuer_instance_id=ledger.instance_id))
    with _hv_installed(dataclasses.replace(base, **changes), ledger, w) as context:
        yield context


def _tt_at_acquisition(w: SimpleNamespace, nth: int, change: Any) -> None:
    """``change`` happens once, during the ``nth`` next acquisition."""
    def armed(remaining: int) -> Any:
        if remaining == 1:
            return change
        return lambda: setattr(w, "during_acquisition", armed(remaining - 1))

    w.during_acquisition = armed(nth)


def _tt_session(w: SimpleNamespace, tmp_path: Any, monkeypatch: Any) -> DesktopSession:
    """A session over a real WinBackend attached to HWND 99 (its native
    topology reads stood in for by ``_hv_topology``)."""
    backend = _HvBackend()
    backend._window = SimpleNamespace(NativeWindowHandle=99)
    _hv_keep(w, backend, "type_text")
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    _hv_topology(session, monkeypatch, lambda: None)
    return session


def _tt_journal(tmp_path: Any) -> list[str]:
    rows = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    return [r["outcome_certainty"] for r in rows if r.get("type") == "dispatch_finished"]


#: refusal -> (grant context, what happens while ``type_text`` acquires ``pyautogui``, the code the typing
#: guard answers). The act deadline passing, the host re-attaching, the provider instance being replaced and
#: the operation being retired happen during that lazy acquisition - after the act's admission, before the
#: typing guard; a missing grant, the press_key and hover grants (no keyboard text), an exact or ordered
#: type_text grant are constructed contexts reaching the same guard.
_TT_REFUSALS = {
    "deadline_passed": (_tt_grant, lambda w: setattr(w, "clock", _CK_LATE), authority.AUTHORITY_EXPIRED),
    "host_reattached": (_tt_grant, lambda w: setattr(w, "generation", w.generation + 1),
                        authority.AUTHORITY_DISPLACED),
    "provider_replaced": (lambda w: _tt_grant(w, provider_generation=1),
                          lambda w: setattr(w, "provider_generation", w.provider_generation + 1),
                          authority.AUTHORITY_STALE),
    "operation_retired": (_tt_grant, _ck_operation_retired, authority.AUTHORITY_CONSUMED),
    "no_operation_grant": (lambda w: _hv_grant(w, None), None, authority.AUTHORITY_MISSING),
    "press_key_grant": (lambda w: _tt_grant(w, _HV_PRESS_KEY), None, authority.AUTHORITY_EFFECT_UNLISTED),
    "hover_grant": (lambda w: _tt_grant(w, _TT_HOVER), None, authority.AUTHORITY_EFFECT_UNLISTED),
    "forged_exact_grant": (lambda w: _tt_altered_grant(w, mode=authority.OperationMode.EXACT), None,
                           authority.ROUTE_UNQUALIFIED),
    "ordered_grant": (lambda w: _tt_altered_grant(w, sequence_policy=authority.SEQUENCE_ORDERED), None,
                      authority.AUTHORITY_SEQUENCE_VIOLATION),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("refusal", sorted(_TT_REFUSALS))
def test_type_text_refused_by_its_guard_is_never_dispatched(type_text_route, refusal, owner):
    """``pyautogui`` is acquired, then the typing guard refuses
    ``keyboard.text`` before ``typewrite`` is entered. Under either ambient
    owner the request scope holds nothing of it - no mark, sure or unknown,
    no leg, row or unresolved record - and the refusal reaches the executor
    as itself: the typed ``AuthorityRefusedError`` with its code and
    ``not_applied``, never re-wrapped as a typing failure. Every consumer
    reads the clean refusal it is: ``not_applied``, never dispatched,
    journalled ``not_applied``, a receipt without uncertainty, no
    revalidation owed, a non-terminal agent postcondition. Clean is not a
    licence to replay: the envelope demands fresh admission and the spent
    grant refuses re-entry."""
    w = type_text_route
    grant, during, code = _TT_REFUSALS[refusal]
    if during is not None:
        w.during_acquisition = lambda: during(w)
    with grant(w) as context:
        with _hv_request() as scope:
            run = _tt_type(w, owner=owner)
            evidence = scope.evidence()
        published = _hv_publish(w, run, context, scope)
    assert (run.typed, w.delivered, run.ingress, run.unresolved) == ([], "", None, [])
    # Acquired once, first: nothing was asked, marked or recorded before it.
    ((asked, acquiring),) = run.acquisitions
    assert asked == 0 and (acquiring.marks, acquiring.legs) == (_HV_NOTHING, [])
    assert run.admissions == [(authority.KEYBOARD_TEXT, _TT_ROW, code)]
    error = run.error
    assert type(error) is AuthorityRefusedError and (error.code, error.outcome) == (code, "not_applied")
    assert _tt_route(error) == _TT_ROUTE
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_HV_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary, evidence.dispatched) == (NO, NO, NO)
    assert evidence.unresolved_effects is False and retry_safety(evidence) == (True, [])
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    assert run.entry["refusal"]["code"] == code and run.entry["input"] is None
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "after_dispatch" not in envelope["refusal"] and "fresh admission" in envelope["next"]["reason"]
    assert (published["outcome"], published["dispatched"], published["journal_certainty"]) == (
        "not_applied", False, "not_applied")
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by"), execution["unresolved_effects"]) == (
        True, None, False)
    assert _never_dispatched(published) is True
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    if context is not None:
        _ck_assert_clean_receipt(published)
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_type_text_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(type_text_route, owner):
    """The type_text grant's effect budget was spent by earlier typing of the
    same operation, each through the shared guarded leg into ``typewrite``.
    The guard refuses this typing before ``typewrite`` is entered: no entry
    past the budget, and its slice adds no mark, leg, row or unresolved
    record and spends nothing, while every earlier leg and applied row stays
    and still decides the request."""
    w = type_text_route
    module = sys.modules["pyautogui"]
    with _tt_grant(w) as context:
        with _hv_request() as scope:
            for _ in range(context.grant.max_effects):
                with win_helpers._guarded_leg(_TT_LEG, detail="earlier typing", material={"text": _TT_TEXT}):
                    getattr(module, "typewrite")(_TT_TEXT, interval=_TT_INTERVAL)
            before, entered = _hv_state(0), len(w.typed)
            run = _tt_type(w, owner=owner)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert entered == context.grant.max_effects == len(before.ledger) and len(w.typed) == entered
    assert (run.typed, run.ingress, run.unresolved) == ([], None, [])
    assert run.admissions == [(authority.KEYBOARD_TEXT, _TT_ROW, authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED)]
    assert type(run.error) is AuthorityRefusedError and run.error.outcome == "not_applied"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.after.evidence.unresolved_effects is False
    assert run.entry["outcome"] == "not_applied" and run.entry["input"] is None
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert {row[2] for row in whole.ledger} == {authority.APPLIED}
    assert whole.evidence.primary is YES and whole.evidence.unresolved_effects is False
    assert retry_safety(whole.evidence) == (False, _TT_UNMEASURED)
    assert _never_dispatched(published) is False and published["execution"]["retry_safe"] is False
    receipt = published["authorization"]
    assert receipt["uncertainty"] == {"cause": "refused_after_effect",
                                      "effects": list(range(1, context.grant.max_effects + 1))}
    assert receipt["retry_safe"] is False


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_type_text_refused_by_the_operations_latch_adds_no_dispatch(type_text_route, owner):
    """Under the act type_text grant, an operation already latched by an
    unresolved activation refuses the typing before ``typewrite`` is
    entered. That refusal invoked nothing: no new mark, leg or unresolved
    record - the restriction, the earlier activity and its uncertainty stay
    exactly as they were, the raised restriction keeps its own ``unknown``
    instead of being re-wrapped as a typing failure, and the request reads
    PRIMARY or auxiliary activity only where the activation really was."""
    w = type_text_route
    with _tt_grant(w) as context:
        with _hv_request() as scope:
            with pytest.raises(RuntimeError):
                _hv_activation(owner, fault="activation reply lost")
            before = _hv_state(0)
            assert before.latched
            run = _tt_type(w, owner=owner)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    assert (w.typed, run.ingress, run.unresolved) == ([], None, [])
    assert run.admissions == [(authority.KEYBOARD_TEXT, _TT_ROW, _HV_RESTRICTED)]
    assert type(run.error) is InputError and run.error.outcome == "unknown"
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.after.evidence.unresolved_effects is False
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert run.entry["outcome"] == "unknown"
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert (execution["retry_safe"], execution["unresolved_effects"]) == (False, False)
    receipt = published["authorization"]
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False


def _tt_earlier_typing(*, owner: Any = None, fault: Optional[str] = None, acquisition: Any = None,
                       then: Any = None) -> Any:
    """An earlier ``type_text`` of the same operation - typed (under
    ``owner``), entered and then failed (``fault``), or failed while
    acquiring ``pyautogui`` (``acquisition`` raised) - after which ``then``
    happens during the next acquisition (unless named, the host re-attaches)."""
    def earlier(w: SimpleNamespace) -> None:
        w.type_fault = fault
        w.acquisition_fault = acquisition() if acquisition is not None else None
        run = _tt_type(w, owner=owner)
        assert len(run.typed) == (0 if acquisition is not None else 1)
        assert run.ok is (fault is None and acquisition is None)
        change = then if then is not None else (lambda w: setattr(w, "generation", w.generation + 1))
        w.during_acquisition = lambda: change(w)

    return earlier


#: earlier activity -> (grant request, how, refusal code, its effect outcomes, latched, request primary,
#:                      request auxiliary, request unresolved, retry blockers, applied prefix). None: unknown.
_TT_EARLIER = {
    "auxiliary_applied": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_applied, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, NO, YES, False, _DG_REVALIDATE, [1]),
    "auxiliary_uncertain": (
        _HV_PRESS_KEY, _hv_earlier_auxiliary_uncertain, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.MAY_HAVE_APPLIED], True, NO, YES, False, _DG_REVALIDATE, [1]),
    "primary_key_applied": (
        _HV_PRESS_KEY, _hv_earlier_primary_key, authority.AUTHORITY_EFFECT_UNLISTED,
        [authority.APPLIED], False, YES, NO, False, _TT_UNMEASURED, [1]),
    "earlier_typing_applied": (
        None, _tt_earlier_typing(), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, YES, NO, False, _TT_UNMEASURED, [1]),
    "earlier_auxiliary_typing_applied": (
        None, _tt_earlier_typing(owner=AUXILIARY), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, NO, YES, False, _DG_REVALIDATE, [1]),
    "earlier_typing_reply_lost": (
        None, _tt_earlier_typing(fault="delivered_reply_lost"), authority.AUTHORITY_DISPLACED,
        [authority.APPLIED], False, YES, NO, True, _TT_UNMEASURED + ["unresolved_effects"], [1]),
    "earlier_acquisition_failed": (
        None, _tt_earlier_typing(acquisition=lambda: RuntimeError("pyautogui failed while loading"),
                                 then=lambda w: setattr(w, "clock", _CK_LATE)),
        authority.AUTHORITY_EXPIRED, [], False, None, NO, True, ["primary_invocation_unknown", "unresolved_effects"],
        []),
}


@pytest.mark.parametrize("earlier", sorted(_TT_EARLIER))
def test_type_text_refusal_after_earlier_activity_keeps_that_activity(type_text_route, earlier):
    """A typing refused after the operation already acted is a clean miss for
    its own slice only. What came before - an auxiliary activation, applied
    or unresolved, an applied key press, earlier typing that was applied
    (under either owner) or entered and lost its reply, or an earlier
    typing whose acquisition failed - keeps its marks, legs, rows, latch,
    unresolved records, prefix and retry blockers: the request stays partial
    or uncertain, never clean and never retry-safe."""
    w = type_text_route
    request, prepare, code, outcomes, latched, primary, auxiliary, unresolved, blockers, prefix = (
        _TT_EARLIER[earlier])
    with _tt_grant(w, request) as context:
        with _hv_request() as scope:
            prepare(w)
            before, typed, recorded = _hv_state(0), len(w.typed), len(w.unresolved)
            run = _tt_type(w)
            whole = _hv_state(0)
        published = _hv_publish(w, run, context, scope)
    # This typing: never entered, never dispatched - a clean miss of its own.
    assert len(w.typed) == typed and (run.typed, run.ingress, run.unresolved) == ([], None, [])
    assert len(w.unresolved) == recorded
    assert run.admissions == [(authority.KEYBOARD_TEXT, _TT_ROW, code)]
    assert type(run.error) is AuthorityRefusedError and run.error.code == code
    assert (run.after.marks, run.after.legs) == (_HV_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert run.after.evidence.unresolved_effects is False
    assert run.entry["outcome"] == "not_applied" and run.entry["input"] is None
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert [row[2] for row in whole.ledger] == outcomes and whole.latched is latched
    assert (whole.evidence.primary, whole.evidence.auxiliary) == (primary, auxiliary)
    assert whole.evidence.unresolved_effects is unresolved
    assert retry_safety(whole.evidence) == (False, blockers)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (primary, auxiliary)
    assert (execution["unresolved_effects"], execution["retry_safe"], execution["retry_blocked_by"]) == (
        unresolved, False, blockers)
    assert _never_dispatched(published) is False
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert postcondition["retry_allowed"] is False
    receipt = published["authorization"]
    assert receipt["applied_prefix"] == prefix
    if prefix:
        assert receipt["retry_safe"] is False and receipt["uncertainty"]["effects"] == prefix


#: case -> what typewrite receives, exactly
_TT_TEXTS = {"word": _TT_TEXT, "empty": "", "two_lines": "first line\nsecond line"}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_TT_TEXTS))
def test_type_text_admitted_is_marked_before_it_is_entered(type_text_route, case, owner):
    """Acquired, then admitted: ``typewrite`` is entered exactly once with
    the requested text, unchanged, at ``interval=0.01``, and at its ingress
    the scope already holds the admitted leg (the caller's ownership), its
    applied PRIMARY row and the caller's mark - marked at invocation, never
    conditioned on ``typewrite``'s return. ``type_text`` returns ``"type"``
    and the request reads the typing it was."""
    w = type_text_route
    text = _TT_TEXTS[case]
    action = {"type": "type_text", "text": text}
    with _tt_grant(w, {"action": dict(action)}) as context:
        with _hv_request() as scope:
            run = _tt_type(w, owner=owner, action=action)
        published = _hv_publish(w, run, context, scope)
    assert run.ok and run.entry["status"] == "ok" and run.entry["outcome"] == "applied"
    assert (run.entry["method"], run.entry["detail"]["method"], run.entry["detail"]["length"]) == (
        "type", "type", len(text))
    assert run.typed == [(text, _TT_INTERVAL)] and w.delivered == text and run.unresolved == []
    ((asked, _),) = run.acquisitions
    assert asked == 0 and run.admissions == [(authority.KEYBOARD_TEXT, _TT_ROW, _HV_ADMITTED)]
    entered = run.ingress
    assert entered is not None
    marked = {PRIMARY: (0, 0), AUXILIARY: (0, 0), owner: (1, 0)}
    assert entered.marks == marked and entered.legs == [(_TT_LEG, YES, owner)]
    assert entered.ledger == [(_TT_ROW, authority.PRIMARY, authority.APPLIED, None)]
    assert entered.evidence.dispatched is YES and entered.evidence.unresolved_effects is False
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (
        marked, entered.legs, entered.ledger, False)
    assert (published["outcome"], published["dispatched"]) == ("applied", True)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert execution["unresolved_effects"] is False and _never_dispatched(published) is False
    receipt = published["authorization"]
    assert (receipt["uncertainty"], receipt["requested_mutation_applied"], receipt["applied_prefix"]) == (
        None, True, [1])


#: case -> (ambient owner, the grant's operation and request). Keyboard text is a PRIMARY effect of every grant
#: listing it, so its row is PRIMARY whoever calls: the grant decides the role, never the scope.
_TT_OWNERSHIP = {
    "primary_owner_type_grant": (PRIMARY, _TT_TYPE),
    "auxiliary_owner_type_grant": (AUXILIARY, _TT_TYPE),
    "primary_owner_enter_text_grant": (
        PRIMARY, ("act", {"action": {"type": "enter_text", "name": "Editor", "text": _TT_TEXT}})),
    "primary_owner_set_text_grant": (
        PRIMARY, ("act", {"action": {"type": "set_text", "name": "Editor", "text": _TT_TEXT}})),
}


@pytest.mark.parametrize("case", sorted(_TT_OWNERSHIP))
def test_type_text_admitted_keeps_ambient_ownership_and_the_grants_effect_role(type_text_route, case):
    """Ownership is the caller's: inside an auxiliary scope the typing leg
    and its mark are AUXILIARY, otherwise PRIMARY - never hardcoded. The
    grant, not the scope, selects the row's role."""
    w = type_text_route
    owner, (operation, request) = _TT_OWNERSHIP[case]
    with _tt_grant(w, request, operation):
        with _hv_request():
            run = _tt_type(w, owner=owner)
    assert run.ok and run.typed == [(_TT_TEXT, _TT_INTERVAL)]
    entered = run.ingress
    assert entered is not None and entered.marks == {PRIMARY: (0, 0), AUXILIARY: (0, 0), owner: (1, 0)}
    assert entered.legs == [(_TT_LEG, YES, owner)]
    assert entered.ledger == [(_TT_ROW, authority.PRIMARY, authority.APPLIED, None)]


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_type_text_admitted_records_its_mark_after_its_admitted_leg(type_text_route, owner):
    """Representation only - the authorized source shape, not a
    consumer-visible fact: at ``typewrite``'s ingress the scope holds the
    admitted YES leg first and the caller's mark after it (``_dispatch_leg``
    -> mark -> typewrite)."""
    w = type_text_route
    with _tt_grant(w):
        with _hv_request():
            run = _tt_type(w, owner=owner)
    assert run.ok and run.ingress is not None and run.ingress.order == ["leg", "mark"]


#: fault -> (what reached the desktop, what typewrite raised)
_TT_FAULTS = {
    "before_delivery": ("", "typewrite failed before any key was delivered"),
    "partial_delivery": (_TT_TEXT[:2], "typewrite failed after a partial delivery"),
    "delivered_reply_lost": (_TT_TEXT, "typewrite delivered every key and its reply was lost"),
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("fault", sorted(_TT_FAULTS))
def test_type_text_entered_then_failed_keeps_its_uncertainty(type_text_route, fault, owner):
    """Past the guard ``typewrite`` is invoked, whatever it then does: when
    it fails once entered - before any key, after a partial delivery, or
    after every key with its reply lost - its leg, its applied row and the
    mark taken before it was entered stand, and the shipped catch escalates
    the typing to ``unknown``, records it unresolved
    (``type_text_failed_after_invocation``) and raises ``type_text failed``
    with the provider's error as its cause. The request is published and
    journalled ``unknown``, terminal and never retry-safe."""
    w = type_text_route
    delivered, message = _TT_FAULTS[fault]
    w.type_fault = fault
    with _tt_grant(w) as context:
        with _hv_request() as scope:
            run = _tt_type(w, owner=owner)
        published = _hv_publish(w, run, context, scope)
    assert run.typed == [(_TT_TEXT, _TT_INTERVAL)] and w.delivered == delivered
    assert run.admissions == [(authority.KEYBOARD_TEXT, _TT_ROW, _HV_ADMITTED)]
    error = run.error
    assert type(error) is RuntimeError and str(error) == f"type_text failed: {message}"
    assert type(error.__cause__) is RuntimeError and str(error.__cause__) == message
    assert _tt_route(error) == _TT_ROUTE
    entered = run.ingress
    marked = {PRIMARY: (0, 0), AUXILIARY: (0, 0), owner: (1, 0)}
    assert entered is not None and entered.marks == marked
    assert run.after.marks == {**marked, owner: (1, 1)} and not run.after.latched
    assert run.after.legs == [(_TT_LEG, YES, owner)]
    assert run.after.ledger == [(_TT_ROW, authority.PRIMARY, authority.APPLIED, None)]
    assert run.unresolved == [_TT_FAILED]
    evidence = run.after.evidence
    assert evidence.dispatched is YES and evidence.unresolved_effects is True
    safe, blockers = retry_safety(evidence)
    assert safe is False and "unresolved_effects" in blockers
    assert run.entry["status"] == "error" and run.entry.get("refusal") is None
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    execution = published["execution"]
    assert (execution["unresolved_effects"], execution["retry_safe"]) == (True, False)
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["retry_safe"] is False and receipt["uncertainty"] is not None
    postcondition = _project_agent_result("act", json.loads(json.dumps(published, default=str)))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"], postcondition["retry_allowed"]) == (
        "unknown", True, False)


def _tt_module_unavailable(w: SimpleNamespace) -> type:
    """``pyautogui`` cannot be imported: the import system itself refuses."""
    w.monkeypatch.setitem(sys.modules, "pyautogui", None)
    return ModuleNotFoundError


def _tt_module_fails_while_loading(w: SimpleNamespace) -> type:
    """``pyautogui`` raises while it loads."""
    w.acquisition_fault = RuntimeError("pyautogui failed while loading: display unavailable")
    return RuntimeError


#: how the lazy acquisition fails -> sets it up and names what the acquisition raises
_TT_ACQUISITION_FAILURES = {
    "module_unavailable": _tt_module_unavailable,
    "module_fails_while_loading": _tt_module_fails_while_loading,
}


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
@pytest.mark.parametrize("case", sorted(_TT_ACQUISITION_FAILURES))
def test_type_text_acquisition_failure_keeps_its_shipped_record(type_text_route, case, owner):
    """NOT repaired here, and pinned as it is: the lazy acquisition of
    ``pyautogui`` comes first and keeps its own shipped escalation. When it
    fails - the module unavailable, or raising while it loads - no admission
    is asked and ``typewrite`` is never entered, yet the failure is still
    recorded the way it always was: the caller's unknown mark (no sure mark,
    no leg, no row), an unresolved ``type_text_failed_after_invocation``
    record, and ``type_text failed`` raised with the acquisition's error as
    its cause."""
    w = type_text_route
    raised = _TT_ACQUISITION_FAILURES[case](w)
    with _tt_grant(w) as context:
        with _hv_request() as scope:
            run = _tt_type(w, owner=owner)
        published = _hv_publish(w, run, context, scope)
    assert (run.typed, run.ingress, run.admissions) == ([], None, [])
    assert len(run.acquisitions) == 1
    error = run.error
    assert type(error) is RuntimeError and type(error.__cause__) is raised
    assert str(error) == f"type_text failed: {error.__cause__}" and _tt_route(error) == _TT_ROUTE
    assert run.after.marks == {PRIMARY: (0, 0), AUXILIARY: (0, 0), owner: (0, 1)}
    assert (run.after.legs, run.after.ledger, run.after.latched) == ([], [], False)
    assert run.unresolved == [_TT_FAILED] and run.after.evidence.unresolved_effects is True
    assert run.entry["outcome"] == ("unknown" if owner == PRIMARY else "not_applied")
    assert published["journal_certainty"] == "unknown" and published["execution"]["retry_safe"] is False


def test_type_text_acquisition_interrupted_records_nothing_and_propagates(type_text_route):
    """Pinned as it is: a ``BaseException`` while ``pyautogui`` is acquired
    is outside the acquisition's escalation - it propagates as itself, and
    nothing is admitted, marked or recorded."""
    w = type_text_route
    w.acquisition_fault = KeyboardInterrupt("interrupted while loading pyautogui")
    with _tt_grant(w):
        with _hv_request():
            with pytest.raises(KeyboardInterrupt):
                w.backend.type_text(text=_TT_TEXT)
            after = _hv_state(0)
    assert (w.typed, w.admissions, w.unresolved, len(w.acquisitions)) == ([], [], [], 1)
    assert (after.marks, after.legs, after.ledger) == (_HV_NOTHING, [], [])


def test_type_text_refused_through_a_session_act_leaves_the_next_acts_unblocked(tmp_path, monkeypatch):
    """The whole shipped route: ``act`` admits the typing, the act deadline
    passes while ``type_text`` acquires ``pyautogui``, and the typing guard
    refuses. The response, its published execution facts, the receipt, the
    journal and the agent surface all read a refusal that touched nothing;
    the identical next ``act`` and a different one are each admitted afresh,
    under their own grants, and type once."""
    w = _tt_world(tmp_path, monkeypatch)
    session = _tt_session(w, tmp_path, monkeypatch)
    w.during_acquisition = lambda: setattr(w, "clock", _CK_LATE)
    request = {"command": "act", "mode": "best_effort", "observe": False, "action": dict(_TT_ACTION)}
    try:
        response = session.process(dict(request))
        refused = (list(w.typed), [tuple(row) for row in w.admissions], list(w.raised), list(w.unresolved))
        identical = session.process(dict(request))
        different = session.process({**request, "action": dict(_TT_OTHER)})
    finally:
        session.close()
    certainty = _tt_journal(tmp_path)
    typed, admissions, raised, unresolved = refused
    assert (typed, unresolved) == ([], [])
    assert admissions == [(authority.KEYBOARD_TEXT, _TT_ROW, authority.AUTHORITY_EXPIRED)]
    assert raised and type(raised[-1]) is AuthorityRefusedError and raised[-1].code == authority.AUTHORITY_EXPIRED
    assert _tt_route(raised[-1])[-1] == "InputMixin.type_text"
    receipt, execution = response["authorization"], response["execution"]
    assert (response["outcome"], response["dispatched"], certainty[0]) == ("not_applied", False, "not_applied")
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by"), execution["unresolved_effects"]) == (
        True, None, False)
    assert _never_dispatched(response) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    postcondition = _project_agent_result("act", dict(response))["postcondition"]
    assert (postcondition["mutation_outcome"], postcondition["terminal"]) == ("not_applied", False)
    assert w.typed == [(_TT_TEXT, _TT_INTERVAL), ("world", _TT_INTERVAL)] and w.unresolved == []
    assert [tuple(row)[2] for row in w.admissions[1:]] == [_HV_ADMITTED, _HV_ADMITTED]
    assert (identical["outcome"], different["outcome"], certainty[1:]) == ("applied", "applied",
                                                                          ["applied", "applied"])
    grants = [reply["authorization"]["grant_id"] for reply in (response, identical, different)]
    assert len(set(grants)) == 3


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_type_text_refused_over_the_mcp_transport_admits_the_identical_and_a_different_retry(
        tmp_path, monkeypatch, surface):
    """The in-process MCP JSON-RPC loop - ``McpSessionServer.serve`` over
    line streams, no subprocess or stdio pipe - on a WinBackend session: the
    act deadline passes while ``type_text`` acquires ``pyautogui`` and the
    typing guard refuses. The reply publishes typing that touched nothing,
    so the server's replay guard keeps no unsafe mutation: the identical
    retry and a different typing are each admitted afresh, under their own
    grants - neither answered as a ``duplicate_mutation`` or
    ``prior_input_unknown`` replay - and each types exactly once."""
    w = _tt_world(tmp_path, monkeypatch)
    session = _tt_session(w, tmp_path, monkeypatch)
    w.during_acquisition = lambda: setattr(w, "clock", _CK_LATE)
    server = McpSessionServer(session, tool_surface=surface)
    typing = ("act", {"mode": "best_effort", "action": dict(_TT_ACTION)})
    other = ("act", {"mode": "best_effort", "action": dict(_TT_OTHER)})
    try:
        frames = _ck_mcp(server, [typing, typing, other, ("close", {})])
    finally:
        if not session.closed:
            session.close()
    assert sorted(frames) == [0, 1, 2, 3, 4]
    refused, identical, different = (_sc_reply(frames, index) for index in (1, 2, 3))
    assert [tuple(row) for row in w.admissions] == [
        (authority.KEYBOARD_TEXT, _TT_ROW, authority.AUTHORITY_EXPIRED),
        (authority.KEYBOARD_TEXT, _TT_ROW, _HV_ADMITTED),
        (authority.KEYBOARD_TEXT, _TT_ROW, _HV_ADMITTED)]
    assert w.typed == [(_TT_TEXT, _TT_INTERVAL), ("world", _TT_INTERVAL)] and w.unresolved == []
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert_published_never_dispatched(refused, surface)
    assert "replay" not in identical and "replay" not in different
    assert (identical["outcome"], identical["dispatched"]) == ("applied", True)
    assert (different["outcome"], different["dispatched"]) == ("applied", True)
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (refused, identical, different)}) == 3


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_type_text_refused_after_an_applied_act_over_the_mcp_transport_admits_the_identical_retry(
        tmp_path, monkeypatch, surface):
    """An earlier, separately admitted typing applied; the next one is
    refused - the act deadline passes while it acquires ``pyautogui`` - and
    touches nothing. The earlier success does not license the refusal into
    an unsafe mutation and the refusal does not unsettle the earlier
    success: the identical retry is admitted afresh and types once."""
    w = _tt_world(tmp_path, monkeypatch)
    session = _tt_session(w, tmp_path, monkeypatch)
    _tt_at_acquisition(w, 2, lambda: setattr(w, "clock", _CK_LATE))
    server = McpSessionServer(session, tool_surface=surface)
    typing = ("act", {"mode": "best_effort", "action": dict(_TT_ACTION)})
    other = ("act", {"mode": "best_effort", "action": dict(_TT_OTHER)})
    try:
        frames = _ck_mcp(server, [other, typing, typing, ("close", {})])
    finally:
        if not session.closed:
            session.close()
    applied, refused, identical = (_sc_reply(frames, index) for index in (1, 2, 3))
    assert [tuple(row)[2] for row in w.admissions] == [_HV_ADMITTED, authority.AUTHORITY_EXPIRED, _HV_ADMITTED]
    assert w.typed == [("world", _TT_INTERVAL), (_TT_TEXT, _TT_INTERVAL)]
    assert (applied["outcome"], applied["dispatched"]) == ("applied", True)
    assert (refused["outcome"], refused["dispatched"]) == ("not_applied", False)
    assert_published_never_dispatched(refused, surface)
    assert "replay" not in identical and (identical["outcome"], identical["dispatched"]) == ("applied", True)
    if surface == "full":  # the agent surface publishes no grant ids
        assert len({reply["authorization"]["grant_id"] for reply in (applied, refused, identical)}) == 3


@pytest.mark.parametrize("surface", ["agent", "full"])
def test_type_text_entered_then_failed_over_the_mcp_transport_still_forbids_replay(tmp_path, monkeypatch, surface):
    """Typing that was entered and lost its reply stays an unsafe mutation
    on either MCP surface: the identical retry is answered as a
    ``duplicate_mutation`` and a different typing as ``prior_input_unknown``,
    neither admitted nor run."""
    w = _tt_world(tmp_path, monkeypatch)
    w.type_fault = "delivered_reply_lost"
    session = _tt_session(w, tmp_path, monkeypatch)
    server = McpSessionServer(session, tool_surface=surface)
    typing = ("act", {"mode": "best_effort", "action": dict(_TT_ACTION)})
    other = ("act", {"mode": "best_effort", "action": dict(_TT_OTHER)})
    try:
        frames = _ck_mcp(server, [typing, typing, other, ("close", {})])
    finally:
        if not session.closed:
            session.close()
    entered, identical, different = (_sc_reply(frames, index) for index in (1, 2, 3))
    assert [tuple(row) for row in w.admissions] == [(authority.KEYBOARD_TEXT, _TT_ROW, _HV_ADMITTED)]
    assert w.typed == [(_TT_TEXT, _TT_INTERVAL)] and w.unresolved == [_TT_FAILED]
    execution = entered["execution"]
    assert (entered["outcome"], execution["primary"]["dispatched"], execution["unresolved_effects"]) == (
        "unknown", True, True)
    assert execution["retry_safe"] is False
    assert (identical["replay"]["reason"], identical["replay"]["dispatched"]) == ("duplicate_mutation", False)
    assert (different["replay"]["reason"], different["replay"]["dispatched"]) == ("prior_input_unknown", False)
