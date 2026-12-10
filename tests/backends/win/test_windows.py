"""
Unit tests for ``src/backends/win/windows.py`` (WindowMixin).

Focus: pure-Python logic that does not require UIA.
The mixin is exercised in isolation by attaching the
``WindowMixin`` class to a stub object that supplies the
shared ``_uia()`` accessor and the state attributes the
mixin reads (``_window``, ``_pid``, ``_launch_pid``).

Topics:
  - ``_window_is_modal`` reads ``WindowPattern.IsModal``.
  - ``_window_type`` maps tooltip / combo popup / popup
    menu / normal.
  - ``_window_record`` composes the normalized record.
  - ``get_window_info`` wraps the record in an
    ``ApplicationIdentity``.
  - The lazy ``_uia()`` accessor resolves ``uiautomation``
    only when ``self.uia`` is ``None``.
  - ``resize_window`` is dispatched only once its admission
    returns: a refused ``TransformPattern.Resize`` leaves no
    dispatch evidence (the executor into a real ``WinBackend``).
"""
from __future__ import annotations

import contextlib
import json
from pathlib import Path
import sys
import traceback
import types
from types import SimpleNamespace
from typing import Any, Dict, Optional
from unittest.mock import MagicMock

import numpy as np
import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win import WinBackend  # noqa: E402
from src.backends.win import _helpers as win_helpers  # noqa: E402
from src.backends.win.uia import UiaMixin  # noqa: E402
from src.backends.win.windows import WindowMixin  # noqa: E402
from src.mcp_agent_results import _never_dispatched  # noqa: E402
from src.platform import authority  # noqa: E402
from src.platform.contracts import AuthorityRefusedError, InputError  # noqa: E402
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
from tests.authority_helpers import admission_context, best_effort_grant, best_effort_operation  # noqa: E402


# ── Stubs ────────────────────────────────────────────────────────


class _FakeRect:
    def __init__(self, left: int, top: int, right: int, bottom: int) -> None:
        self.left = left
        self.top = top
        self.right = right
        self.bottom = bottom


class _FakeWindowPattern:
    def __init__(self, modal: bool) -> None:
        self._modal = modal
        self.IsModal = modal  # value form, not callable

    def __call__(self) -> bool:  # callable form fallback
        return self._modal


class _FakeControl:
    """Stand-in for a ``uiautomation.Control`` instance."""

    def __init__(
        self,
        *,
        handle: int = 100,
        pid: int = 42,
        name: str = "Window",
        control_type: str = "WindowControl",
        class_name: str = "Win32 Window",
        modal: bool = False,
        automation_id: str = "",
        focused: bool = False,
        rect: Optional[_FakeRect] = None,
        children: Optional[list] = None,
    ) -> None:
        self.NativeWindowHandle = handle
        self.ProcessId = pid
        self.Name = name
        self.ControlTypeName = control_type
        self.ClassName = class_name
        self.AutomationId = automation_id
        self.HasKeyboardFocus = focused
        self._modal = modal
        self._rect = rect or _FakeRect(10, 20, 410, 320)
        self.GetChildren_children = children or []
        self.SetFocus_calls = 0

    @property
    def BoundingRectangle(self) -> _FakeRect:
        return self._rect

    def GetWindowPattern(self) -> _FakeWindowPattern:
        if self._modal:
            return _FakeWindowPattern(modal=True)
        # ``uiautomation`` raises when the pattern is missing;
        # mimic that by raising from the caller.
        raise RuntimeError("no WindowPattern")

    def GetChildren(self) -> list:
        return list(self.GetChildren_children)

    def SetFocus(self) -> None:
        self.SetFocus_calls += 1


class _Backend(object):  # type: ignore[misc]
    """Unused placeholder kept for future direct-mixin tests."""


def _make_backend(
    *,
    window: Optional[_FakeControl] = None,
    pid: Optional[int] = 42,
    launch_pid: Optional[int] = None,
    uia: Optional[Any] = None,
) -> Any:
    """Build a ``WindowMixin`` instance backed by fakes.

    The mixins are mixed onto a tiny host class that supplies the
    state attrs. We do not import ``src.backends.win`` so this
    test runs without a Windows host.
    """

    class Host(WindowMixin, UiaMixin):
        def __init__(self) -> None:
            self.uia = uia
            self._window = window
            self._pid = pid
            self._launch_pid = launch_pid
            self._agent_pid = None
            self._window_pid = None
            self._owned_process_tree = None
            self._pid_provenance = {}

    return Host()


# ── Modal / window type classification ───────────────────────────


class TestModalDetection:
    def test_modal_true_when_windowpattern_reports_true(self):
        ctrl = _FakeControl(modal=True)
        assert WindowMixin._window_is_modal(ctrl) is True

    def test_modal_false_when_windowpattern_missing(self):
        ctrl = _FakeControl(modal=False)
        # Control without modal flag raises on GetWindowPattern.
        assert WindowMixin._window_is_modal(ctrl) is False


class TestWindowType:
    def test_normal_window(self):
        ctrl = _FakeControl(control_type="WindowControl", class_name="Win32 Window")
        assert WindowMixin._window_type(ctrl) == "normal"

    def test_tooltip_by_control_type(self):
        ctrl = _FakeControl(control_type="TooltipControl", class_name="tooltips_class")
        assert WindowMixin._window_type(ctrl) == "tooltip"

    def test_tooltip_by_class_name(self):
        ctrl = _FakeControl(control_type="WindowControl", class_name="ToolTip")
        assert WindowMixin._window_type(ctrl) == "tooltip"

    def test_combo_popup(self):
        ctrl = _FakeControl(control_type="WindowControl", class_name="ComboLBox")
        assert WindowMixin._window_type(ctrl) == "combo"

    def test_popup_menu(self):
        ctrl = _FakeControl(control_type="MenuControl", class_name="#32768")
        assert WindowMixin._window_type(ctrl) == "popup_menu"

    def test_fallback_when_attributes_missing(self):
        """Control type / class name access can fail; default to 'normal'."""
        class Broken:
            ControlTypeName = property(lambda self: (_ for _ in ()).throw(RuntimeError))
            ClassName = property(lambda self: (_ for _ in ()).throw(RuntimeError))

        assert WindowMixin._window_type(Broken()) == "normal"


# ── _window_record composition ──────────────────────────────────


class TestWindowRecord:
    def test_record_carries_all_required_fields(self, monkeypatch):
        from src.backends.win import _helpers

        monkeypatch.setattr(
            _helpers, "_native_owner_window", lambda h: 99
        )
        monkeypatch.setattr(
            _helpers, "_native_foreground_window", lambda: 200
        )
        backend = _make_backend()
        ctrl = _FakeControl(handle=200, pid=42, name="Dialog", modal=True)
        record = backend._window_record(
            ctrl, foreground_window=_helpers._native_foreground_window()
        )
        assert record["window_id"] == 200
        assert record["pid"] == 42
        assert record["pid_source"] == "uia"
        assert record["title"] == "Dialog"
        assert record["focused"] is True  # matches foreground_window
        assert record["modal"] is True
        assert record["transient_for"] == 99
        assert record["window_type"] == "normal"
        assert record["geometry"] == {
            "x": 10,
            "y": 20,
            "width": 400,
            "height": 300,
        }

    def test_focus_uses_native_when_foreground_omitted(self):
        backend = _make_backend()
        ctrl = _FakeControl(handle=200, pid=42, focused=True)
        record = backend._window_record(ctrl)
        assert record["focused"] is True


# ── get_window_info + ApplicationIdentity ────────────────────────


class TestGetWindowInfo:
    def test_get_window_info_composes_identity(self, monkeypatch):
        from src.backends.win import _helpers

        monkeypatch.setattr(
            _helpers, "_native_owner_window", lambda h: 50
        )
        monkeypatch.setattr(
            _helpers, "_native_foreground_window", lambda: 100
        )
        backend = _make_backend(
            window=_FakeControl(handle=100, pid=42, name="Main"),
            pid=42,
            launch_pid=99,
        )
        info = backend.get_window_info()
        assert info["pid"] == 42
        assert info["window_id"] == 100
        assert info["title"] == "Main"
        identity = info["identity"]
        assert identity["window_id"] == "100"
        assert identity["title"] == "Main"
        assert identity["window_pid"] == 42
        assert identity["launch_pid"] == 99
        # Provenance records which fields came from which source.
        prov = identity["provenance"]
        assert prov["window_pid"] == "Win32/UIA ProcessId"
        assert prov["launch_pid"] == "subprocess.Popen"

    def test_get_window_info_without_window(self):
        backend = _make_backend(window=None, pid=None, launch_pid=None)
        info = backend.get_window_info()
        # No _window → no extras; pid=None.
        assert info.get("pid") is None
        # identity is still a dict (even if window_id is None).
        assert "identity" in info
        assert info["identity"]["window_id"] is None


class _FakeOwnedTree:
    def __init__(self, process_ids: list[int] | None = None) -> None:
        self.root_pid = 7100
        self._process_ids = list(process_ids or [7100, 7200])
        self.close_calls: list[tuple[float, bool]] = []
        self.activation_calls = 0

    def status(self) -> dict[str, Any]:
        return {
            "schema": "vtcu.windows_owned_launch/1",
            "launch_id": "win-launch:test",
            "root_pid": self.root_pid,
            "job": {"process_ids": list(self._process_ids)},
        }

    def allow_activation(self) -> None:
        self.activation_calls += 1

    def close(self, *, timeout: float, force: bool) -> dict[str, Any]:
        self.close_calls.append((timeout, force))
        if self._process_ids and not force:
            return {
                "status": "still_running",
                "remaining_process_ids": list(self._process_ids),
            }
        before = list(self._process_ids)
        self._process_ids = []
        return {
            "status": "closed",
            "process_ids_before": before,
            "remaining_process_ids": [],
            "forced": force,
        }


class TestOwnedLaunch:
    def test_launch_retains_exact_job_receipt(self, monkeypatch):
        tree = _FakeOwnedTree()
        monkeypatch.setattr(
            "src.backends.win.windows.WindowsOwnedProcessTree.launch",
            lambda executable, *, arguments, environment: tree,
        )
        backend = _make_backend(window=None, pid=None)

        receipt = backend.launch_owned(
            "C:/Program Files/PDFgear/pdfeditor.exe",
            arguments=["C:/run/document.pdf"],
        )

        assert receipt["root_pid"] == 7100
        assert receipt["job"]["process_ids"] == [7100, 7200]
        assert backend._launch_pid == 7100
        assert backend._pid == 7100
        assert "Job Object" in backend._pid_provenance["launch_pid"]

    def test_desktop_inventory_marks_only_job_owned_windows(self, monkeypatch):
        from src.backends.win import _helpers

        monkeypatch.setattr(_helpers, "_native_foreground_window", lambda: 900)
        monkeypatch.setattr(_helpers, "_native_owner_window", lambda _hwnd: None)
        root = _FakeControl(
            handle=1,
            pid=1,
            children=[
                _FakeControl(handle=800, pid=7200, name="Owned"),
                _FakeControl(handle=900, pid=9999, name="Foreign"),
            ],
        )
        backend = _make_backend(
            window=None,
            pid=None,
            uia=types.SimpleNamespace(GetRootControl=lambda: root),
        )
        backend._owned_process_tree = _FakeOwnedTree()

        windows = backend.list_desktop_windows()

        owned = next(item for item in windows if item["title"] == "Owned")
        foreign = next(item for item in windows if item["title"] == "Foreign")
        assert owned["launch"] == {
            "launch_id": "win-launch:test",
            "root_pid": 7100,
            "owned": True,
        }
        assert "launch" not in foreign

    def test_exact_attach_stops_launch_focus_guard_before_activation(
        self, monkeypatch
    ):
        from src.backends.win import _helpers

        monkeypatch.setattr(_helpers, "_native_foreground_window", lambda: 900)
        monkeypatch.setattr(_helpers, "_native_owner_window", lambda _hwnd: None)
        monkeypatch.setattr(
            _helpers, "_native_activate_window", lambda _hwnd, **_authority: True
        )
        owned = _FakeControl(handle=800, pid=7200, name="Owned")
        root = _FakeControl(handle=1, pid=1, children=[owned])
        backend = _make_backend(
            window=None,
            pid=None,
            uia=types.SimpleNamespace(GetRootControl=lambda: root),
        )
        tree = _FakeOwnedTree()
        backend._owned_process_tree = tree

        backend.switch_window(window_id=800)

        assert tree.activation_calls == 1
        assert backend._window is owned

    def test_close_refuses_live_tree_without_force_then_reaps_exact_job(self):
        backend = _make_backend(window=_FakeControl(pid=7200), pid=7200)
        tree = _FakeOwnedTree()
        backend._owned_process_tree = tree
        backend._launch_pid = tree.root_pid

        graceful = backend.close_owned_launch(timeout=0.25, force=False)
        forced = backend.close_owned_launch(timeout=0.5, force=True)

        assert graceful["status"] == "still_running"
        assert forced["status"] == "closed"
        assert forced["process_ids_before"] == [7100, 7200]
        assert tree.close_calls == [(0.25, False), (0.5, True)]
        assert backend._owned_process_tree is None
        assert backend._pid is None


# ── Lazy _uia() accessor ────────────────────────────────────────


class TestUiaAccessor:
    def test_uia_returns_cached_when_set(self):
        cached = object()
        backend = _make_backend(uia=cached)
        assert backend._uia() is cached

    def test_uia_raises_clear_error_when_not_installed(self, monkeypatch):
        """When uia is not cached AND uiautomation is missing, raise."""
        from src.backends.win import _helpers

        def boom() -> None:
            raise RuntimeError(
                "uiautomation is required on Windows: pip install uiautomation"
            )

        monkeypatch.setattr(_helpers, "_import_uia", boom)
        backend = _make_backend(uia=None)
        with pytest.raises(RuntimeError, match="pip install uiautomation"):
            backend._uia()

    def test_uia_caches_after_first_call(self, monkeypatch):
        from src.backends.win import _helpers

        sentinel = MagicMock(name="uia_module")
        calls = {"n": 0}

        def fake_import() -> Any:
            calls["n"] += 1
            return sentinel

        monkeypatch.setattr(_helpers, "_import_uia", fake_import)
        backend = _make_backend(uia=None)
        assert backend._uia() is sentinel
        assert backend._uia() is sentinel
        assert backend._uia() is sentinel
        # Cached after first call — subsequent calls do not re-import.
        assert calls["n"] == 1


# ── resize_window: dispatched only once its admission returns ─────
#
# ``resize_window`` admits its one primitive through the legacy
# ``_helpers._dispatch_leg`` (effect kind ``uia.window``), which records the
# YES leg and pre-classifies the uninterpreted provider reply
# ``may_have_applied`` - without latching the operation - before it returns.
# The request-scope mark that says a primitive was invoked belongs after that
# admission, immediately before ``TransformPattern.Resize``: a refused
# admission never reached the provider, so it leaves nothing in the request
# scope, while an admitted resize keeps exactly the legacy record whatever the
# provider then does. Each case runs an explicit ``resize`` action through the
# executor into a real ``WinBackend``; only the UIA window and its
# TransformPattern stand in, plus the host-observation reads the executor's
# failure bundle and the session take (window info and list, screenshot,
# tree), so nothing reads the live desktop. ``admissions`` observes, without
# changing it, every effect admission requested; the request scope is also
# read at provider ingress, inside ``Resize``.

_RS_SIZE = (1280, 800)
_RS_START = (640, 480)
_RS_METHOD = "uia.TransformPattern.Resize"
_RS_ROW = "uia.TransformPattern.Resize:resize_window"
_RS_NOTHING = {PRIMARY: (0, 0), AUXILIARY: (0, 0)}
_RS_ADMITTED = "admitted"
_RS_RESTRICTED = "restricted"  # refused by the operation's latch (an `unknown` InputError, no code)
_RS_UNINTERPRETED = "provider_reply_not_interpreted"
_RS_ROUTE = ["Executor._run_one", "Executor._act_resize", "WindowMixin.resize_window"]


def _rs_action() -> Dict[str, Any]:
    return {"type": "resize", "width": _RS_SIZE[0], "height": _RS_SIZE[1]}


def _rs_state(since: int) -> SimpleNamespace:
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
        ledger=[(e.detail, e.role, e.outcome, e.cause) for e in execution.effects] if execution is not None else [],
        latched=execution is not None and execution.restriction is not None,
    )


class _RsPattern:
    """The window's TransformPattern. ``Resize`` is the provider: it records
    each call, reads the request scope at ingress, and resizes the window -
    or fails before the size changed, or resizes it and loses its reply."""

    def __init__(self, w: SimpleNamespace) -> None:
        self._w = w

    def Resize(self, width: int, height: int) -> None:
        w = self._w
        w.calls.append((width, height))
        if w.ingress is None:
            w.ingress = _rs_state(w.since)
        if w.fault == "before_resize_established":
            raise RuntimeError("Resize failed before the window size changed")
        w.size = (width, height)
        if w.fault == "resized_reply_lost":
            raise RuntimeError("the window was resized and the Resize reply was lost")


class _RsWindow:
    """The attached UIA window. ``GetTransformPattern`` is native pattern
    discovery: it may find no pattern, fail, or - while it runs - let the
    host re-attach (``w.discovering``)."""

    def __init__(self, w: SimpleNamespace) -> None:
        self._w = w

    def GetTransformPattern(self) -> Any:
        w = self._w
        w.discoveries += 1
        if w.discovering is not None:
            w.discovering()
        if w.pattern == "raises":
            raise RuntimeError("TransformPattern lookup failed")
        return None if w.pattern == "absent" else _RsPattern(w)


class _RsBackend(WinBackend):
    """The real Windows backend. Only host-observation reads stand in: the
    window identity, window list, screenshot and tree the executor's failure
    bundle and the session read around an action."""

    window_id = "11"

    def get_window_info(self) -> Any:
        return {"window_id": "11", "title": "Editor", "focused": True}

    def list_windows(self) -> Any:
        return []

    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((100, 120, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return []


def _rs_world(tmp_path: Any, monkeypatch: Any) -> SimpleNamespace:
    """The provider seams, recording what would have reached the desktop."""
    w = SimpleNamespace(calls=[], size=_RS_START, fault=None, pattern="present", discovering=None, discoveries=0,
                        ingress=None, since=0, generation=1, admissions=[], raised=[],
                        trace=tmp_path / "trace.jsonl", journal=tmp_path / "runjournal.jsonl")
    require = authority.require_effect

    def observed(kind: str, **kwargs: Any) -> Any:
        if kwargs.get("record", True):
            row = [kind, kwargs.get("detail", ""), _RS_ADMITTED]
            w.admissions.append(row)
            try:
                return require(kind, **kwargs)
            except AuthorityRefusedError as refused:
                row[2] = refused.code
                raise
            except InputError:
                row[2] = _RS_RESTRICTED
                raise
        return require(kind, **kwargs)

    monkeypatch.setattr(authority, "require_effect", observed)
    return w


def _rs_attach(w: SimpleNamespace, backend: WinBackend) -> None:
    """Attach the window, and keep what ``resize_window`` raised to the executor."""
    backend._window = _RsWindow(w)
    resize_window = backend.resize_window

    def keeping_what_it_raised(width: int, height: int) -> str:
        try:
            return resize_window(width, height)
        except BaseException as exc:
            w.raised.append(exc)
            raise

    backend.resize_window = keeping_what_it_raised  # type: ignore[method-assign]


@pytest.fixture
def resize_route(tmp_path, monkeypatch):
    """An explicit ``resize`` route: the executor over a real WinBackend
    whose attached window exposes the TransformPattern."""
    w = _rs_world(tmp_path, monkeypatch)
    w.backend = _RsBackend()
    _rs_attach(w, w.backend)
    logger = TraceLogger(output=str(w.trace))
    w.executor = Executor({"actions": [], "failure_dir": str(tmp_path / "failures")}, logger)
    w.executor._backend = w.backend
    yield w
    logger.close()


def _rs_resize(w: SimpleNamespace, *, owner: Any = None) -> SimpleNamespace:
    """One explicit ``resize`` action, validated and run by the executor as
    the session hands it over, inside the current request scope: its verdict
    (the trace entry), what ``resize_window`` raised, the admissions and
    provider calls it caused, and the scope's slice after it."""
    action = validate_script({"actions": [_rs_action()]})[0]
    scope = current_scope()
    assert scope is not None
    w.since, w.ingress, w.raised = len(scope), None, []
    asked, called = len(w.admissions), len(w.calls)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        ok = w.executor._run_one(action, 0)
    entry = json.loads(w.trace.read_text(encoding="utf-8").splitlines()[-1])
    return SimpleNamespace(ok=ok, entry=entry, error=w.raised[-1] if w.raised else None,
                           admissions=[tuple(row) for row in w.admissions[asked:]], calls=w.calls[called:],
                           ingress=w.ingress, after=_rs_state(w.since))


def _rs_route(error: BaseException) -> list[str]:
    """The production frames ``error`` crossed, outermost first."""
    route = {Executor._run_one.__code__: "Executor._run_one",
             Executor._act_resize.__code__: "Executor._act_resize",
             WindowMixin.resize_window.__code__: "WindowMixin.resize_window"}
    return [route[frame.f_code] for frame, _ in traceback.walk_tb(error.__traceback__) if frame.f_code in route]


def _rs_publish(w: SimpleNamespace, run: SimpleNamespace, context: Any, scope: Any) -> Dict[str, Any]:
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
def _rs_request() -> Any:
    """One request scope, as the session opens one per request."""
    scope, token = begin_request_scope()
    try:
        yield scope
    finally:
        end_request_scope(token)


def _rs_operation(operation: Any, request: Any) -> Any:
    return best_effort_operation(operation, request=request) if operation is not None else contextlib.nullcontext()


def _rs_resize_grant() -> Any:
    """The shipped ``act`` grant for a resize: it lists ``uia.window``."""
    return best_effort_operation("act", request={"action": _rs_action()})


@contextlib.contextmanager
def _rs_bound(w: SimpleNamespace, generation: int = 1) -> Any:
    """The shipped ``act`` resize grant, admitted while the attachment is at
    ``generation`` and judged at every sink against the live attachment
    generation ``w.generation`` - the session's binding supplier."""
    w.generation = generation
    ledger = authority.GrantLedger("test-session")
    facts = admission_context(issuer_instance_id=ledger.instance_id, binding_generation=generation)
    grant = best_effort_grant("act", {"action": _rs_action()}, context=facts)
    context = authority.ExecutionContext(
        grant=grant, ledger=ledger, origin="session", provider_generation=lambda: None,
        binding_generation=lambda: w.generation, environment=authority.environment_identity,
    )
    with authority.executing(context):
        yield context
    ledger.retire(grant.grant_id)


def _rs_reattach_during_discovery(w: SimpleNamespace) -> None:
    """The next pattern discovery is when the host re-attaches: the live
    attachment generation advances once, before the sink's guard runs."""
    def reattached() -> None:
        w.generation += 1
        w.discovering = None

    w.discovering = reattached


def _rs_assert_never_dispatched(w: SimpleNamespace, run: SimpleNamespace, evidence: Any,
                                published: Dict[str, Any], code: str) -> None:
    """A refused admission: nothing reached the provider, the request scope
    holds nothing of it, and every consumer reads the clean refusal."""
    assert run.calls == [] and w.size == _RS_START and run.ingress is None
    assert run.admissions == [(authority.UIA_WINDOW, _RS_ROW, code)]
    error = run.error
    assert isinstance(error, AuthorityRefusedError) and error.code == code and _rs_route(error) == _RS_ROUTE
    assert error.outcome == "not_applied"
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_RS_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert retry_safety(evidence) == (True, [])
    assert run.entry["status"] == "error" and run.entry["outcome"] == "not_applied"
    assert run.entry["refusal"]["code"] == code
    envelope = sink_refusal_envelope(error, dispatched=evidence.dispatched)
    assert (envelope["outcome"], envelope["refusal"]["retryable"]) == ("not_applied", False)
    assert (published["outcome"], published["dispatched"]) == ("not_applied", False)
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["retry_safe"], execution.get("retry_blocked_by")) == (True, None)
    assert _never_dispatched(published) is True
    assert published["journal_certainty"] == "not_applied"


#: refusal -> (operation, request, the code the resize guard answers)
_RS_REFUSALS = {
    "no_operation_grant": (None, None, authority.AUTHORITY_MISSING),
    "act_click_grant": ("act", {"action": {"type": "click", "name": "OK"}}, authority.AUTHORITY_EFFECT_UNLISTED),
    "type_grant": ("type", {"query": {"name": "OK"}, "text": "hello"}, authority.AUTHORITY_EFFECT_UNLISTED),
}


@pytest.mark.parametrize("refusal", sorted(_RS_REFUSALS))
def test_resize_refused_by_its_guard_is_never_dispatched(resize_route, refusal):
    """The guard refuses ``uia.window`` before Resize is entered - outside
    an operation there is no grant, and the click and type grants list no
    window effect. Nothing was invoked, so the request scope holds no mark
    and no leg for it, and the executor's verdict, the published execution
    facts, the agent surface, the journal and the receipt all read the clean
    refusal it is. Clean is not a licence to replay: the envelope still
    demands fresh admission, and the spent grant refuses re-entry."""
    w = resize_route
    operation, request, code = _RS_REFUSALS[refusal]
    with _rs_operation(operation, request) as context:
        with _rs_request() as scope:
            run = _rs_resize(w)
            evidence = scope.evidence()
        published = _rs_publish(w, run, context, scope)
    assert w.discoveries == 1
    _rs_assert_never_dispatched(w, run, evidence, published, code)
    if context is not None:
        receipt = published["authorization"]
        assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([], None)
        assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
        # Retry-safe evidence is not this admission again: it is spent.
        with pytest.raises(AuthorityRefusedError) as spent:
            with authority.executing(context):
                pass
        assert spent.value.code == authority.AUTHORITY_CONSUMED


def test_resize_displaced_during_pattern_discovery_is_never_dispatched(resize_route):
    """The shipped resize grant was admitted for attachment generation 1;
    while the native pattern discovery runs, the host re-attaches. The real
    guard then refuses ``authority_displaced`` and Resize is never entered:
    no dispatch evidence of any kind. Proving that does not revive the
    grant - a second resize under it is displaced again, and once closed it
    refuses re-entry; only a fresh admission bound to the new attachment
    reaches the provider."""
    w = resize_route
    _rs_reattach_during_discovery(w)
    with _rs_bound(w) as context:
        with _rs_request() as scope:
            run = _rs_resize(w)
            evidence = scope.evidence()
        published = _rs_publish(w, run, context, scope)
        assert w.generation == 2
        with _rs_request():
            again = _rs_resize(w)
    _rs_assert_never_dispatched(w, run, evidence, published, authority.AUTHORITY_DISPLACED)
    receipt = published["authorization"]
    assert (receipt["applied_prefix"], receipt["uncertainty"]) == ([], None)
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    # The displaced grant stays displaced: dispatch truth confers no authority.
    assert again.calls == [] and again.admissions == [(authority.UIA_WINDOW, _RS_ROW, authority.AUTHORITY_DISPLACED)]
    assert (again.after.marks, again.after.legs, again.after.ledger) == (_RS_NOTHING, [], [])
    with pytest.raises(AuthorityRefusedError) as spent:
        with authority.executing(context):
            pass
    assert spent.value.code == authority.AUTHORITY_CONSUMED
    # A fresh admission, bound to the attachment as it now is, is what resizes.
    with _rs_bound(w, generation=2):
        with _rs_request():
            fresh = _rs_resize(w)
    assert fresh.calls == [_RS_SIZE] and w.size == _RS_SIZE and fresh.entry["outcome"] == "applied"


def _rs_act_request() -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False, "action": _rs_action()}


def test_resize_displaced_through_a_session_act(tmp_path, monkeypatch):
    """The whole shipped route: ``act`` admits the resize against the
    session's attachment epoch, the epoch advances while the window's
    pattern is discovered, and the sink refuses ``authority_displaced``. The
    response, its published execution facts, the receipt and the journal all
    read a refusal that touched nothing; the next ``act`` is admitted afresh
    against the new epoch and resizes."""
    w = _rs_world(tmp_path, monkeypatch)
    backend = _RsBackend()
    _rs_attach(w, backend)
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)

    def reattached() -> None:
        session._attachment_epoch = int(getattr(session, "_attachment_epoch", 0)) + 1
        w.discovering = None

    w.discovering = reattached
    try:
        response = session.process(_rs_act_request())
        refused = (list(w.calls), list(w.admissions), list(w.raised))
        fresh = session.process(_rs_act_request())
    finally:
        session.close()
    journal = [json.loads(line) for line in (tmp_path / "session" / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal if r.get("type") == "dispatch_finished"]
    calls, admissions, raised = refused
    assert calls == [] and admissions == [[authority.UIA_WINDOW, _RS_ROW, authority.AUTHORITY_DISPLACED]]
    assert raised and isinstance(raised[-1], AuthorityRefusedError) and _rs_route(raised[-1]) == _RS_ROUTE
    receipt, execution = response["authorization"], response["execution"]
    assert response["outcome"] == "not_applied" and certainty[0] == "not_applied"
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert execution["unresolved_effects"] is False
    assert execution["retry_safe"] is True and execution.get("retry_blocked_by") is None
    assert _never_dispatched(response) is True
    assert (receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == ([], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False
    # The next act is a new admission at the new epoch: it reaches the provider.
    assert w.calls == [_RS_SIZE] and w.size == _RS_SIZE
    assert [row[2] for row in w.admissions] == [authority.AUTHORITY_DISPLACED, _RS_ADMITTED]
    assert (fresh["outcome"], certainty[1:]) == ("applied", ["applied"])


@pytest.mark.parametrize("refusal", ["act_click_grant", "no_operation_grant"])
def test_resize_refused_under_an_auxiliary_owner_leaves_no_auxiliary_activity(resize_route, refusal):
    """A refused resize invoked nothing, so even an auxiliary caller has no
    activity to answer for: no auxiliary mark, no PRIMARY one either, and no
    revalidation demanded over a desktop nothing touched."""
    w = resize_route
    operation, request, code = _RS_REFUSALS[refusal]
    with _rs_operation(operation, request) as context:
        with _rs_request() as scope:
            run = _rs_resize(w, owner=AUXILIARY)
            evidence = scope.evidence()
        published = _rs_publish(w, run, context, scope)
    _rs_assert_never_dispatched(w, run, evidence, published, code)
    assert "revalidate_target_after_auxiliary_activity" not in retry_safety(evidence)[1]


def test_resize_admitted_and_returned_keeps_the_legacy_settlement(resize_route):
    """Under the shipped resize grant Resize is entered and returns. The
    legacy ``_dispatch_leg`` settlement is exactly as shipped: one YES leg
    and the mark at provider ingress, the effect pre-classified
    ``may_have_applied`` (the reply is never interpreted - return is not an
    acknowledgement) and NOT latched, so the operation goes on: a second
    resize under the same grant still reaches the provider."""
    w = resize_route
    with _rs_resize_grant() as context:
        with _rs_request() as scope:
            run = _rs_resize(w)
            published = _rs_publish(w, run, context, scope)
            again = _rs_resize(w)
    assert run.ok and run.entry["status"] == "ok" and run.entry["outcome"] == "applied"
    assert run.calls == [_RS_SIZE] and w.size == _RS_SIZE
    assert run.admissions == [(authority.UIA_WINDOW, _RS_ROW, _RS_ADMITTED)]
    ingress = run.ingress
    assert ingress is not None
    assert ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert ingress.legs == [(_RS_METHOD, YES, PRIMARY)] and ingress.evidence.primary is YES
    assert ingress.ledger == [(_RS_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _RS_UNINTERPRETED)]
    assert ingress.latched is False
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (
        ingress.marks, ingress.legs, ingress.ledger, False)
    assert (published["outcome"], published["journal_certainty"]) == ("applied", "applied")
    execution = published["execution"]
    assert execution["primary"]["dispatched"] is True and execution["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["primary_outcome"] == "unknown_completion"
    assert receipt["uncertainty"] == {"cause": _RS_UNINTERPRETED, "effects": [1]}
    assert (receipt["applied_prefix"], receipt["requested_mutation_applied"]) == ([1], True)
    # Not latched: the same operation's next resize is admitted and entered.
    assert again.ok and again.calls == [_RS_SIZE]
    assert again.admissions == [(authority.UIA_WINDOW, _RS_ROW, _RS_ADMITTED)]
    assert again.after.ledger == [(_RS_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _RS_UNINTERPRETED)] * 2
    assert again.after.latched is False


_RS_FAULTS = {"before_resize_established": _RS_START, "resized_reply_lost": _RS_SIZE}  # fault -> size after


@pytest.mark.parametrize("fault", sorted(_RS_FAULTS))
def test_resize_entered_then_failed_keeps_the_legacy_settlement(resize_route, fault):
    """Past the guard Resize is invoked, whatever the provider then does:
    failing before the size changed, or resizing and losing its reply, the
    leg and its mark stand and the effect stays ``may_have_applied`` under
    the legacy pre-classification (unlatched). It is never a clean refusal:
    nothing reads it as a retryable miss."""
    w = resize_route
    w.fault = fault
    with _rs_resize_grant() as context:
        with _rs_request() as scope:
            run = _rs_resize(w)
        published = _rs_publish(w, run, context, scope)
    assert run.calls == [_RS_SIZE] and w.size == _RS_FAULTS[fault]
    assert run.admissions == [(authority.UIA_WINDOW, _RS_ROW, _RS_ADMITTED)]
    error = run.error
    assert type(error) is RuntimeError and _rs_route(error) == _RS_ROUTE
    assert run.ingress is not None and run.ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert run.after.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert run.after.legs == [(_RS_METHOD, YES, PRIMARY)] and run.after.evidence.primary is YES
    assert run.after.ledger == [(_RS_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _RS_UNINTERPRETED)]
    assert run.after.latched is False and retry_safety(run.after.evidence)[0] is False
    assert run.entry["outcome"] == "unknown" and run.entry.get("refusal") is None
    execution = published["execution"]
    assert execution["primary"]["dispatched"] is True and execution["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert published["outcome"] == "unknown" and published["journal_certainty"] == "unknown"
    assert receipt["uncertainty"] == {"cause": _RS_UNINTERPRETED, "effects": [1]}
    assert receipt["retry_safe"] is False and receipt["requested_mutation_applied"] is None


def test_resize_admitted_under_an_auxiliary_owner_crosses_as_auxiliary(resize_route):
    """Ownership is the caller's: inside an auxiliary scope the resize leg
    and its mark are AUXILIARY, while the grant - not the scope - still
    selects the effect's role."""
    w = resize_route
    with _rs_resize_grant() as context:
        with _rs_request() as scope:
            run = _rs_resize(w, owner=AUXILIARY)
        published = _rs_publish(w, run, context, scope)
    assert run.calls == [_RS_SIZE] and run.ok
    ingress = run.ingress
    assert ingress is not None
    assert ingress.marks == {PRIMARY: (0, 0), AUXILIARY: (1, 0)}
    assert ingress.legs == [(_RS_METHOD, YES, AUXILIARY)]
    assert (ingress.evidence.primary, ingress.evidence.auxiliary) == (NO, YES)
    assert ingress.ledger == [(_RS_ROW, authority.PRIMARY, authority.MAY_HAVE_APPLIED, _RS_UNINTERPRETED)]
    assert ingress.latched is False
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, True)


_RS_BEFORE = {  # case -> (window attached, pattern discovery, discoveries, raised message)
    "no_window": (False, "present", 0, "No window attached."),
    "pattern_absent": (True, "absent", 1, "Window exposes no TransformPattern"),
    "pattern_discovery_raises": (True, "raises", 1, "Window exposes no TransformPattern: TransformPattern lookup"),
}


@pytest.mark.parametrize("case", sorted(_RS_BEFORE))
def test_resize_stopped_before_admission_asks_nothing_and_dispatches_nothing(resize_route, case):
    """No attached window, no TransformPattern, or a pattern discovery that
    fails: ``resize_window`` stops before its admission, as shipped. No
    effect is asked for, Resize is never entered, and the request scope
    holds no dispatch evidence for it."""
    w = resize_route
    attached, w.pattern, discoveries, message = _RS_BEFORE[case]
    if not attached:
        w.backend._window = None
    with _rs_resize_grant() as context:
        with _rs_request() as scope:
            run = _rs_resize(w)
            evidence = scope.evidence()
        published = _rs_publish(w, run, context, scope)
    assert (run.calls, run.admissions, w.discoveries, w.size) == ([], [], discoveries, _RS_START)
    error = run.error
    assert type(error) is RuntimeError and str(error).startswith(message) and _rs_route(error) == _RS_ROUTE
    if case == "pattern_discovery_raises":
        assert str(error.__cause__) == "TransformPattern lookup failed"
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_RS_NOTHING, [], [], False)
    assert (evidence.primary, evidence.auxiliary) == (NO, NO)
    assert run.entry["status"] == "error" and run.entry.get("refusal") is None
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert execution["retry_safe"] is True and _never_dispatched(published) is True


def _rs_activation(fault: Optional[str] = None) -> None:
    """Preparation the operation really performed before the resize: one
    auxiliary window activation through the shared guarded leg - applied on
    return, or left may_have_applied (the operation latched) by a raise."""
    with auxiliary_scope(), win_helpers._guarded_leg("win32.SetForegroundWindow", detail="prepare the window"):
        if fault is not None:
            raise RuntimeError(fault)


def _rs_earlier_auxiliary_uncertain(w: SimpleNamespace) -> None:
    with pytest.raises(RuntimeError):
        _rs_activation("activation reply lost")


def _rs_earlier_primary_click(w: SimpleNamespace) -> None:
    """An earlier requested pointer press of the same operation, through the
    shared guarded leg: dispatch-only, so applied on return."""
    with win_helpers._guarded_leg("pyautogui.click", detail="earlier requested click"):
        pass


def _rs_earlier_resize_entered(w: SimpleNamespace) -> None:
    """An earlier resize of the same operation, admitted and entered; the
    host then re-attaches during the next resize's pattern discovery."""
    run = _rs_resize(w)
    assert run.ok and run.calls == [_RS_SIZE]
    _rs_reattach_during_discovery(w)


#: earlier activity -> (operation context, how, refusal code, its effect outcomes, latched, retry blockers)
_RS_EARLIER = {
    "auxiliary_applied": (
        lambda w: _rs_operation(*_RS_REFUSALS["act_click_grant"][:2]), lambda w: _rs_activation(),
        authority.AUTHORITY_EFFECT_UNLISTED, [authority.APPLIED], False,
        ["revalidate_target_after_auxiliary_activity"]),
    "auxiliary_uncertain": (
        lambda w: _rs_operation(*_RS_REFUSALS["act_click_grant"][:2]), _rs_earlier_auxiliary_uncertain,
        authority.AUTHORITY_EFFECT_UNLISTED, [authority.MAY_HAVE_APPLIED], True,
        ["revalidate_target_after_auxiliary_activity"]),
    "primary_applied": (
        lambda w: _rs_operation(*_RS_REFUSALS["act_click_grant"][:2]), _rs_earlier_primary_click,
        authority.AUTHORITY_EFFECT_UNLISTED, [authority.APPLIED], False, ["requested_mutation_effect_unmeasured"]),
    "primary_resize_entered": (
        _rs_bound, _rs_earlier_resize_entered,
        authority.AUTHORITY_DISPLACED, [authority.MAY_HAVE_APPLIED], False, ["requested_mutation_effect_unmeasured"]),
}


@pytest.mark.parametrize("earlier", sorted(_RS_EARLIER))
def test_resize_refusal_after_earlier_activity_keeps_that_activity(resize_route, earlier):
    """A resize refused after the operation already acted is a clean miss
    for its own slice only. What came before - an auxiliary activation,
    applied or unresolved, an applied requested click, or an earlier entered
    resize - keeps its marks, legs, effect row, latch and retry blockers:
    the request stays partial or uncertain, never clean."""
    w = resize_route
    operation, prepare, code, outcomes, latched, blockers = _RS_EARLIER[earlier]
    with operation(w) as context:
        with _rs_request() as scope:
            prepare(w)
            before, entered = _rs_state(0), len(w.calls)
            run = _rs_resize(w)
            whole = _rs_state(0)
        published = _rs_publish(w, run, context, scope)
    # This resize: never entered, never dispatched - a clean miss of its own.
    assert len(w.calls) == entered and run.calls == [] and run.ingress is None
    assert run.admissions == [(authority.UIA_WINDOW, _RS_ROW, code)]
    assert (run.after.marks, run.after.legs) == (_RS_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert isinstance(run.error, AuthorityRefusedError) and run.entry["outcome"] == "not_applied"
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, before.latched)
    assert [row[2] for row in whole.ledger] == outcomes and whole.latched is latched
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence) == (False, blockers)
    # The request as published: still uncertain and not retry-safe, decided by
    # the earlier activity alone.
    assert (published["outcome"], published["journal_certainty"]) == ("unknown", "unknown")
    execution = published["execution"]
    assert (execution["retry_safe"], execution["retry_blocked_by"]) == (False, blockers)
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["retry_safe"] is False and receipt["applied_prefix"] == [1]


def _rs_earlier_window_leg(owner: Any) -> None:
    """An earlier ``uia.window`` leg of the same operation entered through
    the shared guarded leg: its reply is never interpreted, so it may have
    applied and the operation is latched."""
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        with win_helpers._guarded_leg("uia.SetWindowState", detail="earlier window state"):
            pass


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_resize_refused_by_the_operations_latch_adds_no_dispatch(resize_route, owner):
    """Under the shipped resize grant, an operation already latched by an
    unresolved window effect refuses the resize before Resize. That refusal
    invoked nothing: no new mark and no new leg - the restriction, the
    earlier activity and the request-wide uncertainty stay exactly as they
    were."""
    w = resize_route
    with _rs_resize_grant() as context:
        with _rs_request() as scope:
            _rs_earlier_window_leg(owner)
            before = _rs_state(0)
            assert before.latched
            run = _rs_resize(w)
            whole = _rs_state(0)
        published = _rs_publish(w, run, context, scope)
    assert w.calls == [] and run.ingress is None
    assert run.admissions == [(authority.UIA_WINDOW, _RS_ROW, _RS_RESTRICTED)]
    assert isinstance(run.error, InputError) and run.error.outcome == "unknown"
    assert (run.after.marks, run.after.legs) == (_RS_NOTHING, [])
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert (whole.marks, whole.legs, whole.ledger, whole.latched) == (
        before.marks, before.legs, before.ledger, True)
    assert [row[2] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence)[0] is False
    assert run.entry["outcome"] == "unknown"
    receipt = published["authorization"]
    assert published["outcome"] == "unknown" and published["execution"]["retry_safe"] is False
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False
