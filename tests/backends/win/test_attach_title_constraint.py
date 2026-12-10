"""An attach that names a native window beside a title that window does not carry is
refused before anything activates it, and a refused attach leaves the backend bound where its reply says.

Earlier, an attach of a valid
``window_id`` beside a non-matching ``title`` activating the window first - ``uia.TopLevel.SetActive`` and
``win32.activate_window``, both published ``applied`` - and only then refusing ``window_not_found`` with
``dispatched: true``: a refusal that had moved the foreground. The same refusal also left the refused window adopted
on the Windows backend, which had no binding snapshot for the session to restore, under a reply saying
``binding_preserved: true``; the session's next effect reached the refused window.

Here ``DesktopSession`` runs over the real Windows backend - ``WindowMixin.switch_window`` and the real
``_helpers._native_activate_window`` over a fake ``user32`` - and every request crosses the Windows companion's own
transport (``serve_jsonl`` over an ``InProcessClient``), so each assertion reads the wire frame a bridge or router
client receives. Only the UIA controls, ``user32`` and the host-observation reads stand in; the world records every
activation primitive that reaches a window, the native foreground those primitives move, and whose button an effect
invokes.
"""
from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterator, List, TextIO, Tuple, cast

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win import WinBackend  # noqa: E402
from src.backends.win import _helpers as win_helpers  # noqa: E402
from src.platform.dispatch_scope import begin_request_scope, end_request_scope  # noqa: E402
from src.sdk.client import InProcessClient, serve_jsonl  # noqa: E402
from src.session import DesktopSession  # noqa: E402
from tests.authority_helpers import best_effort_operation  # noqa: E402

#: Two editors carry T1 (a same-title twin pair), one carries T5; the terminal is a window this session never names.
E1, E2, E5, TERMINAL = 2099592, 2360410, 6948960, 6030424
T1, T5 = "VTCU editor T1", "VTCU editor T5"
TITLE_REFUSAL = "explicit title constraint does not match the selected native window"
#: What an attach's switch sends to the window it activates (its UIA SetFocus leg is not part of an attach grant).
ACTIVATION = ("SetActive", "BringWindowToTop", "SetForegroundWindow")
#: The frame-level execution of a request that dispatched nothing, as the stale-window refusal publishes it live.
NOTHING_DISPATCHED = {"auxiliary": {"dispatched": False}, "primary": {"dispatched": False},
                      "retry_safe": True, "unresolved_effects": False}

Step = Dict[str, Any] | Callable[[], None]


class _Window:
    """A staged top-level ``uiautomation.Control``; its activation primitives move the world's foreground."""

    ControlTypeName = "WindowControl"
    ClassName = "WindowsForms10.Window.8.app.0.test"
    AutomationId = ""
    HasKeyboardFocus = False

    def __init__(self, w: SimpleNamespace, hwnd: int, pid: int, title: str) -> None:
        self._w, self.NativeWindowHandle, self.ProcessId, self.Name = w, hwnd, pid, title
        self.BoundingRectangle = SimpleNamespace(left=100, top=100, right=688, bottom=513)
        self._save = _SaveButton(w, hwnd, pid)

    def GetChildren(self) -> List[Any]:
        return [self._save]

    def GetWindowPattern(self) -> Any:
        raise RuntimeError("no WindowPattern")

    def SetActive(self, waitTime: float = 0) -> bool:
        self._w.primitives.append(("SetActive", self.NativeWindowHandle))
        self._w.foreground = self.NativeWindowHandle
        # An application that retitles itself when it is activated.
        self.Name = self._w.retitle_on_activation.get(self.NativeWindowHandle, self.Name)
        return True

    def SetFocus(self) -> bool:
        self._w.primitives.append(("SetFocus", self.NativeWindowHandle))
        return True


class _SaveButton:
    """The "SaveBtn" button inside one window; its Invoke records the window it belongs to."""

    Name, AutomationId, ControlTypeName, ClassName = "Save", "SaveBtn", "ButtonControl", "Button"
    IsEnabled, IsOffscreen, HasKeyboardFocus, NativeWindowHandle = True, False, False, 0

    def __init__(self, w: SimpleNamespace, owner: int, pid: int) -> None:
        self._w, self._owner, self.ProcessId, self.RuntimeId = w, owner, pid, [42, owner, 7]
        self.BoundingRectangle = SimpleNamespace(left=120, top=400, right=200, bottom=430)

    def GetRuntimeId(self) -> List[int]:
        return list(self.RuntimeId)

    def GetChildren(self) -> List[Any]:
        return []

    def GetInvokePattern(self) -> Any:
        return SimpleNamespace(Invoke=lambda: self._w.invoked.append(self._owner))

    def GetSelectionItemPattern(self) -> None:
        return None

    def GetTogglePattern(self) -> None:
        return None

    def GetPattern(self, _pattern_id: Any) -> None:
        return None


class _Fn:
    """A ``ctypes`` foreign function: prototypes are assigned to it, calls reach the world."""

    def __init__(self, call: Callable[..., Any]) -> None:
        self._call, self.argtypes, self.restype = call, None, None

    def __call__(self, *args: Any) -> Any:
        return self._call(*args)


class _NtOs:
    """``os`` as the Windows helpers see it on a Windows host; everything else is the real module."""

    name = "nt"

    def __getattr__(self, attr: str) -> Any:
        return getattr(os, attr)


class _Host(WinBackend):
    """The real Windows backend; only host-observation reads stand in."""

    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((8, 8, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Any:
        return []


@pytest.fixture
def world(tmp_path: Path, monkeypatch: Any) -> Iterator[SimpleNamespace]:
    w = SimpleNamespace(primitives=[], foreground=TERMINAL, retitle_on_activation={}, windows={}, checkpoints=[],
                        invoked=[])
    for hwnd, pid, title in ((E1, 13960, T1), (E2, 17700, T1), (E5, 13652, T5), (TERMINAL, 16780, "Terminal")):
        w.windows[hwnd] = _Window(w, hwnd, pid, title)

    def user32_call(name: str, moves_foreground: bool) -> _Fn:
        def call(hwnd: Any, *_rest: Any) -> bool:
            w.primitives.append((name, int(hwnd.value)))
            if moves_foreground:
                w.foreground = int(hwnd.value)
            return True
        return _Fn(call)

    user32 = SimpleNamespace(
        IsIconic=_Fn(lambda _hwnd: False),
        ShowWindow=user32_call("ShowWindow", False),
        BringWindowToTop=user32_call("BringWindowToTop", False),
        SetForegroundWindow=user32_call("SetForegroundWindow", True),
    )
    monkeypatch.setattr(win_helpers, "os", _NtOs())
    monkeypatch.setattr(win_helpers.ctypes, "windll", SimpleNamespace(user32=user32), raising=False)
    monkeypatch.setattr(win_helpers, "_native_foreground_window", lambda: w.foreground)
    monkeypatch.setattr(win_helpers, "_native_owner_window", lambda _hwnd: None)
    monkeypatch.setattr(win_helpers, "_native_process_name", lambda _pid: "RequalEditor.exe")
    monkeypatch.setattr(win_helpers, "_native_window_class", lambda _hwnd: _Window.ClassName)
    host = _Host()
    host.uia = SimpleNamespace(GetRootControl=lambda: SimpleNamespace(GetChildren=lambda: list(w.windows.values())))
    w.host = host
    w.session = DesktopSession(host, tmp_path / "session", settle=0, annotate=False)
    monkeypatch.setattr(w.session, "_update_topology_guard", lambda *, force=False: False)
    yield w
    if not w.session.closed:
        w.session.close()


def attach(**selector: Any) -> Dict[str, Any]:
    return {"command": "attach", "mode": "best_effort", "observe": False, **selector}


def serve(w: SimpleNamespace, *steps: Step) -> List[Dict[str, Any]]:
    """Send ``steps`` - request bodies, and world changes made between them - through the Windows companion's own
    JSONL transport; return one wire frame per request, in order."""
    out = io.StringIO()

    def lines() -> Iterator[str]:
        for index, step in enumerate(steps):
            if callable(step):
                step()
            else:
                yield json.dumps({"id": f"r{index}", **step}) + "\n"

    # serve_jsonl only iterates its input; a generator lets world changes land between two requests.
    serve_jsonl(InProcessClient(w.session), cast(TextIO, lines()), out)
    return [frame for frame in map(json.loads, out.getvalue().splitlines()) if frame.get("event") != "ready"]


def bound(w: SimpleNamespace) -> Any:
    return getattr(getattr(w.host, "_window", None), "NativeWindowHandle", None)


def activated(hwnd: int) -> List[Tuple[str, int]]:
    return [(name, hwnd) for name in ACTIVATION]


def values(value: Any) -> Iterator[Any]:
    if isinstance(value, dict):
        for item in value.values():
            yield from values(item)
    elif isinstance(value, list):
        for item in value:
            yield from values(item)
    else:
        yield value


def refused_with_nothing_dispatched(frame: Dict[str, Any]) -> Dict[str, Any]:
    """The W-5 refusal contract on the wire: nothing bound, a usable ``next``, and a frame whose envelope, execution,
    payload and receipt all say that nothing was dispatched and nothing had an effect. Returns the payload."""
    assert frame["ok"] is False, frame
    assert frame["dispatched"] is False, frame
    assert frame["error"]["code"] == "window_not_found", frame
    assert frame["execution"] == NOTHING_DISPATCHED, frame
    result = frame["result"]
    assert result["attached"] is False
    # serve_jsonl publishes no dispatch keys on a payload that measured nothing: their absence reads as NO.
    assert "dispatched" not in result and "execution" not in result, result
    receipt = result["authorization"]
    assert (receipt["effects"], receipt["applied_prefix"], receipt["mutated_effect_kinds"]) == ([], [], [])
    assert (receipt["primary_outcome"], receipt["uncertainty"]) == ("not_applied", None), receipt
    assert (result["next"]["command"], result["next"]["choose"]) == ("attach", "candidates[].attach")
    # Response and receipt agree: no outcome anywhere in the frame claims an effect.
    assert "applied" not in list(values(frame)), frame
    return result


# ── the title constraint is decided before activation ──────────────────


@pytest.mark.parametrize(
    "constraint",
    [{"title": T5}, {"title_re": "T5$"}, {"title": ""}, {"title": T1, "title_re": "T5$"}],
    ids=["title", "title_re", "empty-title", "title-matches-title_re-does-not"],
)
def test_a_title_the_addressed_window_does_not_carry_refuses_before_any_activation(world, constraint):
    (frame,) = serve(world, attach(window_id=str(E1), **constraint))

    result = refused_with_nothing_dispatched(frame)
    assert result["message"] == TITLE_REFUSAL
    assert result["request"] == {"pid": None, "window_id": str(E1), "active": False, "selector": constraint}
    assert {E1, E2, E5} <= {row["window_id"] for row in result["candidates"]}
    assert world.primitives == []
    assert world.foreground == TERMINAL
    assert bound(world) is None


def test_the_title_refusal_is_the_frame_the_stale_window_refusal_already_publishes(world):
    """The repaired refusal is not a new shape: envelope, error, execution, receipt facts, payload keys and ``next``
    are those of the existing pre-activation W-5 refusal (a window id that no longer exists)."""
    title_refusal, stale_refusal = serve(
        world,
        attach(window_id=str(E1), title=T5),
        lambda: world.windows.pop(E1),
        attach(window_id=str(E1), title=T1),
    )

    for frame in (title_refusal, stale_refusal):
        refused_with_nothing_dispatched(frame)
    facts = ("decision", "primary_outcome", "effects", "applied_prefix", "mutated_effect_kinds",
             "requested_mutation_applied", "retry_safe", "uncertainty", "completion_source", "exact_recipient_claimed")
    assert {k: title_refusal["result"]["authorization"][k] for k in facts} == {
        k: stale_refusal["result"]["authorization"][k] for k in facts}
    for key in ("ok", "dispatched", "error", "execution"):
        assert title_refusal[key] == stale_refusal[key], key
    assert set(title_refusal["result"]) == set(stale_refusal["result"])
    assert title_refusal["result"]["next"] == stale_refusal["result"]["next"]
    assert world.primitives == []


def test_the_active_window_selector_decides_its_title_before_activating_that_window(world):
    """``active`` resolves to the foreground window (here a window the session never named): a title it does not carry
    refuses with nothing sent to it."""
    (frame,) = serve(world, attach(active=True, title=T5))

    assert refused_with_nothing_dispatched(frame)["message"] == TITLE_REFUSAL
    assert world.primitives == []
    assert world.foreground == TERMINAL


def test_the_backend_switch_refuses_an_expected_title_before_it_adopts_admits_or_activates(world):
    """``WindowMixin.switch_window`` itself, inside an admitted attach: the title constraint is decided on the window
    the native identity selected, before the window is adopted or any primitive is admitted or sent."""
    scope, token = begin_request_scope()
    try:
        with best_effort_operation("attach", request={"window_id": str(E1), "title": T5}) as context:
            with pytest.raises(RuntimeError, match=TITLE_REFUSAL):
                world.host.switch_window(window_id=str(E1), expected_title=T5)
            with pytest.raises(RuntimeError, match=TITLE_REFUSAL):
                world.host.switch_window(window_id=str(E1), expected_title_re="T5$")
            assert context.execution is not None
            effects = list(context.execution.effects)
    finally:
        end_request_scope(token)

    assert effects == []
    assert scope.evidence().dispatched is False
    assert world.primitives == []
    assert bound(world) is None


def test_repeated_refusals_leave_the_prior_binding_the_foreground_and_the_session_usable(world):
    frames = serve(
        world,
        attach(window_id=str(E1), title=T1),
        world.primitives.clear,
        attach(window_id=str(E2), title=T5),
        attach(window_id=str(E5), title=T1),
        attach(window_id=str(E1), title=T5),
        lambda: world.checkpoints.append((list(world.primitives), world.foreground, bound(world))),
        attach(window_id=str(E5), title=T5),
    )

    first, *refusals, usable = frames
    assert first["result"]["attached"] is True
    for frame in refusals:
        result = refused_with_nothing_dispatched(frame)
        assert result["message"] == TITLE_REFUSAL
        assert result["binding_preserved"] is True
    assert world.checkpoints == [([], E1, E1)]
    assert usable["ok"] is True and usable["result"]["attached"] is True
    assert usable["result"]["authorization"]["primary_outcome"] == "applied"
    assert world.primitives == activated(E5)
    assert (world.foreground, bound(world)) == (E5, E5)


@pytest.mark.parametrize(
    ("bound_first", "refused", "retitles"),
    [((E1, T1), (E2, T5), False), ((E5, T5), (E1, T1), True)],
    ids=["refused-before-activation", "refused-after-its-activation"],
)
def test_after_a_refused_attach_the_next_effect_reaches_the_binding_the_reply_preserved(
        world, bound_first, refused, retitles):
    """A refusal saying ``binding_preserved: true`` must mean it on the backend that executes the next effect: the
    session's next click reaches the window it was bound to - never the window the refused attach named, whether the
    refusal came before any activation or after the one activation a retitling window received - and no further
    activation follows the refusal."""
    (kept, kept_title), (named, named_title) = bound_first, refused
    if retitles:
        world.retitle_on_activation[named] = f"{named_title} (active)"
    first, refusal, _click = serve(
        world,
        attach(window_id=str(kept), title=kept_title),
        attach(window_id=str(named), title=named_title),
        lambda: world.checkpoints.append((bound(world), len(world.primitives))),
        {"command": "act", "mode": "best_effort", "observe": False,
         "action": {"type": "click", "automation_id": "SaveBtn"}},
    )

    assert first["result"]["attached"] is True
    assert (refusal["ok"], refusal["error"]["code"], refusal["result"]["binding_preserved"]) == (
        False, "window_not_found", True)
    assert refusal["dispatched"] is retitles
    ((backend_window, primitives_after_refusal),) = world.checkpoints
    assert backend_window == kept
    assert world.invoked == [kept], "the next effect reached a window the session was not bound to"
    assert len(world.primitives) == primitives_after_refusal, "an activation followed the refusal"


# ── Preserved: matching constraints, stale identities, an activation that retitles ──


@pytest.mark.parametrize(
    "constraint",
    [{}, {"title": T1}, {"title_re": "^VTCU editor T1$"}, {"title": T1, "title_re": "T1$"}],
    ids=["window_id-alone", "title", "title_re", "title-and-title_re"],
)
def test_matching_constraints_attach_and_activate_exactly_that_window(world, constraint):
    (frame,) = serve(world, attach(window_id=str(E1), **constraint))

    assert frame["ok"] is True and frame["result"]["attached"] is True, frame
    receipt = frame["result"]["authorization"]
    assert receipt["primary_outcome"] == "applied"
    assert [effect["detail"] for effect in receipt["effects"]] == [
        "uia.TopLevel.SetActive:switch_window",
        "win32.activate_window:BringWindowToTop/SetForegroundWindow",
    ]
    assert world.primitives == activated(E1)
    assert (world.foreground, bound(world)) == (E1, E1)


def test_a_stale_window_id_is_refused_without_substituting_its_live_twin(world):
    (frame,) = serve(world, lambda: world.windows.pop(E1), attach(window_id=str(E1), title=T1))

    refused_with_nothing_dispatched(frame)
    assert world.primitives == []
    assert world.foreground == TERMINAL
    assert bound(world) is None


def test_a_window_its_own_activation_retitles_is_refused_after_that_one_activation_and_nothing_more(world):
    """The constraint held when it was decided; the window then retitled itself on activation, so the session's
    check refuses after the activation. That refusal must report the activation - never ``not_applied`` - and
    nothing follows it: no second activation, no other window, no binding, no retry advertised as safe."""
    world.retitle_on_activation[E1] = f"{T1} (active)"

    refused, retry = serve(
        world,
        attach(window_id=str(E1), title=T1),
        lambda: world.checkpoints.append((list(world.primitives), bound(world))),
        attach(window_id=str(E1), title=f"{T1} (active)"),
    )

    assert (refused["ok"], refused["error"]["code"]) == (False, "window_not_found")
    assert refused["result"]["message"] == TITLE_REFUSAL
    assert refused["dispatched"] is True
    assert refused["execution"]["primary"]["dispatched"] is True
    assert refused["execution"]["retry_safe"] is False
    assert refused["result"]["authorization"]["primary_outcome"] != "not_applied"
    assert world.checkpoints == [(activated(E1), None)]
    assert retry["ok"] is True and retry["result"]["attached"] is True
    assert bound(world) == E1
