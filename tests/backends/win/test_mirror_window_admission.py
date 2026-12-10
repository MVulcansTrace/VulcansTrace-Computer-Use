"""The Windows session refuses a WSLg RAIL mirror wherever a window selection resolves to
one, by the window's own Win32 class, before anything is sent to it.

Earlier, the Windows
companion attaching to a ``RAIL_WINDOW`` HWND - ``attached: true``, ``uia.TopLevel.SetActive`` and
``win32.activate_window`` both published ``applied`` - with no refusal and no ``next``: the inventory published the
row's ``kind`` and nothing consulted it at attach. A mirror is the Windows-side host of a Linux window (one pane, no
application controls); the contract names it for a structured refusal with a usable ``next`` and no effect.

As in ``test_attach_title_constraint`` (whose stand-ins this file reuses), ``DesktopSession`` runs over the real
Windows backend and every request crosses the companion's own transport, so each assertion reads the wire frame a
bridge client receives. The world records every activation primitive that reaches a window, the native foreground
those primitives move, whose button an effect invokes, and the Win32 class ``GetClassNameW`` reports per handle.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win import _helpers as win_helpers  # noqa: E402
from src.continuation_contract import is_executable_continuation  # noqa: E402
from src.platform.contracts import WindowRef  # noqa: E402
from src.platform.dispatch_scope import begin_request_scope, end_request_scope  # noqa: E402
from src.session import DesktopSession  # noqa: E402
from tests.authority_helpers import best_effort_operation  # noqa: E402
from tests.backends.win.test_attach_title_constraint import (  # noqa: E402
    NOTHING_DISPATCHED,
    _Fn,
    _Host,
    _NtOs,
    _Window,
    activated,
    attach,
    bound,
    serve,
    values,
)

#: The mirror of one Linux window, a native editor, a native window that shares the mirror's title, and a terminal
#: this session never names (the foreground at the start).
MIRROR, EDITOR, NAMESAKE, TERMINAL = 6030432, 6948960, 2099592, 6030424
MIRROR_TITLE, EDITOR_TITLE = "W5M mirror oracle (Ubuntu-26.04)", "VTCU editor T5"
RAIL, FORMS = "RAIL_WINDOW", _Window.ClassName
CLICK_SAVE = {"command": "act", "mode": "best_effort", "observe": False,
              "action": {"type": "click", "automation_id": "SaveBtn"}}


class _Mirror(_Window):
    """msrdc's RemoteApp host for one Linux window: a single pane with no application controls."""

    ControlTypeName = "PaneControl"
    ClassName = RAIL

    def GetChildren(self) -> List[Any]:
        return []


def stage(w: SimpleNamespace, hwnd: int, pid: int, title: str, *, native: str, uia: str | None = None) -> _Window:
    """Put one top-level window on the desktop: ``native`` is what GetClassNameW reports for its handle, ``uia`` the
    ClassName its UIA provider publishes (the same unless a test separates them)."""
    window = (_Mirror if (uia or native) == RAIL else _Window)(w, hwnd, pid, title)
    window.ClassName = uia or native
    w.windows[hwnd] = window
    w.native_class[hwnd] = native
    return window


@pytest.fixture
def world(tmp_path: Path, monkeypatch: Any) -> Iterator[SimpleNamespace]:
    w = SimpleNamespace(primitives=[], foreground=TERMINAL, retitle_on_activation={}, windows={}, checkpoints=[],
                        invoked=[], native_class={})
    stage(w, MIRROR, 15356, MIRROR_TITLE, native=RAIL)
    stage(w, EDITOR, 13652, EDITOR_TITLE, native=FORMS)
    stage(w, TERMINAL, 16780, "Terminal", native=FORMS)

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
    monkeypatch.setattr(win_helpers, "_native_process_name", lambda _pid: "msrdc.exe")
    monkeypatch.setattr(win_helpers, "_native_window_class", lambda hwnd: w.native_class.get(int(hwnd)))
    host = _Host()
    host.uia = SimpleNamespace(GetRootControl=lambda: SimpleNamespace(GetChildren=lambda: list(w.windows.values())))
    w.host = host
    w.session = DesktopSession(host, tmp_path / "session", settle=0, annotate=False)
    monkeypatch.setattr(w.session, "_update_topology_guard", lambda *, force=False: False)
    yield w
    if not w.session.closed:
        w.session.close()


def mirror_refused(frame: Dict[str, Any], *, window_id: int = MIRROR, title: str = MIRROR_TITLE) -> Dict[str, Any]:
    """The W-5 mirror refusal on the companion's wire: envelope, execution, payload and receipt all say that nothing
    was dispatched and nothing had an effect; the payload names the mirror from its Win32 class; ``next`` is a
    request this session can serve as it stands, and names no Linux window. Returns the payload."""
    assert frame["ok"] is False, frame
    assert frame["dispatched"] is False, frame
    assert frame["execution"] == NOTHING_DISPATCHED, frame
    assert (frame["error"]["type"], frame["error"]["code"]) == ("Refused", "mirror_window_refused"), frame
    result = frame["result"]
    assert (result["status"], result["attached"], result["outcome"]) == ("refused", False, "not_applied")
    assert (result["kind"], result["window_class"]) == ("wslg_mirror", RAIL)
    assert (result["window_id"], result["title"]) == (window_id, title)
    assert result["refusal"]["code"] == "mirror_window_refused"
    assert "dispatched" not in result and "execution" not in result, result
    receipt = result["authorization"]
    assert (receipt["effects"], receipt["applied_prefix"], receipt["mutated_effect_kinds"]) == ([], [], [])
    assert (receipt["primary_outcome"], receipt["uncertainty"]) == ("not_applied", None), receipt
    # A discovery step on this lane: the bridge has no WSLg route, so it offers none and invents no Linux window id.
    assert set(result["next"]) == {"command", "reason"} and result["next"]["command"] == "windows", result["next"]
    assert is_executable_continuation(result["next"])
    assert "applied" not in list(values(frame)), frame
    return result


def untouched(w: SimpleNamespace) -> None:
    assert w.primitives == [], "an activation primitive reached a window"
    assert w.foreground == TERMINAL
    assert w.invoked == []


# ── M1: every selector form that resolves to the mirror is refused before any effect ──────────────────────────


@pytest.mark.parametrize(
    "selector",
    [
        {"window_id": str(MIRROR)},
        {"window_id": str(MIRROR), "title": MIRROR_TITLE},
        {"window_id": str(MIRROR), "title_re": r"^W5M .* \(Ubuntu-26\.04\)$"},
        {"window_id": str(MIRROR), "title": EDITOR_TITLE},
        {"title": MIRROR_TITLE},
        {"title_re": r"^W5M mirror oracle"},
    ],
    ids=["hwnd-only", "hwnd+exact-title", "hwnd+title-pattern", "hwnd+mismatched-title", "exact-title",
         "title-pattern"],
)
def test_an_attach_that_resolves_to_the_mirror_is_refused_with_nothing_sent_to_it(world, selector):
    (frame,) = serve(world, attach(**selector))

    result = mirror_refused(frame)
    assert result["refusal"]["path"] == f"request.{next(iter(selector))}"
    assert result["binding_preserved"] is False  # there was no binding to preserve
    untouched(world)
    assert bound(world) is None


def test_the_foreground_selector_refuses_the_mirror_it_resolves_to(world):
    world.foreground = MIRROR

    (frame,) = serve(world, attach(active=True))

    assert mirror_refused(frame)["refusal"]["path"] == "request.active"
    assert world.primitives == [] and world.foreground == MIRROR
    assert bound(world) is None


def test_the_refusal_does_not_depend_on_an_inventory_having_listed_the_mirror(world):
    """The class is read from the window at admission: the same refusal with no ``windows`` call before it, and
    after one that published the row."""
    cold, inventory, warm = serve(world, attach(window_id=str(MIRROR)), {"command": "windows"},
                                  attach(window_id=str(MIRROR)))

    row = next(row for row in inventory["result"]["windows"] if row["window_id"] == MIRROR)
    assert (row["kind"], row["window_class"]) == ("wslg_mirror", RAIL)
    assert mirror_refused(cold) == mirror_refused(warm) | {"authorization": cold["result"]["authorization"]}
    untouched(world)


# ── Identity is the Win32 class of the window as it is now: not a title, not a UIA name, not a remembered row ─────


def test_a_native_window_that_shares_the_mirrors_title_attaches(world):
    """The title pattern ``"<title> (<distro>)"`` identifies nothing: a Windows application carrying it is a
    legitimate Windows attachment."""
    world.windows.pop(MIRROR)
    stage(world, NAMESAKE, 4242, MIRROR_TITLE, native=FORMS)

    (frame,) = serve(world, attach(window_id=str(NAMESAKE), title=MIRROR_TITLE))

    assert frame["ok"] is True and frame["result"]["attached"] is True, frame
    assert frame["result"]["window"]["kind"] == "application"
    assert world.primitives == activated(NAMESAKE)
    assert (world.foreground, bound(world)) == (NAMESAKE, NAMESAKE)


def test_the_win32_class_decides_where_the_uia_provider_publishes_another_name(world):
    """GetClassNameW is the authority. A window the window manager reports as RAIL_WINDOW is refused whatever name
    its UIA provider publishes; a window whose provider publishes "RAIL_WINDOW" over another Win32 class is an
    application and attaches. The inventory's ``kind`` says the same as the admission in both cases."""
    stage(world, MIRROR, 15356, MIRROR_TITLE, native=RAIL, uia="RemoteAppHost")
    stage(world, NAMESAKE, 4242, "Looks like a mirror", native=FORMS, uia=RAIL)

    inventory, disguised, lookalike = serve(world, {"command": "windows"}, attach(window_id=str(MIRROR)),
                                            attach(window_id=str(NAMESAKE)))

    kinds = {row["window_id"]: row["kind"] for row in inventory["result"]["windows"]}
    assert (kinds[MIRROR], kinds[NAMESAKE]) == ("wslg_mirror", "application")
    assert disguised["ok"] is False and disguised["error"]["code"] == "mirror_window_refused", disguised
    assert disguised["result"]["window_class"] == RAIL
    assert lookalike["ok"] is True and lookalike["result"]["attached"] is True, lookalike
    assert world.primitives == activated(NAMESAKE)
    assert bound(world) == NAMESAKE


def test_a_handle_is_judged_as_the_window_it_is_now_not_the_one_an_inventory_listed(world):
    """After an inventory listed the mirror, its handle is reused by a Windows application (attaches), and the
    editor's handle becomes a mirror (refused): no row remembered from the inventory admits or refuses anything."""
    inventory, reused_by_application, became_mirror = serve(
        world,
        {"command": "windows"},
        lambda: stage(world, MIRROR, 4242, "Report.docx - Editor", native=FORMS),
        attach(window_id=str(MIRROR)),
        lambda: world.checkpoints.append((list(world.primitives), bound(world))),
        lambda: stage(world, EDITOR, 15356, "Other Linux window (Ubuntu-26.04)", native=RAIL),
        world.primitives.clear,
        attach(window_id=str(EDITOR)),
    )

    listed = {row["window_id"]: row["kind"] for row in inventory["result"]["windows"]}
    assert (listed[MIRROR], listed[EDITOR]) == ("wslg_mirror", "application")
    assert reused_by_application["ok"] is True and reused_by_application["result"]["attached"] is True
    assert world.checkpoints == [(activated(MIRROR), MIRROR)]
    result = mirror_refused(became_mirror, window_id=EDITOR, title="Other Linux window (Ubuntu-26.04)")
    assert result["binding_preserved"] is True
    assert world.primitives == []
    assert bound(world) == MIRROR


def test_a_mirror_that_has_gone_is_the_stale_window_refusal_not_a_mirror_refusal(world):
    (frame,) = serve(world, lambda: world.windows.pop(MIRROR), attach(window_id=str(MIRROR), title=MIRROR_TITLE))

    assert frame["ok"] is False and frame["error"]["code"] == "window_not_found", frame
    assert frame["dispatched"] is False and frame["execution"] == NOTHING_DISPATCHED
    untouched(world)


def test_a_title_the_mirror_shares_with_a_native_window_is_the_ambiguity_refusal_and_selects_neither(world):
    stage(world, NAMESAKE, 4242, MIRROR_TITLE, native=FORMS)

    (frame,) = serve(world, attach(title=MIRROR_TITLE))

    assert frame["ok"] is False and frame["error"]["code"] == "ambiguous_window", frame
    assert frame["dispatched"] is False
    assert {row["window_id"] for row in frame["result"]["candidates"]} == {MIRROR, NAMESAKE}
    untouched(world)
    assert bound(world) is None


# ── Binding, repetition, and the session afterwards ──────────────────────────────────────────────────────────────


def test_repeated_mirror_refusals_keep_the_binding_the_foreground_and_the_session_usable(world):
    frames = serve(
        world,
        attach(window_id=str(EDITOR), title=EDITOR_TITLE),
        world.primitives.clear,
        attach(window_id=str(MIRROR)),
        attach(window_id=str(MIRROR), title=MIRROR_TITLE),
        attach(window_id=str(MIRROR), title_re="mirror oracle"),
        lambda: world.checkpoints.append((list(world.primitives), world.foreground, bound(world))),
        CLICK_SAVE,
        {"command": "windows"},
        {"command": "status"},
        attach(window_id=str(TERMINAL)),
    )

    first, *refusals, _click, inventory, status, usable = frames
    assert first["result"]["attached"] is True
    for frame in refusals:
        assert mirror_refused(frame)["binding_preserved"] is True
    assert world.checkpoints == [([], EDITOR, EDITOR)]
    assert world.invoked == [EDITOR], "the next effect did not reach the binding the refusals preserved"
    assert inventory["ok"] is True and status["ok"] is True
    assert usable["ok"] is True and usable["result"]["attached"] is True
    assert world.primitives == activated(TERMINAL)
    assert bound(world) == TERMINAL


def test_native_windows_attach_alongside_mirror_refusals_and_keep_the_f_w5_title_contract(world):
    """Legitimate Windows attachments are unchanged between mirror refusals, and a native window beside a title it
    does not carry is still a refusal - decided before activation, with its own ``next``."""
    native, mirror, wrong_title, again = serve(
        world,
        attach(window_id=str(EDITOR)),
        attach(window_id=str(MIRROR)),
        attach(window_id=str(TERMINAL), title=EDITOR_TITLE),
        attach(window_id=str(EDITOR), title=EDITOR_TITLE),
    )

    assert native["ok"] is True and native["result"]["authorization"]["primary_outcome"] == "applied"
    assert [effect["detail"] for effect in native["result"]["authorization"]["effects"]] == [
        "uia.TopLevel.SetActive:switch_window",
        "win32.activate_window:BringWindowToTop/SetForegroundWindow",
    ]
    mirror_refused(mirror)
    assert (wrong_title["error"]["code"], wrong_title["dispatched"]) == ("window_not_found", False)
    assert wrong_title["result"]["message"] == "explicit title constraint does not match the selected native window"
    assert wrong_title["result"]["next"]["choose"] == "candidates[].attach"
    assert again["ok"] is True
    assert world.primitives == activated(EDITOR) + activated(EDITOR)
    assert bound(world) == EDITOR


def test_a_selecting_act_cannot_move_the_session_onto_the_mirror(world):
    """``act switch_window`` reaches the same backend switch as an attach: naming the mirror sends nothing to any
    window and the session stays bound - and still acts - where it was."""
    attached, switch, _click = serve(
        world,
        attach(window_id=str(EDITOR)),
        world.primitives.clear,
        {"command": "act", "mode": "best_effort", "observe": False,
         "action": {"type": "switch_window", "window_id": str(MIRROR)}},
        lambda: world.checkpoints.append((list(world.primitives), world.foreground, bound(world))),
        CLICK_SAVE,
    )

    assert attached["result"]["attached"] is True
    assert switch["ok"] is False, switch
    assert "applied" not in list(values(switch)), switch
    assert world.checkpoints == [([], EDITOR, EDITOR)]
    assert world.invoked == [EDITOR]


# ── The backend's own selection points, inside an admitted operation ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "select",
    [
        lambda host: host.switch_window(window_id=str(MIRROR)),
        lambda host: host.switch_window(window_id=str(MIRROR), expected_title=MIRROR_TITLE),
        lambda host: host.switch_window(title=MIRROR_TITLE),
        lambda host: host.find_window(title=MIRROR_TITLE),
        lambda host: host.find_window(title_re="mirror oracle"),
        lambda host: host.activate_window(WindowRef(platform="win32", native_id=str(MIRROR), title=MIRROR_TITLE)),
    ],
    ids=["switch-hwnd", "switch-hwnd+expected-title", "switch-title", "find-title", "find-title-pattern",
         "activate-ref"],
)
def test_no_backend_selection_decides_adopts_or_activates_a_mirror(world, monkeypatch, select):
    """Each place ``WindowMixin`` adopts a window refuses the mirror first: before the protected-recipient gate decides the window (its
    decision is never asked), before the window is adopted, and before any primitive is admitted or sent."""
    decided: List[Any] = []
    real = world.host._protected_recipient
    monkeypatch.setattr(world.host, "_protected_recipient",
                        lambda control, *a, **k: (decided.append(control.NativeWindowHandle), real(control, *a, **k))[1])
    scope, token = begin_request_scope()
    try:
        with best_effort_operation("attach", request={"window_id": str(MIRROR)}) as context:
            with pytest.raises(RuntimeError, match="WSLg RemoteApp mirror") as refusal:
                select(world.host)
            assert context.execution is not None
            effects = list(context.execution.effects)
    finally:
        end_request_scope(token)

    assert (refusal.value.window_id, refusal.value.window_class) == (MIRROR, RAIL)
    assert decided == [] and effects == []
    assert scope.evidence().dispatched is False
    untouched(world)
    assert bound(world) is None
