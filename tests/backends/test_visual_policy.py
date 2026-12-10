"""Behavioural boundary for attached pixel-derived input (Option E).

Route taxonomy covered here, on the real backend methods, with vision, capture
and input boundaries stubbed:

| route (Linux)                      | attached | unbound |
|------------------------------------|----------|---------|
| ``_visual_click`` (template)       | refuse   | dispatch|
| ``hover`` visual branch            | refuse   | dispatch|
| ``hover_text`` (OCR hover)         | refuse   | proceeds|
| ``ocr_click`` (OCR click)          | refuse   | proceeds|
| semantic branch of ``click/hover`` | allowed (mixed selector keeps the control route) |
| raw ``click_at``/``hover_at``      | allowed; a reused XID is never activated |

| route (Windows)                    | attached | unbound |
|------------------------------------|----------|---------|
| ``_visual_click`` (template)       | refuse   | dispatch|
| ``hover`` visual branch            | refuse   | dispatch|
| ``hover_text`` / ``ocr_click``     | refuse   | proceeds|
| semantic branch of ``hover``       | allowed  | allowed |

Attachment indicators are the identity facts retained at selection time:
native X11 window id, exact anchor, AT-SPI frame address or selected process
(launch/find/visit, native Wayland), Windows window/identity. A failed read
cannot hide one, and a stale object is never truth-tested. A backend that
retained nothing is unbound, so raw screen-wide visual input keeps working.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from src.backends.linux import _helpers as linux_helpers
from src.backends.linux.input import InputMixin as LinuxInput
from src.backends.visual_policy import (
    ATTACHED_VISUAL_INPUT_CODE,
    AttachedVisualInputRefused,
    attached_surface,
    require_unbound_visual_input,
)
from src.backends.win.input import InputMixin as WinInput
from src.backends.win.uia import UiaMixin
from src.platform.contracts import InputError
from tests.authority_helpers import best_effort_operation


class _WinBackend(UiaMixin, WinInput):
    """Bare Windows mixin host: no attachment unless a test sets one."""

    def __init__(self) -> None:
        pass


class _Acc:
    def get_role_name(self) -> str:
        return "push button"


class _Rect:
    left, top, right, bottom = 10, 20, 30, 40


class _Ctrl:
    BoundingRectangle = _Rect()


# -- the predicate ---------------------------------------------------------


def test_a_fake_or_bare_backend_is_unbound():
    class _Fake:
        pass

    assert attached_surface(_Fake()) is None
    assert attached_surface(LinuxInput()) is None
    assert attached_surface(_WinBackend()) is None
    assert require_unbound_visual_input(LinuxInput()) is None


def test_none_valued_attachment_fields_stay_unbound():
    class _Cleared:
        window_id = None
        _window_id = None
        _exact_native_anchor = None
        _atspi_pid = None
        _pid = None
        _atspi_frame_address = None
        _window = None
        _window_identity = None

    assert attached_surface(_Cleared()) is None


@pytest.mark.parametrize(
    "facts, surface",
    [
        ({"window_id": "0x400001"}, "native window"),
        ({"_window_id": 0x400001}, "native window"),
        ({"_exact_native_anchor": 0x400002}, "native window"),
        ({"_atspi_frame_address": {"bus_name": ":1.5", "object_path": "/n/1"}},
         "an accessibility frame"),
        ({"_atspi_pid": 77}, "an attached process"),
        ({"_pid": 77}, "an attached process"),
        ({"_window": object()}, "a Windows window"),
        ({"_window_identity": (0x1001, 77)}, "a Windows window"),
    ],
    ids=["public-window-id", "native-window", "exact-anchor", "atspi-frame",
         "atspi-pid", "selected-pid", "windows-window", "windows-identity"],
)
def test_a_retained_selection_is_an_attachment(facts, surface):
    backend = types.SimpleNamespace(**facts)
    assert surface in (attached_surface(backend) or "")
    with pytest.raises(AttachedVisualInputRefused) as refused:
        require_unbound_visual_input(backend)
    assert refused.value.outcome == "not_applied"
    assert refused.value.code == ATTACHED_VISUAL_INPUT_CODE
    assert isinstance(refused.value, InputError)


def test_a_stale_indicator_survives_every_failed_read():
    """The refusal never probes liveness/geometry, so a failed read cannot
    turn an attachment into an unbound backend."""

    class _Stale:
        _window_id = 0x400001

        def native_window_liveness(self, _xid):
            raise RuntimeError("X server unreachable")

        def _window_map_state(self, _xid):
            raise RuntimeError("unreadable")

        def _window_pid(self, _xid):
            raise RuntimeError("unreadable")

    backend = _Stale()
    assert attached_surface(backend) == "native window 4194305"
    with pytest.raises(AttachedVisualInputRefused):
        require_unbound_visual_input(backend)


def test_a_stale_uia_object_is_never_truth_tested():
    class _PoisonUia:
        def __bool__(self):
            raise AssertionError("stale UIA object must not be truth-tested")

        def __repr__(self):
            raise AssertionError("stale UIA object must not be repr'd")

    backend = types.SimpleNamespace(_window=_PoisonUia())
    assert attached_surface(backend) == "a Windows window"
    with pytest.raises(AttachedVisualInputRefused):
        require_unbound_visual_input(backend)


# -- Linux routes ----------------------------------------------------------


def _linux_attached(**facts: Any) -> LinuxInput:
    host = LinuxInput()
    object.__setattr__(host, "_window_id", 0x400001)
    for key, value in facts.items():
        object.__setattr__(host, key, value)
    return host


def _recording(monkeypatch):
    seen: dict[str, list] = {"capture": [], "match": [], "click": [], "hover": []}
    host = LinuxInput()
    host._capture_window_xwd = lambda: seen["capture"].append("xwd") or object()
    host._fresh_window_geometry = lambda: {"x": 5, "y": 7}
    host.click_at = lambda x, y, **kw: seen["click"].append((x, y)) or "xdotool"
    host.hover_at = lambda x, y, **kw: seen["hover"].append((x, y)) or "xdotool"
    monkeypatch.setattr(
        "src.vision.find_visual_in",
        lambda *a, **k: seen["match"].append(a) or {
            "center_x": 11, "center_y": 22, "confidence": 0.9,
        },
    )
    return host, seen


def test_linux_visual_click_refuses_attached_before_capture_match_or_click(monkeypatch):
    host, seen = _recording(monkeypatch)
    object.__setattr__(host, "_window_id", 0x400001)
    with pytest.raises(AttachedVisualInputRefused) as refused:
        host._visual_click("template.png")
    assert refused.value.code == ATTACHED_VISUAL_INPUT_CODE
    assert seen == {"capture": [], "match": [], "click": [], "hover": []}


def test_linux_visual_click_unbound_still_dispatches(monkeypatch):
    host, seen = _recording(monkeypatch)
    assert host._visual_click("template.png") == "visual:0.90"
    assert seen["capture"] == ["xwd"]
    assert seen["click"] == [(16, 29)]


def test_linux_visual_hover_refuses_attached_before_capture_or_motion(monkeypatch):
    host, seen = _recording(monkeypatch)
    object.__setattr__(host, "_window_id", 0x400001)
    with pytest.raises(AttachedVisualInputRefused):
        host.hover(visual="template.png")
    assert seen["capture"] == [] and seen["hover"] == [] and seen["match"] == []


def test_linux_mixed_selector_keeps_its_semantic_route_while_attached(monkeypatch):
    """The tree search is read-only and runs first: a control that exists is
    hovered through its own bounds, never downgraded to the refused visual
    branch."""
    host, seen = _recording(monkeypatch)
    object.__setattr__(host, "_window_id", 0x400001)
    host._find_single = lambda **kw: _Acc()
    host._authoritative_screen_bounds = lambda acc: {
        "left": 10, "top": 20, "width": 30, "height": 40,
    }
    assert host.hover(name="Save", visual="template.png") == "xdotool"
    assert seen["hover"] == [(25, 40)] and seen["capture"] == []


def test_linux_visual_hover_refuses_when_the_named_control_is_absent(monkeypatch):
    host, seen = _recording(monkeypatch)
    object.__setattr__(host, "_window_id", 0x400001)
    host._find_single = lambda **kw: (_ for _ in ()).throw(RuntimeError("absent"))
    with pytest.raises(AttachedVisualInputRefused):
        host.hover(name="Save", visual="template.png")
    assert seen["capture"] == [] and seen["match"] == [] and seen["hover"] == []


def _stub_ocr(monkeypatch):
    ocr = types.ModuleType("src.vision.ocr")
    ocr.OcrTextNotFoundError = RuntimeError
    ocr.find_text = lambda *a, **k: None
    ocr.safe_click_point = lambda match, offset, frame_size=None: (
        match["center_x"], match["center_y"],
    )
    monkeypatch.setitem(sys.modules, "src.vision.ocr", ocr)


@pytest.mark.parametrize("method", ["hover_text", "ocr_click"])
def test_linux_ocr_routes_refuse_attached_before_capture(monkeypatch, method):
    _stub_ocr(monkeypatch)
    host, seen = _recording(monkeypatch)
    object.__setattr__(host, "_window_id", 0x400001)
    with pytest.raises(AttachedVisualInputRefused) as refused:
        getattr(host, method)(text="Save")
    assert refused.value.code == ATTACHED_VISUAL_INPUT_CODE
    assert seen["capture"] == [] and seen["click"] == [] and seen["hover"] == []


@pytest.mark.parametrize(
    "facts",
    [
        {"_atspi_pid": 77},
        {"_atspi_frame_address": {"bus_name": ":1.5", "object_path": "/n/1"}},
        {"_pid": 77},
    ],
    ids=["atspi-pid", "atspi-frame", "selected-process"],
)
def test_linux_windowless_attachments_refuse_the_same_way(monkeypatch, facts):
    _stub_ocr(monkeypatch)
    host, seen = _recording(monkeypatch)
    for key, value in facts.items():
        object.__setattr__(host, key, value)
    with pytest.raises(AttachedVisualInputRefused):
        host.ocr_click(text="Save")
    assert seen["capture"] == []


@pytest.mark.parametrize("method", ["hover_text", "ocr_click"])
def test_linux_ocr_routes_unbound_reach_capture(monkeypatch, method):
    """Unbound: the guard returns and the route proceeds to its capture."""
    _stub_ocr(monkeypatch)
    host = LinuxInput()
    host._capture_window_xwd = lambda: (_ for _ in ()).throw(
        RuntimeError("capture reached")
    )
    host._broker_capture_with_origin = lambda: (_ for _ in ()).throw(
        RuntimeError("capture reached")
    )
    with pytest.raises(RuntimeError, match="capture reached") as error:
        getattr(host, method)(text="Save")
    assert not isinstance(error.value, AttachedVisualInputRefused)


def test_linux_raw_hover_on_an_attachment_is_not_pixel_derived(monkeypatch):
    calls: list = []
    monkeypatch.setattr(
        linux_helpers, "_xdotool",
        lambda *args, **kwargs: calls.append(args) or "",
    )
    host = _linux_attached()
    with best_effort_operation("act", action_type="hover"):
        assert host.hover_at(10, 20) == "xdotool"
    assert calls == [("mousemove", "10", "20")]


def _raw_click_calls(monkeypatch, *, current_pid):
    calls: list = []
    monkeypatch.setattr(
        linux_helpers, "_xdotool",
        lambda *args, **kwargs: calls.append(args) or "",
    )
    host = _linux_attached(_native_window_pid=77, _exact_native_anchor=None)
    object.__setattr__(host, "_window_pid", lambda _wid: current_pid)
    with best_effort_operation("act", action_type="click"):
        assert host.click_at(10, 20) == "xdotool"
    return host, calls


def test_linux_raw_click_never_activates_a_reused_window_id(monkeypatch):
    """98766252: the id now names another process's window; it is a click
    destination but never the window to raise."""
    _host, calls = _raw_click_calls(monkeypatch, current_pid=4242)
    assert calls == [("mousemove", "10", "20"), ("click", "1")]


def test_linux_raw_click_still_activates_the_bound_window(monkeypatch):
    _host, calls = _raw_click_calls(monkeypatch, current_pid=77)
    assert calls == [
        ("windowactivate", str(0x400001)),
        ("windowfocus", str(0x400001)),
        ("mousemove", "10", "20"),
        ("click", "1"),
    ]


def test_linux_raw_click_skips_the_reuse_check_under_an_exact_anchor(monkeypatch):
    """The exact binding keeps its own destruction watch; click_at does not
    re-judge it with a pid read."""
    calls: list = []
    monkeypatch.setattr(
        linux_helpers, "_xdotool",
        lambda *args, **kwargs: calls.append(args) or "",
    )
    host = _linux_attached(_native_window_pid=77, _exact_native_anchor=0x400001)
    object.__setattr__(host, "_window_pid", lambda _wid: 4242)
    with best_effort_operation("act", action_type="click"):
        host.click_at(10, 20)
    assert calls[0] == ("windowactivate", str(0x400001))


# -- Windows routes --------------------------------------------------------


def _win_visual(monkeypatch):
    seen: dict[str, list] = {"match": [], "click": []}
    monkeypatch.setattr(
        "src.vision.find_visual",
        lambda *a, **k: seen["match"].append(a) or {
            "center_x": 11, "center_y": 22, "confidence": 0.9,
        },
    )
    host = _WinBackend()
    host.click_at = lambda x, y, **kw: seen["click"].append((x, y)) or "pyautogui"
    return host, seen


def test_windows_visual_click_refuses_attached_before_match_or_click(monkeypatch):
    host, seen = _win_visual(monkeypatch)
    host._window = object()
    with pytest.raises(AttachedVisualInputRefused):
        host._visual_click("template.png")
    assert seen == {"match": [], "click": []}


@pytest.mark.parametrize("facts", [{"_window": object()}, {"_window_identity": (1, 2)}],
                         ids=["window", "identity"])
def test_windows_visual_click_refuses_both_adoption_indicators(monkeypatch, facts):
    host = _WinBackend()
    for key, value in facts.items():
        object.__setattr__(host, key, value)
    with pytest.raises(AttachedVisualInputRefused):
        host._visual_click("template.png")


def test_windows_visual_click_unbound_still_dispatches(monkeypatch):
    host, seen = _win_visual(monkeypatch)
    assert host._visual_click("template.png") == "visual:0.90"
    assert seen["match"] and seen["click"] == [(11, 22)]


def test_windows_visual_hover_refuses_attached_before_match_or_motion(monkeypatch):
    host, seen = _win_visual(monkeypatch)
    host._window = object()
    host.hover_at = lambda x, y, **kw: (_ for _ in ()).throw(
        AssertionError("no motion")
    )
    with pytest.raises(AttachedVisualInputRefused):
        host.hover(visual="template.png")
    assert seen["match"] == []


def test_windows_mixed_selector_keeps_its_semantic_route_while_attached(monkeypatch):
    host = _WinBackend()
    host._window = object()
    host._find_control = lambda **sel: _Ctrl()
    moved: list = []
    host.hover_at = lambda x, y, **kw: moved.append((x, y)) or "pyautogui"
    monkeypatch.setattr(
        "src.vision.find_visual",
        lambda *a, **k: pytest.fail("the visual branch must not run"),
    )
    assert host.hover(name="Save", visual="template.png") == "pyautogui"
    assert moved == [(20, 30)]


def _win_ocr(monkeypatch):
    seen: dict[str, list] = {"capture": []}
    vision = types.ModuleType("src.vision")
    vision._capture_screen = lambda: seen["capture"].append("screen") or object()
    monkeypatch.setitem(sys.modules, "src.vision", vision)
    ocr = types.ModuleType("src.vision.ocr")
    ocr.OcrTextNotFoundError = RuntimeError
    ocr.find_text = lambda *a, **k: None
    ocr.safe_click_point = lambda match, offset, frame_size=None: (0, 0)
    monkeypatch.setitem(sys.modules, "src.vision.ocr", ocr)
    return _WinBackend(), seen


@pytest.mark.parametrize("method", ["hover_text", "ocr_click"])
def test_windows_ocr_routes_refuse_attached_before_capture(monkeypatch, method):
    host, seen = _win_ocr(monkeypatch)
    host._window = object()
    with pytest.raises(AttachedVisualInputRefused):
        getattr(host, method)(text="Save")
    assert seen["capture"] == []


@pytest.mark.parametrize("method", ["hover_text", "ocr_click"])
def test_windows_ocr_routes_unbound_reach_capture(monkeypatch, method):
    host, seen = _win_ocr(monkeypatch)
    with pytest.raises(RuntimeError, match="OCR text not found") as error:
        getattr(host, method)(text="Save")
    assert not isinstance(error.value, AttachedVisualInputRefused)
    assert seen["capture"] == ["screen"]
