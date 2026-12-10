"""Tests for Windows backend.

The Windows backend is hard to exercise fully on Linux (requires uiautomation,
real Windows controls, pyautogui). These tests target the parts that CAN be
verified cross-platform: subprocess invocations, error propagation, parameter
contracts.
"""

import subprocess
import pytest
import numpy as np
from tests.authority_helpers import best_effort_operation


class _FakeRect:
    def __init__(self, left, top, right, bottom):
        self.left = left
        self.top = top
        self.right = right
        self.bottom = bottom


class _FakeWindowPattern:
    def __init__(self, modal):
        self.IsModal = modal


class _FakeTopLevel:
    def __init__(
        self,
        *,
        handle,
        name,
        pid=42,
        modal=False,
        control_type="WindowControl",
        class_name="Window",
    ):
        self.ProcessId = pid
        self.NativeWindowHandle = handle
        self.Name = name
        self.AutomationId = f"window-{handle}"
        self.HasKeyboardFocus = modal
        self.ControlTypeName = control_type
        self.ClassName = class_name
        self.BoundingRectangle = _FakeRect(10, 20, 410, 320)
        self._modal = modal
        self.active_calls = 0
        self.focus_calls = 0

    def GetWindowPattern(self):
        return _FakeWindowPattern(self._modal)

    def SetFocus(self):
        self.focus_calls += 1

    def SetActive(self, waitTime=0):
        assert waitTime == 0
        self.active_calls += 1
        return True


def test_window_inventory_reports_native_owner_modal_and_popup_type(monkeypatch):
    import src.backends.win as win_backend

    dialog = _FakeTopLevel(handle=200, name="Rule Policy", modal=True)
    popup = _FakeTopLevel(
        handle=300,
        name="Actions",
        control_type="MenuControl",
        class_name="#32768",
    )

    class FakeRoot:
        def GetChildren(self):
            return [dialog, popup]

    class FakeUia:
        @staticmethod
        def GetRootControl():
            return FakeRoot()

    monkeypatch.setattr(
        win_backend._helpers,
        "_native_owner_window",
        lambda handle: {200: 100, 300: 200}.get(handle),
    )
    monkeypatch.setattr(
        win_backend._helpers,
        "_native_foreground_window",
        lambda: 300,
    )
    backend = win_backend.WinBackend.__new__(win_backend.WinBackend)
    backend.uia = FakeUia()
    backend._pid = 42
    backend._window = dialog

    windows = backend.list_windows()

    assert windows[0]["window_id"] == 200
    assert windows[0]["focused"] is False
    assert windows[0]["modal"] is True
    assert windows[0]["transient_for"] == 100
    assert windows[0]["window_type"] == "normal"
    assert windows[1]["window_id"] == 300
    assert windows[1]["focused"] is True
    assert windows[1]["modal"] is False
    assert windows[1]["transient_for"] == 200
    assert windows[1]["window_type"] == "popup_menu"
    assert backend.get_window_info()["transient_for"] == 100
    assert backend.get_window_info()["focused"] is False


def test_windows_inventory_includes_owned_child_hwnd(monkeypatch):
    import src.backends.win as win_backend

    main = _FakeTopLevel(handle=100, name="PDFgear")
    dialog = _FakeTopLevel(handle=200, name="Open", modal=True)
    main.GetChildren = lambda: [dialog]

    class FakeRoot:
        @staticmethod
        def GetChildren():
            return [main]

    class FakeUia:
        @staticmethod
        def GetRootControl():
            return FakeRoot()

    monkeypatch.setattr(
        win_backend._helpers,
        "_native_owner_window",
        lambda handle: 100 if handle == 200 else None,
    )
    monkeypatch.setattr(
        win_backend._helpers,
        "_native_foreground_window",
        lambda: 200,
    )
    monkeypatch.setattr(
        win_backend._helpers,
        "_native_activate_window",
        lambda handle, **_authority: handle == 200,
    )
    backend = win_backend.WinBackend.__new__(win_backend.WinBackend)
    backend.uia = FakeUia()
    backend._pid = 42
    backend._window = main

    windows = backend.list_windows()
    with best_effort_operation("act", action_type="switch_window"):
        method = backend.switch_window(window_id=200)

    assert [item["window_id"] for item in windows] == [100, 200]
    assert windows[1]["pid"] == 42
    assert windows[1]["title"] == "Open"
    assert windows[1]["transient_for"] == 100
    assert windows[1]["modal"] is True
    assert windows[1]["attach"] == {"window_id": 200}
    assert method == "uia:window_active_focus"
    assert backend._window is dialog


def test_windows_desktop_inventory_and_native_attach_ignore_stale_pid(
    monkeypatch,
):
    import src.backends.win as win_backend

    current = _FakeTopLevel(handle=100, name="Current", pid=42)
    target = _FakeTopLevel(handle=200, name="Target", pid=84)

    class FakeRoot:
        def GetChildren(self):
            return [current, target]

    class FakeUia:
        @staticmethod
        def GetRootControl():
            return FakeRoot()

    monkeypatch.setattr(
        win_backend._helpers,
        "_native_foreground_window",
        lambda: 200,
    )
    monkeypatch.setattr(
        win_backend._helpers,
        "_native_activate_window",
        lambda hwnd, **_authority: hwnd == 200,
    )
    backend = win_backend.WinBackend.__new__(win_backend.WinBackend)
    backend.uia = FakeUia()
    backend._pid = 42
    backend._window = current

    desktop = backend.list_desktop_windows()
    with best_effort_operation("act", action_type="activate"):
        method = backend.switch_window(window_id=200)

    assert [window["pid"] for window in desktop] == [42, 84]
    assert desktop[1]["attach"] == {"window_id": 200}
    assert backend._window is target
    assert backend._pid == 84
    assert method == "uia:window_active_focus"
    assert target.active_calls == 1
    assert target.focus_calls == 1
    assert backend._last_window_activation == {
        "method": "win32_set_foreground+uia_focus",
        "native_dispatch_accepted": True,
    }
    assert backend.get_window_info()["identity"]["window_pid"] == 84


def test_windows_title_attach_does_not_guess_between_native_windows():
    import src.backends.win as win_backend

    first = _FakeTopLevel(handle=100, name="Same Title", pid=42)
    second = _FakeTopLevel(handle=200, name="Same Title", pid=84)

    class FakeRoot:
        def GetChildren(self):
            return [first, second]

    class FakeUia:
        @staticmethod
        def GetRootControl():
            return FakeRoot()

    backend = win_backend.WinBackend.__new__(win_backend.WinBackend)
    backend.uia = FakeUia()
    backend._pid = None
    backend._window = None

    assert backend.list_windows() == []
    with pytest.raises(RuntimeError, match="ambiguous"):
        backend.find_window(title="Same Title")

    assert [item["window_id"] for item in backend._ambiguous_title_matches] == [
        100,
        200,
    ]


def test_windows_resolve_and_activate_use_window_refs(monkeypatch):
    """Windows mirrors Linux's pure resolve / explicit activate contract."""
    import src.backends.win as win_backend
    from src.platform.contracts import WindowRef

    current = _FakeTopLevel(handle=100, name="Current")
    target = _FakeTopLevel(handle=200, name="Target Dialog", modal=True)

    class FakeRoot:
        def GetChildren(self):
            return [current, target]

    class FakeUia:
        @staticmethod
        def GetRootControl():
            return FakeRoot()

    monkeypatch.setattr(
        win_backend._helpers,
        "_native_owner_window",
        lambda handle: 100,
    )
    monkeypatch.setattr(
        win_backend._helpers,
        "_native_foreground_window",
        lambda: 100,
    )
    backend = win_backend.WinBackend.__new__(win_backend.WinBackend)
    backend.uia = FakeUia()
    backend._pid = 42
    backend._window = current

    refs = backend.resolve_window(title_re=r"Target")

    assert len(refs) == 1
    assert isinstance(refs[0], WindowRef)
    assert refs[0].native_id == "200"
    assert refs[0].owner == "100"
    assert refs[0].modal is True
    assert backend._window is current

    with best_effort_operation("act", action_type="activate"):
        backend.activate_window(refs[0])

    assert backend._window is target
    assert backend._pid == 42
    assert target.focus_calls == 1


# ── Regression: clip.exe failure must raise, not silently paste stale clipboard ──

def test_set_text_clip_exe_failure_raises(monkeypatch):
    """set_text non-ASCII path must propagate clip.exe failure.

    Regression for: subprocess.run(["clip.exe"], ..., timeout=5) had no
    check=True, so a non-zero exit from clip.exe was swallowed and
    pyautogui.hotkey("ctrl","v") pasted stale clipboard content silently.
    Fix: check=True, capture_output=True. The outer except wraps the
    CalledProcessError as RuntimeError("set_text fallback failed: ...").
    """
    from src.backends.win import WinBackend

    calls = {"popen_run": 0, "hotkey_v_after_failure": False}

    def fake_run(*args, **kwargs):
        calls["popen_run"] += 1
        # Simulate clip.exe exiting non-zero (e.g. permission denied at runtime)
        raise subprocess.CalledProcessError(returncode=1, cmd="clip.exe")

    def fake_hotkey(*keys):
        if keys == ("ctrl", "v"):
            calls["hotkey_v_after_failure"] = True

    monkeypatch.setattr(subprocess, "run", fake_run)

    # Stub out the uiautomation-dependent parts of set_text:
    # bypass ValuePattern path (no control) and skip the _coord_click + sleep.
    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None

    monkeypatch.setattr(backend, "_find_control", lambda **_: object())  # truthy
    monkeypatch.setattr(backend, "_coord_click", lambda *_: None)
    monkeypatch.setattr("time.sleep", lambda _: None)

    # Stub pyautogui.hotkey so we can detect the silent-paste path
    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.hotkey = fake_hotkey
    pyautogui_stub.typewrite = lambda *a, **k: None
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    # Non-ASCII to trigger the clip.exe path
    with best_effort_operation("act", action_type="enter_text"):
        with pytest.raises(RuntimeError, match="set_text fallback failed"):
            backend.set_text(text="héllo", automation_id="x")

    assert calls["popen_run"] == 1, "clip.exe should have been invoked once"
    assert not calls["hotkey_v_after_failure"], (
        "ctrl+v must NOT fire after clip.exe failed — that would paste stale "
        "clipboard content silently"
    )


def test_set_text_clip_exe_called_with_check_true(monkeypatch):
    """Verify the subprocess.run call passes check=True and capture_output=True.

    These flags are the regression fix: check=True turns non-zero exits into
    CalledProcessError (caught by the outer except), capture_output=True
    attaches stderr for diagnostics.
    """
    from src.backends.win import WinBackend

    captured = {}

    class FakeCompleted:
        returncode = 0

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return FakeCompleted()

    monkeypatch.setattr(subprocess, "run", fake_run)

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None

    monkeypatch.setattr(backend, "_find_control", lambda **_: object())
    monkeypatch.setattr(backend, "_coord_click", lambda *_: None)
    monkeypatch.setattr("time.sleep", lambda _: None)

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.hotkey = lambda *keys: None
    pyautogui_stub.typewrite = lambda *a, **k: None
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    with best_effort_operation("act", action_type="enter_text"):
        backend.set_text(text="wörld", automation_id="x")

    assert captured["args"] == ["clip.exe"]
    assert captured["kwargs"].get("check") is True, (
        "check=True is required so non-zero clip.exe exits propagate"
    )
    assert captured["kwargs"].get("capture_output") is True, (
        "capture_output=True attaches stderr to CalledProcessError for diagnostics"
    )






def test_screenshot_region_accepts_dict_bbox(monkeypatch):
    """Windows screenshots should accept the same region dict shape as Linux."""
    from src.backends.win import WinBackend

    import sys
    import types
    captured = {}

    class FakeMSS:
        monitors = [None, {"left": 0, "top": 0, "width": 800, "height": 600}]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def grab(self, monitor):
            captured["monitor"] = monitor
            return np.full((monitor["height"], monitor["width"], 4), 100, dtype=np.uint8)

    mss_stub = types.ModuleType("mss")
    mss_stub.mss = FakeMSS
    monkeypatch.setitem(sys.modules, "mss", mss_stub)

    backend = WinBackend.__new__(WinBackend)
    frame = backend.screenshot_region({"left": 10, "top": 20, "width": 30, "height": 40})

    assert captured["monitor"] == {"left": 10, "top": 20, "width": 30, "height": 40}
    assert frame.shape[:2] == (40, 30)


def test_the_session_imports_where_posix_fcntl_does_not_exist():
    """Regression: the helper-domain module is imported by the Linux backend
    package, the session and the AT-SPI client on every platform. A top-level
    POSIX-only import made the Windows session - the process the federated
    companion launches - die at import. Windows has no ``fcntl``."""
    import sys
    from pathlib import Path

    code = ("import sys; sys.modules['fcntl'] = None; "
            "import src.session, src.platform.a11y_client, src.platform.helper_domain")
    result = subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).resolve().parents[1],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-2000:]


def test_visual_click_imports_project_vision_module(monkeypatch):
    """Regression: WinBackend lives under src.backends.win, so vision imports need ...vision."""
    from src.backends.win import WinBackend
    import src.vision as vision

    calls = {}
    monkeypatch.setattr(
        vision,
        "find_visual",
        lambda *args, **kwargs: {"center_x": 11, "center_y": 22, "confidence": 0.93},
    )

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.click = lambda x, y, **_kwargs: calls.setdefault("click", (x, y))
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = WinBackend.__new__(WinBackend)
    with best_effort_operation("act", action_type="click"):
        method = backend._visual_click("template.png")

    assert method == "visual:0.93"
    assert calls["click"] == (11, 22)


def test_ocr_click_imports_project_vision_modules(monkeypatch):
    """OCR fallback should import src.vision, not src.backends.vision."""
    from src.backends.win import WinBackend
    import src.vision as vision
    import src.vision.ocr as ocr

    monkeypatch.setattr(vision, "_capture_screen", lambda: np.zeros((10, 10, 3), dtype=np.uint8))
    monkeypatch.setattr(
        ocr,
        "find_text",
        lambda *args, **kwargs: {
            "center_x": 4,
            "center_y": 5,
            "confidence": 0.91,
            "left": 1,
            "top": 2,
            "right": 7,
            "bottom": 8,
        },
    )

    backend = WinBackend.__new__(WinBackend)
    calls = {}
    monkeypatch.setattr(backend, "click_at", lambda x, y: calls.setdefault("click", (x, y)) or "mock")

    result = backend.ocr_click(text="Run")

    assert result["method"] == "ocr:0.91"
    assert calls["click"] == (4, 5)


def test_scroll_vertical_uses_pyautogui(monkeypatch):
    """scroll should call pyautogui.scroll with the correct signed amount."""
    from src.backends.win import WinBackend

    calls = {}

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.scroll = lambda delta: calls.setdefault("v", []).append(delta)
    pyautogui_stub.hscroll = lambda delta: calls.setdefault("h", []).append(delta)
    pyautogui_stub.moveTo = lambda x, y: calls.setdefault("move", []).append((x, y))
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None

    with best_effort_operation("act", action_type="scroll"):
        method = backend.scroll(direction="down", amount=4)
        assert method == "pyautogui"
        assert calls["v"] == [4]

        backend.scroll(direction="up", amount=2)
        assert calls["v"] == [4, -2]


def test_scroll_horizontal_uses_pyautogui(monkeypatch):
    """scroll left/right should call pyautogui.hscroll with the correct sign."""
    from src.backends.win import WinBackend

    calls = {}

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.scroll = lambda delta: calls.setdefault("v", []).append(delta)
    pyautogui_stub.hscroll = lambda delta: calls.setdefault("h", []).append(delta)
    pyautogui_stub.moveTo = lambda x, y: calls.setdefault("move", []).append((x, y))
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None

    with best_effort_operation("act", action_type="scroll"):
        backend.scroll(direction="right", amount=3)
        backend.scroll(direction="left", amount=1)

    assert calls["h"] == [3, -1]


def test_scroll_at_coords_moves_cursor(monkeypatch):
    """scroll with coords should move the cursor before scrolling."""
    from src.backends.win import WinBackend

    calls = {}

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.scroll = lambda delta: calls.setdefault("v", []).append(delta)
    pyautogui_stub.hscroll = lambda delta: calls.setdefault("h", []).append(delta)
    pyautogui_stub.moveTo = lambda x, y: calls.setdefault("move", []).append((x, y))
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None

    with best_effort_operation("act", action_type="scroll"):
        backend.scroll(direction="down", amount=2, coords=[150, 250])

    assert calls["move"] == [(150, 250)]
    assert calls["v"] == [2]


def test_snapshot_tree_imports_project_discover_module(monkeypatch):
    """snapshot_tree should import src.discover.win from the backend package."""
    from src.backends.win import WinBackend
    import src.discover.win as discover_win

    sentinel = object()
    monkeypatch.setattr(discover_win, "_walk_tree_fast", lambda window, max_depth=15: [window, max_depth])

    backend = WinBackend.__new__(WinBackend)
    backend._window = sentinel

    assert backend.snapshot_tree() == [sentinel, 15]


def test_snapshot_scene_tree_uses_detailed_deep_walk(monkeypatch):
    from src.backends.win import WinBackend
    import src.discover.win as discover_win

    sentinel = object()
    monkeypatch.setattr(
        discover_win,
        "_walk_tree",
        lambda window, depth, max_depth: [window, depth, max_depth],
    )

    backend = WinBackend.__new__(WinBackend)
    backend._window = sentinel

    assert backend.snapshot_scene_tree() == [sentinel, 0, 20]


def test_windows_bbox_disambiguates_duplicate_tree_controls():
    from src.backends.win import WinBackend

    class Rect:
        def __init__(self, left):
            self.left = left
            self.top = 40
            self.right = left + 120
            self.bottom = 64

    class Control:
        Name = "Firewall"
        AutomationId = ""
        ControlTypeName = "list item"
        ClassName = ""

        def __init__(self, left):
            self.BoundingRectangle = Rect(left)

        def GetChildren(self):
            return []

    first, second = Control(10), Control(410)

    class Root:
        def GetChildren(self):
            return [first, second]

    backend = WinBackend.__new__(WinBackend)

    found = backend._cascade_find(
        Root(),
        {
            "name": "Firewall",
            "role": "list item",
            "bbox": {"left": 410, "top": 40, "width": 120, "height": 24},
        },
    )

    assert found is second


def test_windows_semantic_toggle_and_expand_are_idempotent(monkeypatch):
    from src.backends.win import WinBackend

    class TogglePattern:
        ToggleState = 0

        def Toggle(self):
            self.ToggleState = 1

    class ExpandPattern:
        ExpandCollapseState = 0

        def Expand(self):
            self.ExpandCollapseState = 1

        def Collapse(self):
            self.ExpandCollapseState = 0

    toggle_pattern = TogglePattern()
    expand_pattern = ExpandPattern()

    class Control:
        def GetTogglePattern(self):
            return toggle_pattern

        def GetExpandCollapsePattern(self):
            return expand_pattern

    backend = WinBackend.__new__(WinBackend)
    monkeypatch.setattr(backend, "_find_control", lambda **selector: Control())

    with best_effort_operation("act", action_type="toggle"):
        toggled = backend.toggle(checked=True, automation_id="Check")
        toggle_noop = backend.toggle(checked=True, automation_id="Check")
        expanded = backend.set_expanded(True, automation_id="Expander")
        expand_noop = backend.set_expanded(True, automation_id="Expander")

    assert toggled["method"] == "toggle_pattern"
    assert toggle_noop["method"] == "noop:already_set"
    assert expanded["method"] == "expand_collapse_pattern"
    assert expand_noop["method"] == "noop:already_set"


def test_windows_select_row_uses_selection_item_pattern(monkeypatch):
    from src.backends.win import WinBackend

    selected = []

    class SelectionPattern:
        IsSelected = False

        def Select(self):
            selected.append(True)
            self.IsSelected = True

    class Header:
        def __init__(self, name):
            self.Name = name
            self.ControlTypeName = "HeaderControl"

        def GetChildren(self):
            return []

    class Cell:
        def __init__(self, name):
            self.Name = name
            self.ControlTypeName = "CustomControl"

        def GetChildren(self):
            return []

    class Row:
        ControlTypeName = "DataItemControl"
        Name = ""

        def __init__(self):
            self.pattern = SelectionPattern()

        def GetChildren(self):
            return [Cell("FW-001"), Cell("High")]

        def GetSelectionItemPattern(self):
            return self.pattern

    class Grid:
        def GetChildren(self):
            return [Header("ID"), Header("Severity"), Row()]

    backend = WinBackend.__new__(WinBackend)
    monkeypatch.setattr(backend, "_find_control", lambda **selector: Grid())

    with best_effort_operation("act", action_type="select_row"):
        result = backend.select_row(
            automation_id="FindingsDataGrid",
            where={"ID": "FW-001", "Severity": "High"},
        )

    assert result["method"] == "selection_item_pattern"
    assert result["row_text"] == "FW-001 | High"
    assert result["selected"] is True
    assert result["row_identity_verified"] is True
    assert selected == [True]


def _uia_grid(headers, rows):
    """Mock UIA DataGrid: header names + rows given as cell-name lists."""

    class Control:
        def __init__(self, name, control_type, children=()):
            self.Name = name
            self.ControlTypeName = control_type
            self._children = list(children)

        def GetChildren(self):
            return list(self._children)

    header_controls = [Control(name, "HeaderControl") for name in headers]
    row_controls = [
        Control(
            "",
            "DataItemControl",
            [Control(cell, "CustomControl") for cell in row],
        )
        for row in rows
    ]
    return Control("", "DataGridControl", [*header_controls, *row_controls])


def test_windows_select_row_where_keys_bind_to_their_columns():
    from src.backends.win import WinBackend

    grid = _uia_grid(
        ["ID", "Severity"],
        [["High", "Low"], ["FW-001", "High"]],
    )
    backend = WinBackend.__new__(WinBackend)

    index, _, text = backend._find_row(grid, where={"ID": "High"})

    assert index == 0
    assert text == "High | Low"


def test_windows_select_row_rejects_ambiguous_rows():
    from src.backends.win import WinBackend

    grid = _uia_grid(["Severity"], [["High"], ["High"]])
    backend = WinBackend.__new__(WinBackend)

    with pytest.raises(RuntimeError, match="row is ambiguous"):
        backend._find_row(grid, where={"Severity": "High"})


def test_windows_select_row_rejects_unknown_column():
    from src.backends.win import WinBackend

    grid = _uia_grid(["Severity"], [["High"]])
    backend = WinBackend.__new__(WinBackend)

    with pytest.raises(RuntimeError, match="column not found"):
        backend._find_row(grid, where={"ID": "FW-001"})


def test_windows_datagrid_rejects_ambiguous_column_header():
    from src.backends.win import WinBackend

    grid = _uia_grid(["Rule ID", "Finding ID"], [["A", "B"]])
    backend = WinBackend.__new__(WinBackend)

    with pytest.raises(RuntimeError, match="column is ambiguous"):
        backend._uia_column_index_for(grid, "ID")


def test_click_at_forwards_button_and_clicks_to_pyautogui(monkeypatch):
    """click_at forwards button/clicks/interval to pyautogui.click."""
    from src.backends.win import WinBackend

    calls = []

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.click = lambda **kw: calls.append(kw)
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None

    with best_effort_operation("act", action_type="click"):
        method = backend.click_at(150, 250, button="right", clicks=2, interval=0.1)

    assert method == "pyautogui"
    assert calls == [
        {"x": 150, "y": 250, "button": "right", "clicks": 2, "interval": 0.1}
    ]


def test_click_at_defaults_to_left_single(monkeypatch):
    """click_at with no button/clicks args defaults left/1 (regression guard)."""
    from src.backends.win import WinBackend

    calls = []

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.click = lambda **kw: calls.append(kw)
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None

    with best_effort_operation("act", action_type="click"):
        backend.click_at(150, 250)

    assert calls == [
        {"x": 150, "y": 250, "button": "left", "clicks": 1, "interval": 0.0}
    ]


def test_click_at_double_click_gets_default_interval(monkeypatch):
    """clicks=2 without an explicit interval gets a 50 ms gap so apps can
    register the double-click (pyautogui's 0-gap default is too fast)."""
    from src.backends.win import WinBackend

    calls = []

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.click = lambda **kw: calls.append(kw)
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None

    with best_effort_operation("act", action_type="click"):
        backend.click_at(150, 250, clicks=2)
        assert calls[0]["interval"] == 0.05

        calls.clear()
        backend.click_at(150, 250, clicks=2, interval=0.2)
        assert calls[0]["interval"] == 0.2  # explicit interval wins


def test_click_at_accepts_move_delay(monkeypatch):
    """click_at accepts move_delay (the executor always passes it) and
    glides the cursor via pyautogui.moveTo before clicking (regression:
    coordinate-path clicks raised TypeError on Windows)."""
    from src.backends.win import WinBackend

    calls = []

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.click = lambda **kw: calls.append(("click", kw))
    pyautogui_stub.moveTo = lambda **kw: calls.append(("moveTo", kw))
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None

    with best_effort_operation("act", action_type="click"):
        method = backend.click_at(150, 250, move_delay=0.2, clicks=2)

    assert method == "pyautogui"
    assert ("moveTo", {"x": 150, "y": 250, "duration": 0.2}) in calls
    assert (
        "click",
        {"x": 150, "y": 250, "button": "left", "clicks": 2, "interval": 0.05},
    ) in calls


def _win_backend(monkeypatch):
    """Bare WinBackend with pyautogui stubbed (shared by pattern tests)."""
    from src.backends.win import WinBackend

    backend = WinBackend.__new__(WinBackend)
    backend._pid = None
    backend._window = None
    backend.uia = None
    return backend


def test_activate_invokes_invoke_pattern(monkeypatch):
    """activate invokes the control's InvokePattern, once - and, as for a
    click's Invoke arm, the call's return acknowledges nothing: the entered
    Invoke is ``unknown``, not the ``pattern`` activation it used to be."""
    from src.platform.contracts import InputError

    invoked = []

    class InvokePattern:
        def Invoke(self):
            invoked.append(True)

    class Ctrl:
        def GetInvokePattern(self):
            return InvokePattern()

    backend = _win_backend(monkeypatch)
    monkeypatch.setattr(backend, "_find_control", lambda **sel: Ctrl())

    with best_effort_operation("act", action_type="activate"):
        with pytest.raises(InputError) as raised:
            backend.activate(automation_id="SomeControl")

    assert getattr(raised.value, "outcome", None) == "unknown"
    assert invoked == [True]


def test_set_value_uses_range_value_pattern(monkeypatch):
    """set_value sets a numeric value through RangeValuePattern and reports
    the value read back through it."""
    seen = []

    class RangeValuePattern:
        Value = 0.0

        def SetValue(self, number):
            seen.append(number)
            RangeValuePattern.Value = number

    class Ctrl:
        def GetRangeValuePattern(self):
            return RangeValuePattern()

    backend = _win_backend(monkeypatch)
    monkeypatch.setattr(backend, "_find_control", lambda **sel: Ctrl())

    with best_effort_operation("act", action_type="set_value"):
        result = backend.set_value(value=3, automation_id="IntensitySlider")

    assert result == {"method": "range_value_pattern", "read_back": "3.0"}
    assert seen == [3.0]


def test_set_value_falls_back_to_value_pattern(monkeypatch):
    """set_value uses ValuePattern when RangeValuePattern is unavailable, and
    reports the value read back through it."""
    seen = []

    class ValuePattern:
        Value = ""

        def SetValue(self, text):
            seen.append(text)
            ValuePattern.Value = text

    class Ctrl:
        def GetRangeValuePattern(self):
            return None

        def GetValuePattern(self):
            return ValuePattern()

    backend = _win_backend(monkeypatch)
    monkeypatch.setattr(backend, "_find_control", lambda **sel: Ctrl())

    with best_effort_operation("act", action_type="set_value"):
        result = backend.set_value(value="abc", automation_id="QueryInput")

    assert result == {"method": "value_pattern", "read_back": "abc"}
    assert seen == ["abc"]


def test_drag_uses_pyautogui_dragto(monkeypatch):
    """drag moves to the source and drags to the destination."""
    calls = []

    import sys
    import types
    pyautogui_stub = types.ModuleType("pyautogui")
    pyautogui_stub.moveTo = lambda **kw: calls.append(("moveTo", kw))
    pyautogui_stub.dragTo = lambda **kw: calls.append(("dragTo", kw))
    monkeypatch.setitem(sys.modules, "pyautogui", pyautogui_stub)

    backend = _win_backend(monkeypatch)
    with best_effort_operation("act", action_type="drag"):
        method = backend.drag(10, 20, 300, 20)

    assert method == "pyautogui"
    assert ("moveTo", {"x": 10, "y": 20}) in calls
    assert (
        "dragTo",
        {"x": 300, "y": 20, "duration": 0.3, "button": "left"},
    ) in calls


def test_resize_window_uses_transform_pattern(monkeypatch):
    """resize_window resizes via TransformPattern.Resize."""
    seen = []

    class TransformPattern:
        def Resize(self, width, height):
            seen.append((width, height))

    class Window:
        def GetTransformPattern(self):
            return TransformPattern()

    backend = _win_backend(monkeypatch)
    backend._window = Window()

    with best_effort_operation("act", action_type="resize"):
        method = backend.resize_window(1280, 800)

    assert method == "transform_pattern"
    assert seen == [(1280, 800)]


def test_resize_window_requires_transform_pattern(monkeypatch):
    """resize_window raises when the window exposes no TransformPattern."""
    import pytest as _pytest

    class Window:
        def GetTransformPattern(self):
            return None

    backend = _win_backend(monkeypatch)
    backend._window = Window()

    with _pytest.raises(RuntimeError, match="TransformPattern"):
        backend.resize_window(1280, 800)
