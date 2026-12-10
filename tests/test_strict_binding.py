"""Focused regression tests for strict binding, mixed inventory, and modal attach."""

from __future__ import annotations

import asyncio
import os
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

from src.platform.contracts import AuthorityRefusedError

from src.backends.linux import LinuxBackend
from src.backends.linux import _helpers as linux_helpers
from src.session import DesktopSession
from tests.authority_helpers import worker_request_authority


def _make_bare_backend(*, pid: Optional[int] = None) -> LinuxBackend:
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = pid
    backend._agent_pid = None
    backend._launch_pid = None
    backend._native_window_pid = None
    backend._window_id = None
    backend._atspi_pid = None
    backend._atspi_app_name = ""
    backend._atspi_window_title = ""
    backend._atspi_root = None
    backend._atspi_path = None
    backend._atspi_role = ""
    backend._atspi_focused = False
    backend._atspi_identity_candidates = []
    backend._identity_warnings = []
    backend._pid_relations = {}
    backend._pid_provenance = {}
    backend._find_title_re = None
    backend._app_accessible = None
    backend._app_accessibles = None
    backend._walk_cache = None
    backend._scene_tree_cache = {}
    backend._atspi = False
    backend._a11y_client = None
    backend._a11y_generation = 0
    backend._ambiguous_title_matches = []
    backend._foreign_title_matches = []
    backend._unknown_title_matches = []
    backend._capture_broker = None
    backend._semantic_event_watcher = None
    return backend


def test_missing_explicit_title_cannot_attach_old_pid_helper(monkeypatch):
    """When a title constraint is given, PID fallback must never attach an unrelated window."""
    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        if args == ("search", "--name", "^Log Diff$"):
            return ""  # Title not found by name
        if args == ("search", "--pid", "5000"):
            return "111"  # Old PID helper exists for this process
        if args == ("getwindowname", "111"):
            return "Main Application Window"
        if args == ("getwindowpid", "111"):
            return "5000"
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr("subprocess.check_output", lambda *a, **k: "")

    backend = _make_bare_backend(pid=5000)

    with pytest.raises(RuntimeError, match="Could not find window"):
        backend.find_window(title="Log Diff")

    assert backend.window_id is None
    # Must NOT have searched by PID when explicit title was specified
    assert ("search", "--pid", "5000") not in calls


def test_xwininfo_substring_path_refused(monkeypatch):
    """xwininfo line containing the title as a substring must not match."""
    backend = _make_bare_backend(pid=5000)

    # Line contains "Portal" inside "MyPortalApplication"
    xwininfo_tree = '   0x200001 "MyPortalApplication": ("myportal" "MyPortal")  800x600+0+0\n'

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "^Portal$"):
            return ""
        if args == ("getwindowname", "2097153"):
            return "MyPortalApplication"
        if args == ("getwindowpid", "2097153"):
            return "5000"
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr("subprocess.check_output", lambda *a, **k: xwininfo_tree)

    with pytest.raises(RuntimeError, match="Could not find window"):
        backend.find_window(title="Portal")

    assert backend.window_id is None


def test_broad_atspi_fallback_refused_on_title_mismatch(monkeypatch):
    """AT-SPI accessible PID fallback must not succeed when an explicit title was requested."""
    backend = _make_bare_backend(pid=5000)
    backend._atspi = True

    fake_app = MagicMock()
    fake_app.get_process_id.return_value = 5000
    fake_app.get_name.return_value = "Main App"
    fake_app.get_child_count.return_value = 1
    fake_child = MagicMock()
    fake_child.get_name.return_value = "Main App Window"
    fake_app.get_child_at_index.return_value = fake_child

    fake_desktop = MagicMock()
    fake_desktop.get_child_count.return_value = 1
    fake_atspi = MagicMock()
    fake_atspi.get_desktop.return_value = fake_desktop
    monkeypatch.setattr(linux_helpers, "Atspi", fake_atspi)
    monkeypatch.setattr("subprocess.check_output", lambda *a, **k: "")

    with pytest.raises(RuntimeError, match="Could not find window"):
        backend.find_window(title="Nonexistent Dialog")

    assert backend._app_accessible is None


def test_ambiguity_multiple_same_title_windows_owned_by_same_pid(monkeypatch):
    """Multiple viewable windows with the same title for the same PID must be refused as ambiguous."""
    backend = _make_bare_backend(pid=5000)

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "^Document$"):
            return "101 102"
        if args in (("getwindowname", "101"), ("getwindowname", "102")):
            return "Document"
        if args in (("getwindowpid", "101"), ("getwindowpid", "102")):
            return "5000"
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(backend, "_window_map_state", lambda _wid: "IsViewable")
    monkeypatch.setattr("subprocess.check_output", lambda *a, **k: "")

    with pytest.raises(RuntimeError, match="ambiguous title matches"):
        backend.find_window(title="Document")

    assert backend.window_id is None
    assert len(backend._ambiguous_title_matches) == 2


def test_failed_and_ambiguous_attach_preserves_prior_usable_session_binding(tmp_path, monkeypatch):
    """Failed attach attempt must roll back backend state and retain prior session binding."""
    backend = _make_bare_backend(pid=1000)
    backend._window_id = 999
    backend._pid_provenance = {"agent_pid": "initial"}

    # Mock window inventory
    def fake_xdotool(*args, check=False):
        if args == ("getwindowname", "999"):
            return "Initial Window"
        if args == ("getactivewindow",):
            return "999"
        if args == ("getwindowpid", "999"):
            return "1000"
        if args == ("search", "--name", "^Nonexistent$"):
            return ""
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_helpers, "_xwininfo_geometry", lambda _wid: {"x": 0, "y": 0, "width": 800, "height": 600})
    monkeypatch.setattr(
        backend, "_window_xprops", lambda _wid: {"modal": False, "transient_for": None, "window_type": "normal"}
    )

    session = DesktopSession(backend, tmp_path / "session")
    # Ensure event stream starts
    monkeypatch.setattr(session, "_retire_event_stream", lambda: True)
    monkeypatch.setattr(session, "_ensure_event_stream", lambda: True)
    monkeypatch.setattr(session, "_start_a11y_worker", lambda: None)

    # Attach should fail for nonexistent title
    result = session.attach(title="Nonexistent", pid=9999)

    assert result["status"] == "error"
    assert result["error"] == "window_not_found"
    # Full prior binding must be preserved
    assert backend._window_id == 999
    assert backend._pid == 1000
    assert backend._pid_provenance == {"agent_pid": "initial"}


@pytest.mark.parametrize("selector", [{"title": "Missing"}, {"title_re": "^Missing$"}])
def test_native_id_does_not_discard_explicit_title_constraint(tmp_path, monkeypatch, selector):
    backend = _make_bare_backend(pid=1000)
    backend._window_id = 999
    monkeypatch.setattr(
        backend,
        "get_window_info",
        lambda: {
            "window_id": backend._window_id,
            "title": "Initial Window" if backend._window_id == 999 else "Actual selected window",
        },
    )
    monkeypatch.setattr(backend, "switch_window", lambda **_kwargs: setattr(backend, "_window_id", 777))
    session = DesktopSession(backend, tmp_path / "session")
    monkeypatch.setattr(session, "_retire_event_stream", lambda: True)
    monkeypatch.setattr(session, "_ensure_event_stream", lambda: True)
    monkeypatch.setattr(session, "_start_a11y_worker", lambda: None)
    try:
        result = session.attach(window_id=777, **selector)
        assert result["attached"] is False
        assert result["binding_preserved"] is True
        assert session._current_window()["title"] == "Initial Window"
    finally:
        session.close()


def test_mixed_display_inventory_without_xdg_session_type(monkeypatch):
    """Wayland portal top level is enumerated via capability even with XDG_SESSION_TYPE unset."""
    monkeypatch.delenv("XDG_SESSION_TYPE", raising=False)

    backend = _make_bare_backend(pid=None)
    backend._atspi = True

    # 1 X11 window (PID 100, Title "Editor")
    def fake_xdotool(*args, check=False):
        if args == ("getactivewindow",):
            return "111"
        if args == ("getwindowname", "111"):
            return "Editor"
        if args == ("getwindowpid", "111"):
            return "100"
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_helpers, "_root_window_state", lambda: ("111", {111: 0}))
    monkeypatch.setattr(linux_helpers, "_xwininfo_geometry", lambda _wid: {"x": 0, "y": 0, "width": 800, "height": 600})
    monkeypatch.setattr(
        backend, "_window_xprops", lambda _wid: {"modal": False, "transient_for": None, "window_type": "normal"}
    )

    # AT-SPI has:
    # 1. Editor (PID 100, Title "Editor") -> should deduplicate against X11
    # 2. Native Wayland Portal (PID 200, Title "Save As", role "dialog", modal True, top_levels record)
    apps = [
        {
            "name": "editor",
            "pid": 100,
            "top_levels": [
                {
                    "title": "Editor",
                    "role": "frame",
                    "modal": False,
                    "focused": True,
                    "atspi_root": 0,
                    "atspi_path": [0],
                }
            ],
        },
        {
            "name": "xdg-desktop-portal-gnome",
            "pid": 200,
            "top_levels": [
                {
                    "title": "Save As",
                    "role": "dialog",
                    "modal": True,
                    "focused": False,
                    "atspi_root": 0,
                    "atspi_path": [0],
                }
            ],
        },
    ]
    monkeypatch.setattr(backend, "_available_atspi_apps", lambda: apps)

    windows = backend.list_desktop_windows()

    assert len(windows) == 2
    assert windows[0]["title"] == "Editor"
    assert windows[0]["window_id"] == 111
    # Second is native AT-SPI portal
    portal = windows[1]
    assert portal["title"] == "Save As"
    assert portal["source"] == "atspi"
    assert portal["pid"] == 200
    assert portal["native_window_id"] is None
    assert portal["modal"] is True
    assert portal["attach"] == {
        "title": "Save As",
        "pid": 200,
        "atspi_root": 0,
        "atspi_path": [0],
    }


def test_native_portal_attachment_and_scoping(monkeypatch):
    """Attaching to native portal scopes worker walk and tree entries to unique top level."""
    backend = _make_bare_backend(pid=None)
    backend._atspi = True

    portal_app = {
        "name": "xdg-desktop-portal-gnome",
        "pid": 200,
        "top_levels": [
            {
                "title": "File Chooser",
                "role": "dialog",
                "modal": True,
                "focused": True,
                "atspi_root": 0,
                "atspi_path": [1],
            }
        ],
    }
    monkeypatch.setattr(backend, "_available_atspi_apps", lambda: [portal_app])
    monkeypatch.setattr(linux_helpers, "_xdotool", lambda *a, **k: "")
    monkeypatch.setattr("subprocess.check_output", lambda *a, **k: "")

    backend.find_window(title="File Chooser", atspi_root=0, atspi_path=[1])

    assert backend.window_id is None
    assert backend._atspi_window_title == "File Chooser"
    assert backend._atspi_root == 0
    assert backend._atspi_path == [1]
    assert backend._atspi_focused is True
    assert "window_pid" not in backend._pid_provenance
    assert backend._pid_provenance.get("atspi_pid") == "AT-SPI registry native Wayland top level"
    assert backend._pid_relations == {}

    # Check that tree snapshot scopes to root 0, path [1] with real discover-shaped keys
    raw_controls = [
        {"name": "Other App Button", "__atspi_root_index": 1, "__atspi_index_path": [0]},
        {"name": "Other Portal Window", "__atspi_root_index": 0, "__atspi_index_path": [0, 1]},
        {"name": "Save Button", "__atspi_root_index": 0, "__atspi_index_path": [1, 2]},
        {"name": "File Name Edit", "__atspi_root_index": 0, "__atspi_index_path": [1, 3]},
    ]
    mock_client = MagicMock()
    mock_client.alive = True
    mock_client.snapshot.return_value = {"controls": raw_controls, "worker_generation": 1}
    mock_client.generation = 1
    backend._a11y_client = mock_client
    monkeypatch.setenv("VTCU_WALK_CACHE", "off")
    scoped = backend.snapshot_scene_tree()
    names = [c["name"] for c in scoped]
    assert names == ["Save Button", "File Name Edit"]


def test_switch_window_to_atspi_target(monkeypatch):
    """switch_window must adopt AT-SPI target without int(None) error."""
    backend = _make_bare_backend(pid=None)
    backend._atspi = True

    portal_row = {
        "title": "Save File",
        "pid": 300,
        "source": "atspi",
        "window_id": None,
        "attach": {"title": "Save File", "pid": 300, "atspi_root": 0, "atspi_path": [0]},
    }
    monkeypatch.setattr(backend, "list_desktop_windows", lambda: [portal_row])
    monkeypatch.setattr(backend, "_adopt_atspi_window", lambda **kwargs: True)

    method = backend.switch_window(title="Save File")
    assert method == "atspi:focus"


def test_get_window_info_and_capture_no_active_x11_fallback(monkeypatch):
    """When AT-SPI window is attached, get_window_info and capture must not grab active X11 window."""
    backend = _make_bare_backend(pid=300)
    backend._window_id = None
    backend._atspi_window_title = "Portal Window"
    backend._atspi_pid = 300
    backend._atspi_focused = True
    backend._atspi_root = 0
    backend._atspi_path = [0]

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        if args == ("getactivewindow",):
            return "999"  # Active X11 window that should NOT be grabbed
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", fake_xdotool)

    info = backend.get_window_info()
    assert info["title"] == "Portal Window"
    assert info["window_id"] is None
    assert info["focused"] is True
    assert ("getactivewindow",) not in calls

    with pytest.raises(RuntimeError, match="native Wayland AT-SPI attachment has no X11 window"):
        backend._capture_window_xwd()


def test_explicit_atspi_selector_not_bypassed_by_x11_candidate(monkeypatch):
    """Explicit atspi selector (atspi_root/path) cannot be hijacked by an X11 window with same title."""
    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        if args == ("search", "--name", "^Editor$"):
            return "999"  # X11 window with same title exists
        if args == ("getwindowname", "999"):
            return "Editor"
        if args == ("getwindowpid", "999"):
            return "100"
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr("subprocess.check_output", lambda *a, **k: "")

    backend = _make_bare_backend(pid=None)
    backend._atspi = True

    portal_app = {
        "name": "portal-editor",
        "pid": 200,
        "top_levels": [
            {
                "title": "Editor",
                "role": "frame",
                "modal": False,
                "focused": True,
                "atspi_root": 0,
                "atspi_path": [1],
            }
        ],
    }
    monkeypatch.setattr(backend, "_available_atspi_apps", lambda: [portal_app])

    # Call find_window with explicit AT-SPI selector
    backend.find_window(title="Editor", atspi_root=0, atspi_path=[1])

    # Must have adopted the AT-SPI window, NOT X11 window 999!
    assert backend.window_id is None
    assert backend._atspi_window_title == "Editor"
    assert backend._atspi_pid == 200
    assert backend._atspi_root == 0
    assert backend._atspi_path == [1]
    # X11 title search must NOT have been called
    assert ("search", "--name", "^Editor$") not in calls
    assert ("windowactivate", "999") not in calls


def test_stale_or_out_of_range_atspi_path_refuses_not_broadens(monkeypatch):
    """Stale or out-of-range atspi_root/path must raise RuntimeError and refuse, not broaden."""
    backend = _make_bare_backend(pid=1000)
    backend._atspi = True

    fake_root = MagicMock()
    fake_root.get_child_count.return_value = 1
    fake_root.get_child_at_index.return_value = None  # Child out of range / defunct

    fake_roots = [fake_root]
    monkeypatch.setattr(backend, "_get_roots", lambda: fake_roots)

    # Case 1: out-of-range root index
    backend._atspi_root = 5
    backend._atspi_path = [0]
    with pytest.raises(RuntimeError, match="out of range"):
        backend._get_root()

    # Case 2: child index leads to None
    backend._atspi_root = 0
    backend._atspi_path = [99]
    with pytest.raises(RuntimeError, match="out of range"):
        backend._get_root()

    # Case 3: walk_tree_entries also refuses out-of-range path
    with pytest.raises(RuntimeError, match="out of range"):
        backend._walk_tree_entries()


def test_adopt_window_clears_portal_atspi_scope_on_return_to_x11(monkeypatch):
    """Returning from portal to X11 editor must clear all portal AT-SPI scoping fields."""
    backend = _make_bare_backend(pid=200)
    backend._window_id = None
    backend._atspi_window_title = "Save As"
    backend._atspi_root = 0
    backend._atspi_path = [1]
    backend._atspi_role = "dialog"
    backend._atspi_focused = True

    def fake_xdotool(*args, check=False):
        if args == ("getwindowpid", "111"):
            return "100"
        if args == ("getwindowname", "111"):
            return "Editor"
        return ""

    monkeypatch.setattr(linux_helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(backend, "_reconcile_atspi_identity", lambda **k: None)

    backend._adopt_window(111)

    assert backend._window_id == 111
    assert backend._atspi_window_title == ""
    assert backend._atspi_root is None
    assert backend._atspi_path is None
    assert backend._atspi_role == ""
    assert backend._atspi_focused is False


def test_native_title_only_adoption_not_constrained_by_inherited_old_pid(monkeypatch):
    """Pure title attach must not be constrained by old inherited _pid from prior binding."""
    backend = _make_bare_backend(pid=100)  # Inherited PID from prior editor window
    backend._atspi = True

    portal_app = {
        "name": "portal",
        "pid": 200,  # Different process from editor!
        "top_levels": [
            {
                "title": "Save As",
                "role": "dialog",
                "modal": True,
                "focused": True,
                "atspi_root": 0,
                "atspi_path": [0],
            }
        ],
    }
    monkeypatch.setattr(backend, "_available_atspi_apps", lambda: [portal_app])
    monkeypatch.setattr(linux_helpers, "_xdotool", lambda *a, **k: "")
    monkeypatch.setattr("subprocess.check_output", lambda *a, **k: "")

    # Title-only attach: should reach the real portal window (PID 200)
    backend.find_window(title="Save As")
    assert backend._atspi_window_title == "Save As"
    assert backend._atspi_pid == 200

    # But an explicitly supplied PID (100) must NOT be weakened and must refuse PID 200
    backend._pid = 100
    with pytest.raises(RuntimeError, match="Could not find window"):
        backend.find_window(title="Save As", pid=100)


def test_worker_ensure_backend_clears_window_id_on_authoritative_none():
    """Worker _ensure_backend must clear _window_id on None and propagate AT-SPI binding."""
    from src.platform.a11y_worker import _ensure_backend

    # 1. Editor X11 window
    b1 = _ensure_backend(pid=100, window_id="111")
    assert b1._window_id == 111
    assert b1._pid == 100

    # 2. Portal attached (window_id is None, atspi scope set)
    b2 = _ensure_backend(
        pid=200,
        window_id=None,
        atspi_root=0,
        atspi_path=[1],
        atspi_title="Save As",
    )
    # window_id MUST be None, not left as 111!
    assert b2._window_id is None
    assert b2._pid == 200
    assert b2._atspi_root == 0
    assert b2._atspi_path == [1]
    assert b2._atspi_window_title == "Save As"

    # 3. Reattach editor (window_id="111")
    b3 = _ensure_backend(pid=100, window_id="111", atspi_root=None, atspi_path=None, atspi_title="")
    assert b3._window_id == 111
    assert b3._pid == 100
    assert b3._atspi_root is None
    assert b3._atspi_path is None
    assert b3._atspi_window_title == ""


def test_session_attach_rollback_on_non_runtime_error(tmp_path, monkeypatch):
    """Non-RuntimeError exceptions during attach must restore binding snapshot and re-raise."""
    backend = _make_bare_backend(pid=1000)
    backend._window_id = 999
    backend._pid_provenance = {"agent_pid": "initial"}

    session = DesktopSession(backend, tmp_path / "session")
    monkeypatch.setattr(session, "_retire_event_stream", lambda: True)
    monkeypatch.setattr(session, "_ensure_event_stream", lambda: True)
    monkeypatch.setattr(session, "_start_a11y_worker", lambda: None)

    def failing_find_window(**kwargs):
        backend._window_id = 12345  # Mutate state mid-flight
        backend._pid = 99999
        raise ValueError("Invalid argument error")

    monkeypatch.setattr(backend, "find_window", failing_find_window)

    with pytest.raises(ValueError, match="Invalid argument error"):
        session.attach(title="Crashing Target")

    # State must be restored despite ValueError!
    assert backend._window_id == 999
    assert backend._pid == 1000
    assert backend._pid_provenance == {"agent_pid": "initial"}


def test_empty_top_levels_service_returns_zero_windows_no_app_name_fallback(monkeypatch):
    """Explicit top_levels=[] must return 0 windows, never falling back to app.name."""
    backend = _make_bare_backend(pid=None)
    backend._atspi = True

    apps = [
        {
            "name": "xdg-desktop-portal-gtk",
            "pid": 600259,
            "top_levels": [],  # Explicit empty list: service has NO top levels
            "windows": [],
        },
        {
            "name": "legacy-no-top-levels-service",
            "pid": 700000,
            # top_levels omitted or None
            "windows": [],  # No observed windows
        },
    ]
    monkeypatch.setattr(backend, "_available_atspi_apps", lambda: apps)
    monkeypatch.setattr(linux_helpers, "_xdotool", lambda *a, **k: "")
    monkeypatch.setattr("subprocess.check_output", lambda *a, **k: "")

    windows = backend._atspi_desktop_windows()
    assert windows == []

    # Also verify adoption refuses process-only empty registration
    adopted = backend._adopt_atspi_window(title="xdg-desktop-portal-gtk")
    assert adopted is False
    assert backend._atspi_window_title == ""


def test_worker_snapshot_scopes_real_discover_shaped_controls(monkeypatch):
    """Worker _op_snapshot filters discover-shaped __atspi_root_index/__atspi_index_path controls."""
    from src.platform.a11y_worker import _op_snapshot
    import src.discover.linux as discover_linux

    raw_controls = [
        {"name": "Other App Window", "__atspi_root_index": 1, "__atspi_index_path": [0]},
        {"name": "Other Portal Window", "__atspi_root_index": 0, "__atspi_index_path": [0, 1]},
        {"name": "Save File Button", "__atspi_root_index": 0, "__atspi_index_path": [1, 2]},
        {"name": "File Name Text Entry", "__atspi_root_index": 0, "__atspi_index_path": [1, 3]},
    ]
    monkeypatch.setattr(discover_linux, "discover_tree_bfs", lambda **kw: raw_controls)

    res = _op_snapshot(
        {
            "pid": 200,
            "atspi_root": 0,
            "atspi_path": [1],
        }
    )
    controls = res["controls"]
    names = [c["name"] for c in controls]
    assert names == ["Save File Button", "File Name Text Entry"]


def test_native_subtree_preserves_filename_ancestor_and_excludes_sibling():
    from src.backends.linux.tree import _scope_native_controls
    from src.scene import ancestor_path, build_scene_graph

    controls = [
        {"name": "Portal", "role": "application", "__atspi_root_index": 0, "__atspi_index_path": []},
        {"name": "Save", "role": "dialog", "__parent_index": 0, "__atspi_root_index": 0, "__atspi_index_path": [0]},
        {"name": "Sibling", "role": "dialog", "__parent_index": 0, "__atspi_root_index": 0, "__atspi_index_path": [1]},
        {"name": "Name", "role": "edit", "__parent_index": 1, "__atspi_root_index": 0, "__atspi_index_path": [0, 0]},
        {"name": "Other", "role": "edit", "__parent_index": 2, "__atspi_root_index": 0, "__atspi_index_path": [1, 0]},
    ]
    scoped = _scope_native_controls(controls, 0, [0])
    scene = build_scene_graph(scoped, [])
    assert [item["label"] for item in ancestor_path(scene, "tree:name")] == ["Save"]
    assert "tree:other" not in scene["nodes"]
    original_scene = build_scene_graph(controls, [])
    assert [item["label"] for item in ancestor_path(original_scene, "tree:name")] == ["Portal", "Save"]


# -- exact-frame continuity: a positional path is not the frame it bound --
#
# Measured live: two GNOME
# Text Editor drafts in one process carry the same title; when the frame at
# atspi_path [0] closes, [0] names the surviving sibling. Only the frame's
# D-Bus address (bus name + object path) tells them apart.

_SAME_TITLE = "New Document (Draft) - Text Editor"


class _Frame:
    def __init__(self, object_path: str) -> None:
        self.app = type("App", (), {"bus_name": ":1.7"})()
        self.path = object_path

    def get_name(self) -> str:
        return _SAME_TITLE


class _AppRoot:
    def __init__(self, frames: List[_Frame]) -> None:
        self.frames = frames

    def get_name(self) -> str:
        return "gnome-text-editor"

    def get_child_count(self) -> int:
        return len(self.frames)

    def get_child_at_index(self, index: int) -> Optional[_Frame]:
        return self.frames[index] if 0 <= index < len(self.frames) else None


def _registry(app: _AppRoot) -> List[Dict[str, Any]]:
    return [
        {
            "name": "gnome-text-editor",
            "pid": 4242,
            "top_levels": [
                {
                    "title": _SAME_TITLE,
                    "role": "frame",
                    "modal": False,
                    "focused": False,
                    "atspi_root": 0,
                    "atspi_path": [index],
                    "a11y_address": {"bus_name": frame.app.bus_name, "object_path": frame.path},
                }
                for index, frame in enumerate(app.frames)
            ],
        }
    ]


def _bound_to_first_of_two_same_titled_frames(monkeypatch):
    alpha = _Frame("/org/gnome/TextEditor/a11y/alpha")
    beta = _Frame("/org/gnome/TextEditor/a11y/beta")
    app = _AppRoot([alpha, beta])
    backend = _make_bare_backend(pid=None)
    monkeypatch.setattr(backend, "_available_atspi_apps", lambda: _registry(app))
    monkeypatch.setattr(backend, "_get_roots", lambda: [app])
    monkeypatch.setattr(linux_helpers, "_xdotool", lambda *a, **k: "")
    backend.find_window(title=_SAME_TITLE, atspi_root=0, atspi_path=[0])
    return backend, app, alpha, beta


def test_exact_frame_binding_refuses_when_its_path_names_a_same_titled_sibling(monkeypatch):
    backend, app, alpha, _beta = _bound_to_first_of_two_same_titled_frames(monkeypatch)
    assert backend._get_root() is alpha

    app.frames.remove(alpha)  # the bound window closes; beta shifts into [0]
    backend.invalidate_caches()  # any mutation boundary re-resolves the path

    with pytest.raises(RuntimeError, match="refusing stale identity"):
        backend._get_root()
    with pytest.raises(RuntimeError, match="refusing stale identity"):
        backend._walk_tree_entries()


def test_exact_frame_binding_survives_a_sibling_closing(monkeypatch):
    backend, app, alpha, beta = _bound_to_first_of_two_same_titled_frames(monkeypatch)

    app.frames.remove(beta)
    backend.invalidate_caches()

    assert backend._get_root() is alpha


def test_worker_snapshot_refuses_when_bound_frame_was_replaced(monkeypatch):
    """The scene walk scopes the whole application by path position, so the
    worker must prove the frame at that position is still the bound one."""
    from src.backends.linux import LinuxBackend
    from src.platform import a11y_worker
    import src.discover.linux as discover_linux

    alpha = _Frame("/org/gnome/TextEditor/a11y/alpha")
    beta = _Frame("/org/gnome/TextEditor/a11y/beta")
    app = _AppRoot([alpha, beta])
    controls = [
        {"name": "frame [0] text", "role": "edit", "__atspi_root_index": 0, "__atspi_index_path": [0, 0]},
        {"name": "frame [1] text", "role": "edit", "__atspi_root_index": 0, "__atspi_index_path": [1, 0]},
    ]
    monkeypatch.setattr(a11y_worker, "_BACKEND", None)
    monkeypatch.setattr(a11y_worker, "_EVENT_WATCHER", None)
    monkeypatch.setattr(LinuxBackend, "_get_roots", lambda self: [app])
    monkeypatch.setattr(discover_linux, "discover_tree_bfs", lambda **kw: controls)
    params = {
        "pid": 4242,
        "atspi_root": 0,
        "atspi_path": [0],
        "atspi_title": _SAME_TITLE,
        "atspi_address": {"bus_name": ":1.7", "object_path": alpha.path},
    }

    scoped = a11y_worker._op_snapshot(dict(params))
    assert [c["name"] for c in scoped["controls"]] == ["frame [0] text"]

    app.frames.remove(alpha)
    with pytest.raises(RuntimeError, match="refusing stale identity"):
        a11y_worker._op_snapshot(dict(params))


def test_worker_mutation_on_replaced_frame_refuses_before_the_method_runs(monkeypatch):
    """Control lookups follow scene paths from the application root
    (_find_control_at_path), and those paths begin with the frame index; a
    same-titled sibling's identical control passes name/role revalidation.
    So the binding itself is proven before any worker method is entered."""
    from src.backends.linux import LinuxBackend
    from src.platform import a11y_worker

    alpha = _Frame("/org/gnome/TextEditor/a11y/alpha")
    beta = _Frame("/org/gnome/TextEditor/a11y/beta")
    app = _AppRoot([alpha, beta])
    entered = []
    monkeypatch.setattr(a11y_worker, "_BACKEND", None)
    monkeypatch.setattr(LinuxBackend, "_get_roots", lambda self: [app])
    monkeypatch.setattr(LinuxBackend, "click", lambda self, *a, **k: entered.append(k) or "atspi")
    params = {
        "method": "click",
        "pid": 4242,
        "window_id": None,
        "atspi_root": 0,
        "atspi_path": [0],
        "atspi_title": _SAME_TITLE,
        "atspi_address": {"bus_name": ":1.7", "object_path": alpha.path},
        "args": [],
        "kwargs": {"name": "", "role": "edit", "atspi_root_index": 0, "atspi_index_path": [0, 0]},
    }

    # The grant admits the exact selector the dispatch presents (
    # addressing a grant leaves unspecified is not the caller's to add).
    click = {"mode": "best_effort", "action": {"type": "click", **params["kwargs"]}}
    first = worker_request_authority(dict(params), operation="act", request=click)
    assert a11y_worker._op_backend_call(first) == {"value": "atspi"}
    assert len(entered) == 1

    app.frames.remove(alpha)
    second = worker_request_authority(dict(params), operation="act", request=click)
    with pytest.raises(RuntimeError, match="refusing stale identity"):
        a11y_worker._op_backend_call(second)
    assert len(entered) == 1


def test_deep_find_read_of_the_bound_frame_refuses_after_replacement(monkeypatch):
    """read_window_scene guards a native read by path and title only; after
    the bound frame closes, the sibling at its index has the same title."""
    from src.backends.linux import LinuxBackend
    from src.platform import a11y_worker
    import src.discover.linux as discover_linux

    backend, app, alpha, _beta = _bound_to_first_of_two_same_titled_frames(monkeypatch)
    # Whichever frame sits at [0], the provider walk looks exactly like this.
    controls = [
        {"name": _SAME_TITLE, "role": "frame", "__atspi_root_index": 0, "__atspi_index_path": [0]},
        {"name": "", "role": "edit", "__atspi_root_index": 0, "__atspi_index_path": [0, 0], "__parent_index": 0},
    ]
    monkeypatch.setattr(a11y_worker, "_BACKEND", None)
    monkeypatch.setattr(a11y_worker, "_EVENT_WATCHER", None)
    monkeypatch.setattr(LinuxBackend, "_get_roots", lambda self: [app])
    monkeypatch.setattr(discover_linux, "discover_tree_bfs", lambda **kw: controls)

    class Worker:
        alive = True

        def snapshot(self, **kwargs):
            return a11y_worker._op_snapshot(kwargs)

    backend._a11y_client = Worker()
    row = {"source": "atspi", "title": _SAME_TITLE, "pid": 4242, "atspi_root": 0, "atspi_path": [0]}
    assert [c["role"] for c in backend.read_window_scene(row)["controls"]] == ["frame", "edit"]

    app.frames.remove(alpha)
    with pytest.raises(RuntimeError, match="refusing stale identity"):
        backend.read_window_scene(row)


class _Chooser(_Frame):
    def get_name(self) -> str:
        return "Pick Files"


def _recover_fixture(monkeypatch):
    """Bind frame alpha exactly; a same-titled beta and, later, a chooser
    share the process. Native dismissal presses are recorded, not sent."""
    from src.session_act import SessionActMixin

    alpha = _Frame("/org/gnome/TextEditor/a11y/alpha")
    beta = _Frame("/org/gnome/TextEditor/a11y/beta")
    chooser = _Chooser("/org/gnome/TextEditor/a11y/chooser")
    app = _AppRoot([alpha, beta])

    def registry():
        return [
            {
                "name": "gnome-text-editor",
                "pid": 4242,
                "top_levels": [
                    {
                        "title": frame.get_name(),
                        "role": "dialog" if frame is chooser else "frame",
                        "modal": frame is chooser,
                        "focused": False,
                        "atspi_root": 0,
                        "atspi_path": [index],
                        "a11y_address": {"bus_name": frame.app.bus_name, "object_path": frame.path},
                    }
                    for index, frame in enumerate(app.frames)
                ],
            }
        ]

    backend = _make_bare_backend(pid=None)
    monkeypatch.setattr(backend, "_available_atspi_apps", registry)
    monkeypatch.setattr(backend, "_get_roots", lambda: [app])
    monkeypatch.setattr(linux_helpers, "_xdotool", lambda *a, **k: "")
    pressed: List[Any] = []
    monkeypatch.setattr(
        backend, "click", lambda **k: pressed.append((backend._atspi_frame_address, k)) or "atspi_action"
    )
    backend.find_window(title=_SAME_TITLE, atspi_root=0, atspi_path=[0])
    anchor = backend.get_window_info()  # what recover records as its anchor

    class _Session(SessionActMixin):
        pass

    session = _Session.__new__(_Session)
    session.backend = backend
    return session, backend, app, alpha, beta, chooser, anchor, pressed


def test_recover_does_not_rebind_a_stale_frame_to_its_same_titled_sibling(monkeypatch):
    """recover's native dismissal used to return by re-running find_window on
    the anchor's {title, atspi_root, atspi_path}, which adopted - and pinned -
    the sibling that inherited the closed frame's position."""
    from src.backends.linux import LinuxBackend
    from src.platform import a11y_worker

    session, backend, app, alpha, beta, chooser, anchor, pressed = _recover_fixture(monkeypatch)
    alpha_pin = {"bus_name": ":1.7", "object_path": alpha.path}
    assert backend._atspi_frame_address == alpha_pin
    assert "a11y_address" not in anchor.get("attach", {}) and "_atspi_frame_address" not in anchor.get("attach", {})

    app.frames.remove(alpha)  # the bound frame closes; beta inherits [0]
    app.frames.append(chooser)  # beta opens a chooser, now at [1]
    backend.invalidate_caches()
    with pytest.raises(RuntimeError, match="refusing stale identity"):
        backend._get_root()

    entry: Dict[str, Any] = {}
    session._dismiss_native_dialog(
        entry, {"title": "Pick Files", "pid": 4242, "atspi_root": 0, "atspi_path": [1]}, anchor
    )

    # The chooser was dismissed while temporarily attached to it...
    assert entry.get("method") == "native_click:Cancel:atspi_action"
    assert pressed and pressed[0][0]["object_path"] == chooser.path
    # ...and the return restored alpha's pin, never beta's.
    assert backend._atspi_frame_address == alpha_pin
    assert backend._atspi_path == [0] and backend._atspi_root == 0
    backend.invalidate_caches()
    with pytest.raises(RuntimeError, match="refusing stale identity"):
        backend._get_root()
    with pytest.raises(RuntimeError, match="refusing stale identity"):
        backend._walk_tree_entries()

    # No input against beta is authorized through the restored binding: the
    # worker receives exactly what _worker_dispatch forwards and refuses
    # before the method runs.
    entered: List[Any] = []
    monkeypatch.setattr(a11y_worker, "_BACKEND", None)
    monkeypatch.setattr(LinuxBackend, "_get_roots", lambda self: [app])
    monkeypatch.setattr(LinuxBackend, "set_text", lambda self, *a, **k: entered.append(k) or True)
    params = {
        "method": "set_text",
        "pid": 4242,
        "window_id": None,
        "atspi_root": backend._atspi_root,
        "atspi_path": backend._atspi_path,
        "atspi_title": backend._atspi_window_title,
        "atspi_address": backend._atspi_frame_address,
        "args": [],
        "kwargs": {"name": "", "role": "edit", "text": "marker"},
        "native_authority": {"mode": "explicit_unbound"},
    }
    # Authority is judged BEFORE the backend is bound to the named
    # recipient, so a grantless dispatch refuses as unauthorized without the
    # stale binding ever being resolved...
    with pytest.raises(AuthorityRefusedError):
        a11y_worker._op_backend_call(dict(params))
    assert entered == []
    # ...and a dispatch authorized for alpha's exact identity still meets the
    # frame guard: beta at alpha's position is not alpha.
    write = {"mode": "best_effort", "action": {"type": "enter_text", "name": "", "role": "edit", "text": "marker"}}
    with pytest.raises(RuntimeError, match="refusing stale identity"):
        a11y_worker._op_backend_call(
            worker_request_authority(dict(params), operation="act", request=write)
        )
    assert entered == []


def test_recover_returns_to_a_live_bound_frame(monkeypatch):
    """Positive control: with the bound frame alive, dismissal returns to it."""
    session, backend, app, alpha, _beta, chooser, anchor, _pressed = _recover_fixture(monkeypatch)
    app.frames.append(chooser)
    entry: Dict[str, Any] = {}
    session._dismiss_native_dialog(
        entry, {"title": "Pick Files", "pid": 4242, "atspi_root": 0, "atspi_path": [2]}, anchor
    )
    assert entry.get("method") == "native_click:Cancel:atspi_action"
    assert "reanchor_error" not in entry
    backend.invalidate_caches()
    assert backend._get_root() is alpha
    assert backend.current_window_ownership() == {"exact": True, "basis": "atspi_frame"}


@pytest.mark.parametrize("interruption", [asyncio.CancelledError, KeyboardInterrupt])
def test_recover_restores_the_pin_when_interrupted_after_the_dialog_attach(monkeypatch, interruption):
    """The temporary attach replaces the binding before it can raise; an
    interruption there (not an Exception) must still leave A's binding, then
    propagate."""
    session, backend, app, alpha, _beta, chooser, anchor, pressed = _recover_fixture(monkeypatch)
    before = backend._snapshot_binding()
    app.frames.remove(alpha)  # stale: beta inherits [0]
    app.frames.append(chooser)  # chooser at [1]
    adopted: List[Any] = []
    real_adopt = backend._adopt_atspi_window

    def adopt_then_interrupt(**kwargs):
        real_adopt(**kwargs)
        adopted.append(dict(backend._atspi_frame_address or {}))
        raise interruption()

    monkeypatch.setattr(backend, "_adopt_atspi_window", adopt_then_interrupt)
    entry: Dict[str, Any] = {}
    with pytest.raises(interruption):
        session._dismiss_native_dialog(
            entry, {"title": "Pick Files", "pid": 4242, "atspi_root": 0, "atspi_path": [1]}, anchor
        )

    # The chooser binding really was adopted before the interruption...
    assert adopted == [{"bus_name": ":1.7", "object_path": chooser.path}]
    assert pressed == []
    # ...and A's binding, pin included, is what the backend holds now.
    after = backend._snapshot_binding()
    for key in ("_atspi_frame_address", "_atspi_root", "_atspi_path", "_atspi_window_title", "_window_id", "_pid"):
        assert after[key] == before[key], key
    backend.invalidate_caches()
    with pytest.raises(RuntimeError, match="refusing stale identity"):
        backend._get_root()
