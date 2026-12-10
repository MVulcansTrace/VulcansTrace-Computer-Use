"""Defensible behavioral regressions for native modal ownership, discovery, and routing.

Covers exact safety and truth invariants:
- Unique focused modal requirement (no arbitrary picking, explicit ambiguity on multiple).
- Identity-based exclusion and dedup (attached X11 editor with empty title not treated as external).
- No unowned external modal remembered in session known_windows or parent modal_stack.
- Capture-scoped caching of external modal discovery (no 4+ duplicate traversals).
- Preservation of original type errors without manufacturing causation, appending context only when justified.
- Rejection of NODE_CHILD_OF/CONTROLLED_BY as window ownership proof; no descendant scanning on nonmodal apps.
"""

from __future__ import annotations

import sys
from types import ModuleType
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch
import pytest

from src.sdk.navigation_brief import (
    blocker_projection,
    owned_popup_read_scope,
    project_window,
    _window_native_identity,
)
from src.session import DesktopSession


class MockStateType:
    DEFUNCT = 1
    VISIBLE = 2
    SHOWING = 3
    MODAL = 4
    ACTIVE = 5
    FOCUSED = 6


class MockRelationType:
    SUBWINDOW_OF = 10
    POPUP_FOR = 11
    NODE_CHILD_OF = 12
    CONTROLLED_BY = 13


class MockStateSet:
    def __init__(self, states: list[int]):
        self._states = set(states)

    def contains(self, state: int) -> bool:
        return state in self._states


class MockRelation:
    def __init__(self, rel_type: int, targets: list[Any]):
        self._rel_type = rel_type
        self._targets = targets

    def get_relation_type(self) -> int:
        return self._rel_type

    def get_n_targets(self) -> int:
        return len(self._targets)

    def get_target(self, index: int) -> Any:
        return self._targets[index]


class MockAccessible:
    def __init__(
        self,
        name: str = "",
        role_name: str = "window",
        states: Optional[list[int]] = None,
        children: Optional[list[Any]] = None,
        pid: Optional[int] = None,
        relations: Optional[list[Any]] = None,
    ):
        self._name = name
        self._role_name = role_name
        self._states = states or []
        self._children = children or []
        self._pid = pid
        self._relations = relations or []

    def get_name(self) -> str:
        return self._name

    def get_role_name(self) -> str:
        return self._role_name

    def get_state_set(self) -> MockStateSet:
        return MockStateSet(self._states)

    def get_process_id(self) -> Optional[int]:
        return self._pid

    def get_child_count(self) -> int:
        return len(self._children)

    def get_child_at_index(self, index: int) -> Any:
        if 0 <= index < len(self._children):
            return self._children[index]
        return None

    def get_relation_set(self) -> list[Any]:
        return self._relations


# ── Safety Invariant 1: Worker owner relations & nonmodal scan gate ──────


def test_worker_list_apps_excludes_controller_relations_and_nonmodal_scan():
    """NODE_CHILD_OF/CONTROLLED_BY are rejected as window owners; nonmodal apps don't scan descendants."""
    fake_gi = ModuleType("gi")
    fake_gi.require_version = MagicMock()
    fake_gi_repository = ModuleType("gi.repository")
    fake_atspi = ModuleType("gi.repository.Atspi")
    fake_atspi.StateType = MockStateType
    fake_atspi.RelationType = MockRelationType
    fake_gi_repository.Atspi = fake_atspi

    # A nonmodal window with a focused descendant: must NOT scan descendant
    descendant_focus = MockAccessible(
        name="Focus Node",
        states=[MockStateType.FOCUSED],
    )
    nonmodal_window = MockAccessible(
        name="Browser Window",
        role_name="window",
        states=[MockStateType.VISIBLE, MockStateType.SHOWING],  # not modal
        children=[descendant_focus],
    )

    # A modal with NODE_CHILD_OF relation: must NOT be treated as native window owner
    target_layout = MockAccessible(name="Layout Container")
    controller_rel = MockRelation(MockRelationType.NODE_CHILD_OF, [target_layout])
    modal_window = MockAccessible(
        name="Save Dialog",
        role_name="dialog",
        states=[MockStateType.VISIBLE, MockStateType.SHOWING, MockStateType.MODAL, MockStateType.ACTIVE],
        relations=[controller_rel],
    )

    app = MockAccessible(name="demo-app", pid=5001, children=[nonmodal_window, modal_window])
    mock_desktop = MockAccessible(children=[app])
    fake_atspi.get_desktop = MagicMock(return_value=mock_desktop)

    with patch.dict(
        sys.modules,
        {
            "gi": fake_gi,
            "gi.repository": fake_gi_repository,
            "gi.repository.Atspi": fake_atspi,
        },
    ):
        from src.platform.a11y_worker import _op_list_apps

        result = _op_list_apps({})

    top_levels = result["apps"][0]["top_levels"]
    assert len(top_levels) == 2

    # Nonmodal top-level was NOT scanned for descendant focus
    assert top_levels[0]["title"] == "Browser Window"
    assert top_levels[0]["modal"] is False
    assert top_levels[0]["focused"] is False

    # Modal top-level with NODE_CHILD_OF relation has owner=None (no false proved owner claim)
    assert top_levels[1]["title"] == "Save Dialog"
    assert top_levels[1]["modal"] is True
    assert top_levels[1]["owner"] is None


# ── Safety Invariant 2: Active external modal uniqueness & ambiguity ────


class FakeLinuxBackend:
    def __init__(self):
        self._pid = 797650
        self._window_id = 4194309
        self._atspi_window_title = ""  # empty title as occurs in X11 attachment!
        self._available_apps: list[dict[str, Any]] = []

    def _available_atspi_apps(self):
        return self._available_apps

    def list_windows(self):
        return [
            {
                "window_id": 4194309,
                "title": "gnome-text-editor",
                "focused": True,
                "modal": False,
                "transient_for": None,
                "pid": 797650,
            }
        ]

    def list_desktop_windows(self):
        return self.list_windows()

    def get_window_info(self):
        return {
            "window_id": 4194309,
            "title": "gnome-text-editor",
            "focused": True,
            "modal": False,
            "pid": 797650,
        }

    def window_process_pid(self):
        return self._pid


def test_active_external_modal_requires_unique_focused_modal(tmp_path):
    """Must not choose arbitrary focused nonmodal or unfocused modal; multiple focused modals return ambiguity."""
    backend = FakeLinuxBackend()
    session = DesktopSession(backend, tmp_path / "session")

    # Case A: External app has focused nonmodal + unfocused modal -> neither qualifies as active modal!
    backend._available_apps = [
        {
            "name": "other-app",
            "pid": 600100,
            "top_levels": [
                {
                    "title": "External Tool Window",
                    "role": "window",
                    "modal": False,
                    "focused": True,  # focused nonmodal!
                    "atspi_root": 0,
                    "atspi_path": [0],
                },
                {
                    "title": "Background Modal",
                    "role": "dialog",
                    "modal": True,
                    "focused": False,  # unfocused modal!
                    "atspi_root": 0,
                    "atspi_path": [1],
                },
            ],
        }
    ]
    assert session._active_external_modal() is None

    # Case B: Exactly one focused modal -> returns it with exact attach route
    backend._available_apps[0]["top_levels"][1]["focused"] = True
    session._external_modals_cache = None  # invalidate cache
    active = session._active_external_modal()
    assert active is not None
    assert active["title"] == "Background Modal"
    assert active["attach"]["pid"] == 600100

    # Case C: Multiple focused modals -> returns explicit ambiguity, no picked route!
    backend._available_apps.append(
        {
            "name": "third-app",
            "pid": 600200,
            "top_levels": [
                {
                    "title": "Another Focused Modal",
                    "role": "dialog",
                    "modal": True,
                    "focused": True,
                    "atspi_root": 0,
                    "atspi_path": [0],
                }
            ],
        }
    )
    session._external_modals_cache = None
    ambiguous = session._active_external_modal()
    assert ambiguous is not None
    assert ambiguous.get("status") == "ambiguous"
    assert ambiguous.get("attach") is None  # no picked route!
    assert len(ambiguous["candidates"]) == 2

    session.close()


# ── Safety Invariant 3: Identity-based exclusion and dedup ───────────────


def test_external_modals_excludes_attached_editor_without_title(tmp_path):
    """When _atspi_window_title is empty, own editor must not appear external; uses full pid/root/path identity."""
    backend = FakeLinuxBackend()
    backend._atspi_window_title = ""  # empty title
    session = DesktopSession(backend, tmp_path / "session")

    backend._available_apps = [
        # Own editor process (PID 797650)
        {
            "name": "gnome-text-editor",
            "pid": 797650,
            "top_levels": [
                {
                    "title": "Document 1 - Text Editor",
                    "role": "window",
                    "modal": False,
                    "focused": True,
                    "atspi_root": 0,
                    "atspi_path": [0],
                }
            ],
        },
        # External portal process (PID 600259)
        # External portal process (PID 600259) with TWO sibling dialogs under the same PID!
        {
            "name": "xdg-desktop-portal-gtk",
            "pid": 600259,
            "top_levels": [
                {
                    "title": "Save a File",
                    "role": "dialog",
                    "modal": True,
                    "focused": True,
                    "atspi_root": 0,
                    "atspi_path": [0],
                },
                {
                    "title": "Select Sibling",
                    "role": "dialog",
                    "modal": True,
                    "focused": False,
                    "atspi_root": 0,
                    "atspi_path": [1],
                },
            ],
        },
    ]

    external = session._external_modals()
    # Own editor (PID 797650) MUST be excluded despite empty _atspi_window_title!
    pids = [m["pid"] for m in external]
    assert 797650 not in pids
    # Sibling dialogs with same PID (600259) must BOTH be discovered, NOT blanket-excluded!
    assert len(external) == 2
    titles = [m["title"] for m in external]
    assert "Save a File" in titles
    assert "Select Sibling" in titles
    session.close()


# ── Safety Invariant 4: Unowned external not remembered in parent modal_stack ─


def test_unowned_external_modal_not_in_parent_modal_stack(tmp_path):
    """Unowned external modal is never remembered in session known_windows or parent modal_stack; no title dedup."""
    backend = FakeLinuxBackend()
    session = DesktopSession(backend, tmp_path / "session")

    # Parent has an internal dialog titled "Save File"
    session.known_windows["0x111"] = {
        "window_id": "0x111",
        "title": "Save File",
        "modal": True,
        "present": True,
    }

    # External portal also carries title "Save File" (or same title)
    backend._available_apps = [
        {
            "name": "xdg-desktop-portal-gtk",
            "pid": 600259,
            "top_levels": [
                {
                    "title": "Save File",
                    "role": "dialog",
                    "modal": True,
                    "focused": True,
                    "atspi_root": 0,
                    "atspi_path": [0],
                }
            ],
        }
    ]

    # Parent modal_stack must strictly derive from parent known_windows
    stack = session.modal_stack()
    assert len(stack) == 1
    assert stack[0]["window_id"] == "0x111"
    # Unowned external was NOT injected into known_windows
    assert "Save File" not in session.known_windows or session.known_windows["Save File"].get("window_id") == "0x111"
    assert "atspi:600259:0:0:Save File" not in session.known_windows

    # _collected_dialogs must NOT title-dedup away the external dialog
    dialogs = session._collected_dialogs()
    assert len(dialogs) >= 1

    session.close()


# ── Safety Invariant 5: Capture-scoped caching ───────────────────────────


def test_external_modals_cached_in_capture_scope(tmp_path):
    """_external_modals is cached within observation sequence, preventing repeated traversal."""
    backend = FakeLinuxBackend()
    call_count = 0

    def counting_apps():
        nonlocal call_count
        call_count += 1
        return [
            {
                "name": "xdg-desktop-portal-gtk",
                "pid": 600259,
                "top_levels": [
                    {
                        "title": "Save a File",
                        "role": "dialog",
                        "modal": True,
                        "focused": True,
                        "atspi_root": 0,
                        "atspi_path": [0],
                    }
                ],
            }
        ]

    backend._available_atspi_apps = counting_apps
    session = DesktopSession(backend, tmp_path / "session")

    # Call _external_modals 5 times in sequence
    for _ in range(5):
        session._external_modals()

    # Must only have queried the backend ONCE
    assert call_count == 1

    session.close()


# ── Safety Invariant 6: Session act preserves error without manufactured cause ─


def test_session_type_preserves_error_and_appends_justified_focus_context(tmp_path):
    """Non-focus errors retain original message without manufactured modal causation; focus failures append route."""
    backend = FakeLinuxBackend()
    backend._available_apps = [
        {
            "name": "xdg-desktop-portal-gtk",
            "pid": 600259,
            "top_levels": [
                {
                    "title": "Save a File",
                    "role": "dialog",
                    "modal": True,
                    "focused": True,
                    "atspi_root": 0,
                    "atspi_path": [0],
                }
            ],
        }
    ]

    session = DesktopSession(backend, tmp_path / "session")
    session.scene = {
        "nodes": {
            "input_1": {
                "role": "edit",
                "name": "Buffer",
                "capabilities": ["enter_text"],
            }
        },
        "coordinate_window": {"geometry": {"x": 0, "y": 0, "width": 800, "height": 600}},
    }

    # Case A: Error is NOT a focus failure (e.g. syntax / network / target error)
    with patch.object(
        session,
        "_act_once",
        return_value={
            "status": "error",
            "outcome": "not_applied",
            "error": "backend RPC timeout during value write",
            "focus_verified": True,
        },
    ):
        result_non_focus = session.type(target="input_1", text="abc")

    # Original error MUST be preserved, NOT rewritten as focus_refused_external_modal!
    assert result_non_focus["error"] == "backend RPC timeout during value write"
    assert "focus_refused_external_modal" not in result_non_focus["error"]

    # Case B: Error IS a focus failure
    with patch.object(
        session,
        "_act_once",
        return_value={
            "status": "error",
            "outcome": "not_applied",
            "error": "enter_text could not verify focus for target",
            "focus_verified": False,
        },
    ):
        result_focus = session.type(target="input_1", text="abc")

    # Original error is preserved
    assert "could not verify focus" in result_focus["error"]
    # Actionable modal and route are appended
    assert result_focus["active_modal"]["title"] == "Save a File"
    assert result_focus["next"]["command"] == "attach"
    assert result_focus["next"]["arguments"]["pid"] == 600259
    assert result_focus["external_focus_context"]["owner_relationship"] == "unknown"
    # Case C: Focus failure when active modal is AMBIGUOUS
    backend._available_apps.append(
        {
            "name": "portal-dialog-2",
            "pid": 600999,
            "top_levels": [
                {
                    "title": "Conflicting Modal",
                    "role": "dialog",
                    "modal": True,
                    "focused": True,
                    "atspi_root": 0,
                    "atspi_path": [0],
                }
            ],
        }
    )
    with patch.object(
        session,
        "_act_once",
        return_value={
            "status": "error",
            "outcome": "not_applied",
            "error": "enter_text could not verify focus for target",
            "focus_verified": False,
        },
    ):
        result_ambiguous = session.type(target="input_1", text="abc")

    assert result_ambiguous["active_modal"]["status"] == "ambiguous"
    # Must NOT masquerade ambiguity dict as window in dialogs; must list real candidate windows
    assert len(result_ambiguous["dialogs"]) == 2
    assert all(isinstance(d, dict) and d.get("title") for d in result_ambiguous["dialogs"])
    # Must NOT pick an arbitrary route or emit next with arguments: None
    assert "next" not in result_ambiguous

    session.close()


def _modal_dispatch_session(tmp_path, apps):
    """A session whose scene holds one editable target and the given apps."""
    backend = FakeLinuxBackend()
    backend._available_apps = apps
    session = DesktopSession(backend, tmp_path / "session")
    session.scene = {
        "nodes": {
            "input_1": {
                "role": "edit",
                "name": "Buffer",
                "capabilities": ["enter_text"],
            }
        },
        "coordinate_window": {
            "geometry": {"x": 0, "y": 0, "width": 800, "height": 600}
        },
    }
    return session


def _dispatched_action(session):
    """Return the enter_text action the session handed to the backend."""
    seen = {}

    def capture(action, **kwargs):
        seen.update(action)
        # A non-focus error keeps its own message and skips the post-action
        # observation, so the assertion stays on what was dispatched.
        return {
            "status": "error",
            "outcome": "not_applied",
            "error": "backend RPC timeout during value write",
            "focus_verified": True,
        }

    with patch.object(session, "_act_once", side_effect=capture):
        session.type(target="input_1", text="abc")
    return seen


_PORTAL_MODAL = [
    {
        "name": "xdg-desktop-portal-gtk",
        "pid": 600259,
        "top_levels": [
            {
                "title": "Save a File",
                "role": "dialog",
                "modal": True,
                "focused": True,
                "atspi_root": 0,
                "atspi_path": [0],
            }
        ],
    }
]


def test_type_drops_coordinate_focus_while_a_foreign_modal_holds_the_grab(tmp_path):
    """The blind coordinate click is skipped, the semantic write is kept.

    Live evidence: a fresh observe had already reported the
    portal 'Save a File' modal, and type still took the xdotool coordinate
    fallback and answered mutation_outcome 'unknown' — uncertainty where
    certainty was available before input. The AT-SPI EditableText write needs
    no keyboard focus, so it must survive; only the click is dropped.
    """
    session = _modal_dispatch_session(tmp_path, _PORTAL_MODAL)

    assert _dispatched_action(session)["semantic_focus_only"] is True

    session.close()


def test_type_keeps_coordinate_focus_when_no_foreign_modal_is_focused(tmp_path):
    """An unfocused modal changes nothing: real_focus still means real focus."""
    unfocused = [
        {
            **_PORTAL_MODAL[0],
            "top_levels": [{**_PORTAL_MODAL[0]["top_levels"][0], "focused": False}],
        }
    ]
    session = _modal_dispatch_session(tmp_path, unfocused)

    assert _dispatched_action(session)["semantic_focus_only"] is False

    session.close()


# ── Invariant 7: Project window and blocker truth ────────────────────────


def test_project_window_and_blocker_projection_truth():
    """AT-SPI portal is projected truthfully without invented X11 ID; blocker classification is inconclusive."""
    raw_portal = {
        "title": "Save a File",
        "pid": 600259,
        "source": "atspi",
        "modal": True,
        "focused": True,
        "present": True,
        "attach": {
            "title": "Save a File",
            "pid": 600259,
            "atspi_root": 0,
            "atspi_path": [0],
        },
    }

    projected = project_window(raw_portal, platform="linux")
    assert projected is not None
    assert projected["identity"]["atspi"] == "atspi:600259:0:0:Save a File"
    assert _window_native_identity(projected) == "atspi:600259:0:0:Save a File"

    blocker = blocker_projection(
        platform="wslg",
        scope={
            "kind": "current_window",
            "platform": "wslg",
            "window_identity": "0x12345",
        },
        scene_status="current",
        modal_windows=[projected],
        dialogs=[],
        popups=[],
    )
    # Never relabel unowned external as blocking
    assert blocker["classification"] == "inconclusive"


def test_native_self_dialog_non_blocking_but_sibling_unknown():
    """Attached AT-SPI pid/root/path proves a scene dialog is the same attached
    surface (non-blocking to its own controls); nested non-modal containers of
    that dialog also resolve as non-blocking; a sibling registration/dialog
    without matching identity stays unknown/inconclusive. No blanket
    native-wayland exemption and no title-only trust."""
    win_identity = "atspi:600259:0:0:Save a File"

    self_dialog = {
        "node_id": "tree:save-a-file",
        "title": "Save a File",
        "modal": True,
        "owner_window": None,
        "window_id": None,
        "pid": 600259,
        "atspi_root_index": 0,
        "atspi_index_path": [0],
    }
    nested_container = {
        "node_id": "tree:file-chooser-widget",
        "title": "File Chooser Widget",
        "modal": False,
        "owner_window": None,
        "window_id": None,
        "pid": 600259,
        "atspi_root_index": 0,
        "atspi_index_path": [0, 1, 2],
    }
    sibling_dialog = {
        "node_id": "tree:other-app-dialog",
        "title": "Unrelated Dialog",
        "modal": True,
        "owner_window": None,
        "window_id": None,
        "pid": 600999,
        "atspi_root_index": 3,
        "atspi_index_path": [5],
    }

    portal_window = project_window(
        {
            "title": "Save a File",
            "pid": 600259,
            "source": "atspi",
            "modal": True,
            "focused": True,
            "present": True,
            "attach": {
                "title": "Save a File",
                "pid": 600259,
                "atspi_root": 0,
                "atspi_path": [0],
            },
        },
        platform="linux",
    )

    result = blocker_projection(
        platform="wslg",
        scope={
            "kind": "current_window",
            "platform": "wslg",
            "window_identity": win_identity,
        },
        scene_status="current",
        modal_windows=[portal_window],
        dialogs=[self_dialog, nested_container, sibling_dialog],
        popups=[],
    )

    dialog_evidence = [e for e in result.get("evidence", []) if e.get("source") == "accessibility_dialog"]
    assert len(dialog_evidence) == 3
    # Self dialog is the attached surface: non-blocking to its own controls
    # (sorted by canonical JSON, the sibling evidence sorts first because
    # "inconclusive" < "non_blocking" lexically)
    classifications = sorted(e["classification"] for e in dialog_evidence)
    assert classifications == ["inconclusive", "non_blocking", "non_blocking"]
    # Sibling dialog in different registration stays inconclusive (unknown,
    # NOT blocking); the evidence record's window_identity falls back to the
    # scope identity in add_evidence, but native_identity was None (unknown)


@pytest.mark.parametrize("paired_frame", [True, False], ids=["paired-frame", "window-alone"])
def test_a_paired_binding_s_frame_proves_its_own_nested_chooser_non_blocking(paired_frame):
    """Mousepad's Save dialog bound by its window and its frame: the
    chooser widget nested in it is listed as a dialog of its own, and with
    only the native window to compare it stayed an unproven blocker, so
    every find in the dialog answered blocker_inconclusive. The frame the
    paired binding pins proves the dialog and what it holds are the attached
    surface; a dialog of another registration stays inconclusive."""
    self_dialog = {
        "node_id": "tree:save-as", "title": "Save As", "modal": True,
        "owner_window": None, "window_id": None, "pid": 77,
        "atspi_root_index": 3, "atspi_index_path": [2],
    }
    nested_chooser = {
        "node_id": "tree:file-chooser-widget", "title": "File Chooser Widget", "modal": False,
        "owner_window": None, "window_id": None, "pid": 77,
        "atspi_root_index": 3, "atspi_index_path": [2, 0],
    }
    sibling = {
        "node_id": "tree:other", "title": "Unrelated Dialog", "modal": True,
        "owner_window": None, "window_id": None, "pid": 999,
        "atspi_root_index": 3, "atspi_index_path": [5],
    }
    scope: Dict[str, Any] = {"kind": "current_window", "platform": "wslg",
                             "window_identity": "6291470"}
    if paired_frame:
        scope["paired_frame"] = {"pid": 77, "atspi_root": 3, "atspi_path": [2]}

    result = blocker_projection(platform="wslg", scope=scope, scene_status="current",
                                modal_windows=[], dialogs=[self_dialog, nested_chooser, sibling],
                                popups=[])

    by_window = [e["classification"] for e in result["evidence"]]
    if paired_frame:
        assert sorted(by_window) == ["inconclusive", "non_blocking", "non_blocking"]
    else:
        assert by_window == ["inconclusive", "inconclusive", "inconclusive"]


@pytest.mark.parametrize("nested_modal", [False, True])
def test_captured_native_dialog_identity_reaches_blocker_projection(nested_modal):
    from src.scene import build_scene_graph, collect_dialogs

    controls = [
        {
            "name": "Save a File",
            "role": "dialog",
            "states": ["modal"],
            "__atspi_pid": 200,
            "__atspi_root_index": 0,
            "__atspi_index_path": [0],
        },
        {
            "name": "Chooser",
            "role": "dialog",
            "states": ["modal"] if nested_modal else [],
            "__parent_index": 0,
            "__atspi_pid": 200,
            "__atspi_root_index": 0,
            "__atspi_index_path": [0, 1],
        },
    ]
    dialogs = collect_dialogs(build_scene_graph(controls, []))
    result = blocker_projection(
        platform="wslg",
        scope={"window_identity": "atspi:200:0:0:Save a File"},
        scene_status="current",
        modal_windows=[],
        dialogs=dialogs,
        popups=[],
    )
    assert result["classification"] == ("inconclusive" if nested_modal else "non_blocking")
def test_owned_popup_read_scope_admits_only_popup_subtree():
    from src.scene import build_scene_graph

    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 4194309},
        {"name": "Save", "role": "button", "depth": 1},
        {"name": "Main Menu", "role": "toggle button", "depth": 1},
        {"name": "Main Menu", "role": "menu", "depth": 2},
        {"name": "", "role": "menu item", "depth": 3},
        {"name": "Zoom In", "role": "button", "depth": 3},
    ]
    scene = build_scene_graph(controls, [])
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})

    assert scope["owner_identity"] == "4194309"
    assert len(scope["popup_ids"]) == 1
    popup_id = scope["popup_ids"][0]
    assert popup_id in scope["node_ids"]
    assert len(scope["node_ids"]) == 3
    assert "tree:main" not in scope["node_ids"]
    assert "tree:save" not in scope["node_ids"]
    assert any(
        lim["code"] == "popup_content_unreadable" and lim["unreadable_count"] == 1 and lim["readable_count"] == 1
        for lim in scope["limitations"]
    )


def test_owned_popup_read_scope_distinguishes_unavailable_capture():
    from src.scene import build_scene_graph

    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 4194309},
        {"name": "Context", "role": "popup menu", "depth": 1},
    ]
    scene = build_scene_graph(controls, [])
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})

    assert scope["owner_identity"] == "4194309"
    assert len(scope["popup_ids"]) == 1
    assert len(scope["node_ids"]) == 1
    assert any(lim["code"] == "popup_capture_unavailable" for lim in scope["limitations"])
    assert not any(lim["code"] == "popup_content_unreadable" for lim in scope["limitations"])


def test_owned_popup_read_scope_rejects_foreign_root():
    from src.scene import build_scene_graph

    controls = [
        {"name": "Foreign", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 99999},
        {"name": "Menu", "role": "menu", "depth": 1},
    ]
    scene = build_scene_graph(controls, [])
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})

    assert scope["owner_identity"] is None
    assert scope["node_ids"] == set()
    assert any(lim["code"] == "popup_foreign_root" for lim in scope["limitations"])


def test_owned_popup_read_scope_accepts_a_host_window_inside_the_target_tree():
    """WinUI hosts a menu flyout in a `PopupHost` window with `hwnd == 0` and a
    pid of its own, whose parent in the same walked scene is the attached
    window. Comparing only the host's identity called that a foreign root, so
    `find` graded a name-resolved match `inconclusive` and `act` refused the
    handle it had just issued, with no recovery route, in 5/5 model-free
    runs. Containment in
    the target's own tree is the stronger evidence: a foreign application's
    popup is not a descendant of our window node.
    """
    from src.scene import build_scene_graph

    controls = [
        {"name": "Editor", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0,
         "window_id": 4194309},
        {"name": "PopupHost", "role": "window", "bbox": [10, 10, 300, 400], "depth": 1,
         "window_id": 777777},
        {"name": "Menu", "role": "menu", "depth": 2},
        {"name": "Save as", "role": "menu item", "depth": 3},
    ]
    scene = build_scene_graph(controls, [])
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})

    assert not any(lim["code"] == "popup_foreign_root" for lim in scope["limitations"])
    assert scope["owner_identity"] == "4194309"
    assert scope["node_ids"]


def test_owned_popup_read_scope_rejects_missing_identities():
    from src.scene import build_scene_graph

    controls = [
        {"name": "NoIdentity", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {"name": "Menu", "role": "menu", "depth": 1},
    ]
    scene = build_scene_graph(controls, [])
    scope_no_caller = owned_popup_read_scope(scene, {})
    assert scope_no_caller["owner_identity"] is None
    assert scope_no_caller["node_ids"] == set()
    assert any(lim["code"] == "scope_window_missing_identity" for lim in scope_no_caller["limitations"])

    scope_no_scene = owned_popup_read_scope(scene, {"window_id": 4194309})
    assert scope_no_scene["owner_identity"] is None
    assert scope_no_scene["node_ids"] == set()
    assert any(lim["code"] == "owner_missing_identity" for lim in scope_no_scene["limitations"])


def test_owned_popup_read_scope_rejects_scene_native_id_collision():
    scene = {
        "nodes": {
            "4194309": {"id": "4194309", "role": "window", "name": "Main", "children": ["tree:menu:1"]},
            "tree:menu:1": {"id": "tree:menu:1", "role": "menu", "parent_id": "4194309", "children": [], "popup": {"type": "menu", "owner_window": "4194309"}},
        },
        "roots": ["4194309"],
    }
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})
    assert scope["owner_identity"] is None
    assert scope["node_ids"] == set()
    assert any(lim["code"] == "owner_missing_identity" for lim in scope["limitations"])


def test_owned_popup_read_scope_rejects_detached_popup():
    from src.scene import build_scene_graph

    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 4194309},
        {"name": "Menu", "role": "menu", "depth": 1},
    ]
    scene = build_scene_graph(controls, [])
    for node in scene["nodes"].values():
        if node.get("popup"):
            node["popup"]["owner_window"] = "nonexistent:node"
            node["parent_id"] = None
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})
    assert scope["owner_identity"] is None
    assert scope["node_ids"] == set()
    assert any(lim["code"] == "popup_detached" for lim in scope["limitations"])


def test_owned_popup_read_scope_rejects_stale_scope_via_caller():
    from src.scene import build_scene_graph

    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 4194309},
        {"name": "Menu", "role": "menu", "depth": 1},
    ]
    scene = build_scene_graph(controls, [])
    scene["coordinate_window"] = {"window_id": 88888}
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})
    assert scope["owner_identity"] is None
    assert scope["node_ids"] == set()
    assert any(lim["code"] == "scope_window_stale" for lim in scope["limitations"])


def test_owned_popup_read_scope_any_unowned_popup_zeroes_node_ids():
    from src.scene import build_scene_graph

    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 4194309},
        {"name": "Menu1", "role": "menu", "depth": 1},
        {"name": "Menu2", "role": "menu", "depth": 1},
    ]
    scene = build_scene_graph(controls, [])
    menu2_id = None
    for nid, node in scene["nodes"].items():
        if node.get("popup") and node.get("name") == "Menu2":
            menu2_id = nid
            node["popup"]["owner_window"] = "detached:owner"
            node["parent_id"] = None
            break
    assert menu2_id is not None
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})
    assert len(scope["popup_ids"]) == 2
    assert scope["node_ids"] == set()
    assert scope["owner_identity"] is None
    assert any(lim["code"] == "popup_detached" for lim in scope["limitations"])


def test_blocker_projection_with_popup_scope_preserves_conservative_mutation():
    from src.scene import build_scene_graph, collect_popups

    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 4194309},
        {"name": "Main Menu", "role": "menu", "depth": 1},
        {"name": "", "role": "menu item", "depth": 2},
    ]
    scene = build_scene_graph(controls, [])
    popups = collect_popups(scene)
    result = blocker_projection(
        platform="wslg",
        scope={"window_identity": "4194309"},
        scene_status="current",
        modal_windows=[],
        dialogs=[],
        popups=popups,
        scene=scene,
        current_window={"window_id": 4194309},
    )
    assert result["classification"] == "ambiguous"
    popup_evidence = [e for e in result["evidence"] if e["source"] == "retained_scene_popup"]
    assert len(popup_evidence) == 1
    assert popup_evidence[0]["owner_identity"] == "4194309"
    assert any(lim["code"] == "popup_content_unreadable" for lim in result["limitations"])
def test_owned_popup_read_scope_rejects_numeric_atspi_cross_domain_match():
    from src.scene import build_scene_graph

    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 1063640},
        {"name": "Main Menu", "role": "menu", "depth": 1},
        {"name": "Item", "role": "menu item", "depth": 2},
    ]
    scene = build_scene_graph(controls, [])
    # Caller passes AT-SPI identity whose PID happens to equal the numeric window_id
    scope = owned_popup_read_scope(scene, {"window_identity": "atspi:1063640:0:0:Main"})
    # Domains never mix! Must reject
    assert scope["owner_identity"] is None
    assert scope["node_ids"] == set()
    assert any(lim["code"] == "popup_foreign_root" for lim in scope["limitations"])


def test_owned_popup_read_scope_rejects_missing_atspi_coords_fails_closed():
    from src.scene import build_scene_graph

    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 4194309},
        {"name": "Main Menu", "role": "menu", "depth": 1},
    ]
    scene = build_scene_graph(controls, [])
    # Incomplete AT-SPI attach (missing root and path coords) must fail closed, not default to 0/[0]
    scope = owned_popup_read_scope(scene, {"attach": {"pid": 4194309}})
    assert scope["owner_identity"] is None
    assert scope["node_ids"] == set()
    assert any(lim["code"] == "scope_window_missing_identity" for lim in scope["limitations"])


def test_owned_popup_read_scope_rejects_injected_foreign_child():
    scene = {
        "nodes": {
            "root": {
                "id": "root",
                "role": "window",
                "name": "Main",
                "window_id": 4194309,
                "children": ["popup"],
            },
            "popup": {
                "id": "popup",
                "role": "menu",
                "parent_id": "root",
                # Corrupt/adversarial children list includes a foreign node
                "children": ["item", "injected_foreign"],
                "popup": {"type": "menu", "owner_window": "root"},
            },
            "item": {
                "id": "item",
                "role": "menu item",
                "name": "Save",
                "parent_id": "popup",
                "children": [],
            },
            "injected_foreign": {
                "id": "injected_foreign",
                "role": "button",
                "name": "Malicious",
                # Parent link points to foreign surface!
                "parent_id": "foreign_window",
                "children": [],
            },
        },
        "roots": ["root"],
    }
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})
    assert scope["owner_identity"] == "4194309"
    # popup and valid item admitted
    assert "popup" in scope["node_ids"]
    assert "item" in scope["node_ids"]
    # Injected foreign child rejected!
    assert "injected_foreign" not in scope["node_ids"]


def test_owned_popup_read_scope_rejects_non_window_owner_role():
    # Owner node has role="panel", not window/dialog/frame
    scene = {
        "nodes": {
            "panel_root": {
                "id": "panel_root",
                "role": "panel",
                "name": "ContentPanel",
                "window_id": 4194309,
                "children": ["popup"],
            },
            "popup": {
                "id": "popup",
                "role": "menu",
                "parent_id": "panel_root",
                "children": [],
                "popup": {"type": "menu", "owner_window": "panel_root"},
            },
        },
        "roots": ["panel_root"],
    }
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})
    assert scope["owner_identity"] is None
    assert scope["node_ids"] == set()
    assert any(lim["code"] == "owner_invalid_role" for lim in scope["limitations"])


def test_owned_popup_read_scope_ignores_blank_layout_panels_in_unreadable_count():
    from src.scene import build_scene_graph

    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": 4194309},
        {"name": "Main Menu", "role": "menu", "depth": 1},
        # Layout containers naturally have blank labels
        {"name": "", "role": "panel", "depth": 2},
        {"name": "", "role": "filler", "depth": 2},
        {"name": "", "role": "scroll pane", "depth": 2},
        # Legitimate semantic menu item with accessible label
        {"name": "Open", "role": "menu item", "depth": 2},
    ]
    scene = build_scene_graph(controls, [])
    scope = owned_popup_read_scope(scene, {"window_id": 4194309})
    assert scope["owner_identity"] == "4194309"
    # Unlabeled layout containers do NOT trigger popup_content_unreadable!
    assert not any(lim["code"] == "popup_content_unreadable" for lim in scope["limitations"])
def test_owned_popup_read_scope_rejects_malformed_atspi_identity_strings():
    from src.scene import build_scene_graph

    malformed = "atspi:not-a-real"
    # Same malformed atspi identity on both the owner scene root and the
    # caller side: textual equality is not identity proof; parse failure
    # must fail closed and grant no read authority.
    controls = [
        {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0, "window_id": malformed},
        {"name": "Main Menu", "role": "menu", "depth": 1},
    ]
    scene = build_scene_graph(controls, [])
    scope = owned_popup_read_scope(scene, {"window_identity": malformed})
    assert scope["owner_identity"] is None
    assert scope["node_ids"] == set()
    assert scope["limitations"], "expected a refusal limitation without pinned code"


def test_an_action_that_leaves_another_process_modal_dialog_focused_offers_its_attach(tmp_path):
    """The Save As reply listed the portal's Save dialog with its attach
    object, and 16 of 90 DeepSeek save-copy runs still spent a call on
    windows, find or observe first. The reply now offers that attach as
    next; a reply with no such dialog offers none."""
    from tests.test_session import FakeBackend, _session

    class PortalOnSaveAs(FakeBackend):
        def __init__(self):
            super().__init__()
            self.portal_open = False

        def press_key(self, key=""):
            if key == "ctrl+shift+s":
                self.portal_open = True
            return super().press_key(key)

        def _available_atspi_apps(self):
            if not self.portal_open:
                return []
            return [{"pid": 9001, "name": "xdg-desktop-portal-gtk", "top_levels": [
                {"title": "Save a File", "role": "dialog", "modal": True, "focused": True,
                 "atspi_root": 0, "atspi_path": [0]}]}]

    backend = PortalOnSaveAs()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            quiet = session.process({"command": "act", "mode": "best_effort",
                                     "action": {"type": "press_key", "key": "ctrl+s"}})
            opened = session.process({"command": "act", "mode": "best_effort",
                                      "action": {"type": "press_key", "key": "ctrl+shift+s"}})
        assert quiet.get("next") is None
        nxt = opened["next"]
        assert nxt["command"] == "attach"
        assert {key: nxt["arguments"][key] for key in ("title", "pid", "atspi_root", "atspi_path")} == {
            "title": "Save a File", "pid": 9001, "atspi_root": 0, "atspi_path": [0]}
        assert "'Save a File' is the focused modal dialog" in nxt["reason"]
    finally:
        session.close()
