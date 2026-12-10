"""Tests for the persistent AI desktop session protocol."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import numpy as np
import pytest

from src.cli import build_parser
from src.scene import build_scene_graph
from src.script.schema import ScriptError
from src.script.executor import Executor
from src.session import DesktopSession
from src.platform.contracts import InputError
from src.platform.display_contracts import (
    DisplayMode,
    DisplayModel,
    DisplayOutput,
)
from src.platform.topology_guard import TopologyGuard
from src.session import _python_distribution_record
from src.session_observe import (
    ExportCompletion,
    SessionObserveMixin,
    _project_changed_targets,
    _project_removed_targets,
    _project_wait_expectations,
)
from src.sdk.navigation_contract import (
    DEEP_FIND_SCHEMA,
    NAVIGATION_BRIEF_SCHEMA,
    NAVIGATION_ROUTE_SCHEMA,
    canonical_json_bytes,
    validate_navigation_payload,
)


class FakeBackend:
    """Small stateful backend used to prove backend reuse across requests."""

    def __init__(self, *, geometry=None) -> None:
        self.geometry = geometry
        self._pid = None
        self.window_id = "0x123"
        self.find_calls = []
        self.click_calls = []
        self.key_calls = []
        self.focus_calls = []
        self.focused_control = None
        self.focus_unavailable = False
        self.drop_controls = False
        self.extra_windows = []
        self.close_calls = []
        self.scroll_calls = []
        self.scroll_mode = False
        self.scrolled = False
        self.virtual_child = False
        self.snapshots = 0
        self.drop_after = None
        self.fail_keys = 0
        self.stale_on_close = False
        self.dead_windows: set = set()
        self.with_input = False
        self.with_placeholder = False
        self.text_value = ""
        self.click_at_calls: list = []
        self.renaming_submit = False
        self.duplicate_input = False

    def launch(self, exe: str, wait: float = 3.0, arguments: Any = None) -> int:
        self._pid = 4242
        if not hasattr(self, "launch_calls"):
            self.launch_calls = []
        self.launch_calls.append({"exe": exe, "wait": wait, "arguments": arguments})
        if arguments is not None:
            self._launch_argv = [exe, *arguments]
        else:
            self._launch_argv = [exe]
        return self._pid

    def find_window(self, **selector) -> None:
        self.find_calls.append(selector)

    def get_window_info(self):
        if self.window_id in self.dead_windows:
            raise RuntimeError("window gone")
        return {
            "window_id": self.window_id,
            "title": "VulcansTrace",
            "focused": not self.dead_windows,
            **({"geometry": self.geometry} if self.geometry is not None else {}),
        }

    def screenshot_region(self, bbox=None):
        return np.zeros((400, 300, 3), dtype=np.uint8)

    def snapshot_tree(self):
        self.snapshots += 1
        if self.drop_after is not None and self.snapshots >= self.drop_after:
            self.drop_controls = True
        if self.drop_controls:
            return {"controls": []}
        if self.scroll_mode:
            child = {
                "name": "Deep Row",
                "role": "button",
                "actions": ["click"],
            }
            # Virtualized items carry no bbox until scrolled into view.
            if not (self.virtual_child and not self.scrolled):
                child["bbox"] = {
                    "left": 10,
                    "top": 30 if self.scrolled else 300,
                    "width": 100,
                    "height": 20,
                }
            return {
                "controls": [
                    {
                        "name": "ScrollViewer",
                        "role": "pane",
                        "raw_role": "scroll pane",
                        "bbox": {"left": 0, "top": 0, "width": 200, "height": 100},
                        "children": [child],
                    }
                ]
            }
        controls = [
            {
                "automation_id": "AgentToolsToggleButton",
                "name": "Agent Tools",
                "role": "button",
                "bbox": {
                    "left": 10,
                    "top": 10,
                    "width": 80,
                    "height": 24,
                },
            }
        ]
        if self.with_input:
            controls.append(
                {
                    "automation_id": "AgentQueryInput",
                    "name": "Ask the Security Agent",
                    "role": "textbox",
                    "bbox": {
                        "left": 10,
                        "top": 40,
                        "width": 200,
                        "height": 24,
                    },
                }
            )
        if getattr(self, "duplicate_input", False) and self.with_input:
            controls.append(
                {
                    "automation_id": "AgentQueryInputDuplicate",
                    "name": "Ask the Security Agent",
                    "role": "textbox",
                    "bbox": {
                        "left": 10,
                        "top": 70,
                        "width": 200,
                        "height": 24,
                    },
                }
            )
        if self.with_placeholder and self.with_input:
            controls.append(
                {
                    "name": "Ask about logs, findings, hosts, ports, or services...",
                    "role": "text",
                    "bbox": {"left": 12, "top": 44, "width": 180, "height": 16},
                }
            )
        if self.renaming_submit and self.with_input:
            # Simulates the composer's Chat↔Analyze intent flip: the button
            # is renamed in place once the input holds text.
            controls.append(
                {
                    "automation_id": "HeroPrimaryButton",
                    "name": "Analyze" if self.text_value else "Chat",
                    "role": "button",
                    "bbox": {
                        "left": 220,
                        "top": 40,
                        "width": 80,
                        "height": 24,
                    },
                }
            )
        return {"controls": controls}

    def scroll(self, direction="down", amount=3, coords=None, **kwargs):
        self.scroll_calls.append(
            {"direction": direction, "amount": amount, "coords": coords}
        )
        self.scrolled = True
        return "fake_scroll"

    def click(self, **selector):
        self.click_calls.append(selector)
        return "fake_click"

    def press_key(self, key: str = ""):
        if self.fail_keys > 0:
            self.fail_keys -= 1
            raise InputError("backend flake", outcome="not_applied")
        self.key_calls.append(key)
        if key == "Escape":
            self._drop_current_extra_window()
        return "fake_key"

    def close_window(self):
        self.close_calls.append(self.window_id)
        dead_id = self.window_id
        self._drop_current_extra_window()
        if self.stale_on_close:
            # Real backends keep pointing at the destroyed window; the
            # session must re-anchor explicitly.
            self.window_id = dead_id
            self.dead_windows.add(dead_id)

    def _drop_current_extra_window(self):
        self.extra_windows = [
            window
            for window in self.extra_windows
            if str(window.get("window_id")) != self.window_id
        ]
        self.window_id = "0x123"

    def focus(self, **selector):
        self.focus_calls.append(selector)
        if getattr(self, "focus_unavailable", False) or getattr(self, "focused_control", None) is False:
            self.focused_control = False
            return "atspi_focus_unavailable"
        self.focused_control = True
        return "fake_focus"

    def get_control_state(self, **selector):
        focused = bool(self.focused_control is True)
        return {"focused": focused, "value": self.text_value}

    def click_at(self, x, y, *, move_delay=0.0):
        self.click_at_calls.append((x, y))
        return "fake_click_at"

    def set_text(self, text="", **selector):
        self.text_value = text
        return "fake_set_text"

    def type_text(self, text=""):
        self.text_value += text
        return "fake_type_text"

    def list_windows(self):
        # Built directly (not via get_window_info): after a close_window in
        # stale mode the backend handle is dead and get_window_info raises,
        # while the window inventory still lists the live main window.
        main = {
            "window_id": "0x123",
            "title": "VulcansTrace",
            "focused": not self.dead_windows,
            **({"geometry": self.geometry} if self.geometry is not None else {}),
        }
        return [main] + self.extra_windows

    def switch_window(self, window_id=None, **selector):
        self.window_id = str(window_id)
        return "fake_window"


class ColdStartBackend(FakeBackend):
    """Backend that starts unattached and exposes a desktop inventory."""

    def __init__(self) -> None:
        super().__init__()
        self.attached = False
        self.window_id = None
        self.switch_calls = []

    def get_window_info(self):
        if not self.attached:
            return {
                "window_id": None,
                "focused": False,
                "identity": {"authoritative": "window_id"},
            }
        return {
            "window_id": "9001",
            "title": "VulcansTrace",
            "focused": True,
            "identity": {
                "window_id": "9001",
                "agent_pid": 37,
                "window_pid": 8037,
                "atspi_pid": 12037,
                "authoritative": "window_id",
            },
        }

    def list_desktop_windows(self):
        return [
            {
                "window_id": 9001,
                "title": "VulcansTrace",
                "focused": True,
                "pid": 8037,
                "pid_source": "x11",
                "attach": {"window_id": 9001},
            }
        ]

    def list_windows(self):
        return [self.get_window_info()] if self.attached else []

    def switch_window(self, window_id=None, active=False, **selector):
        self.switch_calls.append(
            {"window_id": window_id, "active": active, **selector}
        )
        if active and window_id is None:
            window_id = 9001
        if str(window_id) != "9001":
            raise RuntimeError("window not found")
        self.window_id = "9001"
        self.attached = True
        return "fake_window"


class _FakeEventWatcher:
    def __init__(self, generation: int) -> None:
        self.active = True
        self.error = None
        self.generation = generation
        self.state = "active"

    def stop(self) -> None:
        self.active = False
        self.state = "stopped"

    def health(self):
        return {
            "backend": "fake",
            "state": self.state,
            "active": self.active,
            "generation": self.generation,
            "bound_pid": 42,
            "bound_hwnd": "0x123",
            "registered_families": ["property"],
            "queue": {"capacity": 8, "high_water": 0, "dropped": 0},
            "delivered": 0,
            "late_callbacks_ignored": 0,
            "last_error": self.error,
        }


class EventBackend(FakeBackend):
    """Fake backend with a controllable protocol-v8 native event source."""

    def __init__(self) -> None:
        super().__init__()
        self.event_callback = None
        self.event_callbacks = []
        self.event_watcher = None
        self.event_generation = 0

    def start_event_stream(self, callback):
        self.event_generation += 1
        self.event_callback = callback
        self.event_callbacks.append(callback)
        self.event_watcher = _FakeEventWatcher(self.event_generation)
        return self.event_watcher

    def emit(self, event):
        assert self.event_callback is not None
        return self.event_callback(event)

    def click(self, **selector):
        result = super().click(**selector)
        self.emit(
            {
                "type": "object:state-changed:focused",
                "source": "fake",
                "target": {"automation_id": "AgentToolsToggleButton"},
                "payload": {"value": True},
            }
        )
        return result


class NavigationBackend(FakeBackend):
    """Backend with two stable navigation states."""

    def __init__(self) -> None:
        super().__init__()
        self.selected = "Agent"

    def snapshot_tree(self):
        self.snapshots += 1
        controls = []
        for index, name in enumerate(("Agent", "Findings")):
            states = ["enabled", "visible"]
            if name == self.selected:
                states.append("selected")
            controls.append(
                {
                    "automation_id": f"{name}Nav",
                    "name": name,
                    "role": "list item",
                    "bbox": {
                        "left": 10,
                        "top": 10 + index * 30,
                        "width": 100,
                        "height": 24,
                    },
                    "states": states,
                    "actions": ["click"],
                    "__atspi_root_index": 0,
                    "__atspi_index_path": [index],
                }
            )
        return {"controls": controls}

    def click(self, **selector):
        self.click_calls.append(selector)
        name = selector.get("name")
        automation_id = selector.get("automation_id")
        if automation_id in {"AgentNav", "FindingsNav"}:
            name = automation_id.removesuffix("Nav")
        if name in {"Agent", "Findings"}:
            self.selected = name
        return "fake_click"


class GroupedNavigationBackend(FakeBackend):
    """Canonical primary navigation plus the active hub's tab destinations."""

    GROUPS = {
        "Agent": (),
        "Investigations": ("Findings",),
    }

    def __init__(self) -> None:
        super().__init__()
        self.active_group = "Agent"
        self.selected = "Agent"

    def snapshot_tree(self):
        self.snapshots += 1
        controls = []
        names = list(self.GROUPS)
        roles = ["list item"] * len(names)
        names.extend(self.GROUPS[self.active_group])
        roles.extend(["tab item"] * len(self.GROUPS[self.active_group]))
        for index, (name, role) in enumerate(zip(names, roles)):
            states = ["enabled", "visible"]
            if name == self.selected:
                states.append("selected")
            controls.append(
                {
                    "automation_id": name.replace(" ", "") + "Nav",
                    "name": name,
                    "role": role,
                    "bbox": {
                        "left": 10,
                        "top": 10 + index * 20,
                        "width": 140,
                        "height": 18,
                    },
                    "states": states,
                    "actions": ["click"],
                }
            )
        return {"controls": controls}

    def click(self, **selector):
        self.click_calls.append(selector)
        automation_id = str(selector.get("automation_id") or "")
        name = selector.get("name")
        if automation_id.endswith("Nav"):
            squashed = automation_id[:-3]
            name = next(
                (
                    candidate
                    for candidate in (
                        list(self.GROUPS)
                        + [
                            child
                            for children in self.GROUPS.values()
                            for child in children
                        ]
                    )
                    if candidate.replace(" ", "") == squashed
                ),
                name,
            )
        if name in self.GROUPS:
            self.active_group = name
            self.selected = name
        elif name in self.GROUPS[self.active_group]:
            self.selected = name
        return "fake_click"


class FullNavigationBackend(GroupedNavigationBackend):
    """Every canonical grouped-navigation destination."""

    GROUPS = {
        "Agent": (),
        "Investigations": ("Findings", "Timeline", "Incident Story"),
        "Policy & Intelligence": (
            "Rules",
            "Threat Intel",
            "Suppressions",
            "Coverage",
            "Compliance",
            "Risk",
        ),
        "Operations": ("Schedules", "Notifications", "Live Stream"),
        "System": ("Logs", "Doctor", "Analyst Action Log"),
    }


def _session(tmp_path: Path, backend: FakeBackend | None = None) -> DesktopSession:
    return DesktopSession(
        backend or FakeBackend(),
        tmp_path / "session",
        settle=0,
        annotate=False,
    )


class _RecordPath(str):
    def __new__(cls, value: str, digest: str):
        item = str.__new__(cls, value)
        item.hash = SimpleNamespace(mode="sha256", value=digest)
        return item


def test_python_distribution_provenance_verifies_record_digests(tmp_path) -> None:
    root = tmp_path / "site-packages"
    name = "src/mcp_agent_results.py"
    module = root / name
    module.parent.mkdir(parents=True)
    module.write_bytes(b"installed agent projection")
    digest = hashlib.sha256(module.read_bytes()).digest()
    record_digest = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    item = _RecordPath(name, record_digest)
    distribution = SimpleNamespace(
        files=[item],
        locate_file=lambda record: root / str(record),
        metadata={"Name": "vulcanstrace-computer-use"},
        version="0.1.0",
    )

    verified = _python_distribution_record(
        {name: module},
        {name: digest.hex()},
        distribution_loader=lambda _name: distribution,
    )
    missing = _python_distribution_record(
        {name: module},
        {name: digest.hex()},
        distribution_loader=lambda _name: SimpleNamespace(
            files=[],
            locate_file=distribution.locate_file,
            metadata=distribution.metadata,
            version=distribution.version,
        ),
    )
    wrong_path = _python_distribution_record(
        {name: module},
        {name: digest.hex()},
        distribution_loader=lambda _name: SimpleNamespace(
            files=[item],
            locate_file=lambda record: tmp_path / "other-site-packages" / str(record),
            metadata=distribution.metadata,
            version=distribution.version,
        ),
    )
    mismatched = _python_distribution_record(
        {name: module},
        {name: "0" * 64},
        distribution_loader=lambda _name: distribution,
    )
    malformed_item = _RecordPath(name, "x")
    malformed = _python_distribution_record(
        {name: module},
        {name: digest.hex()},
        distribution_loader=lambda _name: SimpleNamespace(
            files=[malformed_item],
            locate_file=distribution.locate_file,
            metadata=distribution.metadata,
            version=distribution.version,
        ),
    )

    assert verified == {
        "installed": True,
        "verified": True,
        "package": "vulcanstrace-computer-use",
        "version": "0.1.0",
        "verification": "python_distribution_record",
        "errors": [],
    }
    assert missing["verified"] is False
    assert missing["errors"] == [
        "distribution RECORD lacks src/mcp_agent_results.py"
    ]
    assert wrong_path["verified"] is False
    assert wrong_path["errors"] == [
        "distribution path mismatch for src/mcp_agent_results.py"
    ]
    assert mismatched["verified"] is False
    assert mismatched["errors"] == [
        "distribution RECORD digest mismatch for src/mcp_agent_results.py"
    ]
    assert malformed["verified"] is False
    assert malformed["errors"] == [
        "distribution RECORD has malformed SHA-256 for src/mcp_agent_results.py"
    ]


def test_installed_python_provenance_covers_candidate_b_serving_modules(
    tmp_path,
    monkeypatch,
) -> None:
    import src.session as session_module

    root = tmp_path / "site-packages"
    required = (
        "src/session.py",
        "src/backends/win/activation.py",
        "src/sdk/navigation_brief.py",
        "src/sdk/navigation_target.py",
        "src/sdk/deep_find.py",
        "src/sdk/navigation_route.py",
        "src/mcp_target_refs.py",
        "src/__main__.py",
        "src/cli.py",
        "src/mcp_agent_results.py",
        "src/mcp_server.py",
        "src/mcp_surface.py",
    )
    items = []
    for name in required:
        module = root / name
        module.parent.mkdir(parents=True, exist_ok=True)
        module.write_bytes(f"installed {name}".encode())
        digest = hashlib.sha256(module.read_bytes()).digest()
        record_digest = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        items.append(_RecordPath(name, record_digest))
    distribution = SimpleNamespace(
        files=items,
        locate_file=lambda record: root / str(record),
        metadata={"Name": "vulcanstrace-computer-use"},
        version="0.1.0",
    )
    monkeypatch.setattr(session_module, "__file__", str(root / "src" / "session.py"))
    distribution_record = session_module._python_distribution_record

    def verify_distribution(module_paths, module_sha256):
        return distribution_record(
            module_paths,
            module_sha256,
            distribution_loader=lambda _name: distribution,
        )

    monkeypatch.setattr(
        session_module,
        "_python_distribution_record",
        verify_distribution,
    )
    session = _session(tmp_path)
    try:
        verified = session.runtime_provenance()
        distribution.files = [
            item for item in items if str(item) != "src/mcp_agent_results.py"
        ]
        missing = session.runtime_provenance()
    finally:
        session.close()

    assert verified["installed"] is True
    assert verified["errors"] == []
    assert verified["verified"] is True
    assert verified["verification"] == "python_distribution_record"
    assert missing["verified"] is False
    assert missing["errors"] == [
        "distribution RECORD lacks src/mcp_agent_results.py"
    ]


def test_source_checkout_provenance_remains_noninstalled(tmp_path) -> None:
    session = _session(tmp_path)
    try:
        provenance = session.runtime_provenance()
    finally:
        session.close()

    assert provenance["installed"] is False
    assert provenance["verified"] is False


def test_session_reuses_backend_and_auto_resolves_latest_target(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        first = session.observe(label="initial")
        result = session.act(
            {"type": "click_target", "target": "tree:agenttoolstogglebutton"}
        )

    assert first["candidate_count"] == 1
    assert first["scene_summary"]["nodes"] == 1
    assert first["state_delta"]["initial"] is True
    assert Path(first["scene"]).exists()
    assert Path(first["state_delta_file"]).exists()
    assert result["status"] == "ok"
    assert result["action"]["targets_file"].endswith("0000_initial/candidates.json")
    assert backend.click_calls == [
        {
            "automation_id": "AgentToolsToggleButton",
            "role": "button",
            "bbox": {
                "left": 10, "top": 10, "width": 80, "height": 24,
                "right": 90, "bottom": 34,
            },
        }
    ]
    assert result["observation"]["sequence"] == 1
    assert result["observation"]["state_delta"]["initial"] is False
    assert result["observation"]["state_delta"]["summary"] == {
        "added": 0,
        "removed": 0,
        "changed": 0,
        "total": 1,
    }
    assert session.executor._backend is backend
    session.close()


def test_session_auto_resolves_targets_for_semantic_actions(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        first = session.observe(label="initial")
        result = session.act(
            {"type": "focus", "target": "tree:agenttoolstogglebutton"}
        )

    assert result["status"] == "ok"
    assert result["action"]["targets_file"] == first["candidates"]
    assert backend.focus_calls == [
        {
            "automation_id": "AgentToolsToggleButton",
            "role": "button",
            "bbox": {
                "left": 10, "top": 10, "width": 80, "height": 24,
                "right": 90, "bottom": 34,
            },
        }
    ]
    assert result["trace_entry"]["detail"]["verified"] is True
    assert Path(first["output"], "windows.json").exists()
    session.close()


@pytest.mark.parametrize("action_type", ["select_row", "select_cell"])
def test_selection_addresses_current_list_outside_click_candidates(tmp_path, action_type):
    class ListBackend(FakeBackend):
        selected = False

        def snapshot_tree(self):
            return {"controls": [
                {"name": "", "role": "list", "depth": 0, "bbox": {},
                 "__atspi_root_index": 0, "__atspi_index_path": [0]},
                {"name": "Folder", "role": "list item", "depth": 1, "bbox": {},
                 "selected": self.selected},
            ]}

        def select_row(self, **selector):
            if selector.get("atspi_index_path") != [0]:
                raise RuntimeError("Wrong native container")
            self.selected = True
            return {"selected": True, "row_index": 0, "row_text": "Folder"}

        def select_cell(self, **selector):
            return self.select_row(**selector)

    backend = ListBackend()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            result = session.act({
                "type": action_type, "query": {"role": "list"},
                "row_text": "Folder", "column_index": 0,
            })
        assert result["status"] == "ok"
        assert result["selected"] is True
        row = next(n for n in session.scene["nodes"].values() if n.get("name") == "Folder")
        assert row["state"]["selected"] is True
    finally:
        session.close()


def test_session_attach_can_switch_windows_without_replacing_backend(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    first = session.attach(pid=123, title_re="VulcansTrace")
    backend.window_id = "0x456"
    second = session.process({"command": "attach", "title": "Log Diff", "observe": False, "mode": "best_effort"})

    assert first["window"]["window_id"] == "0x123"
    assert second["window"]["window_id"] == "0x456"
    assert backend.find_calls == [
        {"title_re": "VulcansTrace"},
        {"title": "Log Diff"},
    ]
    assert len(session.status()["known_windows"]) == 2
    session.close()


@pytest.mark.parametrize("action_type", ["click", "double_click"])
def test_query_resolved_row_outside_click_candidates_reaches_the_backend(tmp_path, action_type):
    """A query the session resolves to a current scene node must never be
    refused as an address the tool does not know. A bbox-less table row is
    not promoted to a click candidate, so click/double_click with a query
    that resolved to it went to candidates.json and came back "not in the
    retained target map" while `resolution.matched` named that very id.
    The backend decides what the row can
    do; the session's job is to deliver the address it resolved."""
    seen = []

    class GridBackend(FakeBackend):
        def snapshot_tree(self):
            return {"controls": [
                {"name": "", "role": "data grid", "depth": 0, "bbox": {},
                 "__atspi_root_index": 0, "__atspi_index_path": [0]},
                {"name": "Folder row", "role": "table row", "depth": 1, "bbox": {},
                 "__atspi_root_index": 0, "__atspi_index_path": [0, 3]},
            ]}

        def click(self, **selector):
            seen.append(("click", selector))
            return "atspi_selection"

        def control_coords(self, **selector):
            seen.append(("control_coords", selector))
            return {"x": 5, "y": 5}

        def click_at(self, x, y, **kwargs):
            seen.append(("click_at", (x, y)))
            return "xdotool"

        def double_click(self, **selector):
            seen.append(("double_click", selector))
            return "xdotool"

    backend = GridBackend()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            row_id = next(
                nid for nid, n in session.scene["nodes"].items() if n.get("name") == "Folder row"
            )
            assert row_id not in session._previous_targets
            result = session.act({"type": action_type, "query": {"name": "Folder row", "role": "table row"}})
        assert "retained target map" not in str(result.get("error") or "")
        assert result["status"] == "ok", result
        assert seen and seen[0][1].get("name") == "Folder row"
    finally:
        session.close()



def test_unattached_session_bootstraps_by_native_window_id(tmp_path):
    backend = ColdStartBackend()
    session = _session(tmp_path, backend)

    unattached = session.attach()
    inventory = session.process({"command": "windows"})
    attached = session.process(
        {
            "command": "attach",
            "window_id": 9001,
            "observe": False,
            "mode": "best_effort",
        }
    )

    assert unattached["status"] == "unattached"
    assert unattached["next"]["command"] == "windows"
    assert inventory["scope"] == "desktop"
    assert inventory["windows"][0]["attach"] == {"window_id": 9001}
    assert attached["attached"] is True
    assert attached["identity"]["window_pid"] == 8037
    assert backend.find_calls == []
    assert backend.switch_calls == [
        {"window_id": 9001, "active": False}
    ]
    session.close()


def test_unattached_bootstrap_defers_accessibility_start(tmp_path):
    backend = ColdStartBackend()
    session = _session(tmp_path, backend)
    starts = []
    session._start_a11y_worker = lambda: starts.append("start")

    session.attach()
    assert starts == []
    status = session.status()
    assert status["known_windows"] == []
    assert status["event_stream"]["error"] is None

    session.attach(window_id=9001)
    assert starts == ["start"]
    session.close()


def test_launch_pid_is_not_mislabeled_as_agent_pid(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    result = session.attach(exe="/fake/app", launch_wait=0)

    assert result["launched_pid"] == 4242
    assert result["pid"] == 4242
    assert backend._agent_pid is None
    session.close()


def test_session_attach_launch_is_containment_gated(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    blocked = session.attach(exe="bash -lc 'sudo systemctl stop sshd'", launch_wait=0)
    assert blocked["status"] == "risk_policy_blocked"
    assert backend._pid is None

    action = {
        "type": "launch",
        "exe": "bash -lc 'sudo systemctl stop sshd'",
        "wait": 0.0,
    }
    token = session._risk_classifier.issue_approval(action)
    allowed = session.attach(
        exe=action["exe"], launch_wait=0, approval_token=token,
    )
    assert allowed["status"] == "ok"
    assert allowed["launched_pid"] == 4242
    session.close()


def test_session_attach_launch_with_structured_arguments(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    result = session.attach(
        exe="/fake/app",
        arguments=["--project", "/home/app.csproj", "-v"],
        launch_wait=0,
    )

    assert result["status"] == "ok"
    assert result["launched_pid"] == 4242
    assert result["launch_argv"] == ["/fake/app", "--project", "/home/app.csproj", "-v"]
    assert backend.launch_calls[-1]["arguments"] == ["--project", "/home/app.csproj", "-v"]
    session.close()


def test_session_attach_launch_structured_arguments_containment_gated(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    # An argument containing a high-risk token is containment-gated.
    blocked = session.attach(
        exe="/bin/wrapper",
        arguments=["sudo", "systemctl", "stop", "sshd"],
        launch_wait=0,
    )
    assert blocked["status"] == "risk_policy_blocked"
    assert backend._pid is None
    # Approval token must match the exact action (including exact argv).
    action = {
        "type": "launch",
        "exe": "/bin/wrapper",
        "args": ["sudo", "systemctl", "stop", "sshd"],
        "wait": 0.0,
    }
    token_probe = session._risk_classifier.issue_approval(action)

    # Different arguments -> approval token is rejected (fingerprint mismatch)
    # and the token is consumed.
    mismatched = session.attach(
        exe="/bin/wrapper",
        arguments=["sudo", "systemctl", "restart", "sshd"],
        launch_wait=0,
        approval_token=token_probe,
    )
    assert mismatched["status"] == "risk_policy_blocked"

    # Exact arguments with a valid token -> approved and executed.
    token_valid = session._risk_classifier.issue_approval(action)
    allowed = session.attach(
        exe=action["exe"],
        arguments=action["args"],
        launch_wait=0,
        approval_token=token_valid,
    )
    assert allowed["launched_pid"] == 4242
    assert allowed["launch_argv"] == ["/bin/wrapper", "sudo", "systemctl", "stop", "sshd"]
    session.close()


def test_session_attach_rejects_non_list_arguments(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with pytest.raises(ValueError, match="array of strings"):
        session.attach(exe="/fake/app", arguments="--bad")
    session.close()


def test_session_process_attach_binds_structured_arguments_to_journal(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    resp = session.process({
        "command": "attach",
        "exe": "/fake/app",
        "arguments": ["--foo", "bar"],
        "observe": False,
        "mode": "best_effort",
    })

    assert resp["attached"] is True
    assert resp["launched_pid"] == 4242
    assert resp["launch_argv"] == ["/fake/app", "--foo", "bar"]
    assert backend.launch_calls[-1]["arguments"] == ["--foo", "bar"]

    # Verify runjournal recorded the request with exact arguments
    lines = (session.output / "runjournal.jsonl").read_text(encoding="utf-8").strip().splitlines()
    import json
    records = [json.loads(line) for line in lines]
    req_records = [r for r in records if r.get("type") == "request_received" and r.get("command") == "attach"]
    assert req_records, "expected request_received record for attach"
    assert req_records[-1]["args"]["arguments"] == ["--foo", "bar"]
    session.close()


def test_managed_launch_uses_own_windows_inventory_before_attach(tmp_path):
    class ManagedLaunchBackend(ColdStartBackend):
        def __init__(self) -> None:
            super().__init__()
            self._window = None
            self.launch_receipt = None
            self.close_receipts = []

        def launch_owned(self, exe, *, arguments, wait):
            self.launch_receipt = {
                "schema": "vtcu.windows_owned_launch/1",
                "launch_id": "win-launch:test",
                "root_pid": 7100,
                "executable": exe,
                "arguments": list(arguments),
                "creation": {
                    "startup_show_mode": "SW_SHOWNOACTIVATE",
                    "assigned_to_job_before_resume": True,
                },
                "job": {
                    "kill_on_job_close": True,
                    "process_ids": [7100, 7200],
                },
            }
            return dict(self.launch_receipt)

        def owned_launch_status(self):
            return dict(self.launch_receipt) if self.launch_receipt else None

        def list_desktop_windows(self):
            return [
                {
                    "window_id": 9001,
                    "title": "PDFgear - document.pdf",
                    "focused": False,
                    "pid": 7200,
                    "pid_source": "uia",
                    "attach": {"window_id": 9001},
                    "launch": {
                        "launch_id": "win-launch:test",
                        "root_pid": 7100,
                        "owned": True,
                    },
                }
            ]

        def close_owned_launch(self, *, timeout, force):
            receipt = {
                "status": "closed",
                "process_ids_before": [7100, 7200],
                "remaining_process_ids": [],
                "forced": force,
                "timeout": timeout,
            }
            self.close_receipts.append(receipt)
            self.launch_receipt = None
            return receipt

    backend = ManagedLaunchBackend()
    session = _session(tmp_path, backend)

    launched = session.process(
        {
            "command": "launch",
            "exe": "C:/Program Files/PDFgear/pdfeditor.exe",
            "arguments": ["C:/run/document.pdf"],
            "mode": "best_effort",
        }
    )
    inventory = session.process({"command": "windows", "desktop": True})
    closed = session.process({"command": "close_launch", "timeout": 2.0, "mode": "best_effort"})

    assert launched["status"] == "launched"
    assert launched["attached"] is False
    assert launched["launch"]["creation"]["startup_show_mode"] == (
        "SW_SHOWNOACTIVATE"
    )
    assert launched["next"]["command"] == "windows"
    assert inventory["launch"]["job"]["process_ids"] == [7100, 7200]
    assert inventory["windows"][0]["launch"]["owned"] is True
    assert backend.switch_calls == []
    assert closed["remaining_process_ids"] == []
    assert closed["forced"] is False
    session.close()


def test_managed_launch_containment_inspects_shell_free_arguments(tmp_path):
    backend = ColdStartBackend()
    backend._window = None
    backend.launch_owned = lambda *_args, **_kwargs: {
        "root_pid": 7100,
        "job": {"process_ids": [7100]},
    }
    session = _session(tmp_path, backend)

    blocked = session.launch(
        exe="cmd.exe",
        arguments=["/c", "sudo", "systemctl", "stop", "sshd"],
    )

    assert blocked["status"] == "risk_policy_blocked"
    assert blocked["launched"] is False
    session.close()


def test_session_can_attach_to_active_native_window(tmp_path):
    backend = ColdStartBackend()
    session = _session(tmp_path, backend)

    attached = session.process(
        {"command": "attach", "active": True, "observe": False, "mode": "best_effort"}
    )

    assert attached["attached"] is True
    assert attached["window"]["window_id"] == "9001"
    assert backend.switch_calls == [{"window_id": None, "active": True}]
    session.close()


@pytest.mark.parametrize(
    "named",
    [
        {"window_id": "4242"},
        {"pid": 8037},
        {"atspi_root": 1, "atspi_path": [0]},
        {"automation_id": "main"},
    ],
    ids=["window_id", "pid", "atspi_root_path", "automation_id"],
)
def test_active_with_a_named_window_is_refused_before_any_binding(tmp_path, named):
    """`active` selects the active window; a named window is another selector.

    Both backends resolve `active` into the window-id slot, so the pair used to
    bind whichever window was active and drop the one named. One authority:
    refused before any switch, launch or disposal, and the binding is kept."""
    backend = ColdStartBackend()
    session = _session(tmp_path, backend)
    session.process({"command": "attach", "active": True, "observe": False, "mode": "best_effort"})
    backend.switch_calls.clear()
    session._popup_selection = {"authority": "single-use-token"}

    refused = session.process({"command": "attach", "active": True, "observe": False, "mode": "best_effort", **named})

    assert refused["attached"] is False
    assert refused["outcome"] == "not_applied"
    assert refused["error"] == "invalid_request"
    assert refused["refusal"]["path"] == "request.active"
    assert refused["refusal"]["conflicting_fields"] == sorted(named)
    assert refused.get("dispatched", False) is False
    assert backend.switch_calls == []
    assert getattr(backend, "launch_calls", []) == []
    assert session._popup_selection is not None
    assert session._current_window()["window_id"] == "9001"
    session.close()


def test_active_keeps_its_title_constraint_and_window_id_alone_still_binds(tmp_path):
    backend = ColdStartBackend()
    session = _session(tmp_path, backend)

    constrained = session.process(
        {"command": "attach", "active": True, "title": "VulcansTrace", "observe": False, "mode": "best_effort"}
    )
    assert constrained["attached"] is True
    # The constraint travels with the switch, so a backend can decide it before it activates.
    assert backend.switch_calls[-1] == {"window_id": None, "active": True, "expected_title": "VulcansTrace"}

    by_id = session.process({"command": "attach", "window_id": "9001", "observe": False, "mode": "best_effort"})
    assert by_id["attached"] is True
    assert backend.switch_calls[-1]["window_id"] == "9001"
    assert backend.switch_calls[-1]["active"] is False
    session.close()


def test_exe_conflicts_are_still_reported_under_their_own_path(tmp_path):
    session = _session(tmp_path, ColdStartBackend())
    refused = session.process({"command": "attach", "exe": "x", "pid": 99, "observe": False, "mode": "best_effort"})
    assert refused["refusal"]["path"] == "request.exe"
    assert refused["refusal"]["conflicting_fields"] == ["pid"]
    session.close()


def test_failed_pid_attach_returns_native_recovery_candidates(tmp_path):
    backend = ColdStartBackend()
    session = _session(tmp_path, backend)

    def fail_find(**_selector):
        raise RuntimeError("PID 37 has no window in this namespace")

    backend.find_window = fail_find
    result = session.process(
        {"command": "attach", "pid": 37, "observe": False, "mode": "best_effort"}
    )

    assert result["status"] == "error"
    assert result["error"] == "window_not_found"
    assert result["request"]["pid"] == 37
    assert result["candidates"][0]["attach"] == {"window_id": 9001}
    assert result["next"]["choose"] == "candidates[].attach"
    session.close()


def test_ambiguous_title_attach_returns_only_ambiguous_native_windows(tmp_path):
    backend = ColdStartBackend()
    backend.list_desktop_windows = lambda: [
        {
            "window_id": 9001,
            "title": "VulcansTrace",
            "focused": False,
        },
        {
            "window_id": 9002,
            "title": "VulcansTrace",
            "focused": True,
        },
        {"window_id": 7000, "title": "Terminal", "focused": False},
    ]
    session = _session(tmp_path, backend)

    def fail_ambiguously(**_selector):
        backend._ambiguous_title_matches = [
            {"window_id": 9001, "pid": 8037},
            {"window_id": 9002, "pid": 8038},
        ]
        raise RuntimeError("ambiguous title across PID namespaces")

    backend.find_window = fail_ambiguously
    result = session.process(
        {
            "command": "attach",
            "title": "VulcansTrace",
            "observe": False,
            "mode": "best_effort",
        }
    )

    assert result["status"] == "error"
    assert result["error"] == "ambiguous_window"
    assert [item["window_id"] for item in result["candidates"]] == [
        9001,
        9002,
    ]
    assert all(
        item["attach"] == {"window_id": item["window_id"]}
        for item in result["candidates"]
    )
    session.close()


def test_session_protocol_survives_bad_request_and_echoes_ids(tmp_path):
    session = _session(tmp_path)
    input_stream = io.StringIO(
        "not-json\n"
        + json.dumps({"id": "s1", "command": "status"})
        + "\n"
        + json.dumps({"id": "bye", "command": "close"})
        + "\n"
    )
    output_stream = io.StringIO()

    session.serve(input_stream, output_stream)

    responses = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    assert responses[0]["event"] == "ready"
    assert responses[1]["ok"] is False
    assert responses[1]["error"]["type"] == "JSONDecodeError"
    assert responses[2]["id"] == "s1"
    assert responses[2]["result"]["protocol"] == DesktopSession.PROTOCOL_VERSION
    assert responses[2]["result"]["verbosity"] == "compact"
    assert responses[3]["id"] == "bye"
    assert responses[3]["result"]["closing"] is True
    assert session.closed is True


def test_serve_stamps_protocol_on_every_envelope(tmp_path):
    session = _session(tmp_path)
    input_stream = io.StringIO(
        "not-json\n"
        + json.dumps({"id": "s1", "command": "status"})
        + "\n"
        + json.dumps({"id": "bye", "command": "close"})
        + "\n"
    )
    output_stream = io.StringIO()

    session.serve(input_stream, output_stream)

    responses = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    assert [r.get("protocol") for r in responses] == [
        DesktopSession.PROTOCOL_VERSION
    ] * 4


def test_hello_without_client_protocol_reports_undeclared(tmp_path):
    session = _session(tmp_path)

    result = session.process({"command": "hello"})

    assert result["status"] == "ok"
    assert result["protocol"] == DesktopSession.PROTOCOL_VERSION
    assert result["min_client_protocol"] == 1
    assert result["client_protocol"] is None
    assert result["compat"] == "undeclared"
    assert "observe" in result["commands"]
    assert "warning" not in result
    session.close()


def test_hello_with_current_protocol_is_ok(tmp_path):
    session = _session(tmp_path)

    result = session.process(
        {
            "command": "hello",
            "client_protocol": DesktopSession.PROTOCOL_VERSION,
        }
    )

    assert result["status"] == "ok"
    assert result["compat"] == "ok"
    assert result["client_protocol"] == DesktopSession.PROTOCOL_VERSION
    assert "warning" not in result
    session.close()


def test_hello_below_min_client_protocol_raises_protocol_error(tmp_path):
    session = _session(tmp_path)
    input_stream = io.StringIO(
        json.dumps({"id": "h1", "command": "hello", "client_protocol": 0}) + "\n"
    )
    output_stream = io.StringIO()

    session.serve(input_stream, output_stream)

    responses = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    hello = responses[1]
    assert hello["id"] == "h1"
    assert hello["ok"] is False
    assert hello["error"]["type"] == "ProtocolError"
    assert "minimum" in hello["error"]["message"]


def test_hello_newer_client_protocol_warns(tmp_path):
    session = _session(tmp_path)

    result = session.process({"command": "hello", "client_protocol": 99})

    assert result["status"] == "ok"
    assert result["compat"] == "newer-than-server"
    assert "99" in result["warning"]
    session.close()


def test_hello_rejects_non_integer_client_protocol(tmp_path):
    session = _session(tmp_path)

    with pytest.raises(ScriptError):
        session.process({"command": "hello", "client_protocol": "9"})
    with pytest.raises(ScriptError):
        session.process({"command": "hello", "client_protocol": True})
    session.close()


def test_hello_is_not_a_session_command():
    # Transport-level only: COMMANDS stays pinned to the MCP tool parity test.
    assert "hello" not in DesktopSession.COMMANDS


def test_protocol_v8_incremental_observe_patches_state_without_snapshot(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        initial = session.observe(label="initial", verbosity="full")
        snapshots = backend.snapshots
        backend.emit(
            {
                "type": "object:state-changed:focused",
                "source": "fake",
                "target": {"automation_id": "AgentToolsToggleButton"},
                "payload": {"value": True},
            }
        )
        result = session.observe(
            since_revision=initial["revision"], resync=False
        )

    assert result["status"] == "ok"
    assert result["incremental"]["mode"] == "patch"
    assert result["event_count"] == 1
    assert backend.snapshots == snapshots
    assert result["state_delta"]["focus"]["changed"] is True
    assert session.watch_status()["scene_stale"] is False
    session.close()


def test_protocol_v10_wake_only_event_forces_fresh_snapshot_authority(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        initial = session.observe(label="initial", verbosity="full")
        snapshots = backend.snapshots
        backend.emit(
            {
                "type": "object:property-change:accessible-name",
                "source": "uia",
                "target": {"automation_id": "AgentToolsToggleButton"},
                "payload": {"value": "Untrusted callback value"},
                "wake_only": True,
            }
        )
        blocked = session.observe(
            since_revision=initial["revision"], resync=False
        )
        recovered = session.observe(
            since_revision=initial["revision"], resync=True
        )

    assert blocked["status"] == "resync_required"
    assert blocked["reasons"] == [
        "wake-only event: object:property-change:accessible-name"
    ]
    assert recovered["incremental"]["mode"] == "resync"
    assert backend.snapshots == snapshots + 1
    nodes = (session.scene or {}).get("nodes") or {}
    target = next(
        node
        for node in nodes.values()
        if node.get("automation_id") == "AgentToolsToggleButton"
    )
    assert target["name"] == "Agent Tools"
    session.close()


def test_protocol_v8_structural_event_requires_or_performs_resync(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        initial = session.observe(label="initial")
        backend.emit(
            {
                "type": "object:children-changed:add",
                "source": "fake",
                "target": {"automation_id": "AgentToolsToggleButton"},
                "structural": True,
            }
        )
        blocked = session.observe(
            since_revision=initial["revision"], resync=False
        )
        snapshots = backend.snapshots
        recovered = session.observe(
            since_revision=initial["revision"], resync=True
        )
        retained = session.latest_state()["data"]

    assert blocked["status"] == "resync_required"
    assert recovered["incremental"]["mode"] == "resync"
    assert backend.snapshots == snapshots + 1
    assert retained["event_stream"]["resync_required"] is False
    session.close()


def test_protocol_v8_wait_delta_and_action_causality(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        initial = session.observe(label="initial", verbosity="full")
        snapshots = backend.snapshots

        def emit():
            backend.emit(
                {
                    "type": "object:state-changed:focused",
                    "source": "fake",
                    "target": {"automation_id": "AgentToolsToggleButton"},
                    "payload": {"value": True},
                }
            )

        emit()
        waited = session.wait_delta(
            since_revision=initial["revision"], timeout=0.2
        )
        target_id = next(iter(initial["targets"]))
        acted = session.act(
            {"type": "click_target", "target": target_id}, settle=0
        )

    assert waited["status"] == "ok"
    assert waited["event_count"] == 1
    assert acted["revision_after"] > acted["revision_before"]
    assert acted["observation"]["incremental"]["mode"] == "patch"
    assert backend.snapshots == snapshots
    assert acted["causal_events"]
    assert all(
        event["action_id"] == acted["action_id"]
        for event in acted["causal_events"]
    )
    session.close()
    assert backend.event_watcher.active is False


def test_protocol_v9_compact_action_bounds_native_event_detail(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

        def burst_click(**selector):
            backend.click_calls.append(selector)
            for index in range(20):
                backend.emit(
                    {
                        "type": "object:property-change:accessible-name",
                        "source": "fake",
                        "target": {
                            "automation_id": "AgentToolsToggleButton",
                            "name": f"Agent Tools {index}",
                            "role": "button",
                            "bbox": {
                                "left": 10,
                                "top": 10,
                                "width": 80,
                                "height": 24,
                            },
                        },
                        "payload": {
                            "value": "x" * 1000,
                            "path": list(range(30)),
                        },
                    }
                )
            return "fake_click"

        backend.click = burst_click
        result = session.act(
            {"type": "click_target", "target": "tree:agenttoolstogglebutton"},
            settle=0.05,
            observe=False,
            verbosity="compact",
        )

    assert result["status"] == "ok"
    assert result["causal_event_count"] == 20
    assert len(result["causal_events"]) == 12
    assert result["causal_events_truncated"] is True
    assert all("payload" not in event for event in result["causal_events"])
    assert all(
        "bbox" not in (event.get("target") or {})
        for event in result["causal_events"]
    )
    assert "events" not in result["event_wait"]
    assert result["event_wait"]["event_count"] == 20
    assert result["event_wait"]["event_types_top"] == {
        "object:property-change:accessible-name": 20
    }
    # One type in the burst, so no type count rides beside the top three.
    assert "event_type_count" not in result["event_wait"]
    session.close()


def test_protocol_v9_full_action_preserves_native_event_detail(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click_target", "target": "tree:agenttoolstogglebutton"},
            settle=0.05,
            observe=False,
            verbosity="full",
        )

    assert result["causal_event_count"] == 1
    assert result["causal_events_truncated"] is False
    assert result["causal_events"][0]["payload"] == {"value": True}
    assert result["event_wait"]["events"][0]["payload"] == {"value": True}
    session.close()


def test_action_profile_is_returned_when_observe_is_disabled(monkeypatch, tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)
    monkeypatch.setenv("VTCU_ACT_PROFILE", "1")
    monkeypatch.setenv("VTCU_WAIT_TIMING", "1")
    monkeypatch.setenv("VTCU_PROC_TIMING", "1")

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click_target", "target": "tree:agenttoolstogglebutton"},
            settle=0,
            observe=False,
        )

    assert result["status"] == "ok"
    assert result["timing"]["dispatch_ms"] >= 0.0
    assert result["timing"]["settle_ms"] >= 0.0
    assert result["timing"]["obs_result_wait_ms"] == 0.0
    assert result["timing"]["effects_ms"] == 0.0
    assert result["timing"]["observe_requested"] is False
    assert result["timing"]["proc"] == {}
    assert result["event_wait"]["wait_path"] == "none"
    session.close()


def test_wait_timing_truthfully_labels_transition_and_fixed_sleep(monkeypatch):
    from src.session_act import SessionActMixin

    class InactiveJournal:
        def health(self):
            return {"active": False}

    class WokenWatcher:
        active = True

        def wait_transition_signal(self, timeout):
            return True

    target = SessionActMixin.__new__(SessionActMixin)
    target.settle = 0.5
    target._scene_revision = 0
    target.event_journal = InactiveJournal()
    target._event_watcher = WokenWatcher()
    monkeypatch.setenv("VTCU_WAIT_TIMING", "1")

    woken = target._settle_delay(0.05)
    assert woken["woken_by_event"] is True
    assert woken["slept_floor_ms"] == 0.0
    assert woken["wait_path"] == "transition_signal"

    sleeps = []
    target._event_watcher = None
    monkeypatch.setattr("src.session_act.time.sleep", sleeps.append)
    slept = target._settle_delay(0.05)
    assert sleeps == [0.05]
    assert slept["woken_by_event"] is False
    assert slept["slept_floor_ms"] == 50.0
    assert slept["wait_path"] == "fixed_sleep"


def test_transition_timeout_does_not_double_the_settle_bound(monkeypatch):
    from src.session_act import SessionActMixin

    clock = {"now": 0.0}
    sleeps = []

    class InactiveJournal:
        def health(self):
            return {"active": False}

    class TimeoutWatcher:
        active = True

        def wait_transition_signal(self, timeout):
            clock["now"] += timeout
            return False

    def sleep(seconds):
        sleeps.append(seconds)
        clock["now"] += seconds

    target = SessionActMixin.__new__(SessionActMixin)
    target.settle = 0.05
    target._scene_revision = 0
    target.event_journal = InactiveJournal()
    target._event_watcher = TimeoutWatcher()
    monkeypatch.setenv("VTCU_WAIT_TIMING", "1")
    monkeypatch.setattr("src.session_act.time.monotonic", lambda: clock["now"])
    monkeypatch.setattr("src.session_act.time.sleep", sleep)

    result = target._settle_delay(0.05)

    assert sleeps == []
    assert result["waited_ms"] == 50.0
    assert result["slept_floor_ms"] == 0.0
    assert result["wait_path"] == "transition_timeout"


def test_failed_outcome_probe_leaves_only_remaining_settle_budget(monkeypatch):
    from src.session_act import SessionActMixin

    clock = {"now": 0.0}
    watcher_timeouts = []

    class InactiveJournal:
        def health(self):
            return {"active": False}

    class TimeoutWatcher:
        active = True

        def wait_transition_signal(self, timeout):
            watcher_timeouts.append(timeout)
            clock["now"] += timeout
            return False

    def sleep(seconds):
        clock["now"] += seconds

    def probe():
        return False

    target = SessionActMixin.__new__(SessionActMixin)
    target.settle = 0.5
    target._scene_revision = 0
    target.event_journal = InactiveJournal()
    target._event_watcher = TimeoutWatcher()
    monkeypatch.setenv("VTCU_WAIT_TIMING", "1")
    monkeypatch.setattr("src.session_act.time.monotonic", lambda: clock["now"])
    monkeypatch.setattr("src.session_act.time.sleep", sleep)
    monkeypatch.setattr("src.session_act._OUTCOME_PROBE_WINDOW_MAX", 0.02)

    result = target._settle_delay(0.5, outcome_probe=probe)

    assert watcher_timeouts == [pytest.approx(0.48)]
    assert result["waited_ms"] == 500.0
    assert result["wait_path"] == "transition_timeout"


def test_selection_outcome_without_authority_keeps_bounded_floor(monkeypatch):
    from src.session_act import SessionActMixin

    clock = {"now": 0.0}
    sleeps = []

    class InactiveJournal:
        def health(self):
            return {"active": False}

    def sleep(seconds):
        sleeps.append(seconds)
        clock["now"] += seconds

    target = SessionActMixin.__new__(SessionActMixin)
    target.settle = 1.0
    target._scene_revision = 0
    target.event_journal = InactiveJournal()
    target._event_watcher = None
    monkeypatch.setenv("VTCU_WAIT_TIMING", "1")
    monkeypatch.setattr("src.session_act.time.monotonic", lambda: clock["now"])
    monkeypatch.setattr("src.session_act.time.sleep", sleep)

    result = target._settle_delay(
        1.0,
        transition_waker=None,
        outcome_probe=lambda: True,
    )

    assert sleeps == [0.15]
    assert result["waited_ms"] == 150.0
    assert result["slept_floor_ms"] == 150.0
    assert result["wait_path"] == "semantic_selection_floor"


def test_selection_outcome_keeps_floor_when_authority_refuses(monkeypatch):
    from src.session_act import SessionActMixin

    clock = {"now": 0.0}
    sleeps = []

    class RefusingAuthority:
        def wait_transition_quiescence(self, *, timeout, quiescence):
            return False

    class InactiveJournal:
        def health(self):
            return {"active": False}

    def sleep(seconds):
        sleeps.append(seconds)
        clock["now"] += seconds

    target = SessionActMixin.__new__(SessionActMixin)
    target.settle = 1.0
    target._scene_revision = 0
    target.event_journal = InactiveJournal()
    monkeypatch.setenv("VTCU_WAIT_TIMING", "1")
    monkeypatch.setattr("src.session_act.time.monotonic", lambda: clock["now"])
    monkeypatch.setattr("src.session_act.time.sleep", sleep)

    result = target._settle_delay(
        1.0,
        transition_waker=RefusingAuthority(),
        outcome_probe=lambda: True,
    )

    assert sleeps == [0.15]
    assert result["waited_ms"] == 150.0
    assert result["wait_path"] == "semantic_selection_floor"


def test_selection_outcome_probe_flag_and_exact_path_gate(monkeypatch):
    from src.session_act import SessionActMixin

    class Backend:
        def get_transition_waker(self):
            return None

        def probe_control_selected(self, **_selector):
            return True

    target = SessionActMixin.__new__(SessionActMixin)
    target.backend = Backend()
    node = {
        "automation_id": "NavAgent",
        "name": "Agent",
        "role": "list item",
        "state": {"selected": False},
        "atspi_root_index": 0,
        "atspi_index_path": [1],
    }

    assert callable(target._selection_outcome_probe({"type": "click"}, node))
    assert target._selection_outcome_probe(
        {"type": "click"}, {**node, "atspi_index_path": None}
    ) is None
    monkeypatch.setenv("VTCU_OUTCOME_WAKER", "0")
    assert target._selection_outcome_probe({"type": "click"}, node) is None


def test_enter_text_binds_validated_atspi_path() -> None:
    from src.session_act import _bind_semantic_selector

    action = {"type": "enter_text", "text_value": "PORTS"}
    query = {"name": "Search Agent commands", "role": "edit"}
    node = {
        "name": "Search Agent commands",
        "role": "edit",
        "bbox": {"left": 10, "top": 20, "width": 100, "height": 24},
        "atspi_root_index": 0,
        "atspi_index_path": [4, 2],
    }

    _bind_semantic_selector(action, query, node)

    assert action["name"] == "Search Agent commands"
    assert action["role"] == "edit"
    assert action["atspi_root_index"] == 0
    assert action["atspi_index_path"] == [4, 2]


def test_action_uses_bound_authority_waker_then_fresh_observation(
    monkeypatch, tmp_path
):
    class Authority:
        alive = True

        def __init__(self):
            self.armed = False
            self.transition = False
            self.quiescence_calls = []

        def arm_transition_signal(self):
            self.armed = True
            self.transition = False
            return True

        def wait_transition_signal(self, timeout):
            assert self.armed is True
            return self.transition

        def wait_transition_quiescence(self, *, timeout, quiescence):
            self.quiescence_calls.append((timeout, quiescence))
            return True

    class AuthorityBackend(FakeBackend):
        def __init__(self):
            super().__init__()
            self.authority = Authority()

        def get_transition_waker(self):
            return self.authority

        def click(self, **selector):
            assert self.authority.armed is True
            self.authority.transition = True
            return super().click(**selector)

    backend = AuthorityBackend()
    session = _session(tmp_path, backend)
    monkeypatch.setenv("VTCU_WAIT_TIMING", "1")
    monkeypatch.delenv("VTCU_EVENT_WAKER", raising=False)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click_target", "target": "tree:agenttoolstogglebutton"},
            settle=0.5,
        )

    assert result["status"] == "ok"
    assert result["event_wait"]["woken_by_event"] is True
    assert result["event_wait"]["wait_path"] == (
        "authority_transition_quiescence"
    )
    assert backend.authority.quiescence_calls
    assert result["observation"]["status"] == "ok"
    assert backend.snapshots == 2


def test_list_item_selection_outcome_shortens_settle_then_observes_fresh(
    monkeypatch, tmp_path
):
    class Authority:
        alive = True

        def __init__(self):
            self.quiescence_calls = []

        def arm_transition_signal(self):
            return True

        def wait_transition_signal(self, timeout):
            raise AssertionError("semantic outcome should win before event wait")

        def wait_transition_quiescence(self, *, timeout, quiescence):
            self.quiescence_calls.append((timeout, quiescence))
            return True

    class SelectionBackend(NavigationBackend):
        def __init__(self):
            super().__init__()
            self.authority = Authority()
            self.state_selectors = []

        def get_transition_waker(self):
            return self.authority

        def probe_control_selected(self, **selector):
            self.state_selectors.append(selector)
            name = selector.get("name")
            automation_id = str(selector.get("automation_id") or "")
            if automation_id.endswith("Nav"):
                name = automation_id.removesuffix("Nav")
            return name == self.selected

    backend = SelectionBackend()
    session = _session(tmp_path, backend)
    monkeypatch.setenv("VTCU_WAIT_TIMING", "1")

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {
                "type": "click",
                "query": {"name": "Findings", "role": "list item"},
            },
            settle=0.5,
        )

    assert result["status"] == "ok"
    assert result["event_wait"]["wait_path"] == (
        "semantic_selection_quiescence"
    )
    assert result["event_wait"]["woken_by_event"] is False
    assert len(backend.state_selectors) == 1
    assert backend.state_selectors[0]["automation_id"] == "FindingsNav"
    assert backend.state_selectors[0]["name"] == "Findings"
    assert backend.state_selectors[0]["role"] == "list item"
    assert backend.state_selectors[0]["atspi_root_index"] == 0
    assert backend.state_selectors[0]["atspi_index_path"] == [1]
    assert backend.authority.quiescence_calls
    quiet_timeout, quiet_suffix = backend.authority.quiescence_calls[0]
    assert quiet_timeout <= 0.25
    assert quiet_suffix <= 0.15
    assert result["observation"]["status"] == "ok"
    assert backend.snapshots == 2
    assert session.scene["nodes"]["tree:findingsnav"]["state"]["selected"] is True
    session.close()


def test_wait_timing_distinguishes_journal_event_from_timeout(monkeypatch):
    from src.session_act import SessionActMixin

    class Journal:
        def __init__(self, events):
            self.events = events

        def health(self):
            return {"active": True}

        def wait(self, *_args, **_kwargs):
            return {
                "status": "ok" if self.events else "timeout",
                "events": list(self.events),
            }

    target = SessionActMixin.__new__(SessionActMixin)
    target.settle = 0.05
    target._scene_revision = 0
    target._event_watcher = None
    monkeypatch.setenv("VTCU_WAIT_TIMING", "1")

    target.event_journal = Journal([{"type": "object:state-changed"}])
    event = target._settle_delay(0.05)
    assert event["woken_by_event"] is True
    assert event["wait_path"] == "journal_event"

    target.event_journal = Journal([])
    timeout = target._settle_delay(0.05)
    assert timeout["woken_by_event"] is False
    assert timeout["wait_path"] == "journal_timeout"


def test_protocol_v9_compact_wait_delta_bounds_native_event_detail(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        initial = session.observe(label="initial")
        for index in range(20):
            backend.emit(
                {
                    "type": "object:state-changed:focused",
                    "source": "fake",
                    "target": {
                        "automation_id": "AgentToolsToggleButton",
                        "name": f"Agent Tools {index}",
                        "role": "button",
                    },
                    "payload": {"value": True, "detail": "x" * 1000},
                }
            )
        result = session.wait_delta(
            since_revision=initial["revision"],
            timeout=0.2,
            verbosity="compact",
        )

    assert result["status"] == "ok"
    assert result["event_count"] == 20
    assert len(result["events"]) == 12
    assert result["events_truncated"] is True
    assert all("payload" not in event for event in result["events"])
    assert "changed_targets" not in result["observation"]
    assert set(result["observation"]["state_delta"]) == {
        "initial",
        "summary",
        "focus",
    }
    session.close()


def test_protocol_v9_compact_wait_caps_expectation_evidence():
    verdict = {
        "expectations_met": True,
        "results": [
            {
                "expectation": "control_added: Result",
                "met": True,
                "actual": [f"tree:result-{index}" for index in range(20)],
            }
        ],
    }

    projected = _project_wait_expectations(verdict, "compact")

    assert projected is not verdict
    result = projected["results"][0]
    assert len(result["actual"]) == 12
    assert result["actual_count"] == 20
    assert result["actual_truncated"] is True
    assert len(verdict["results"][0]["actual"]) == 20


def test_protocol_v8_wait_delta_uses_one_final_snapshot_for_missed_event(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        snapshots = backend.snapshots
        backend.drop_controls = True
        waited = session.wait_delta(
            timeout=0.01,
            expect={"control_removed": "tree:agenttoolstogglebutton"},
        )

    assert waited["status"] == "ok"
    assert waited["satisfied"] is True
    assert waited["event_count"] == 0
    assert waited["fallback_observation"] is True
    assert backend.snapshots == snapshots + 1
    session.close()

class PollOnlyBackend(EventBackend):
    """Backend whose native event source is latched off (Avalonia on WSLg)."""

    _event_stream_poll_only_reason = "Avalonia native AT-SPI events are disabled by default"

    def start_event_stream(self, callback):
        raise RuntimeError(self._event_stream_poll_only_reason)


def test_wait_delta_reads_the_window_when_event_stream_is_unavailable(tmp_path):
    """It answered ``unavailable`` at once, with one snapshot and a ``next``
    naming ``observe``. The stream is still known dead before the wait
    starts, and nothing sleeps on it: the window is read until it changes or
    the time is up (``tests/test_wait_that_waits.py``)."""
    backend = PollOnlyBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        snapshots = backend.snapshots
        started = time.monotonic()
        waited = session.wait_delta(timeout=0.6, quiescence=0.05)
        elapsed = time.monotonic() - started

    assert 0.6 <= elapsed < 5.0
    assert waited["status"] == "timeout"
    assert waited["satisfied"] is False
    assert waited["event_count"] == 0
    assert waited["fallback_observation"] is True
    assert waited["event_stream"]["mode"] == "unavailable"
    assert "AT-SPI events are disabled" in waited["event_stream"]["error"]
    assert "next" not in waited
    # Each read is a fresh snapshot, so the caller leaves with current state.
    assert waited["polled"]["changed"] is False
    assert waited["polled"]["reads"] == backend.snapshots - snapshots >= 2
    assert waited["observation"]["status"] == "ok"
    session.close()


def test_wait_delta_unavailable_stream_still_verifies_expect(tmp_path):
    backend = PollOnlyBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.drop_controls = True
        waited = session.wait_delta(
            timeout=30.0,
            expect={"control_removed": "tree:agenttoolstogglebutton"},
        )

    assert waited["status"] == "ok"
    assert waited["satisfied"] is True
    assert waited["fallback_observation"] is True
    assert waited["event_stream"]["mode"] == "unavailable"
    assert "next" not in waited
    session.close()


class _StatusLineBackend(EventBackend):
    """A window whose status line is renamed in place, each rename announced."""

    def __init__(self) -> None:
        super().__init__()
        self.status = "status: review"

    def snapshot_tree(self):
        self.snapshots += 1
        return {
            "controls": [
                {
                    "automation_id": "ApproveButton",
                    "name": "Approve",
                    "role": "button",
                    "bbox": {"left": 10, "top": 10, "width": 80, "height": 24},
                },
                {
                    "automation_id": "StatusLine",
                    "name": self.status,
                    "role": "text",
                    "bbox": {"left": 10, "top": 40, "width": 200, "height": 20},
                },
            ]
        }

    def set_status(self, status: str) -> None:
        self.status = status
        self.emit(
            {
                "type": "object:property-change:accessible-name",
                "source": "fake",
                "target": {
                    "automation_id": "StatusLine",
                    "name": status,
                    "role": "text",
                },
            }
        )


def test_wait_delta_judges_its_check_against_the_scene_at_since_revision(tmp_path):
    """A model clicked Approve, read the window five times, then asked whether
    text had appeared since the click's revision. The reads had replaced the
    session's scene, the wait compared that scene with itself, and the reply
    listed the change in its events while answering timeout, unmet."""
    backend = _StatusLineBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        clicked = session.observe(label="initial")
        backend.set_status("status: approved")
        session.observe(label="read")
        waited = session.wait_delta(
            since_revision=clicked["revision"],
            timeout=0.2,
            expect={"text_added": {}},
        )

    assert waited["event_count"] == 1
    assert waited["status"] == "ok"
    assert waited["satisfied"] is True
    assert waited["expectations"]["expectations_met"] is True
    session.close()


def test_wait_delta_judges_against_the_newest_scene_not_after_since_revision(tmp_path):
    """Of the scenes kept, the baseline is the last one the revision covers:
    a change made before it is not counted as made since."""
    backend = _StatusLineBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.set_status("status: processing")
        processing = session.observe(label="processing")
        backend.set_status("status: approved")
        session.observe(label="approved")
        since_processing = session.wait_delta(
            since_revision=processing["revision"],
            timeout=0.2,
            expect={"text_added": "status: approved"},
        )
        review_gone = session.wait_delta(
            since_revision=processing["revision"],
            timeout=0.05,
            expect={"text_removed": "status: review"},
        )

    assert since_processing["satisfied"] is True
    # "status: review" went before that revision, not since it.
    assert review_gone["status"] == "timeout"
    assert review_gone["expectations"]["expectations_met"] is False
    session.close()


def _focus_the_approve_button(backend) -> None:
    """An event that moves the revision on and changes no text."""
    backend.emit(
        {
            "type": "object:state-changed:focused",
            "source": "fake",
            "target": {"automation_id": "ApproveButton"},
            "payload": {"value": True},
        }
    )


def test_wait_delta_older_than_its_kept_scenes_is_judged_by_what_they_saw(tmp_path):
    """The session keeps a bounded number of replaced scenes. A since_revision
    older than all of them is judged from the oldest one held: text that scene
    saw appear did appear since, whatever came before it."""
    from src.session_common import _SCENES_KEPT

    backend = _StatusLineBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        first = session.observe(label="initial")
        for step in range(_SCENES_KEPT + 1):
            backend.set_status(f"status: step {step}")
            session.observe(label="read")
        some = session.wait_delta(
            since_revision=first["revision"],
            timeout=0.2,
            expect={"text_added": {}},
        )
        none = session.wait_delta(
            since_revision=first["revision"],
            timeout=0.05,
            expect={"text_added": None},
        )

    assert (some["status"], some["satisfied"]) == ("ok", True)
    assert some["event_count"] == _SCENES_KEPT + 1
    assert (none["status"], none["satisfied"]) == ("timeout", False)
    assert none["expectations"]["expectations_met"] is False
    session.close()


def test_wait_delta_does_not_judge_what_its_oldest_scene_could_not_see(tmp_path):
    """The text changed, then the scenes that showed it unchanged were
    dropped. The oldest scene held saw no text appear, which says nothing of
    the time before it: neither "some text" nor "no text" is answered, and
    the events still list the change."""
    from src.session_common import _SCENES_KEPT

    backend = _StatusLineBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        first = session.observe(label="initial")
        backend.set_status("status: approved")
        session.observe(label="read")
        for _ in range(_SCENES_KEPT):
            _focus_the_approve_button(backend)
            session.observe(label="read")
        some = session.wait_delta(
            since_revision=first["revision"],
            timeout=0.2,
            expect={"text_added": {}},
        )
        none = session.wait_delta(
            since_revision=first["revision"],
            timeout=0.05,
            expect={"text_added": None},
        )

    for waited in (some, none):
        assert (waited["status"], waited["satisfied"]) == ("inconclusive", False)
        assert waited["expectations"]["expectations_met"] is None
        (row,) = waited["expectations"]["results"]
        assert (row["met"], row["unjudged"]) == (None, True)
        assert f"since_revision {first['revision']} " in waited["expectations"]["note"]
    assert any(
        (event.get("target") or {}).get("name") == "status: approved"
        for event in some["events"]
    )
    session.close()


def test_wait_delta_does_not_judge_against_a_scene_a_find_replaced(tmp_path):
    """A find that reads the window afresh builds its scene without the one it
    replaces, so ids do not continue across it: on a live application the
    scene from before the read, compared with the one after, listed the
    Approve button and three unchanged labels as text that had appeared."""
    backend = _StatusLineBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        first = session.observe(label="initial")
        backend.set_status("status: approved")
        found = session.process({"command": "find", "query": {"name": "Approve"}})
        waited = session.wait_delta(
            since_revision=first["revision"],
            timeout=0.2,
            expect={"text_added": {}},
        )

    assert found["status"] == "visible"
    assert (waited["status"], waited["satisfied"]) == ("inconclusive", False)
    session.close()


def test_wait_delta_does_not_judge_against_a_scene_of_another_window(tmp_path):
    """A scene kept from the window the session watched before describes
    nothing in the one it watches now: text that differs between the two
    windows is not text that appeared."""
    backend = _StatusLineBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        first = session.observe(label="initial")
        backend.window_id = "0x456"
        backend.set_status("status: another window")
        session.observe(label="other window")
        waited = session.wait_delta(
            since_revision=first["revision"],
            timeout=0.2,
            expect={"text_added": {}},
        )

    assert waited["status"] == "inconclusive"
    assert waited["satisfied"] is False
    session.close()


def test_watch_status_restarts_stopped_native_watcher_with_new_generation(
    tmp_path,
):
    backend = EventBackend()
    session = _session(tmp_path, backend)
    initial = session.watch_status()
    stopped = backend.event_watcher
    first_generation = initial["native_watcher"]["generation"]
    stopped.active = False
    stopped.error = "event loop exited"

    status = session.watch_status()

    # A watcher that died after a successful start is restarted transparently
    # instead of latching events off until the next attach.
    assert status["active"] is True
    assert status["mode"] == "native"
    assert backend.event_watcher is not stopped
    assert status["native_watcher"]["state"] == "active"
    assert status["native_watcher"]["generation"] > first_generation
    assert (
        status["native_watcher"]["session_binding"]["generation"]
        == status["native_watcher"]["generation"]
    )
    session.close()


def test_qualification_watcher_fault_is_armed_and_recovers(
    tmp_path, monkeypatch
):
    backend = EventBackend()
    session = _session(tmp_path, backend)
    initial = session.watch_status()
    first_generation = initial["native_watcher"]["generation"]
    initial_hello = session.process({"command": "hello"})
    assert "_qualification_stop_watcher" not in initial_hello["commands"]

    refused = session.process(
        {"command": "_qualification_stop_watcher"}
    )
    assert refused["status"] == "refused"
    assert refused["injected"] is False

    monkeypatch.setenv("VTCU_QUALIFICATION_WATCHER_FAULT", "1")
    armed_hello = session.process({"command": "hello"})
    assert "_qualification_stop_watcher" in armed_hello["commands"]
    assert armed_hello["qualification_commands"] == [
        "_qualification_stop_watcher"
    ]
    injected = session.process(
        {"command": "_qualification_stop_watcher"}
    )
    recovered = session.watch_status()

    assert injected["status"] == "injected"
    assert injected["injected"] is True
    assert injected["generation"] == first_generation
    assert injected["after"]["active"] is False
    assert recovered["native_watcher"]["active"] is True
    assert recovered["native_watcher"]["generation"] > first_generation
    session.close()


def test_watch_status_reports_watcher_restart_failure(tmp_path, monkeypatch):
    backend = EventBackend()
    session = _session(tmp_path, backend)
    session.watch_status()
    backend.event_watcher.active = False

    def _fail_start(callback):
        del callback
        raise RuntimeError("native registry gone")

    monkeypatch.setattr(backend, "start_event_stream", _fail_start)

    status = session.watch_status()

    assert status["active"] is False
    assert status["mode"] == "unavailable"
    assert status["error"] == "native registry gone"
    session.close()

def test_watch_status_never_reports_native_before_registration_completes(
    tmp_path,
):
    class _StartingBackend(EventBackend):
        def start_event_stream(self, callback):
            watcher = super().start_event_stream(callback)
            callback(
                {
                    "type": "object:state-changed:focused",
                    "source": "fake",
                    "target": {},
                    "payload": {"value": True},
                }
            )
            watcher.state = "starting"
            return watcher

    session = _session(tmp_path, _StartingBackend())

    status = session.watch_status()

    assert status["mode"] == "unavailable"
    assert status["active"] is False
    assert status["revision"] == 0
    assert status["error"] == "native event registration is incomplete"
    assert "native_watcher" not in status
    assert session._event_callbacks_ignored == 1
    session.close()


def test_reattach_rejects_old_generation_callbacks(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)
    first = session.watch_status()
    old_callback = backend.event_callback
    old_generation = first["native_watcher"]["generation"]

    attached = session.attach(window_id="0x456")
    current = session.watch_status()
    before_revision = current["revision"]
    assert attached["attached"] is True
    assert current["native_watcher"]["generation"] > old_generation

    old_callback(
        {
            "type": "object:property-change:accessible-name",
            "source": "fake",
            "target": {"automation_id": "AgentToolsToggleButton"},
            "payload": {"value": "stale attachment"},
        }
    )

    after_stale = session.watch_status()
    assert after_stale["revision"] == before_revision
    assert (
        after_stale["native_watcher"]["session_late_callbacks_ignored"] == 1
    )

    backend.emit(
        {
            "type": "object:state-changed:focused",
            "source": "fake",
            "target": {"automation_id": "AgentToolsToggleButton"},
            "payload": {"value": True},
            "wake_only": True,
        }
    )
    assert session.watch_status()["revision"] == before_revision + 1
    session.close()


def test_close_rejects_retired_generation_callbacks(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)
    session.watch_status()
    old_callback = backend.event_callback
    before_revision = session.event_journal.revision

    session.close()
    old_callback(
        {
            "type": "object:invoked",
            "source": "fake",
            "target": {},
            "payload": {},
        }
    )

    assert session.event_journal.revision == before_revision
    assert session._event_callbacks_ignored == 1



def test_session_protocol_marks_failed_act_as_not_ok(tmp_path):
    session = _session(tmp_path)
    session.backend.window_id = None  # exercise an OCR miss, not attached-input admission
    input_stream = io.StringIO(
        json.dumps(
            {
                "id": "a1",
                "command": "act",
                "action": {"type": "click_text", "text": "Definitely Not There"},
                "observe": False,
                "mode": "best_effort",
            }
        )
        + "\n"
        + json.dumps({"id": "bye", "command": "close"})
        + "\n"
    )
    output_stream = io.StringIO()

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.serve(input_stream, output_stream)

    responses = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    failed = responses[1]
    assert failed["id"] == "a1"
    assert failed["ok"] is False
    assert failed["error"]["type"] == "ActionFailed"
    assert failed["error"]["message"]
    assert failed["result"]["status"] == "error"
    assert failed["result"]["trace_entry"]["status"] == "error"
    assert responses[2]["ok"] is True


def test_click_text_retries_one_unique_suffix_after_short_ocr_badge() -> None:
    from src.vision.ocr import OcrTextNotFoundError

    calls: list[tuple[str, bool]] = []

    class Backend:
        def ocr_click(
            self,
            *,
            text: str,
            require_unique: bool = False,
            **_kwargs,
        ):
            calls.append((text, require_unique))
            if text == "W9 VISUAL TARGET RG5":
                raise OcrTextNotFoundError("full label spans OCR boxes")
            return {"method": "ocr:0.95", "center_x": 20, "center_y": 30}

    executor = Executor({}, logger=None)
    result = executor._act_click_text(
        {"text": "W9 VISUAL TARGET RG5"},
        Backend(),
    )

    assert calls == [
        ("W9 VISUAL TARGET RG5", False),
        ("VISUAL TARGET RG5", True),
    ]
    assert result["text"] == "VISUAL TARGET RG5"
    assert result["requested_text"] == "W9 VISUAL TARGET RG5"


def test_click_text_never_falls_back_after_coordinate_refusal() -> None:
    calls: list[str] = []

    class Backend:
        def ocr_click(self, *, text: str, **_kwargs):
            calls.append(text)
            raise RuntimeError("stale topology before coordinate dispatch")

    executor = Executor({}, logger=None)
    with pytest.raises(RuntimeError, match="stale topology"):
        executor._act_click_text(
            {"text": "W9 VISUAL TARGET RG5"},
            Backend(),
        )

    assert calls == ["W9 VISUAL TARGET RG5"]


def test_session_windows_command_returns_live_inventory(tmp_path):
    session = _session(tmp_path)

    result = session.process({"command": "windows"})

    assert result["count"] == 1
    assert result["windows"][0]["title"] == "VulcansTrace"
    session.close()


def test_session_act_validates_actions_and_reports_errors(tmp_path):
    session = _session(tmp_path)

    response = None
    try:
        session.process({"command": "act", "action": {"type": "click_text"}, "mode": "best_effort"})
    except Exception as exc:
        response = exc

    assert response is not None
    assert "requires 'text' or 'ocr_text'" in str(response)
    session.close()


def test_session_act_surfaces_error_message_at_top_level(tmp_path):
    """A failed action must surface its actionable error message at the top
    level of the act result (not only inside trace_entry.error), so direct
    in-process callers reading ``result.get("error")`` learn why it failed."""
    backend = FakeBackend()
    backend.fail_keys = 99  # press_key always raises "backend flake"
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "press_key", "key": "a"}, retry={"max": 0}, settle=0
        )

    assert result["status"] == "error"
    # the actionable message is promoted to the top level
    assert result.get("error") == "backend flake"
    # and is consistent with the trace entry
    assert result["trace_entry"]["error"] == "backend flake"
    session.close()






def test_session_select_cell_surfaces_exact_cell_evidence(tmp_path):
    """select_cell identifies both the row and exact selected column/cell."""

    class SelectCellBackend(FakeBackend):
        def select_cell(self, **kwargs):
            return {
                "method": "cell_click",
                "row_index": 1,
                "row_text": "FW-004 | Critical | nftables",
                "column_index": 3,
                "column_header": "Actions",
                "cell_text": "Verify",
                "selected": True,
                "cell_identity_verified": True,
            }

    session = _session(tmp_path, SelectCellBackend())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {
                "type": "select_cell",
                "grid": "FindingsDataGrid",
                "where": {"Rule ID": "FW-004"},
                "column": "Actions",
            },
            observe=False,
            settle=0,
        )

    assert result["status"] == "ok"
    assert result["row_index"] == 1
    assert result["row_text"] == "FW-004 | Critical | nftables"
    assert result["column_index"] == 3
    assert result["column_header"] == "Actions"
    assert result["cell_text"] == "Verify"
    assert result["method"] == "cell_click"
    assert result["selected"] is True
    assert result["cell_identity_verified"] is True
    assert result["verified"] is True
    assert result["verification"] == "selected_state"
    session.close()


def test_cli_parser_exposes_session_command():
    args = build_parser().parse_args(
        [
            "session",
            "--mode",
            "best_effort",
            "--pid",
            "42",
            "--title-re",
            "VulcansTrace",
            "--window-id",
            "0x60000f",
            "--no-initial-observe",
            "--verbosity",
            "full",
        ]
    )

    assert args.command == "session"
    assert args.pid == 42
    assert args.title_re == "VulcansTrace"
    assert args.window_id == "0x60000f"
    assert args.no_initial_observe is True
    assert args.verbosity == "full"

    defaults = build_parser().parse_args(["session", "--mode", "best_effort"])
    assert defaults.verbosity == "compact"
    assert defaults.window_id is None
    assert defaults.active is False


def test_cli_no_target_does_not_claim_it_can_initially_observe():
    from src.cli import _has_attach_target

    parser = build_parser()

    assert _has_attach_target(parser.parse_args(["mcp", "--mode", "best_effort"])) is False
    assert _has_attach_target(
        parser.parse_args(["mcp", "--mode", "best_effort", "--window-id", "9001"])
    ) is True
    assert _has_attach_target(
        parser.parse_args(["mcp", "--mode", "best_effort", "--active"])
    ) is True


def test_cli_parser_exposes_nested_wayland_cell_command():
    from src.cli import cmd_nested_wayland_cell

    args = build_parser().parse_args(
        [
            "nested-wayland-cell",
            "--resolution",
            "1280x720",
            "--duration",
            "1.5",
            "--exec",
            "dotnet",
            "run",
            "--project",
            "App.csproj",
        ]
    )

    assert args.func is cmd_nested_wayland_cell
    assert args.resolution == (1280, 720)
    assert args.duration == 1.5
    assert args.exec_command == ["dotnet", "run", "--project", "App.csproj"]


def test_session_compact_initial_observe_reports_changed_targets(tmp_path):
    session = _session(tmp_path)

    with patch("src.vision.ocr.list_text", return_value=[]):
        summary = session.observe(label="initial")

    assert summary["verbosity"] == "compact"
    assert "targets" not in summary
    assert summary["targets_total"] == 1
    assert list(summary["changed_targets"]) == ["tree:agenttoolstogglebutton"]
    assert summary["changed_target_count"] == 1
    assert summary["changed_targets_truncated"] is False
    assert summary["removed_targets"] == []
    assert summary["removed_target_count"] == 0
    assert summary["removed_targets_truncated"] is False
    assert set(summary["state_delta"]) == {"initial", "summary", "focus"}
    omitted_diagnostics = {
        "windows",
        "capture_timing",
        "tree_cache",
        "capture",
        "topology",
        "pre_timing",
        "post_timing",
        "event_stream",
    }
    assert omitted_diagnostics.isdisjoint(summary)
    assert len(canonical_json_bytes(summary)) <= 3_072
    retained = session.latest_state()
    assert retained["status"] == "ok"
    assert omitted_diagnostics <= set(retained["data"])
    assert "added" not in summary["state_delta"]
    session.close()


def test_session_compact_changed_targets_are_bounded_and_action_ready():
    targets = {
        f"tree:item-{index}": {
            "id": f"tree:item-{index}",
            "label": f"Item {index}",
            "role": "button",
            "bbox": {"left": index, "top": 0, "width": 10, "height": 10},
            "screen_bbox": {"left": index + 100, "top": 0, "width": 10, "height": 10},
            "path": ["Root", "Panel", f"Item {index}"],
            "sources": ["tree", "ocr"],
            "state": {
                "enabled": True,
                "focused": index == 0,
                "visible": True,
                "sensitive": True,
            },
            "suggested_action": {
                "type": "click",
                "name": f"Item {index}",
                "role": "button",
            },
        }
        for index in range(35)
    }

    projected, count, truncated, unchanged = _project_changed_targets(
        targets,
        set(targets),
    )

    assert count == 35
    assert len(projected) == 4
    assert truncated is True
    assert unchanged == 0
    first = projected["tree:item-0"]
    assert first["suggested_action"]["type"] == "click"
    assert first["state"] == {"enabled": True, "focused": True}
    assert "screen_bbox" not in first
    assert "path" not in first
    assert "sources" not in first


def test_session_compact_changed_targets_yield_slots_to_new_information():
    """A row the agent already holds must not spend a bounded slot again.

    A delta marks far more targets changed than the cap can carry, and dict
    order hands the same rows the same slots every call, so an agent pays
    for a re-send of what it holds and never sees the rest.
    """

    targets = {
        f"tree:item-{index}": {
            "id": f"tree:item-{index}",
            "label": f"Item {index}",
            "role": "button",
            "state": {"enabled": True},
        }
        for index in range(12)
    }
    emitted: dict[str, str] = {}

    first, count, truncated, unchanged = _project_changed_targets(
        targets, set(targets), emitted
    )
    assert list(first) == [f"tree:item-{index}" for index in range(4)]
    assert (count, truncated, unchanged) == (12, True, 0)

    second, count, truncated, unchanged = _project_changed_targets(
        targets, set(targets), emitted
    )
    assert list(second) == [f"tree:item-{index}" for index in range(4, 8)]
    assert (count, truncated, unchanged) == (12, True, 4)

    targets["tree:item-0"]["label"] = "Item 0 renamed"
    third, count, truncated, unchanged = _project_changed_targets(
        targets, set(targets), emitted
    )
    # The changed row returns; the seven other delivered rows stay quiet.
    assert "tree:item-0" in third
    assert third["tree:item-0"]["label"] == "Item 0 renamed"
    assert unchanged == 7


def test_session_full_state_delta_preserves_node_details(tmp_path):
    session = _session(tmp_path)

    with patch("src.vision.ocr.list_text", return_value=[]):
        summary = session.observe(label="initial", verbosity="full")

    assert summary["state_delta"]["added"] == [
        "tree:agenttoolstogglebutton"
    ]
    assert "changed" in summary["state_delta"]
    session.close()


def test_session_compact_removed_targets_are_bounded():
    removed, count, truncated = _project_removed_targets(
        [f"tree:item-{index}" for index in range(35)]
    )

    assert removed == [f"tree:item-{index}" for index in range(4)]
    assert count == 35
    assert truncated is True


def test_session_compact_act_reports_only_changed_targets(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click_target", "target": "tree:agenttoolstogglebutton"}
        )

    observation = result["observation"]
    assert observation["verbosity"] == "compact"
    assert "targets" not in observation
    assert observation["targets_total"] == 1
    assert observation["changed_targets"] == {}
    assert observation["removed_targets"] == []
    assert observation["removed_target_count"] == 0
    assert observation["removed_targets_truncated"] is False
    assert set(observation["state_delta"]) == {
        "initial",
        "summary",
        "focus",
    }
    assert set(result["effects"]) <= {
        "initial",
        "counts",
        "focus",
        "changed_regions",
        "windows_opened",
        "windows_closed",
        "popups_opened",
        "popups_closed",
    }
    session.close()


def test_session_act_reports_effects(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.drop_controls = True
        result = session.act(
            {"type": "press_key", "key": "Escape"},
            verbosity="full",
        )

    assert result["status"] == "ok"
    effects = result["effects"]
    assert effects["initial"] is False
    assert effects["controls_removed"] == ["tree:agenttoolstogglebutton"]
    assert effects["counts"]["controls_removed"] == 1
    assert effects["windows_opened"] == []
    assert effects["focus"] == {"before": [], "after": [], "changed": False}
    session.close()


def test_session_act_checks_expectations(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.drop_controls = True
        result = session.act(
            {"type": "press_key", "key": "Escape"},
            expect={"control_removed": "tree:agenttoolstogglebutton"},
        )

    assert result["status"] == "ok"
    verdict = result["expectations"]
    assert verdict["expectations_met"] is True
    assert verdict["results"][0]["met"] is True
    assert verdict["results"][0]["actual"] == ["tree:agenttoolstogglebutton"]
    session.close()


def test_session_act_reports_failed_expectations(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.drop_controls = True
        result = session.act(
            {"type": "press_key", "key": "Escape"},
            expect={"window_opened": "Nope"},
        )

    assert result["status"] == "ok"
    verdict = result["expectations"]
    assert verdict["expectations_met"] is False
    failed = verdict["results"][0]
    assert failed["expectation"] == "window_opened: Nope"
    assert failed["met"] is False
    assert failed["actual"] == []
    session.close()


def test_session_wait_for_satisfied_on_first_poll(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.drop_controls = True
        result = session.wait_for(
            {"control_removed": "tree:agenttoolstogglebutton"},
            timeout=1.0,
            poll=0.05,
        )

    assert result["status"] == "ok"
    assert result["satisfied"] is True
    assert result["polls"] == 1
    assert result["expectations"]["expectations_met"] is True
    assert result["observation"]
    session.close()


def test_session_wait_for_polls_until_change(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.drop_after = backend.snapshots + 2
        result = session.wait_for(
            {"control_removed": "tree:agenttoolstogglebutton"},
            timeout=2.0,
            poll=0.01,
        )

    assert result["status"] == "ok"
    assert result["satisfied"] is True
    assert result["polls"] >= 2
    session.close()


def test_session_wait_for_timeout_reports_final_observation(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.wait_for(
            {"window_opened": "Nope"}, timeout=0.2, poll=0.05
        )

    assert result["status"] == "timeout"
    assert result["satisfied"] is False
    assert result["polls"] >= 1
    assert result["expectations"]["expectations_met"] is False
    assert result["observation"]
    assert result["elapsed"] >= 0.2
    session.close()


def test_session_wait_for_requires_scene(tmp_path):
    session = _session(tmp_path, FakeBackend())

    with pytest.raises(ScriptError):
        session.wait_for({"window_opened": "Nope"}, timeout=0.1)
    with pytest.raises(ScriptError):
        session.wait_for(None, timeout=0.1)
    session.close()


def test_export_completion_probe_waits_for_stability(tmp_path):
    target = tmp_path / "report.json"
    target.write_bytes(b"{}")
    watch = ExportCompletion(
        {"path": str(target), "min_age": 0.0, "max_age": 30.0}
    )

    first = watch.probe()
    second = watch.probe()

    assert first["satisfied"] is False
    assert first["seen_stable"] == 1
    assert second["satisfied"] is True
    assert second["seen_stable"] == 2
    assert second["path"] == str(target)
    assert second["size"] == 2


def test_export_completion_probe_growth_resets_stability(tmp_path):
    target = tmp_path / "report.json"
    target.write_bytes(b"{}")
    watch = ExportCompletion(
        {"path": str(target), "min_age": 0.0, "max_age": 30.0}
    )
    watch.probe()

    target.write_bytes(b'{"growing": true}')
    grown = watch.probe()
    settled = watch.probe()

    assert grown["satisfied"] is False
    assert grown["seen_stable"] == 1
    assert settled["satisfied"] is True


def test_export_completion_probe_min_age_gates(tmp_path):
    target = tmp_path / "report.json"
    target.write_bytes(b"{}")
    watch = ExportCompletion(
        {"path": str(target), "min_age": 60.0, "max_age": 300.0}
    )

    fresh = watch.probe()
    assert fresh["satisfied"] is False  # too new, however stable

    old = time.time() - 120
    os.utime(target, (old, old))
    aged = watch.probe()
    assert aged["satisfied"] is False  # mtime moved: stability restarts
    assert watch.probe()["satisfied"] is True


def test_export_completion_probe_glob_tracks_newest(tmp_path):
    older = tmp_path / "a.json"
    newer = tmp_path / "b.json"
    older.write_bytes(b"{}")
    newer.write_bytes(b"1234")
    old = time.time() - 60
    os.utime(older, (old, old))
    watch = ExportCompletion(
        {
            "glob": str(tmp_path / "*.json"),
            "min_age": 0.0,
            "max_age": 30.0,
        }
    )

    probe = watch.probe()

    assert probe["path"] == str(newer)
    assert probe["size"] == 4


def test_export_completion_probe_rejects_stale_leftover(tmp_path):
    # With no session-action boundary or explicit max_age, every file that
    # predates the watcher is a leftover, however recently it was written.
    target = tmp_path / "report.json"
    target.write_bytes(b"{}")
    old = time.time() - 3600
    os.utime(target, (old, old))
    watch = ExportCompletion({"path": str(target), "min_age": 0.0})

    first = watch.probe()
    second = watch.probe()

    assert first["satisfied"] is False
    assert second["satisfied"] is False
    assert second["fresh"] is False
    assert second["freshness_source"] == "wait_started"


def test_export_completion_probe_rejects_recent_preexisting_file(tmp_path):
    target = tmp_path / "report.json"
    target.write_bytes(b"{}")
    recent = time.time() - 5
    os.utime(target, (recent, recent))

    watch = ExportCompletion({"path": str(target), "min_age": 0.0})

    assert watch.probe()["satisfied"] is False
    probe = watch.probe()
    assert probe["fresh"] is False
    assert probe["seen_stable"] == 0


def test_export_completion_probe_stale_leftover_until_rewritten(tmp_path):
    target = tmp_path / "report.json"
    target.write_bytes(b"{}")
    old = time.time() - 3600
    os.utime(target, (old, old))
    watch = ExportCompletion({"path": str(target), "min_age": 0.0})
    watch.probe()

    target.write_bytes(b"{}")  # same size — only the mtime moves
    rewritten = watch.probe()
    settled = watch.probe()

    assert rewritten["fresh"] is True
    assert rewritten["satisfied"] is False  # mtime moved: stability restarts
    assert settled["satisfied"] is True


def test_export_completion_probe_max_age_zero_is_strict(tmp_path):
    target = tmp_path / "report.json"
    target.write_bytes(b"{}")
    watch = ExportCompletion(
        {"path": str(target), "min_age": 0.0, "max_age": 0.0}
    )

    # Written before the wait started: never counts, however stable.
    assert watch.probe()["satisfied"] is False

    target.write_bytes(b"{}")
    rewritten = watch.probe()
    assert rewritten["fresh"] is True
    assert watch.probe()["satisfied"] is True


def test_export_completion_probe_missing_file(tmp_path):
    watch = ExportCompletion(str(tmp_path / "nope.json"))

    probe = watch.probe()

    assert probe["satisfied"] is False
    assert probe["path"] is None
    assert probe["seen_stable"] == 0


def test_export_completion_invalid_specs_raise():
    with pytest.raises(ScriptError):
        ExportCompletion(42)
    with pytest.raises(ScriptError):
        ExportCompletion({})
    with pytest.raises(ScriptError):
        ExportCompletion({"path": "/a", "glob": "/b/*.json"})
    with pytest.raises(ScriptError):
        ExportCompletion({"path": "/a", "stable_polls": 0})
    with pytest.raises(ScriptError):
        ExportCompletion({"path": "/a", "min_age": -1})
    with pytest.raises(ScriptError):
        ExportCompletion({"path": "/a", "max_age": -1})


def test_session_wait_for_export_completed_only(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    target = tmp_path / "report.json"

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        session.act(
            {"type": "press_key", "key": "Escape"},
            observe=False,
            settle=0,
        )
        target.write_bytes(b"{}")
        result = session.wait_for(
            {"export_completed": {"path": str(target), "min_age": 0.0}},
            timeout=1.0,
            poll=0.05,
        )

    assert result["status"] == "ok"
    assert result["satisfied"] is True
    assert result["polls"] == 2  # default stable_polls: 2
    assert result["export"]["satisfied"] is True
    assert result["export"]["freshness_source"] == "last_action"
    assert result["export"]["path"] == str(target)
    entries = result["expectations"]["results"]
    assert [entry["expectation"] for entry in entries] == [
        f"export_completed: {target}"
    ]
    assert entries[0]["met"] is True
    session.close()


def test_session_wait_for_export_completed_timeout(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.wait_for(
            {"export_completed": str(tmp_path / "never.json")},
            timeout=0.2,
            poll=0.05,
        )

    assert result["status"] == "timeout"
    assert result["satisfied"] is False
    assert result["expectations"]["expectations_met"] is False
    assert result["export"]["satisfied"] is False
    assert result["export"]["path"] is None
    session.close()


def test_session_wait_for_export_completed_mixed_with_scene_key(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    target = tmp_path / "report.json"

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        session.act(
            {"type": "press_key", "key": "Escape"},
            observe=False,
            settle=0,
        )
        target.write_bytes(b"{}")
        backend.drop_controls = True
        result = session.wait_for(
            {
                "control_removed": "tree:agenttoolstogglebutton",
                "export_completed": {"path": str(target), "min_age": 0.0},
            },
            timeout=1.0,
            poll=0.05,
        )

    assert result["status"] == "ok"
    kinds = [
        entry["expectation"] for entry in result["expectations"]["results"]
    ]
    assert any(kind.startswith("control_removed") for kind in kinds)
    assert any(kind.startswith("export_completed") for kind in kinds)
    session.close()


def test_session_wait_for_export_completed_forces_poll_mode(tmp_path):
    backend = EventBackend()  # native stream active, but export forces polling
    session = _session(tmp_path, backend)
    target = tmp_path / "report.json"

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        session.act(
            {"type": "press_key", "key": "Escape"},
            observe=False,
            settle=0,
        )
        target.write_bytes(b"{}")
        result = session.wait_for(
            {"export_completed": {"path": str(target), "min_age": 0.0}},
            timeout=1.0,
            poll=0.05,
        )

    assert result["status"] == "ok"
    assert result["mode"] == "poll"
    session.close()


def test_session_wait_for_export_completed_invalid_spec_raises(tmp_path):
    session = _session(tmp_path, FakeBackend())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        with pytest.raises(ScriptError):
            session.wait_for({"export_completed": {}}, timeout=0.1)
    session.close()


def test_session_act_retry_succeeds_after_recover(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    attempts = iter([
        {
            "status": "error",
            "outcome": "not_applied",
            "error": "target blocked before dispatch",
            "expectations": {"expectations_met": False},
        },
        {
            "status": "ok",
            "outcome": "applied",
            "expectations": {"expectations_met": True},
        },
    ])
    session._act_once = lambda *_args, **_kwargs: next(attempts)
    session.recover = lambda **_kwargs: {
        "recovered": True, "dismissed": ["dialog"], "remaining": []
    }
    result = session.act(
        {"type": "press_key", "key": "Escape"},
        expect={"control_removed": "tree:agenttoolstogglebutton"},
        retry={"max": 1, "recover": True},
        settle=0,
    )

    assert result["status"] == "ok"
    assert result["expectations"]["expectations_met"] is True
    assert result["retries"] == 1
    assert len(result["attempts"]) == 2
    first, second = result["attempts"]
    assert first["expectations_met"] is False
    assert first["recover"]["recovered"] is True
    assert second["expectations_met"] is True
    session.close()


def test_session_act_retry_on_action_error(tmp_path):
    backend = FakeBackend()
    backend.fail_keys = 1
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "press_key", "key": "a"},
            retry={"max": 1, "recover": False},
            settle=0,
        )

    assert result["status"] == "ok"
    assert result["retries"] == 1
    statuses = [entry["status"] for entry in result["attempts"]]
    assert statuses == ["error", "ok"]
    session.close()


def test_session_unknown_outcome_observes_once_and_suppresses_replay(tmp_path):
    """An uncertain mutation is reconciled, never sent to the retry loop."""
    session = _session(tmp_path, FakeBackend())
    dispatches = []
    observations = []

    def uncertain_act(*_args, **_kwargs):
        dispatches.append(True)
        return {
            "status": "error",
            "outcome": "unknown",
            "error": "worker died after dispatch",
        }

    def reconcile_observe(**kwargs):
        observations.append(kwargs)
        return {"status": "ok", "revision": 17}

    session._act_once = uncertain_act
    session.observe = reconcile_observe

    result = session.act(
        {"type": "press_key", "key": "Return"},
        retry={"max": 3, "recover": True},
    )

    assert dispatches == [True]
    assert len(observations) == 1
    assert observations[0]["label"] == "unknown_action_reconcile"
    assert result["retries"] == 0
    assert result["attempts"] == [
        {
            "attempt": 1,
            "status": "error",
            "expectations_met": None,
            "replay_suppressed": True,
        }
    ]
    assert result["reconciliation"] == {
        "observed": True,
        "status": "ok",
        "revision": 17,
    }
    session.close()


def test_session_unknown_outcome_is_proven_by_changed_postcondition(tmp_path):
    session = _session(tmp_path, FakeBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    before = json.loads(json.dumps(session.scene))
    after = json.loads(json.dumps(before))
    after["nodes"]["tree:agenttoolstogglebutton"]["state"]["selected"] = True
    result = {
        "status": "error",
        "outcome": "unknown",
        "error": "worker died after dispatch",
        "expectations": {
            "expectations_met": True,
            "results": [],
        },
    }

    proved = session._promote_proven_unknown_outcome(
        result,
        expect={
            "state": {
                "tree:agenttoolstogglebutton.selected": True,
            }
        },
        before_scene=before,
        after_scene=after,
        target_id="tree:agenttoolstogglebutton",
    )

    assert proved is True
    assert result["status"] == "ok"
    assert result["dispatch_outcome"] == "unknown"
    assert result["outcome"] == "reconciled_applied"
    assert result["dispatch_error"] == "worker died after dispatch"
    assert result["reconciliation"] == {
        "observed": True,
        "proved": True,
        "proof": "explicit postcondition changed from unmet to met",
        "expectations_met": True,
        "before_expectations_met": False,
    }
    session.close()


def test_session_unknown_outcome_is_not_proven_by_preexisting_postcondition(
    tmp_path,
):
    session = _session(tmp_path, FakeBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    before = json.loads(json.dumps(session.scene))
    before["nodes"]["tree:agenttoolstogglebutton"]["state"]["selected"] = True
    result = {
        "status": "error",
        "outcome": "unknown",
        "error": "worker died after dispatch",
        "expectations": {
            "expectations_met": True,
            "results": [],
        },
    }

    proved = session._promote_proven_unknown_outcome(
        result,
        expect={
            "state": {
                "tree:agenttoolstogglebutton.selected": True,
            }
        },
        before_scene=before,
        after_scene=before,
        target_id="tree:agenttoolstogglebutton",
    )

    assert proved is False
    assert result["status"] == "error"
    assert result["outcome"] == "unknown"
    assert result["reconciliation"]["proved"] is False
    session.close()


def _toplevel_apps(pid, *titles):
    return [{
        "pid": pid,
        "top_levels": [
            {"title": title, "role": "dialog" if index else "window",
             "atspi_root": 0, "atspi_path": [index]}
            for index, title in enumerate(titles)
        ],
    }]


def _lost_ack_result():
    return {
        "status": "error",
        "outcome": "unknown",
        "error": "click failed: Did not receive a reply",
        "expectations": {
            "expectations_met": False,
            "results": [{"expectation": "window_opened: True", "met": False,
                         "actual": [], "scope": "attached_window",
                         "reason": "judged inside the attached window"}],
        },
    }


def test_lost_ack_is_reconciled_by_a_new_toplevel_and_window_create(tmp_path):
    """A menu item whose modal holds the DoAction reply (the FeatherPad
    Save As dialog): the dialog listed after dispatch plus the journal's
    window:create resolve the click, and the window_opened check with it."""
    backend = FakeBackend()
    backend._atspi_pid = 42
    backend._available_atspi_apps = lambda: _toplevel_apps(42, "Editor")
    session = _session(tmp_path, backend)
    before = session._attached_toplevel_inventory()
    backend._available_atspi_apps = lambda: _toplevel_apps(42, "Editor", "Save as...")
    session.event_journal.read = lambda since, limit=500: {
        "events": [{"revision": since + 1, "type": "window:create"}]
    }
    result = _lost_ack_result()

    proved = session._reconcile_lost_ack_against_toplevels(
        result, toplevels_before=before, revision_before=3,
        expect={"window_opened": True},
    )

    assert proved is True
    assert result["status"] == "ok"
    assert result["outcome"] == "reconciled_applied"
    assert result["dispatch_outcome"] == "unknown"
    assert result["dispatch_error"] == "click failed: Did not receive a reply"
    assert result["reconciliation"]["verified_by"] == "toplevel_inventory"
    assert [w["title"] for w in result["reconciliation"]["windows_opened"]] == ["Save as..."]
    assert result["expectations"]["expectations_met"] is True
    check = result["expectations"]["results"][0]
    assert check["met"] is True and check["scope"] == "toplevel_inventory"
    assert "reason" not in check
    session.close()


def test_lost_ack_retries_the_inventory_the_wedged_dispatch_denied(tmp_path):
    """A failed inventory read is not an empty desktop.

    Measured model-free on a GTK3 chooser enumerating 153 files: the click
    that lost its acknowledgement is the same one that wedged the AT-SPI
    worker, so the first read after it raises. Swallowing that into `[]`
    concluded no window had opened while `windows` listed the dialog on the
    next call. The read is retried once after the stream is re-established.
    """
    backend = FakeBackend()
    backend._atspi_pid = 42
    backend._available_atspi_apps = lambda: _toplevel_apps(42, "Editor")
    session = _session(tmp_path, backend)
    before = session._attached_toplevel_inventory()

    reads = []

    def wedged_then_recovered():
        reads.append(1)
        if len(reads) == 1:
            raise RuntimeError("a11y worker error during 'backend_call'")
        return _toplevel_apps(42, "Editor", "Open file...")

    backend._available_atspi_apps = wedged_then_recovered
    session.event_journal.read = lambda since, limit=500: {
        "events": [{"revision": since + 1, "type": "window:create"}]
    }
    result = _lost_ack_result()

    proved = session._reconcile_lost_ack_against_toplevels(
        result, toplevels_before=before, revision_before=3,
        expect={"window_opened": True},
    )

    assert proved is True
    assert result["outcome"] == "reconciled_applied"
    assert [w["title"] for w in result["reconciliation"]["windows_opened"]] == ["Open file..."]
    assert len(reads) == 2
    session.close()


def test_lost_ack_stays_unknown_when_the_inventory_never_reads(tmp_path):
    """Two failed reads are an honest unknown, never a reconciliation."""
    backend = FakeBackend()
    backend._atspi_pid = 42
    backend._available_atspi_apps = lambda: _toplevel_apps(42, "Editor")
    session = _session(tmp_path, backend)
    before = session._attached_toplevel_inventory()

    def always_wedged():
        raise RuntimeError("a11y worker error during 'backend_call'")

    backend._available_atspi_apps = always_wedged
    result = _lost_ack_result()

    proved = session._reconcile_lost_ack_against_toplevels(
        result, toplevels_before=before, revision_before=3, expect=None,
    )

    assert proved is False
    assert result["outcome"] == "unknown"
    assert "reconciliation" not in result
    session.close()


def test_lost_ack_reconciles_a_listed_toplevel_with_no_window_create(tmp_path):
    """An in-process alert registers as a toplevel and emits no create event.

    Measured model-free on FeatherPad's unsaved-changes alert: requiring
    both signals left a listed dialog unreconciled and latched the terminal
    stop before `recover` could reach it.
    """
    backend = FakeBackend()
    backend._atspi_pid = 42
    backend._available_atspi_apps = lambda: _toplevel_apps(42, "Editor")
    session = _session(tmp_path, backend)
    before = session._attached_toplevel_inventory()
    backend._available_atspi_apps = lambda: _toplevel_apps(42, "Editor", "FeatherPad")
    session.event_journal.read = lambda since, limit=500: {"events": []}
    result = _lost_ack_result()

    assert session._reconcile_lost_ack_against_toplevels(
        result, toplevels_before=before, revision_before=3, expect=None,
    ) is True
    assert result["outcome"] == "reconciled_applied"
    assert result["reconciliation"]["window_create_events"] == 0
    assert "no window:create" in result["reconciliation"]["proof"]
    session.close()


def test_lost_ack_stays_unknown_when_no_toplevel_appeared(tmp_path):
    """The inventory diff is the evidence; an event alone is not."""
    backend = FakeBackend()
    backend._atspi_pid = 42
    backend._available_atspi_apps = lambda: _toplevel_apps(42, "Editor")
    session = _session(tmp_path, backend)
    before = session._attached_toplevel_inventory()
    session.event_journal.read = lambda since, limit=500: {
        "events": [{"type": "window:create"}]
    }
    result = _lost_ack_result()

    assert session._reconcile_lost_ack_against_toplevels(
        result, toplevels_before=before, revision_before=3, expect=None,
    ) is False
    assert result["outcome"] == "unknown" and result["status"] == "error"
    session.close()


def test_lost_ack_is_never_reconciled_without_a_pre_dispatch_inventory(tmp_path):
    """An unread inventory is not an empty one."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    assert session._attached_toplevel_inventory() is None
    result = _lost_ack_result()
    assert session._reconcile_lost_ack_against_toplevels(
        result, toplevels_before=None, revision_before=3, expect=None,
    ) is False
    assert result["outcome"] == "unknown"
    session.close()


def test_lost_ack_is_not_reconciled_from_an_application_listed_without_its_toplevels(tmp_path):
    """On the reconciliation side. The read before the dispatch
    listed the attached application as ``unresponsive`` with the one
    toplevel it got to; the read after it is whole and shows a dialog. The
    dialog may have been there all along: a toplevel "absent before" is
    only evidence when the read before looked."""
    backend = FakeBackend()
    backend._atspi_pid = 42
    partly_read = _toplevel_apps(42, "Editor")
    partly_read[0]["read"] = "unresponsive"
    backend._available_atspi_apps = lambda: partly_read
    session = _session(tmp_path, backend)
    before = session._attached_toplevel_inventory()
    assert before is None

    backend._available_atspi_apps = lambda: _toplevel_apps(42, "Editor", "Save as...")
    session.event_journal.read = lambda since, limit=500: {"events": []}
    result = _lost_ack_result()
    assert session._reconcile_lost_ack_against_toplevels(
        result, toplevels_before=before, revision_before=3, expect=None,
    ) is False
    assert result["outcome"] == "unknown" and result["status"] == "error"
    session.close()


def test_session_act_retry_suppresses_replay_after_applied_unmet_expectation(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "press_key", "key": "Escape"},
            expect={"window_opened": "Nope"},
            retry={"max": 2, "recover": False},
            settle=0,
        )

    assert result["expectations"]["expectations_met"] is False
    assert result["retries"] == 0
    assert len(result["attempts"]) == 1
    assert result["attempts"][0]["expectations_met"] is False
    assert result["attempts"][0]["replay_suppressed"] is True
    session.close()


def test_session_act_retry_requires_object(tmp_path):
    session = _session(tmp_path, FakeBackend())

    with pytest.raises(ScriptError):
        session.act({"type": "press_key", "key": "a"}, retry="yes")


def test_session_act_flake_retry_absorbs_a11y_worker_error(tmp_path):
    """The retry
    must also fire when the dispatch returns the AT-SPI
    worker-death class of error (`a11y worker error during
    'backend_call': RuntimeError: Control not found and no
    visual selector: …`). The pre-widening predicate only
    matched `wait condition failed`, so the retry never
    fired for `pin_message_round_trip::setup[2]`. With the
    widening, it absorbs on the second attempt and tags
    `flake_retry.absorbed = True`.
    """
    session = _session(tmp_path, FakeBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    attempts = []

    def flaked_act_once(action, **kwargs):
        attempts.append(action)
        if len(attempts) == 1:
            return {
                "status": "error",
                "outcome": "not_applied",
                "error": (
                    "a11y worker error during 'backend_call': "
                    "RuntimeError: Control not found and no "
                    "visual selector: automation_id='', "
                    "name='Pin message', role='button'"
                ),
                "action": action,
            }
        return {"status": "ok", "outcome": "applied", "action": action}

    session._act_once = flaked_act_once
    result = session.act({"type": "press_key", "key": "a"}, settle=0)

    assert result["status"] == "ok"
    assert result.get("flake_retry", {}).get("absorbed") is True
    assert len(result["flake_retry"]["attempts"]) == 1
    assert (
        result["flake_retry"]["attempts"][0]["backoff_ms"]
        in (500, 1500, 3000)
    )
    # 1 initial + 1 retry = 2 calls total
    assert len(attempts) == 2
    session.close()


def test_session_act_does_not_flake_retry_typed_application_refusal(
    tmp_path,
    monkeypatch,
):
    """A proven app refusal is final, not a worker-race retry candidate."""
    monkeypatch.setattr("time.sleep", lambda *_args, **_kwargs: None)
    session = _session(tmp_path, FakeBackend())
    dispatches = []

    def refused(action, **_kwargs):
        dispatches.append(action)
        return {
            "status": "error",
            "outcome": "not_applied",
            "error": (
                "a11y worker error during 'backend_call': "
                "ActionRefusedError: AT-SPI action was refused before dispatch"
            ),
            "action": action,
        }

    session._act_once = refused
    result = session.act({"type": "press_key", "key": "a"}, settle=0)

    assert result["outcome"] == "not_applied"
    assert len(dispatches) == 1
    assert "flake_retry" not in result
    session.close()


def test_session_act_never_flake_retries_unknown_mutation(tmp_path, monkeypatch):
    """An uncertain worker failure is reconciled, never redispatched."""
    monkeypatch.setattr("time.sleep", lambda *_args, **_kwargs: None)
    session = _session(tmp_path, FakeBackend())
    dispatches = []

    def uncertain(action, **_kwargs):
        dispatches.append(action)
        return {
            "status": "error",
            "outcome": "unknown",
            "error": "a11y worker error during backend_call",
            "action": action,
        }

    session._act_once = uncertain
    session.observe = lambda **_kwargs: {"status": "ok", "revision": 1}
    result = session.act({"type": "press_key", "key": "a"}, settle=0)

    assert result["outcome"] == "unknown"
    assert len(dispatches) == 1
    assert result["reconciliation"]["observed"] is True
    assert "flake_retry" not in result
    session.close()


def test_session_act_flake_retry_requires_fresh_observation(tmp_path, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_args, **_kwargs: None)
    session = _session(tmp_path, FakeBackend())
    dispatches = []

    def transient(action, **_kwargs):
        dispatches.append(action)
        return {
            "status": "error",
            "outcome": "not_applied",
            "error": "wait condition failed",
            "action": action,
        }

    session._act_once = transient

    def unavailable(**_kwargs):
        raise RuntimeError("provider unavailable")

    session.observe = unavailable
    result = session.act({"type": "press_key", "key": "a"}, settle=0)

    assert len(dispatches) == 1
    assert result["status"] == "error"
    assert result["flake_retry"]["stopped"] == "fresh_observation_failed"
    session.close()


def test_session_act_flake_retry_reobserves_on_a11y_worker_error(tmp_path):
    """When the failing
    error class is AT-SPI worker-death (not the pure
    `wait condition failed` race), an `observe()` call must
    fire between attempts so the watcher can re-attach and
    the next attempt resolves against a fresh scene. Without
    this, retry runs on the stale scene and just repeats the
    same `Control not found` error.
    """
    from src import session_act

    session = _session(tmp_path, FakeBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    # Every step of the retry protocol, in the order production issued it.
    trace = []
    observe_calls = []

    def tracking_observe(**kwargs):
        observe_calls.append(kwargs.get("label", "?"))
        revision = 1 + len(observe_calls)
        trace.append(("observe", kwargs.get("label", "?"), revision))
        return {"status": "ok", "revision": revision}

    session.observe = tracking_observe

    attempts = []
    worker_error = (
        "a11y worker error during 'backend_call': "
        "Control not found and no visual selector"
    )

    def flaked_act_once(action, **kwargs):
        attempts.append(action)
        trace.append(("dispatch", len(attempts)))
        if len(attempts) <= 2:
            return {
                "status": "error",
                "outcome": "not_applied",
                "error": worker_error,
                "action": action,
            }
        return {"status": "ok", "outcome": "applied", "action": action}

    session._act_once = flaked_act_once

    # Both closures above are synchronous, so nothing here depends on the
    # backoff elapsing. Record the requested backoff instead of sleeping it:
    # only `src.session_act`'s own `time` binding, only on this thread, only
    # for this one act call. Clocks and every other `time` use stay real.
    acting_thread = threading.get_ident()

    class BackoffRecorder:
        def __getattr__(self, name):
            return getattr(time, name)

        def sleep(self, seconds):
            if threading.get_ident() != acting_thread:
                return time.sleep(seconds)
            trace.append(("backoff", seconds))

    with patch.object(session_act, "time", BackoffRecorder()):
        result = session.act({"type": "press_key", "key": "a"}, settle=0)
    # The recorder must not outlive the act call (teardown, later tests).
    assert session_act.time is time

    assert result["status"] == "ok"
    # Two failed retries each preceded by a `flake_retry_reobserve`
    # — one observe fires before each retry attempt that follows a
    # worker-death-class failure. With our test fixture failing
    # twice and succeeding on the third try, that's 2 reobserves.
    assert observe_calls.count("flake_retry_reobserve") == 2
    assert len(attempts) == 3
    assert result["flake_retry"]["absorbed"] is True
    # Each retry requests its backoff, then reobserves, then dispatches -
    # no step missing, added or reordered.
    assert trace == [
        ("dispatch", 1),
        ("backoff", 0.5),
        ("observe", "flake_retry_reobserve", 2),
        ("dispatch", 2),
        ("backoff", 1.5),
        ("observe", "flake_retry_reobserve", 3),
        ("dispatch", 3),
    ]
    assert result["flake_retry"] == {
        "absorbed": True,
        "attempts": [
            {"backoff_ms": 500, "status": "error", "error": worker_error},
            {"backoff_ms": 1500, "status": "ok", "error": None},
        ],
    }
    session.close()


def test_session_act_flake_retry_reobserves_on_pure_wait_failure(tmp_path):
    """For the
    `wait condition failed` case the retry MUST also
    reobserve between attempts. Live evidence showed the
    same scenario's failure surfaces as `wait condition
    failed` AND as a11y worker death between runs — the
    underlying cause is the worker restarting on the
    `wait_query` poll, so reobserving gives the next
    attempt a fresh scene. (Originally we had a fast path
    that skipped reobserve here; the live campaign
    proved the fast path is wrong.)
    """
    from src import session_act

    session = _session(tmp_path, FakeBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    # Every step of the retry protocol, in the order production issued it.
    trace = []
    observe_calls = []

    def tracking_observe(**kwargs):
        observe_calls.append(kwargs.get("label", "?"))
        revision = 1 + len(observe_calls)
        trace.append(("observe", kwargs.get("label", "?"), revision))
        return {"status": "ok", "revision": revision}

    session.observe = tracking_observe

    attempts = []

    def flaked_act_once(action, **kwargs):
        attempts.append(action)
        trace.append(("dispatch", len(attempts)))
        if len(attempts) == 1:
            return {
                "status": "error",
                "outcome": "not_applied",
                "error": "wait condition failed",
                "action": action,
            }
        return {"status": "ok", "outcome": "applied", "action": action}

    session._act_once = flaked_act_once

    # Both closures above are synchronous, so nothing here depends on the
    # backoff elapsing. Record the requested backoff instead of sleeping it:
    # only `src.session_act`'s own `time` binding, only on this thread, only
    # for this one act call. Clocks and every other `time` use stay real.
    acting_thread = threading.get_ident()

    class BackoffRecorder:
        def __getattr__(self, name):
            return getattr(time, name)

        def sleep(self, seconds):
            if threading.get_ident() != acting_thread:
                return time.sleep(seconds)
            trace.append(("backoff", seconds))

    with patch.object(session_act, "time", BackoffRecorder()):
        result = session.act({"type": "press_key", "key": "a"}, settle=0)
    # The recorder must not outlive the act call (teardown, later tests).
    assert session_act.time is time

    assert result["status"] == "ok"
    assert result["flake_retry"]["absorbed"] is True
    # The mid-loop reobserve fires exactly once for the
    # single failing attempt.
    assert observe_calls.count("flake_retry_reobserve") == 1
    # The single retry requests its backoff, then reobserves, then
    # dispatches - no step missing, added or reordered.
    assert trace == [
        ("dispatch", 1),
        ("backoff", 0.5),
        ("observe", "flake_retry_reobserve", 2),
        ("dispatch", 2),
    ]
    assert result["flake_retry"] == {
        "absorbed": True,
        "attempts": [{"backoff_ms": 500, "status": "ok", "error": None}],
    }
    session.close()


def test_session_act_flake_retry_three_attempts_on_wait_failure(tmp_path):
    """Bump the backoff
    tuple from (500, 1500) to (500, 1500, 3000) and verify
    three retries are attempted for the D4-shaped
    `wait condition failed` flake (Avalonia nav times).
    """
    from src import session_act

    session = _session(tmp_path, FakeBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    # Every retry step in the order production issued it. Reobservations stay
    # real (tree read, capture, OCR, scene, bundle); this only records them.
    trace = []
    real_observe = session.observe

    def tracking_observe(**kwargs):
        summary = real_observe(**kwargs)
        snapshots, bundles = session.backend.snapshots, session.observation_count
        trace.append(("observe", kwargs.get("label"), snapshots, bundles))
        return summary

    session.observe = tracking_observe

    attempts = []

    def flaked_act_once(action, **kwargs):
        attempts.append(action)
        trace.append(("dispatch", len(attempts)))
        if len(attempts) <= 3:
            return {
                "status": "error",
                "outcome": "not_applied",
                "error": "wait condition failed",
                "action": action,
            }
        return {"status": "ok", "outcome": "applied", "action": action}

    session._act_once = flaked_act_once

    # Dispatch is a synchronous stand-in and FakeBackend does not change with
    # time: record the requested backoff instead of sleeping it - only in
    # `src.session_act`'s own `time` binding, on this thread, for this act.
    acting_thread = threading.get_ident()

    class BackoffRecorder:
        def __getattr__(self, name):
            return getattr(time, name)

        def sleep(self, seconds):
            if threading.get_ident() != acting_thread:
                return time.sleep(seconds)
            trace.append(("backoff", seconds))

    with patch.object(session_act, "time", BackoffRecorder()):
        result = session.act({"type": "press_key", "key": "a"}, settle=0)
    # The recorder must not outlive the act call (teardown, later tests).
    assert session_act.time is time

    assert result["status"] == "ok"
    assert result["flake_retry"]["absorbed"] is True
    assert len(result["flake_retry"]["attempts"]) == 3
    backoffs = [
        a["backoff_ms"] for a in result["flake_retry"]["attempts"]
    ]
    assert backoffs == [500, 1500, 3000]
    # 1 initial + 3 retries = 4 calls
    assert len(attempts) == 4
    # Each retry: requested backoff, then a fresh real observation (one more
    # tree snapshot and bundle), then dispatch - nothing missing or reordered.
    assert trace == [
        ("dispatch", 1),
        ("backoff", 0.5),
        ("observe", "flake_retry_reobserve", 2, 2),
        ("dispatch", 2),
        ("backoff", 1.5),
        ("observe", "flake_retry_reobserve", 3, 3),
        ("dispatch", 3),
        ("backoff", 3.0),
        ("observe", "flake_retry_reobserve", 4, 4),
        ("dispatch", 4),
    ]
    transient = {"status": "error", "error": "wait condition failed"}
    assert result["flake_retry"] == {"absorbed": True, "attempts": [
        {"backoff_ms": 500, **transient},
        {"backoff_ms": 1500, **transient},
        {"backoff_ms": 3000, "status": "ok", "error": None},
    ]}
    session.close()


def test_session_act_flake_retry_disabled_with_env(monkeypatch, tmp_path):
    """VTCU_FLAKE_RETRY=0 still disables
    the entire retry path. Sanity-check that the env gate
    survived the predicate widening.
    """
    monkeypatch.setenv("VTCU_FLAKE_RETRY", "0")
    session = _session(tmp_path, FakeBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    attempts = []

    def flaked_act_once(action, **kwargs):
        attempts.append(action)
        return {
            "status": "error",
            "error": "a11y worker error during 'backend_call': gone",
            "action": action,
        }

    session._act_once = flaked_act_once
    result = session.act({"type": "press_key", "key": "a"}, settle=0)

    assert result["status"] == "error"
    assert "flake_retry" not in result
    # Only the initial attempt ran; no retries.
    assert len(attempts) == 1
    session.close()


def test_session_brief_fresh_session(tmp_path):
    session = _session(tmp_path, FakeBackend())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.brief()

    assert result["window"]["title"] == "VulcansTrace"
    assert result["recent"] == []
    assert result["pending"] == {
        "dialogs": 0,
        "popups": 0,
        "occluded": 0,
        "scene_stale": False,
    }
    assert result["selector_count"] == 0
    assert result["actions"] == 0
    assert result["observations"] == 1
    assert result["known_windows"] >= 1
    session.close()


def test_session_brief_reports_recent_acts(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        first = session.act(
            {"type": "press_key", "key": "a"},
            expect={"control_added": "Nope"},
            settle=0,
        )
        backend.fail_keys = 1
        session.act(
            {"type": "press_key", "key": "b"},
            retry={"max": 1, "recover": False},
            settle=0,
        )
        brief = session.brief()
        latest = session.brief(acts=1)

    assert first["status"] == "ok"
    recent = brief["recent"]
    assert [entry["command"] for entry in recent] == ["act", "act"]
    assert recent[0]["type"] == "press_key"
    assert recent[0]["status"] == "ok"
    assert recent[0]["expectations_met"] is False
    assert "retries" not in recent[0]
    assert recent[1]["retries"] == 1
    assert "expectations_met" not in recent[1]
    assert latest["recent"] == [recent[1]]
    session.close()


def test_session_brief_records_recover_and_wait_for(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.extra_windows = [
            _dialog("0x999", "Confirm", focused=True, transient_for="0x123")
        ]
        session.recover()
        backend.drop_controls = True
        session.wait_for(
            {"control_removed": "tree:agenttoolstogglebutton"},
            timeout=1.0,
            poll=0.05,
        )
        brief = session.brief()

    recent = brief["recent"]
    assert [entry["command"] for entry in recent] == ["recover", "wait_for"]
    assert recent[0]["recovered"] is True
    assert recent[0]["dismissed"] == 1
    assert recent[0]["remaining"] == 0
    assert recent[1]["satisfied"] is True
    assert recent[1]["polls"] == 1
    session.close()


def test_session_brief_via_process(tmp_path):
    session = _session(tmp_path, FakeBackend())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.process({"command": "brief", "acts": 3})

    assert result["window"]["title"] == "VulcansTrace"
    assert result["recent"] == []
    with pytest.raises(ScriptError, match="brief"):
        session.process({"command": "nope"})
    session.close()
    session.close()

def test_navigation_brief_retained_is_deterministic_without_backend_work(
    tmp_path,
):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    def forbidden(*_args, **_kwargs):
        raise AssertionError("retained navigation brief touched the backend")

    backend.get_window_info = forbidden
    backend.list_windows = forbidden
    backend.screenshot_region = forbidden
    backend.snapshot_tree = forbidden
    first = session.process({"command": "brief", "navigation": {}})
    second = session.process({"command": "brief", "navigation": {}})

    assert first == second
    assert first["schema"] == NAVIGATION_BRIEF_SCHEMA
    assert first["router"]["kind"] == "local"
    assert first["router"]["freshness"]["probes"] == []
    assert first["scene"]["freshness"] == "retained_current"
    assert first["budget"]["actual_bytes"] == len(canonical_json_bytes(first))
    assert first["blocker"]["scope"]["window_identity"] == "0x123"
    _ = validate_navigation_payload(NAVIGATION_BRIEF_SCHEMA, first)
    session.close()


def test_navigation_brief_fresh_probes_are_explicit_and_read_only(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    class WatcherProbe:
        active = True
        generation = 7
        state = "active"

        def __init__(self):
            self.health_calls = 0

        def health(self):
            self.health_calls += 1
            return {
                "active": True,
                "generation": self.generation,
                "state": self.state,
            }

        def stop(self):
            self.active = False

    watcher = WatcherProbe()
    session._event_watcher = watcher
    inventory_calls = 0
    original_list_windows = backend.list_windows

    def list_windows():
        nonlocal inventory_calls
        inventory_calls += 1
        return original_list_windows()

    def forbidden(*_args, **_kwargs):
        raise AssertionError("fresh navigation brief performed hidden work")

    backend.list_windows = list_windows
    backend.get_window_info = forbidden
    backend.screenshot_region = forbidden
    backend.snapshot_tree = forbidden
    snapshots_before = backend.snapshots
    actions_before = session.action_count
    result = session.process(
        {
            "command": "brief",
            "navigation": {
                "fresh": True,
                "max_fresh_probes": 2,
            },
        }
    )

    assert result["schema"] == NAVIGATION_BRIEF_SCHEMA
    assert result["router"]["freshness"]["class"] == "fresh"
    assert result["router"]["freshness"]["probes"] == [
        {
            "generation": 7,
            "name": "native_watcher_health",
            "status": "ok",
        },
        {
            "count": 1,
            "name": "window_inventory",
            "status": "ok",
        },
    ]
    assert watcher.health_calls == 1
    assert inventory_calls == 1
    assert backend.snapshots == snapshots_before
    assert session.action_count == actions_before
    _ = validate_navigation_payload(NAVIGATION_BRIEF_SCHEMA, result)
    session.close()


def test_session_type_enters_text_and_records(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"},
            text="hello agent",
            settle=0,
        )
        recent = [e for e in session.brief()["recent"] if e["command"] == "type"]

    assert result["status"] == "ok"
    assert result["target"] == "tree:agentqueryinput"
    assert backend.text_value == "hello agent"
    assert result["enter"]["verified"] is True
    assert result["enter"]["verification"] == "control_value"
    assert result["submit"] is None
    assert len(recent) == 1
    assert recent[0]["target"] == "tree:agentqueryinput"
    assert recent[0]["submitted"] is False
    session.close()


def test_session_entry_only_type_observes_when_requested(tmp_path) -> None:
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"},
            text="fresh filter",
            settle=0,
        )

    assert result["status"] == "ok"
    assert result["observation"]["status"] == "ok"
    assert backend.snapshots == 2
    session.close()


def test_session_type_submit_button(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"},
            text="/logdiffdemo",
            submit={"button": {"name": "agent tools"}},
            expect={"control_added": "nothing-really"},
            settle=0,
        )
        recent = [e for e in session.brief()["recent"] if e["command"] == "type"]

    assert result["status"] == "ok"
    assert result["submit"]["kind"] == "button"
    assert backend.click_calls  # the submit button was clicked
    assert result["expectations"] is not None
    assert result["expectations"]["expectations_met"] is False
    assert recent[0]["submitted"] is True
    session.close()


def test_session_type_submit_key(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"},
            text="hi",
            submit={"key": "Return"},
            settle=0,
        )

    assert result["status"] == "ok"
    assert result["submit"]["kind"] == "key"
    assert "Return" in backend.key_calls
    session.close()


def test_session_type_submit_key_with_expect(tmp_path):
    """Key submit forwards expect and records the verdict in history."""
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"},
            text="/logdiffdemo",
            submit={"key": "Return"},
            expect={"control_added": "nothing-really"},
            settle=0,
        )
        recent = [e for e in session.brief()["recent"] if e["command"] == "type"]

    assert result["status"] == "ok"
    assert result["submit"]["kind"] == "key"
    assert "Return" in backend.key_calls
    assert result["expectations"] is not None
    assert result["expectations"]["expectations_met"] is False
    assert recent[0]["expectations_met"] is False
    session.close()


def test_session_type_submit_query_uses_post_entry_scene(tmp_path):
    """Entering text can rename the submit button (composer Chat↔Analyze
    flip); the submit query must resolve against the post-entry UI."""
    backend = FakeBackend()
    backend.with_input = True
    backend.renaming_submit = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"},
            text="Jul 22 10:00:01 h kernel: x\n"
            "Jul 22 10:00:02 h kernel: y\n"
            "Jul 22 10:00:03 h kernel: z",
            submit={"button": {"name": "Analyze"}},
            settle=0,
        )

    assert result["status"] == "ok"
    assert result["submit"]["kind"] == "button"
    assert result["submit"]["result"]["status"] == "ok"
    assert backend.click_calls  # the renamed button was found and clicked
    session.close()


def test_session_type_submit_query_rejects_stale_name(tmp_path):
    """A submit query for the PRE-entry button name must fail honestly
    (no stale click) once the entry renamed the button."""
    backend = FakeBackend()
    backend.with_input = True
    backend.renaming_submit = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"},
            text="hi",
            submit={"button": {"name": "Chat"}},
            settle=0,
        )

    assert result["status"] == "error"
    assert not backend.click_calls  # nothing was clicked on a stale scene
    session.close()


class _FailingClickBackend(FakeBackend):
    """The submit button's click fails before any effect."""

    def click(self, **selector):
        self.click_calls.append(selector)
        raise InputError("the submit button vanished", outcome="not_applied")


def test_a_failed_submit_names_its_stage_its_code_and_a_way_forward(tmp_path):
    """A submit click that failed after the text landed must surface the
    stage, the real reason and the remaining move - never a bare "command
    failed with status 'error'" that an agent cannot act on."""
    backend = _FailingClickBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"},
            text="hi",
            submit={"button": {"name": "Agent Tools", "role": "button"}},
            settle=0,
        )

    assert result["status"] == "error"
    assert result["enter"]["verified"] is True
    assert result["error"].startswith("submit failed")
    assert "the submit button vanished" in result["error"]
    assert result["next"]["command"] == "act"
    assert result["next"]["arguments"]["action"]["type"] == "click_target"
    assert result["next"]["arguments"]["action"]["query"] == {
        "name": "Agent Tools", "role": "button",
    }
    assert "command failed with status" not in json.dumps(result)
    session.close()


def test_an_unbound_submit_button_dispatches_only_its_semantic_fields(tmp_path):
    """A submit button admission could not bind (the entry renamed it)
    admits the button's semantic fields only: the dispatch presents exactly
    those, never locators the grant does not fix."""
    backend = FakeBackend()
    backend.with_input = True
    backend.renaming_submit = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"},
            text="hi",
            submit={"button": {"name": "Analyze", "role": "button"}},
            settle=0,
        )

    assert result["status"] == "ok"
    (click,) = backend.click_calls
    assert click == {"name": "Analyze", "role": "button"}
    session.close()


def test_session_type_keyboard_fallback_requires_fresh_readback(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    backend.focused_control = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    def failed_semantic_enter(action, **_kwargs):
        assert action["type"] == "enter_text"
        return {"status": "error", "outcome": "not_applied", "error": "no control"}

    session._act_once = failed_semantic_enter
    original_observe = session.observe

    def observe_with_readback(**kwargs):
        result = original_observe(**kwargs)
        node = (session.scene or {}).get("nodes", {}).get("tree:agentqueryinput")
        assert node is not None
        node["value"] = backend.text_value
        return result

    session.observe = observe_with_readback
    result = session.type(
        target="tree:agentqueryinput", text="fallback text", settle=0,
    )

    assert result["status"] == "ok"
    assert result["enter"]["verified"] is True
    assert result["enter"]["keyboard_fallback"] is True
    assert backend.text_value == "fallback text"
    session.close()


def test_session_type_keyboard_fallback_append_sends_the_caret_to_the_end_first(tmp_path):
    """Keystrokes land at the caret, so an append moves it to the end of the
    value before it types; a replacement clears the field instead."""
    backend = FakeBackend()
    backend.with_input = True
    backend.focused_control = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    session._act_once = lambda action, **_kwargs: {
        "status": "error", "outcome": "not_applied", "error": "no control",
    }
    sent = []
    press_key, type_text = backend.press_key, backend.type_text
    backend.press_key = lambda key="": sent.append(("key", key)) or press_key(key=key)
    backend.type_text = lambda text="": sent.append(("text", text)) or type_text(text=text)
    original_observe = session.observe

    def observe_with_readback(**kwargs):
        result = original_observe(**kwargs)
        session.scene["nodes"]["tree:agentqueryinput"]["value"] = backend.text_value
        return result

    session.observe = observe_with_readback
    result = session.type(
        target="tree:agentqueryinput", text=" more", replace=False, settle=0,
    )

    assert sent == [("key", "ctrl+End"), ("text", " more")]
    assert result["status"] == "ok" and result["enter"]["verified"] is True
    session.close()


def test_session_type_keyboard_fallback_observe_failure_is_unknown(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    backend.focused_control = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    session._act_once = lambda action, **_kwargs: {
        "status": "error", "outcome": "not_applied", "error": "no control",
    }

    def failed_observe(**_kwargs):
        raise RuntimeError("provider unavailable")

    session.observe = failed_observe
    result = session.type(
        target="tree:agentqueryinput", text="uncertain text", settle=0,
    )

    assert result["status"] == "unknown"
    assert result["enter"]["outcome"] == "unknown"
    assert "do not replay" in result["enter"]["error"]
    assert backend.text_value == "uncertain text"
    session.close()



def test_session_type_unverified_focus_refuses_keyboard_fallback_leaving_text_and_submit_untouched(tmp_path):
    """Behavioral regression: when focus is unverified / unavailable, semantic
    enter failure must NEVER fall back to raw keyboard injection or submit,
    leaving backend text, submit key, and coordinates completely untouched.
    """
    backend = FakeBackend()
    backend.with_input = True
    backend.focused_control = False  # target control does NOT have focus
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    def failed_semantic_enter(action, **_kwargs):
        assert action["type"] == "enter_text"
        return {"status": "error", "outcome": "not_applied", "error": "control not found"}

    session._act_once = failed_semantic_enter
    result = session.type(
        target="tree:agentqueryinput",
        text="should not land in new tab",
        submit={"key": "Return"},
        settle=0,
    )

    assert result["status"] == "error"
    assert result["enter"]["outcome"] == "not_applied"
    # Raw keyboard bytes were never dispatched:
    assert backend.text_value == ""
    # Submit key was never pressed:
    assert backend.key_calls == []
    # Coordinate pre-click was never attempted:
    assert backend.click_at_calls == []
    session.close()


def test_session_type_semantic_set_text_without_focus_refuses_submit_key(tmp_path):
    """Semantic set_text without focus is safe, but a following submit key
    must not hit whichever control currently owns keyboard focus.
    """
    backend = FakeBackend()
    backend.with_input = True
    backend.focused_control = False  # target does NOT hold keyboard focus
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    result = session.type(
        query={"name": "ask the security agent"},
        text="safe text write",
        submit={"key": "Return"},
        settle=0,
    )

    # Text was entered semantically via set_text without keyboard focus:
    assert backend.text_value == "safe text write"
    assert result["enter"]["outcome"] == "applied"
    # But submit key was REFUSED because target lacks keyboard focus. Only
    # the refused key is `not_applied`; the call as a whole must not contradict
    # its own applied text write.
    assert result["status"] == "error"
    assert "outcome" not in result
    assert result["submit"]["result"]["outcome"] == "not_applied"
    assert result["submit"]["result"]["status"] == "error"
    assert "submit key refused" in result["submit"]["result"]["error"]
    assert "Return" not in backend.key_calls
    session.close()


def test_session_type_semantic_set_text_without_focus_allows_submit_button(tmp_path):
    """Semantic set_text without focus allows submit button since button clicks
    target semantically and do not depend on target keyboard focus.
    """
    backend = FakeBackend()
    backend.with_input = True
    backend.focused_control = False  # target does NOT hold keyboard focus
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    result = session.type(
        query={"name": "ask the security agent"},
        text="semantic content",
        submit={"button": {"name": "agent tools"}},
        settle=0,
    )

    assert result["status"] == "ok"
    assert backend.text_value == "semantic content"
    assert result["submit"]["kind"] == "button"
    assert backend.click_calls
    session.close()


def test_executor_enter_text_append_refuses_when_focus_unverified(tmp_path):
    """Executor enter_text with replace=False (append / keystroke typing) must
    fail closed without verified target focus.
    """
    backend = FakeBackend()
    backend.with_input = True
    backend.focused_control = False
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    action = {
        "type": "enter_text",
        "target": "tree:agentqueryinput",
        "text_value": "append without focus",
        "replace": False,
        "semantic_focus_only": True,
    }
    res = session._act_once(action, settle=0)
    assert res["status"] == "error"
    assert res["outcome"] == "not_applied"
    assert "requires verified target focus" in (res.get("trace_entry") or {}).get("error", "")
    assert backend.text_value == ""
    session.close()


def test_session_type_keyboard_fallback_partial_failure_is_unknown(tmp_path):
    """When keyboard fallback dispatches ctrl+a / Delete and a subsequent step
    fails, outcome must be unknown (never not_applied) because the target was
    mutated.
    """
    backend = FakeBackend()
    backend.with_input = True
    backend.focused_control = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    session._act_once = lambda action, **_kwargs: {
        "status": "error", "outcome": "not_applied", "error": "control not found",
    }

    def failing_type_text(text=""):
        raise RuntimeError("pipe broken during typing")

    backend.type_text = failing_type_text
    result = session.type(
        target="tree:agentqueryinput",
        text="partial text",
        settle=0,
    )

    assert result["status"] == "unknown"
    assert result["enter"]["outcome"] == "unknown"
    assert "Delete" in backend.key_calls
    session.close()


def test_session_type_focused_submit_key_succeeds_with_current_text(tmp_path):
    """When an edit control's content was replaced, submit key revalidates focus
    against the new text rather than stale scene text, and dispatches the submit key.
    """
    backend = FakeBackend()
    backend.with_input = True
    backend.focused_control = True  # verified focus
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    result = session.type(
        query={"name": "ask the security agent"},
        text="new live query",
        submit={"key": "Return"},
        settle=0,
    )

    assert result["status"] == "ok"
    assert backend.text_value == "new live query"
    assert result["submit"]["kind"] == "key"
    assert "Return" in backend.key_calls
    session.close()

def test_session_type_path_sensitive_submit_key_focus_with_unnamed_controls(tmp_path):
    """Two unnamed controls: submit key focus revalidation must bind the
    current target's index path and verified readback text, not an arbitrary
    unnamed focus state.
    """
    class TwoUnnamedEditorBackend(FakeBackend):
        def __init__(self):
            super().__init__()
            self.texts = {0: "original first", 1: "original second"}

        def snapshot_tree(self):
            controls = [
                {
                    "name": "",
                    "role": "edit",
                    "text": self.texts[0],
                    "bbox": {"left": 10, "top": 10, "width": 100, "height": 24},
                    "actions": ["enter_text"],
                    "__atspi_root_index": 0,
                    "__atspi_index_path": [0],
                },
                {
                    "name": "",
                    "role": "edit",
                    "text": self.texts[1],
                    "bbox": {"left": 10, "top": 40, "width": 100, "height": 24},
                    "actions": ["enter_text"],
                    "__atspi_root_index": 0,
                    "__atspi_index_path": [1],
                },
            ]
            return {"controls": controls}

        def set_text(self, text="", **selector):
            path = selector.get("atspi_index_path")
            idx = path[0] if path else 0
            self.texts[idx] = text
            self.text_value = text
            return "fake_set_text"

        def get_control_state(self, **selector):
            path = selector.get("atspi_index_path")
            discriminator = selector.get("text_discriminator")
            # Native focus belongs to the exact editor and current bounded
            # Text snapshot, not a different blank-named control.
            is_target_focused = path == [0] and discriminator == self.texts[0][:500]
            return {
                "focused": is_target_focused,
                "value": self.texts.get(path[0] if path else 0, self.text_value),
            }

    backend = TwoUnnamedEditorBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    # Resolve the first unnamed control from the scene:
    first_node_id = [
        nid for nid, n in session.scene["nodes"].items()
        if n.get("atspi_index_path") == [0]
    ][0]

    new_text = "updated first " * 50
    result = session.type(
        target=first_node_id,
        text=new_text,
        submit={"key": "Return"},
        settle=0,
    )

    assert result["status"] == "ok"
    assert backend.texts == {0: new_text, 1: "original second"}
    assert result["submit"]["kind"] == "key"
    assert "Return" in backend.key_calls
    session.close()

def test_session_type_never_falls_back_after_unknown_semantic_entry(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    session._act_once = lambda action, **_kwargs: {
        "status": "error",
        "outcome": "unknown",
        "error": "worker lost after text dispatch",
    }
    result = session.type(
        target="tree:agentqueryinput", text="must not duplicate", settle=0,
    )

    assert result["status"] == "error"
    assert result["enter"]["outcome"] == "unknown"
    assert backend.text_value == ""
    session.close()


def test_session_type_accepts_current_scene_editor_without_candidate(tmp_path, monkeypatch):
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="native-input")
    monkeypatch.setattr("src.observability.load_targets", lambda path: {})

    def unavailable(**kwargs):
        raise RuntimeError("provider has no legacy text input")

    def native_enter_text(text="", **kwargs):
        backend.text_value = text
        return {"method": "native", "verified": True,
                "verification": "control_value", "readback": text}

    backend.enter_text = native_enter_text
    backend.set_text = unavailable
    backend.type_text = unavailable
    result = session.type(
        target="tree:agentqueryinput", text="native payload", settle=0,
    )
    assert result["status"] == "ok"
    assert result["enter"]["verified"] is True
    assert backend.text_value == "native payload"
    session.close()


def test_session_type_native_refusal_skips_keyboard_fallback(tmp_path):
    """A preflight ``not_applied`` from a native backend never routes to
    the global keyboard fallback. The session must stop, not retry.
    """
    from src.platform.contracts import InputError

    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="native-refusal")

    def refusing_native(**_kwargs):
        raise InputError("native preflight refused", outcome="not_applied")

    backend.enter_text = refusing_native
    result = session.type(
        target="tree:agentqueryinput", text="would duplicate", settle=0,
    )

    # The session surface projects the executor's exception as
    # status=error, outcome=not_applied. Keyboard bytes were never sent.
    assert result["status"] == "error"
    assert result["enter"]["outcome"] == "not_applied"
    assert backend.text_value == ""
    session.close()


def test_session_type_native_unknown_does_not_replay_or_submit(tmp_path):
    """A native ``unknown`` outcome bubbles up unchanged. No follow-up
    type_text or submit is dispatched.
    """
    from src.platform.contracts import InputError

    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="native-unknown")

    def uncertain_native(**_kwargs):
        raise InputError("worker lost after text dispatch", outcome="unknown")

    backend.enter_text = uncertain_native
    result = session.type(
        target="tree:agentqueryinput",
        text="uncertain",
        submit={"key": "Return"},
        settle=0,
    )

    assert result["enter"]["outcome"] == "unknown"
    # No submit key was pressed; the session refused to dispatch a
    # follow-up to an unknown mutation.
    assert "Return" not in backend.key_calls
    # No follow-up type_text either.
    assert backend.text_value == ""
    session.close()




def test_session_type_native_mismatch_stops_without_submit_or_fallback(tmp_path):
    """A native readback that does not match the requested text is the
    standard ``unknown`` outcome: the session must not submit, must
    not fall back to keyboard, and must surface the unknown outcome
    on the public result so callers never replay blindly.
    """
    from src.platform.contracts import InputError

    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="mismatch")

    def mismatched_native(text="", **kwargs):
        return {
            "method": "native_enter_text",
            "verified": False,
            "verification": "native_readback",
            "readback": "stale text from a different control",
        }

    backend.enter_text = mismatched_native
    result = session.type(
        target="tree:agentqueryinput",
        text="requested text",
        submit={"key": "Return"},
        settle=0,
    )

    # Public outcome is unknown: no submit, no fallback, no replay.
    assert result.get("status") in {"error", "unknown"}
    assert result["enter"]["outcome"] == "unknown"
    # No submit key was pressed.
    assert "Return" not in backend.key_calls
    # No follow-up type_text either.
    assert backend.text_value == ""
    session.close()


class _TwoNavBackend(FakeBackend):
    """Two same-role nav items for stale-id re-resolution tests."""

    def snapshot_tree(self):
        self.snapshots += 1
        return {
            "controls": [
                {
                    "automation_id": "NavFoo",
                    "name": "Foo",
                    "role": "list item",
                    "bbox": {"left": 10, "top": 10, "width": 100, "height": 24},
                },
                {
                    "automation_id": "NavBar",
                    "name": "Bar",
                    "role": "list item",
                    "bbox": {"left": 10, "top": 40, "width": 100, "height": 24},
                },
            ]
        }


def test_session_act_pinned_query_reresolves_stale_target_id(tmp_path):
    """target id points at Foo but the pinned query says Bar: the act must
    follow the query (node ids recycle across rebuilds)."""
    backend = _TwoNavBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        nodes = (session.scene or {}).get("nodes") or {}
        foo_id = next(nid for nid, n in nodes.items() if n.get("name") == "Foo")
        bar_id = next(nid for nid, n in nodes.items() if n.get("name") == "Bar")
        result = session.act(
            {
                "type": "click_target",
                "target": foo_id,
                "query": {"name": "Bar", "role": "list item"},
            },
            observe=False,
        )

    assert result["status"] == "ok"
    assert result["action"]["target"] == bar_id
    session.close()


def test_session_type_query_unresolved_returns_error(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "no such control"},
            text="hi",
            submit={"key": "Return"},
            settle=0,
        )

    assert result["status"] == "error"
    assert result["outcome"] == "not_applied"
    assert result["resolution"]["status"] == "no_match"
    # The MCP boundary prints result["error"] or a bare "command failed";
    # without it the agent read no reason (
    # a Search entry gone after Escape closed the bar).
    assert result["error"] == (result["resolution"].get("error") or "no_match")
    assert backend.text_value == ""  # the enter step never ran
    assert not backend.click_at_calls
    assert backend.key_calls == []
    assert backend.focus_calls == []
    assert backend.scroll_calls == []
    session.close()


def test_session_type_refuses_non_editable_target_before_dispatch(tmp_path):
    """Fresh-use pass 3: ``type`` resolved the composer's placeholder text
    node, dispatched, and reported ``mutation_outcome: unknown``. A target
    without ``enter_text`` capability is refused before any write, and the
    refusal names the editable controls in the scene."""
    backend = FakeBackend()
    backend.with_input = True
    backend.with_placeholder = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "Ask about logs, findings, hosts, ports, or services..."},
            text="prove PROC-001",
            submit={"key": "Return"},
            settle=0,
        )

    assert result["status"] == "error"
    assert result["outcome"] == "not_applied"
    assert result["reason"] == "target_not_editable"
    assert result["target"] == "tree:ask-about-logs-findings-hosts-ports-or-services"
    assert [row["name"] for row in result["editable_candidates"]] == ["Ask the Security Agent"]
    assert backend.text_value == ""
    assert not backend.click_at_calls
    session.close()


def test_session_query_act_scrolls_offscreen_target_into_view(tmp_path):
    backend = FakeBackend()
    backend.scroll_mode = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        node = session.scene["nodes"]["tree:deep-row"]
        assert node["scroll_parent"] == "tree:scrollviewer"
        assert node["state"]["offscreen"] is True
        result = session.act(
            {"type": "click_target", "query": {"name": "Deep Row"}}
        )

    assert result["status"] == "ok"
    assert result["scrolled"] >= 1
    assert backend.scroll_calls[0]["direction"] == "down"
    assert backend.scroll_calls[0]["coords"] == {"x": 100, "y": 50}
    assert backend.click_calls
    session.close()


def test_session_raw_scroll_forces_fresh_observe_with_active_events(
    tmp_path, monkeypatch
):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    session.scene = {"nodes": {}, "summary": {}}
    observed = []

    monkeypatch.setattr(
        session.event_journal,
        "health",
        lambda: {"active": True},
    )

    def record_observe(**kwargs):
        observed.append(kwargs)
        return {"status": "ok"}

    monkeypatch.setattr(session, "observe", record_observe)
    result = session.act(
        {
            "type": "scroll",
            "direction": "down",
            "amount": 2,
            "coords": [100, 50],
        },
        settle=0,
    )

    assert result["status"] == "ok"
    assert observed == [{"label": "act_scroll", "verbosity": None}]
    session.close()


def test_session_action_without_native_event_forces_full_observe(tmp_path):
    backend = EventBackend()
    # Model Avalonia accepting the action while emitting no AT-SPI event.
    backend.click = lambda **selector: FakeBackend.click(backend, **selector)
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        snapshots = backend.snapshots
        result = session.act(
            {
                "type": "click_target",
                "target": "tree:agenttoolstogglebutton",
            },
            settle=0.01,
        )

    assert result["status"] == "ok"
    assert result["observation"]["incremental"] == {
        "mode": "resync",
        "reason": "action produced no native accessibility event",
        "since_revision": 0,
    }
    assert backend.snapshots == snapshots + 1
    assert session.watch_status()["scene_stale"] is False
    session.close()


def test_session_observe_false_action_marks_scene_for_next_query_refresh(tmp_path):
    backend = EventBackend()
    backend.click = lambda **selector: FakeBackend.click(backend, **selector)
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        snapshots = backend.snapshots
        first = session.act(
            {
                "type": "click_target",
                "query": {"name": "Agent Tools", "role": "button"},
            },
            settle=0.01,
            observe=False,
        )
        stale = session.watch_status()
        second = session.act(
            {
                "type": "click_target",
                "query": {"name": "Agent Tools", "role": "button"},
            },
            settle=0,
            observe=False,
        )

    assert first["status"] == "ok"
    assert stale["scene_stale"] is True
    assert second["status"] == "ok"
    assert backend.snapshots == snapshots + 1
    session.close()



def test_session_direct_target_act_scrolls_offscreen_target_into_view(tmp_path):
    backend = FakeBackend()
    backend.scroll_mode = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click_target", "target": "tree:deep-row"}
        )

    assert result["status"] == "ok"
    assert result["scrolled"] >= 1
    assert backend.click_calls
    session.close()


def test_session_retains_safe_cursor_and_clipboard_metadata(tmp_path):
    backend = FakeBackend()
    backend.get_cursor_state = lambda: {"x": 12, "y": 34, "screen": 0}
    backend.get_clipboard_state = lambda include_text=False: {
        "available": True,
        "length": 6,
        "sha256": "abc123",
    }
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        observation = session.observe(label="input-state")

    assert observation["input_state"]["cursor"] == {
        "x": 12, "y": 34, "screen": 0
    }
    assert observation["input_state"]["clipboard"]["sha256"] == "abc123"
    assert "text" not in observation["input_state"]["clipboard"]
    assert session.status()["input_state"] == observation["input_state"]
    session.close()


def test_session_clipboard_metadata_refresh_is_rate_limited(tmp_path):
    backend = FakeBackend()
    reads = {"clipboard": 0, "cursor": 0}

    def fake_clipboard(include_text=False):
        reads["clipboard"] += 1
        return {"available": True, "length": reads["clipboard"]}

    def fake_cursor():
        reads["cursor"] += 1
        return {"x": reads["cursor"], "y": 0, "screen": 0}

    backend.get_clipboard_state = fake_clipboard
    backend.get_cursor_state = fake_cursor
    session = _session(tmp_path, backend)

    first = session._refresh_input_state()
    second = session._refresh_input_state()

    # Both reads are X11 execs and TTL-capped; within the window the
    # receipt reports the last known state.
    assert reads == {"clipboard": 1, "cursor": 1}
    assert second == first

    session._clipboard_state_at = 0.0  # force TTL expiry
    session._cursor_state_at = 0.0
    third = session._refresh_input_state()
    assert reads == {"clipboard": 2, "cursor": 2}
    assert third["clipboard"]["length"] == 2
    assert third["cursor"]["x"] == 2
    session.close()


def test_session_topology_probe_is_ttl_capped(tmp_path):
    """The xrandr topology refresh runs at most once per TTL window."""

    class FakeBroker:
        def __init__(self):
            self.refreshes = 0
            self.display_model = {"gen": 1}

        def refresh_display_model(self):
            self.refreshes += 1
            return 1

    backend = FakeBackend()
    backend.capture_broker = FakeBroker()
    session = _session(tmp_path, backend)

    first = session._probe_display_model()
    second = session._probe_display_model()

    assert first == {"gen": 1}
    assert second == first
    assert backend.capture_broker.refreshes == 1

    # Coordinate authorization bypasses the idle-observe TTL.
    forced = session._probe_display_model(force=True)
    assert forced == first
    assert backend.capture_broker.refreshes == 2

    session._topology_probe_at = 0.0  # force TTL expiry
    session._probe_display_model()
    assert backend.capture_broker.refreshes == 3
    session.close()


def test_session_retains_visual_templates_across_observations(tmp_path):
    session = _session(tmp_path, FakeBackend())
    match = {
        "left": 20,
        "top": 30,
        "right": 60,
        "bottom": 50,
        "width": 40,
        "height": 20,
        "center_x": 40,
        "center_y": 40,
        "confidence": 0.96,
    }

    with (
        patch("src.vision.ocr.list_text", return_value=[]),
        patch("src.vision.find_visual_in", return_value=match),
    ):
        first = session.observe(
            label="visual-first", visuals=["templates/firewall_chip.png"]
        )
        second = session.observe(label="visual-retained")

    first_scene = json.loads(Path(first["scene"]).read_text(encoding="utf-8"))
    second_scene = json.loads(Path(second["scene"]).read_text(encoding="utf-8"))
    assert session.visuals == ["templates/firewall_chip.png"]
    assert "vision:firewall-chip" in first_scene["nodes"]
    assert "vision:firewall-chip" in second_scene["nodes"]
    assert second["state_delta"]["summary"] == {
        "added": 0,
        "removed": 0,
        "changed": 0,
        "total": 2,
    }
    session.close()


def test_session_rejects_invalid_visual_template_list(tmp_path):
    session = _session(tmp_path, FakeBackend())

    with pytest.raises(ScriptError, match="visuals must be an array"):
        session.observe(visuals="templates/firewall_chip.png")

    session.close()


def test_session_observe_annotates_full_capture_for_retained_visuals(tmp_path):
    session = _session(tmp_path, FakeBackend())
    match = {
        "left": 20,
        "top": 30,
        "right": 60,
        "bottom": 50,
        "width": 40,
        "height": 20,
        "center_x": 40,
        "center_y": 40,
        "confidence": 0.96,
    }

    with (
        patch("src.vision.ocr.list_text", return_value=[]),
        patch("src.vision.find_visual_in", return_value=match),
    ):
        session.observe(label="visual-first", visuals=["templates/firewall_chip.png"])
        plain = session.observe(label="visual-plain")
        bypassed = session.observe(label="visual-incremental", since_revision=0)

    # A retained template set bypasses since_revision with an explicit note;
    # plain full observes carry no annotation.
    assert "observe_mode" not in plain
    assert bypassed["observe_mode"] == "full_for_visuals"
    session.close()


def test_session_query_act_onscreen_target_does_not_scroll(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click_target", "query": {"name": "Agent Tools"}}
        )

    assert result["status"] == "ok"
    assert backend.scroll_calls == []
    assert "scrolled" not in result
    session.close()


def test_session_query_act_scrolls_virtualized_item_into_view(tmp_path):
    backend = FakeBackend()
    backend.scroll_mode = True
    backend.virtual_child = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        node = session.scene["nodes"]["tree:deep-row"]
        assert node["scroll_parent"] == "tree:scrollviewer"
        assert node["state"]["offscreen"] is True
        result = session.act(
            {"type": "click_target", "query": {"name": "Deep Row"}}
        )

    assert result["status"] == "ok"
    assert result["scrolled"] >= 1
    # No bbox before scrolling: the fallback direction is down.
    assert backend.scroll_calls[0]["direction"] == "down"
    assert backend.click_calls
    session.close()


def test_session_scroll_into_view_brings_offscreen_node_onscreen(tmp_path):
    """scroll_into_view command scrolls an offscreen node into the viewport."""
    backend = FakeBackend(geometry={"x": 0, "y": 0, "width": 300, "height": 400})
    backend.scroll_mode = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        node = session.scene["nodes"]["tree:deep-row"]
        assert node["state"]["offscreen"] is True

        result = session.scroll_into_view(query={"name": "Deep Row"})

    assert result["status"] == "ok"
    assert result["scrolled"] >= 1
    assert result["offscreen"] is False
    assert result["fully_visible"] is True
    assert backend.scroll_calls[0]["direction"] == "down"
    session.close()


def test_session_scroll_into_view_noop_for_onscreen_target(tmp_path):
    """scroll_into_view on an onscreen node is a noop (no scroll calls)."""
    backend = FakeBackend(geometry={"x": 0, "y": 0, "width": 300, "height": 400})
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.scroll_into_view(query={"name": "Agent Tools"})

    assert result["status"] == "noop"
    assert result["scrolled"] == 0
    assert result["fully_visible"] is True
    assert backend.scroll_calls == []
    session.close()


def test_session_scroll_into_view_by_target_node_id(tmp_path):
    """scroll_into_view accepts a bare target node id (no query)."""
    backend = FakeBackend(geometry={"x": 0, "y": 0, "width": 300, "height": 400})
    backend.scroll_mode = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.scroll_into_view(target="tree:deep-row")

    assert result["status"] == "ok"
    assert result["scrolled"] >= 1
    assert result["fully_visible"] is True
    session.close()


def test_session_scroll_into_view_requires_observation_first(tmp_path):
    """scroll_into_view raises ScriptError when no scene exists yet."""
    from src.script.schema import ScriptError

    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with pytest.raises(ScriptError):
        session.scroll_into_view(query={"name": "Agent Tools"})
    session.close()


def test_session_scroll_into_view_requires_query_or_target(tmp_path):
    """scroll_into_view raises ScriptError with neither query nor target."""
    from src.script.schema import ScriptError

    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        with pytest.raises(ScriptError):
            session.scroll_into_view()
    session.close()


def test_session_scroll_into_view_node_vanished_is_error(tmp_path):
    """scroll_into_view reports an error when the node vanishes mid-scroll
    (regression: a vanished node read as not-offscreen and reported ok)."""
    backend = FakeBackend(geometry={"x": 0, "y": 0, "width": 300, "height": 400})
    backend.scroll_mode = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        node = session.scene["nodes"]["tree:deep-row"]
        assert node["state"]["offscreen"] is True

        # The list rebuilds without the row after the first wheel scroll
        # (e.g. virtualization): subsequent observations lack the node.
        original_scroll = backend.scroll

        def dropping_scroll(*args, **kwargs):
            result = original_scroll(*args, **kwargs)
            backend.drop_controls = True
            return result

        backend.scroll = dropping_scroll
        result = session.scroll_into_view(target="tree:deep-row")

    assert result["status"] == "error"
    assert result["error"] in {"no_match", "node_vanished"}
    assert result["fully_visible"] is False
    # A scroll was dispatched before the node vanished, so this refusal
    # must not claim not_applied (the boundary keeps it unknown).
    assert result.get("outcome") != "not_applied"
    session.close()


@pytest.mark.parametrize("kwargs", [
    {"query": {"name": "No Such Row"}},
    {"target": "tree:no-such-node"},
])
def test_session_scroll_into_view_unresolved_before_input_is_not_applied(tmp_path, kwargs):
    """A lookup refusal decided from the retained scene dispatches nothing,
    so it says so (a bare no_match latched the
    terminal stop with 12 calls unused)."""
    backend = FakeBackend(geometry={"x": 0, "y": 0, "width": 300, "height": 400})
    backend.scroll_mode = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.scroll_into_view(**kwargs)

    assert result["status"] == "error"
    assert result["error"] in {"no_match", "target_not_found"}
    assert result["outcome"] == "not_applied"
    assert result["scrolled"] == 0
    assert backend.scroll_calls == []
    session.close()


def test_session_scroll_into_view_not_scrollable(tmp_path):
    """scroll_into_view on an offscreen node with no scroller reports
    not_scrollable (not scroll_exhausted) and never scrolls."""
    backend = FakeBackend(geometry={"x": 0, "y": 0, "width": 300, "height": 400})
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        node_id = next(
            nid
            for nid, node in session.scene["nodes"].items()
            if node.get("name") == "Agent Tools"
        )
        node = session.scene["nodes"][node_id]
        assert not node.get("scroll_parent")
        node["state"]["offscreen"] = True  # e.g. state.visible is false

        result = session.scroll_into_view(target=node_id)

    assert result["status"] == "error"
    assert result["error"] == "not_scrollable"
    assert result["scrolled"] == 0
    assert backend.scroll_calls == []
    session.close()


class _ContainmentBackend(FakeBackend):
    """A wheel moves real test-world bounds; scene visibility is not mocked."""

    def __init__(self):
        super().__init__(geometry={"x": 100, "y": 200, "width": 300, "height": 400})
        self.bounds = [140, 290, 220, 330]
        self.viewport = [120, 220, 320, 320]
        self.moving = True

    def snapshot_tree(self):
        child = {
            "name": "Contained row", "role": "button", "actions": ["click"],
            "states": ["visible", "showing", "enabled"],
        }
        if self.bounds is not None:
            child["bbox"] = list(self.bounds)
        viewport = {
            "name": "Viewport", "role": "pane", "raw_role": "scroll pane",
            "children": [child],
        }
        if self.viewport is not None:
            viewport["bbox"] = list(self.viewport)
        return {"controls": [viewport]}

    def scroll(self, direction="down", amount=3, coords=None, **kwargs):
        result = super().scroll(direction, amount, coords, **kwargs)
        if self.moving and self.bounds is not None:
            dx = {"left": 40, "right": -40}.get(direction, 0) * amount
            dy = {"up": 40, "down": -40}.get(direction, 0) * amount
            self.bounds = [
                self.bounds[0] + dx, self.bounds[1] + dy,
                self.bounds[2] + dx, self.bounds[3] + dy,
            ]
        return result


@pytest.fixture
def containment_session(tmp_path):
    backend = _ContainmentBackend()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            yield backend, session
    finally:
        session.close()


@pytest.mark.parametrize("bounds", [
    [140, 290, 220, 330],  # Bottom clipping, despite ordinary visible state.
    [140, 210, 220, 250],  # Top.
    [270, 240, 330, 280],  # Right.
    [110, 240, 170, 280],  # Left.
])
def test_public_scroll_fully_contains_partially_visible_target(containment_session, bounds):
    backend, session = containment_session
    backend.bounds = bounds
    session.observe()
    assert session.scene["nodes"]["tree:contained-row"]["state"]["offscreen"] is False

    result = session.scroll_into_view(query={"name": "Contained row"})

    assert result["status"] == "ok"
    assert result["fully_visible"] is True
    left, top, right, bottom = backend.bounds
    assert 120 <= left < right <= 320 and 220 <= top < bottom <= 320

    again = session.scroll_into_view(query={"name": "Contained row"})
    assert again["status"] == "noop"
    assert again["fully_visible"] is True
    assert again["scrolled"] == 0


def test_public_scroll_exact_viewport_fit_is_already_contained(containment_session):
    backend, session = containment_session
    backend.bounds = list(backend.viewport)
    session.observe()
    result = session.scroll_into_view(query={"name": "Contained row"})
    assert result["status"] == "noop"
    assert result["fully_visible"] is True
    assert backend.scroll_calls == []


def test_public_scroll_receipt_describes_the_returned_observation(tmp_path):
    class DriftingBackend(_ContainmentBackend):
        def snapshot_tree(self):
            self.snapshots += 1
            if self.snapshots == 3:
                self.bounds = [140, 290, 220, 330]
            return super().snapshot_tree()

    backend = DriftingBackend()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            result = session.scroll_into_view(query={"name": "Contained row"})
        assert backend.scroll_calls
        assert backend.bounds[3] > backend.viewport[3]
        assert result["status"] == "error"
        assert result["error"] == "scroll_exhausted"
        assert result["fully_visible"] is False
    finally:
        session.close()


def test_public_scroll_cannot_infer_containment_from_visibility(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            result = session.scroll_into_view(query={"name": "Agent Tools"})
        assert result["offscreen"] is False
        assert result["error"] == "scroll_geometry_unavailable"
        assert result["fully_visible"] is False
        assert backend.scroll_calls == []
    finally:
        session.close()


def test_implicit_act_keeps_partially_visible_target_actionable(containment_session):
    backend, session = containment_session
    session.observe()

    result = session.act({"type": "click", "query": {"name": "Contained row"}})

    assert result["status"] == "ok"
    assert backend.click_calls
    assert backend.scroll_calls == []


@pytest.mark.parametrize("bounds", [
    [140, 210, 220, 350],  # Taller than its viewport.
    [110, 240, 340, 280],  # Wider than its viewport.
])
def test_public_scroll_refuses_oversized_target_without_input(containment_session, bounds):
    backend, session = containment_session
    backend.bounds = bounds
    session.observe()

    result = session.scroll_into_view(query={"name": "Contained row"})

    assert result["status"] == "error"
    assert result["error"] == "target_larger_than_viewport"
    assert result["fully_visible"] is False
    assert result["scrolled"] == 0
    assert backend.scroll_calls == [] and backend.click_calls == []


@pytest.mark.parametrize(("missing", "value"), [
    ("bounds", None), ("viewport", None),
    ("bounds", [140, 240, 140, 260]),
    ("viewport", [120, 220, 320, 220]),
])
def test_public_scroll_cannot_prove_missing_geometry(containment_session, missing, value):
    backend, session = containment_session
    setattr(backend, missing, value)
    session.observe()

    result = session.scroll_into_view(query={"name": "Contained row"})

    assert result["status"] == "error"
    assert result["error"] == "scroll_geometry_unavailable"
    assert result["fully_visible"] is False
    assert backend.scroll_calls == [] and backend.click_calls == []


def test_public_scroll_exhaustion_does_not_promote_partial_visibility(containment_session):
    backend, session = containment_session
    backend.moving = False
    session.observe()

    result = session.scroll_into_view(query={"name": "Contained row"})

    assert result["status"] == "error"
    assert result["error"] == "scroll_exhausted"
    assert result["fully_visible"] is False
    assert result["offscreen"] is False  # The ordinary half-area contract survives.
    assert 0 < len(backend.scroll_calls) <= 6


def test_public_scroll_uses_unclipped_bounds_beyond_capture(containment_session):
    backend, session = containment_session
    backend.bounds = [140, 630, 220, 670]
    session.observe()

    result = session.scroll_into_view(query={"name": "Contained row"})

    assert result["status"] == "ok"
    assert result["fully_visible"] is True
    assert 220 <= backend.bounds[1] < backend.bounds[3] <= 320


def test_public_scroll_respects_outer_viewport_of_nested_scroller(tmp_path):
    class NestedBackend(_ContainmentBackend):
        def __init__(self):
            super().__init__()
            self.bounds = [140, 340, 220, 360]
            self.viewport = [120, 290, 320, 390]
            self.outer = [110, 210, 350, 330]

        def snapshot_tree(self):
            inner = super().snapshot_tree()["controls"][0]
            return {"controls": [{
                "name": "Outer viewport", "role": "pane", "raw_role": "scroll pane",
                "bbox": list(self.outer), "children": [inner],
            }]}

        def scroll(self, direction="down", amount=3, coords=None, **kwargs):
            # Only a wheel delivered to the exposed outer viewport can reveal
            # this row. The inner viewport's center lies outside that clip.
            if not coords or not (
                self.outer[0] <= coords["x"] <= self.outer[2]
                and self.outer[1] <= coords["y"] <= self.outer[3]
                and coords["y"] < self.viewport[1]
            ):
                return FakeBackend.scroll(self, direction, amount, coords, **kwargs)
            before = self.bounds[:]
            result = super().scroll(direction, amount, coords, **kwargs)
            dx, dy = self.bounds[0] - before[0], self.bounds[1] - before[1]
            self.viewport = [
                self.viewport[0] + dx, self.viewport[1] + dy,
                self.viewport[2] + dx, self.viewport[3] + dy,
            ]
            return result

    backend = NestedBackend()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            result = session.scroll_into_view(query={"name": "Contained row"})
        assert result["status"] == "ok"
        assert result["fully_visible"] is True
        for viewport in (backend.viewport, backend.outer):
            assert viewport[0] <= backend.bounds[0] < backend.bounds[2] <= viewport[2]
            assert viewport[1] <= backend.bounds[1] < backend.bounds[3] <= viewport[3]
    finally:
        session.close()


@pytest.mark.parametrize(("outer_bounds", "expected_error"), [
    (None, "scroll_geometry_unavailable"),
    ([100, 210, 400, 240], "target_larger_than_viewport"),
])
def test_public_scroll_checks_outer_limits_before_moving_inner(tmp_path, outer_bounds, expected_error):
    class OuterLimitedBackend(_ContainmentBackend):
        def snapshot_tree(self):
            inner = super().snapshot_tree()["controls"][0]
            outer = {
                "name": "Outer viewport", "role": "pane",
                "raw_role": "scroll pane", "children": [inner],
            }
            if outer_bounds is not None:
                outer["bbox"] = outer_bounds
            return {"controls": [outer]}

    backend = OuterLimitedBackend()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            result = session.scroll_into_view(query={"name": "Contained row"})
        assert result["status"] == "error"
        assert result["error"] == expected_error
        assert result["fully_visible"] is False
        assert backend.scroll_calls == []
    finally:
        session.close()


@pytest.mark.parametrize(("bounds", "expected_error"), [
    (None, "scroll_geometry_unavailable"),
    ([390, 230, 410, 270], "not_scrollable"),
])
def test_public_scroll_without_scroller_still_needs_containment(tmp_path, bounds, expected_error):
    class UnscrolledBackend(_ContainmentBackend):
        def snapshot_tree(self):
            return {"controls": super().snapshot_tree()["controls"][0]["children"]}

    backend = UnscrolledBackend()
    backend.bounds = bounds
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe()
            result = session.scroll_into_view(query={"name": "Contained row"})
        assert result["status"] == "error"
        assert result["error"] == expected_error
        assert result["fully_visible"] is False
        assert backend.scroll_calls == []
    finally:
        session.close()


def test_session_compact_observe_reports_removed_targets(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.drop_controls = True
        summary = session.observe(label="controls-gone")

    assert summary["candidate_count"] == 0
    assert summary["targets_total"] == 0
    assert summary["changed_targets"] == {}
    assert summary["removed_targets"] == ["tree:agenttoolstogglebutton"]
    assert summary["removed_target_count"] == 1
    assert summary["removed_targets_truncated"] is False
    session.close()


def test_session_full_verbosity_preserves_target_map(tmp_path):
    session = DesktopSession(
        FakeBackend(),
        tmp_path / "session",
        settle=0,
        annotate=False,
        verbosity="full",
    )

    with patch("src.vision.ocr.list_text", return_value=[]):
        summary = session.observe(label="initial")

    assert summary["verbosity"] == "full"
    assert list(summary["targets"]) == ["tree:agenttoolstogglebutton"]
    assert "changed_targets" not in summary
    session.close()


def test_session_per_request_verbosity_override(tmp_path):
    session = _session(tmp_path)

    with patch("src.vision.ocr.list_text", return_value=[]):
        compact = session.process({"command": "observe", "label": "c"})
        full = session.process(
            {"command": "observe", "label": "f", "verbosity": "full"}
        )

    assert compact["verbosity"] == "compact"
    assert "targets" not in compact
    assert full["verbosity"] == "full"
    assert list(full["targets"]) == ["tree:agenttoolstogglebutton"]
    session.close()


def test_session_invalid_verbosity_returns_error_response(tmp_path):
    session = _session(tmp_path)
    input_stream = io.StringIO(
        json.dumps({"id": "v1", "command": "observe", "verbosity": "loud"})
        + "\n"
        + json.dumps({"id": "bye", "command": "close"})
        + "\n"
    )
    output_stream = io.StringIO()

    session.serve(input_stream, output_stream)

    responses = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    assert responses[1]["id"] == "v1"
    assert responses[1]["ok"] is False
    assert responses[1]["error"]["type"] == "ScriptError"
    assert "loud" in responses[1]["error"]["message"]
    assert responses[2]["ok"] is True


def test_session_status_and_observe_report_empty_modal_stack(tmp_path):
    session = _session(tmp_path)

    with patch("src.vision.ocr.list_text", return_value=[]):
        summary = session.observe(label="initial")

    assert summary["modal_stack"] == []
    assert session.status()["modal_stack"] == []
    session.close()


def test_non_modal_dialog_is_explicit_in_observe_status_and_brief(tmp_path):
    class NonModalDialogBackend(FakeBackend):
        def snapshot_tree(self):
            return {
                "controls": [
                    {
                        "name": "VulcansTrace",
                        "role": "window",
                        "bbox": {"left": 0, "top": 0, "width": 300, "height": 400},
                        "depth": 0,
                    },
                    {
                        "name": "Log Diff",
                        "role": "dialog",
                        "bbox": {"left": 20, "top": 30, "width": 240, "height": 300},
                        "depth": 0,
                    },
                    {
                        "name": "Close",
                        "role": "button",
                        "states": ["enabled"],
                        "depth": 1,
                    },
                ]
            }

        def list_windows(self):
            return [
                {
                    "window_id": "0x123",
                    "title": "VulcansTrace",
                    "focused": True,
                    "modal": False,
                    "transient_for": None,
                    "geometry": {"x": 0, "y": 0, "width": 300, "height": 400},
                },
                {
                    "window_id": "0x999",
                    "title": "Log Diff",
                    "focused": False,
                    "modal": False,
                    "transient_for": "0x123",
                    "geometry": {"x": 20, "y": 30, "width": 240, "height": 300},
                },
            ]

    session = _session(tmp_path, NonModalDialogBackend())

    with patch("src.vision.ocr.list_text", return_value=[]):
        summary = session.observe(label="nonmodal")

    assert summary["modal_stack"] == []
    assert [dialog["title"] for dialog in summary["dialogs"]] == ["Log Diff"]
    assert session.status()["dialogs"] == summary["dialogs"]
    brief = session.brief()
    assert brief["pending"]["dialogs"] == 1
    assert brief["dialogs"] == summary["dialogs"]
    session.close()


def test_session_windows_command_reports_modal_stack(tmp_path):
    backend = FakeBackend()
    backend.extra_windows = [
        {
            "window_id": "0x999",
            "title": "Rule Policy",
            "focused": False,
            "modal": True,
            "transient_for": "0x123",
        }
    ]
    session = _session(tmp_path, backend)

    result = session.process({"command": "windows"})

    assert result["count"] == 2
    assert result["modal_stack"] == [
        {
            "window_id": "0x999",
            "title": "Rule Policy",
            "transient_for": "0x123",
            "focused": False,
        }
    ]
    assert session.status()["modal_stack"] == result["modal_stack"]
    session.close()


def test_session_modal_stack_drops_windows_missing_from_live_inventory(tmp_path):
    backend = FakeBackend()
    backend.extra_windows = [
        _dialog("0x999", "Rule Policy", modal=True, transient_for="0x123")
    ]
    session = _session(tmp_path, backend)

    session.process({"command": "windows"})
    assert len(session.modal_stack()) == 1

    backend.extra_windows = []
    result = session.process({"command": "windows"})

    assert result["modal_stack"] == []
    assert session.brief()["pending"]["dialogs"] == 0
    assert session.known_windows["0x999"]["present"] is False
    session.close()


def test_sync_active_window_reanchors_after_dialog_closes_without_focus(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    session.known_windows["0x999"] = {
        "window_id": "0x999",
        "title": "Suppress Finding",
        "transient_for": "0x123",
        "present": True,
    }
    backend.window_id = "0x999"
    backend.dead_windows.add("0x999")

    session._sync_active_window()

    assert backend.window_id == "0x123"
    session.close()

def test_observe_shares_single_window_inventory(tmp_path, monkeypatch):
    """One observe lists the window inventory exactly once.

    _sync_active_window, the state bundle, and _reconcile_windows all
    consume one snapshot instead of each running the per-window probe
    chain (~40ms per duplicate on WSLg).
    """
    backend = FakeBackend()
    calls = {"n": 0}
    original = backend.list_windows

    def counting():
        calls["n"] += 1
        return original()

    monkeypatch.setattr(backend, "list_windows", counting)
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")

    assert calls["n"] == 1
    session.close()


def test_observe_relists_windows_after_focus_switch(tmp_path, monkeypatch):
    """When sync switches windows (to a dialog the attached window owns), the
    bundle lists fresh, not the stale snapshot."""
    backend = FakeBackend()
    backend.extra_windows = [
        {"window_id": "0x999", "title": "Confirm", "window_type": "dialog", "transient_for": "0x123"}
    ]
    calls = {"n": 0}
    original = backend.list_windows

    def counting():
        calls["n"] += 1
        # Make the dialog the sole focused window (it stole focus).
        return [
            dict(w, focused=str(w.get("window_id")) == "0x999")
            for w in original()
        ]

    monkeypatch.setattr(backend, "list_windows", counting)
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="focus-moved")

    assert calls["n"] == 2  # pre-fetch (shared with sync) + post-switch bundle
    assert backend.window_id == "0x999"
    session.close()



def test_recover_lists_windows_fresh_after_observe(tmp_path, monkeypatch):
    """Recover must not inherit the observe snapshot: dialogs can appear between commands."""
    backend = FakeBackend()
    calls = {"n": 0}
    original = backend.list_windows

    def counting():
        calls["n"] += 1
        return original()

    monkeypatch.setattr(backend, "list_windows", counting)
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    assert calls["n"] == 1

    backend.extra_windows = [
        _dialog("0x999", "Confirm", transient_for="0x123")
    ]
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.recover(dismiss=False)

    # Call graph: recover's _sync_active_window() lists fresh (no shared
    # arg) + recover's own detection listing + the trailing observe's
    # single shared fetch. Sharing at any observe seam would lower this;
    # staleness at the recover seam would hide the new dialog.
    assert calls["n"] == 4
    assert any(d.get("title") == "Confirm" for d in result["dialogs"])
    session.close()


def test_recover_finds_a_sibling_toplevel_the_backend_lister_cannot_see(tmp_path):
    """On native Wayland `list_windows` returns the attached window alone.

    FeatherPad's unsaved-changes alert is a sibling AT-SPI toplevel that
    advertises no modal, transient_for or focused flag, so every heuristic
    passed it over and `recover` answered `recovered: true` while the alert
    stood (model-free). The AT-SPI
    inventory is the evidence, so the alert is found and never reported
    recovered. It carries no native owner link to the attached window, so
    recover presses nothing in it: it
    stays remaining with the explicit route.
    """
    backend = FakeBackend()
    backend._atspi_pid = 42
    session = _session(tmp_path, backend)
    alert = {"pid": 42, "atspi_root": 1, "atspi_path": [1],
             "title": "FeatherPad", "role": "dialog", "modal": False}
    present = [alert]
    session._attached_toplevel_inventory = lambda: list(present)
    session._dismiss_native_dialog = lambda *a, **k: pytest.fail("nothing is pressed in an unlinked dialog")

    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.recover()

    entry = next(d for d in result["dialogs"] if d["title"] == "FeatherPad")
    assert "dialog_role" in entry["reason"]
    assert entry["error"] == "no native owner link to the attached window; attach it explicitly to dismiss it"
    assert entry["method"] is None and entry["dismissed"] is False
    assert result["dismissed"] == 0
    assert result["recovered"] is False
    session.close()


def test_recover_reports_a_sibling_alert_that_survived_its_cancel(tmp_path):
    """An alert still listed after its dismissal is never `recovered`."""
    backend = FakeBackend()
    backend._atspi_pid = 42
    session = _session(tmp_path, backend)
    alert = {"pid": 42, "atspi_root": 1, "atspi_path": [1],
             "title": "FeatherPad", "role": "dialog", "modal": False}
    session._attached_toplevel_inventory = lambda: [alert]

    def cancel(entry, attach, anchor):
        entry["method"] = "native_click:Cancel:atspi_action"

    session._dismiss_native_dialog = cancel

    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.recover()

    entry = next(d for d in result["dialogs"] if d["title"] == "FeatherPad")
    assert entry["dismissed"] is False
    assert result["recovered"] is False
    session.close()


def test_direct_act_observes_window_opened_by_mutation(tmp_path, monkeypatch):
    """Direct callers bypass process(), but their post-action
    observation must still see a dialog opened by the action."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    original_click = backend.click

    def opens_dialog(**selector):
        method = original_click(**selector)
        backend.extra_windows.append(
            _dialog("0x999", "Confirm", transient_for="0x123")
        )
        return method

    monkeypatch.setattr(backend, "click", opens_dialog)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click", "name": "Agent Tools", "role": "button"},
            settle=0,
        )
    retained = session.latest_state()["data"]

    assert any(
        window.get("title") == "Confirm"
        for window in retained["windows"]
    )
    assert session._windows_inventory_mutation_depth == 0
    assert session._windows_inventory_locked is False
    session.close()


def test_observe_calls_topology_guard_once(tmp_path, monkeypatch):
    """The pre-timing probe is the probe; observe must not repeat it."""
    session = _session(tmp_path, FakeBackend())
    calls = {"n": 0}

    def update(**_kwargs):
        calls["n"] += 1
        return False

    monkeypatch.setattr(session, "_update_topology_guard", update)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="single-topology-probe")

    assert calls["n"] == 1
    session.close()


def test_session_timing_includes_record_request_span(tmp_path, monkeypatch):
    """journal_request_ms brackets record_request instead of two adjacent
    clock reads after the append has already completed."""
    import src.session as session_module

    session = _session(tmp_path, FakeBackend())
    ticks = iter((10.000, 10.004, 10.005, 10.006, 10.026, 10.027, 10.030))

    def record_request(*_args, **_kwargs):
        session_module.time.monotonic()  # work performed inside the span
        return "request-1"

    monkeypatch.setattr(session._runjournal, "record_request", record_request)
    monkeypatch.setattr(
        session._runjournal, "record_response", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(
        session,
        "_dispatch_command",
        lambda _command, _request: {"status": "ok"},
    )
    monkeypatch.setattr(session_module.time, "monotonic", lambda: next(ticks))

    response = session._process_inner({"command": "observe"}, "observe")

    assert response["session_timing"] == {
        "journal_request_ms": 5.0,
        "dispatch_ms": 21.0,
        "journal_response_ms": 4.0,
    }
    monkeypatch.undo()
    session.close()

def test_observe_describes_window_from_shared_inventory(tmp_path, monkeypatch):
    """With the inventory covering the handle, observe never calls
    get_window_info (sync reads the attribute, the bundle the entry)."""
    backend = FakeBackend()
    calls = {"n": 0}

    def spy():
        calls["n"] += 1
        return {"window_id": "0x123", "title": "VulcansTrace"}

    monkeypatch.setattr(backend, "get_window_info", spy)
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        summary = session.observe(label="initial")

    assert calls["n"] == 0
    assert summary["window"]["title"] == "VulcansTrace"
    assert summary["window"]["window_id"] == "0x123"
    session.close()


def test_sync_active_window_reads_handle_attribute_first(
    tmp_path, monkeypatch
):
    """Backends exposing a window handle skip the get_window_info probe chain."""
    backend = FakeBackend()
    calls = {"n": 0}

    def spy():
        calls["n"] += 1
        return {"window_id": "0x123"}

    monkeypatch.setattr(backend, "get_window_info", spy)
    session = _session(tmp_path, backend)

    session._sync_active_window()

    assert calls["n"] == 0
    assert backend.window_id == "0x123"
    session.close()


def test_sync_active_window_falls_back_to_window_info(tmp_path):
    """Attribute-less backends still resolve the handle via get_window_info:
    the dialog it owns is followed only because that live owner was read."""

    class Bare:
        switched = None

        def list_windows(self):
            return [
                {"window_id": "0x123"},
                {"window_id": "0x77", "focused": True, "transient_for": "0x123"},
            ]

        def switch_window(self, window_id=None, **kwargs):
            self.switched = window_id

        def get_window_info(self):
            return {"window_id": "0x123"}

    backend = Bare()
    session = _session(tmp_path, backend)

    session._sync_active_window()

    assert backend.switched == "0x77"
    session.close()



def test_session_modal_stack_orders_owner_chain(tmp_path):
    backend = FakeBackend()
    # Inserted top-first to prove ordering follows the ownership chain,
    # not insertion order.
    backend.extra_windows = [
        {
            "window_id": "dlg-top",
            "title": "Confirm",
            "focused": False,
            "modal": True,
            "transient_for": "dlg-mid",
        },
        {
            "window_id": "dlg-mid",
            "title": "Rule Policy",
            "focused": False,
            "modal": True,
            "transient_for": "0x123",
        },
    ]
    session = _session(tmp_path, backend)

    session.process({"command": "windows"})
    stack = session.status()["modal_stack"]

    assert [entry["window_id"] for entry in stack] == ["dlg-mid", "dlg-top"]
    assert [entry["title"] for entry in stack] == ["Rule Policy", "Confirm"]
    session.close()


def test_session_records_successful_target_act(tmp_path):
    memory = tmp_path / "selectors"
    session = DesktopSession(
        FakeBackend(),
        tmp_path / "session",
        settle=0,
        annotate=False,
        selector_memory=memory,
    )

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click_target", "target": "tree:agenttoolstogglebutton"}
        )

    assert result["status"] == "ok"
    store_file = memory / "vulcanstrace.json"
    assert store_file.exists()
    data = json.loads(store_file.read_text(encoding="utf-8"))
    entry = data["entries"]["auto:agenttoolstogglebutton"]
    assert entry["successes"] == 1
    assert entry["last_target"] == "tree:agenttoolstogglebutton"
    assert session.status()["selector_count"] == 1
    session.close()


def test_an_unwritable_selector_store_leaves_a_landed_act_standing(tmp_path):
    """The click ran; failing to remember it must not report it as an error."""
    blocker = tmp_path / "a-file"
    blocker.write_text("not a folder", encoding="utf-8")
    backend = FakeBackend()
    session = DesktopSession(
        backend,
        tmp_path / "session",
        settle=0,
        annotate=False,
        selector_memory=blocker / "selectors",
    )
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.process({
            "command": "act",
            "mode": "best_effort",
            "action": {"type": "click_target", "target": "tree:agenttoolstogglebutton"},
        })
        later = session.process({"command": "status"})

    assert backend.click_calls
    assert result["status"] == "ok"
    assert "learned selectors were not saved" in result["warning"]
    assert "warning" not in later
    session.close()


def test_session_recall_confirms_remembered_selector(tmp_path):
    memory = tmp_path / "selectors"
    first = DesktopSession(
        FakeBackend(),
        tmp_path / "s1",
        settle=0,
        annotate=False,
        selector_memory=memory,
    )
    with patch("src.vision.ocr.list_text", return_value=[]):
        first.observe(label="initial")
        first.act({"type": "click_target", "target": "tree:agenttoolstogglebutton"})
    first.close()

    second = DesktopSession(
        FakeBackend(),
        tmp_path / "s2",
        settle=0,
        annotate=False,
        selector_memory=memory,
    )
    with patch("src.vision.ocr.list_text", return_value=[]):
        second.observe(label="initial")
    result = second.process({"command": "recall"})

    assert result["enabled"] is True
    assert result["verified"] is True
    (entry,) = result["entries"]
    assert entry["key"] == "auto:agenttoolstogglebutton"
    assert entry["status"] == "confirmed"
    assert entry["target"] == "tree:agenttoolstogglebutton"
    second.close()


def test_session_recall_rejects_missing_selector(tmp_path):
    memory = tmp_path / "selectors"
    first = DesktopSession(
        FakeBackend(),
        tmp_path / "s1",
        settle=0,
        annotate=False,
        selector_memory=memory,
    )
    with patch("src.vision.ocr.list_text", return_value=[]):
        first.observe(label="initial")
        first.act({"type": "click_target", "target": "tree:agenttoolstogglebutton"})
    first.close()

    backend = FakeBackend()
    backend.drop_controls = True
    second = DesktopSession(
        backend,
        tmp_path / "s2",
        settle=0,
        annotate=False,
        selector_memory=memory,
    )
    with patch("src.vision.ocr.list_text", return_value=[]):
        second.observe(label="initial")
    result = second.process({"command": "recall"})

    (entry,) = result["entries"]
    assert entry["status"] == "rejected"
    assert entry["failures"] == 1
    second.close()


def test_session_recall_disabled_without_selector_memory(tmp_path):
    session = _session(tmp_path)

    result = session.process({"command": "recall"})

    assert result == {"enabled": False, "app": None, "entries": [], "count": 0}
    assert session.status()["selector_count"] == 0
    session.close()


def _dialog(window_id: str, title: str, **flags) -> dict:
    return {"window_id": window_id, "title": title, **flags}


def test_session_recover_without_dialogs(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.recover()

    assert result["recovered"] is True
    assert result["dialogs"] == []
    assert result["dismissed"] == 0
    assert result["remaining"] == []
    assert "recover" in result["observation"]["output"]
    assert backend.key_calls == []
    session.close()


def test_session_recover_dismisses_new_transient_dialog(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.extra_windows = [
            _dialog("0x999", "Confirm", focused=True, transient_for="0x123")
        ]
        result = session.recover()

    assert result["recovered"] is True
    assert result["dismissed"] == 1
    (entry,) = result["dialogs"]
    assert entry["window_id"] == "0x999"
    assert entry["title"] == "Confirm"
    assert entry["reason"] == "transient+focused"
    assert entry["method"] == "fake_key"
    assert entry["dismissed"] is True
    assert result["remaining"] == []
    assert backend.key_calls == ["Escape"]
    assert backend.window_id == "0x123"  # focus returns to the main window
    session.close()


def test_session_recover_detect_only(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.extra_windows = [_dialog("0x999", "Confirm", transient_for="0x123")]
        result = session.recover(dismiss=False)

    assert result["recovered"] is False
    assert result["dismissed"] == 0
    (entry,) = result["dialogs"]
    assert entry["reason"] == "transient"
    assert entry["method"] is None
    assert entry["dismissed"] is False
    assert result["remaining"] == [entry]
    assert backend.key_calls == []
    session.close()


def test_session_recover_close_mode(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.extra_windows = [_dialog("0x999", "Confirm", transient_for="0x123")]
        result = session.recover(close=True)

    assert result["recovered"] is True
    (entry,) = result["dialogs"]
    assert entry["method"] == "close_window"
    assert entry["dismissed"] is True
    assert backend.close_calls == ["0x999"]
    assert backend.key_calls == []
    session.close()


def test_session_recover_close_reanchors_backend(tmp_path):
    backend = FakeBackend()
    backend.stale_on_close = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.extra_windows = [_dialog("0x999", "Confirm", transient_for="0x123")]
        result = session.recover(close=True)

    assert result["dismissed"] == 1
    assert backend.close_calls == ["0x999"]
    # close_window left the backend pointing at the destroyed dialog; the
    # re-anchor switched it back to the session's anchor window.
    assert backend.window_id == "0x123"
    brief = session.brief()
    assert brief["window"]["title"] == "VulcansTrace"
    session.close()

class InWindowAlertBackend(FakeBackend):
    """GTK4-style host whose alert is drawn inside the window, not listed.

    The window inventory never shows the alert; only the tree does. Escape
    at the host dismisses it unless ``alert_sticky`` is set.
    """

    def __init__(self) -> None:
        super().__init__()
        self.alert_open = True
        self.alert_sticky = False

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        if self.alert_open:
            tree["controls"].append(
                {
                    "name": "Save Changes?",
                    "role": "dialog",
                    "bbox": {"left": 20, "top": 20, "width": 200, "height": 100},
                }
            )
        return tree

    def press_key(self, key: str = ""):
        method = super().press_key(key)
        if key == "Escape" and not self.alert_sticky:
            self.alert_open = False
        return method


@pytest.mark.parametrize("close", [False, True], ids=["explicit-dismiss", "window-close"])
def test_in_window_alert_is_not_a_window_close_recipient(tmp_path, close):
    backend = InWindowAlertBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        assert session.status()["dialogs"][0]["title"] == "Save Changes?"
        result = session.recover(close=close)

    (entry,) = result["dialogs"]
    assert entry["reason"] == "in_window"
    assert entry["window_id"] is None
    assert entry["host_window_id"] == "0x123"
    if close:
        assert entry["close_outcome"] == "not_applied"
        assert not entry["dismissed"] and not result["recovered"]
        assert result["observation"]["dialogs"][0]["title"] == "Save Changes?"
        assert backend.key_calls == []
    else:
        assert entry["dismissed"] and result["recovered"]
        assert result["observation"]["dialogs"] == []
        assert backend.key_calls == ["Escape"]
    assert backend.close_calls == []
    session.close()


def test_session_recover_never_recovered_while_its_observation_lists_a_dialog(tmp_path):
    backend = InWindowAlertBackend()
    backend.alert_sticky = True
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.recover()

    (entry,) = result["dialogs"]
    assert entry["method"] == "fake_key"
    assert entry["dismissed"] is False
    assert result["recovered"] is False
    assert result["remaining"] == [entry]
    assert result["observation"]["dialogs"][0]["title"] == "Save Changes?"
    session.close()


class NativeDialogBackend(FakeBackend):
    """A portal-style dialog with no window id, seen only through AT-SPI.

    Clicking one of ``buttons`` by name closes it; any other name is absent.
    """

    def __init__(self, buttons=("Cancel", "Save"), attached=True) -> None:
        super().__init__()
        self.selector = {"title": "Save a File", "pid": 777, "atspi_root": 0, "atspi_path": [0]}
        self.buttons = set(buttons)
        self.dialog_open = True
        self.find_calls = []
        if not attached:
            # A session that never attached anything: recover still presses a
            # native dialog's own Cancel (there is no attachment to protect).
            self.window_id = None

    def _available_atspi_apps(self):
        if not self.dialog_open:
            return []
        return [{"pid": 777, "name": "xdg-desktop-portal-gtk",
                 "top_levels": [{**self.selector, "modal": True, "focused": True}]}]

    def find_window(self, **selector):
        self.find_calls.append(selector)

    def click(self, **selector):
        self.click_calls.append(selector)
        if selector.get("name") not in self.buttons:
            raise RuntimeError("Control not found")
        self.dialog_open = False
        return "atspi_action"


def test_session_recover_refuses_a_native_dialog_it_cannot_link_to_the_attachment(tmp_path):
    """A native dialog seen only through AT-SPI (here
    another process's portal chooser) carries no native owner link to the
    attached window, so recover reports it and presses nothing - the exact
    binding's rule, now for every attachment."""
    backend = NativeDialogBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.recover()
    (entry,) = result["dialogs"]
    assert entry["reason"] == "native_modal"
    assert entry["error"] == "no native owner link to the attached window; attach it explicitly to dismiss it"
    assert entry["method"] is None and entry["dismissed"] is False
    assert result["recovered"] is False
    assert backend.find_calls == [] and backend.click_calls == [] and backend.dialog_open is True
    assert backend.window_id == "0x123"
    session.close()


def test_session_recover_dismisses_native_dialog_through_cancel_and_reanchors(tmp_path):
    backend = NativeDialogBackend(attached=False)
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.recover()

    (entry,) = result["dialogs"]
    assert entry["reason"] == "native_modal"
    assert entry["attach"] == backend.selector
    assert entry["method"] == "native_click:Cancel:atspi_action"
    assert entry["dismissed"] is True
    assert result["recovered"] is True
    assert result["observation"]["dialogs"] == []
    # Attached to the dialog by its exact selector, pressed only Cancel,
    # and came back to where the session was (attached to nothing).
    assert backend.find_calls == [backend.selector]
    assert backend.click_calls == [{"name": "Cancel", "role": "button"}]
    assert backend.window_id is None
    assert backend.key_calls == [] and backend.close_calls == []
    session.close()


def test_session_recover_leaves_native_dialog_without_cancel_or_close(tmp_path):
    backend = NativeDialogBackend(buttons=("Discard", "Save"), attached=False)
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.recover()

    (entry,) = result["dialogs"]
    assert entry["method"] is None
    assert entry["dismissed"] is False
    assert "no Cancel/Close button" in entry["error"]
    assert result["recovered"] is False
    assert result["remaining"] == [entry]
    # Only the dismissal names were tried; Discard and Save were never pressed.
    assert [c["name"] for c in backend.click_calls] == ["Cancel", "Close"]
    assert backend.dialog_open is True
    assert backend.window_id is None
    session.close()




def test_session_recover_ignores_known_windows(tmp_path):
    backend = FakeBackend()
    backend.extra_windows = [_dialog("0x999", "Log Diff", transient_for="0x123")]
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.recover()

    assert "0x999" in session.known_windows
    assert result["recovered"] is True
    assert result["dialogs"] == []
    assert backend.key_calls == []
    session.close()


def test_session_recover_explicit_window_id(tmp_path):
    backend = FakeBackend()
    backend.extra_windows = [_dialog("0x999", "Log Diff", transient_for="0x123")]
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.recover(window_id="0x999")

    (entry,) = result["dialogs"]
    assert entry["reason"] == "explicit"
    assert entry["dismissed"] is True
    assert result["recovered"] is True
    assert backend.key_calls == ["Escape"]
    session.close()


def test_session_recover_max_dismiss(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.extra_windows = [
            _dialog("0x901", "One", transient_for="0x123"),
            _dialog("0x902", "Two", transient_for="0x123"),
            _dialog("0x903", "Three", transient_for="0x123"),
        ]
        result = session.recover(max_dismiss=1)

    assert result["dismissed"] == 1
    assert len(result["dialogs"]) == 3
    assert len(result["remaining"]) == 2
    assert result["recovered"] is False
    assert backend.key_calls == ["Escape"]
    session.close()


def test_session_recover_detects_override_redirect_popup(tmp_path):
    """recover flags an override-redirect surface that appeared after the
    last observe, even when it is not modal, transient, or focused."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.extra_windows = [
            {
                "window_id": "0x77",
                "title": "",
                "override_redirect": True,
                "modal": False,
                "transient_for": None,
                "focused": False,
            }
        ]
        result = session.recover(dismiss=False)

    assert result["recovered"] is False
    (entry,) = result["dialogs"]
    assert entry["window_id"] == "0x77"
    assert "override_redirect" in entry["reason"]
    session.close()


def test_session_recover_detects_untitled_orphan_window(tmp_path):
    """recover flags an untitled window not represented in the scene."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.extra_windows = [
            {
                "window_id": "0x88",
                "title": "",
                "modal": False,
                "transient_for": None,
                "focused": False,
            }
        ]
        result = session.recover(dismiss=False)

    assert result["recovered"] is False
    (entry,) = result["dialogs"]
    assert entry["window_id"] == "0x88"
    assert "orphan" in entry["reason"]
    session.close()


def test_session_recover_ignores_titled_out_of_scene_window(tmp_path):
    """A titled window not in the scene is not flagged (could be another app)."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.extra_windows = [
            {
                "window_id": "0x99",
                "title": "Firefox",
                "modal": False,
                "transient_for": None,
                "focused": False,
            }
        ]
        result = session.recover(dismiss=False)

    assert result["recovered"] is True
    assert result["dialogs"] == []
    session.close()


def test_session_status_includes_orphan_windows(tmp_path):
    """status() surfaces windows from the live inventory absent from the scene."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    # No extra windows → no orphans.
    result = session.status()
    assert result["orphan_windows"] == []
    # Add an out-of-scene window → it appears as an orphan.
    backend.extra_windows = [{"window_id": "0x77", "title": ""}]
    result = session.status()
    assert len(result["orphan_windows"]) == 1
    assert result["orphan_windows"][0]["window_id"] == "0x77"
    session.close()


def test_serve_recover_command(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    input_stream = io.StringIO(
        json.dumps({"id": "r1", "command": "recover", "mode": "best_effort"})
        + "\n"
        + json.dumps({"id": "bye", "command": "close"})
        + "\n"
    )
    output_stream = io.StringIO()

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.serve(input_stream, output_stream)

    responses = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    assert responses[1]["id"] == "r1"
    assert responses[1]["ok"] is True
    assert responses[1]["result"]["recovered"] is True
    assert responses[1]["result"]["dialogs"] == []
    assert responses[2]["id"] == "bye"
    session.close()


# ── Scoped targeting (find command, act query) ──────────────────────────


class ScopedBackend(FakeBackend):
    """Backend whose tree holds duplicate 'Firewall' items in two panels."""

    def snapshot_tree(self):
        return {
            "controls": [
                {
                    "automation_id": "MainWindow",
                    "name": "VulcansTrace",
                    "role": "window",
                    "depth": 0,
                    "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
                },
                {
                    "automation_id": "AgentToolsPanel",
                    "name": "Agent Tools",
                    "role": "pane",
                    "depth": 1,
                    "parent_automation_id": "MainWindow",
                    "bbox": {"left": 0, "top": 0, "width": 400, "height": 600},
                },
                {
                    "name": "Firewall",
                    "role": "list item",
                    "depth": 2,
                    "parent_automation_id": "AgentToolsPanel",
                    "actions": ["click"],
                    "bbox": {"left": 10, "top": 40, "width": 120, "height": 24},
                },
                {
                    "automation_id": "FindingsPanel",
                    "name": "Findings",
                    "role": "pane",
                    "depth": 1,
                    "parent_automation_id": "MainWindow",
                    "bbox": {"left": 400, "top": 0, "width": 400, "height": 600},
                },
                {
                    "name": "Firewall",
                    "role": "list item",
                    "depth": 2,
                    "parent_automation_id": "FindingsPanel",
                    "actions": ["click"],
                    "bbox": {"left": 410, "top": 40, "width": 120, "height": 24},
                },
            ]
        }


def test_session_find_resolves_scoped_query(tmp_path):
    session = _session(tmp_path, ScopedBackend())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.process(
            {
                "command": "find",
                "query": {"name": "Firewall", "within": "Agent Tools"},
            }
        )

    assert result["status"] == "visible"
    (match,) = result["matches"]
    assert match["ancestor_path"] == ["VulcansTrace", "Agent Tools"]
    assert match["handle"]["observed"]["name"] == "Firewall"
    assert match["handle"]["state"]["freshness"] == "retained_current"
    session.close()







def test_session_find_reports_ambiguous_no_match_and_scope_miss(tmp_path):
    session = _session(tmp_path, ScopedBackend())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        ambiguous = session.process(
            {
                "command": "find",
                "query": {"name": "Firewall"},
            }
        )
        missing = session.process({"command": "find", "query": {"name": "Nope"}})
        bad_scope = session.process(
            {"command": "find", "query": {"name": "Firewall", "within": "Nowhere"}}
        )

    assert ambiguous["status"] == "ambiguous"
    paths = sorted(
        match["ancestor_path"][-1]
        for match in ambiguous["matches"]
    )
    assert paths == ["Agent Tools", "Findings"]
    assert missing["status"] == "absent"
    assert missing["partial"] is None
    assert bad_scope["status"] == "inconclusive"
    assert bad_scope["refusal"]["code"] == "target_inconclusive"
    session.close()


def test_session_find_without_scene_returns_observe_continuation(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    result = session.process({"command": "find", "query": {"name": "Agent Tools"}})

    assert result["status"] == "inconclusive"
    assert result["freshness"] == "unknown"
    assert result["searched_windows"][0]["provider_reads"] == 0
    assert result["next"]["command"] == "observe"
    assert backend.snapshots == 0
    session.close()


def test_session_find_provider_failure_requires_one_compact_observation(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    def unavailable():
        raise RuntimeError("provider unavailable")

    backend.snapshot_tree = unavailable
    result = session.process(
        {"command": "find", "query": {"name": "Agent Tools"}, "fresh": True}
    )

    assert result["status"] == "inconclusive"
    assert result["partial"] == "provider_unavailable"
    assert result["next"] == {
        "command": "observe",
        "arguments": {"verbosity": "compact"},
        "reason": (
            "The provider scene is unavailable; take one complete compact "
            "observation before repeating this semantic query."
        ),
    }
    session.close()


def test_session_find_requires_query_object(tmp_path):
    session = _session(tmp_path)

    response = session.process({"command": "find"})

    assert response == {
        "status": "refused",
        "outcome": "not_applied",
        "error": "invalid_request",
        "refusal": {
            "code": "invalid_request",
            "path": "request",
            "message": "requires exactly one of query or handle",
        },
    }
    session.close()


class _TextStateBackend(FakeBackend):
    """get_control_state answers a text read, honouring its cap, and
    records every selector it was addressed by."""

    def __init__(self):
        super().__init__()
        self.text_reads: list = []
        self.buffer = "alpha\nbeta\ngamma"

    def get_control_state(self, **selector):
        self.text_reads.append(selector)
        cap = selector.get("max_chars")
        total = len(self.buffer)
        truncated = cap is not None and total > cap
        text = self.buffer[:cap] if truncated else self.buffer
        return {
            "name": "source note",
            "role": "edit",
            "text": text,
            "text_total": total,
            "text_truncated": truncated,
        }


def _find_read_text(session, query=None):
    return session.process(
        {
            "command": "find",
            "query": query or {"name": "Agent Tools"},
            "read_text": True,
        }
    )


def test_find_read_text_returns_a_document_whole_text(tmp_path):
    """read_text is the read that answers "what does this document say": the
    whole buffer, not the ~80-character accessible name."""
    backend = _TextStateBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = _find_read_text(session)

    assert result["status"] == "visible"
    (match,) = result["matches"]
    assert match["text"] == "alpha\nbeta\ngamma"
    assert match["text_truncated"] is False
    assert match["text_total"] == len(backend.buffer)
    session.close()


def test_find_read_text_on_an_empty_document_reads_empty_text(tmp_path):
    """A new, empty tab has no text, which is an answer, not a malformed
    reply: the payload check used to reject `text: ""`."""
    from src.sdk.navigation_contract import DEEP_FIND_SCHEMA, validate_navigation_payload

    backend = _TextStateBackend()
    backend.buffer = ""
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = _find_read_text(session)

    (match,) = result["matches"]
    assert (match["text"], match["text_total"]) == ("", 0)
    validate_navigation_payload(DEEP_FIND_SCHEMA, result)
    session.close()


def test_a_find_match_names_the_node_id_ancestor_path_takes(tmp_path):
    """Five DeepSeek runs passed a find handle to ancestor_path, reasoning that
    find gives no node id; each was told not_found and called brief for it."""
    from src.sdk.navigation_contract import DEEP_FIND_SCHEMA, validate_navigation_payload

    session = _session(tmp_path, _TextStateBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        found = _find_read_text(session)
    validate_navigation_payload(DEEP_FIND_SCHEMA, found)
    (match,) = found["matches"]
    chain = session.process({"command": "ancestor_path", "node_id": match["node_id"], "max_depth": 0})
    # ok, not not_found: the id is one the scene holds, and it names the node
    # whose ancestors find reported.
    assert chain["status"] == "ok"
    assert [row["label"] for row in chain["path"]] == match["ancestor_path"]
    session.close()


class _MenuShortcutBackend(_TextStateBackend):
    """FeatherPad's File menu: each item publishes its own accelerator."""

    def snapshot_tree(self):
        self.snapshots += 1
        return {"controls": [
            {"name": "Close", "role": "menu item", "actions": ["Press"], "shortcut": "Ctrl+Shift+Q",
             "enabled": True, "bbox": {"left": 0, "top": 280, "width": 290, "height": 22}},
            {"name": "Revert", "role": "menu item", "actions": ["Press"], "enabled": True,
             "bbox": {"left": 0, "top": 302, "width": 290, "height": 22}},
        ]}


def test_a_find_for_a_menu_item_shows_the_shortcut_its_application_publishes(tmp_path):
    """In FeatherPad Ctrl+W closes nothing; its Close is Ctrl+Shift+Q, which
    its menu item publishes. A find for that menu item shows it, and an item
    that publishes none shows none."""
    session = _session(tmp_path, _MenuShortcutBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        closing = session.process({"command": "find", "query": {"name": "Close", "role": "menu item"}})
        reverting = session.process({"command": "find", "query": {"name": "Revert", "role": "menu item"}})
    (match,) = closing["matches"]
    assert match["observed"]["shortcut"] == "Ctrl+Shift+Q"
    (match,) = reverting["matches"]
    assert "shortcut" not in match["observed"]
    session.close()


class _LabelledDocumentBackend(_TextStateBackend):
    """GNOME Text Editor's shape: header-bar labels are text, the document an edit."""

    def __init__(self, *edits):
        super().__init__()
        self.edits = edits or ("OPERATIONS NOTE",)

    def snapshot_tree(self):
        self.snapshots += 1
        controls = [
            # GTK labels report ENABLED, so their matches read as visible.
            {"name": "Open", "role": "text", "enabled": True,
             "bbox": {"left": 10, "top": 10, "width": 60, "height": 20}},
            {"name": "source-note.txt", "role": "text", "enabled": True,
             "bbox": {"left": 90, "top": 10, "width": 120, "height": 20}},
        ]
        for index, name in enumerate(self.edits):
            controls.append({"name": name, "role": "edit",
                             "bbox": {"left": 10, "top": 40 + 120 * index, "width": 280, "height": 100}})
        return {"controls": controls}


def test_a_text_read_that_meets_only_labels_points_at_the_document(tmp_path):
    """find {role: "text", read_text: true} matched GNOME Text Editor's two
    header labels, never the document, an edit control: 11 of 30 DeepSeek
    save-copy runs spent a call there and guessed again."""
    session = _session(tmp_path, _LabelledDocumentBackend())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        labels = _find_read_text(session, {"role": "text"})
        followed = session.process({"command": "find", **labels["next"]["arguments"]})

    assert labels["status"] == "ambiguous"
    assert labels["next"]["arguments"] == {
        "query": {"role": "edit"}, "scope": "current_window", "fresh": False,
        "return_handle": True, "realization": {"enabled": False}, "read_text": True,
    }
    assert followed["status"] == "visible"
    assert followed["matches"][0]["text"] == "alpha\nbeta\ngamma"
    session.close()


def test_a_text_read_does_not_choose_between_two_edits(tmp_path):
    session = _session(tmp_path, _LabelledDocumentBackend("OPERATIONS NOTE", "Search"))

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        labels = _find_read_text(session, {"role": "text"})

    assert labels["status"] == "ambiguous"
    assert labels["next"] is None
    session.close()


def test_a_find_by_role_text_that_meets_only_labels_names_the_document(tmp_path):
    """find {role: "text"} met GNOME Text Editor's header labels first in all
    fifteen DeepSeek dialog-recovery runs; one selected the file-name label by
    index and reported its ancestor chain as the text area's."""
    from src.sdk.navigation_contract import DEEP_FIND_SCHEMA, validate_navigation_payload

    session = _session(tmp_path, _LabelledDocumentBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        labels = session.process({"command": "find", "query": {"role": "text"}})
        one_label = session.process({"command": "find", "query": {"role": "text", "index": 1}})
        followed = session.process({"command": "find", **labels["next"]["arguments"]})
        (document,) = followed["matches"]
        chain = session.process(
            {"command": "ancestor_path", "node_id": document["node_id"], "max_depth": 0}
        )

    assert (labels["status"], one_label["status"]) == ("ambiguous", "visible")
    assert document["observed"]["role"] == "edit"
    for found in (labels, one_label):
        validate_navigation_payload(DEEP_FIND_SCHEMA, found)
        assert found["next"]["arguments"]["query"] == {"role": "edit"}
        # The id the reply names is the document's, and ancestor_path takes it.
        assert document["node_id"] in found["next"]["reason"]
    assert chain["status"] == "ok"
    session.close()


@pytest.mark.parametrize(
    ("edits", "query"),
    [
        (("OPERATIONS NOTE", "Search"), {"role": "text"}),
        (("OPERATIONS NOTE",), {"name": "source-note.txt"}),
    ],
    ids=["two_edits", "label_asked_by_name"],
)
def test_a_plain_find_is_not_redirected_to_an_edit_it_cannot_single_out_or_was_not_after(
    tmp_path, edits, query
):
    session = _session(tmp_path, _LabelledDocumentBackend(*edits))
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        found = session.process({"command": "find", "query": query})

    assert found["matches"] and all(row["observed"]["role"] == "text" for row in found["matches"])
    assert found["next"] is None
    session.close()


def test_a_role_text_find_behind_a_blocking_modal_is_not_redirected_to_the_document(tmp_path):
    """Behind an alert, the labels are what the find came to read, and the
    document cannot take input until the alert is answered."""
    session = _session(tmp_path, _LabelledDocumentBackend())
    blocking = {"classification": "blocking", "recovery": []}
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        with patch.object(type(session), "_semantic_blocker_truth", return_value=blocking):
            found = session.process({"command": "find", "query": {"role": "text"}})

    assert found["status"] == "ambiguous"
    assert found["next"] is None
    session.close()


def test_find_read_text_needs_no_mode_and_dispatches_no_mutation(tmp_path):
    """The text read rides find, a read command: no mode, no grant, and
    nothing but the read leaves the session."""
    backend = _TextStateBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = _find_read_text(session)

    assert result["matches"][0]["text"] == backend.buffer
    assert backend.click_calls == [] and backend.key_calls == []
    assert all("max_chars" in selector for selector in backend.text_reads)
    session.close()


def test_find_read_text_caps_long_text_and_names_the_total(tmp_path):
    backend = _TextStateBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]), patch(
        "src.session_observe.FIND_TEXT_READ_CAP", 8
    ):
        session.observe(label="initial")
        result = _find_read_text(session)

    (match,) = result["matches"]
    assert match["text"] == "alpha\nbe"
    assert match["text_truncated"] is True
    assert match["text_total"] == len(backend.buffer)
    session.close()


def test_find_read_text_names_a_control_that_holds_no_text(tmp_path):
    session = _session(tmp_path, FakeBackend())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = _find_read_text(session)

    (match,) = result["matches"]
    assert match["text"] is None
    assert "no readable text" in match["text_error"]
    session.close()


def test_find_read_text_refuses_on_unproven_ownership_like_every_read(tmp_path):
    """An ambiguous window owns no read: the same current-window refusal a
    plain find answers, with no matches and no text."""
    session = _session(tmp_path, _OwnershipBackend(_AMBIGUOUS))

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = _find_read_text(session)

    assert result["status"] == "inconclusive"
    assert result["matches"] == []
    assert [l["code"] for l in result["limitations"]] == ["window_ownership_ambiguous"]
    session.close()


def test_session_act_with_scoped_query_clicks_resolved_target(tmp_path):
    backend = ScopedBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {
                "type": "click_target",
                "query": {"name": "Firewall", "within": "Findings"},
            },
            observe=False,
        )

    assert result["status"] == "ok"
    assert result["resolution"]["matched"] == "tree:firewall:2"
    assert result["resolution"]["path"] == ["VulcansTrace", "Findings"]
    assert result["action"]["target"] == "tree:firewall:2"
    assert result["action"]["query"] == {
        "name": "Firewall",
        "within": "Findings",
    }
    assert backend.click_calls == [{
        "name": "Firewall",
        "role": "list item",
        "bbox": {
            "left": 410, "top": 40, "width": 120, "height": 24,
            "right": 530, "bottom": 64,
        },
    }]
    session.close()


def test_session_act_with_ambiguous_query_does_not_execute(tmp_path):
    backend = ScopedBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click_target", "query": {"name": "Firewall"}},
            observe=False,
        )

    assert result["status"] == "error"
    assert result["resolution"]["status"] == "ambiguous"
    assert len(result["resolution"]["matches"]) == 2
    assert backend.click_calls == []
    assert "observation" not in result
    session.close()


def test_session_scoped_query_records_scoped_selector_key(tmp_path):
    memory = tmp_path / "selectors"
    session = DesktopSession(
        ScopedBackend(),
        tmp_path / "session",
        settle=0,
        annotate=False,
        selector_memory=memory,
    )

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {
                "type": "click_target",
                "query": {"name": "Firewall", "within": "Findings"},
            },
            observe=False,
        )

    assert result["status"] == "ok"
    data = json.loads((memory / "vulcanstrace.json").read_text(encoding="utf-8"))
    entry = data["entries"]["list_item:firewall@findingspanel"]
    assert entry["successes"] == 1
    assert entry["scope"] == "FindingsPanel"
    session.close()


def test_session_query_act_warns_when_target_is_occluded(tmp_path):
    backend = FakeBackend()
    backend.extra_windows = [
        {
            "window_id": "0x999",
            "title": "Popup",
            "focused": False,
            "geometry": {"x": 0, "y": 0, "width": 300, "height": 200},
            "modal": False,
            "transient_for": 0x123,
        }
    ]
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        node = session.scene["nodes"]["tree:agenttoolstogglebutton"]
        assert node["state"]["occluded"] is True
        assert node["occluded_by"] == {"window_id": "0x999", "title": "Popup"}
        result = session.act(
            {"type": "click_target", "query": {"name": "Agent Tools"}},
            observe=False,
        )

    assert result["status"] == "ok"
    assert result["warning"] == (
        "target is occluded by window 'Popup'; it may not be clickable "
        "until that window closes"
    )
    session.close()


def test_observe_since_revision_without_event_stream_resyncs(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        snapshots = backend.snapshots
        result = session.observe(label="delta", since_revision=0)

    assert backend.snapshots == snapshots + 1
    assert result["incremental"]["mode"] == "resync"
    assert result["incremental"]["reason"] == "no native event stream available"
    session.close()


def test_observe_since_revision_with_active_stream_reports_unchanged(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        snapshots = backend.snapshots
        result = session.observe(label="delta", since_revision=0)

    assert backend.snapshots == snapshots
    assert result["status"] == "unchanged"
    assert result["incremental"]["mode"] == "unchanged"
    session.close()


def test_observe_marks_snapshot_at_post_capture_revision(tmp_path, monkeypatch):
    backend = EventBackend()
    session = _session(tmp_path, backend)
    original_snapshot = backend.snapshot_tree

    def snapshot_with_event():
        if backend.event_callback is not None:
            backend.emit(
                {
                    "type": "object:state-changed:focused",
                    "target": {"automation_id": "AgentToolsToggleButton"},
                    "payload": {"value": True},
                }
            )
        return original_snapshot()

    monkeypatch.setattr(backend, "snapshot_tree", snapshot_with_event)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="racy")

    status = session.watch_status()
    assert status["scene_stale"] is False
    session.close()


def test_observe_keeps_resync_for_structural_event_during_capture(tmp_path, monkeypatch):
    backend = EventBackend()
    session = _session(tmp_path, backend)
    original_snapshot = backend.snapshot_tree

    def snapshot_with_structural_event():
        if backend.event_callback is not None:
            backend.emit(
                {
                    "type": "window:create",
                    "target": {"name": "Popup"},
                    "structural": True,
                }
            )
        return original_snapshot()

    monkeypatch.setattr(backend, "snapshot_tree", snapshot_with_structural_event)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="racy")

    status = session.watch_status()
    assert status["scene_stale"] is True
    assert status["resync_required"] is True
    assert any("during capture" in reason for reason in status["resync_reasons"])
    session.close()


def test_wait_for_envelope_polling_mode(tmp_path):
    backend = FakeBackend()  # no native event stream -> re-observe polling
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        backend.drop_controls = True
        result = session.wait_for(
            {"control_removed": "tree:agenttoolstogglebutton"},
            timeout=1.0,
            poll=0.05,
        )

    assert result["status"] == "ok"
    assert result["mode"] == "poll"
    assert result["event_stream"]["active"] is False
    assert result["trace"]
    session.close()


def test_wait_for_envelope_event_mode(tmp_path):
    backend = EventBackend()
    session = _session(tmp_path, backend)

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.wait_for(
            {"window_opened": "Nope"}, timeout=0.2, poll=0.05
        )

    assert result["status"] == "timeout"
    assert result["mode"] == "events"
    assert "polls" in result
    assert result["event_stream"]["active"] is True
    assert result["trace"]
    session.close()


# ── Subtree-splice resync ─────────────────────────────────────────────

_SPLICE_BBOX = {"left": 100, "top": 0, "width": 200, "height": 100,
                "right": 300, "bottom": 100}
_SIDEBAR_BBOX = {"left": 0, "top": 0, "width": 90, "height": 100,
                 "right": 90, "bottom": 100}


class SpliceBackend(FakeBackend):
    """Depth-profiled backend with subtree splice hooks."""

    def __init__(self):
        super().__init__()
        self.scene_walks = 0
        self.subtree_calls = []
        self.refresh_calls = []
        self.subtree_error = None
        self.subtree_root_role = "panel"

    @staticmethod
    def _controls(view_name="OldView"):
        return [
            {"name": "App", "role": "application", "depth": 0,
             "bbox": {"left": 0, "top": 0, "width": 300, "height": 100}},
            {"name": "Window", "role": "window", "depth": 1,
             "bbox": {"left": 0, "top": 0, "width": 300, "height": 100}},
            {"name": "Sidebar", "role": "panel", "depth": 2,
             "bbox": dict(_SIDEBAR_BBOX)},
            {"name": "Content", "role": "panel", "depth": 2,
             "bbox": dict(_SPLICE_BBOX)},
            {"name": view_name, "role": "panel", "depth": 3,
             "bbox": dict(_SPLICE_BBOX)},
        ]

    def snapshot_scene_tree(self):
        self.scene_walks += 1
        return {"controls": self._controls()}

    def snapshot_subtree(self, index_path):
        self.subtree_calls.append(list(index_path))
        if self.subtree_error:
            raise RuntimeError(self.subtree_error)
        return [
            {"name": "Content", "role": self.subtree_root_role, "depth": 2,
             "bbox": dict(_SPLICE_BBOX)},
            {"name": "NewView", "role": "panel", "depth": 3,
             "bbox": dict(_SPLICE_BBOX)},
        ]

    def snapshot_subtree_refresh(self, index_path, baseline_span):
        self.refresh_calls.append(list(index_path))
        return [dict(ctrl, states=["selected"]) for ctrl in baseline_span]


def _children_changed_event(path=(0, 1), with_path=True):
    event = {
        "type": "object:children-changed:add",
        "structural": True,
        "target": {"name": "Content", "role": "panel",
                   "bbox": dict(_SPLICE_BBOX)},
        "payload": {},
        "dirty_region": dict(_SPLICE_BBOX),
    }
    if with_path:
        event["payload"]["path"] = list(path)
    return event


def test_resync_splices_changed_subtree_instead_of_full_walk(tmp_path):
    backend = SpliceBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        assert backend.scene_walks == 1
        session.event_journal.ingest(_children_changed_event())
        result = session.observe(label="resync", since_revision=0)

    assert backend.subtree_calls == [[0, 1]]
    assert backend.refresh_calls == []
    assert backend.scene_walks == 1  # no second full walk
    assert result["splice"]["spans"][0]["mode"] == "hard"
    assert result["incremental"]["splice"]["spans"][0]["mode"] == "hard"
    assert result["splice_leftovers"] == 0
    names = [node.get("name") for node in session.scene["nodes"].values()]
    assert "NewView" in names
    assert any(c.get("name") == "NewView" for c in session._last_controls)
    session.close()


def _observe_after_event(tmp_path, backend, event, monkeypatch=None, env=None):
    if monkeypatch is not None and env:
        monkeypatch.setenv(*env)
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        session.event_journal.ingest(event)
        result = session.observe(label="resync", since_revision=0)
    session.close()
    return result


def test_splice_falls_back_to_full_walk_without_event_path(tmp_path):
    backend = SpliceBackend()
    result = _observe_after_event(
        tmp_path, backend, _children_changed_event(with_path=False)
    )
    assert backend.scene_walks == 2
    assert backend.subtree_calls == []
    assert "splice" not in result


def test_splice_env_disable_falls_back_to_full_walk(tmp_path, monkeypatch):
    backend = SpliceBackend()
    result = _observe_after_event(
        tmp_path, backend, _children_changed_event(),
        monkeypatch=monkeypatch, env=("VT_SPLICE", "0"),
    )
    assert backend.scene_walks == 2
    assert backend.subtree_calls == []
    assert "splice" not in result


def test_splice_backend_failure_falls_back_to_full_walk(tmp_path):
    backend = SpliceBackend()
    backend.subtree_error = "subtree navigation failed"
    result = _observe_after_event(tmp_path, backend, _children_changed_event())
    assert backend.subtree_calls == [[0, 1]]  # attempted, then fell back
    assert backend.scene_walks == 2
    assert "splice" not in result


def test_splice_unknown_path_falls_back_to_full_walk(tmp_path):
    backend = SpliceBackend()
    result = _observe_after_event(
        tmp_path, backend, _children_changed_event(path=(9, 9))
    )
    assert backend.subtree_calls == []
    assert backend.scene_walks == 2
    assert "splice" not in result


def test_splice_root_mismatch_falls_back_to_full_walk(tmp_path):
    backend = SpliceBackend()
    backend.subtree_root_role = "window"  # indices shifted under us
    result = _observe_after_event(tmp_path, backend, _children_changed_event())
    assert backend.subtree_calls == [[0, 1]]
    assert backend.scene_walks == 2
    assert "splice" not in result


def test_empty_first_observe_keeps_splice_baseline_initialized(
    tmp_path, monkeypatch
):
    """An inaccessible first frame and unavailable topology still leave the
    incremental-resync baseline in a safe empty state."""
    backend = FakeBackend()
    backend.drop_controls = True
    session = _session(tmp_path, backend)
    monkeypatch.setattr(
        session, "_update_topology_guard", lambda **_kwargs: None
    )

    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.observe(label="empty-first")

    assert result["candidate_count"] == 0
    assert session._last_controls == []
    assert session._try_splice_controls([]) is None
    session.close()


def test_splice_soft_span_refreshes_selection_states(tmp_path):
    backend = SpliceBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        session.event_journal.ingest({
            "type": "object:selection-changed",
            "structural": True,
            "target": {"name": "Sidebar", "role": "panel",
                       "bbox": dict(_SIDEBAR_BBOX)},
            "payload": {"path": [0, 0]},
            "dirty_region": dict(_SIDEBAR_BBOX),
        })
        result = session.observe(label="resync", since_revision=0)

    assert backend.subtree_calls == []  # no hard re-walk
    assert backend.refresh_calls == [[0, 0]]
    assert backend.scene_walks == 1
    assert result["splice"]["spans"][0]["mode"] == "soft"
    assert result["splice_leftovers"] == 0
    sidebar = next(
        node for node in session.scene["nodes"].values()
        if node.get("name") == "Sidebar"
    )
    assert sidebar["state"]["selected"] is True
    session.close()


def test_session_modal_stack_enriched_with_scene_dialog(tmp_path):
    backend = FakeBackend()
    backend.extra_windows = [
        _dialog("0x999", "Rule Policy", modal=True, transient_for="0x123")
    ]
    session = _session(tmp_path, backend)
    session.scene = build_scene_graph(
        [
            {"name": "Rule Policy", "role": "dialog", "bbox": [200, 100, 700, 500], "depth": 0},
            {"name": "Save", "role": "button", "bbox": [400, 450, 480, 490], "depth": 1, "states": ["enabled"]},
            {"name": "Cancel", "role": "button", "bbox": [500, 450, 580, 490], "depth": 1, "states": ["enabled"]},
        ],
        [],
        windows=[
            {
                "window_id": "0x999",
                "title": "Rule Policy",
                "modal": True,
                "transient_for": "0x123",
                "geometry": {"x": 200, "y": 100, "width": 500, "height": 400},
            }
        ],
    )

    result = session.process({"command": "windows"})

    assert result["modal_stack"] == [
        {
            "window_id": "0x999",
            "title": "Rule Policy",
            "transient_for": "0x123",
            "focused": False,
            "purpose": "confirmation",
            "buttons": [
                {"id": "tree:save", "label": "Save", "enabled": True},
                {"id": "tree:cancel", "label": "Cancel", "enabled": True},
            ],
            "message": "",
        }
    ]
    window = next(
        entry for entry in result["windows"] if entry["window_id"] == "0x999"
    )
    assert window["dialog"]["purpose"] == "confirmation"
    assert window["dialog"]["purpose_evidence"] == "cancel + affirmative buttons"
    assert [b["label"] for b in window["dialog"]["buttons"]] == ["Save", "Cancel"]
    # The main window has no descriptor and stays untouched.
    main = next(
        entry for entry in result["windows"] if entry["window_id"] == "0x123"
    )
    assert "dialog" not in main
    assert session.status()["modal_stack"] == result["modal_stack"]
    assert session.brief()["modal_stack"][0]["purpose"] == "confirmation"
    session.close()


def test_session_status_and_brief_report_popups(tmp_path):
    session = _session(tmp_path, FakeBackend())
    session.scene = build_scene_graph(
        [
            {"name": "Main", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
            {"name": "Actions", "role": "button", "bbox": [110, 110, 260, 136], "depth": 1, "states": ["enabled"]},
            {"name": "Context", "role": "popup menu", "bbox": [110, 140, 260, 250], "depth": 0},
            {"name": "Copy", "role": "menu item", "bbox": [115, 145, 250, 165], "depth": 1},
        ],
        [],
    )

    status = session.status()
    (popup,) = status["popups"]
    assert popup["node_id"] == "tree:context"
    assert popup["type"] == "menu"
    assert popup["items"] == ["Copy"]
    assert session.brief()["pending"]["popups"] == 1
    session.close()


def test_session_windows_command_passes_window_type_sparsely(tmp_path):
    backend = FakeBackend()
    backend.extra_windows = [
        {
            "window_id": "0x777",
            "title": "Context",
            "focused": False,
            "modal": False,
            "transient_for": "0x123",
            "window_type": "popup_menu",
        },
        {
            "window_id": "0x778",
            "title": "Tool",
            "focused": False,
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
        },
    ]
    session = _session(tmp_path, backend)

    result = session.process({"command": "windows"})

    popup = next(w for w in result["windows"] if w["window_id"] == "0x777")
    assert popup["window_type"] == "popup_menu"
    normal = next(w for w in result["windows"] if w["window_id"] == "0x778")
    assert "window_type" not in normal
    main = next(w for w in result["windows"] if w["window_id"] == "0x123")
    assert "window_type" not in main
    session.close()


# ── #5: consistent top-level status on method results ──────────────────────

def test_observe_result_carries_status_ok(tmp_path):
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.observe(label="x")
    assert result["status"] == "ok"


def test_attach_result_carries_status_ok(tmp_path):
    session = _session(tmp_path)
    result = session.process({"command": "attach", "title": "X", "observe": False, "mode": "best_effort"})
    assert result["status"] == "ok"


# ── #7: CLI observe routes through the session seam ────────────────────────

def test_cmd_observe_routes_through_session(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import src.cli as cli

    backend = FakeBackend()
    monkeypatch.setattr(cli, "_make_backend", lambda: backend)
    out = tmp_path / "obs"
    args = SimpleNamespace(
        exe=None,
        pid=None,
        window_id=None,
        active=False,
        title="VulcansTrace",
        title_re=None,
        automation_id=None,
        launch_wait=3.0,
        output=out,
        visual=[],
        ocr_confidence=0.5,
        no_annotate=True,
        # The selecting attach is an admitted operation: it names its mode.
        mode="best_effort",
    )
    with patch("src.vision.ocr.list_text", return_value=[]):
        rc = cli.cmd_observe(args)
    assert rc == 0
    assert (out / "0000_observe" / "AGENT_BRIEF.md").exists()
    journal = (out / "runjournal.jsonl").read_text()
    assert '"attach"' in journal and "best_effort" in journal


def test_session_act_coords_click_bypasses_selector(tmp_path):
    """Coords-only click bypasses selector resolution and calls backend.click_at."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click", "coords": [100, 200]},
            settle=0,
            observe=False,
        )
    assert result["status"] == "ok"
    assert result["method"] == "coords_click"
    assert result["coords"] == [100, 200]
    assert result["resolution_tier"] == {"tier": "tier4", "tier3_source": None}
    assert backend.click_at_calls == [(100, 200)]
    entries = [
        json.loads(line)
        for line in session.trace_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert entries[-1]["action"] == "click"
    assert entries[-1]["status"] == "ok"
    assert entries[-1]["tier"] == "tier4"
    session.close()


def test_session_act_coords_dict_click(tmp_path):
    """Coords as {x, y} dict also works."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.act(
            {"type": "click", "coords": {"x": 50, "y": 75}},
            settle=0,
            observe=False,
        )
    assert result["status"] == "ok"
    assert result["coords"] == [50, 75]
    assert backend.click_at_calls == [(50, 75)]
    session.close()


# ---------------------------------------------------------------------------
# #8c — silent pyatspi death: concrete diagnostics
# ---------------------------------------------------------------------------


def test_session_act_watcher_death_injects_concrete_error(tmp_path):
    """When the native event watcher dies during dispatch, the result carries
    a concrete diagnostic instead of the bare status-'error' fallback."""
    backend = EventBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    session.watch_status()  # start event stream so _event_watcher is set

    def _kill_and_fail(*args, **kwargs):
        # Simulate the watcher crashing mid-dispatch (the real scenario).
        backend.event_watcher.active = False
        backend.event_watcher.error = "segfault in libatspi"
        return False

    with patch.object(session.executor, "_run_one", side_effect=_kill_and_fail):
        result = session.act(
            {"type": "click_target", "target": "tree:agent-tools"},
            observe=False,
            settle=0,
        )
    assert result["status"] == "error"
    assert "native event watcher is dead" in result["error"]
    assert "segfault in libatspi" in result["error"]
    session.close()


def test_session_act_watcher_death_no_error_string_still_diagnoses(tmp_path):
    """Watcher death without a stored error message still produces a diagnostic."""
    backend = EventBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    session.watch_status()

    def _kill_and_fail(*args, **kwargs):
        backend.event_watcher.active = False  # no .error set
        return False

    with patch.object(session.executor, "_run_one", side_effect=_kill_and_fail):
        result = session.act(
            {"type": "click_target", "target": "tree:agent-tools"},
            observe=False,
            settle=0,
        )
    assert result["status"] == "error"
    assert "native event watcher is dead" in result["error"]
    session.close()


def test_session_diagnose_silent_failure_includes_action_and_watcher(tmp_path):
    """_diagnose_silent_failure names the action type, command, and watcher state."""
    backend = EventBackend()
    session = _session(tmp_path, backend)
    session.watch_status()
    backend.event_watcher.active = False
    backend.event_watcher.error = "event loop exited"
    result = {"status": "error", "action": {"type": "click_target"}}
    request = {"command": "act"}
    message = session._diagnose_silent_failure(request, result)
    assert "click_target" in message
    assert "act" in message
    assert "native event watcher dead" in message
    assert "event loop exited" in message
    session.close()


def test_session_diagnose_silent_failure_without_watcher(tmp_path):
    """_diagnose_silent_failure still names the action when no watcher exists."""
    session = _session(tmp_path)
    result = {"status": "error", "action": {"type": "enter_text"}}
    request = {"command": "act"}
    message = session._diagnose_silent_failure(request, result)
    assert "enter_text" in message
    assert "native event watcher" not in message
    session.close()


def test_session_ensure_event_stream_preserves_watcher_error(tmp_path):
    """_ensure_event_stream stashes the dead watcher's error for later diagnostics."""
    backend = EventBackend()
    session = _session(tmp_path, backend)
    session.watch_status()  # start event stream
    backend.event_watcher.active = False
    backend.event_watcher.error = "native crash"
    session._ensure_event_stream()  # triggers restart
    assert session._last_watcher_error == "native crash"
    session.close()


# ---------------------------------------------------------------------------
# #8a — stale scene: find/query-act refresh before resolution
# ---------------------------------------------------------------------------


def _focus_event():
    return {
        "type": "object:state-changed:focused",
        "source": "fake",
        "target": {"automation_id": "AgentToolsToggleButton"},
        "payload": {"value": True},
    }


def test_session_find_refreshes_stale_scene(tmp_path):
    """find() re-observes when events have landed since the last snapshot."""
    backend = EventBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    walks_before = backend.snapshots
    session.event_journal.ingest(_focus_event())  # advance journal revision
    result = session.find({"name": "Agent Tools", "role": "button"})
    assert result["status"] == "visible"
    assert backend.snapshots > walks_before  # re-observed
    session.close()


def test_session_find_skips_refresh_when_scene_fresh(tmp_path):
    """find() does not re-observe when the scene is already current."""
    backend = EventBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    walks_before = backend.snapshots
    result = session.find({"name": "Agent Tools", "role": "button"})
    assert result["status"] == "visible"
    assert backend.snapshots == walks_before  # no re-observe
    session.close()


def test_absent_find_returns_schema_valid_exact_external_modal_route(tmp_path, monkeypatch):
    from src.sdk.navigation_contract import DEEP_FIND_SCHEMA, validate_navigation_payload

    backend = EventBackend()
    session = _session(tmp_path, backend)
    selector = {"title": "Save a File", "pid": 77, "atspi_root": 2, "atspi_path": [3]}
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    monkeypatch.setattr(session, "_active_external_modal", lambda: {
        "title": "Save a File", "modal": True, "focused": True, "attach": selector,
    })
    try:
        result = session.find({"name": "Missing filename field"}, scope="current_window")
        validate_navigation_payload(DEEP_FIND_SCHEMA, result)
        assert result["status"] == "absent"
        assert result["next"]["command"] == "attach"
        assert result["next"]["arguments"] == {**selector, "platform": "wslg"}
    finally:
        session.close()


def test_session_act_query_refreshes_stale_scene(tmp_path):
    """Query-based act re-observes before resolving when the scene is stale."""
    backend = EventBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    walks_before = backend.snapshots
    session.event_journal.ingest(_focus_event())  # advance journal revision
    result = session.act(
        {"type": "click_target", "query": {"name": "Agent Tools", "role": "button"}},
        observe=False,
        settle=0,
    )
    assert result["status"] == "ok"
    assert backend.snapshots > walks_before  # re-observed before resolving
    session.close()

# ---------------------------------------------------------------------------
# Stale topology detection and coordinate refusal
# ---------------------------------------------------------------------------


def _display_model(generation: int, source: str = "xrandr") -> DisplayModel:
    """Build a minimal DisplayModel for tests with the given generation."""
    output = DisplayOutput(
        provider_id="test:0",
        name="test0",
        logical_x=0,
        logical_y=0,
        logical_width=1920,
        logical_height=1080,
        physical_x=0,
        physical_y=0,
        physical_width=1920,
        physical_height=1080,
        scale=1.0,
        rotation=0,
        primary=True,
        enabled=True,
        mode=DisplayMode(width=1920, height=1080, refresh_hz=60.0, bit_depth=24),
        source=source,
        generation=generation,
    )
    return DisplayModel(
        outputs=(output,),
        global_bounds={"left": 0, "top": 0, "width": 1920, "height": 1080},
        topology_generation=generation,
        source=source,
    )


def test_session_act_coords_click_refused_on_stale_topology(tmp_path):
    """Coordinate-based click is refused when the guard's generation is
    newer than the receipt's. The refusal names the bump and tells the
    agent to re-observe."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    # Force the guard to a known generation 1 (no live probe).
    session._topology_guard.update(_display_model(1))
    session._topology_guard.clear_stale()
    # Simulate a generation bump on the user's monitor mid-flight.
    session._topology_guard.update(_display_model(2))
    session._update_topology_guard = lambda **_kwargs: False
    # Receipt still claims generation 1 — stale.
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.act(
            {
                "type": "click",
                "coords": [100, 200],
                "display_generation": 1,
            },
            settle=0,
            observe=False,
        )
    assert result["status"] == "error"
    assert result["error"] == "stale_topology"
    assert "Re-observe" in result["message"] or "re-observe" in result["message"]
    assert result["topology"]["stale"] is True
    assert result["topology"]["receipt_generation"] == 1
    assert result["topology"]["current_generation"] == 2
    assert result["next"]["command"] == "observe"
    # The click must NEVER have reached the backend.
    assert backend.click_at_calls == []
    session.close()


def test_session_act_coords_click_proceeds_when_topology_unchanged(tmp_path):
    """When the receipt generation matches the guard's current one (or the
    action carries no explicit generation), the click is dispatched
    normally."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    session._topology_guard.update(_display_model(3))
    session._topology_guard.clear_stale()
    session._update_topology_guard = lambda **_kwargs: False
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.act(
            {
                "type": "click",
                "coords": [150, 250],
                "display_generation": 3,
            },
            settle=0,
            observe=False,
        )
    assert result["status"] == "ok"
    assert result["method"] == "coords_click"
    assert backend.click_at_calls == [(150, 250)]
    session.close()


def test_session_act_coords_force_refreshes_topology_inside_ttl(tmp_path):
    """A hotplug inside the observe TTL is detected before coordinates can
    dispatch; the idle-observe cache is never coordinate authority."""

    class MovingBroker:
        def __init__(self):
            self.display_model = _display_model(1)
            self.refreshes = 0

        def refresh_display_model(self):
            self.refreshes += 1
            self.display_model = _display_model(2)

    backend = FakeBackend()
    backend.capture_broker = MovingBroker()
    session = _session(tmp_path, backend)
    session._topology_guard.update(_display_model(1))
    session._topology_guard.clear_stale()
    # Seed a still-fresh TTL entry. The action must bypass it.
    session._topology_probe_at = time.monotonic()

    result = session.act(
        {
            "type": "click",
            "coords": [150, 250],
            "display_generation": 1,
        },
        settle=0,
        observe=False,
    )

    assert backend.capture_broker.refreshes == 1
    assert result["status"] == "error"
    assert result["error"] == "stale_topology"
    assert result["topology"]["current_generation"] == 2
    assert backend.click_at_calls == []
    session.close()


def test_session_act_coords_click_unchanged_no_explicit_gen(tmp_path):
    """An action without an explicit display_generation is treated as a
    fresh click against the current topology — never refused."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    session._topology_guard.update(_display_model(5))
    session._topology_guard.clear_stale()
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.act(
            {"type": "click", "coords": [320, 480]},
            settle=0,
            observe=False,
        )
    assert result["status"] == "ok"
    assert backend.click_at_calls == [(320, 480)]
    session.close()


def test_session_act_semantic_click_proceeds_on_stale_topology(tmp_path):
    """Semantic actions (name+role) are never refused because they
    re-resolve through AT-SPI on every dispatch. A topology bump between
    observe and act does not block them."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    # Bump the generation AFTER the observe (simulating a hotplug).
    session._topology_guard.update(_display_model(99))
    session._topology_guard.clear_stale()
    # The action carries a semantic selector, not coords — must dispatch.
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.act(
            {"type": "click_target", "target": "tree:agenttoolstogglebutton"},
            settle=0,
            observe=False,
        )
    assert result["status"] == "ok"
    # Backend received the semantic click dispatcher, not click_at.
    assert backend.click_calls
    assert backend.click_at_calls == []
    session.close()


def test_session_topology_change_invalidates_cached_geometry(tmp_path):
    """A topology bump inside ``_update_topology_guard`` clears the
    session's coordinate-based caches so the next query/click rebuilds
    from a fresh tree."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    # Seed the session with a previous-targets cache (the kind that carries
    # bbox entries from a prior observe).
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    session._previous_targets = {
        "tree:agenttoolstogglebutton": {
            "bbox": {"left": 10, "top": 10, "width": 80, "height": 24},
        }
    }
    session._last_controls = [{"name": "Agent Tools", "role": "button"}]
    invalidations = []
    backend.invalidate_caches = lambda force=False: invalidations.append(force)
    # Force the guard to see a generation bump (without a live probe).
    previous_gen = session._topology_guard.generation
    # Inject a probe that produces a higher generation.
    new_model = _display_model(previous_gen + 1)
    with patch.object(session, "_probe_display_model", return_value=new_model):
        result_changed = session._update_topology_guard()
    assert result_changed is True
    assert session._previous_targets == {}
    assert session._last_controls == []
    assert invalidations == [True]
    assert session._topology_guard.generation == previous_gen + 1
    # An unchanged probe is a no-op.
    with patch.object(session, "_probe_display_model", return_value=new_model):
        result_unchanged = session._update_topology_guard()
    assert result_unchanged is False
    session.close()


def test_session_act_mid_act_topology_change_flags_receipt_stale(tmp_path):
    """When the topology bumps during the act's settle/observe, the
    returned result carries a ``topology_stale`` flag plus a re-observe
    warning so the agent doesn't trust the just-applied coordinates."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    session._topology_guard.update(_display_model(1))
    session._topology_guard.clear_stale()
    # Bump the guard to generation 2 with stale=True, simulating a
    # topology change detected by the post-act observe.
    session._topology_guard.update(_display_model(2))
    # The guard is now stale; the mid-act check should append a warning.
    result = {
        "action": {"type": "click", "coords": [10, 20]},
        "status": "ok",
    }
    session._check_mid_act_topology_change(result)
    assert result["topology_stale"] is True
    assert "re-observe" in result["warning"].lower()
    # Semantic actions are not flagged (no coords in the action).
    semantic_result = {
        "action": {"type": "click_target", "target": "tree:x"},
        "status": "ok",
    }
    session._check_mid_act_topology_change(semantic_result)
    assert "topology_stale" not in semantic_result
    session.close()


def test_session_probe_display_model_returns_none_on_failure(tmp_path):
    """When the platform probe raises, the session keeps the previous
    snapshot rather than crashing the observe path."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch(
        "src.platform.display_providers.probe_display_model",
        side_effect=RuntimeError("xrandr exploded"),
    ):
        snapshot = session._probe_display_model()
    assert snapshot is None
    # The guard is left untouched (no exception escapes).
    before = session._topology_guard.generation
    with patch(
        "src.platform.display_providers.probe_display_model",
        side_effect=RuntimeError("still broken"),
    ):
        changed = session._update_topology_guard()
    assert changed is None
    assert session._topology_guard.generation == before
    session.close()


# ── proposal-driven dispatch gate ───────────────────────────


class _CaptureStub:
    """Minimal CaptureResult stand-in: generation + frame origin + to_dict."""

    def __init__(self, generation: int = 1, origin=None) -> None:
        self.display_generation = generation
        self.frame_origin = origin if origin is not None else {"x": 0, "y": 0}

    def to_dict(self):
        return {
            "display_generation": self.display_generation,
            "frame_origin": self.frame_origin,
        }


def _contours_proposal(frame, *, display_generation: int):
    """One fixed contours proposal stamped from the frame it actually read.

    Region (150,100,40x20) deliberately avoids FakeBackend's tree button
    (10,10,80x24) so the proposal fuses as its own vision: node rather than
    merging into the control as provenance.
    """
    from src.vision.contracts import RegionProposal, hash_frame

    return [
        RegionProposal(
            region={"left": 150, "top": 100, "width": 40, "height": 20},
            source="contours",
            provider_id="contours_cv2",
            frame_sha256=hash_frame(frame),
            display_generation=display_generation,
            label="",
            kind="region",
            confidence=0.62,
        )
    ]


def _proposal_session(tmp_path, frame=None, generation: int = 1, *, attached=False):
    """Session whose observe yields one vision:contours-region candidate."""
    backend = FakeBackend()
    if not attached:
        backend.window_id = None
    if frame is not None:
        backend.screenshot_region = lambda bbox=None: frame
    backend._last_capture_result = _CaptureStub(generation=generation)
    session = _session(tmp_path, backend)
    return session, backend


def _observe_with_proposal(session):
    with patch("src.vision.ocr.list_text", return_value=[]), patch(
        "src.vision.providers.ContoursProvider.propose",
        lambda self, frame, *, display_generation: _contours_proposal(
            frame, display_generation=display_generation
        ),
    ), patch(
        "src.platform.display_providers.probe_display_model",
        return_value=None,
    ):
        return session.observe(label="initial")


@pytest.mark.parametrize("attached", [False, True], ids=["unbound", "attached"])
def test_session_vision_proposal_observation_and_input(tmp_path, attached):
    """The same fresh proposal is observable in both contexts, but only the
    deliberately unbound operation may release the seat click."""
    session, backend = _proposal_session(tmp_path, attached=attached)
    summary = _observe_with_proposal(session)
    assert summary["proposal_count"] == 1
    candidates = json.loads(
        (session.latest_observation / "candidates.json").read_text()
    )
    target = candidates["targets"]["vision:contours-region"]
    assert target["kind"] == "vision_proposal"
    if attached:
        assert not target["suggested_action"]
        assert target["refusal"]["code"] == "attached_visual_input_unavailable"
    else:
        assert target["suggested_action"]["coords"] == [170, 110]

    with patch("src.vision.ocr.list_text", return_value=[]), patch(
        "src.platform.display_providers.probe_display_model",
        return_value=None,
    ):
        result = session.act(
            {"type": "click_target", "target": "vision:contours-region"},
            settle=0,
            observe=False,
        )
    if attached:
        assert result["refusal"]["code"] == "attached_visual_input_unavailable"
        assert result["outcome"] == "not_applied" and backend.click_at_calls == []
        session.close()
        return
    assert result["status"] == "ok"
    # relative=False: screen-absolute coords pass through untranslated.
    assert backend.click_at_calls == [(170, 110)]
    receipt = result["proposal"]
    assert receipt["provider_id"] == "contours_cv2"
    assert receipt["confidence"] == 0.62
    assert receipt["display_generation"] == 1
    assert len(receipt["frame_sha256"]) == 64
    assert result["resolution_tier"] == {
        "tier": "tier3",
        "tier3_source": "contours",
    }
    session.close()


def test_session_act_vision_proposal_refused_on_generation_bump(tmp_path):
    """Synthetic generation bump: the proposal's display_generation predates
    the guard's current generation — typed refusal, no dispatch."""
    session, backend = _proposal_session(tmp_path, generation=1)
    _observe_with_proposal(session)
    # Topology moved on after the observe (scale/hotplug class change).
    session._topology_guard.update(_display_model(2))
    with patch("src.vision.ocr.list_text", return_value=[]), patch(
        "src.platform.display_providers.probe_display_model",
        return_value=None,
    ):
        result = session.act(
            {"type": "click_target", "target": "vision:contours-region"},
            settle=0,
            observe=False,
        )
    assert result["status"] == "error"
    assert result["error"] == "stale_topology"
    assert result["topology"]["receipt_generation"] == 1
    assert result["topology"]["current_generation"] == 2
    assert result["proposal"]["provider_id"] == "contours_cv2"
    assert result["next"]["command"] == "observe"
    # Stale candidates refuse, never dispatch.
    assert backend.click_at_calls == []
    session.close()


def test_session_act_vision_proposal_force_refreshes_inside_ttl(tmp_path):
    """The proposal gate force-probes even when the prior observe populated a
    still-fresh topology TTL entry."""

    class MovingBroker:
        def __init__(self):
            self.display_model = _display_model(1)
            self.refreshes = 0

        def refresh_display_model(self):
            self.refreshes += 1
            self.display_model = _display_model(2)

    session, backend = _proposal_session(tmp_path, generation=1)
    _observe_with_proposal(session)
    backend.capture_broker = MovingBroker()
    session._topology_guard.update(_display_model(1))
    session._topology_guard.clear_stale()
    session._topology_probe_at = time.monotonic()

    result = session.act(
        {"type": "click_target", "target": "vision:contours-region"},
        settle=0,
        observe=False,
    )

    assert backend.capture_broker.refreshes == 1
    assert result["status"] == "error"
    assert result["error"] == "stale_topology"
    assert backend.click_at_calls == []
    session.close()


def test_session_act_vision_proposal_refused_on_frame_change(tmp_path):
    """Frame change (theme/scale/view class): the agent pins the pre-change
    observation's candidates file; its proposal names a frame that is not
    the latest capture — typed stale_frame refusal, no dispatch."""
    session, backend = _proposal_session(tmp_path)
    _observe_with_proposal(session)
    old_candidates = session.latest_observation / "candidates.json"
    # Screen content changes; a fresh observe captures a different frame.
    backend.screenshot_region = lambda bbox=None: np.ones(
        (400, 300, 3), dtype=np.uint8
    )
    _observe_with_proposal(session)

    with patch("src.vision.ocr.list_text", return_value=[]), patch(
        "src.platform.display_providers.probe_display_model",
        return_value=None,
    ):
        result = session.act(
            {
                "type": "click_target",
                "target": "vision:contours-region",
                "targets_file": str(old_candidates),
            },
            settle=0,
            observe=False,
        )
    assert result["status"] == "error"
    assert result["error"] == "stale_frame"
    assert "different frame" in result["message"]
    assert result["next"]["command"] == "observe"
    assert backend.click_at_calls == []
    session.close()


def test_session_act_vision_template_rematch_exempt_from_gate(tmp_path):
    """Template-backed vision nodes re-match live at dispatch (fresh
    capture, fresh geometry), so they self-heal like semantic actions —
    the gate never refuses them even with old stamps."""
    session, backend = _proposal_session(tmp_path)
    session.scene = {
        "nodes": {
            "vision:gear": {
                "visual": "templates/gear.png",
                "proposal": {
                    "source": "template",
                    "provider_id": "template_registry",
                    "confidence": 0.9,
                    "frame_sha256": "0" * 64,
                    "display_generation": 0,
                },
            }
        }
    }
    session._last_frame_sha256 = "f" * 64
    refusal = session._refuse_stale_proposal_action(
        {"type": "click_target", "target": "vision:gear"},
        target_id="vision:gear",
    )
    assert refusal is None
    session.close()


def test_deep_find_generic_list_item_omits_click_continuation():
    handle = {"query": {"name": "Agent"}}

    result = SessionObserveMixin._deep_find_next_operation(
        node={"role": "list item", "actionable": True},
        handle=handle,
        state="visible",
        current=True,
    )

    assert result is None


def test_session_find_next_re_resolves_exact_query(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="handle")
        found = session.process(
            {
                "command": "find",
                "query": {"name": "Agent Tools", "role": "button"},
            }
        )
        handle = found["matches"][0]["handle"]
        assert isinstance(
            handle["authority"]["window"]["identity"],
            int,
        )
        assert found["next"] == {
            "command": "act",
            "arguments": {
                "action": {
                    "type": "click",
                    "query": {
                        "name": "Agent Tools",
                        "role": "button",
                    },
                }
            },
            "reason": (
                "one current visible actionable semantic target; the exact "
                "query is re-resolved at dispatch and refuses ambiguity"
            ),
        }
        revalidated = session.process({"command": "find", "handle": handle})
        acted = session.process(
            {
                "command": "act",
                "action": {"type": "click", "handle": handle},
                "observe": False,
                "mode": "best_effort",
            }
        )

    assert validate_navigation_payload("vtcu.semantic_handle/1", handle) == handle
    assert revalidated["status"] == "visible"
    assert revalidated["matches"][0]["handle"]["state"]["freshness"] == "fresh"
    assert acted["status"] == "ok"
    assert acted["handle_revalidation"]["previous_handle_id"] == handle["handle_id"]
    assert len(backend.click_calls) == 1
    session.close()


def test_session_handle_bound_act_carries_revalidated_semantic_selector(
    tmp_path,
):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    captured = {}

    def capture_dispatch(action, _index):
        captured.update(action)
        return True

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="handle-selector")
        found = session.process(
            {
                "command": "find",
                "query": {"name": "Agent Tools", "role": "button"},
            }
        )
        handle = found["matches"][0]["handle"]
        with patch.object(
            session.executor,
            "_run_one",
            side_effect=capture_dispatch,
        ):
            result = session.process(
                {
                    "command": "act",
                    "action": {"type": "click", "handle": handle},
                    "observe": False,
                    "mode": "best_effort",
                }
            )

    assert result["status"] == "ok"
    assert captured["target"] == result["handle_revalidation"]["node_id"]
    assert captured["name"] == "Agent Tools"
    assert captured["role"] == "button"
    assert captured["automation_id"] == "AgentToolsToggleButton"
    session.close()

def test_handle_blocker_recovery_selects_source_postcondition() -> None:
    from src.session_act import _blocker_recovery_expectation

    expectation, label = _blocker_recovery_expectation(
        {
            "handle": {
                "observed": {
                    "name": "Keep result set",
                    "role": "button",
                }
            },
            "blocker": {
                "recovery": [
                    {
                        "label": "Keep result set",
                        "request": {
                            "action": {
                                "type": "click",
                                "query": {
                                    "name": "Keep result set",
                                    "role": "button",
                                },
                            },
                            "expect": {
                                "control_removed": (
                                    "Discard result set confirmation"
                                )
                            },
                        },
                        "postcondition": {
                            "control_removed": (
                                "Discard result set confirmation"
                            )
                        },
                    }
                ]
            },
        },
        {"type": "click", "name": "Keep result set"},
    )

    assert expectation == {
        "control_removed": "Discard result set confirmation"
    }
    assert label == "Keep result set"


def test_handle_blocker_recovery_supersedes_speculative_expectation(
    tmp_path,
    monkeypatch,
) -> None:
    session = _session(tmp_path, FakeBackend())
    source_expectation = {
        "control_removed": "Discard result set confirmation"
    }
    revalidation = {
        "node_id": "tree:keep-result",
        "handle": {
            "observed": {
                "name": "Keep result set",
                "role": "button",
            }
        },
        "blocker": {
            "recovery": [
                {
                    "label": "Keep result set",
                    "request": {
                        "action": {
                            "type": "click",
                            "query": {
                                "name": "Keep result set",
                                "role": "button",
                            },
                        },
                        "expect": source_expectation,
                    },
                    "postcondition": source_expectation,
                }
            ]
        },
    }
    observed_expectation = {}

    def fake_act_once(_action, **kwargs):
        observed_expectation.update(kwargs["expect"])
        return {
            "status": "ok",
            "outcome": "applied",
            "expectations": {
                "expectations_met": True,
                "results": [
                    {
                        "expectation": (
                            "control_removed: "
                            "Discard result set confirmation"
                        ),
                        "met": True,
                        "actual": ["tree:keep-result"],
                    }
                ],
            },
        }

    monkeypatch.setattr(
        session,
        "_revalidate_semantic_handle",
        lambda _handle: revalidation,
    )
    monkeypatch.setattr(session, "_act_once", fake_act_once)
    monkeypatch.setattr(session, "_record_act", lambda _result: None)

    result = session.act(
        {
            "type": "click",
            "handle": {
                "query": {
                    "name": "Keep",
                    "role": "button",
                }
            },
        },
        expect={"popup_closed": "Discard result set confirmation"},
        verbosity="full",
    )

    assert observed_expectation == source_expectation
    assert result["expectations"]["expectations_met"] is True
    assert result["expectation_authority"] == {
        "source": "handle_revalidation.blocker.recovery",
        "recovery_label": "Keep result set",
        "requested_expectation_superseded": True,
    }
    session.close()

def _popup_blocker_session(tmp_path, monkeypatch):
    """A scene with one owned popup holding a named item and a blank one."""
    from src.scene import build_scene_graph
    import src.session_observe as observe_module

    session = _session(tmp_path, FakeBackend())
    controls = [
        {"name": "Editor", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0,
         "window_id": 4194309},
        {"name": "Menu", "role": "menu", "depth": 1},
        {"name": "Save as", "role": "menu item", "depth": 2},
        {"name": "", "role": "menu item", "depth": 2},
    ]
    session.scene = build_scene_graph(controls, [])
    monkeypatch.setattr(session, "_current_window", lambda: {"window_id": 4194309})
    monkeypatch.setattr(
        session, "_semantic_blocker_truth",
        lambda *a, **k: {"classification": "ambiguous", "evidence": [
            {"source": "retained_scene_popup"}]},
    )
    monkeypatch.setattr(session, "_deep_find_recovery_targets", lambda *a, **k: set())
    monkeypatch.setattr(session, "_semantic_handle_authority", lambda **k: {})
    return session, observe_module


def _blank_and_named_ids(session):
    nodes = session.scene["nodes"]
    named = next(i for i, n in nodes.items()
                 if str(n.get("name") or "").strip() == "Save as")
    blank = next(i for i, n in nodes.items()
                 if str(n.get("role") or "") == "menu item"
                 and not str(n.get("name") or "").strip())
    return named, blank


def test_named_readable_popup_item_is_mutable_by_handle(tmp_path, monkeypatch):
    """A popup is `ambiguous` evidence, which used to refuse EVERY handle
    mutation inside it - even an item the tool had just resolved by name and
    reported readable, so Save As was unreachable in Notepad's WinUI flyout
    while the identical click was allowed through a query
    (`_unreadable_popup_target` returns early for a labelled node). A label
    carries intent; the guard's real subject is blind addressing.
    """
    session, observe_module = _popup_blocker_session(tmp_path, monkeypatch)
    named, _ = _blank_and_named_ids(session)
    monkeypatch.setattr(observe_module, "revalidate_semantic_handle",
                        lambda *a, **k: {"node_id": named})

    result = session._revalidate_semantic_handle(
        {"query": {"name": "Save as", "role": "menu item"}}, for_mutation=True)

    assert result["node_id"] == named
    session.close()


def test_blank_popup_item_is_still_refused_by_handle(tmp_path, monkeypatch):
    """The case the guard exists for: an index into blank-labelled menu items
    names a node, never its purpose. A fresh agent clicked `{role: "menu item",
    index: 2}` in Text Editor's main menu - Save - and overwrote the file its
    task protected. This direction must not move.
    """
    session, observe_module = _popup_blocker_session(tmp_path, monkeypatch)
    _, blank = _blank_and_named_ids(session)
    monkeypatch.setattr(observe_module, "revalidate_semantic_handle",
                        lambda *a, **k: {"node_id": blank})

    with pytest.raises(observe_module.SemanticHandleRefusal) as error:
        session._revalidate_semantic_handle(
            {"query": {"role": "menu item", "index": 2}}, for_mutation=True)

    assert error.value.code == "target_blocked"
    session.close()


def test_session_handle_watcher_drift_refuses_before_action_dispatch(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="handle")
        found = session.process(
            {
                "command": "find",
                "query": {"name": "Agent Tools", "role": "button"},
            }
        )
        handle = found["matches"][0]["handle"]
        session._event_watcher = None
        session._event_stream_epoch = int(
            handle["authority"]["watcher_generation"]
        ) + 1
        result = session.process(
            {
                "command": "act",
                "action": {"type": "click", "handle": handle},
                "observe": False,
                "mode": "best_effort",
            }
        )

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["error"] == "watcher_generation_drift"
    assert result["refusal"]["query"] == handle["query"]
    assert result["next"]["command"] == "find"
    assert result["next"]["arguments"] == {
        "query": handle["query"],
        "scope": "current_window",
        "fresh": True,
        "return_handle": True,
    }
    assert result["postcondition"]["mutation_outcome"] == "not_applied"
    assert result["postcondition"]["retry_allowed"] is False
    assert result["postcondition"]["requires_fresh_target"] is True
    assert backend.click_calls == []

    # Follow the returned next continuation unchanged to obtain a fresh handle,
    # then dispatch the action with the fresh handle and verify execution.
    with patch("src.vision.ocr.list_text", return_value=[]):
        replayed = session.process(
            {"command": result["next"]["command"], **result["next"]["arguments"]}
        )
        assert replayed["status"] in {"visible", "resolved"}
        fresh_handle = replayed["matches"][0]["handle"]
        replayed_act = session.process(
            {
                "command": "act",
                "action": {"type": "click", "handle": fresh_handle},
                "observe": False,
                "mode": "best_effort",
            }
        )
    assert replayed_act["status"] == "ok"
    assert len(backend.click_calls) == 1
    session.close()



def test_session_find_refuses_route_shape_with_exact_correction(tmp_path):
    session = _session(tmp_path, FakeBackend())
    result = session.process(
        {
            "command": "find",
            "goal": {"name": "Run", "role": "button"},
            "scope": "current_window",
            "budget": {"max_steps": 4},
        }
    )

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["next"] == {
        "command": "find",
        "arguments": {
            "query": {"name": "Run", "role": "button"},
            "scope": "current_window",
            "fresh": False,
            "return_handle": True,
        },
        "reason": (
            "replay this query: semantic target fields belong under "
            "find.query, an unreadable key with a known replacement "
            "is swapped, and route-only keys are dropped"
        ),
    }
    session.close()


def test_post_action_receipt_cannot_publish_a_stale_mcp_target(tmp_path):
    from src.mcp_target_refs import McpTargetReferences

    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)
    references = McpTargetReferences()
    query = {"name": "Ask the Security Agent", "role": "textbox"}
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="before-focus")
            found = references.project_result(
                session.process({"command": "find", "query": query})
            )
            original = found["matches"][0]["handle"]
            focused = references.project_result(
                session.process(
                    {
                        "command": "act",
                        "mode": "best_effort",
                        **references.expand_request(
                            "act", {"action": {"type": "click", "handle": original}}
                        ),
                    }
                )
            )
            assert focused["status"] == "ok"
            receipt = focused["handle_revalidation"]
            assert "handle" not in receipt
            assert receipt["phase"] == "pre_dispatch"
            assert receipt["invalidated_by"] == "scene_revision_drift"

            stale = session.process(
                {
                    "command": "type",
                    "mode": "best_effort",
                    **references.expand_request(
                        "type", {"handle": original, "text": "must not be written"}
                    ),
                }
            )
            assert stale["error"] == "scene_revision_drift"
            assert backend.text_value == ""
            fresh = references.project_result(
                session.process({"command": "find", "query": query, "fresh": True})
            )
            typed = session.process(
                {
                    "command": "type",
                    "mode": "best_effort",
                    **references.expand_request(
                        "type",
                        {
                            "handle": fresh["matches"][0]["handle"],
                            "text": "verified fresh input",
                            "real_focus": False,
                        },
                    ),
                }
            )
            assert typed["status"] == "ok"
            assert backend.text_value == "verified fresh input"
            assert "handle" not in typed["handle_revalidation"]
    finally:
        references.close()
        session.close()


def test_session_type_consumes_semantic_handle_transactionally(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="handle-input")
        found = session.process(
            {
                "command": "find",
                "query": {
                    "name": "Ask the Security Agent",
                    "role": "textbox",
                },
            }
        )
        result = session.process(
            {
                "command": "type",
                "handle": found["matches"][0]["handle"],
                "text": "bounded input",
                "real_focus": False,
                "observe": False,
                "mode": "best_effort",
            }
        )

    assert result["status"] == "ok"
    assert result["handle_revalidation"]["node_id"]
    assert "handle" not in result["handle_revalidation"]
    assert backend.text_value == "bounded input"
    session.close()


def test_a_dispatched_splice_is_not_flattened_into_a_whole_input_write(tmp_path):
    """The session dispatcher coerced ``replace`` with ``bool()``, so a
    splice spec arrived as "overwrite everything" and a live proof
    replaced a whole document with the one line it was asked to edit.
    The spec must survive dispatch intact."""
    backend = FakeBackend()
    backend.with_input = True
    backend.text_value = "alpha\nbeta\ngamma\n"
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="splice-input")
        result = session.process(
            {
                "command": "type",
                "query": {"name": "Ask the Security Agent", "role": "textbox"},
                "text": "BETA",
                "replace": {"match": "beta"},
                "real_focus": False,
                "observe": False,
                "mode": "best_effort",
            }
        )

    assert result["status"] == "ok", result
    assert backend.text_value == "alpha\nBETA\ngamma\n"
    # The agent must be able to see that the rest of the buffer survived.
    assert result["enter"]["replaced"]["occurrences"] == 1
    assert result["enter"]["replaced"]["preserved_length"] == len("alpha\n\ngamma\n")
    session.close()

def test_a_splice_sent_as_a_json_string_refuses_instead_of_overwriting(tmp_path):
    """The dispatcher kept ``bool()`` for
    everything but a mapping, so ``replace='{"match": "beta"}'`` arrived as
    "overwrite everything" and the document became its one replacement
    line. Dispatch passes the value through; the executor refuses it before
    any write and names the object form."""
    backend = FakeBackend()
    backend.with_input = True
    backend.text_value = "alpha\nbeta\ngamma\n"
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="splice-string")
        result = session.process(
            {
                "command": "type",
                "query": {"name": "Ask the Security Agent", "role": "textbox"},
                "text": "BETA",
                "replace": '{"match": "beta"}',
                "real_focus": False,
                "observe": False,
                "mode": "best_effort",
            }
        )

    assert result["status"] == "error", result
    assert result["enter"]["outcome"] == "not_applied"
    assert "send it as an object" in result["error"]
    assert backend.text_value == "alpha\nbeta\ngamma\n"
    session.close()



def test_session_stale_handle_type_refusal_and_fresh_replay(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="handle-initial")
        found = session.process(
            {
                "command": "find",
                "query": {
                    "name": "Ask the Security Agent",
                    "role": "textbox",
                },
            }
        )
        handle = found["matches"][0]["handle"]

        # Induce a real revision change through a fresh observation
        session.observe(label="revision-bump")

        # Attempt type with the stale handle
        stale_result = session.process(
            {
                "command": "type",
                "handle": handle,
                "text": "bounded input",
                "real_focus": False,
                "observe": False,
                "mode": "best_effort",
            }
        )

    # Mutation must be refused without dispatch; text must remain unchanged
    assert stale_result["status"] == "refused"
    assert stale_result["outcome"] == "not_applied"
    assert stale_result["error"] == "scene_revision_drift"
    assert backend.text_value == ""

    # Postcondition must fail-closed: no mutation applied, retry not allowed without fresh target
    postcondition = stale_result["postcondition"]
    assert postcondition["mutation_outcome"] == "not_applied"
    assert postcondition["retry_allowed"] is False
    assert postcondition["requires_fresh_target"] is True
    assert postcondition["continuation_available"] is True
    assert postcondition["requires_exact_next_replay"] is True

    # Next continuation must offer canonical fresh find for the same query
    next_cmd = stale_result["next"]
    assert next_cmd["command"] == "find"
    assert next_cmd["arguments"] == {
        "query": handle["query"],
        "scope": "current_window",
        "fresh": True,
        "return_handle": True,
    }

    # Follow returned next unchanged to relocate the target
    with patch("src.vision.ocr.list_text", return_value=[]):
        refreshed = session.process(
            {"command": next_cmd["command"], **next_cmd["arguments"]}
        )
        assert refreshed["status"] in {"visible", "resolved"}
        fresh_handle = refreshed["matches"][0]["handle"]
        assert fresh_handle != handle

        # Type using the fresh handle and verify actual backend text is updated
        type_result = session.process(
            {
                "command": "type",
                "handle": fresh_handle,
                "text": "bounded input",
                "real_focus": False,
                "observe": False,
                "mode": "best_effort",
            }
        )

    assert type_result["status"] == "ok"
    assert backend.text_value == "bounded input"
    session.close()


def test_session_stale_handle_recovery_fails_closed_on_ambiguity_or_missing(tmp_path):
    backend = FakeBackend()
    backend.with_input = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="handle-initial")
        found = session.process(
            {
                "command": "find",
                "query": {
                    "name": "Ask the Security Agent",
                    "role": "textbox",
                },
            }
        )
        handle = found["matches"][0]["handle"]
        session.observe(label="revision-bump")
        stale_result = session.process(
            {
                "command": "type",
                "handle": handle,
                "text": "should not be applied",
                "real_focus": False,
                "observe": False,
                "mode": "best_effort",
            }
        )

    assert stale_result["status"] == "refused"
    assert backend.text_value == ""

    # 1. Unsafe ambiguity: when lookup yields multiple matches, recovery must not pick another target
    backend.duplicate_input = True
    with patch("src.vision.ocr.list_text", return_value=[]):
        ambiguous_result = session.process(
            {
                "command": stale_result["next"]["command"],
                **stale_result["next"]["arguments"],
            }
        )
    assert ambiguous_result["status"] == "ambiguous"
    assert backend.text_value == ""

    # 2. Missing target: when lookup yields no match, recovery must not dispatch
    backend.duplicate_input = False
    backend.with_input = False
    with patch("src.vision.ocr.list_text", return_value=[]):
        missing_result = session.process(
            {
                "command": stale_result["next"]["command"],
                **stale_result["next"]["arguments"],
            }
        )
    assert missing_result["status"] == "absent"
    assert backend.text_value == ""
    session.close()


def test_session_scroll_into_view_consumes_semantic_handle(tmp_path):
    backend = FakeBackend(geometry={"x": 0, "y": 0, "width": 300, "height": 400})
    backend.scroll_mode = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="handle-scroll")
        found = session.process(
            {
                "command": "find",
                "query": {"name": "Deep Row", "role": "button"},
            }
        )
        handle = found["matches"][0]["handle"]
        assert handle["state"]["viewport"] == "off_viewport"
        result = session.process(
            {
                "command": "scroll_into_view",
                "handle": handle,
                "verbosity": "compact",
                "mode": "best_effort",
            }
        )

    assert result["status"] == "ok"
    assert result["scrolled"] >= 1
    assert result["handle_revalidation"]["invalidated_by"] == "scene_revision_drift"
    assert "handle" not in result["handle_revalidation"]
    assert backend.scroll_calls
    session.close()


def test_session_handle_refuses_exact_owned_modal_before_dispatch(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    session._navigation_brief_platform = lambda: "windows"
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="handle-owner")
        found = session.process(
            {
                "command": "find",
                "query": {"name": "Agent Tools", "role": "button"},
            }
        )
        backend.extra_windows = [
            {
                "window_id": "0x456",
                "title": "Owned confirmation",
                "focused": True,
                "modal": True,
                "transient_for": "0x123",
            }
        ]
        result = session.process(
            {
                "command": "act",
                "action": {
                    "type": "click",
                    "handle": found["matches"][0]["handle"],
                },
                "observe": False,
                "mode": "best_effort",
            }
        )

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["error"] == "target_blocked"
    assert result["refusal"]["blocker"]["classification"] == "blocking"
    assert backend.click_calls == []
    session.close()


def test_session_recovery_query_resolves_private_target_identity(
    tmp_path,
):
    session = _session(tmp_path)
    scene = {
        "nodes": {
            "tree:confirmation": {
                "id": "tree:confirmation",
                "name": "Discard result set confirmation",
                "role": "panel",
                "parent_id": None,
                "children": ["tree:keep"],
                "state": {"visible": True},
            },
            "tree:keep": {
                "id": "tree:keep",
                "name": "Keep result set",
                "role": "button",
                "parent_id": "tree:confirmation",
                "children": [],
                "actionable": True,
                "state": {"visible": True, "enabled": True},
            },
        }
    }
    blocker = {
        "recovery": [
            {
                "request": {
                    "action": {
                        "type": "click",
                        "query": {
                            "name": "Keep result set",
                            "role": "button",
                            "within": "Discard result set confirmation",
                        },
                    },
                    "expect": {
                        "control_removed": "Discard result set confirmation"
                    },
                }
            }
        ]
    }

    assert session._deep_find_recovery_targets(
        blocker,
        scene,
    ) == {"tree:keep"}
    assert session._deep_find_recovery_request(
        blocker,
        scene,
        "tree:keep",
    ) == {
        "action": {
            "type": "click",
            "query": {
                "name": "Keep result set",
                "role": "button",
                "within": "Discard result set confirmation",
            },
        },
        "expect": {
            "control_removed": "Discard result set confirmation"
        },
    }
    session.close()


def test_session_find_blocker_recovery_next_carries_source_postcondition(
    tmp_path,
):
    session = _session(tmp_path)
    request = {
        "action": {
            "type": "click",
            "query": {"name": "Keep result set", "role": "button"},
        },
        "expect": {
            "control_removed": "Discard result set confirmation"
        },
    }

    result = session._deep_find_next_operation(
        node={
            "name": "Keep result set",
            "role": "button",
            "actionable": True,
        },
        handle={
            "query": {"name": "Keep result set", "role": "button"}
        },
        state="visible",
        current=True,
        recovery_request=request,
    )

    assert result == {
        "command": "act",
        "arguments": request,
        "reason": (
            "one current visible source-labeled blocker recovery; "
            "replay its exact action and postcondition"
        ),
    }
    session.close()


def test_session_find_accepts_w84_scope_realization_and_budget(tmp_path):
    session = _session(tmp_path)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="deep-find")
    result = session.process(
        {
            "command": "find",
            "query": {"name": "Agent Tools"},
            "scope": "current_window",
            "realization": {"enabled": False},
            "budget": {"max_results": 1, "max_view_transitions": 0},
        }
    )
    assert result["schema"] == DEEP_FIND_SCHEMA
    assert result["status"] == "visible"
    assert len(result["matches"]) == 1
    assert result["budget"]["max_results"] == 1
    session.close()


def test_session_find_refuses_workspace_scope_outside_federation(tmp_path):
    session = _session(tmp_path)
    result = session.process(
        {
            "command": "find",
            "query": {"name": "Agent Tools"},
            "scope": "workspace",
        }
    )
    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["error"] == "unsupported_scope"
    assert result["refusal"]["path"] == "request.scope"
    # A fresh agent asked for workspace scope and could not tell from the
    # reply whether it had lost desktop-wide search or was in a one-lane
    # session.
    message = result["refusal"]["message"]
    assert "federated session" in message
    assert "active_platform' already covers every window" in message
    session.close()


def test_find_query_refusal_repairs_the_guess_into_a_replayable_next(tmp_path):
    """A target row publishes 'label', so callers passed it back. The
    refusal named the unusable key, and its ``next`` dropped it - handing
    back a broader search nobody asked for (repeated `find`
    retries)."""
    session = _session(tmp_path)
    result = session.process(
        {"command": "find", "query": {"label": "Save", "role": "button"}}
    )

    assert result["status"] == "refused"
    assert result["refusal"]["path"] == "request.query"
    message = result["refusal"]["message"]
    assert "'label' -> 'name'" in message
    assert "readable fields" in message
    assert result["next"]["arguments"]["query"] == {
        "role": "button",
        "name": "Save",
    }
    session.close()


def test_find_query_refusal_lists_only_fields_it_accepts():
    """Naming a readable field that is then refused would be worse than
    the bare list it replaced."""
    from src.sdk.navigation_contract import (
        NavigationContractError,
        SEMANTIC_QUERY_FIELDS,
        validate_semantic_query,
    )

    with pytest.raises(NavigationContractError) as error:
        validate_semantic_query({"label": "Save"})
    message = str(error.value)
    assert "name" in SEMANTIC_QUERY_FIELDS
    for key in SEMANTIC_QUERY_FIELDS:
        assert key in message, key
        validate_semantic_query({key: 0 if key == "index" else "Save"})


def test_attach_refuses_launching_and_addressing_in_one_call(tmp_path):
    """A window inventory row publishes its process metadata beside its
    attach object, so an agent assembling its own dict sent 'exe' with
    'pid' and 'atspi_path' - asking to launch the portal binary it had
    merely observed."""
    session = _session(tmp_path)

    result = session.attach(
        exe="xdg-desktop-portal-gtk",
        pid=223978,
        atspi_root=0,
        atspi_path=[0],
        launch_wait=0,
    )

    assert result["status"] == "refused"
    assert result["attached"] is False
    assert result["error"] == "invalid_request"
    assert result["refusal"]["conflicting_fields"] == ["atspi_path", "atspi_root", "pid"]
    assert "windows[].attach object unchanged" in result["refusal"]["message"]
    session.close()


def test_attach_reports_a_missing_executable_instead_of_an_errno(tmp_path):
    """The agent received "[Errno 2] No such file or directory" and had
    nothing to act on."""
    session = _session(tmp_path)

    def missing(_exe, **_kwargs):
        raise FileNotFoundError(2, "No such file or directory", "nope-xyz")

    session.backend.launch = missing
    result = session.attach(exe="nope-xyz", launch_wait=0)

    assert result["status"] == "refused"
    assert result["error"] == "launch_target_not_found"
    assert result["refusal"]["path"] == "request.exe"
    message = result["refusal"]["message"]
    assert "no executable 'nope-xyz' on PATH" in message
    assert "Errno" not in message
    session.close()


class DeepFindBackend(FakeBackend):
    def __init__(self) -> None:
        super().__init__()
        self.provider_realizations = 0
        self.provider_truncated = False

    def read_window_scene(self, _window, *, deadline_ms=None):
        snapshot = self.snapshot_tree()
        return {
            "controls": snapshot["controls"],
            "provider_status": {
                "reason": "node_budget" if self.provider_truncated else "complete",
                "truncated": self.provider_truncated,
                "nodes": len(snapshot["controls"]),
            },
        }

    def scroll_into_view(self, **_selector):
        self.provider_realizations += 1
        self.scrolled = True
        return "provider_native"


def test_session_deep_find_realizes_off_viewport_once_and_verifies(tmp_path):
    backend = DeepFindBackend()
    backend.scroll_mode = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="deep-realize")
        before = session.process(
            {
                "command": "find",
                "query": {"name": "Deep Row", "role": "button"},
            }
        )
        result = session.process(
            {
                "command": "find",
                "query": {"name": "Deep Row", "role": "button"},
                "fresh": True,
                "mode": "best_effort",
                "realization": {
                    "enabled": True,
                    "mechanisms": ["provider_native"],
                    "max_view_transitions": 1,
                },
                "budget": {
                    "max_provider_reads": 2,
                    "max_view_transitions": 1,
                    "deadline_ms": 5_000,
                },
            }
        )

    assert before["status"] == "off_viewport"
    assert result["status"] == "visible"
    assert result["partial"] is None
    assert backend.provider_realizations == 1
    receipt = result["searched_windows"][0]["realization"]
    assert receipt["dispatch"]["outcome"] == "applied"
    assert receipt["post"]["verified"] is True
    assert receipt["view_transitions"] == 1
    assert result["matches"][0]["handle"]["state"]["viewport"] == "visible"
    session.close()


def test_session_deep_find_retained_scene_survives_provider_generation_restart(tmp_path):
    """A provider whose window info omits ``generation`` must not make every
    retained-scene name match refuse as ``window_changed_during_search`` once
    the backend's generation counter is nonzero."""
    backend = DeepFindBackend()
    backend.window_generation = 1
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="retained")
        result = session.process(
            {
                "command": "find",
                "query": {"name": "Agent Tools"},
            }
        )
    assert result["partial"] != "window_changed_during_search"
    assert result["searched_windows"][0]["provider_reads"] == 0
    assert result["matches"], result
    session.close()


def test_session_deep_find_provider_read_is_bounded_by_find_budget(tmp_path):
    """The provider read deadline follows the request budget, not a fixed 5 s."""
    seen: list[int] = []

    class RecordingBackend(DeepFindBackend):
        def read_window_scene(self, window, *, deadline_ms=None):
            seen.append(int(deadline_ms))
            return super().read_window_scene(window, deadline_ms=deadline_ms)

    session = _session(tmp_path, RecordingBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="bounded")
        result = session.process(
            {
                "command": "find",
                "query": {"name": "Deep Row", "role": "button"},
                "fresh": True,
                "budget": {"deadline_ms": 12_000},
            }
        )
    assert result["searched_windows"][0]["provider_reads"] == 1
    assert seen and 5_000 < seen[0] <= 12_000, seen
    session.close()


def test_session_fresh_find_survives_worker_restart_between_calls(tmp_path):
    """A worker that died on the previous call is restarted inside the fresh
    find; the generation bump from that restart is provider churn, not window
    drift, so the read proceeds and the handle carries the new generation."""

    class DeadWorker:
        def __init__(self) -> None:
            self.generation = 3
            self.alive = False

        def start(self) -> None:
            self.alive = True
            self.generation += 1

        def health(self, deadline_ms=3_000):
            return {"alive": self.alive}

    class RestartingBackend(DeepFindBackend):
        def __init__(self, worker) -> None:
            super().__init__()
            self._worker = worker

        @property
        def window_generation(self) -> int:
            return self._worker.generation

        @window_generation.setter
        def window_generation(self, value) -> None:
            self._worker.generation = int(value)

        def get_window_info(self):
            info = dict(super().get_window_info())
            info["generation"] = self._worker.generation
            return info

    worker = DeadWorker()
    session = _session(tmp_path, RestartingBackend(worker))
    session._a11y_client = worker
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="before-death")
        result = session.process(
            {
                "command": "find",
                "query": {"name": "Agent Tools"},
                "fresh": True,
                "return_handle": True,
            }
        )
    assert worker.alive and worker.generation == 4
    assert result["partial"] != "window_changed_during_search", result
    assert result["searched_windows"][0]["provider_reads"] == 1
    assert result["matches"], result
    assert result["matches"][0]["handle"]["authority"]["window"]["generation"] == 4
    session.close()



def test_session_active_platform_searches_exact_known_windows_without_attach(tmp_path):
    backend = DeepFindBackend()
    backend.extra_windows = [
        {
            "window_id": "0x456",
            "title": "Other exact window",
            "focused": False,
            "present": True,
        }
    ]
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="deep-platform")
        result = session.process(
            {
                "command": "find",
                "query": {"name": "Agent Tools", "role": "button"},
                "scope": "active_platform",
                "fresh": True,
            }
        )

    assert result["status"] == "ambiguous"
    assert result["partial"] == "multiple_windows_ambiguous"
    assert len(result["searched_windows"]) == 2
    assert {row["identity"] for row in result["searched_windows"]} == {
        "0x123",
        "0x456",
    }
    assert {row["state"] for row in result["matches"]} == {
        "visible",
        "other_window",
    }
    assert backend.find_calls == []
    session.close()


def test_active_platform_find_includes_native_portal_outside_attached_process(tmp_path):
    backend = DeepFindBackend()
    selector = {"title": "Save a File", "pid": 77, "atspi_root": 0, "atspi_path": [0]}
    portal = {**selector, "source": "atspi", "present": True, "attach": selector}
    backend.extra_windows = [{
        "window_id": "0x999", "title": "Save a File mirror", "kind": "wslg_mirror",
        "present": True,
    }]
    backend.list_desktop_windows = lambda: [*backend.list_windows(), portal]
    original_read = backend.read_window_scene

    def read_window(window, **kwargs):
        if window.get("source") == "atspi":
            return {
                "controls": [{"name": "Portal Save", "role": "button", "enabled": True}],
                "provider_status": {"reason": "complete", "truncated": False, "nodes": 1},
            }
        return original_read(window, **kwargs)

    backend.read_window_scene = read_window
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="editor")
            result = session.process({
                "command": "find", "query": {"name": "Portal Save"},
                "scope": "active_platform", "fresh": True,
            })
        assert result["status"] == "other_window", result
        assert result["next"]["arguments"] == {**selector, "platform": "wslg"}
        assert "0x999" not in {row["identity"] for row in result["searched_windows"]}
        assert backend.window_id == "0x123"
    finally:
        session.close()


def test_session_truncated_provider_never_reports_false_absence(tmp_path):
    backend = DeepFindBackend()
    backend.provider_truncated = True
    session = _session(tmp_path, backend)
    result = session.process(
        {
            "command": "find",
            "query": {"name": "Definitely absent", "role": "button"},
            "fresh": True,
        }
    )
    assert result["status"] == "inconclusive"
    assert result["partial"] == "stale_provider"
    assert result["searched_windows"][0]["complete"] is False
    session.close()


def test_session_complete_fresh_provider_can_prove_absence(tmp_path):
    backend = DeepFindBackend()
    session = _session(tmp_path, backend)
    result = session.process(
        {
            "command": "find",
            "query": {"name": "Definitely absent", "role": "button"},
            "fresh": True,
        }
    )
    assert result["status"] == "absent"
    assert result["partial"] is None
    assert result["searched_windows"][0]["complete"] is True
    session.close()


class FilterRequiredBackend(DeepFindBackend):
    def snapshot_tree(self):
        self.snapshots += 1
        return {
            "controls": [
                {
                    "name": "Agent command palette results",
                    "role": "list",
                    "depth": 0,
                    "bbox": {
                        "left": 0,
                        "top": 0,
                        "width": 300,
                        "height": 200,
                    },
                },
                {
                    "name": "Search Agent commands",
                    "role": "edit",
                    "depth": 1,
                    "bbox": {
                        "left": 10,
                        "top": 10,
                        "width": 200,
                        "height": 24,
                    },
                },
            ]
        }


def test_session_filter_required_is_source_registered_and_never_types(tmp_path):
    backend = FilterRequiredBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="filter-required")
        filtered = session.process(
            {
                "command": "find",
                "query": {"name": "/firewall", "role": "button"},
            }
        )
        absent = session.process(
            {
                "command": "find",
                "query": {
                    "name": "W8 DEFINITELY ABSENT",
                    "role": "button",
                },
            }
        )

    assert filtered["status"] == "filter_required"
    assert filtered["partial"] == "filter_required"
    assert filtered["matches"] == []
    discovery = filtered["searched_windows"][0]["discovery"]
    assert discovery["registration"] == "vulcanstrace.agent_command_help/1"
    assert discovery["filter_query"] == {
        "name": "Search Agent commands",
        "role": "edit",
    }
    assert filtered["next"] == {
        "command": "type",
        "arguments": {
            "query": {
                "name": "Search Agent commands",
                "role": "edit",
            },
            "text": "FIREWALL",
            "verify": True,
            "observe": True,
        },
        "then": {
            "command": "find",
            "arguments": {
                "query": {
                    "name": "/firewall",
                    "role": "button",
                },
                "scope": "current_window",
                "fresh": False,
                "return_handle": True,
            },
        },
        "reason": (
            "registered filtered collection requires exact filter text "
            "before target discovery"
        ),
    }
    assert absent["status"] == "absent"
    assert backend.key_calls == []
    assert backend.click_calls == []
    assert backend.text_value == ""
    session.close()

class FilterRealizedBackend(FilterRequiredBackend):
    """The palette after FIREWALL was typed: one realized member, a button."""

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        tree["controls"].append(
            {
                "name": "/firewall",
                "role": "button",
                "depth": 1,
                "actions": ["click"],
                "bbox": {"left": 10, "top": 60, "width": 200, "height": 24},
            }
        )
        return tree


def test_session_realized_filter_member_under_another_role_is_absent_not_filter_required(tmp_path):
    """With FIREWALL already typed, a ``list item``
    query for ``/firewall`` was told ``filter_required`` -> type FIREWALL
    again, forever. The member is realized as a button: the role is the
    miss, and the role-drop relaxation names it."""
    session = _session(tmp_path, FilterRealizedBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="filter-realized")
        result = session.process(
            {"command": "find", "query": {"name": "/firewall", "role": "list item"}}
        )
    assert result["status"] == "absent"
    assert result["partial"] is None
    assert result["next"]["command"] == "find"
    assert result["next"]["arguments"]["query"] == {"name": "/firewall"}
    assert "role 'list item' dropped" in result["next"]["reason"]
    session.close()



def test_session_absent_names_the_role_drop_that_matches_once(tmp_path):
    """A near-miss query stays ``absent`` but names the single relaxation that
    would match, so the agent replays it instead of reporting the surface as
    missing (``role: "window"`` on a panel name)."""
    session = _session(tmp_path, DeepFindBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="near-miss")
        result = session.process(
            {
                "command": "find",
                "query": {"name": "Agent Tools", "role": "window"},
            }
        )
    assert result["status"] == "absent"
    assert result["partial"] is None
    assert result["refusal"] is None
    assert result["matches"] == []
    assert result["searched_windows"][0]["provider_reads"] == 0
    assert result["next"]["command"] == "find"
    assert result["next"]["arguments"]["query"] == {"name": "Agent Tools"}
    assert result["next"]["arguments"]["scope"] == "current_window"
    assert result["next"]["arguments"]["fresh"] is False
    assert "role 'window' dropped" in result["next"]["reason"]
    replay = session.process(
        {"command": "find", **result["next"]["arguments"]}
    )
    assert replay["status"] == "visible"
    session.close()


def test_session_absent_names_the_registered_slash_command(tmp_path):
    """``firewall`` is absent while ``/firewall`` is a registered filtered
    command; the absent verdict names the slash form."""
    backend = FilterRequiredBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="slash")
        result = session.process(
            {"command": "find", "query": {"name": "FIREWALL"}}
        )
    assert result["status"] == "absent"
    assert result["partial"] is None
    assert result["next"]["arguments"]["query"] == {"name": "/firewall"}
    assert "'/firewall'" in result["next"]["reason"]
    replay = session.process(
        {"command": "find", **result["next"]["arguments"]}
    )
    assert replay["status"] == "filter_required"
    assert backend.key_calls == []
    session.close()

def test_session_find_matches_name_their_window(tmp_path):
    """A match must say which window it lives in."""
    session = _session(tmp_path, TwinButtonBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="twins")
        result = session.process({"command": "find", "query": {"name": "Twin", "role": "button"}})
    assert result["status"] == "ambiguous"
    identity = result["searched_windows"][0]["identity"]
    assert all(row["window"] == {"platform": "wslg", "identity": identity} for row in result["matches"])
    session.close()



class TwinButtonBackend(DeepFindBackend):
    def snapshot_tree(self):
        self.snapshots += 1
        return {
            "controls": [
                {
                    "name": "Twin",
                    "role": "button",
                    "actions": ["click"],
                    "depth": 0,
                    "bbox": {"left": 10 + 120 * i, "top": 10, "width": 100, "height": 24},
                }
                for i in range(2)
            ]
        }


def test_session_absent_without_a_unique_relaxation_has_no_next(tmp_path):
    """A relaxation that matches nothing, or more than once, is never offered."""
    session = _session(tmp_path, TwinButtonBackend())
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="absent")
        nothing = session.process(
            {
                "command": "find",
                "query": {"name": "W19 DEFINITELY ABSENT", "role": "window"},
            }
        )
        several = session.process(
            {"command": "find", "query": {"name": "Twin", "role": "window"}}
        )
    assert nothing["status"] == "absent" and nothing["next"] is None
    assert several["status"] == "absent" and several["next"] is None
    session.close()

def test_session_absent_names_tree_only_coverage_when_ocr_is_unavailable(tmp_path):
    """An absent verdict says what it searched. With OCR failing
    (RapidOCR absent in an installed venv) the lane covers the tree only."""
    session = _session(tmp_path, TwinButtonBackend())
    with patch(
        "src.vision.ocr.list_text",
        side_effect=RuntimeError("RapidOCR is required for OCR-based clicks"),
    ):
        session.observe(label="absent")
        absent = session.process(
            {"command": "find", "query": {"name": "PROC-001 is currently passing"}}
        )
    assert absent["status"] == "absent"
    (row,) = absent["searched_windows"]
    assert row["coverage"] == {
        "tree": True,
        "ocr": False,
        "ocr_reason": "RapidOCR is required for OCR-based clicks",
    }
    session.close()


def test_session_absent_coverage_reports_ocr_when_screen_text_was_read(tmp_path):
    session = _session(tmp_path, TwinButtonBackend())
    line = {"text": "Some rendered paragraph", "confidence": 0.9, "bbox": {"left": 10, "top": 400, "width": 300, "height": 20}}
    with patch("src.vision.ocr.list_text", return_value=[line]):
        session.observe(label="absent")
        absent = session.process(
            {"command": "find", "query": {"name": "W19 DEFINITELY ABSENT"}}
        )
    assert absent["status"] == "absent"
    (row,) = absent["searched_windows"]
    assert row["coverage"] == {"tree": True, "ocr": True, "ocr_reason": None}
    session.close()




class CollapsedRealizationBackend(DeepFindBackend):
    def __init__(self) -> None:
        super().__init__()
        self.expanded = False
        self.expand_calls = 0

    def snapshot_tree(self):
        self.snapshots += 1
        return {
            "controls": [
                {
                    "name": "Advanced navigation",
                    "role": "expander",
                    "states": ["expanded" if self.expanded else "collapsed"],
                    "actions": ["expand"],
                    "bbox": {
                        "left": 10,
                        "top": 10,
                        "width": 160,
                        "height": 24,
                    },
                }
            ]
        }

    def set_expanded(self, expanded, **_selector):
        self.expand_calls += 1
        self.expanded = bool(expanded)
        return {"method": "provider_expand", "before": not self.expanded}


def test_session_navigation_safe_expansion_is_explicit_and_verified(tmp_path):
    backend = CollapsedRealizationBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="collapsed")
        before = session.process(
            {
                "command": "find",
                "query": {
                    "name": "Advanced navigation",
                    "role": "expander",
                },
            }
        )
        result = session.process(
            {
                "command": "find",
                "query": {
                    "name": "Advanced navigation",
                    "role": "expander",
                },
                "mode": "best_effort",
                "realization": {
                    "enabled": True,
                    "mechanisms": ["navigation_safe_expand"],
                    "max_view_transitions": 1,
                },
                "budget": {"max_view_transitions": 1},
            }
        )

    assert before["status"] == "collapsed"
    assert result["status"] == "visible"
    assert backend.expand_calls == 1
    receipt = result["searched_windows"][0]["realization"]
    assert receipt["request"]["mechanism"] == "navigation_safe_expand"
    assert receipt["post"]["verified"] is True
    session.close()


class RefusingRealizationBackend(DeepFindBackend):
    def scroll_into_view(self, **_selector):
        self.provider_realizations += 1
        raise RuntimeError("provider refusal after uncertain dispatch")


def test_session_unknown_realization_is_never_replayed_or_promoted(tmp_path):
    backend = RefusingRealizationBackend()
    backend.scroll_mode = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="unknown-realize")
        result = session.process(
            {
                "command": "find",
                "query": {"name": "Deep Row", "role": "button"},
                "mode": "best_effort",
                "realization": {
                    "enabled": True,
                    "mechanisms": ["provider_native"],
                    "max_view_transitions": 1,
                },
                "budget": {"max_view_transitions": 1},
            }
        )

    assert result["status"] == "inconclusive"
    assert result["partial"] == "off_viewport_unrealized"
    assert backend.provider_realizations == 1
    receipt = result["searched_windows"][0]["realization"]
    assert receipt["dispatch"]["outcome"] == "unknown"
    assert receipt["post"]["verified"] is False
    session.close()


def test_session_scene_change_during_fresh_search_refuses_closure(tmp_path):
    backend = DeepFindBackend()
    session = _session(tmp_path, backend)
    original = backend.read_window_scene

    def changing_read(window, **_kw):
        result = original(window)
        session.event_journal.ingest(_focus_event())
        return result

    backend.read_window_scene = changing_read
    result = session.process(
        {
            "command": "find",
            "query": {"name": "Agent Tools", "role": "button"},
            "fresh": True,
        }
    )

    assert result["status"] == "inconclusive"
    assert result["partial"] == "scene_changed_during_search"
    assert result["searched_windows"][0]["complete"] is False
    session.close()


@pytest.mark.parametrize("return_handle", [False, True])
@pytest.mark.parametrize("query_name, expected", [
    ("Replacement control", "visible"),
    ("Agent Tools", "absent"),
])
def test_session_find_recaptures_transient_churn_without_reusing_matches(
    tmp_path, return_handle, query_name, expected,
):
    backend = DeepFindBackend()
    session = _session(tmp_path, backend)
    original = backend.read_window_scene

    def transient_read(window, **_kw):
        result = original(window)
        if backend.snapshots == 1:
            session.event_journal.ingest(_focus_event())
        else:
            result["controls"][0]["name"] = "Replacement control"
            result["controls"][0]["automation_id"] = "ReplacementControl"
        return result

    backend.read_window_scene = transient_read
    try:
        result = session.process({
            "command": "find",
            "query": {"name": query_name, "role": "button"},
            "fresh": True,
            "return_handle": return_handle,
            "budget": {"max_provider_reads": 2},
        })
        assert result["status"] == expected
        assert result["partial"] is None
        assert result["searched_windows"][0]["provider_reads"] == 2
        assert result["searched_windows"][0]["complete"] is True
        if expected == "absent":
            assert result["matches"] == []
            assert result["next"] is None
        else:
            assert result["matches"][0]["state"] == "visible"
            if return_handle:
                assert result["matches"][0]["handle"]["query"]["name"] == query_name
            else:
                assert result["matches"][0]["handle"] is None
        assert backend.click_calls == backend.key_calls == backend.focus_calls == []
        assert backend.provider_realizations == 0
        assert backend.text_value == ""
    finally:
        session.close()


def test_a_withheld_handle_names_the_addressing_that_still_works(tmp_path):
    """A portal Save dialog has no compositor handle to bind, so find
    mints none. A fresh agent read the null and spent its remaining
    budget re-attaching instead of addressing the row it had already
    found; the round that passed this task used `query` on exactly such a
    row."""
    from src.session_observe import SemanticHandleRefusal

    backend = DeepFindBackend()
    session = _session(tmp_path, backend)

    def no_compositor_handle(**_kwargs):
        raise SemanticHandleRefusal(
            "handle_authority_unavailable",
            "handle.authority.window.identity",
            "this attachment has no compositor window handle",
        )

    session._semantic_handle_authority = no_compositor_handle
    try:
        result = session.process({
            "command": "find",
            "query": {"name": "Agent Tools", "role": "button"},
            "fresh": True,
            "return_handle": True,
        })
        row = result["matches"][0]
        assert row["handle"] is None
        withheld = row["handle_unavailable"]
        assert withheld["reason"] == "handle_authority_unavailable"
        assert withheld["address_with"] == "query"
        # The row already carries what the working call needs.
        assert withheld["query"]["name"] == row["observed"]["name"]
        assert withheld["query"]["role"] == row["observed"]["role"]
    finally:
        session.close()


@pytest.mark.parametrize("return_handle", [False, True])
@pytest.mark.parametrize("read_limit", [1, 3])
def test_session_find_churn_exhausts_shared_budget_without_authority(
    tmp_path, return_handle, read_limit,
):
    backend = DeepFindBackend()
    session = _session(tmp_path, backend)
    original = backend.read_window_scene

    def changing_read(window, **_kw):
        result = original(window)
        session.event_journal.ingest(_focus_event())
        return result

    backend.read_window_scene = changing_read
    try:
        result = session.process({
            "command": "find",
            "query": {"name": "Agent Tools", "role": "button"},
            "fresh": True,
            "return_handle": return_handle,
            "budget": {"max_provider_reads": read_limit},
        })
        assert result["status"] == "inconclusive"
        assert result["partial"] == "scene_changed_during_search"
        assert result["matches"] == []
        assert result["next"] is None
        row = result["searched_windows"][0]
        assert row["provider_reads"] == backend.snapshots == read_limit
        assert row["status"] == "scene_changed_during_search"
        assert row["complete"] is False
        assert row["provider_revision"] is None
        assert session.by_role("button")["status"] == "no_scene"
        assert backend.provider_realizations == 0
    finally:
        session.close()


def test_session_find_recapture_uses_original_deadline(tmp_path, monkeypatch):
    backend = DeepFindBackend()
    session = _session(tmp_path, backend)
    original = backend.read_window_scene
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(
        "src.session_observe.time",
        SimpleNamespace(monotonic=lambda: clock.now),
    )

    def slow_changing_read(window, **_kw):
        result = original(window)
        clock.now += 0.6
        session.event_journal.ingest(_focus_event())
        return result

    backend.read_window_scene = slow_changing_read
    try:
        result = session.process({
            "command": "find",
            "query": {"name": "Agent Tools"},
            "fresh": True,
            "budget": {"max_provider_reads": 8, "deadline_ms": 1000},
        })
        assert result["status"] == "inconclusive"
        assert result["partial"] == "deadline_reached"
        assert result["searched_windows"][0]["provider_reads"] == backend.snapshots == 2
        assert result["matches"] == []
        assert result["next"] is None
        assert session.by_role("button")["status"] == "no_scene"
    finally:
        session.close()


@pytest.mark.parametrize("drift", ["identity", "generation"])
def test_session_find_recapture_refuses_changed_window(tmp_path, drift):
    backend = DeepFindBackend()
    session = _session(tmp_path, backend)
    original = backend.read_window_scene
    window_info = backend.get_window_info
    generation = 1

    def current_window():
        return {**window_info(), "generation": generation}

    def changing_read(window, **_kw):
        nonlocal generation
        result = original(window)
        session.event_journal.ingest(_focus_event())
        if drift == "identity":
            backend.window_id = "0x456"
        else:
            generation += 1
        return result

    backend.get_window_info = current_window
    backend.read_window_scene = changing_read
    try:
        result = session.process({
            "command": "find",
            "query": {"name": "Agent Tools"},
            "fresh": True,
            "budget": {"max_provider_reads": 3},
        })
        assert result["status"] == "inconclusive"
        assert result["partial"] == "window_changed_during_search"
        assert result["matches"] == []
        assert result["next"] is None
        assert backend.snapshots == 1
        assert session.by_role("button")["status"] == "no_scene"
    finally:
        session.close()


@pytest.mark.parametrize("return_handle", [False, True])
def test_session_find_late_event_cannot_trigger_unbudgeted_handle_refresh(
    tmp_path, monkeypatch, return_handle,
):
    backend = DeepFindBackend()
    session = _session(tmp_path, backend)
    blocker_truth = session._semantic_blocker_truth

    def late_event():
        result = blocker_truth()
        session.event_journal.ingest(_focus_event())
        return result

    monkeypatch.setattr(session, "_semantic_blocker_truth", late_event)
    try:
        result = session.process({
            "command": "find",
            "query": {"name": "Agent Tools"},
            "fresh": True,
            "return_handle": return_handle,
            "budget": {"max_provider_reads": 1},
        })
        assert result["status"] == "inconclusive"
        assert result["partial"] == "scene_changed_during_search"
        assert result["searched_windows"][0]["status"] == "scene_changed_during_search"
        assert result["matches"] == []
        assert result["next"] is None
        assert backend.snapshots == 1
    finally:
        session.close()


@pytest.mark.parametrize("read_limit", [1, 2, 3])
def test_session_find_realization_recaptures_reads_without_replaying_dispatch(
    tmp_path, read_limit,
):
    backend = DeepFindBackend()
    backend.scroll_mode = True
    session = _session(tmp_path, backend)
    original = backend.read_window_scene

    def changing_post_read(window, **_kw):
        result = original(window)
        if backend.snapshots == 2:
            session.event_journal.ingest(_focus_event())
        return result

    backend.read_window_scene = changing_post_read
    try:
        result = session.process({
            "command": "find",
            "query": {"name": "Deep Row", "role": "button"},
            "fresh": True,
            "mode": "best_effort",
            "realization": {
                "enabled": True,
                "mechanisms": ["provider_native"],
                "max_view_transitions": 1,
            },
            "budget": {"max_provider_reads": read_limit, "max_view_transitions": 1},
        })
        row = result["searched_windows"][0]
        assert row["provider_reads"] == backend.snapshots == read_limit
        if read_limit == 1:
            assert result["status"] == "inconclusive"
            assert result["partial"] == "provider_read_limit_reached"
            assert backend.provider_realizations == 0
            assert row["realization"] is None
        elif read_limit == 2:
            assert result["status"] == "inconclusive"
            assert result["partial"] == "scene_changed_during_search"
            assert backend.provider_realizations == 1
            assert row["realization"]["dispatch"]["outcome"] == "applied"
            assert row["realization"]["post"]["verified"] is False
            assert row["complete"] is False
            assert result["matches"] == []
            assert result["next"] is None
        else:
            assert result["status"] == "visible"
            assert result["partial"] is None
            assert backend.provider_realizations == 1
            assert row["realization"]["dispatch"]["outcome"] == "applied"
            assert row["realization"]["post"]["verified"] is True
    finally:
        session.close()


def test_session_find_recapture_cannot_spend_another_windows_read_budget(tmp_path):
    backend = DeepFindBackend()
    backend.extra_windows = [{
        "window_id": "0x456", "title": "Second", "focused": False, "present": True,
    }]
    session = _session(tmp_path, backend)
    original = backend.read_window_scene

    def transient_read(window, **_kw):
        result = original(window)
        if backend.snapshots == 1:
            session.event_journal.ingest(_focus_event())
        return result

    backend.read_window_scene = transient_read
    try:
        result = session.process({
            "command": "find",
            "query": {"name": "Agent Tools"},
            "scope": "active_platform",
            "fresh": True,
            "budget": {"max_provider_reads": 2},
        })
        assert result["status"] == "inconclusive"
        assert result["partial"] == "provider_read_limit_reached"
        assert backend.snapshots == 2
        assert result["searched_windows"][0]["provider_reads"] == 2
        assert result["searched_windows"][1]["provider_reads"] == 0
        assert result["searched_windows"][1]["complete"] is False
    finally:
        session.close()


@pytest.mark.parametrize("read_limit", [1, 2])
def test_session_find_snapshot_fallback_consumes_provider_budget(tmp_path, read_limit):
    backend = DeepFindBackend()
    session = _session(tmp_path, backend)

    def unavailable_window_read(_window, **_kw):
        raise RuntimeError("exact window reader unavailable")

    backend.read_window_scene = unavailable_window_read
    try:
        result = session.process({
            "command": "find",
            "query": {"name": "Agent Tools"},
            "fresh": True,
            "budget": {"max_provider_reads": read_limit},
        })
        assert result["searched_windows"][0]["provider_reads"] == read_limit
        if read_limit == 1:
            assert result["status"] == "inconclusive"
            assert result["partial"] == "provider_unavailable"
            assert backend.snapshots == 0
        else:
            assert result["status"] == "visible"
            assert result["partial"] is None
            assert backend.snapshots == 1
    finally:
        session.close()


def test_session_provider_read_budget_prevents_partial_scope_uniqueness(tmp_path):
    backend = DeepFindBackend()
    backend.extra_windows = [
        {
            "window_id": "0x456",
            "title": "Second",
            "focused": False,
            "present": True,
        }
    ]
    session = _session(tmp_path, backend)
    result = session.process(
        {
            "command": "find",
            "query": {"name": "Agent Tools", "role": "button"},
            "scope": "active_platform",
            "fresh": True,
            "budget": {"max_provider_reads": 1},
        }
    )
    assert result["status"] == "inconclusive"
    assert result["partial"] == "provider_read_limit_reached"
    assert len(result["matches"]) == 1
    assert any(
        row["status"] == "provider_read_limit_reached"
        for row in result["searched_windows"]
    )
    session.close()


def test_session_handle_bound_realization_revalidates_before_one_transition(tmp_path):
    backend = DeepFindBackend()
    backend.scroll_mode = True
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="handle-realize")
        found = session.process(
            {
                "command": "find",
                "query": {"name": "Deep Row", "role": "button"},
            }
        )
        handle = found["matches"][0]["handle"]
        result = session.process(
            {
                "command": "find",
                "handle": handle,
                "mode": "best_effort",
                "realization": {
                    "enabled": True,
                    "mechanisms": ["provider_native"],
                    "max_view_transitions": 1,
                },
                "budget": {"max_view_transitions": 1},
            }
        )

    assert result["status"] == "visible"
    receipt = result["searched_windows"][0]["realization"]
    assert receipt["request"]["handle_id"] == handle["handle_id"]
    assert receipt["post"]["verified"] is True
    assert backend.provider_realizations == 1
    session.close()


def test_session_navigation_route_is_inert_and_perform_executes_handle_step(
    tmp_path,
):
    backend = CollapsedRealizationBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="route-collapsed")
        route = session.process(
            {
                "command": "navigation_route",
                "goal": {
                    "name": "Advanced navigation",
                    "role": "expander",
                },
                "scope": "current_window",
                "source_brief_revision": None,
                "budget": {
                    "max_bytes": 32_768,
                    "max_steps": 4,
                    "max_mutations": 1,
                    "deadline_seconds": 30,
                },
            }
        )
        assert route["schema"] == NAVIGATION_ROUTE_SCHEMA
        assert route["source"]["execution"]["runner"] == "perform"
        assert backend.expand_calls == 0

        executed = session.process({**route["source"]["execution"]["request"], "mode": "best_effort"})

    assert executed["status"] == "verified"
    assert backend.expand_calls == 1
    assert backend.expanded is True
    session.close()


def test_session_route_handle_drift_refuses_before_perform_dispatch(tmp_path):
    backend = CollapsedRealizationBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="route-before-drift")
        route = session.process(
            {
                "command": "navigation_route",
                "goal": {
                    "name": "Advanced navigation",
                    "role": "expander",
                },
                "scope": "current_window",
                "source_brief_revision": None,
                "budget": {
                    "max_bytes": 32_768,
                    "max_steps": 4,
                    "max_mutations": 1,
                    "deadline_seconds": 30,
                },
            }
        )
        session.observe(label="route-after-drift")
        executed = session.process({**route["source"]["execution"]["request"], "mode": "best_effort"})

    assert executed["status"] == "failed"
    assert executed["steps"][0]["outcome"] == "not_applied"
    assert backend.expand_calls == 0
    assert backend.expanded is False
    session.close()


def test_unattached_local_route_searches_detached_windows_without_switching(
    tmp_path,
):
    class ColdDeepFindBackend(ColdStartBackend):
        def read_window_scene(self, _window, *, deadline_ms=None):
            snapshot = self.snapshot_tree()
            return {
                "controls": snapshot["controls"],
                "provider_status": {
                    "reason": "complete",
                    "truncated": False,
                    "nodes": len(snapshot["controls"]),
                },
            }

    backend = ColdDeepFindBackend()
    session = _session(tmp_path, backend)
    route = session.process(
        {
            "command": "navigation_route",
            "goal": {"name": "Agent Tools", "role": "button"},
            "scope": "active_platform",
            "source_brief_revision": None,
            "budget": {
                "max_bytes": 32_768,
                "max_steps": 4,
                "max_mutations": 1,
                "deadline_seconds": 30,
            },
        }
    )

    assert route["schema"] == NAVIGATION_ROUTE_SCHEMA
    assert route["final"]["target_window"] == "9001"
    assert [step["step_id"] for step in route["steps"]] == [
        "verify-target-window",
        "attach-target-window",
        "find-target-after-attach",
    ]
    assert backend.switch_calls == []
    assert backend.attached is False
    # The steps are the route here: each submitted as published, plus the
    # caller's own mode on an effectful one, they attach and find the target.
    assert route["source"]["execution"]["direct_steps"] is True
    assert "platform" not in route["steps"][1]["request"]
    replayed = []
    for step in route["steps"]:
        request = dict(step["request"])
        if step["class"] != "read":
            request["mode"] = "best_effort"
        replayed.append(session.process(request))
    assert replayed[1]["attached"] is True and backend.attached is True
    assert replayed[2]["status"] == "visible"
    session.close()


def test_unattached_find_starts_detached_accessibility_provider(tmp_path):
    class LazyAccessibilityClient:
        def __init__(self):
            self.alive = False
            self.generation = 0
            self.start_calls = 0

        def start(self):
            self.start_calls += 1
            self.alive = True
            self.generation += 1

        def health(self, *, deadline_ms):
            assert deadline_ms == 3_000
            return {"ok": True}

        def close(self):
            self.alive = False

    client = LazyAccessibilityClient()

    class ColdAccessibilityBackend(ColdStartBackend):
        def read_window_scene(self, _window, *, deadline_ms=None):
            if not client.alive:
                raise RuntimeError("isolated AT-SPI provider is unavailable")
            snapshot = self.snapshot_tree()
            return {
                "controls": snapshot["controls"],
                "provider_status": {
                    "reason": "complete",
                    "truncated": False,
                    "nodes": len(snapshot["controls"]),
                },
            }

    backend = ColdAccessibilityBackend()
    session = _session(tmp_path, backend)
    session._a11y_client = client

    result = session.process(
        {
            "command": "find",
            "query": {"name": "Agent Tools", "role": "button"},
            "scope": "active_platform",
        }
    )

    assert result["status"] == "other_window"
    assert len(result["matches"]) == 1
    assert client.start_calls == 1
    assert backend.switch_calls == []
    assert backend.attached is False
    session.close()


def test_current_route_falls_back_to_attached_supervised_snapshot(tmp_path):
    class MissingDetachedReaderBackend(DeepFindBackend):
        def read_window_scene(self, _window, *, deadline_ms=None):
            raise RuntimeError("isolated AT-SPI provider is unavailable")

    backend = MissingDetachedReaderBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="route-current-fallback")
        route = session.process(
            {
                "command": "navigation_route",
                "goal": {"name": "Agent Tools", "role": "button"},
                "scope": "current_window",
                "source_brief_revision": None,
                "budget": {
                    "max_bytes": 32_768,
                    "max_steps": 4,
                    "max_mutations": 1,
                    "deadline_seconds": 30,
                },
            }
        )

    assert route["schema"] == NAVIGATION_ROUTE_SCHEMA
    assert route["source"]["find"]["status"] == "visible"
    assert route["steps"][0]["step_id"] == "revalidate-target"
    session.close()


def test_navigation_route_request_refuses_missing_and_unknown_fields(tmp_path):
    session = _session(tmp_path)
    missing = session.process(
        {
            "command": "navigation_route",
            "goal": {"name": "Agent Tools"},
            "scope": "current_window",
            "source_brief_revision": None,
        }
    )
    unknown = session.process(
        {
            "command": "navigation_route",
            "goal": {"name": "Agent Tools"},
            "scope": "current_window",
            "source_brief_revision": None,
            "budget": {
                "max_bytes": 32_768,
                "max_steps": 4,
                "max_mutations": 1,
                "deadline_seconds": 30,
            },
            "execute": True,
        }
    )

    assert missing["status"] == "refused"
    assert missing["error"] == "invalid_request"
    assert unknown["status"] == "refused"
    assert unknown["refusal"]["path"] == "request"
    session.close()

def test_session_find_read_only_in_owned_popup_returns_visible_and_refuses_mutation(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    test_windows = [
        {
            "window_id": "4194309",
            "title": "Text Editor",
            "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
            "pid": 1063640,
            "pid_source": "x11",
            "platform": "wslg",
            "focused": True,
        }
    ]
    test_controls = [
        {"name": "Text Editor", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {"name": "Main Button", "role": "button", "bbox": [10, 10, 60, 40], "depth": 1},
        {"name": "Popup Menu", "role": "menu", "bbox": [100, 100, 300, 300], "depth": 1},
        {"name": "", "role": "menu item", "bbox": [105, 105, 295, 135], "depth": 2},
        {"name": "Zoom In", "role": "button", "bbox": [105, 140, 295, 170], "depth": 2},
    ]
    scene = build_scene_graph(test_controls, [], windows=test_windows)
    session.scene = scene
    backend_window = test_windows[0]
    backend.get_window_info = lambda: backend_window
    session._current_window = lambda: backend_window
    backend.list_windows = lambda: [backend_window]
    backend.read_window_scene = lambda *args, **kwargs: (scene, {}, 1, None)

    res_zoom = session.find(query={"name": "Zoom In"}, scope="current_window")
    assert res_zoom["status"] == "visible"
    assert len(res_zoom["matches"]) == 1
    assert res_zoom["matches"][0]["state"] == "visible"

    # A NAMED item inside a proven owned popup is mutable by handle. This
    # assertion was inverted: it used to require `refused` for
    # every popup handle mutation, which made Save As unreachable in Notepad's
    # WinUI flyout while the identical click succeeded through a query, since
    # `_unreadable_popup_target` returns early for a labelled node. The guard's
    # real subject is blind addressing, and a label carries intent.
    zoom_handle = res_zoom["matches"][0]["handle"]
    act_res = session.act({"type": "click", "handle": zoom_handle})
    assert act_res["status"] == "ok"

    # The blank-label direction is pinned on the same code path by
    # test_blank_popup_item_is_still_refused_by_handle, not here: this fixture
    # resolves an index selector through tier 2 with no retained target, which
    # `_unreadable_popup_target` never sees.
    session.close()

def test_act_by_index_on_an_unlabelled_owned_popup_item_refuses_before_dispatch(tmp_path):
    """Find said
    the main menu's items were read-only, then act clicked index 2 - Save -
    and overwrote the protected source. A handle is refused by the sibling
    test; a bare index/role query resolved and dispatched. It refuses now,
    naming the label and catalog routes; a labelled popup item still acts."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    test_windows = [
        {
            "window_id": "4194309", "title": "Text Editor",
            "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
            "pid": 1063640, "pid_source": "x11", "platform": "wslg", "focused": True,
        }
    ]
    test_controls = [
        {"name": "Text Editor", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {"name": "Main Menu", "role": "menu", "bbox": [100, 100, 300, 300], "depth": 1},
        {"name": "", "role": "menu item", "bbox": [105, 105, 295, 135], "depth": 2},
        {"name": "", "role": "menu item", "bbox": [105, 140, 295, 170], "depth": 2},
        {"name": "", "role": "menu item", "bbox": [105, 175, 295, 205], "depth": 2},
        {"name": "Open New Document", "role": "menu item", "bbox": [105, 210, 295, 240], "depth": 2},
    ]
    scene = build_scene_graph(test_controls, [], windows=test_windows)
    session.scene = scene
    backend_window = test_windows[0]
    backend.get_window_info = lambda: backend_window
    session._current_window = lambda: backend_window
    backend.list_windows = lambda: [backend_window]
    backend.read_window_scene = lambda *args, **kwargs: (scene, {}, 1, None)

    res = session.act({"type": "click", "query": {"role": "menu item", "index": 2}})
    assert res["status"] == "refused", res
    assert res["outcome"] == "not_applied"
    assert res["error"] == "popup_item_unreadable"
    assert res["refusal"]["popup"] == "tree:main-menu"
    # Route-advice tier 2: the catalog arm is GTK-shaped - it
    # needs the window root to publish an a11y_address, which Qt does not.
    # Naming it unconditioned made this the third such copy in the tool.
    assert "compositor_actions" in res["refusal"]["route"]
    assert "a11y_address" in res["refusal"]["route"]
    assert "a11y_address" in res["refusal"]["message"]
    # The universal arm stays first and unconditioned.
    assert res["refusal"]["route"].startswith("act on a labelled item by name")
    assert backend.click_calls == []

    labelled = session.act({"type": "click", "query": {"name": "Open New Document", "role": "menu item"}})
    assert labelled.get("error") != "popup_item_unreadable", labelled
    session.close()



def test_session_find_outside_owned_popup_remains_inconclusive(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    test_windows = [
        {
            "window_id": "4194309",
            "title": "Text Editor",
            "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
            "pid": 1063640,
            "pid_source": "x11",
            "platform": "wslg",
            "focused": True,
        }
    ]
    test_controls = [
        {"name": "Text Editor", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {"name": "Main Button", "role": "button", "bbox": [10, 10, 60, 40], "depth": 1},
        {"name": "Popup Menu", "role": "menu", "bbox": [100, 100, 300, 300], "depth": 1},
        {"name": "", "role": "menu item", "bbox": [105, 105, 295, 135], "depth": 2},
        {"name": "Zoom In", "role": "button", "bbox": [105, 140, 295, 170], "depth": 2},
    ]
    scene = build_scene_graph(test_controls, [], windows=test_windows)
    session.scene = scene
    backend_window = test_windows[0]
    backend.get_window_info = lambda: backend_window
    session._current_window = lambda: backend_window
    backend.list_windows = lambda: [backend_window]
    backend.read_window_scene = lambda *args, **kwargs: (scene, {}, 1, None)

    res_main = session.find(query={"name": "Main Button"}, scope="current_window")
    assert res_main["status"] == "inconclusive"
    assert res_main.get("partial") == "blocker_inconclusive"
    session.close()


def test_session_find_unreadable_popup_surfaces_limitation_and_escape_proposal(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    test_windows = [
        {
            "window_id": "4194309",
            "title": "Text Editor",
            "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
            "pid": 1063640,
            "pid_source": "x11",
            "platform": "wslg",
            "focused": True,
        }
    ]
    test_controls = [
        {"name": "Text Editor", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {"name": "Main Button", "role": "button", "bbox": [10, 10, 60, 40], "depth": 1},
        {"name": "Popup Menu", "role": "menu", "bbox": [100, 100, 300, 300], "depth": 1},
        {"name": "", "role": "menu item", "bbox": [105, 105, 295, 135], "depth": 2},
    ]
    scene = build_scene_graph(test_controls, [], windows=test_windows)
    session.scene = scene
    backend_window = test_windows[0]
    backend.get_window_info = lambda: backend_window
    session._current_window = lambda: backend_window
    backend.list_windows = lambda: [backend_window]
    backend.read_window_scene = lambda *args, **kwargs: (scene, {}, 1, None)

    res = session.find(query={"name": "Save a Copy", "role": "menu item"}, scope="current_window")
    assert res["status"] == "inconclusive"
    assert res.get("partial") == "blocker_inconclusive"
    assert any(lim["code"] == "popup_content_unreadable" for lim in res.get("limitations", []))
    assert res["next"] == {
        "command": "act",
        "arguments": {
            "action": {
                "type": "press_key",
                "key": "Escape",
            }
        },
        "reason": "dismiss unreadable current window popup with Escape; re-search after popup is removed",
    }

    # After escape closes the popup, the same query returns absent
    scene_no_popup = build_scene_graph(test_controls[:2], [], windows=test_windows)
    session.scene = scene_no_popup
    res_after = session.find(query={"name": "Save a Copy", "role": "menu item"}, scope="current_window")
    assert res_after["status"] == "absent"
    assert res_after.get("partial") is None
    session.close()


def test_session_find_unowned_popup_reports_recovery_unsupported(tmp_path):
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    unowned_popup_controls = [
        {"name": "Foreign App", "role": "window", "bbox": [0, 0, 800, 600], "depth": 0},
        {"name": "Foreign Popup", "role": "menu", "bbox": [100, 100, 300, 300], "depth": 1},
        {"name": "", "role": "menu item", "bbox": [105, 105, 295, 135], "depth": 2},
    ]
    foreign_windows = [
        {
            "window_id": "999999",
            "title": "Foreign App",
            "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
            "pid": 999,
            "pid_source": "x11",
            "platform": "wslg",
            "focused": True,
        }
    ]
    backend_window = {
        "window_id": "4194309",
        "title": "My App",
        "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
        "pid": 1063640,
        "pid_source": "x11",
        "platform": "wslg",
        "focused": True,
    }
    backend.get_window_info = lambda: backend_window
    session._current_window = lambda: backend_window
    backend.list_windows = lambda: [backend_window]
    scene = build_scene_graph(unowned_popup_controls, [], windows=foreign_windows)
    session.scene = scene
    backend.read_window_scene = lambda *args, **kwargs: (scene, {}, 1, None)

    res = session.find(query={"name": "Save a Copy", "role": "menu item"}, scope="current_window")
    assert res["status"] == "inconclusive"
    assert res.get("next") is None
    assert any(lim["code"] == "popup_recovery_unsupported" for lim in res.get("limitations", []))
    session.close()


def test_a_route_unavailable_refusal_is_not_a_retryable_error(tmp_path):
    """An attachment with no X11 window can never accept a global keyboard
    primitive, yet the failure arrived as `status: error` with
    `mutation_outcome: not_applied` and `retry_allowed: true` - agents
    retried it in three consecutive fresh-pair rounds. It is a refusal, and it carries the
    route that does work as data."""
    from src.platform.contracts import RouteUnavailableError

    backend = FakeBackend()

    def refuse(key: str = ""):
        raise RouteUnavailableError(
            "native Wayland AT-SPI attachment: keyboard injection requires "
            "an X11 window",
            route='act with {"type": "click", "target": ...}',
        )

    backend.press_key = refuse
    session = _session(tmp_path, backend)
    session.observe(label="initial")

    result = session.act({"type": "press_key", "key": "ctrl+shift+s"})

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["retry_allowed"] is False
    assert result["refusal"]["code"] == "route_unavailable"
    assert result["refusal"]["route"].startswith("act with")
    session.close()


@pytest.mark.parametrize(("action", "code", "what"), [
    ({"type": "click_target", "query": {"name": "Save As...", "role": "button"}},
     "button_not_pressable", "button"),
    ({"type": "click_target", "query": {"name": "Save As...", "role": "menu item"}},
     "menu_item_keyboard_only", "menu item"),
    ({"type": "invoke_menu_item", "path": ["File", "Save As..."]},
     "menu_item_keyboard_only", "menu item"),
], ids=["hidden-button", "menu-item", "menu-path"])
def test_a_refused_gtk3_control_proposes_the_key_of_its_menu_item(tmp_path, action, code, what):
    """Mousepad's toolbar is hidden, yet its Save As button is listed, and a
    click on it opened the Save dialog through the button's accessibility
    action, which froze Mousepad once the dialog was dismissed; File > Save
    As... froze it the same way through the menu item's. A hidden GTK 3
    button and every GTK 3 menu item are refused; the reply proposes the
    shortcut Mousepad's own menu item of that name lists, which does the
    same from the keyboard."""
    from src.mcp_agent_results import _project_agent_result
    from src.platform.contracts import RouteUnavailableError

    class _Mousepad(FakeBackend):
        def snapshot_tree(self):
            return {"controls": [
                {"name": "Save As...", "role": "button", "actions": ["click"],
                 "bbox": {"left": 10, "top": 10, "width": 80, "height": 24}},
                {"name": "Save As...", "role": "menu item", "actions": ["click"],
                 "bbox": {"left": 10, "top": 40, "width": 80, "height": 24}},
            ]}

        def _refuse(self, *args, **selector):
            raise RouteUnavailableError("refused; nothing was activated", route="the keyboard", code=code)

        click = invoke_menu_item = _refuse

    backend = _Mousepad()
    backend._atspi_pid, backend._atspi_app_name = 4242, "Mousepad"
    session = _session(tmp_path, backend)
    session._remember_published_shortcuts({"coordinate_window": {"pid": 4242}, "nodes": {
        "tree:9": {"name": "Save As...", "role": "menu item", "shortcut": "Ctrl+Shift+S"}}})
    session.observe(label="initial")

    result = session.act(action)

    assert result["status"] == "refused" and result["retry_allowed"] is False
    assert result["refusal"]["code"] == code
    proposed = _project_agent_result("act", result, repeats={})["next"]
    assert proposed["command"] == "act"
    assert proposed["arguments"] == {"action": {"type": "press_key", "key": "Ctrl+Shift+S"}}
    assert (f"does what this {what} does: Ctrl+Shift+S is the shortcut Mousepad's own "
            "Save As... menu item lists") in proposed["reason"]
    session.close()


def test_a_refused_menu_item_without_a_shortcut_proposes_the_first_key_of_its_menu_path(tmp_path):
    """Mousepad's Toolbar publishes no shortcut, so its refusal proposed
    nothing; its menu path, Alt+V and then t, toggled it in two presses. The
    refusal carries those keys, and the reply proposes the first and names
    the rest."""
    from src.mcp_agent_results import _project_agent_result
    from src.platform.contracts import MENU_ITEM_KEYBOARD_ONLY, RouteUnavailableError

    class _Mousepad(FakeBackend):
        def snapshot_tree(self):
            return {"controls": [{"name": "Toolbar", "role": "menu item", "actions": ["click"],
                                  "bbox": {"left": 10, "top": 40, "width": 80, "height": 24}}]}

        def click(self, **selector):
            raise RouteUnavailableError("refused; nothing was activated", route="its menu path",
                                        code=MENU_ITEM_KEYBOARD_ONLY, keys=("Alt+V", "t"))

    backend = _Mousepad()
    backend._atspi_pid, backend._atspi_app_name = 4242, "Mousepad"
    session = _session(tmp_path, backend)
    session.observe(label="initial")

    result = session.act({"type": "click_target", "query": {"name": "Toolbar", "role": "menu item"}})

    assert result["status"] == "refused" and result["refusal"]["code"] == MENU_ITEM_KEYBOARD_ONLY
    proposed = _project_agent_result("act", result, repeats={})["next"]
    assert proposed["arguments"] == {"action": {"type": "press_key", "key": "Alt+V"}}
    assert 'then press_key "t" activates it' in proposed["reason"]
    session.close()


def test_a_refused_tab_click_proposes_the_application_s_previous_tab_key_pressed_once_per_tab(tmp_path):
    """A model clicked Mousepad's first tab with another tab selected; on
    WSLg the click is refused, and the model then hunted for Previous Tab in
    a closed menu. Mousepad lists Ctrl+Prior for that menu item, so the reply
    proposes it, pressed once for each tab between."""
    from src.mcp_agent_results import _project_agent_result
    from src.platform.contracts import RouteUnavailableError

    class _Mousepad(FakeBackend):
        def snapshot_tree(self):
            def tab(name, left, *states):
                return {"name": name, "role": "tab item", "raw_role": "page tab", "actions": [], "states": list(states),
                        "bbox": {"left": left, "top": 30, "width": 120, "height": 26}}

            return {"controls": [
                {"name": "Previous Tab", "role": "menu item", "actions": ["click"], "shortcut": "Ctrl+Prior",
                 "bbox": {"left": 10, "top": 4, "width": 80, "height": 20}},
                {"name": "", "role": "tab", "raw_role": "page tab list",
                 "bbox": {"left": 0, "top": 30, "width": 400, "height": 26},
                 "children": [tab("source-note.txt", 0), tab("notes.txt", 130),
                              tab("Untitled 1", 260, "selected")]},
            ]}

        def click(self, **selector):
            raise RouteUnavailableError("nothing was clicked", route="click_target cannot select this tab")

    backend = _Mousepad()
    backend._atspi_pid, backend._atspi_app_name = 4242, "Mousepad"
    session = _session(tmp_path, backend)
    session.observe(label="initial")

    result = session.act({"type": "click_target", "query": {"name": "source-note.txt", "role": "tab item"}})

    assert result["status"] == "refused" and result["refusal"]["code"] == "route_unavailable"
    proposed = _project_agent_result("act", result, repeats={})["next"]
    assert proposed["arguments"] == {"action": {"type": "press_key", "key": "Ctrl+Prior", "repeat": 2}}
    assert "2 tabs before the selected tab 'Untitled 1'" in proposed["reason"]
    session.close()


def test_an_act_expecting_a_window_names_the_dialog_another_window_opened(tmp_path, monkeypatch):
    """Mousepad's Save As opened as a window of its own, among the dialogs
    other windows opened, and the act that expected `window_opened: "Save"`
    never read those: its unmet row named only the chooser inside it."""
    backend = FakeBackend()
    session = _session(tmp_path, backend)
    session.observe(label="initial")
    opened: list = []
    press = backend.press_key

    def press_and_open(key: str = ""):
        result = press(key)
        opened.append({"pid": 4242, "title": "Save As", "modal": True,
                       "attach": {"atspi_root": 0, "atspi_path": [1]}})
        return result

    monkeypatch.setattr(backend, "press_key", press_and_open)
    monkeypatch.setattr(session, "_external_modals", lambda: list(opened))

    result = session.act({"type": "press_key", "key": "ctrl+shift+s"}, expect={"window_opened": "Save"})

    row = result["expectations"]["results"][0]
    assert row["expectation"] == "window_opened: Save" and row["met"] is False
    assert row["dialogs_opened"] == ["Save As"]
    session.close()


def test_type_carries_a_route_refusal_raised_while_focusing(tmp_path):
    """`type` focuses its target inside the transaction; when that focus
    route cannot exist on the attachment (native Wayland, no X11 origin) the
    enter_text act is already promoted to a refusal. `type` used to copy
    only the status and lose the certainty:
    `error` with `retry_allowed: true` for a call that can never work."""
    from src.platform.contracts import RouteUnavailableError

    backend = FakeBackend()
    backend.with_input = True

    def refuse(**selector):
        raise RouteUnavailableError(
            "native Wayland AT-SPI attachment: focus: grab_focus failed",
            route="type focuses its own target inside the same transaction",
        )

    backend.focus = refuse
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = session.type(
            query={"name": "ask the security agent"}, text="x", settle=0
        )

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["retry_allowed"] is False
    assert result["refusal"]["code"] == "route_unavailable"
    assert result["refusal"]["route"].startswith("type focuses")
    assert backend.text_value == ""
    session.close()



def test_a_transient_input_flake_stays_retryable(tmp_path):
    """The contrast that keeps the refusal honest: a driver that failed once
    without applying anything may well work on replay, so an ordinary
    not_applied InputError must not be promoted to a refusal."""
    backend = FakeBackend()
    backend.fail_keys = 1
    session = _session(tmp_path, backend)
    session.observe(label="initial")

    result = session.act({"type": "press_key", "key": "ctrl+shift+s"})

    assert result["status"] == "error"
    assert result.get("refusal") is None
    assert result.get("retry_allowed") is not False
    session.close()


def test_an_opaque_accessible_id_is_not_a_label():
    """GTK publishes bare ordinals as accessible ids, and a live portal Save
    dialog gave the same one to three distinct edit controls. Echoed as a
    label it reads like text
    an agent could look for, and three different controls read identically.
    The truthful identity stays in its own field."""
    from src.scene import node_label

    opaque = {"name": "", "role": "edit", "automation_id": "56"}
    meaningful = {"name": "", "role": "button", "automation_id": "SaveButton"}
    named = {"name": "Save", "role": "button", "automation_id": "56"}

    assert node_label(opaque) == "edit"
    assert node_label(meaningful) == "SaveButton"
    assert node_label(named) == "Save"


class _UnlabelledRowsBackend(DeepFindBackend):
    """Three unnamed edits sharing one accessible id - a portal chooser."""

    def snapshot_tree(self):
        self.snapshots += 1
        controls = [{
            "name": "Save a File",
            "role": "dialog",
            "bbox": {"left": 0, "top": 0, "width": 800, "height": 600},
            "depth": 0,
            "states": ["visible", "showing", "modal"],
        }]
        for index in range(3):
            controls.append({
                "name": "",
                "role": "edit",
                "automation_id": "56",
                "bbox": {
                    "left": 20, "top": 20 + index * 60, "width": 280, "height": 30,
                },
                "depth": 1,
                "states": ["enabled", "visible", "showing", "editable"],
            })
        return {"controls": controls}


def test_a_withheld_handle_on_an_unlabelled_row_advises_an_isolating_query(
    tmp_path,
):
    """The advice has to select *this* row. Echoing the observed name/role
    reproduced the caller's own ambiguous query whenever the control is
    unlabelled: a live chooser answered `{"role": "edit"}` with identical
    rows and then advised `{"role": "edit"}` again, which can only loop."""
    from src.session_observe import SemanticHandleRefusal

    backend = _UnlabelledRowsBackend()
    session = _session(tmp_path, backend)

    def no_compositor_handle(**_kwargs):
        raise SemanticHandleRefusal(
            "handle_authority_unavailable",
            "handle.authority.window.identity",
            "this attachment has no compositor window handle",
        )

    session._semantic_handle_authority = no_compositor_handle
    try:
        result = session.process({
            "command": "find",
            "query": {"role": "edit"},
            "fresh": True,
            "return_handle": True,
        })
        rows = result["matches"]
        assert len(rows) > 1, "the fixture is only interesting while ambiguous"
        advised = [row["handle_unavailable"]["query"] for row in rows]
        # Each row's advice differs from every other row's, and re-issuing it
        # lands on that row alone.
        assert len({json.dumps(query, sort_keys=True) for query in advised}) == len(rows)
        for row, query in zip(rows, advised):
            again = session.process({
                "command": "find", "query": query, "return_handle": True,
            })
            # One row, and the same one: the advice no longer hands back the
            # ambiguity it was supposed to resolve.
            assert again["status"] != "ambiguous", again["status"]
            assert len(again["matches"]) == 1
            assert again["matches"][0]["index"] == row["index"]
    finally:
        session.close()


def test_find_with_no_attachment_refuses_without_also_claiming_an_outage(tmp_path):
    """A refusal is an answer, a partial is an interruption - and `find`
    published both, so the tool's own contract checker rejected the tool's
    own payload (`reason_provenance_violations`). The raised
    NavigationContractError was then journalled `outcome_certainty: unknown`,
    which latched the terminal stop and ended a paid lane
    over an untouched desktop (hit by
    both providers and reproduced with no model)."""
    session = _session(tmp_path)
    session.current_window = None
    session._current_window = lambda: {}  # attached to nothing

    result = session.process(
        {"command": "find", "query": {"name": "Anything"}, "scope": "current_window"}
    )

    # Say the one reason we have.
    assert result["refusal"]["code"] == "no_attachment"
    assert result.get("partial") is None
    session.close()


def test_contract_violation_certainty_is_decided_by_the_request_not_the_type(tmp_path):
    """The latch half of the same defect: a NavigationContractError raised
    while BUILDING a payload was journalled `unknown`, and an `unknown`
    outcome over an untouched desktop ends a lane and forbids retry. It is
    pre-dispatch only on a NON-mutating request - `mcp_agent_results`
    validates the `act`/`type` postcondition after a real write, where
    `unknown` stays correct. Keying on the exception type alone would repeat
    the qt-native mistake."""
    from src.runjournal import RunJournalWriter
    from src.sdk.navigation_contract import NavigationContractError

    journal = RunJournalWriter(tmp_path / "rj.jsonl")
    exc = NavigationContractError(
        "payload.partial", "refusal beside partial", code="contract_self_violation"
    )

    def certainty_for(command, request):
        rid = journal.record_request(command, request)
        journal.record_error(
            rid,
            command,
            f"{type(exc).__name__}: {exc}",
            revision_before=1,
            revision_after=1,
            elapsed=0.0,
            exception=exc,
            request=request,
        )
        rows = [
            json.loads(line)
            for line in (tmp_path / "rj.jsonl").read_text().splitlines()
        ]
        return [r for r in rows if r.get("request_id") == rid and r.get("outcome") == "error"][0][
            "outcome_certainty"
        ]

    # Read-only: nothing was dispatched, so the desktop is provably untouched.
    assert certainty_for("find", {"command": "find", "query": {"name": "x"}}) == "not_applied"
    # A write may already have landed before the payload was validated.
    assert certainty_for("type", {"command": "type", "text": "x"}) == "unknown"
    # The same deliberate classifier the mutation budget uses: a realization
    # find IS a mutation, and must not be excused by its command name.
    assert (
        certainty_for(
            "find",
            {"command": "find", "query": {"name": "x"}, "realization": {"enabled": True}},
        )
        == "unknown"
    )


def test_window_records_report_an_outage_only_when_the_read_really_failed(tmp_path):
    """The second lie in the payload. An inventory read that SUCCEEDED
    and named zero addressable windows was reported as `provider_unavailable`,
    which invented a broken provider - and it was that invented partial that
    got published beside the refusal `no_attachment`, so the tool's own
    contract checker rejected the tool's own payload. An outage is claimed
    only when the read actually raised."""
    from src.session_observe import FindBudget

    def records_for(backend):
        session = _session(tmp_path, backend)
        session.current_window = None
        session._current_window = lambda: {}
        session.known_windows = {}
        try:
            budget = FindBudget(
                max_bytes=16384,
                max_results=8,
                max_windows=8,
                max_provider_reads=4,
                max_view_transitions=0,
                deadline_ms=2000,
            )
            return session._deep_find_window_records(
                scope="workspace", budget=budget
            )
        finally:
            session.close()

    empty = FakeBackend()
    empty.list_desktop_windows = lambda: []
    empty.list_windows = lambda: []
    rows, partial = records_for(empty)
    assert rows == []
    assert partial is None, "a completed read that found nothing is an answer"

    broken = FakeBackend()

    def explode():
        raise RuntimeError("inventory provider died mid-read")

    broken.list_desktop_windows = explode
    broken.list_windows = explode
    rows, partial = records_for(broken)
    assert rows == []
    assert partial == "provider_unavailable"


def test_bare_launch_name_is_resolved_on_path_not_against_the_cwd(tmp_path, monkeypatch):
    """The session promises "no executable X on PATH" for a failed launch, so the
    producer must actually consult PATH. Resolving a bare name against the cwd
    made that promise unkeepable: under the federation companion the cwd is a WSL
    UNC share, so `exe: "notepad.exe"` was refused as "not a file:
    \\\\wsl.localhost\\...\\<lane dir>\\notepad.exe" - a path the caller never
    supplied - while the program sat on PATH.

    Driven through the real PATH, never a patched module attribute: the point is
    the resolution decision, and the exception TYPE decides whether the session's
    PATH-naming refusal fires at all.
    """
    from src.backends.win.owned_process import WindowsOwnedProcessTree

    # Give the module its own os stub: patching os.name globally makes pathlib
    # mint WindowsPath everywhere and breaks the harness, not the product.
    import types as _types

    monkeypatch.setattr(
        "src.backends.win.owned_process.os",
        _types.SimpleNamespace(name="nt"),
    )
    monkeypatch.chdir(tmp_path)

    # (a) not on PATH -> FileNotFoundError, which is the only exception the
    # session converts into the refusal naming PATH and the attach-object
    # alternative. A ValueError bypasses that handler and surfaces raw.
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(FileNotFoundError):
        WindowsOwnedProcessTree.launch("definitely-not-here.exe")

    # (b) on PATH -> must not be judged against the cwd. The launch cannot
    # complete off Windows (ctypes.WinDLL), so the contract under test is only
    # that it stops blaming its own target for being absent.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    planted = bindir / "planted.exe"
    planted.write_bytes(b"MZ")
    planted.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir))
    with pytest.raises(Exception) as excinfo:
        WindowsOwnedProcessTree.launch("planted.exe")
    assert not isinstance(excinfo.value, (FileNotFoundError, ValueError)), (
        f"PATH-resolved launch still refused its own target: {excinfo.value!r}"
    )


def test_launch_that_binds_no_window_routes_instead_of_raising(tmp_path):
    """A warm launch hands the request to the running instance and the launched
    process exits, so the pid never owns a window - measured model-free on both
    platforms (Notepad pid 4828 exited, window belonged to 5944; FeatherPad pid
    1563904 exited 0, file opened in pid 1563890). That is AGENTS.md rule 1
    being right: a pid is not a window identity.

    Across the program this call was sent 9 times by 3 providers on both
    toolkits and bound a window zero times; every agent recovered via `windows`,
    paying 2-4 calls for what the tool could have said. So it must refuse with
    that route - and bind nothing the caller did not name.
    """
    session = _session(tmp_path)

    def launch_then_lose_it(_exe, **_kwargs):
        return 4828

    def no_window(**_selector):
        raise RuntimeError("Window not found (title=None, title_re=None, pid=4828)")

    session.backend.launch = launch_then_lose_it
    session.backend.find_window = no_window

    result = session.attach(exe="notepad.exe", launch_wait=0)

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["error"] == "launch_window_identity_unavailable"
    assert result["launched_pid"] == 4828
    # The route, not just a complaint: `windows` is the only thing that can name
    # what the launch produced.
    assert result["next"]["command"] == "windows"
    message = result["refusal"]["message"]
    assert "a pid is not a window identity" in message
    assert "attach object" in message
    # The original observation is preserved, never swallowed.
    assert "pid=4828" in result["refusal"]["observed"]
    session.close()


def test_refused_launch_attach_preserves_the_live_binding(tmp_path):
    """`outcome: not_applied` must mean the session did not move.

    The binding snapshot used to be gated on `if not exe:`, so
    `binding_preserved` was structurally False for EVERY launch-attach refusal.
    Two things followed:
    the backend was left pointing at the dead launched pid, and - in a
    federated session - the router, which clears `active_platform` before
    dispatching an attach and restores it only on `binding_preserved`, silently
    retired the caller's attachment. A call read `active_platform: "windows"`,
    the refusal carried `binding_preserved: false`, a call read null, and
    a targeted command raised `ActivePlatformRequired`, which latched the
    terminal stop and refused the very `attach` the next `find` advertised.

    Reproduced model-free.
    """
    session = _session(tmp_path)
    session.attach(window_id="8388623")
    pid_before = getattr(session.backend, "_pid", None)
    window_before = session._current_window().get("window_id")
    assert window_before, "the fixture must be attached to prove preservation"

    session.backend.launch = lambda _exe, **_kwargs: 14212

    def no_window(**_selector):
        raise RuntimeError("Window not found (title=None, title_re=None, pid=14212)")

    session.backend.find_window = no_window

    result = session.attach(exe="notepad.exe", launch_wait=0)

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    # The claim the federated router reads to decide whether to restore.
    assert result["binding_preserved"] is True
    # And the claim is true: nothing the caller had was replaced by the launch.
    assert session._current_window().get("window_id") == window_before
    assert getattr(session.backend, "_pid", None) == pid_before
    assert getattr(session.backend, "_pid", None) != 14212
    session.close()


def test_refused_attach_names_the_popup_authority_it_retired(tmp_path):
    """A refusal must not destroy an authority, and no retirement is silent.

    `attach` used to dispose the retained popup-selection authority at the very
    top of the call - above every validation raise and every refusal return -
    so a refusal that never touched the attachment still killed a live
    single-use capture token.
    A dead capture_id is refused typed,
    `not_applied`, non-terminal, and names its own repair, where the keyboard
    lease latched a terminal stop and named nothing.

    The rule: the authority survives an attach only when the binding
    was not replaced and the attach produced no external desktop side effect.
    A warm launch that binds no window still launched a process, so it
    retires and says so; a successful attach replaced the binding, so it
    retires and says so; pre-flight refusals touch nothing.
    """
    session = _session(tmp_path)
    session.attach(window_id="8388623")
    session._popup_selection = {"authority": "single-use-token"}

    session.backend.launch = lambda _exe, **_kwargs: 14212

    def no_window(**_selector):
        raise RuntimeError("Window not found (title=None, title_re=None, pid=14212)")

    session.backend.find_window = no_window

    result = session.attach(exe="notepad.exe", launch_wait=0)

    assert result["outcome"] == "not_applied"
    retired = result["popup_authority_retired"]
    assert retired["retired"] is True
    assert retired["reason"] == "attach_launched_process"
    assert "re-arm" in retired["message"]
    # A successful attach replaced the binding: it retires, and names it.
    session._popup_selection = {"authority": "single-use-token"}
    ok = session.attach(window_id="8388623")
    assert ok.get("attached") is True
    assert ok["popup_authority_retired"]["reason"] == "attachment_replaced"

    # Pre-flight refusals must not retire the token AT ALL: nothing about the
    # attachment has been touched, so there is nothing to invalidate.
    session._popup_selection = {"authority": "single-use-token"}
    conflict = session.attach(exe="notepad.exe", pid=99)
    assert conflict["error"] == "invalid_request"
    assert session._popup_selection is not None, (
        "a pre-flight validation refusal destroyed a live popup authority"
    )
    assert "popup_authority_retired" not in conflict

    # Same for the argument-validation raise.
    with pytest.raises(ValueError):
        session.attach(window_id="8388623", arguments="not-a-list")
    assert session._popup_selection is not None
    session.close()


def test_ambiguous_type_names_only_candidates_it_can_write_to(tmp_path):
    """The resolver ranks ties for lookup, not for writing.

    A Win32 file dialog nests the writable `edit` INSIDE the combo box, so the
    top-ranked tie is the combo - the exact node the write path then refuses
    ("native combo does not identify the exact edit child"). Reproduced live:
    a lane spent calls 42-44 there.
    The refusal must name the subset `type` can actually use.
    """
    session = _session(tmp_path)
    session.scene = {
        "nodes": {
            "tree:1148:2": {"name": "File name:", "role": "combo box", "actionable": True},
            "tree:1148:3": {"name": "File name:", "role": "edit", "actionable": True,
                            "state": {"editable": True}},
        }
    }
    result = session.process({
        "command": "type",
        "query": {"name": "File name:"},
        "text": "revised-note.txt",
        "replace": True,
        "mode": "best_effort",
    })
    body = result.get("result") or result
    assert body["error"] == "ambiguous"
    assert body["outcome"] == "not_applied"
    named = body.get("editable_candidates")
    assert named, "an ambiguous type must name the candidates it can write to"
    ids = [row["id"] for row in named]
    assert ids[0] == "tree:1148:3", (
        f"the dedicated edit must lead; the combo box is the node the native "
        f"write path refuses. got {ids}")
    assert named[0]["role"] == "edit"
    assert "suggested_query" in named[0], "the leading candidate must be reissuable"
    session.close()


# -- _sync_active_window follows associated surfaces, never a sibling ----


class _SiblingBackend(FakeBackend):
    """One process, bound window 0xa; ``rows`` is its live inventory."""

    def __init__(self, rows):
        super().__init__()
        self._window_id = "0xa"
        self.rows = rows
        self.switched = []

    def list_windows(self):
        return self.rows

    def switch_window(self, window_id=None, **kwargs):
        self.switched.append(window_id)
        self._window_id = window_id


def _row(wid, focused=False, **extra):
    return {"window_id": wid, "title": "Same - Text Editor", "focused": focused,
            "window_type": "normal", "modal": False, "transient_for": None, **extra}


@pytest.mark.parametrize(
    "rows, expected",
    [
        # same-titled sibling top-level takes focus: binding stays
        ([_row("0xa"), _row("0xb", focused=True)], []),
        # a dialog owned by the bound window: followed
        ([_row("0xa"), _row("0xd", focused=True, transient_for="0xa")], ["0xd"]),
        # an unowned modal dialog: reported, never followed
        ([_row("0xa"), _row("0xd", focused=True, modal=True, window_type="dialog")], []),
        # a dialog owned by the SIBLING is not alpha's surface
        ([_row("0xa"), _row("0xb"), _row("0xd", focused=True, transient_for="0xb")], []),
        # bound window closed: a focused survivor has no link to it
        ([_row("0xb", focused=True)], []),
        # ... nor does "the first normal window" when nothing holds focus
        ([_row("0xb")], []),
        # ... nor an unowned modal, which cannot belong to a window that is gone
        ([_row("0xd", focused=True, modal=True, window_type="dialog")], []),
        # a focused window the closed one owns carries its link
        ([_row("0xb"), _row("0xd", focused=True, transient_for="0xa")], ["0xd"]),
    ],
    ids=["sibling", "owned-dialog", "unowned-modal", "sibling-dialog", "closed-focused-survivor",
         "closed-first-normal", "closed-unowned-modal", "closed-own-dialog"],
)
def test_sync_active_window_follows_only_associated_surfaces(tmp_path, rows, expected):
    backend = _SiblingBackend(rows)
    session = _session(tmp_path, backend)
    session._sync_active_window()
    assert backend.switched == expected
    session.close()


def test_sync_returns_from_a_dialog_to_its_owner(tmp_path):
    backend = _SiblingBackend([_row("0xa", focused=True), _row("0xd", transient_for="0xa")])
    backend._window_id = "0xd"
    session = _session(tmp_path, backend)
    session._sync_active_window()
    assert backend.switched == ["0xa"]
    session.close()


def test_sync_never_follows_an_unowned_modal_of_a_live_attachment(tmp_path):
    """Focus, modality and the shared process do not
    associate a modal with the attachment. The surface stays on 0xa while the
    modal holds focus and after it closes - and never moves to the first
    normal window of the inventory (a sibling listed first here)."""
    backend = _SiblingBackend(
        [_row("0xb"), _row("0xa"), _row("0xm", focused=True, modal=True, window_type="dialog")])
    session = _session(tmp_path, backend)
    session._sync_active_window()
    backend.rows = [_row("0xb"), _row("0xa")]
    session._sync_active_window()
    assert backend.switched == [] and backend._window_id == "0xa"
    session.close()


def test_observe_reports_an_unowned_modal_without_following_it(tmp_path):
    """Observation reports the modal's presence; it does not transfer the attachment."""
    backend = _SiblingBackend([_row("0xa"), _row("0xm", focused=True, modal=True, window_type="dialog")])
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        summary = session.observe(label="modal")
    assert backend.switched == [] and backend._window_id == "0xa"
    assert [(entry["window_id"], entry["focused"]) for entry in summary["modal_stack"]] == [("0xm", True)]
    session.close()


class _VisitBackend(_SiblingBackend):
    """Bound window 0xa (no exact binding: no X11 liveness probe) and an
    unowned dialog 0xd of the same process; a sibling 0xb is listed first."""

    def __init__(self, dismissal_closes: bool) -> None:
        super().__init__([_row("0xb"), _row("0xa"), _row("0xd", focused=True, window_type="dialog")])
        self.dismissal_closes = dismissal_closes

    def close_window(self):
        if self.dismissal_closes:
            self.rows = [row for row in self.rows if row["window_id"] != self._window_id]


@pytest.mark.parametrize("dismissal_closes", [True, False], ids=["dialog-closed", "dialog-survived"])
def test_a_dismissal_visit_without_a_binding_ends_on_the_window_it_started_from(tmp_path, dismissal_closes):
    """``dismiss_dialog`` naming a window visits it; it never selects it. With
    no exact binding the session's surface is its attachment, so the visit
    must end there - not on the dialog (which may be gone), and not on
    whatever synchronization would guess next."""
    backend = _VisitBackend(dismissal_closes)
    session = _session(tmp_path, backend)
    result = session.process({
        "command": "act", "mode": "best_effort", "observe": False,
        "action": {"type": "dismiss_dialog", "window_id": "0xd", "close": True},
    })
    assert (result.get("result") or result)["status"] == "ok"
    assert backend.switched == ["0xd"]
    assert backend._window_id == "0xa"
    session._sync_active_window()
    # A dialog that survived its dismissal and still holds focus names no
    # owner, so it is reported and never followed;
    # a closed one leaves nothing to follow - never the sibling
    # listed first.
    assert backend._window_id == "0xa"
    session.close()


# -- recover acquires no window it cannot associate with the attachment ----


class _RecoverBackend(_SiblingBackend):
    """Bound window 0xa, no exact binding. Escape closes a dialog, as an
    application does; ``pressed``/``closed`` record which window got what."""

    def __init__(self, rows):
        super().__init__(rows)
        self.pressed = []
        self.closed = []

    def press_key(self, key=""):
        self.pressed.append((self._window_id, key))
        row = next((r for r in self.rows if r["window_id"] == self._window_id), None)
        if key == "Escape" and row is not None and (row.get("transient_for") or row.get("modal")):
            self.rows = [r for r in self.rows if r is not row]
        return "fake"

    def close_window(self):
        self.closed.append(self._window_id)
        self.rows = [r for r in self.rows if r["window_id"] != self._window_id]


@pytest.mark.parametrize("action", [{"type": "close_window"}, {"type": "dismiss_dialog"}])
def test_implicit_dismissal_never_dispatches_after_selection_is_gone(tmp_path, action):
    backend = _RecoverBackend([_row("0xb", focused=True)])
    session = _session(tmp_path, backend)
    backend.native_window_liveness = lambda _wid: "absent"
    try:
        reply = session.process({"command": "act", "mode": "best_effort", "action": action,
                                 "retry": {"max": 1, "recover": True, "close": True}})
        result = reply.get("result") or reply
        assert result["refusal"]["code"] == "bound_window_absent"
        assert (backend.switched, backend.pressed, backend.closed) == ([], [], [])
    finally:
        session.close()


def _recover_result(session, **request):
    response = session.process({"command": "recover", "mode": "best_effort", **request})
    return response.get("result") or response


@pytest.mark.parametrize("close", [False, True], ids=["escape", "close"])
@pytest.mark.parametrize(
    "rows, target",
    [
        ([_row("0xa"), _row("0xb", focused=True)], "0xb"),
        ([_row("0xa"), _row("0xd", focused=True, modal=True, window_type="dialog")], "0xd"),
        ([_row("0xa"), _row("0xb"), _row("0xe", focused=True, transient_for="0xb")], "0xe"),
    ],
    ids=["focused-sibling", "unowned-modal", "sibling-owned-dialog"],
)
def test_recover_never_visits_a_window_unassociated_with_the_attachment(tmp_path, rows, target, close):
    """Focus and the same process are not an
    association. recover reports the window and neither activates, keys nor
    closes it - its closing observation included."""
    backend = _RecoverBackend(rows)
    session = _session(tmp_path, backend)
    result = _recover_result(session, close=close)
    entry = next(item for item in result["dialogs"] if item["window_id"] == target)
    assert entry["method"] is None and entry["dismissed"] is False
    assert entry["error"] == "not owned by the attached window; recover(window_id=...) dismisses it explicitly"
    assert (backend.switched, backend.pressed, backend.closed) == ([], [], [])
    assert backend._window_id == "0xa"
    assert result["recovered"] is False
    session.close()


def test_recover_dismisses_a_dialog_the_attachment_owns(tmp_path):
    backend = _RecoverBackend([_row("0xa"), _row("0xd", focused=True, transient_for="0xa", window_type="dialog")])
    session = _session(tmp_path, backend)
    result = _recover_result(session)
    entry = next(item for item in result["dialogs"] if item["window_id"] == "0xd")
    assert entry["dismissed"] is True and "error" not in entry
    assert backend.pressed == [("0xd", "Escape")]
    assert backend._window_id == "0xa"
    assert result["recovered"] is True
    session.close()


def test_recover_window_id_dismisses_an_unowned_window_it_names(tmp_path):
    """Naming the window is the caller's own choice, scoped to this recover;
    the visit ends on the attachment, not on whatever holds focus."""
    backend = _RecoverBackend([_row("0xa"), _row("0xd", focused=True, modal=True, window_type="dialog")])
    session = _session(tmp_path, backend)
    result = _recover_result(session, window_id="0xd")
    entry = next(item for item in result["dialogs"] if item["window_id"] == "0xd")
    assert entry["dismissed"] is True and "error" not in entry
    assert backend.pressed == [("0xd", "Escape")]
    assert backend._window_id == "0xa"
    session.close()


# -- current_window fails closed when the bound frame is not known exactly --


class _OwnershipBackend(ScopedBackend):
    def __init__(self, ownership):
        super().__init__()
        self.ownership = ownership

    def current_window_ownership(self):
        return dict(self.ownership)


_AMBIGUOUS = {"exact": False, "reason": "window_ownership_ambiguous", "independent_frames": 2}


def _find(session, scope, query=None):
    return session.process({"command": "find", "scope": scope,
                            "query": query or {"name": "Firewall", "within": "Agent Tools"}})


def test_current_window_find_fails_closed_on_ambiguous_ownership(tmp_path):
    session = _session(tmp_path, _OwnershipBackend(_AMBIGUOUS))
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        hit = _find(session, "current_window")
        miss = _find(session, "current_window", {"name": "No Such Control"})
    for result in (hit, miss):
        # neither the sibling's controls nor an empty "searched, nothing" answer
        assert result["status"] == "inconclusive"
        assert result["refusal"] == {"code": "unsupported_scope", "path": "request.scope"}
        assert [l["code"] for l in result["limitations"]] == ["window_ownership_ambiguous"]
        assert result["matches"] == [] and result["searched_windows"] == []
        assert result["next"] is None
    session.close()


def test_active_platform_still_searches_but_labels_ownership(tmp_path):
    session = _session(tmp_path, _OwnershipBackend(_AMBIGUOUS))
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = _find(session, "active_platform")
    assert result["status"] == "visible" and result["matches"]
    assert {"window_ownership_ambiguous"} <= {lim["code"] for lim in result.get("limitations") or []}
    assert result["next"] is None
    session.close()


def test_active_platform_matches_say_input_by_query_is_refused_and_how_past_it(tmp_path):
    """Each match advises addressing it by query; a type with that query was
    then refused for the same ownership gap. The limitation says so and
    carries the route past it."""
    session = _session(tmp_path, _OwnershipBackend(_AMBIGUOUS))
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = _find(session, "active_platform")
    (row,) = [lim for lim in result["limitations"] if lim["code"] == "window_ownership_ambiguous"]
    assert "refused" in row["message"]
    assert row["next"]["command"] == "attach"
    session.close()


@pytest.mark.parametrize("basis", ["atspi_frame", "single_independent_frame"])
def test_exact_ownership_keeps_current_window_find(tmp_path, basis):
    session = _session(tmp_path, _OwnershipBackend({"exact": True, "basis": basis}))
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = _find(session, "current_window")
    assert result["status"] == "visible"
    assert result["refusal"] is None
    assert not any(l["code"] == "window_ownership_ambiguous" for l in result.get("limitations") or [])
    session.close()


def test_a_raising_ownership_probe_fails_closed(tmp_path):
    backend = _OwnershipBackend({})
    backend.current_window_ownership = lambda: (_ for _ in ()).throw(RuntimeError("worker"))
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        result = _find(session, "current_window")
    assert result["refusal"]["code"] == "unsupported_scope"
    assert result["limitations"][0]["code"] == "window_ownership_ambiguous"
    session.close()


# -- query-resolved mutations share find's current_window ownership rule ----


def _frame(title, role="window", modal=False):
    return {"title": title, "role": role, "modal": modal}


_ALPHA_XID = 6291461


def _native(modal=False, transient_for=None, window_type="normal"):
    """One native window of the process as ``LinuxBackend._window_xprops`` reads it."""
    return {"modal": modal, "transient_for": transient_for, "window_type": window_type, "pid": 77}


class _SiblingFramesBackend(FakeBackend):
    """Alpha is bound natively; the application-wide tree also holds beta.

    Ownership is decided by the real ``LinuxBackend.current_window_ownership``
    over a synthetic AT-SPI registry, so these tests exercise the shipped
    determination rather than a stubbed answer.
    """

    def __init__(self, frames, *, exact_frame=False, native=None):
        super().__init__()
        self.with_input = True
        self._window_id = _ALPHA_XID  # alpha's native X11 id
        self._atspi_pid = 77
        self._atspi_root = 3 if exact_frame else None
        self._atspi_path = [0] if exact_frame else None
        self.frames = frames
        # The process's native windows as the X server lists them: alpha
        # alone unless a test shows its dialogs too.
        self.native = native if native is not None else {_ALPHA_XID: _native()}
        self.set_text_calls = []
        self.switch_calls = []

    def _available_atspi_apps(self):
        return [{"pid": 77, "top_levels": list(self.frames)}]

    def current_window_ownership(self):
        from src.backends.linux import LinuxBackend
        return LinuxBackend.current_window_ownership(self)

    def _unless_unassociated_dialog(self, verdict, pid):
        from src.backends.linux import LinuxBackend
        return LinuxBackend._unless_unassociated_dialog(self, verdict, pid)

    def _unassociated_dialogs(self, pid):
        from src.backends.linux import LinuxBackend
        return LinuxBackend._unassociated_dialogs(self, pid)

    def _process_window_facts(self, pid):
        return {window: dict(facts) for window, facts in self.native.items()}

    def _window_map_state(self, wid):
        return "IsViewable"

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        # Beta's controls: only an application-wide walk reaches them.
        tree["controls"] += [
            {"automation_id": "BetaApply", "name": "Beta Apply", "role": "button",
             "actions": ["click"],
             "bbox": {"left": 10, "top": 100, "width": 80, "height": 24}},
            {"automation_id": "BetaNotes", "name": "Beta Notes", "role": "textbox",
             "bbox": {"left": 10, "top": 130, "width": 200, "height": 24}},
        ]
        return tree

    def set_text(self, text="", **selector):
        self.set_text_calls.append(selector)
        return super().set_text(text=text, **selector)

    def switch_window(self, window_id=None, **selector):
        self.switch_calls.append(window_id)
        return super().switch_window(window_id=window_id, **selector)


_TWO_TITLES = [_frame("alpha.txt - Text Editor"), _frame("beta.txt - Text Editor")]
_SAME_TITLES = [_frame("Untitled - Text Editor"), _frame("Untitled - Text Editor")]
_BETA_BUTTON = {"name": "Beta Apply", "role": "button"}


def _observed(tmp_path, backend):
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    backend.switch_calls.clear()  # the observe's own sync to alpha
    return session


def _no_dispatch(backend):
    assert backend.click_calls == [] and backend.key_calls == []
    assert backend.set_text_calls == [] and backend.text_value == ""
    assert backend.scroll_calls == [] and backend.click_at_calls == []
    assert backend.focus_calls == [] and backend.switch_calls == []
    assert backend.window_id == "0x123"  # still alpha


def _ownership_refusal(result, path):
    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert result["retry_allowed"] is False
    refusal = result["refusal"]
    assert (refusal["code"], refusal["path"]) == ("unsupported_scope", path)
    # What was refused and the way on, not a code and a path alone.
    assert "Take the attach next names" in refusal["message"]
    assert [(l["code"], l["reason"]) for l in result["limitations"]] == [
        ("window_ownership_ambiguous", "window_ownership_ambiguous")
    ]


@pytest.mark.parametrize("frames", [_TWO_TITLES, _SAME_TITLES], ids=["titled", "same-title"])
def test_act_query_refuses_a_sibling_control_under_ambiguous_ownership(tmp_path, frames):
    backend = _SiblingFramesBackend(frames)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        # retry would otherwise recover() between attempts
        by_query = session.act({"type": "click", "query": _BETA_BUTTON}, settle=0,
                               retry={"max": 2})
        by_selector = session.act({"type": "click", **_BETA_BUTTON}, settle=0)
    _ownership_refusal(by_query, "request.action.query")
    _ownership_refusal(by_selector, "request.action.name")
    assert "attempts" not in by_query
    _no_dispatch(backend)
    session.close()


def test_negative_control_without_the_gate_the_sibling_control_is_clicked(tmp_path):
    # The pre-repair path: the app-wide scene resolves beta's button as if
    # it were alpha's and dispatches on it.
    backend = _SiblingFramesBackend(_TWO_TITLES)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]), patch(
        "src.session_act._current_window_ownership_gap", return_value=None
    ):
        result = session.act({"type": "click", "query": _BETA_BUTTON}, settle=0)
    assert result["status"] == "ok"
    assert backend.click_calls and backend.click_calls[-1].get("name") == "Beta Apply"
    session.close()


def test_type_query_and_submit_button_refuse_before_any_write(tmp_path):
    backend = _SiblingFramesBackend(_TWO_TITLES)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        by_query = session.type(query={"name": "Beta Notes"}, text="x", settle=0)
        by_submit = session.type(query={"name": "ask the security agent"}, text="x",
                                 settle=0, submit={"button": _BETA_BUTTON})
        form = session.fill_form({"Beta Notes": "x"})
        scrolled = session.scroll_into_view(query=_BETA_BUTTON)
    _ownership_refusal(by_query, "request.query")
    _ownership_refusal(by_submit, "request.query")
    assert form["status"] == "refused"
    _ownership_refusal(scrolled, "request.query")
    assert scrolled["scrolled"] == 0
    _no_dispatch(backend)
    session.close()


def test_perform_query_step_refuses_and_skips_on_error(tmp_path):
    backend = _SiblingFramesBackend(_TWO_TITLES)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        result = session.perform({"steps": [{
            "action": {"type": "click", "query": _BETA_BUTTON},
            "on_error": {"action": {"type": "press_key", "key": "Escape"}, "max_retries": 2},
        }]})
    step = result["steps"][0]
    assert step["refusal"]["code"] == "unsupported_scope"
    assert "on_error_attempts" not in step
    _no_dispatch(backend)
    session.close()


def test_exact_frame_attachment_lets_the_same_mutations_proceed(tmp_path):
    backend = _SiblingFramesBackend(_TWO_TITLES, exact_frame=True)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        clicked = session.act({"type": "click", "query": _BETA_BUTTON}, settle=0)
        typed = session.type(query={"name": "ask the security agent"}, text="hi", settle=0)
    assert clicked["status"] == "ok" and backend.click_calls
    assert typed["status"] == "ok" and backend.text_value == "hi"
    session.close()


@pytest.mark.parametrize(
    "frames, native",
    [
        ([_frame("alpha.txt - Text Editor")], None),
        # a dialog / modal / popup the bound window owns is not an independent frame
        ([_frame("alpha.txt - Text Editor"), _frame("Save As", role="dialog"),
          _frame("Confirm", modal=True), _frame("")],
         {_ALPHA_XID: _native(), 6291470: _native(window_type="dialog", transient_for=_ALPHA_XID),
          6291471: _native(modal=True, transient_for=_ALPHA_XID), 6291472: _native(window_type="popup_menu")}),
    ],
    ids=["single-frame", "frame-with-owned-surfaces"],
)
def test_one_independent_frame_mutates_normally(tmp_path, frames, native):
    backend = _SiblingFramesBackend(frames, native=native)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        clicked = session.act({"type": "click", "query": _BETA_BUTTON}, settle=0)
        typed = session.type(query={"name": "ask the security agent"}, text="hi", settle=0)
    assert clicked["status"] == "ok" and typed["status"] == "ok"
    session.close()


_UNOWNED_MODAL = {_ALPHA_XID: _native(), 6291470: _native(modal=True)}


def test_an_unowned_modal_keeps_current_window_input_out_of_its_controls(tmp_path, monkeypatch):
    """An unowned modal shares the application-wide
    walk, so its controls would resolve as the bound window's own - and the
    shared process does not authorize input to it. Query, node-id and handle
    input and a current-window find refuse before dispatch, naming the dialog
    and the explicit routes."""
    from src.backends.linux import _helpers as lx_helpers

    monkeypatch.setattr(lx_helpers, "_xdotool",
                        lambda *args, **_kw: "Confirm" if args[:1] == ("getwindowname",) else "")
    backend = _SiblingFramesBackend([_frame("alpha.txt - Text Editor"), _frame("Confirm", modal=True)],
                                    native=_UNOWNED_MODAL)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        clicked = session.act({"type": "click", "query": _BETA_BUTTON}, settle=0)
        typed = session.type(query={"name": "ask the security agent"}, text="hi", settle=0)
        by_node = session.act({"type": "click", "target": _ALPHA_NODE}, settle=0)
        found = session.find(query=_BETA_BUTTON, scope="current_window")
    for result in (clicked, typed):
        assert result["status"] == "refused" and result["outcome"] == "not_applied"
        assert result["refusal"]["code"] == "unsupported_scope"
        (limitation,) = result["limitations"]
        assert (limitation["code"], limitation["reason"]) == ("window_ownership_ambiguous", "unassociated_dialog")
        assert "'Confirm' (window 6291470)" in limitation["message"]
        assert "attach it explicitly" in limitation["message"]
        # The route out of the gap moved into the refusal's `next`: it
        # names the frame attach without filling in values when several
        # frames are listed.
        assert result["next"]["command"] == "attach"
        assert "atspi_root" in result["next"]["reason"]
    assert by_node["status"] == "refused" and by_node["refusal"]["code"] == "unsupported_scope"
    assert found["status"] == "inconclusive" and found["matches"] == []
    _no_dispatch(backend)
    session.close()


def test_an_exact_frame_attachment_still_acts_beside_an_unowned_modal(tmp_path):
    """The explicit route: a frame-rooted AT-SPI binding walks its own frame only."""
    backend = _SiblingFramesBackend([_frame("alpha.txt - Text Editor"), _frame("Confirm", modal=True)],
                                    exact_frame=True, native=_UNOWNED_MODAL)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        clicked = session.act({"type": "click", "query": _BETA_BUTTON}, settle=0)
    assert clicked["status"] == "ok" and backend.click_calls
    session.close()


def test_forms_that_do_not_address_the_scene_are_unchanged_under_ambiguity(tmp_path):
    backend = _SiblingFramesBackend(_TWO_TITLES)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        key = session.act({"type": "press_key", "key": "Tab"}, settle=0)
        coords = session.act({"type": "click", "coords": [5, 5]}, settle=0)
    assert key["status"] == "ok" and backend.key_calls == ["Tab"]
    assert coords.get("error") != "unsupported_scope"
    # popup captures carry their own authority and reach their own gate
    popup = session.act({"type": "click", "popup_capture_id": "nope", "x": 1, "y": 1})
    assert popup.get("error") != "unsupported_scope"
    session.close()


# -- node ids and semantic handles obey the same ownership rule -------------

_ALPHA_NODE, _BETA_NODE = "tree:agenttoolstogglebutton", "tree:betaapply"


def _handle_refusal(result):
    assert result["status"] == "refused" and result["outcome"] == "not_applied"
    assert result["refusal"]["code"] == "unsupported_scope"
    assert result["refusal"]["path"] == "handle.authority.window"
    assert [l["code"] for l in result["limitations"]] == ["window_ownership_ambiguous"]
    assert "next" not in result  # no relocation into the same ambiguity


def _mint_ignoring_ownership(session, query):
    """A handle as any earlier code would have minted it."""
    with patch.object(DesktopSession, "_ownership_handle_refusal", return_value=None):
        found = session.find(query=query, scope="active_platform")
    return found["matches"][0]["handle"]


@pytest.mark.parametrize("frames", [_TWO_TITLES, _SAME_TITLES], ids=["titled", "same-title"])
def test_node_ids_of_either_frame_are_refused_under_ambiguity(tmp_path, frames):
    backend = _SiblingFramesBackend(frames)
    session = _observed(tmp_path, backend)
    nodes = session.scene["nodes"]
    assert _ALPHA_NODE in nodes and _BETA_NODE in nodes  # one app-wide scene
    with patch("src.vision.ocr.list_text", return_value=[]):
        beta = session.act({"type": "click", "target": _BETA_NODE}, settle=0,
                           retry={"max": 2})
        # the intended frame is not guessed either
        alpha = session.act({"type": "click", "target": _ALPHA_NODE}, settle=0)
        typed = session.type(target="tree:agentqueryinput", text="x", settle=0)
        scrolled = session.scroll_into_view(target=_BETA_NODE)
        stepped = session.perform({"steps": [{"action": {"type": "click", "target": _BETA_NODE}}]})
    _ownership_refusal(beta, "request.action.target")
    _ownership_refusal(alpha, "request.action.target")
    _ownership_refusal(typed, "request.target")
    _ownership_refusal(scrolled, "request.target")
    assert scrolled["scrolled"] == 0
    assert stepped["steps"][0]["refusal"]["code"] == "unsupported_scope"
    _no_dispatch(backend)
    session.close()


def test_negative_control_without_the_gate_a_sibling_node_id_is_clicked(tmp_path):
    backend = _SiblingFramesBackend(_TWO_TITLES)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]), patch(
        "src.session_act._current_window_ownership_gap", return_value=None
    ):
        result = session.act({"type": "click", "target": _BETA_NODE}, settle=0)
    assert result["status"] == "ok"
    assert backend.click_calls[-1].get("automation_id") == "BetaApply"
    session.close()


@pytest.mark.parametrize("frames", [_TWO_TITLES, _SAME_TITLES], ids=["titled", "same-title"])
def test_broad_discovery_lists_beta_without_a_mutation_capable_handle(tmp_path, frames):
    backend = _SiblingFramesBackend(frames)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        found = session.find(query=_BETA_BUTTON, scope="active_platform")
    assert found["status"] == "visible" and len(found["matches"]) == 1
    match = found["matches"][0]
    assert match["handle"] is None
    assert match["handle_unavailable"]["reason"] == "unsupported_scope"
    assert "window_ownership_ambiguous" in {l["code"] for l in found["limitations"]}
    assert found["next"] is None
    session.close()


def test_negative_control_e9764ca0_mints_and_uses_a_sibling_handle(tmp_path):
    backend = _SiblingFramesBackend(_TWO_TITLES)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        handle = _mint_ignoring_ownership(session, _BETA_BUTTON)
        with patch.object(DesktopSession, "_ownership_handle_refusal", return_value=None), \
                patch("src.session_act._current_window_ownership_gap", return_value=None):
            result = session.act({"type": "click", "handle": handle}, settle=0)
    assert handle is not None
    assert result["status"] == "ok" and backend.click_calls[-1].get("name") == "Beta Apply"
    session.close()


@pytest.mark.parametrize("frames", [_TWO_TITLES, _SAME_TITLES], ids=["titled", "same-title"])
def test_pre_issued_handles_of_either_frame_refuse_before_dispatch(tmp_path, frames):
    backend = _SiblingFramesBackend(frames)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        beta = _mint_ignoring_ownership(session, _BETA_BUTTON)
        alpha = _mint_ignoring_ownership(session, {"name": "Agent Tools", "role": "button"})
        text = _mint_ignoring_ownership(session, {"name": "Ask the Security Agent"})
        results = [
            session.act({"type": "click", "handle": beta}, settle=0),
            session.act({"type": "click", "handle": alpha}, settle=0),
            session.type(handle=text, text="x", settle=0),
            session.scroll_into_view(handle=beta),
            session.find(handle=beta, scope="active_platform"),
        ]
    for result in results:
        _handle_refusal(result)
    _no_dispatch(backend)
    session.close()


def test_exact_ownership_issues_and_honours_handles_and_node_ids(tmp_path):
    backend = _SiblingFramesBackend(_TWO_TITLES, exact_frame=True)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        handle = session.find(query=_BETA_BUTTON, scope="current_window")["matches"][0]["handle"]
        by_handle = session.act({"type": "click", "handle": handle}, settle=0)
        session.observe(label="again")
        by_node = session.act({"type": "click", "target": _ALPHA_NODE}, settle=0)
        typed = session.type(target="tree:agentqueryinput", text="hi", settle=0)
    assert handle is not None
    assert by_handle["status"] == "ok" and by_node["status"] == "ok"
    assert typed["status"] == "ok" and backend.text_value == "hi"
    session.close()


def test_single_frame_issues_and_honours_handles_and_node_ids(tmp_path):
    backend = _SiblingFramesBackend([_frame("alpha.txt - Text Editor")])
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        found = session.find(query={"name": "Agent Tools", "role": "button"},
                             scope="current_window")
        by_handle = session.act({"type": "click", "handle": found["matches"][0]["handle"]},
                                settle=0)
        session.observe(label="again")
        by_node = session.act({"type": "click", "target": _ALPHA_NODE}, settle=0)
    assert by_handle["status"] == "ok" and by_node["status"] == "ok"
    session.close()


def test_an_exact_handle_cannot_bypass_a_later_ambiguous_binding(tmp_path):
    backend = _SiblingFramesBackend(_TWO_TITLES, exact_frame=True)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        handle = session.find(query=_BETA_BUTTON, scope="current_window")["matches"][0]["handle"]
        backend._atspi_root = backend._atspi_path = None  # ownership now unproven
        result = session.act({"type": "click", "handle": handle}, settle=0)
    _handle_refusal(result)
    _no_dispatch(backend)
    session.close()


def test_authority_drift_is_still_checked_first(tmp_path):
    # Generation/lifetime checks run before the ownership check and win.
    backend = _SiblingFramesBackend(_TWO_TITLES)
    session = _observed(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        handle = _mint_ignoring_ownership(session, _BETA_BUTTON)
        stale = {**handle, "authority": {**handle["authority"], "session_generation": "0" * 32}}
        drift = session.act({"type": "click", "handle": stale}, settle=0)
        session.observe(label="new revision")
        backend.switch_calls.clear()
        revision = session.act({"type": "click", "handle": handle}, settle=0)
    assert drift["error"] in {"session_generation_drift", "handle_invalid"}
    assert revision["error"] == "scene_revision_drift"
    _no_dispatch(backend)
    session.close()
