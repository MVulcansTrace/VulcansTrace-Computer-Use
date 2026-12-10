"""Exact detached AT-SPI provider-read contracts."""
from __future__ import annotations

from typing import Any

import pytest

from src.backends.linux.tree import TreeMixin


class _Client:
    alive = True

    def __init__(
        self,
        controls: list[dict[str, Any]],
        apps: list[dict[str, Any]] | None = None,
    ) -> None:
        self.controls = controls
        self.apps = list(apps or [])
        self.requests: list[dict[str, Any]] = []
        self.list_apps_count = 0

    def snapshot(self, **kwargs: Any) -> dict[str, Any]:
        self.requests.append(dict(kwargs))
        return {
            "controls": self.controls,
            "walk_status": {
                "reason": "complete",
                "truncated": False,
                "nodes": len(self.controls),
            },
            "worker_generation": 4,
        }

    def list_apps(self) -> list[dict[str, Any]]:
        self.list_apps_count += 1
        return list(self.apps)


class _Host(TreeMixin):
    def __init__(self, controls: list[dict[str, Any]]) -> None:
        self._a11y_client = _Client(controls)


def _node(name, role, path, *, pid=42, registration=0, **fields):
    return {
        "name": name, "role": role, "depth": len(path),
        "__atspi_pid": pid, "__atspi_root_index": registration,
        "__atspi_index_path": path, **fields,
    }


def _controls(pid: int = 42) -> list[dict[str, Any]]:
    return [
        _node("App", "application", [], pid=pid),
        _node("First", "window", [0], pid=pid, bbox=[0, 0, 200, 100], __parent_index=0),
        _node("Second", "window", [1], pid=pid, bbox=[300, 0, 500, 100], __parent_index=0),
        _node("First action", "button", [0, 0], pid=pid, __parent_index=1),
        _node("Second action", "button", [1, 0], pid=pid, __parent_index=2),
    ]


def test_read_window_scene_filters_one_exact_root_without_attachment_mutation() -> None:
    host = _Host(_controls())
    result = host.read_window_scene(
        {
            "window_id": "202",
            "pid": 42,
            "title": "Second",
            "geometry": {"x": 300, "y": 0, "width": 200, "height": 100},
        }
    )
    assert [row["name"] for row in result["controls"]] == [
        "Second",
        "Second action",
    ]
    assert [row["depth"] for row in result["controls"]] == [0, 1]
    assert result["provider_status"]["truncated"] is False
    assert host._a11y_client.requests == [
        {
            "pid": 42,
            "mode": "bfs",
            "visible_rect": {
                "left": 300,
                "top": 0,
                "right": 500,
                "bottom": 100,
            },
            "deadline_ms": 5_000,
        }
    ]


def test_detached_window_read_reconciles_unique_atspi_title() -> None:
    host = _Host(_controls(pid=84))
    host._a11y_client.apps = [
        {
            "pid": 84,
            "name": "VulcansTrace",
            "windows": ["Second"],
        }
    ]

    result = host.read_window_scene(
        {
            "window_id": "202",
            "pid": 42,
            "title": "Second",
            "geometry": {"x": 300, "y": 0, "width": 200, "height": 100},
        }
    )

    assert [row["name"] for row in result["controls"]] == [
        "Second",
        "Second action",
    ]
    assert host._a11y_client.list_apps_count == 1
    assert host._a11y_client.requests[0]["pid"] == 84


def test_detached_window_read_refuses_ambiguous_atspi_title() -> None:
    host = _Host(_controls())
    host._a11y_client.apps = [
        {"pid": 84, "name": "First app", "windows": ["Second"]},
        {"pid": 85, "name": "Second app", "windows": ["Second"]},
    ]

    with pytest.raises(RuntimeError, match="ambiguous AT-SPI provider identity"):
        host.read_window_scene(
            {
                "window_id": "202",
                "pid": 42,
                "title": "Second",
            }
        )


def test_attached_window_read_uses_reconciled_accessibility_pid() -> None:
    host = _Host(_controls(pid=84))
    host._window_id = 202
    host.accessibility_process_pid = lambda: 84

    result = host.read_window_scene(
        {
            "window_id": "202",
            "pid": 42,
            "title": "Second",
            "geometry": {"x": 300, "y": 0, "width": 200, "height": 100},
        }
    )

    assert [row["name"] for row in result["controls"]] == [
        "App", "First", "Second", "First action", "Second action",
    ]
    assert host._a11y_client.requests[0]["pid"] == 84


@pytest.mark.parametrize("path", [[0], [1]])
def test_native_window_read_excludes_same_title_sibling_and_rebases_parent(path):
    controls = []
    for index in range(2):
        controls.extend([
            {
                "name": "Save a File", "role": "dialog",
                "__atspi_root_index": 2, "__atspi_index_path": [index],
            },
            {
                "name": f"Filename {index}", "role": "edit",
                "__atspi_root_index": 2, "__atspi_index_path": [index, 0],
                "__parent_index": index * 2,
            },
        ])
    host = _Host(controls)
    host._window_id = None
    host._atspi_window_title = "Save a File"
    host.accessibility_process_pid = lambda: 99
    result = host.read_window_scene({
        "source": "atspi", "title": "Save a File", "pid": 42,
        "atspi_root": 2, "atspi_path": path,
    })
    assert [row["name"] for row in result["controls"]] == [
        "Save a File", f"Filename {path[0]}",
    ]
    assert result["controls"][1]["__parent_index"] == 0


@pytest.mark.parametrize("root,path", [(None, [0]), (2, None), (2, [8])])
def test_native_window_read_refuses_missing_or_stale_scope(root, path):
    host = _Host(_controls())
    with pytest.raises(RuntimeError):
        host.read_window_scene({
            "source": "atspi", "title": "First", "pid": 42,
            "atspi_root": root, "atspi_path": path,
        })


def test_detached_window_refuses_missing_and_ambiguous_provider_roots() -> None:
    with pytest.raises(RuntimeError, match="absent"):
        _Host(_controls()).read_window_scene({"window_id": 202, "pid": 42, "title": "Missing"})
    duplicated = _controls() + [_node("Second", "window", [2], bbox=[600, 0, 800, 100])]
    with pytest.raises(RuntimeError, match="ambiguous"):
        _Host(duplicated).read_window_scene({"window_id": 202, "pid": 42, "title": "Second"})


def test_detached_window_projects_ancestry_across_interleaved_branches_and_registrations():
    # Another registration reuses [0]; the two panes in First have children
    # at the same depth. Neither adjacency nor depth alone can supply parents.
    controls = _controls() + [
        _node("Other app root", "application", [], registration=1),
        _node("Other frame", "window", [0], registration=1),
        _node("Other action", "button", [0, 0], registration=1),
        _node("Tools", "pane", [0, 1]),
        _node("Sidebar", "pane", [0, 2]),
        _node("Document action", "button", [0, 1, 0]),
        _node("Dialog action", "button", [1, 0, 0]),
        _node("Sidebar action", "button", [0, 2, 0]),
        _node("First", "window", [1, 0, 1]),  # same name, not a top level
    ]
    host = _Host(controls)
    first = host.read_window_scene({"window_id": 201, "pid": 42, "title": "First"})["controls"]
    second = host.read_window_scene({"window_id": 202, "pid": 42, "title": "Second"})["controls"]
    def hierarchy(rows):
        return [(r["name"], r["depth"], rows[r["__parent_index"]]["name"]
                 if "__parent_index" in r else None) for r in rows]

    assert hierarchy(first) == [
        ("First", 0, None), ("First action", 1, "First"), ("Tools", 1, "First"),
        ("Sidebar", 1, "First"), ("Document action", 2, "Tools"), ("Sidebar action", 2, "Sidebar"),
    ]
    assert hierarchy(second) == [
        ("Second", 0, None), ("Second action", 1, "Second"),
        ("Dialog action", 2, "Second action"), ("First", 2, "Second action"),
    ]
    assert controls[1]["__parent_index"] == 0 and controls[1]["depth"] == 1
    assert "__parent_index" not in controls[-2]


@pytest.mark.parametrize("changes", [
    {"__atspi_index_path": None}, {"__atspi_index_path": [True, 0]},
    {"__atspi_root_index": -1}, {"__atspi_pid": 84},
    {"__atspi_index_path": [0, 0], "__parent_index": None},  # duplicate location
    {"__atspi_index_path": [0, 9, 0], "__parent_index": None},  # no such parent
    {"__parent_index": 2},  # another frame
])
def test_detached_window_refuses_unproven_ancestry(changes):
    controls = _controls() + [_node("Uncertain", "edit", [0, 1], __parent_index=1)]
    controls[-1].update(changes)
    with pytest.raises(RuntimeError, match="membership"):
        _Host(controls).read_window_scene({"window_id": 201, "pid": 42, "title": "First"})


def test_read_window_scene_requires_isolated_provider_and_exact_pid() -> None:
    host = _Host(_controls())
    host._a11y_client.alive = False
    with pytest.raises(RuntimeError, match="isolated AT-SPI provider"):
        host.read_window_scene({"pid": 42, "title": "First"})

    host._a11y_client.alive = True
    with pytest.raises(RuntimeError, match="provider PID"):
        host.read_window_scene({"title": "First"})
