"""Tests for QueryMixin (6 scene-graph queries) and latest_state.

These tests construct a synthetic in-memory scene and exercise the read-only
query surface. No capture, no OCR, no disk write happens inside any method
under test — each test sets ``session.scene`` directly.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, cast

import pytest

import src.session_observe as session_observe
from src.session import DesktopSession
from src.script.schema import ScriptError
from src.session_observe import SessionObserveMixin
from src.session_query import QueryMixin, _QUERY_RESULT_CAP


class _NullBackend:
    """Backend stub that satisfies DesktopSession without I/O."""


def test_query_mixin_has_one_module_owner() -> None:
    assert QueryMixin.__module__ == "src.session_query"
    assert SessionObserveMixin.__bases__ == (QueryMixin,)
    assert not hasattr(session_observe, "QueryMixin")


# ---------------------------------------------------------------------------
# Scene fixtures
# ---------------------------------------------------------------------------

def _make_scene() -> Dict[str, Any]:
    """Synthetic scene: window root → toolbar(3 buttons) + sidebar(2 list items)
    + content(2 list items, 1 edit, 1 occluded) → node ids are stable."""
    nodes: Dict[str, Dict[str, Any]] = {
        "win:root": {
            "id": "win:root",
            "kind": "window",
            "role": "window",
            "name": "VulcansTrace",
            "automation_id": "MainWindow",
            "children": [
                "tool:bar",
                "tree:sidebar",
                "tree:content",
            ],
            "actionable": False,
            "confidence": 1.0,
        },
        "tool:bar": {
            "id": "tool:bar",
            "kind": "toolbar",
            "role": "tool bar",
            "name": "Top toolbar",
            "children": ["tree:findings", "tree:open", "tree:export"],
            "parent_id": "win:root",
            "actionable": False,
            "confidence": 1.0,
        },
        "tree:findings": {
            "id": "tree:findings",
            "kind": "button",
            "role": "button",
            "name": "Run full audit",
            "label_text": "Full audit",
            "automation_id": "AuditButton",
            "bbox": {"x": 100, "y": 50, "width": 120, "height": 32},
            "parent_id": "tool:bar",
            "children": [],
            "actionable": True,
            "confidence": 0.95,
        },
        "tree:open": {
            "id": "tree:open",
            "kind": "button",
            "role": "button",
            "name": "Open file",
            "automation_id": "OpenButton",
            "parent_id": "tool:bar",
            "children": [],
            "actionable": True,
            "confidence": 0.92,
        },
        "tree:export": {
            "id": "tree:export",
            "kind": "button",
            "role": "button",
            "name": "Export",
            "automation_id": "ExportButton",
            "parent_id": "tool:bar",
            "children": [],
            "actionable": True,
            "confidence": 0.90,
        },
        "tree:sidebar": {
            "id": "tree:sidebar",
            "kind": "navigation",
            "role": "navigation",
            "name": "Primary nav",
            "children": ["nav:findings", "nav:investigations"],
            "parent_id": "win:root",
            "actionable": False,
            "confidence": 1.0,
        },
        "nav:findings": {
            "id": "nav:findings",
            "kind": "list item",
            "role": "list item",
            "name": "Findings",
            "parent_id": "tree:sidebar",
            "children": [],
            "actionable": True,
            "confidence": 1.0,
        },
        "nav:investigations": {
            "id": "nav:investigations",
            "kind": "list item",
            "role": "list item",
            "name": "Investigations",
            "parent_id": "tree:sidebar",
            "children": [],
            "actionable": True,
            "confidence": 1.0,
        },
        "tree:content": {
            "id": "tree:content",
            "kind": "panel",
            "role": "panel",
            "name": "Content",
            "children": ["item:1", "item:2", "edit:filter"],
            "parent_id": "win:root",
            "actionable": False,
            "confidence": 1.0,
        },
        "item:1": {
            "id": "item:1",
            "kind": "list item",
            "role": "list item",
            "name": "SUDO-005",
            "parent_id": "tree:content",
            "children": [],
            "actionable": True,
            "confidence": 1.0,
        },
        "item:2": {
            "id": "item:2",
            "kind": "list item",
            "role": "list item",
            "name": "SUDO-006",
            "parent_id": "tree:content",
            "children": [],
            "actionable": True,
            "confidence": 1.0,
        },
        "edit:filter": {
            "id": "edit:filter",
            "kind": "edit",
            "role": "edit",
            "name": "Filter",
            "automation_id": "FilterBox",
            "parent_id": "tree:content",
            "children": [],
            "actionable": True,
            "confidence": 1.0,
        },
    }
    return {"nodes": nodes, "version": 1}


def _session_with_scene(tmp_path: Path, scene: Dict[str, Any]) -> DesktopSession:
    """Build a session with a synthetic scene and journal wired but empty."""
    session = DesktopSession(
        _NullBackend(),
        tmp_path / "session",
        settle=0,
        annotate=False,
    )
    session.scene = scene
    return session


def _bare_session(tmp_path: Path) -> DesktopSession:
    """Build a session with no scene and no journal."""
    return DesktopSession(
        _NullBackend(),
        tmp_path / "session",
        settle=0,
        annotate=False,
    )


def _mark_current_observation(
    session: DesktopSession, *, revision: int = 0
) -> Path:
    """Mark a synthetic full observation as belonging to this process."""
    observation = session.output / "0000_observe"
    session.latest_observation = observation
    session._latest_state_marker = {  # type: ignore[attr-defined]
        "output": str(observation.resolve()),
        "revision": revision,
    }
    session._scene_revision = revision  # type: ignore[attr-defined]
    session.event_journal._revision = revision  # type: ignore[attr-defined]
    session.event_journal._snapshot_revision = revision  # type: ignore[attr-defined]
    return observation


# ---------------------------------------------------------------------------
# get_node
# ---------------------------------------------------------------------------

def test_get_node_returns_compact_record(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.get_node("tree:findings")
    assert result["status"] == "ok"
    assert result["node_id"] == "tree:findings"
    node = result["node"]
    assert node["id"] == "tree:findings"
    assert node["role"] == "button"
    assert node["kind"] == "button"
    assert node["name"] == "Run full audit"
    assert node["label"] == "Run full audit"
    assert node["automation_id"] == "AuditButton"
    assert node["parent_id"] == "tool:bar"
    assert node["children_count"] == 0
    assert node["actionable"] is True


def test_get_node_unknown_id_returns_not_found(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.get_node("tree:nonexistent")
    assert result["status"] == "not_found"
    assert result["node"] is None


def test_get_node_empty_string_raises(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    with pytest.raises(ScriptError):
        session.get_node("")


def test_get_node_with_no_scene(tmp_path):
    session = _bare_session(tmp_path)
    session.scene = None
    result = session.get_node("tree:findings")
    assert result["status"] == "no_scene"


@pytest.mark.parametrize(
    ("method", "args"),
    [
        ("get_node", ("tree:findings",)),
        ("by_role", ("button",)),
        ("by_label", ("audit",)),
        ("children_of", ("tool:bar",)),
        ("ancestor_path", ("tree:findings",)),
    ],
)
def test_scene_queries_reject_a_known_stale_snapshot(tmp_path, method, args):
    session = _session_with_scene(tmp_path, _make_scene())
    session.event_journal.ingest(
        {
            "type": "object:property-change:accessible-name",
            "target": {"name": "Changed", "role": "button"},
        }
    )

    result = getattr(session, method)(*args)

    assert result["status"] == "stale_scene"
    assert result["scene_stale"] is True
    assert result["scene_revision"] == 0
    assert result["current_revision"] == 1
    assert result["next"] == {"command": "observe", "verbosity": "compact"}


# ---------------------------------------------------------------------------
# by_role
# ---------------------------------------------------------------------------

def test_by_role_returns_button_matches(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.by_role("button")
    assert result["status"] == "ok"
    assert result["role"] == "button"
    names = sorted(m["name"] for m in result["matches"])
    assert names == ["Export", "Open file", "Run full audit"]
    assert result["count"] == 3
    assert result["truncated"] is False


def test_by_role_is_case_insensitive(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.by_role("BUTTON")
    assert result["count"] == 3


def test_by_role_returns_empty_for_unknown_role(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.by_role("split pane")
    assert result["status"] == "ok"
    assert result["matches"] == []
    assert result["count"] == 0


def test_by_role_with_no_scene(tmp_path):
    session = _bare_session(tmp_path)
    session.scene = None
    result = session.by_role("button")
    assert result["status"] == "no_scene"
    assert result["matches"] == []


def test_by_role_empty_string_raises(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    with pytest.raises(ScriptError):
        session.by_role("")


# ---------------------------------------------------------------------------
# by_label
# ---------------------------------------------------------------------------

def test_by_label_substring_matches_automation_id(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.by_label("audit")
    assert result["status"] == "ok"
    ids = {m["id"] for m in result["matches"]}
    assert "tree:findings" in ids  # "Full audit" + automation_id "AuditButton"


def test_by_label_substring_matches_name(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.by_label("SUDO")
    assert result["count"] == 2
    assert {m["id"] for m in result["matches"]} == {"item:1", "item:2"}


def test_by_label_empty_string_raises(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    with pytest.raises(ScriptError):
        session.by_label("   ")


def test_by_label_with_no_scene(tmp_path):
    session = _bare_session(tmp_path)
    session.scene = None
    result = session.by_label("audit")
    assert result["status"] == "no_scene"


# ---------------------------------------------------------------------------
# children_of
# ---------------------------------------------------------------------------

def test_children_of_returns_direct_children(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.children_of("tool:bar")
    assert result["status"] == "ok"
    names = sorted(m["name"] for m in result["matches"])
    assert names == ["Export", "Open file", "Run full audit"]
    assert result["total_count"] == 3
    assert result["truncated"] is False


def test_children_of_leaf_node_returns_empty(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.children_of("tree:findings")
    assert result["status"] == "ok"
    assert result["count"] == 0
    assert result["matches"] == []


def test_children_of_unknown_id_returns_not_found(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.children_of("nope:missing")
    assert result["status"] == "not_found"


def test_children_of_with_no_scene(tmp_path):
    session = _bare_session(tmp_path)
    session.scene = None
    result = session.children_of("tool:bar")
    assert result["status"] == "no_scene"


# ---------------------------------------------------------------------------
# ancestor_path
# ---------------------------------------------------------------------------

def test_ancestor_path_returns_chain_root_first(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.ancestor_path("tree:findings")
    assert result["status"] == "ok"
    ids = [p["id"] for p in result["path"]]
    assert ids == ["win:root", "tool:bar"]


def test_ancestor_path_root_node_returns_empty(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.ancestor_path("win:root")
    assert result["status"] == "ok"
    assert result["path"] == []
    assert result["count"] == 0


def test_ancestor_path_respects_max_depth(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.ancestor_path("tree:findings", max_depth=1)
    assert result["status"] == "ok"
    assert result["max_depth"] == 1
    ids = [p["id"] for p in result["path"]]
    # With max_depth=1, the chain is at most 1 step back: [tool:bar]
    assert ids == ["tool:bar"]


def test_ancestor_path_unknown_id_returns_not_found(tmp_path):
    """An id the scene does not hold is not a root: one DeepSeek run passed a
    find handle as node_id and was told ok with an empty chain."""
    session = _session_with_scene(tmp_path, _make_scene())
    result = session.ancestor_path("target:6c1f0e2a9b7d4e1f8a3c5b2d9e0f1a4c:1")
    assert result["status"] == "not_found"
    assert result["path"] == []


def test_ancestor_path_with_no_scene(tmp_path):
    session = _bare_session(tmp_path)
    session.scene = None
    result = session.ancestor_path("tree:findings")
    assert result["status"] == "no_scene"
    assert result["path"] == []


# ---------------------------------------------------------------------------
# changed_since
# ---------------------------------------------------------------------------

def _ingest_event(
    journal, *, revision: int, etype: str, target: Dict[str, Any]
) -> None:
    journal._revision = max(journal._revision, revision)  # type: ignore[attr-defined]
    journal._events.append(  # type: ignore[attr-defined]
        {
            "revision": revision,
            "type": etype,
            "target": target,
            "structural": False,
            "timestamp": 0.0,
        }
    )


def test_changed_since_buckets_events(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    added_target = {"name": "NewButton", "role": "button", "bbox": {"x": 1}}
    removed_target = {"name": "OldButton", "role": "button", "bbox": {"x": 2}}
    changed_target = {"name": "Filter", "role": "edit", "bbox": {"x": 3}}
    _ingest_event(
        session.event_journal,
        revision=1,
        etype="object:children-changed:add",
        target=added_target,
    )
    _ingest_event(
        session.event_journal,
        revision=2,
        etype="object:children-changed:remove",
        target=removed_target,
    )
    _ingest_event(
        session.event_journal,
        revision=3,
        etype="object:property-change:text",
        target=changed_target,
    )
    result = session.changed_since(0)
    assert result["status"] == "ok"
    # Targets are dicts, NOT strings — the user-requested shape.
    assert all(isinstance(t, dict) for t in result["added"])
    assert all(isinstance(t, dict) for t in result["removed"])
    assert all(isinstance(t, dict) for t in result["changed"])
    assert any(t["name"] == "NewButton" for t in result["added"])
    assert any(t["name"] == "OldButton" for t in result["removed"])
    assert any(t["name"] == "Filter" for t in result["changed"])
    assert result["event_count"] == 3
    assert result["current_revision"] == 3


def test_changed_since_includes_every_registered_change_family(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    event_types = [
        "object:text-changed:insert",
        "object:selection-changed",
        "object:state-changed:focused",
        "object:property-change:accessible-name",
        "object:bounds-changed",
        "window:activate",
    ]
    for revision, event_type in enumerate(event_types, start=1):
        _ingest_event(
            session.event_journal,
            revision=revision,
            etype=event_type,
            target={"name": event_type, "role": "edit"},
        )

    result = session.changed_since(0)

    assert result["status"] == "ok"
    assert [target["name"] for target in result["changed"]] == event_types


def test_changed_since_maps_window_lifecycle_to_added_and_removed(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    _ingest_event(
        session.event_journal,
        revision=1,
        etype="window:create",
        target={"name": "New dialog", "role": "window"},
    )
    _ingest_event(
        session.event_journal,
        revision=2,
        etype="window:destroy",
        target={"name": "Old dialog", "role": "window"},
    )

    result = session.changed_since(0)

    assert [target["name"] for target in result["added"]] == ["New dialog"]
    assert [target["name"] for target in result["removed"]] == ["Old dialog"]


def test_changed_since_filters_out_pre_revision_events(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    _ingest_event(
        session.event_journal,
        revision=1,
        etype="object:children-changed:add",
        target={"name": "old", "role": "button", "bbox": {}},
    )
    _ingest_event(
        session.event_journal,
        revision=5,
        etype="object:children-changed:add",
        target={"name": "new", "role": "button", "bbox": {}},
    )
    result = session.changed_since(2)
    assert result["status"] == "ok"
    names = [t["name"] for t in result["added"]]
    assert names == ["new"]


def test_changed_since_no_journal_returns_no_journal(tmp_path):
    session = _bare_session(tmp_path)
    session.scene = _make_scene()
    cast(Any, session).event_journal = None
    result = session.changed_since(0)
    assert result["status"] == "no_journal"
    assert result["added"] == []
    assert result["removed"] == []
    assert result["changed"] == []


def test_changed_since_negative_revision_raises(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    with pytest.raises(ScriptError):
        session.changed_since(-1)


def test_changed_since_future_revision_raises(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    with pytest.raises(ScriptError, match="exceeds current revision"):
        session.changed_since(1)


def test_changed_since_resync_propagates(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    session.event_journal.require_resync("manual test resync")
    result = session.changed_since(0)
    assert result["status"] == "resync_required"
    assert "manual test resync" in result["reasons"]


# ---------------------------------------------------------------------------
# _QUERY_RESULT_CAP enforcement
# ---------------------------------------------------------------------------

def test_by_role_caps_at_query_result_cap(tmp_path):
    # Build a dense scene with _QUERY_RESULT_CAP + 10 buttons to trigger truncation.
    nodes: Dict[str, Dict[str, Any]] = {}
    for i in range(_QUERY_RESULT_CAP + 10):
        nodes[f"btn:{i}"] = {
            "id": f"btn:{i}",
            "kind": "button",
            "role": "button",
            "name": f"Button {i}",
            "children": [],
            "actionable": True,
        }
    scene = {"nodes": nodes, "version": 1}
    session = _session_with_scene(tmp_path, scene)
    result = session.by_role("button")
    assert result["count"] == _QUERY_RESULT_CAP
    assert result["truncated"] is True
    assert len(result["matches"]) == _QUERY_RESULT_CAP


def test_by_role_exactly_cap_is_not_truncated(tmp_path):
    # A scene with *exactly* CAP matches must report truncated=False.
    nodes: Dict[str, Dict[str, Any]] = {}
    for i in range(_QUERY_RESULT_CAP):
        nodes[f"btn:{i}"] = {
            "id": f"btn:{i}",
            "kind": "button",
            "role": "button",
            "name": f"Button {i}",
            "children": [],
            "actionable": True,
        }
    scene = {"nodes": nodes, "version": 1}
    session = _session_with_scene(tmp_path, scene)
    result = session.by_role("button")
    assert result["count"] == _QUERY_RESULT_CAP
    assert result["truncated"] is False
    assert len(result["matches"]) == _QUERY_RESULT_CAP


def test_by_label_exactly_cap_is_not_truncated(tmp_path):
    # Same boundary for by_label: exactly CAP matches → not truncated.
    nodes: Dict[str, Dict[str, Any]] = {}
    for i in range(_QUERY_RESULT_CAP):
        nodes[f"btn:{i}"] = {
            "id": f"btn:{i}",
            "kind": "button",
            "role": "button",
            "name": f"Searchable {i}",
            "children": [],
            "actionable": True,
        }
    scene = {"nodes": nodes, "version": 1}
    session = _session_with_scene(tmp_path, scene)
    result = session.by_label("Searchable")
    assert result["count"] == _QUERY_RESULT_CAP
    assert result["truncated"] is False


def test_changed_since_reports_per_bucket_truncation(tmp_path):
    # More than CAP added events → added_truncated=True, others False.
    session = _session_with_scene(tmp_path, _make_scene())
    for i in range(_QUERY_RESULT_CAP + 5):
        _ingest_event(
            session.event_journal,
            revision=i + 1,
            etype="object:children-changed:add",
            target={"name": f"Btn{i}", "role": "button"},
        )
    result = session.changed_since(0)
    assert result["status"] == "ok"
    assert len(result["added"]) == _QUERY_RESULT_CAP
    assert result["added_truncated"] is True
    assert result["removed_truncated"] is False
    assert result["changed_truncated"] is False


def test_changed_since_scans_the_complete_retained_interval(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    for i in range(500):
        _ingest_event(
            session.event_journal,
            revision=i + 1,
            etype="object:focus",
            target={},
        )
    for i in range(10):
        _ingest_event(
            session.event_journal,
            revision=501 + i,
            etype="object:text-changed:insert",
            target={"name": f"Changed {i}", "role": "edit"},
        )

    result = session.changed_since(0)

    assert result["status"] == "ok"
    assert result["event_count"] == 510
    assert result["current_revision"] == 510
    assert result["has_more"] is False
    assert [target["name"] for target in result["changed"]] == [
        f"Changed {i}" for i in range(10)
    ]


def test_children_of_caps_dense_direct_children(tmp_path):
    child_ids = [f"child:{i}" for i in range(_QUERY_RESULT_CAP + 5)]
    nodes: Dict[str, Dict[str, Any]] = {
        "parent": {
            "id": "parent",
            "role": "panel",
            "name": "Dense parent",
            "children": child_ids,
        }
    }
    for child_id in child_ids:
        nodes[child_id] = {
            "id": child_id,
            "role": "list item",
            "name": child_id,
            "parent_id": "parent",
            "children": [],
        }
    session = _session_with_scene(tmp_path, {"nodes": nodes, "version": 1})

    result = session.children_of("parent")

    assert result["count"] == _QUERY_RESULT_CAP
    assert result["total_count"] == _QUERY_RESULT_CAP + 5
    assert result["truncated"] is True
    assert len(result["matches"]) == _QUERY_RESULT_CAP


def test_ancestor_path_max_depth_zero_means_unlimited(tmp_path):
    # max_depth=0 must reach the session layer as 0 (unlimited), not be
    # rewritten to the default 4 by a falsy-coercion bug in dispatch.
    session = _session_with_scene(tmp_path, _make_scene())
    # Build a 6-deep chain so default-depth-4 would truncate it.
    assert session.scene is not None  # set by _session_with_scene
    nodes = session.scene["nodes"]
    nodes["n0"] = {"id": "n0", "role": "window", "children": ["n1"]}
    for i in range(1, 6):
        nodes[f"n{i}"] = {
            "id": f"n{i}",
            "role": "button",
            "parent_id": f"n{i - 1}",
            "children": [f"n{i + 1}"] if i < 5 else [],
        }
    # Via the session protocol (exercises the dispatch fix).
    result = session.process(
        {"command": "ancestor_path", "node_id": "n5", "max_depth": 0}
    )
    assert result["status"] == "ok"
    assert result["max_depth"] == 0
    # 5 ancestors (n4..n0); default depth 4 would have returned only 4.
    assert result["count"] == 5


# ---------------------------------------------------------------------------
# latest_state
# ---------------------------------------------------------------------------

def test_latest_state_cold_start_returns_not_found(tmp_path):
    session = _bare_session(tmp_path)
    result = session.latest_state()
    assert result["status"] == "not_found"
    assert result["path"].endswith("latest.json")
    # The session's output directory was auto-created.
    assert session.output.is_dir()


def test_latest_state_returns_parsed_summary(tmp_path):
    payload = {
        "revision": 7,
        "verbosity": "full",
        "scene_summary": {"nodes": 12, "windows": 1},
        "candidate_count": 4,
    }
    session = _bare_session(tmp_path)
    observation = _mark_current_observation(session, revision=7)
    payload["output"] = str(observation)
    (session.output / "latest.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    result = session.latest_state()
    assert result["status"] == "ok"
    assert result["revision"] == 7
    assert result["data"]["scene_summary"]["nodes"] == 12
    assert result["data"]["verbosity"] == "full"
    assert result["snapshot_current"] is True
    assert result["scene_stale"] is False


def test_latest_state_handles_parse_error(tmp_path):
    session = _bare_session(tmp_path)
    _mark_current_observation(session)
    (session.output / "latest.json").write_text("{ not valid json", encoding="utf-8")
    result = session.latest_state()
    assert result["status"] == "parse_error"
    assert "JSONDecodeError" in result["error"] or "json" in result["error"].lower()


def test_latest_state_handles_non_dict_root(tmp_path):
    session = _bare_session(tmp_path)
    _mark_current_observation(session)
    (session.output / "latest.json").write_text("[1, 2, 3]", encoding="utf-8")
    result = session.latest_state()
    assert result["status"] == "parse_error"
    assert "expected object" in result["error"]


def test_latest_state_ignores_a_file_from_a_prior_process(tmp_path):
    session = _bare_session(tmp_path)
    (session.output / "latest.json").write_text(
        json.dumps(
            {
                "status": "ok",
                "revision": 99,
                "window": {"title": "Previous process"},
                "output": str(session.output / "0099_observe"),
            }
        ),
        encoding="utf-8",
    )

    result = session.latest_state()

    assert result["status"] == "not_found"
    assert result["ignored_prior_session_file"] is True
    assert session.scene is None


def test_latest_state_rejects_a_mismatched_current_session_file(tmp_path):
    session = _bare_session(tmp_path)
    _mark_current_observation(session, revision=7)
    (session.output / "latest.json").write_text(
        json.dumps(
            {
                "status": "ok",
                "revision": 7,
                "output": str(session.output / "different_observation"),
            }
        ),
        encoding="utf-8",
    )

    result = session.latest_state()

    assert result["status"] == "stale_state"
    assert "does not identify" in result["error"]


def test_latest_state_reports_when_full_snapshot_is_no_longer_current(tmp_path):
    session = _session_with_scene(tmp_path, _make_scene())
    observation = _mark_current_observation(session, revision=7)
    payload = {
        "status": "ok",
        "revision": 7,
        "output": str(observation),
    }
    (session.output / "latest.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    session.event_journal.ingest(
        {
            "type": "object:property-change:accessible-name",
            "target": {"name": "Changed", "role": "button"},
        }
    )

    result = session.latest_state()

    assert result["status"] == "ok"
    assert result["snapshot_current"] is False
    assert result["scene_stale"] is True
    assert result["scene_revision"] == 7
    assert result["current_revision"] == 8


# ---------------------------------------------------------------------------
# dispatcher wiring
# ---------------------------------------------------------------------------

def test_process_dispatches_new_commands(tmp_path):
    """Every new command name must route through session.process() to its
    method without a separate registration step."""
    session = _session_with_scene(tmp_path, _make_scene())
    session.event_journal._revision = 0  # type: ignore[attr-defined]

    # get_node
    assert session.process({"command": "get_node", "node_id": "tree:findings"})["status"] == "ok"
    # by_role
    assert session.process({"command": "by_role", "role": "button"})["count"] == 3
    # by_label
    assert session.process({"command": "by_label", "prefix": "SUDO"})["count"] == 2
    # children_of
    assert session.process({"command": "children_of", "node_id": "tool:bar"})["count"] == 3
    # ancestor_path
    assert session.process({"command": "ancestor_path", "node_id": "tree:findings"})["count"] == 2
    # changed_since
    result = session.process({"command": "changed_since", "since_revision": 0})
    assert result["status"] == "ok"
    # latest_state
    session2 = _bare_session(tmp_path)
    assert session2.process({"command": "latest_state"})["status"] == "not_found"
