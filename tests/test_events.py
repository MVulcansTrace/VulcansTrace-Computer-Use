"""Tests for protocol-v8 semantic event journaling and scene patches."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from src.events import SemanticEventJournal, apply_events_to_scene


def _scene():
    return {
        "version": 1,
        "roots": ["tree:window"],
        "summary": {"nodes": 3, "controls": 3, "actionable": 2},
        "nodes": {
            "tree:window": {
                "id": "tree:window",
                "name": "Demo",
                "role": "window",
                "state": {"visible": True},
                "children": ["tree:first", "tree:second"],
                "parent_id": None,
            },
            "tree:first": {
                "id": "tree:first",
                "automation_id": "First",
                "name": "First",
                "role": "button",
                "actionable": True,
                "state": {"focused": True, "enabled": True},
                "bbox": {"left": 10, "top": 10, "width": 80, "height": 20},
                "children": [],
                "parent_id": "tree:window",
            },
            "tree:second": {
                "id": "tree:second",
                "automation_id": "Second",
                "name": "Second",
                "role": "button",
                "actionable": True,
                "state": {"focused": False, "enabled": True},
                "bbox": {"left": 10, "top": 40, "width": 80, "height": 20},
                "children": [],
                "parent_id": "tree:window",
            },
        },
    }


def _targets():
    return {
        node_id: {
            "id": node_id,
            "state": dict(node["state"]),
            "selector": {"automation_id": node["automation_id"]},
        }
        for node_id, node in _scene()["nodes"].items()
        if node.get("automation_id")
    }


def test_event_journal_assigns_revisions_causality_and_persists(tmp_path):
    path = tmp_path / "events.jsonl"
    journal = SemanticEventJournal(capacity=32, path=path)
    before = journal.begin_action("action:one")
    event = journal.ingest(
        {
            "type": "object:state-changed:focused",
            "target": {"automation_id": "Second"},
            "payload": {"value": True},
        }
    )
    journal.end_action("action:one")

    assert before == 0
    assert event["revision"] == 1
    assert event["action_id"] == "action:one"
    assert journal.read(0)["events"] == [event]
    assert '"revision": 1' in path.read_text(encoding="utf-8")


def test_event_journal_waits_for_quiescent_matching_event():
    journal = SemanticEventJournal()

    def emit():
        time.sleep(0.02)
        journal.ingest({"type": "object:state-changed:focused"})

    thread = threading.Thread(target=emit)
    thread.start()
    result = journal.wait(
        0,
        timeout=0.5,
        quiescence=0.01,
        event_types=["object:state-changed:focused"],
    )
    thread.join()

    assert result["status"] == "ok"
    assert result["count"] == 1


def test_event_journal_reports_overflow_gap_and_requires_resync():
    journal = SemanticEventJournal(capacity=32)
    for index in range(40):
        journal.ingest(
            {"type": "object:state-changed:focused", "payload": {"value": index}}
        )

    result = journal.read(0)

    assert result["gap"] is True
    assert result["status"] == "resync_required"
    assert result["dropped"] == 8


def test_journal_rotates_oversized_segment_and_keeps_revisions(tmp_path):
    path = tmp_path / "events.jsonl"
    # Each event line is ~200 bytes; 1200 rotates exactly once for 10 events.
    journal = SemanticEventJournal(capacity=32, path=path, max_bytes=1200)
    for index in range(10):
        journal.ingest(
            {"type": "object:state-changed:focused", "payload": {"value": index}}
        )

    archives = sorted(tmp_path.glob("events.*.jsonl"))
    assert len(archives) == 1
    assert '"revision": 1' in archives[0].read_text(encoding="utf-8")
    marker = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    assert marker["type"] == "journal-rotation"
    assert marker["rotated_to"] == archives[0].name
    events = journal.read(0)["events"]
    assert [event["revision"] for event in events] == list(range(1, 11))
    health = journal.health()["journal"]
    assert health["rotations"] == 1
    assert health["segment_bytes"] < 1200


def test_journal_rotation_retains_bounded_archives(tmp_path):
    path = tmp_path / "events.jsonl"
    journal = SemanticEventJournal(
        capacity=32, path=path, max_bytes=256, max_archives=1
    )
    for index in range(12):
        journal.ingest(
            {"type": "object:bounds-changed", "payload": {"value": index}}
        )

    archives = sorted(tmp_path.glob("events.*.jsonl"))
    rotations = journal.health()["journal"]["rotations"]
    assert rotations >= 3
    assert len(archives) == 1
    assert archives[0].name.endswith(f".{rotations:04d}.jsonl")


def test_journal_rotation_failure_keeps_appending(tmp_path, monkeypatch):
    path = tmp_path / "events.jsonl"
    journal = SemanticEventJournal(capacity=32, path=path, max_bytes=256)
    journal.ingest({"type": "object:state-changed:focused"})

    def fail_rename(self, target):
        raise OSError("rename blocked")

    monkeypatch.setattr(Path, "rename", fail_rename)
    for index in range(4):
        journal.ingest(
            {"type": "object:state-changed:focused", "payload": {"value": index}}
        )

    assert journal.health()["error"] is not None
    assert '"revision": 5' in path.read_text(encoding="utf-8")


def test_safe_state_event_patch_moves_focus_without_full_resync():
    result = apply_events_to_scene(
        _scene(),
        _targets(),
        [
            {
                "revision": 1,
                "type": "object:state-changed:focused",
                "target": {"automation_id": "Second"},
                "payload": {"value": True},
            }
        ],
    )

    nodes = result["scene"]["nodes"]
    assert result["resync_required"] is False
    assert nodes["tree:first"]["state"]["focused"] is False
    assert nodes["tree:second"]["state"]["focused"] is True
    assert result["state_delta"]["focus"]["changed"] is True


def test_journal_preserves_wake_only_and_marks_scene_stale():
    journal = SemanticEventJournal()
    stored = journal.ingest(
        {
            "type": "object:property-change:accessible-name",
            "source": "uia",
            "target": {"automation_id": "First"},
            "payload": {"value": "Untrusted callback value"},
            "wake_only": True,
        }
    )

    page = journal.read(0)
    assert stored["wake_only"] is True
    assert page["events"][0]["wake_only"] is True
    assert page["resync_required"] is True
    assert page["resync_reasons"] == [
        "wake-only event: object:property-change:accessible-name"
    ]


def test_wake_only_payload_cannot_patch_retained_scene():
    result = apply_events_to_scene(
        _scene(),
        _targets(),
        [
            {
                "revision": 1,
                "type": "object:property-change:accessible-name",
                "target": {"automation_id": "First"},
                "payload": {"value": "Untrusted callback value"},
                "wake_only": True,
            }
        ],
    )

    assert result["resync_required"] is True
    assert result["patches"] == []
    assert result["scene"]["nodes"]["tree:first"]["name"] == "First"
    assert result["reasons"] == [
        "wake-only event: object:property-change:accessible-name"
    ]


def test_structural_and_ambiguous_events_refuse_to_guess():
    scene = _scene()
    scene["nodes"]["tree:duplicate"] = {
        **scene["nodes"]["tree:second"],
        "id": "tree:duplicate",
        "automation_id": "",
        "name": "Second",
    }
    scene["nodes"]["tree:second"]["automation_id"] = ""
    result = apply_events_to_scene(
        scene,
        _targets(),
        [
            {
                "revision": 1,
                "type": "object:state-changed:focused",
                "target": {"name": "Second", "role": "button"},
                "payload": {"value": True},
            },
            {
                "revision": 2,
                "type": "object:children-changed:add",
                "target": {"id": "tree:window"},
                "structural": True,
            },
        ],
    )

    assert result["resync_required"] is True
    assert any("unresolved" in reason for reason in result["reasons"])
    assert any("structural" in reason for reason in result["reasons"])


def test_name_patch_updates_target_label_selector_and_action():
    targets = _targets()
    targets["tree:first"].update(
        {
            "label": "First",
            "selector": {"automation_id": "First", "name": "First"},
            "suggested_action": {"type": "click", "automation_id": "First", "name": "First"},
        }
    )
    result = apply_events_to_scene(
        _scene(),
        targets,
        [
            {
                "revision": 1,
                "type": "object:property-change:accessible-name",
                "target": {"automation_id": "First"},
                "payload": {"value": "First Renamed"},
            }
        ],
    )

    assert result["resync_required"] is False
    assert result["scene"]["nodes"]["tree:first"]["name"] == "First Renamed"
    target = result["targets"]["tree:first"]
    assert target["label"] == "First Renamed"
    assert target["selector"]["name"] == "First Renamed"
    assert target["suggested_action"]["name"] == "First Renamed"


def test_value_patch_updates_node_without_inventing_target_value():
    result = apply_events_to_scene(
        _scene(),
        _targets(),
        [
            {
                "revision": 1,
                "type": "object:property-change:accessible-value",
                "target": {"automation_id": "First"},
                "payload": {"value": "42"},
            }
        ],
    )

    assert result["resync_required"] is False
    assert result["scene"]["nodes"]["tree:first"]["value"] == "42"
    assert "value" not in result["targets"]["tree:first"]


def test_text_patch_updates_node_and_target_text():
    result = apply_events_to_scene(
        _scene(),
        _targets(),
        [
            {
                "revision": 1,
                "type": "object:text-changed",
                "target": {"automation_id": "First"},
                "payload": {"text": "new text"},
            }
        ],
    )

    assert result["resync_required"] is False
    assert result["scene"]["nodes"]["tree:first"]["text"] == "new text"
    assert result["targets"]["tree:first"]["text"] == "new text"


def test_bounds_patch_updates_node_target_selector_and_action_geometry():
    targets = _targets()
    targets["tree:first"]["selector"]["bbox"] = {"left": 10, "top": 10, "width": 80, "height": 20}
    targets["tree:first"]["suggested_action"] = {
        "type": "click",
        "bbox": {"left": 10, "top": 10, "width": 80, "height": 20},
    }
    result = apply_events_to_scene(
        _scene(),
        targets,
        [
            {
                "revision": 1,
                "type": "object:bounds-changed",
                "target": {"automation_id": "First"},
                "payload": {"bbox": {"left": 99, "top": 99, "width": 50, "height": 50}},
            }
        ],
    )

    expected = {"left": 99, "top": 99, "width": 50, "height": 50, "right": 149, "bottom": 149}
    assert result["resync_required"] is False
    assert result["scene"]["nodes"]["tree:first"]["screen_bbox"] == expected
    target = result["targets"]["tree:first"]
    assert target["screen_bbox"] == expected
    assert target["selector"]["bbox"] == expected
    assert target["suggested_action"]["bbox"] == expected


def test_unsupported_events_request_resync_instead_of_guessing():
    result = apply_events_to_scene(
        _scene(),
        _targets(),
        [
            {
                "revision": 1,
                "type": "object:state-changed:armed",
                "target": {"automation_id": "First"},
                "payload": {"value": True},
            },
            {
                "revision": 2,
                "type": "object:property-change:accessible-description",
                "target": {"automation_id": "First"},
                "payload": {"value": "description"},
            },
        ],
    )

    assert result["resync_required"] is True
    assert any("unsupported state event" in reason for reason in result["reasons"])
    assert any("unsupported event" in reason for reason in result["reasons"])


def test_ambiguous_event_target_resolves_via_bbox_tie_break():
    scene = _scene()
    scene["nodes"]["tree:second"]["automation_id"] = "First"
    result = apply_events_to_scene(
        scene,
        _targets(),
        [
            {
                "revision": 1,
                "type": "object:state-changed:focused",
                "target": {
                    "automation_id": "First",
                    "bbox": {"left": 10, "top": 10, "width": 80, "height": 20},
                },
                "payload": {"value": True},
            }
        ],
    )

    assert result["resync_required"] is False
    nodes = result["scene"]["nodes"]
    assert nodes["tree:first"]["state"]["focused"] is True
    assert nodes["tree:second"]["state"]["focused"] is False


def test_journal_wait_preserves_resync_status_on_gap():
    journal = SemanticEventJournal(capacity=32)
    for index in range(40):
        journal.ingest({"type": "object:state-changed:focused", "payload": {"value": index}})

    result = journal.wait(0, timeout=0.01, quiescence=0)

    assert result["status"] == "resync_required"
    assert result["resync_required"] is True


def test_journal_wait_quiescence_ignores_unrelated_events():
    journal = SemanticEventJournal()
    stop = threading.Event()

    def chatter():
        while not stop.is_set():
            journal.ingest(
                {
                    "type": "object:bounds-changed",
                    "payload": {"bbox": {"left": 0, "top": 0, "width": 1, "height": 1}},
                }
            )
            time.sleep(0.005)

    def matcher():
        time.sleep(0.02)
        journal.ingest({"type": "object:state-changed:focused", "payload": {"value": True}})

    chatter_thread = threading.Thread(target=chatter)
    matcher_thread = threading.Thread(target=matcher)
    chatter_thread.start()
    matcher_thread.start()
    started = time.monotonic()
    result = journal.wait(
        0,
        timeout=0.2,
        quiescence=0.05,
        event_types=["object:state-changed:focused"],
    )
    elapsed = time.monotonic() - started
    stop.set()
    chatter_thread.join()
    matcher_thread.join()

    assert result["status"] == "ok"
    assert result["count"] == 1
    assert elapsed < 0.15
