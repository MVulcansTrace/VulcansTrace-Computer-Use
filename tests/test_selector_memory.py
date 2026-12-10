"""Tests for the per-app selector memory (record / verify / decay)."""

from __future__ import annotations

import json

from src import selector_memory

NOW = 1_752_000_000.0


def _node(**overrides):
    node = {
        "kind": "control",
        "sources": ["tree"],
        "automation_id": "",
        "name": "",
        "role": "",
        "text": "",
        "value": None,
        "bbox": {
            "left": 10, "top": 10, "width": 80, "height": 24,
            "right": 90, "bottom": 34,
        },
    }
    node.update(overrides)
    return node


def _store_with_entry(**entry_overrides):
    entry = {
        "automation_id": "AgentQueryInput",
        "name": "Agent query input",
        "role": "edit",
        "text": "",
        "value": None,
        "kind": "control",
        "sources": ["tree"],
        "bbox": {
            "left": 750, "top": 971, "width": 825, "height": 47,
            "right": 1575, "bottom": 1018,
        },
        "last_target": "tree:agent-query-input",
        "successes": 2,
        "failures": 0,
        "first_seen": NOW - 100,
        "last_used": NOW - 100,
        "last_verified": None,
    }
    entry.update(entry_overrides)
    return {"app": "x", "entries": {"auto:agentqueryinput": entry}}


def test_semantic_key_prefers_automation_id():
    node = _node(
        automation_id="AgentQueryInput", name="Agent query input", role="edit"
    )
    assert selector_memory.semantic_key(node) == "auto:agentqueryinput"


def test_semantic_key_falls_back_to_role_and_name():
    node = _node(name="Agent Tools", role="Toggle Button")
    assert selector_memory.semantic_key(node) == "toggle_button:agent_tools"


def test_semantic_key_uses_text_for_ocr_nodes():
    node = _node(kind="text", sources=["ocr"], role="text", text="Firewall")
    assert selector_memory.semantic_key(node) == "text:firewall"


def test_semantic_key_none_for_empty_node():
    assert selector_memory.semantic_key(_node()) is None


def test_app_key_slugs_window_title():
    assert selector_memory.app_key("VulcansTrace") == "vulcanstrace"
    assert selector_memory.app_key("Log Diff — Audit") == "log-diff-audit"


def test_record_outcome_upserts_success_failure_and_identity():
    store = {"app": "x", "entries": {}}
    node = _node(automation_id="SendButton", name="Send", role="button")
    key = selector_memory.record_outcome(store, node, "tree:send", True, "App", NOW)

    assert key == "auto:sendbutton"
    entry = store["entries"][key]
    assert entry["successes"] == 1
    assert entry["failures"] == 0
    assert entry["last_target"] == "tree:send"
    assert entry["automation_id"] == "SendButton"
    assert entry["window_title"] == "App"
    assert entry["first_seen"] == NOW
    assert entry["last_used"] == NOW

    selector_memory.record_outcome(store, node, "tree:send", False, "App", NOW + 1)
    assert entry["successes"] == 1
    assert entry["failures"] == 1
    assert entry["last_used"] == NOW + 1


def test_record_outcome_skips_unmemorable_node():
    store = {"app": "x", "entries": {}}
    assert selector_memory.record_outcome(store, _node(), "tree:x", True, "", NOW) is None
    assert store["entries"] == {}


def test_verify_confirmed_when_id_unchanged():
    store = _store_with_entry()
    entry = store["entries"]["auto:agentqueryinput"]
    node = _node(
        automation_id="AgentQueryInput",
        name="Agent query input",
        role="edit",
        bbox=entry["bbox"],
    )
    scene = {"nodes": {"tree:agent-query-input": node}}

    results = selector_memory.verify_entries(store, scene, NOW)

    assert results[0]["status"] == "confirmed"
    assert results[0]["target"] == "tree:agent-query-input"
    assert entry["last_verified"] == NOW


def test_verify_repaired_when_node_moved_to_new_id():
    store = _store_with_entry()
    entry = store["entries"]["auto:agentqueryinput"]
    node = _node(automation_id="AgentQueryInput", name="Agent query input", role="edit")
    scene = {"nodes": {"tree:agent-query-input:2": node}}

    results = selector_memory.verify_entries(store, scene, NOW)

    assert results[0]["status"] == "repaired"
    assert results[0]["target"] == "tree:agent-query-input:2"
    assert entry["last_target"] == "tree:agent-query-input:2"


def test_verify_repaired_by_identity_without_automation_id():
    store = _store_with_entry(automation_id="", last_target="ocr:firewall")
    entry = store["entries"]["auto:agentqueryinput"]
    node = _node(
        name="Agent query input",
        role="edit",
        bbox=entry["bbox"],
    )
    scene = {"nodes": {"tree:renamed": node}}

    results = selector_memory.verify_entries(store, scene, NOW)

    assert results[0]["status"] == "repaired"
    assert results[0]["target"] == "tree:renamed"


def test_verify_rejected_counts_failure():
    store = _store_with_entry()
    entry = store["entries"]["auto:agentqueryinput"]
    scene = {"nodes": {"tree:other": _node(name="Unrelated", role="button")}}

    results = selector_memory.verify_entries(store, scene, NOW)

    assert results[0]["status"] == "rejected"
    assert "target" not in results[0]
    assert entry["failures"] == 1
    assert results[0]["failures"] == 1


def test_verify_unchecked_without_scene_counts_no_failure():
    store = _store_with_entry()
    entry = store["entries"]["auto:agentqueryinput"]

    results = selector_memory.verify_entries(store, None, NOW)

    assert results[0]["status"] == "unchecked"
    assert entry["failures"] == 0
    assert entry["last_verified"] is None


def test_decay_drops_failed_and_stale_entries(tmp_path):
    store = {
        "app": "x",
        "entries": {
            "failed": {"failures": 3, "last_used": NOW},
            "stale": {"failures": 0, "last_used": NOW - 31 * 24 * 3600},
            "fresh": {"failures": 1, "last_used": NOW},
        },
    }
    selector_memory.save_store(tmp_path, "x", store)

    loaded = selector_memory.load_store(tmp_path, "x", now=NOW)

    assert set(loaded["entries"]) == {"fresh"}


def test_store_round_trip_on_disk(tmp_path):
    store = {
        "app": "vulcanstrace",
        "entries": {"auto:x": {"successes": 1, "failures": 0, "last_used": NOW}},
    }
    path = selector_memory.save_store(tmp_path, "vulcanstrace", store)

    assert path == tmp_path / "vulcanstrace.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["entries"]["auto:x"]["successes"] == 1

    loaded = selector_memory.load_store(tmp_path, "vulcanstrace", now=NOW)
    assert loaded["entries"]["auto:x"]["successes"] == 1


def test_load_store_missing_file_returns_empty(tmp_path):
    loaded = selector_memory.load_store(tmp_path, "nope", now=NOW)
    assert loaded == {"app": "nope", "entries": {}}


def test_the_default_store_is_in_the_users_state_directory(tmp_path, monkeypatch):
    """Never under the working directory, which may be `/` or read-only."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert selector_memory.default_store_dir() == tmp_path / "state" / "vtcu" / "selectors"

    fallback = tmp_path / "home" / ".local" / "state" / "vtcu" / "selectors"
    monkeypatch.setenv("XDG_STATE_HOME", "relative/state")  # ignored: not absolute
    assert selector_memory.default_store_dir() == fallback
    monkeypatch.delenv("XDG_STATE_HOME")
    assert selector_memory.default_store_dir() == fallback
