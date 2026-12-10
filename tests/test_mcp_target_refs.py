"""Authority immutability, bounded publication, and diagnostic durability."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from src.mcp_target_refs import (
    McpTargetReferences,
    TargetReferenceError,
    read_misplaced_handle,
    read_query_beside_type,
)
from src.sdk.navigation_contract import canonical_json_bytes, validate_semantic_handle
from src.sdk.navigation_target import mint_semantic_handle, provider_snapshot_identity


def _make_handle(name: str = "Run", *, platform: str = "wslg") -> dict[str, Any]:
    node: dict[str, Any] = {
        "id": "tree:run",
        "name": name,
        "role": "button",
        "automation_id": "run",
        "sources": ["tree"],
        "state": {"visible": True, "offscreen": False},
        "actionable": True,
    }
    scene = {"nodes": {node["id"]: node}}
    identity = "101" if platform == "wslg" else "202"
    identity_key = "window_id" if platform == "wslg" else "hwnd"
    return mint_semantic_handle(
        authority={
            "platform": platform,
            "router_source": "router:sha256:" + "1" * 64,
            "child_protocol": 11,
            "serving_runtime_sha256": "2" * 64,
            "session_generation": f"{platform}-1",
            "watcher_generation": 4,
            "window": {"identity": identity, "generation": 3},
            "attachment": {"platform": platform, "identity": {identity_key: identity}},
            "scene_revision": 7,
            "provider_snapshot": provider_snapshot_identity(scene, node["id"], node),
        },
        query={"name": name, "role": "button"},
        scene=scene,
        node_id=node["id"],
        node=node,
        ancestor_labels=["Agent"],
        freshness="fresh",
    )


def _issue(store, handle):
    return store.project_result({"handle": handle})["handle"]


def _resolve(store, reference):
    return store.expand_request("find", {"handle": reference})["handle"]


def test_caller_edits_cannot_change_registered_authority():
    store = McpTargetReferences()
    handle = _make_handle()
    expected = copy.deepcopy(handle)
    reference = _issue(store, handle)
    handle["observed"]["name"] = "Different target"
    handle["query"]["name"] = "Different target"
    resolved = _resolve(store, reference)
    assert validate_semantic_handle(resolved) == expected
    resolved["authority"]["window"]["generation"] += 1
    assert validate_semantic_handle(_resolve(store, reference)) == expected
    assert _issue(store, expected) == reference


def test_eviction_reissuance_and_close_never_revive_old_reference():
    store = McpTargetReferences(max_entries=1)
    original = _make_handle()
    old = _issue(store, original)
    _issue(store, _make_handle("Other"))
    replacement = _issue(store, original)
    assert replacement != old
    with pytest.raises(TargetReferenceError) as refused:
        _resolve(store, old)
    assert refused.value.code == "target_reference_expired"
    assert _resolve(store, replacement) == original
    store.close()
    with pytest.raises(TargetReferenceError) as closed:
        _resolve(store, replacement)
    assert closed.value.code == "target_reference_expired"


@pytest.mark.parametrize("limit", ["entries", "bytes"])
def test_oversized_batch_refuses_without_evicting_existing_authority(limit):
    handle = _make_handle()
    options = {"max_entries": 1} if limit == "entries" else {"max_bytes": len(canonical_json_bytes(handle))}
    store = McpTargetReferences(**options)
    reference = _issue(store, handle)
    with pytest.raises(TargetReferenceError) as refused:
        store.project_result({"matches": [{"handle": handle}, {"handle": _make_handle("Other")}]})
    assert refused.value.code == "target_reference_capacity_exceeded"
    assert _resolve(store, reference) == handle
    assert _issue(store, handle) == reference


def test_one_batch_pins_old_continuations_and_new_authority():
    store = McpTargetReferences(max_entries=2)
    first, second, third = (_make_handle(name) for name in ("A", "B", "C"))
    pinned = _issue(store, first)
    evictable = _issue(store, second)
    payload = {"next": {"command": "find", "handle": pinned}, "matches": [{"handle": third}]}
    untouched = copy.deepcopy(payload)
    projected = store.project_result(payload)
    assert _resolve(store, projected["next"]["handle"]) == first
    assert _resolve(store, projected["matches"][0]["handle"]) == third
    assert payload == untouched
    with pytest.raises(TargetReferenceError) as refused:
        _resolve(store, evictable)
    assert refused.value.code == "target_reference_expired"


def test_journal_reopens_full_authority_but_not_session_references(tmp_path):
    first = McpTargetReferences(journal_directory=tmp_path)
    handle = _make_handle()
    reference = _issue(first, handle)
    first.close()
    rows = [json.loads(line) for line in first.journal_path.read_text().splitlines()]
    assert len(rows) == 1
    assert validate_semantic_handle(rows[0]["handle"]) == handle
    assert rows[0]["reference"] == reference
    second = McpTargetReferences(journal_directory=tmp_path)
    try:
        with pytest.raises(TargetReferenceError) as refused:
            _resolve(second, reference)
        assert refused.value.code == "target_reference_foreign_session"
        assert _issue(second, handle) != reference
    finally:
        second.close()


def test_partial_journal_failure_retires_scope_without_token_reuse(tmp_path, monkeypatch):
    store = McpTargetReferences(journal_directory=tmp_path)
    existing = _issue(store, _make_handle())
    original = store._journal

    class PartialWrite:
        def write(self, payload):
            original.write(payload[:15])
            original.flush()
            raise OSError("injected partial append")

        def close(self):
            original.close()

    monkeypatch.setattr(store, "_journal", PartialWrite())
    with pytest.raises(TargetReferenceError) as failed:
        _issue(store, _make_handle("Other"))
    assert failed.value.code == "target_reference_journal_error"
    with pytest.raises(TargetReferenceError) as expired:
        _resolve(store, existing)
    assert expired.value.code == "target_reference_expired"
    with pytest.raises(TargetReferenceError) as closed:
        _issue(store, _make_handle("Replacement"))
    assert closed.value.code == "target_reference_expired"


def test_literal_payloads_are_not_interpreted_as_references():
    store = McpTargetReferences()
    reference = _issue(store, _make_handle())
    literal = "target:" + "f" * 32 + ":1"
    request = {"handle": reference, "text": literal, "submit": {"button": {"name": literal}}}
    expanded = store.expand_request("type", request)
    assert expanded["text"] == literal
    assert expanded["submit"]["button"]["name"] == literal
    assert request["handle"] == reference
    query = {"query": {"name": literal}, "expect": {"handle": literal}}
    assert store.expand_request("find", query) == query
    assert store.expand_request("attach", {"handle": literal}) == {"handle": literal}


def test_a_node_id_in_handle_names_the_field_it_belongs_in():
    """A fresh agent held a node id from find and sent it as 'handle'. The
    refusal said only "expected a returned opaque MCP reference string",
    so it never learned the id was fine and the field was wrong."""
    store = McpTargetReferences()

    with pytest.raises(TargetReferenceError) as refused:
        store.expand_request("type", {"handle": "tree:search", "text": "x"})

    assert refused.value.code == "target_reference_invalid"
    message = refused.value.to_dict()["message"]
    assert "'tree:search' is a scene node id" in message
    assert "pass a node id as 'target'" in message


@pytest.mark.parametrize(("command", "arguments", "read", "read_as"), [
    # A model dressed the scene id from an attach observation as a reference.
    ("type", {"handle": "target:tree:name:2", "text": "x"},
     {"text": "x", "target": "tree:name:2"}, {"target": "tree:name:2"}),
    ("type", {"handle": "tree:name:2", "text": "x"},
     {"text": "x", "target": "tree:name:2"}, {"target": "tree:name:2"}),
    ("act", {"mode": "best_effort", "action": {"type": "click_target", "handle": "target:tree:open"}},
     {"mode": "best_effort", "action": {"type": "click_target", "target": "tree:open"}}, {"target": "tree:open"}),
    # An empty handle beside the query that addresses the control.
    ("type", {"handle": "target:", "query": {"name": "Name"}, "text": "x"},
     {"query": {"name": "Name"}, "text": "x"}, {"query": {"name": "Name"}}),
])
def test_a_handle_that_can_mean_one_thing_is_read_that_way_and_says_so(command, arguments, read, read_as):
    """Each of these was refused in a live run and cost a call that changed
    nothing: the model then sent the same thing in the right field."""
    dispatched, note = read_misplaced_handle(command, arguments)
    assert dispatched == read
    assert note["handle"] == (arguments.get("handle") or arguments["action"]["handle"])
    assert note["read_as"] == read_as


@pytest.mark.parametrize(("command", "arguments"), [
    ("type", {"handle": "target:" + "a" * 32 + ":1", "text": "x"}),   # a reference: resolved as one
    ("type", {"handle": "tree:name", "query": {"name": "Other"}}),     # two addresses: which?
    ("type", {"handle": "tree:name", "target": "tree:other"}),
    ("type", {"handle": "not-a-ref-at-all"}),
    ("type", {"handle": "", "text": "x"}),                             # empty and nothing else
    ("find", {"handle": "tree:name"}),                                 # find has no target
])
def test_a_handle_with_another_reading_is_left_for_the_reference_check(command, arguments):
    assert read_misplaced_handle(command, arguments) == (arguments, None)


@pytest.mark.parametrize(("action", "query"), [
    ({"type": "click_target", "name": "Open", "role": "button"}, {"name": "Open", "role": "button"}),
    ({"type": "click_target", "name": "revised-note.txt", "role": "table cell", "index": 0},
     {"name": "revised-note.txt", "role": "table cell", "index": 0}),
])
def test_query_fields_beside_click_target_are_read_as_its_query(action, query):
    """The refusal showed the call it meant, and the model sent that call
    next: 10 times in 30 DeepSeek save-copy runs, a call each."""
    dispatched, note = read_query_beside_type("act", {"mode": "best_effort", "action": action, "settle": 1})

    assert dispatched == {"mode": "best_effort", "action": {"type": "click_target", "query": query}, "settle": 1}
    assert note["read_as"] == {"query": query}


@pytest.mark.parametrize(("command", "arguments"), [
    ("act", {"action": {"type": "click_target", "target": "tree:open", "name": "Open"}}),  # addressed already
    ("act", {"action": {"type": "click_target", "query": {"name": "Open"}, "role": "button"}}),
    ("act", {"action": {"type": "click", "name": "Open", "role": "button"}}),  # click reads these itself
    ("act", {"action": {"type": "click_target"}}),                              # nothing to read
    ("type", {"name": "Open", "text": "x"}),
])
def test_a_click_target_with_an_address_or_nothing_to_read_is_left_alone(command, arguments):
    assert read_query_beside_type(command, arguments) == (arguments, None)


def test_an_unrecognisable_handle_does_not_claim_to_be_a_node_id():
    """Only a prefixed id earns that advice; anything else keeps the plain
    message rather than sending the caller to the wrong field."""
    store = McpTargetReferences()

    with pytest.raises(TargetReferenceError) as refused:
        store.expand_request("type", {"handle": "not-a-ref-at-all"})

    assert refused.value.to_dict()["message"] == (
        "expected a returned opaque MCP reference string"
    )


def test_invalid_server_authority_cannot_escape_in_result():
    store = McpTargetReferences()
    corrupted = _make_handle()
    corrupted["observed"]["ancestor_path"] = ["Wrong parent"]
    with pytest.raises(TargetReferenceError) as refused:
        store.project_result({"next": {"command": "find", "handle": corrupted}})
    assert refused.value.code == "target_reference_invalid"
