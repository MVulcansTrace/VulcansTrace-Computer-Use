"""Tests for Linux backend + role mapping.

Tests role normalization, selector matching logic, and the executor's
platform dispatch (without actually needing AT-SPI or a display).
"""

import hashlib
import os
import platform
from pathlib import Path

import numpy as np
import pytest
from tests.authority_helpers import best_effort_operation

from src.backends.roles import (
    normalize_atspi_role,
    normalize_win_role,
    is_actionable,
    is_input,
    NORMALIZED_ROLES,
)


def test_subprocess_timing_is_context_scoped_and_records_timeouts(monkeypatch):
    import subprocess

    from src.backends.linux import _helpers
    from src.timing import begin_process_timing, finish_process_timing

    monkeypatch.setenv("VTCU_PROC_TIMING", "1")

    def timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd="xdotool", timeout=10)

    monkeypatch.setattr(_helpers.subprocess, "run", timeout)
    token = begin_process_timing()
    with pytest.raises(subprocess.TimeoutExpired):
        _helpers._xdotool("getactivewindow")
    snapshot = finish_process_timing(token)

    assert snapshot["xdotool"]["count"] == 1
    assert snapshot["xdotool"]["failures"] == 1
    assert snapshot["xdotool"]["total_ms"] >= 0.0
    assert finish_process_timing(None) == {}


def test_subprocess_timing_nested_scopes_restore_the_outer_context(monkeypatch):
    from src.timing import (
        begin_process_timing,
        finish_process_timing,
        record_process_timing,
    )

    monkeypatch.setenv("VTCU_PROC_TIMING", "1")
    outer = begin_process_timing()
    record_process_timing("xdotool", 2.0, failed=False)
    inner = begin_process_timing()
    record_process_timing("xprop", 7.0, failed=True)

    assert finish_process_timing(inner) == {
        "xprop": {"count": 1, "failures": 1, "total_ms": 7.0, "max_ms": 7.0}
    }
    record_process_timing("xdotool", 3.0, failed=False)
    assert finish_process_timing(outer) == {
        "xdotool": {"count": 2, "failures": 0, "total_ms": 5.0, "max_ms": 3.0}
    }


def test_retired_worker_spawn_timing_is_aggregated_without_sample_growth():
    from src.backends.linux import LinuxBackend

    class Client:
        def __init__(self, timing):
            self.timing = timing

        def consume_spawn_timing(self):
            return dict(self.timing)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._worker_spawn_timing_archive = {}
    backend._archive_worker_spawn_timing(
        "authority",
        Client(
            {
                "count": 1,
                "failures": 1,
                "total_ms": 7.0,
                "max_ms": 7.0,
                "last_spawn_ms": 7.0,
            }
        ),
    )
    backend._archive_worker_spawn_timing(
        "authority",
        Client(
            {
                "count": 2,
                "failures": 0,
                "total_ms": 11.0,
                "max_ms": 6.0,
                "last_spawn_ms": 5.0,
            }
        ),
    )

    assert len(backend._worker_spawn_timing_archive) == 1
    assert backend.consume_archived_worker_spawn_timing() == [
        (
            "authority",
            {
                "count": 3,
                "failures": 1,
                "total_ms": 18.0,
                "max_ms": 7.0,
                "last_spawn_ms": 5.0,
            },
        )
    ]
    assert backend._worker_spawn_timing_archive == {}


def test_linux_atspi_event_watcher_normalizes_target_state_and_bounds(monkeypatch):
    from src.backends.linux.events import LinuxAtspiEventWatcher
    import src.discover.linux as discover_linux

    received = []

    class Source:
        def get_process_id(self):
            return 42

        def get_name(self):
            return "Agent Tools"

        def get_role_name(self):
            return "toggle button"

    class Event:
        type = "object:state-changed:expanded"
        source = Source()
        detail1 = 1
        detail2 = 0
        any_data = None

    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda _acc: "AgentTools")
    monkeypatch.setattr(
        discover_linux,
        "_get_bounds",
        lambda _acc: {"left": 10, "top": 20, "width": 80, "height": 24},
    )
    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True
    watcher._on_event(Event())

    assert received[0]["type"] == "object:state-changed:expanded"
    assert received[0]["target"]["automation_id"] == "AgentTools"
    assert received[0]["target"]["role"] == "toggle button"
    assert received[0]["payload"]["value"] is True
    assert received[0]["dirty_region"]["left"] == 10


def test_linux_atspi_lightweight_authority_event_skips_target_hydration(monkeypatch):
    from src.backends.linux.events import LinuxAtspiEventWatcher
    import src.discover.linux as discover_linux

    received = []

    class Source:
        def get_process_id(self):
            return 42

        def get_name(self):
            raise AssertionError("lightweight authority must not hydrate name")

    class Event:
        type = "object:state-changed:selected"
        source = Source()
        detail1 = 1
        detail2 = 0
        any_data = None

    monkeypatch.setattr(
        discover_linux,
        "_get_automation_id",
        lambda _acc: pytest.fail("lightweight authority must not probe id"),
    )
    monkeypatch.setattr(
        discover_linux,
        "_get_bounds",
        lambda _acc: pytest.fail("lightweight authority must not probe bounds"),
    )
    watcher = LinuxAtspiEventWatcher(
        object(), 42, received.append, lightweight=True
    )
    watcher.active = True
    watcher._on_event(Event())

    assert watcher.get_event_count() == 1
    assert received == [
        {
            "type": "object:state-changed:selected",
            "source": "atspi",
            "target": {},
            "payload": {"detail1": 1, "detail2": 0, "value": True},
            "dirty_region": None,
            "structural": False,
        }
    ]

def test_linux_atspi_event_watcher_revision_counter(monkeypatch):
    from src.backends.linux.events import LinuxAtspiEventWatcher
    import src.discover.linux as discover_linux

    received = []

    class Parent:
        def get_index_in_parent(self):
            return 0

        def get_parent(self):
            return None

        def get_role_name(self):
            return "application"

    class Source:
        def get_process_id(self):
            return 42

        def get_name(self):
            return "GridItem"

        def get_role_name(self):
            return "table cell"

        def get_index_in_parent(self):
            return 3

        def get_parent(self):
            return Parent()

    class NonStructuralEvent:
        type = "object:property-change"
        source = Source()
        detail1 = 0
        detail2 = 0
        any_data = None

    class StructuralEvent:
        type = "object:children-changed:add"
        source = Source()
        detail1 = 1
        detail2 = 0
        any_data = None

    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda _acc: None)
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda _acc: None)

    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True

    assert watcher.get_revision() == 0
    rev, paths = watcher.get_revision_snapshot(0)
    assert rev == 0
    assert paths == []

    # Non-structural event does not bump revision
    watcher._on_event(NonStructuralEvent())
    assert watcher.get_revision() == 0

    # Structural event bumps revision and records dirty path
    watcher._on_event(StructuralEvent())
    assert watcher.get_revision() == 1

    rev, paths = watcher.get_revision_snapshot(0)
    assert rev == 1
    assert paths == [[3]]

    # Re-querying with current revision returns empty dirty paths
    rev2, paths2 = watcher.get_revision_snapshot(1)
    assert rev2 == 1
    assert paths2 == []

    # Reset clears revision and paths
    watcher.reset_revision()
    assert watcher.get_revision() == 0
    assert watcher.get_revision_snapshot(0) == (0, [])
def test_linux_atspi_event_watcher_transition_signal(monkeypatch):
    from src.backends.linux.events import LinuxAtspiEventWatcher
    import src.discover.linux as discover_linux

    class Parent:
        def get_index_in_parent(self):
            return 0
        def get_parent(self):
            return None
        def get_role_name(self):
            return "application"

    class Source:
        def get_process_id(self):
            return 42
        def get_name(self):
            return "GridItem"
        def get_role_name(self):
            return "table cell"
        def get_index_in_parent(self):
            return 3
        def get_parent(self):
            return Parent()

    class StructuralEvent:
        type = "object:children-changed:add"
        source = Source()
        detail1 = 1
        detail2 = 0
        any_data = None

    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda _acc: None)
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda _acc: None)

    watcher = LinuxAtspiEventWatcher(object(), 42, lambda _e: None)
    watcher.active = True

    # 1. Clear signal, verify wait times out safely
    watcher.clear_transition_signal()
    assert watcher.wait_transition_signal(timeout=0.01) is False

    # 2. Structural event sets signal, wait returns True instantly
    watcher._on_event(StructuralEvent())
    assert watcher.wait_transition_signal(timeout=0.05) is True

    # 3. Clearing signal resets state
    watcher.clear_transition_signal()
    assert watcher.wait_transition_signal(timeout=0.01) is False
def test_atspi_mixin_mutation_cache_invalidation(monkeypatch):
    from src.backends.linux.atspi import AtspiMixin
    import time

    class FakeWatcher:
        active = True
        def __init__(self):
            self.rev = 1
        def get_revision(self):
            return self.rev
        def get_revision_snapshot(self, last_revision: int = 0):
            if self.rev != last_revision:
                return (self.rev, [[0]])
            return (self.rev, [])
    mixin = AtspiMixin()
    watcher = FakeWatcher()
    mixin._semantic_event_watcher = watcher
    mixin._app_accessible = object()
    mixin._app_accessibles = [object()]
    mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
    mixin._cache_revision = 1

    # 1. A known mutation invalidates even when the event revision is unchanged.
    mixin.invalidate_caches()
    assert mixin._walk_cache is None
    assert mixin._app_accessible is None
    assert mixin._app_accessibles is None
    assert mixin._cache_revision == -1

    # 2. A revision bump is also evicted; it is advisory, not a reuse proof.
    watcher.rev = 2
    mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
    mixin._cache_revision = 1
    mixin.invalidate_caches()
    assert mixin._walk_cache is None
    assert mixin._cache_revision == -1

    # 3. Force=True -> cache evicted even if revision unchanged
    mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
    mixin._cache_revision = 2
    mixin.invalidate_caches(force=True)
    assert mixin._walk_cache is None

    # 4. The retired feature flag cannot weaken fail-closed behavior.
    monkeypatch.setenv("VTCU_EVENT_CACHE", "0")
    mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
    mixin._cache_revision = 2
    mixin.invalidate_caches()
    assert mixin._walk_cache is None
def test_atspi_mixin_subtree_splice_fails_closed_without_span_metadata():
    from src.backends.linux.atspi import AtspiMixin
    import time

    class FakeNode:
        def __init__(self, name, role):
            self._name = name
            self._role = role
        def get_role_name(self):
            return self._role
        def get_name(self):
            return self._name
        def get_child_count(self):
            return 0
        def get_child_at_index(self, _i):
            return None

    class FakeRoot:
        def __init__(self, child):
            self.child = child
        def get_child_count(self):
            return 1
        def get_child_at_index(self, i):
            return self.child if i == 0 else None

    old_node = FakeNode("OldButton", "button")
    new_node = FakeNode("NewButton", "button")
    fake_root = FakeRoot(new_node)

    mixin = AtspiMixin()
    mixin._get_roots = lambda: [fake_root]
    mixin._walk_cache = (time.monotonic(), [(old_node, "button", "OldButton", None)])

    # A flat cache cannot identify the old descendant span safely.
    success = mixin._try_subtree_splice([[0]])
    assert success is False
    assert mixin._walk_cache[1][0][2] == "OldButton"

    # Out of range path returns False gracefully
    assert mixin._try_subtree_splice([[99]]) is False


def test_atspi_mixin_subtree_splice_succeeds_with_hierarchical_index():
    from src.backends.linux.atspi import AtspiMixin
    from src.backends.linux.walk_index import WalkNode, WalkTreeIndex
    import time

    class FakeNode:
        def __init__(self, name, role, children=None):
            self._name = name
            self._role = role
            self._children = list(children or [])

        def get_role_name(self):
            return self._role

        def get_name(self):
            return self._name

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, i):
            return self._children[i] if 0 <= i < len(self._children) else None

    # Initial tree: Root (0) -> Panel (0, 0) -> OldButton (0, 0, 0); SiblingButton (0, 1)
    old_btn = FakeNode("OldButton", "button")
    panel_old = FakeNode("Panel", "panel", [old_btn])
    sibling_btn = FakeNode("SiblingButton", "button")
    root_old = FakeNode("Root", "application", [panel_old, sibling_btn])

    initial_nodes = [
        WalkNode(parent=None, role="application", name="Root"),
        WalkNode(parent=0, role="panel", name="Panel"),
        WalkNode(parent=1, role="button", name="OldButton"),
        WalkNode(parent=0, role="button", name="SiblingButton"),
    ]
    index_initial = WalkTreeIndex.build(initial_nodes, generation=1, revision=1)
    initial_entries = [
        (root_old, "application", "Root", ""),
        (panel_old, "panel", "Panel", ""),
        (old_btn, "button", "OldButton", ""),
        (sibling_btn, "button", "SiblingButton", ""),
    ]

    class FakeWatcher:
        active = True
        certifies_gap_free_reads = True
        rev = 5

        def get_revision(self):
            return self.rev

    # Spliced panel: Panel (0, 0) -> NewButton (0, 0, 0) + ExtraLabel (0, 0, 1)
    new_btn = FakeNode("NewButton", "button")
    extra_lbl = FakeNode("ExtraLabel", "label")
    panel_new = FakeNode("Panel", "panel", [new_btn, extra_lbl])
    root_new = FakeNode("Root", "application", [panel_new, sibling_btn])

    mixin = AtspiMixin()
    mixin._get_roots = lambda: [root_new]
    mixin._semantic_event_watcher = FakeWatcher()
    mixin._walk_cache = (time.monotonic(), list(initial_entries), index_initial)

    # Splice target path: (0, 0) — the Panel
    success = mixin._try_subtree_splice([[0, 0]])
    assert success is True

    # Walk cache must be updated with the spliced entries and new WalkTreeIndex
    assert mixin._walk_cache is not None
    updated_entries = mixin._walk_cache[1]
    updated_index = mixin._walk_cache[2]

    assert [e[2] for e in updated_entries] == ["Root", "Panel", "NewButton", "ExtraLabel", "SiblingButton"]
    assert isinstance(updated_index, WalkTreeIndex)
    assert len(updated_index) == 5
    panel_pos = updated_index.position_of_path((0, 0))
    assert panel_pos is not None
    assert updated_index.entry_at(panel_pos).span == (1, 4)


def test_atspi_mixin_subtree_splice_fails_closed_when_watcher_inactive_or_uncertified():
    from src.backends.linux.atspi import AtspiMixin
    from src.backends.linux.walk_index import WalkNode, WalkTreeIndex
    import time

    class FakeNode:
        def get_role_name(self):
            return "button"
        def get_name(self):
            return "btn"
        def get_child_count(self):
            return 0
        def get_child_at_index(self, _i):
            return None

    node = FakeNode()
    index = WalkTreeIndex.build([WalkNode(parent=None, name="btn", role="button")], generation=1)

    mixin = AtspiMixin()
    mixin._get_roots = lambda: [node]
    mixin._walk_cache = (time.monotonic(), [(node, "button", "btn", "")], index)

    # 1. No watcher
    mixin._semantic_event_watcher = None
    assert mixin._try_subtree_splice([[0]]) is False

    # 2. Inactive watcher
    class InactiveWatcher:
        active = False
        certifies_gap_free_reads = True

    mixin._semantic_event_watcher = InactiveWatcher()
    assert mixin._try_subtree_splice([[0]]) is False

    # 3. Watcher does not certify gap-free reads
    class UncertifiedWatcher:
        active = True
        certifies_gap_free_reads = False

    mixin._semantic_event_watcher = UncertifiedWatcher()
    assert mixin._try_subtree_splice([[0]]) is False


def test_atspi_mixin_subtree_splice_fails_closed_on_rollback_switch(monkeypatch):
    from src.backends.linux.atspi import AtspiMixin
    from src.backends.linux.walk_index import WalkNode, WalkTreeIndex
    import time

    monkeypatch.setenv("VTCU_WALK_CACHE", "off")

    class FakeNode:
        def get_role_name(self):
            return "button"
        def get_name(self):
            return "btn"
        def get_child_count(self):
            return 0
        def get_child_at_index(self, _i):
            return None

    class ActiveWatcher:
        active = True
        certifies_gap_free_reads = True

    node = FakeNode()
    index = WalkTreeIndex.build([WalkNode(parent=None, name="btn", role="button")], generation=1)

    mixin = AtspiMixin()
    mixin._get_roots = lambda: [node]
    mixin._semantic_event_watcher = ActiveWatcher()
    mixin._walk_cache = (time.monotonic(), [(node, "button", "btn", "")], index)

    assert mixin._try_subtree_splice([[0]]) is False
def test_lazy_probes_compact_identity_extraction(monkeypatch):
    import src.discover.linux as discover_linux

    class Node:
        def __init__(self, name, role):
            self._name = name
            self._role = role
        def get_name(self):
            return self._name
        def get_role_name(self):
            return self._role
        def get_child_count(self):
            return 0

    monkeypatch.setenv("VTCU_LAZY_PROBES", "1")
    ctrl = discover_linux._get_compact_node_identity(Node("Submit", "push button"))
    assert ctrl["name"] == "Submit"
    assert ctrl["role"] == "button"
    assert ctrl["_hydrated"] is False
    assert ctrl["bbox"] == {}
    assert ctrl["actions"] == []
def test_lazy_probes_control_info_hydration(monkeypatch):
    import src.discover.linux as discover_linux

    class Node:
        def get_name(self):
            return "Submit"
        def get_role_name(self):
            return "push button"
        def get_extents(self, _coord):
            class Ext:
                x = 10
                y = 20
                width = 80
                height = 30
            return Ext()
        def get_state_set(self):
            return None
        def get_interfaces(self):
            return ["org.a11y.atspi.Component", "org.a11y.atspi.Action"]
        def get_n_actions(self):
            return 1
        def get_action_name(self, idx):
            return "click" if idx == 0 else ""

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", type("FakeAtspi", (), {"CoordType": type("C", (), {"SCREEN": 0})()})())

    unhydrated = {
        "automation_id": "btn1",
        "name": "Submit",
        "role": "button",
        "raw_role": "push button",
        "bbox": {},
        "enabled": True,
        "states": ["showing", "visible", "enabled"],
        "value": None,
        "actions": [],
        "depth": 0,
        "parent_id": "",
        "_hydrated": False,
    }

    hydrated = discover_linux._hydrate_control_info(Node(), unhydrated)
    assert hydrated["_hydrated"] is True
    assert hydrated["bbox"]["left"] == 10
    assert hydrated["bbox"]["top"] == 20
    assert hydrated["actions"] == ["click"]

def test_hydration_names_empty_entry_from_placeholder_but_never_over_text(monkeypatch):
    """An empty GTK entry has no name and no text, so a
    cold agent saw ``{"name": "", "role": "edit"}`` for the chooser's location
    entry whose visible label is ``placeholder-text:Location``. The placeholder
    names it; typed text still wins; a provider name is never overridden."""
    import src.discover.linux as discover_linux

    class Entry:
        def __init__(self, name="", text="", attrs=None):
            self._name, self._text, self._attrs = name, text, attrs or {}
        def get_name(self):
            return self._name
        def get_role_name(self):
            return "text"
        def get_extents(self, _coord):
            return type("Ext", (), {"x": 0, "y": 0, "width": 100, "height": 20})()
        def get_state_set(self):
            return None
        def get_interfaces(self):
            return ["org.a11y.atspi.Component", "org.a11y.atspi.Text"]
        def get_attributes(self):
            return dict(self._attrs)
        def get_text(self, start, end):
            return self._text
        def get_character_count(self):
            return len(self._text)

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    fake_atspi = type("FakeAtspi", (), {
        "CoordType": type("C", (), {"SCREEN": 0})(),
        "Text": type("T", (), {"get_text": staticmethod(lambda acc, s, e: acc.get_text(s, e))}),
    })()
    monkeypatch.setattr(discover_linux, "Atspi", fake_atspi)
    import src.backends.linux._helpers as helpers
    monkeypatch.setattr(helpers, "Atspi", fake_atspi, raising=False)

    def hydrate(entry):
        ctrl = {"automation_id": "", "name": entry.get_name(), "provider_name": entry.get_name(),
                "role": "edit", "raw_role": "text", "bbox": {}, "enabled": True,
                "states": ["showing", "visible", "enabled", "editable"], "value": None,
                "actions": [], "depth": 3, "parent_id": "", "_hydrated": False}
        return discover_linux._hydrate_control_info(entry, ctrl)

    placeholder = {"toolkit": "GTK", "placeholder-text": "Location"}
    empty = hydrate(Entry(attrs=placeholder))
    assert (empty["name"], empty["provider_name"]) == ("Location", "")
    typed = hydrate(Entry(text="/tmp/x.pdf", attrs=placeholder))
    assert typed["name"] == "/tmp/x.pdf"
    labelled = hydrate(Entry(name="Search", attrs=placeholder))
    assert labelled["name"] == "Search"
    assert hydrate(Entry(attrs={"toolkit": "GTK"}))["name"] == ""

def test_hydration_names_empty_entry_from_labelled_by_after_placeholder(monkeypatch):
    """GTK3's chooser names its file-name entry only by a
    LABELLED_BY relation to the ``Name`` label. The relation names it; a
    placeholder still wins; a relation to an unnamed label names nothing."""
    import src.discover.linux as discover_linux

    class Label:
        def __init__(self, name):
            self._name = name
        def get_name(self):
            return self._name

    class Relation:
        def __init__(self, kind, *targets):
            self._kind, self._targets = kind, targets
        def get_relation_type(self):
            return self._kind
        def get_n_targets(self):
            return len(self._targets)
        def get_target(self, index):
            return self._targets[index]

    class Entry:
        def __init__(self, relations=(), attrs=None):
            self._relations, self._attrs = list(relations), attrs or {}
        def get_name(self):
            return ""
        def get_role_name(self):
            return "text"
        def get_extents(self, _coord):
            return type("Ext", (), {"x": 0, "y": 0, "width": 100, "height": 20})()
        def get_state_set(self):
            return None
        def get_interfaces(self):
            return ["org.a11y.atspi.Component", "org.a11y.atspi.Text"]
        def get_attributes(self):
            return dict(self._attrs)
        def get_text(self, start, end):
            return ""
        def get_character_count(self):
            return 0
        def get_relation_set(self):
            return list(self._relations)

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    fake_atspi = type("FakeAtspi", (), {
        "CoordType": type("C", (), {"SCREEN": 0})(),
        "RelationType": type("R", (), {"LABELLED_BY": "labelled-by"})(),
        "Text": type("T", (), {"get_text": staticmethod(lambda acc, s, e: acc.get_text(s, e))}),
    })()
    monkeypatch.setattr(discover_linux, "Atspi", fake_atspi)
    import src.backends.linux._helpers as helpers
    monkeypatch.setattr(helpers, "Atspi", fake_atspi, raising=False)

    def hydrate(entry):
        ctrl = {"automation_id": "", "name": "", "provider_name": "",
                "role": "edit", "raw_role": "text", "bbox": {}, "enabled": True,
                "states": ["showing", "visible", "enabled", "editable"], "value": None,
                "actions": [], "depth": 3, "parent_id": "", "_hydrated": False}
        return discover_linux._hydrate_control_info(entry, ctrl)

    by_label = Relation("labelled-by", Label("Name"))
    assert hydrate(Entry([by_label]))["name"] == "Name"
    assert hydrate(Entry([Relation("controller-for", Label("Name"))]))["name"] == ""
    assert hydrate(Entry([Relation("labelled-by", Label(""))]))["name"] == ""
    assert hydrate(Entry([by_label], attrs={"placeholder-text": "Location"}))["name"] == "Location"


def test_linux_event_watcher_ignores_other_processes():
    from src.backends.linux.events import LinuxAtspiEventWatcher

    received = []

    class Source:
        def get_process_id(self):
            return 99

    class Event:
        source = Source()

    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True
    watcher._on_event(Event())

    assert received == []


def test_linux_backend_starts_native_event_adapter(monkeypatch):
    from src.backends.linux import LinuxBackend
    import src.backends.linux.events as linux_events

    watcher = type("Watcher", (), {"active": True, "error": None})()
    captured = {}

    class Adapter:
        def __init__(self, atspi, pid, callback):
            captured.update(atspi=atspi, pid=pid, callback=callback)

        def start(self):
            return watcher

    monkeypatch.setattr(linux_events, "LinuxAtspiEventWatcher", Adapter)
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._atspi = True
    backend._pid = 42
    callback = lambda event: event

    assert backend.start_event_stream(callback) is watcher
    assert captured["pid"] == 42
    assert captured["callback"] is callback


def test_linux_backend_isolates_remote_events_from_command_worker(monkeypatch):
    from src.backends.linux import LinuxBackend
    import src.platform.a11y_client as a11y_client

    calls = []

    class Client:
        alive = True
        generation = 1

        def __init__(self, name):
            self.name = name

        def start(self):
            calls.append((self.name, "start"))

        def stop(self):
            calls.append((self.name, "stop"))

    command_client = Client("command")
    event_client = Client("event")

    class Watcher:
        active = True
        error = None

        def __init__(self, client, pid, callback):
            calls.append(("watcher", client.name, pid, callback))

        def start(self):
            return self

        def stop(self):
            calls.append(("watcher", "stop"))

    monkeypatch.setattr(a11y_client, "RemoteAtspiEventWatcher", Watcher)
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._a11y_client = command_client
    backend._a11y_event_client = None
    backend._semantic_event_watcher = None
    backend.accessibility_process_pid = lambda: 42
    backend._new_a11y_event_client = lambda: event_client
    callback = lambda event: event

    watcher = backend.start_event_stream(callback)

    assert watcher.active
    assert backend._a11y_client is command_client
    assert backend._a11y_event_client is event_client
    assert ("event", "start") in calls
    assert ("command", "start") not in calls
    assert ("watcher", "event", 42, callback) in calls


def test_linux_backend_uses_polling_for_avalonia_events_by_default(monkeypatch):
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._a11y_client = type("Client", (), {"alive": True})()
    backend._atspi_app_name = "Avalonia Application"
    backend.accessibility_process_pid = lambda: 42
    monkeypatch.delenv("VTCU_ATSPI_EVENTS", raising=False)
    created = []
    backend._new_a11y_event_client = lambda: created.append(True)

    with pytest.raises(RuntimeError, match="fresh-scene polling remains active"):
        backend.start_event_stream(lambda _event: None)

    assert created == []
    assert "Avalonia" in backend._event_stream_poll_only_reason


def test_scene_cache_authority_is_bound_and_retired(monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.platform import a11y_client

    clients = []
    authorities = []

    class Client:
        alive = False

        def __init__(self):
            self.stopped = False

        def start(self):
            self.alive = True

        def stop(self):
            self.alive = False
            self.stopped = True

    class Authority:
        def __init__(self, client, pid, callback, **_kwargs):
            self.client = client
            self.pid = pid
            self.callback = callback
            self.alive = False
            self.stopped = False
            authorities.append(self)

        def start(self):
            self.alive = True
            return self

        def stop(self):
            self.alive = False
            self.stopped = True

    monkeypatch.setattr(a11y_client, "RemoteAtspiEventWatcher", Authority)
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._platform_managed = True
    backend._window_id = 7
    backend._scene_cache_authority = None
    backend._scene_cache_authority_client = None
    backend._scene_cache_authority_pid = None
    backend._scene_cache_authority_window = None
    backend._scene_cache_authority_error = ""
    backend.accessibility_process_pid = lambda: 42

    def new_client():
        client = Client()
        clients.append(client)
        return client

    backend._new_scene_cache_authority_client = new_client

    first = backend._ensure_scene_cache_authority(42)
    assert backend._ensure_scene_cache_authority(42) is first
    assert len(authorities) == 1

    backend._window_id = 8
    second = backend._ensure_scene_cache_authority(42)
    assert second is not first
    assert first.stopped is True
    assert clients[0].stopped is True
    assert backend.get_transition_waker() is second

    monkeypatch.setenv("VTCU_WALK_CACHE", "off")
    assert backend.get_transition_waker() is None
    monkeypatch.delenv("VTCU_WALK_CACHE")
    backend._window_id = 9
    assert backend.get_transition_waker() is None
    backend._window_id = 8
    assert backend.get_transition_waker() is second

    backend._scene_tree_cache = {"cached": True}
    backend._walk_cache = (0.0, [], None)
    backend._app_accessible = "app"
    backend._app_accessibles = ["app"]
    backend._cache_revision = 1
    # Standard mutation: caches are dropped, but authority worker stays alive (keepalive).
    backend.invalidate_caches()
    assert backend._scene_tree_cache == {}
    assert backend._walk_cache is None
    assert backend._cache_revision == -1
    assert second.stopped is False
    assert clients[1].stopped is False

    # Forced invalidation / teardown: authority is retired.
    backend.invalidate_caches(force=True)
    assert second.stopped is True
    assert clients[1].stopped is True

def test_linux_backend_closes_command_and_event_workers_once():
    from src.backends.linux import LinuxBackend

    calls = []

    class Client:
        def __init__(self, name):
            self.name = name

        def stop(self):
            calls.append((self.name, "stop"))

    class Watcher:
        def stop(self):
            calls.append(("watcher", "stop"))

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._a11y_client = Client("command")
    backend._a11y_event_client = Client("event")
    backend._semantic_event_watcher = Watcher()
    backend._input_router = None
    backend._capture_broker = None
    backend._atspi = True

    backend.close_platform_services()

    assert calls == [
        ("watcher", "stop"),
        ("event", "stop"),
        ("command", "stop"),
    ]
    assert backend._a11y_client is None
    assert backend._a11y_event_client is None
    assert backend._semantic_event_watcher is None


def test_linux_combo_selected_value_falls_back_to_presenter_label(monkeypatch):
    from src.backends.linux import LinuxBackend
    import src.discover.linux as discover_linux

    class Accessible:
        def __init__(self, name, role, children=()):
            self.name = name
            self.role = role
            self.children = list(children)

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_attributes(self):
            return {"toolkit": "Avalonia"}

        def get_selection(self):
            return type(
                "BrokenSelection",
                (),
                {
                    "get_n_selected_children": lambda _self: 1,
                    "get_selected_child": lambda _self, _index: None,
                },
            )()

        def get_child_count(self):
            return len(self.children)

        def get_child_at_index(self, index):
            return self.children[index]

        def get_value(self):
            return None

        def get_text(self):
            return None

    selected = Accessible("Critical only", "label")
    presenter = Accessible("ContentPresenter", "panel", [selected])
    combo = Accessible("Severity filter", "combo box", [presenter])
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda _acc: "Severity")
    monkeypatch.setattr(discover_linux, "_get_states", lambda _acc: ["enabled"])
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda _acc: None)
    backend = LinuxBackend.__new__(LinuxBackend)

    info = backend._get_control_info(combo)

    assert info["selected_value"] == "Critical only"


def test_snapshot_scene_tree_suspends_native_events(monkeypatch):
    from src.backends.linux import LinuxBackend
    import src.discover.linux as discover_linux

    calls = []
    watcher = type(
        "Watcher",
        (),
        {
            "suspend": lambda _self: calls.append("suspend"),
            "resume": lambda _self: calls.append("resume"),
        },
    )()
    monkeypatch.setattr(
        discover_linux,
        "discover_tree_bfs",
        lambda pid, **kw: calls.append(pid) or ["scene"],
    )
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._semantic_event_watcher = watcher

    assert backend.snapshot_scene_tree() == ["scene"]
    assert calls == ["suspend", 42, "resume"]


def test_linux_event_watcher_ignores_defunct_state():
    from src.backends.linux.events import LinuxAtspiEventWatcher

    received = []

    class Source:
        def get_process_id(self):
            return 42

    class Event:
        type = "object:state-changed:defunct"
        source = Source()

    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True
    watcher._normalize = lambda _event, _source: {
        "type": "object:state-changed:defunct"
    }
    watcher._on_event(Event())

    assert received == []


def test_snapshot_scene_tree_uses_deeper_discovery(monkeypatch):
    from src.backends.linux import LinuxBackend
    import src.discover.linux as discover_linux

    calls = []
    monkeypatch.setattr(
        discover_linux,
        "discover_tree_bfs",
        lambda pid, **kw: calls.append(pid) or ["scene"],
    )
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42

    assert backend.snapshot_scene_tree() == ["scene"]
    assert calls == [42]


def _cached_scene_backend(client, watcher):
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 7
    backend._a11y_generation = client.generation
    backend._a11y_client = client
    backend._semantic_event_watcher = watcher
    backend._scene_tree_cache = {}
    backend.accessibility_process_pid = lambda: 42
    backend._window_geometry = lambda: {
        "x": 10, "y": 20, "width": 800, "height": 600,
    }
    return backend


def test_scene_tree_cache_is_instance_local_and_deep_copied():
    from src.backends.linux.revision_certificate import RevisionCertificate

    def _certificate_dict():
        return RevisionCertificate(
            watcher_epoch=1,
            armed_before_walk=True,
            pre_event_count=0,
            post_event_count=0,
            pumps=3,
            pump_iterations=3,
            pump_cap_exhausted=False,
            pending_at_end=False,
            suspends=0,
            walked_nodes=1,
        ).to_dict()

    class Watcher:
        # Reuse requires certificate transport
        # plus synchronous attestation, not a bare stability flag.
        certifies_gap_free_reads = True

        alive = True

        def __init__(self, client):
            self.client = client

        @property
        def generation(self):
            return self.client.generation

        def authority_event_count(self):
            return 0

        def attest_reuse(self, certificate):
            return True

        def certify_snapshot(self, snapshot_client, **kwargs):
            return snapshot_client.snapshot(**kwargs)

    class Client:
        alive = True
        generation = 1

        def __init__(self, name):
            self.name = name
            self.calls = 0

        def snapshot(self, **_kwargs):
            self.calls += 1
            return {
                "controls": [{"name": self.name, "states": ["enabled"]}],
                "walk_status": {"truncated": False},
                "cache_reusable": True,
                "certificate": _certificate_dict(),
                "worker_generation": self.generation,
            }

    first_client = Client("first")
    second_client = Client("second")
    first = _cached_scene_backend(first_client, Watcher(first_client))
    second = _cached_scene_backend(second_client, Watcher(second_client))

    first_read = first.snapshot_scene_tree()
    first_read[0]["states"].append("mutated-by-caller")
    assert first.snapshot_scene_tree()[0]["states"] == ["enabled"]
    assert second.snapshot_scene_tree()[0]["name"] == "second"
    assert first_client.calls == 1
    assert second_client.calls == 1


def test_scene_tree_cache_is_scoped_to_client_identity():
    from src.backends.linux.revision_certificate import RevisionCertificate

    def _certificate_dict():
        return RevisionCertificate(
            watcher_epoch=1,
            armed_before_walk=True,
            pre_event_count=0,
            post_event_count=0,
            pumps=3,
            pump_iterations=3,
            pump_cap_exhausted=False,
            pending_at_end=False,
            suspends=0,
            walked_nodes=1,
        ).to_dict()

    class Watcher:
        certifies_gap_free_reads = True
        alive = True

        def __init__(self, client):
            self.client = client

        @property
        def generation(self):
            return self.client.generation

        def authority_event_count(self):
            return 0

        def attest_reuse(self, certificate):
            return True

        def certify_snapshot(self, snapshot_client, **kwargs):
            return snapshot_client.snapshot(**kwargs)

    class Client:
        alive = True
        generation = 1

        def __init__(self, name):
            self.name = name
            self.calls = 0

        def snapshot(self, **_kwargs):
            self.calls += 1
            return {
                "controls": [{"name": self.name}],
                "walk_status": {},
                "cache_reusable": True,
                "certificate": _certificate_dict(),
                "worker_generation": self.generation,
            }

    original = Client("original")
    replacement = Client("replacement")
    backend = _cached_scene_backend(original, Watcher(original))

    assert backend.snapshot_scene_tree()[0]["name"] == "original"
    backend._a11y_client = replacement
    backend._semantic_event_watcher = Watcher(replacement)
    assert backend.snapshot_scene_tree()[0]["name"] == "replacement"
    assert original.calls == 1
    assert replacement.calls == 1


def test_scene_tree_cache_refuses_snapshot_crossed_by_event():
    class Watcher:
        count = 0

        def get_event_count(self):
            return self.count

    watcher = Watcher()

    class Client:
        alive = True
        generation = 1
        calls = 0

        def snapshot(self, **_kwargs):
            self.calls += 1
            watcher.count += 1
            return {"controls": [{"name": "raced"}], "walk_status": {}}

    client = Client()
    backend = _cached_scene_backend(client, watcher)
    backend.snapshot_scene_tree()
    backend.snapshot_scene_tree()
    assert client.calls == 2
    assert backend._scene_tree_cache == {}


def test_scene_tree_cache_requires_provider_stability_proof():
    class Watcher:
        def get_event_count(self):
            return 0

    class Client:
        alive = True
        generation = 1
        calls = 0

        def snapshot(self, **_kwargs):
            self.calls += 1
            # Production worker shape: its event listener was paused, so it
            # cannot certify that the parent event count covers the read gap.
            return {
                "controls": [{"name": "fresh"}],
                "walk_status": {},
                "cache_reusable": False,
            }

    client = Client()
    backend = _cached_scene_backend(client, Watcher())
    backend.snapshot_scene_tree()
    backend.snapshot_scene_tree()
    assert client.calls == 2
    assert backend._scene_tree_cache == {}


def test_scene_tree_cache_refuses_remote_event_gap_certificate():
    class Watcher:
        certifies_gap_free_reads = False

        def get_event_count(self):
            return 0

        def suspend(self):
            pass

        def resume(self):
            pass

    class Client:
        alive = True
        generation = 1
        calls = 0

        def snapshot(self, **_kwargs):
            self.calls += 1
            return {
                "controls": [{"name": "fresh"}],
                "walk_status": {},
                "cache_reusable": True,
            }

    client = Client()
    backend = _cached_scene_backend(client, Watcher())
    backend.snapshot_scene_tree()
    backend.snapshot_scene_tree()

    assert client.calls == 2
    assert backend._scene_tree_cache == {}


def test_scene_tree_refuses_mismatched_supervisor_generation():
    class Watcher:
        def get_event_count(self):
            return 0

    class Client:
        alive = True
        generation = 2

        def snapshot(self, **_kwargs):
            return {
                "controls": [{"name": "mixed"}],
                "walk_status": {},
                "worker_generation": 1,
            }

    backend = _cached_scene_backend(Client(), Watcher())

    assert backend.snapshot_scene_tree() == []
    assert backend._last_tree_status["reason"] == "worker_generation_mismatch"
    assert backend._last_scene_tree_generation_receipt["coherent"] is False


@pytest.mark.parametrize("worker_fails", [False, True])
def test_worker_mutation_always_invalidates_parent_cache(worker_fails):
    from src.backends.linux import LinuxBackend

    class Client:
        def backend_call(self, *_args, **_kwargs):
            if worker_fails:
                raise RuntimeError("worker outcome is unknown")
            return "atspi_focus"

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._a11y_client = Client()
    backend._platform_managed = False
    backend._window_id = 7
    backend.accessibility_process_pid = lambda: 42
    invalidations = []
    backend.invalidate_caches = lambda: invalidations.append(True)

    if worker_fails:
        with pytest.raises(RuntimeError, match="outcome is unknown"):
            backend.focus(name="Run")
    else:
        assert backend.focus(name="Run") == "atspi_focus"

    assert invalidations == [True]


def test_linux_placeholder_accessible_id_is_ignored():
    from src.discover.linux import _get_automation_id

    class Accessible:
        def get_attributes(self):
            return ""

        def get_id(self):
            return -1

    assert _get_automation_id(Accessible()) == ""




def test_linux_toggle_unknown_state_does_not_false_noop_unchecked(monkeypatch):
    from src.backends.linux import LinuxBackend

    invoked = []

    class Action:
        n_actions = 1

        def get_name(self, index):
            return "toggle"

        def doAction(self, index):
            invoked.append(index)

    class Accessible:
        def get_action(self):
            return Action()

    backend = LinuxBackend.__new__(LinuxBackend)
    accessible = Accessible()
    monkeypatch.setattr(backend, "_find_single", lambda **selector: accessible)
    monkeypatch.setattr(
        backend,
        "_get_control_info",
        lambda acc: {
            "checked": None,
            "selected": None,
            "pressed": None,
            "expanded": None,
        },
    )

    with best_effort_operation("act", action_type="toggle"):
        result = backend.toggle(checked=False, name="Unknown toggle")

    assert result == {"method": "atspi_action:toggle", "before": None}
    assert invoked == [0]


def test_linux_bbox_disambiguates_duplicate_tree_controls(monkeypatch):
    from src.backends.linux import LinuxBackend

    first, second = object(), object()
    boxes = {
        first: {"left": 10, "top": 40, "width": 120, "height": 24},
        second: {"left": 410, "top": 40, "width": 120, "height": 24},
    }
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_controls", lambda **selector: [first, second])
    monkeypatch.setattr(backend, "_authoritative_screen_bounds", lambda acc: boxes.get(acc))

    found = backend._find_single(
        name="Firewall",
        role="list item",
        bbox={"left": 410, "top": 40, "width": 120, "height": 24},
    )

    assert found is second


def test_linux_bbox_disambiguation_prefers_match_quality_over_distance(monkeypatch):
    from src.backends.linux import LinuxBackend
    import src.discover.linux as discover_linux

    class _Action:
        n_actions = 1

    class _Actionable:
        def get_action(self):
            return _Action()

    near_weak = object()  # no get_action: score (2, area)
    far_strong = _Actionable()  # actionable: score (3, area)
    boxes = {
        near_weak: {"left": 12, "top": 12, "width": 100, "height": 20},
        far_strong: {"left": 900, "top": 700, "width": 100, "height": 20},
    }
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(
        backend, "_find_controls", lambda **selector: [near_weak, far_strong]
    )
    monkeypatch.setattr(backend, "_authoritative_screen_bounds", lambda acc: boxes.get(acc))
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc: boxes[acc])

    found = backend._find_single(
        name="Firewall",
        role="list item",
        bbox={"left": 10, "top": 10, "width": 100, "height": 20},
    )

    assert found is far_strong


def test_linux_control_state_forwards_target_bbox(monkeypatch):
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    captured = {}
    control = object()
    monkeypatch.setattr(
        backend,
        "_find_single",
        lambda **selector: captured.update(selector) or control,
    )
    monkeypatch.setattr(backend, "_get_control_info", lambda acc, max_chars=None: {"focused": True})
    bbox = {"left": 410, "top": 40, "width": 120, "height": 24}

    state = backend.get_control_state(
        name="Firewall",
        role="list item",
        bbox=bbox,
        atspi_root_index=0,
        atspi_index_path=[1, 2],
    )

    assert state == {"focused": True}
    assert captured["bbox"] == bbox
    assert captured["atspi_root_index"] == 0
    assert captured["atspi_index_path"] == [1, 2]


def test_linux_selected_probe_uses_only_validated_provider_path(monkeypatch):
    from src.backends.linux import LinuxBackend
    import src.discover.linux as discover_linux

    backend = LinuxBackend.__new__(LinuxBackend)
    target = object()
    captured = {}
    monkeypatch.setattr(
        backend,
        "_find_control_at_path",
        lambda **selector: captured.update(selector) or [target],
    )
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: ["selected"])
    monkeypatch.setattr(
        backend,
        "_find_single",
        lambda **_selector: pytest.fail("selected probe must not fall back to a walk"),
    )

    selected = backend.probe_control_selected(
        name="Agent",
        role="list item",
        atspi_root_index=0,
        atspi_index_path=[4, 1],
    )

    assert selected is True
    assert captured["name"] == "Agent"
    assert captured["role"] == "list item"
    assert captured["atspi_root_index"] == 0
    assert captured["atspi_index_path"] == [4, 1]
    assert backend.probe_control_selected(name="Agent", role="list item") is None


def test_linux_selected_probe_worker_read_is_short_and_not_replayed():
    from src.backends.linux import LinuxBackend

    captured = {}

    class Client:
        def backend_call(self, method, **kwargs):
            captured.update(method=method, **kwargs)
            return True

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._a11y_client = Client()
    backend._window_id = 7
    backend.accessibility_process_pid = lambda: 42

    selected = backend.probe_control_selected(
        name="Agent",
        role="list item",
        atspi_root_index=0,
        atspi_index_path=[1],
    )

    assert selected is True
    assert captured["method"] == "probe_control_selected"
    assert captured["deadline_ms"] == 200
    assert captured["retry_read"] is False
    assert captured["mutating"] is False



def test_linux_select_row_where_keys_bind_to_their_columns(monkeypatch):
    from src.backends.linux import LinuxBackend

    class Cell:
        def __init__(self, text):
            self.text = text

    class Row:
        pass

    row_id_high = Row()
    row_severity_high = Row()
    grid = object()
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_accessible_rows", lambda value: [row_id_high, row_severity_high])
    monkeypatch.setattr(backend, "_column_headers", lambda value: ["ID", "Severity"])
    monkeypatch.setattr(
        backend,
        "_row_cells",
        lambda row: (
            [Cell("High"), Cell("Low")]
            if row is row_id_high else [Cell("FW-001"), Cell("High")]
        ),
    )
    monkeypatch.setattr(
        backend,
        "_accessible_text",
        lambda item: item.text if isinstance(item, Cell) else "row",
    )

    index, row, _ = backend._find_row(grid, where={"ID": "High"})

    assert index == 0
    assert row is row_id_high


def test_linux_select_row_accepts_a_selector_that_names_the_row(monkeypatch):
    """A native-Wayland click refusal advises
    ``select_row`` with the row's own query. That shape must select the row:
    the row's parent is the container, and the resolved row is the one
    selected, verified by the same row walk."""
    from src.backends import linux as discover_linux
    from src.backends.linux import LinuxBackend
    from src.backends.linux import _helpers

    class Acc:
        def __init__(self, name, index, parent=None):
            self._name, self._index, self._parent = name, index, parent
        def get_name(self): return self._name
        def get_index_in_parent(self): return self._index
        def get_parent(self): return self._parent
        def get_role_name(self): return "list item" if self._parent else "list"

    container = Acc("Places", 0)
    rows = [Acc("Recent", 0, container), Acc("Open Your Personal Folder", 1, container)]
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **sel: rows[1])
    monkeypatch.setattr(backend, "_accessible_rows", lambda grid: rows if grid is container else [])
    monkeypatch.setattr(backend, "_row_cells", lambda row: [row])
    monkeypatch.setattr(backend, "_accessible_text", lambda item: item.get_name())
    monkeypatch.setattr(_helpers, "_is_accessible_enabled", lambda acc: True)
    monkeypatch.setattr(_helpers, "_table_interface", lambda grid: None)
    selected = []
    # A row with no Table/Selection container is selected by its
    # own object-addressed action; the resolved row is the one it addresses.
    monkeypatch.setattr(_helpers, "_native_select", lambda row: False)
    monkeypatch.setattr(backend, "_invoke_accessible_action", lambda row, **_kw: selected.append(row) or "atspi_action")
    monkeypatch.setattr(backend, "_get_control_info", lambda row: {"selected": True})

    result = backend.select_row(name="Open Your Personal Folder", role="list item")

    assert selected == [rows[1]]
    assert result["row_index"] == 1
    assert result["row_identity_verified"] is True


def test_linux_select_row_climbs_from_a_named_cell_to_its_row(monkeypatch):
    """A GTK column
    view names its cells, not its rows, so the folder's only findable
    address is the cell. ``select_row`` with that query must select the
    enclosing row of the list, not stop at the row and report the cell
    is not a row of it."""
    from src.backends.linux import LinuxBackend
    from src.backends.linux import _helpers

    class Acc:
        def __init__(self, name, index, role, parent=None):
            self._name, self._index, self._role, self._parent = name, index, role, parent
        def get_name(self): return self._name
        def get_index_in_parent(self): return self._index
        def get_parent(self): return self._parent
        def get_role_name(self): return self._role

    grid = Acc("", 0, "list")
    rows = [Acc("Documents Yesterday", 0, "table row", grid), Acc("vtcu-files Yesterday", 1, "table row", grid)]
    cell = Acc("vtcu-files", 0, "table cell", rows[1])
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **sel: cell)
    monkeypatch.setattr(backend, "_accessible_rows", lambda c: rows if c is grid else [])
    monkeypatch.setattr(backend, "_row_cells", lambda row: [row])
    monkeypatch.setattr(backend, "_accessible_text", lambda item: item.get_name())
    monkeypatch.setattr(_helpers, "_is_accessible_enabled", lambda acc: True)
    monkeypatch.setattr(_helpers, "_table_interface", lambda grid: None)
    selected = []
    # A row with no Table/Selection container is selected by its
    # own object-addressed action; the resolved row is the one it addresses.
    monkeypatch.setattr(_helpers, "_native_select", lambda row: False)
    monkeypatch.setattr(backend, "_invoke_accessible_action", lambda row, **_kw: selected.append(row) or "atspi_action")
    monkeypatch.setattr(backend, "_get_control_info", lambda row: {"selected": True})

    result = backend.select_row(name="vtcu-files", role="table cell")

    assert selected == [rows[1]]
    assert result["row_index"] == 1
    assert result["row_identity_verified"] is True


def test_linux_select_row_selector_that_is_not_in_a_row_names_the_shape(monkeypatch):
    """A control with no row ancestor within the climb bound is refused by
    shape; the climb never reaches an unrelated grid above the form."""
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import InputError

    class Acc:
        def __init__(self, parent): self._parent = parent
        def get_name(self): return "Files"
        def get_index_in_parent(self): return 0
        def get_parent(self): return self._parent
        def get_role_name(self): return "panel"

    top = Acc(None); panel = Acc(top)
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **sel: panel)
    monkeypatch.setattr(backend, "_accessible_rows", lambda grid: [])
    with pytest.raises(InputError) as refused:
        backend.select_row(name="Files", role="panel")
    assert "not in a row of its parent ('panel')" in str(refused.value)
    assert refused.value.outcome == "not_applied"


def test_linux_select_row_rejects_ambiguous_column_match(monkeypatch):
    from src.backends.linux import LinuxBackend

    class Cell:
        def __init__(self, text):
            self.text = text

    rows = [object(), object()]
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_accessible_rows", lambda value: rows)
    monkeypatch.setattr(backend, "_column_headers", lambda value: ["Severity"])
    monkeypatch.setattr(backend, "_row_cells", lambda row: [Cell("High")])
    monkeypatch.setattr(
        backend,
        "_accessible_text",
        lambda item: item.text if isinstance(item, Cell) else "High row",
    )

    with pytest.raises(RuntimeError, match="ambiguous"):
        backend._find_row(object(), where={"Severity": "High"})


def test_linux_datagrid_rejects_ambiguous_column_header(monkeypatch):
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(
        backend, "_column_headers", lambda value: ["Rule ID", "Finding ID"]
    )

    with pytest.raises(RuntimeError, match="column is ambiguous"):
        backend._column_index_for(object(), "ID")


def test_linux_select_option_dismisses_selection_only_combo_popup(monkeypatch):
    from src.backends.linux import LinuxBackend

    combo = object()
    item = _NamedItem("High & Critical only")
    invoked = []
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **selector: combo)
    monkeypatch.setattr(backend, "_get_control_info", lambda acc: {"expanded": True})
    # Options are resolved in the combo's own subtree, by a
    # walk that reports whether it was complete.
    monkeypatch.setattr(backend, "_scoped_discovery",
                        lambda parent, role, name=None: ([item] if parent is combo else [], []))
    monkeypatch.setattr(
        backend,
        "_invoke_accessible_action",
        lambda acc, preferred, **kw: invoked.append(acc) or "atspi_action:select",
    )
    monkeypatch.setattr(
        backend,
        "_authoritative_screen_bounds",
        lambda acc: {"left": 0, "top": 0, "width": 100, "height": 30},
    )
    keys = []
    monkeypatch.setattr(
        backend, "press_key", lambda key: keys.append(key) or "xdotool"
    )

    method = backend.select_option(name="Severity filter", value="High & Critical only")

    assert method == "atspi_action:select+escape"
    assert invoked == [item]
    assert keys == ["Escape"]


def test_linux_row_discovery_recognizes_avalonia_datagrid_rows():
    from src.backends.linux import LinuxBackend

    class Accessible:
        def __init__(self, name, role, children=None):
            self.name = name
            self.role = role
            self.children = children or []

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_child_count(self):
            return len(self.children)

        def get_child_at_index(self, index):
            return self.children[index]

    row = Accessible("DataGridRow", "table cell")
    grid = Accessible("Findings Table", "table", [row])
    backend = LinuxBackend.__new__(LinuxBackend)

    assert backend._accessible_rows(grid) == [row]


# ── Role mapping: AT-SPI ──────────────────────────────────────────────

@pytest.mark.parametrize("raw, expected", [
    ("push button", "button"),
    # GTK's bridge reports bare "button" (in-process GTK file chooser).
    ("button", "button"),
    ("page tab", "tab item"),
    ("page tab list", "tab"),
    ("text", "edit"),
    ("check box", "checkbox"),
    ("combo box", "combo box"),
    # GTK4's bridge reports "grouping" for plain containers (nautilus GTK4).
    ("grouping", "group"),
    ("nonexistent role", "unknown"),
    ("", "unknown"),
])
def test_atspi_role_mapping(raw, expected):
    assert normalize_atspi_role(raw) == expected


def test_atspi_role_none():
    assert normalize_atspi_role(None) == "unknown"


# ── Role mapping: Windows UIA ─────────────────────────────────────────

@pytest.mark.parametrize("type_id, fallback_name, expected", [
    (50000, "", "button"),
    (50004, "", "edit"),
    (50003, "", "combo box"),
    (50002, "", "checkbox"),
    (99999, "ButtonControl", "button"),
    (99999, "EditControl", "edit"),
    (99999, "", "unknown"),
])
def test_win_role_mapping(type_id, fallback_name, expected):
    assert normalize_win_role(type_id, fallback_name) == expected


# ── Role classification ───────────────────────────────────────────────

def test_actionable_button():
    assert is_actionable("button")

def test_actionable_text_not():
    assert not is_actionable("text")

def test_input_edit():
    assert is_input("edit")

def test_input_button_not():
    assert not is_input("button")


# ── Normalized vocabulary ─────────────────────────────────────────────

def test_normalized_roles_contains_basics():
    assert "button" in NORMALIZED_ROLES
    assert "edit" in NORMALIZED_ROLES
    assert "combo box" in NORMALIZED_ROLES
    assert "tab item" in NORMALIZED_ROLES


# ── Cross-platform consistency ────────────────────────────────────────

def test_cross_platform_button_same():
    """Windows and AT-SPI should map to the same normalized role."""
    assert normalize_win_role(50000) == normalize_atspi_role("push button")

def test_cross_platform_combo_same():
    assert normalize_win_role(50003) == normalize_atspi_role("combo box")

def test_cross_platform_edit_same():
    assert normalize_win_role(50004) == normalize_atspi_role("text")

def test_cross_platform_checkbox_same():
    assert normalize_win_role(50002) == normalize_atspi_role("check box")


# ── Platform dispatch ─────────────────────────────────────────────────

@pytest.mark.skipif(platform.system() != "Linux", reason="Linux only")
def test_executor_dispatches_to_linux():
    """On Linux, executor._get_backend() should return a LinuxBackend instance."""
    from src.script.jsonl import TraceLogger
    from src.script.executor import Executor

    logger = TraceLogger(output=None)
    executor = Executor({"actions": []}, logger, dry_run=True)

    try:
        backend = executor._get_backend()
        from src.backends.linux import LinuxBackend
        assert isinstance(backend, LinuxBackend)
    except RuntimeError:
        pytest.skip("AT-SPI not available in headless WSL")


# ── Script validation with Linux-style selectors ──────────────────────

def test_validate_linux_script():
    """A script using Linux-appropriate selectors should validate."""
    from src.script.schema import validate_script, ScriptError

    script = {
        "exe": "/usr/bin/gedit",
        "actions": [
            {"type": "launch"},
            {"type": "find_window", "title_re": "gedit|Text Editor"},
            {
                "type": "click",
                "name": "New",
                "role": "button",
                "label": "new_doc"
            },
            {
                "type": "set_text",
                "role": "edit",
                "text_value": "Hello from Linux!",
                "label": "type_text"
            },
            {
                "type": "click",
                "name": "Save",
                "role": "button",
                "wait": "control_appear"
            },
            {"type": "close_app"}
        ]
    }

    try:
        actions = validate_script(script)
        assert len(actions) == 6
    except ScriptError as e:
        pytest.fail(f"Validation errors: {e}")


# ── Regression: launch with paths containing spaces ───────────────────

def test_launch_passes_exe_as_list(monkeypatch, tmp_path):
    """LinuxBackend.launch() must pass exe as a list (argv), not a shell string.

    The canonical catalog's exe is a multi-word command
    (``dotnet run --no-build --project /path/to/App.csproj``);
    launch() shell-splits it into argv and passes the list to
    Popen with shell=False. This is the contract the Windows
    backend and the schema agree on: exe is a command line, not
    a single executable path.

    This changed ``Popen([exe])`` to ``Popen(shlex.split(exe))``
    so multi-word commands work; the old contract (exe always a single
    path) was replaced by the argv-splitting contract. A path with
    spaces must be quoted (``shlex.split('"/path with spaces/app"')``)
    — the catalog's exe paths never have unquoted spaces.
    """
    import subprocess
    from src.backends.linux import LinuxBackend

    captured = {}

    class FakeProc:
        pid = 12345

    def fake_popen(args, **kwargs):
        # launch() calls list_desktop_windows() before and during
        # the launch poll loop, which calls subprocess.run (which
        # calls Popen) for xdotool. Only the app-launch Popen gets
        # env= in kwargs (the AVALONIA_ACCESSIBILITY launch_env).
        if "env" in kwargs:
            captured["args"] = args
            captured["kwargs"] = kwargs
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr("time.sleep", lambda _: None)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False

    # The launch sink proves its target is resolvable BEFORE it
    # crosses the spawn boundary - an ``OSError`` raised afterwards cannot
    # prove no child ran - so these argv fixtures name executables that
    # exist. The contract under test is argv shape rather than a shell
    # string, and it is unchanged; the fixtures simply no longer rely on a
    # program that was never there.
    real_bin = tmp_path / "bin"
    real_bin.mkdir()
    for name in ("dotnet", "my-app", "my app"):
        program = real_bin / name
        program.write_text("#!/bin/sh\nexit 0\n")
        os.chmod(program, 0o755)
    monkeypatch.setenv("PATH", f"{real_bin}{os.pathsep}{os.environ['PATH']}")
    my_app = str(real_bin / "my-app")
    my_app_with_space = str(real_bin / "my app")

    # A multi-word command (the canonical catalog's exe shape):
    # shell-split into argv, passed as a list with shell=False.
    with best_effort_operation("launch"):
        pid = backend.launch("dotnet run --project /home/app.csproj", wait=0.0)

    assert pid == 12345
    assert captured["args"] == [
        "dotnet", "run", "--project", "/home/app.csproj"
    ], f"expected argv list, got: {captured['args']!r}"
    assert captured["kwargs"].get("shell") is False

    # A quoted path with spaces is preserved as one argv element.
    captured.clear()
    with best_effort_operation("launch"):
        pid = backend.launch(f'"{my_app_with_space}"', wait=0.0)
    assert captured["args"] == [my_app_with_space], (
        f"expected argv list, got: {captured['args']!r}"
    )

    # Structured arguments: argv is [exe, *arguments] directly with no shell splitting.
    captured.clear()
    with best_effort_operation("launch"):
        pid = backend.launch(
            my_app,
            arguments=["--project", "/home/path with spaces/app.csproj", "-v"],
            wait=0.0,
        )
    assert pid == 12345
    assert captured["args"] == [
        my_app,
        "--project",
        "/home/path with spaces/app.csproj",
        "-v",
    ]
    assert backend._launch_argv == [
        my_app,
        "--project",
        "/home/path with spaces/app.csproj",
        "-v",
    ]
    assert (
        backend._pid_provenance["launch_argv"]
        == f"{my_app} --project /home/path with spaces/app.csproj -v"
    )


# ── cold-start AT-SPI wait ──────────────


def test_wait_for_atspi_ready_returns_immediately_on_appstate_node(monkeypatch):
    """The cold-start wait succeeds as soon as the walker sees the
    AppStateNode sentinel peer (its accessible name starts with the
    JSON prefix ``{"view":``).
    """
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)

    polls = {"n": 0}

    def fake_walk_tree_entries():
        polls["n"] += 1
        return [(None, "text", '{"view":"agent"}', "")]

    backend._walk_tree_entries = fake_walk_tree_entries
    monkeypatch.setattr("time.sleep", lambda _: None)
    # 5s budget — plenty for one poll that returns the AppStateNode.
    monkeypatch.setenv("VTCU_COLD_START_BUDGET", "5")

    backend._wait_for_atspi_ready()

    # Returned after the first poll — no need to keep waiting.
    assert polls["n"] == 1


def test_wait_for_atspi_ready_returns_on_stable_peer_count(monkeypatch):
    """Without an AppStateNode, success is "peer count stable and
    non-trivial across 2 consecutive polls ≥ 1s apart." The wait
    short-circuits as soon as both polls agree.
    """
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    polls = {"n": 0}

    def fake_walk_tree_entries():
        polls["n"] += 1
        # 100 peers, no AppStateNode. Two polls agree → ready.
        return [(None, "button", f"btn{i}", "") for i in range(100)]

    backend._walk_tree_entries = fake_walk_tree_entries
    monkeypatch.setattr("time.sleep", lambda _: None)
    monkeypatch.setenv("VTCU_COLD_START_BUDGET", "10")

    backend._wait_for_atspi_ready()

    # Stability is detected after 2 consecutive matching polls; the
    # first poll sets last_count, the second increments stable_polls
    # to 1, the third (count still equal) increments to 2 and
    # returns. The exact count is an implementation detail of the
    # settling window; what matters is that the wait short-circuits
    # rather than spinning to the budget.
    assert 2 <= polls["n"] <= 3, (
        f"expected 2 or 3 polls, got {polls['n']}; the stable-count "
        "branch should short-circuit"
    )


def test_wait_for_atspi_ready_returns_on_budget_exhaustion(monkeypatch, caplog):
    """When the budget is exhausted without an AppStateNode or
    stable count, the wait logs a warning and returns. The launch
    is not failed; the campaign runner's post-Step-1 diagnostic will
    name the real cause (e.g. no_match against an empty scene).
    """
    import logging
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    polls = {"n": 0}

    def fake_walk_tree_entries():
        polls["n"] += 1
        return []  # cold, empty

    backend._walk_tree_entries = fake_walk_tree_entries
    monkeypatch.setattr("time.sleep", lambda _: None)
    monkeypatch.setenv("VTCU_COLD_START_BUDGET", "0.5")

    with caplog.at_level(logging.WARNING, logger="src.backends.linux.windows"):
        backend._wait_for_atspi_ready()

    # The launch must NOT have hung; the wait must have returned.
    assert polls["n"] >= 1
    # The warning names the budget and the missing sentinel so the
    # operator knows what to tune.
    assert any("VTCU_COLD_START_BUDGET" in rec.message for rec in caplog.records)


def test_wait_for_atspi_ready_zero_budget_skips(monkeypatch):
    """``VTCU_COLD_START_BUDGET=0`` is the explicit "don't wait"
    knob — used by tests that don't care about AT-SPI readiness.
    The wait must return immediately without polling.
    """
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    polls = {"n": 0}

    def fake_walk_tree_entries():
        polls["n"] += 1
        return []

    backend._walk_tree_entries = fake_walk_tree_entries
    monkeypatch.setenv("VTCU_COLD_START_BUDGET", "0")

    backend._wait_for_atspi_ready()

    assert polls["n"] == 0


def test_launch_waits_for_atspi_after_x11_window_appears(monkeypatch):
    """End-to-end: once ``list_desktop_windows()`` reports a window
    owned by the launched pid, ``launch()`` must call
    ``_wait_for_atspi_ready()`` before returning. The X11-wait and
    the AT-SPI wait are sequential: a half-loaded tree at the
    boundary was the dominant cause of the t2 report's 22/22.
    """
    from src.backends.linux import LinuxBackend

    class FakeProc:
        pid = 12345

    def fake_popen(args, **kwargs):
        return FakeProc()

    monkeypatch.setattr("subprocess.Popen", fake_popen)
    monkeypatch.setattr("time.sleep", lambda _: None)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False

    # X11 immediately reports our pid owns a window.
    backend.list_desktop_windows = lambda: [{"window_id": "999"}]
    backend._pid_owns_window = lambda _wid: True

    cold_start_called = {"n": 0}

    def fake_wait():
        cold_start_called["n"] += 1

    backend._wait_for_atspi_ready = fake_wait
    monkeypatch.setenv("VTCU_COLD_START_BUDGET", "0")

    with best_effort_operation("launch"):
        pid = backend.launch("dotnet run", wait=0.0)

    assert pid == 12345
    assert cold_start_called["n"] == 1, (
        "launch() returned without waiting for the AT-SPI tree; the "
        "first resolve_query would no_match against an empty scene"
    )


def test_close_app_refuses_and_never_signals_a_process():
    """Terminating an application is not a Linux window close: no signal path.

    The backend used to SIGTERM (then SIGKILL) a launched or attached PID.
    That capability is withdrawn from ordinary close; the refusal must be
    pre-effect and must leave launch custody exactly as it found it.
    """
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import RouteUnavailableError

    calls = []

    class FakeProc:
        pid = 12345

        def poll(self):
            calls.append("poll")
            return None

        def terminate(self):
            calls.append("terminate")

        def kill(self):
            calls.append("kill")

        def wait(self, timeout):
            calls.append(("wait", timeout))
            return 0

    proc = FakeProc()
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 12345
    backend._launch_pid = 12345
    backend._proc = proc
    backend._window_id = 7
    backend._app_accessible = object()
    backend._app_accessibles = [object()]
    backend._walk_cache = []

    with best_effort_operation("close_launch") as context:
        with pytest.raises(RouteUnavailableError) as refused:
            backend.close_app()

    assert refused.value.outcome == "not_applied"
    assert refused.value.code == "route_unavailable"
    assert "close_window" in refused.value.route
    assert calls == []  # No poll, terminate, kill or wait: nothing was touched.
    assert context.execution.effects == []
    # Custody is neither cleared nor forged into a closed state.
    assert backend._proc is proc and backend._pid == 12345
    assert backend._launch_pid == 12345 and backend._window_id == 7


def test_close_app_refusal_needs_no_grant_and_records_nothing():
    """The refusal is unconditional: no admission, no effect, no state change."""
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import RouteUnavailableError

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 12345
    backend._window_id = 7

    for _ in range(2):  # Repeating the refusal is identical; nothing latches.
        with pytest.raises(RouteUnavailableError) as refused:
            backend.close_app()
        assert refused.value.outcome == "not_applied"
        assert backend._pid == 12345 and backend._window_id == 7


def test_find_window_uses_xdotool_pid_when_title_absent(monkeypatch):
    """PID-only attachment should focus a native X11 window when possible."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        if args == ("search", "--pid", "12345"):
            return "67890"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 12345
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    # A pid resolves only to its one VIEWABLE window (Gate 1): model it.
    monkeypatch.setattr(backend, "_window_map_state", lambda wid: "IsViewable")

    backend.find_window()

    assert backend.window_id == "67890"
    assert ("windowactivate", "67890") in calls
    assert ("windowfocus", "67890") in calls


def _no_xwininfo_tree(*args, **kwargs):
    """find_window strategy 2 shells out to xwininfo; keep tests hermetic."""
    raise OSError("no x server in test")


def test_find_window_prefers_window_owned_by_launched_pid(monkeypatch):
    """A leaked instance matching the title must not hijack the session.

    Regression: find_window adopted the first title-matching window, so a
    stale app from a killed run could shadow the freshly launched one — the
    leaked window carries no scenario environment, silently disabling
    scenario-dependent app behavior (e.g. the export hook).
    """
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "LeakSim"):
            return "111 222"
        if args in (("getwindowname", "111"), ("getwindowname", "222")):
            return "LeakSim"
        if args == ("getwindowpid", "111"):
            return "9999"  # leaked foreign instance
        if args == ("getwindowpid", "222"):
            return "12345"  # our launched process
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_proc_parent_pid", lambda pid: None)
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 12345
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._find_title_re = None

    backend.find_window(title_re="LeakSim")

    assert backend.window_id == "222"
    assert backend._pid == 12345
    assert backend._foreign_title_matches == [{"window_id": 111, "pid": 9999}]


def test_find_window_refuses_foreign_title_match_and_falls_back_to_pid(monkeypatch):
    """Only-foreign title matches must not be adopted; the pid anchor wins."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "LeakSim"):
            return "111"
        if args in (("getwindowname", "111"), ("getwindowname", "222")):
            return "LeakSim"
        if args == ("getwindowpid", "111"):
            return "9999"
        if args == ("search", "--pid", "12345"):
            return "222"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_proc_parent_pid", lambda pid: None)
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 12345
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._find_title_re = None
    # A pid resolves only to its one VIEWABLE window (Gate 1): model it.
    monkeypatch.setattr(backend, "_window_map_state", lambda wid: "IsViewable")

    backend.find_window(title_re="LeakSim")

    assert backend.window_id == "222"
    assert backend._foreign_title_matches == [{"window_id": 111, "pid": 9999}]


def test_find_window_error_names_refused_leaked_windows(monkeypatch):
    """A find defeated by leaked instances must say so in the error."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "LeakSim"):
            return "111"
        if args == ("getwindowname", "111"):
            return "LeakSim"
        if args == ("getwindowpid", "111"):
            return "9999"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_proc_parent_pid", lambda pid: None)
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 12345
    backend._launch_pid = 12345
    backend._prelaunch_window_ids = {111}
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._find_title_re = None

    with pytest.raises(RuntimeError, match="possible leaked app instance"):
        backend.find_window(title_re="LeakSim")


def test_find_window_without_pid_returns_same_title_ambiguity(monkeypatch):
    """Pure title attach never guesses among multiple native windows."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "LeakSim"):
            return "111 222"
        if args in (("getwindowname", "111"), ("getwindowname", "222")):
            return "LeakSim"
        if args == ("getwindowpid", "111"):
            return "9999"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._find_title_re = None

    with pytest.raises(RuntimeError, match="ambiguous title"):
        backend.find_window(title_re="LeakSim")

    assert backend.window_id is None
    assert [item["window_id"] for item in backend._ambiguous_title_matches] == [
        111,
        222,
    ]


def test_find_window_accepts_window_owned_by_child_process(monkeypatch):
    """Wrappers that spawn (not exec) the app still pass the ownership check."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "LeakSim"):
            return "111"
        if args == ("getwindowname", "111"):
            return "LeakSim"
        if args == ("getwindowpid", "111"):
            return "12400"  # child of the launched wrapper
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers, "_proc_parent_pid", lambda pid: {12400: 12345}.get(pid)
    )
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 12345
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._find_title_re = None

    backend.find_window(title_re="LeakSim")

    assert backend.window_id == "111"
    assert backend._foreign_title_matches == []


def test_proc_parent_pid_reads_real_proc():
    """The /proc parser must handle the real stat format (comm with spaces)."""
    from src.backends.linux import _proc_parent_pid

    if not Path("/proc").exists():
        pytest.skip("no /proc on this platform")
    parent = _proc_parent_pid(os.getpid())
    assert isinstance(parent, int) and parent > 0
    assert _proc_parent_pid(2**22) is None  # nonexistent pid


def test_visual_click_fallback_imports_project_vision_module(monkeypatch):
    """Regression: LinuxBackend fallback imports must use src.vision, not src.backends.vision."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend
    import src.vision as vision

    calls = []

    monkeypatch.setattr(
        vision,
        "find_visual_in",
        lambda *args, **kwargs: {"center_x": 12, "center_y": 14, "confidence": 0.89},
    )
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xdotool",
        lambda *args, check=False: calls.append(args) or "",
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    monkeypatch.setattr(
        backend,
        "_capture_window_screen",
        lambda: np.zeros((50, 50, 3), dtype=np.uint8),
    )

    with best_effort_operation("act", action_type="click"):
        method = backend._visual_click("template.png")

    assert method == "visual:0.89"
    assert ("mousemove", "12", "14") in calls
    assert ("click", "1") in calls


def test_unbound_visual_click_uses_broker_receipt_origin(monkeypatch):
    """An unbound match is translated using the capture receipt origin."""
    from types import SimpleNamespace
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend
    import src.vision as vision

    calls = []
    frame = np.full((50, 60, 3), 80, dtype=np.uint8)
    monkeypatch.setattr(
        vision,
        "find_visual_in",
        lambda *_args, **_kwargs: {
            "center_x": 12,
            "center_y": 14,
            "confidence": 0.91,
        },
    )
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xdotool",
        lambda *args, check=False: calls.append(args) or "",
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None
    monkeypatch.setattr(
        backend,
        "_window_geometry",
        lambda: (_ for _ in ()).throw(RuntimeError("stale geometry")),
    )
    monkeypatch.setattr(
        backend,
        "_capture_window_xwd",
        lambda: (_ for _ in ()).throw(RuntimeError("direct xwd failed")),
    )

    def broker_capture():
        backend._last_capture_result = SimpleNamespace(
            provider="xwd",
            frame_origin={"x": 300, "y": 200},
        )
        return frame

    monkeypatch.setattr(backend, "_capture_window_screen", broker_capture)

    with best_effort_operation("act", action_type="click"):
        method = backend._visual_click("template.png")

    assert method == "visual:0.91"
    assert ("mousemove", "312", "214") in calls


def test_scroll_at_current_position(monkeypatch):
    """scroll should send the correct xdotool wheel button repeatedly."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False

    with best_effort_operation("act", action_type="scroll"):
        method = backend.scroll(direction="down", amount=3)

    assert method == "xdotool"
    assert calls.count(("click", "5")) == 3


def test_scroll_all_directions(monkeypatch):
    """Each scroll direction maps to the expected xdotool button."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False

    expected = {
        "up": "4",
        "down": "5",
        "left": "6",
        "right": "7",
    }
    for direction, button in expected.items():
        calls.clear()
        with best_effort_operation("act", action_type="scroll"):
            backend.scroll(direction=direction, amount=2)
        assert calls.count(("click", button)) == 2, f"wrong clicks for {direction}"


def test_scroll_at_coords(monkeypatch):
    """scroll with coords should move the cursor before scrolling."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False

    with best_effort_operation("act", action_type="scroll"):
        backend.scroll(direction="up", amount=1, coords=[100, 200])

    assert ("mousemove", "100", "200") in calls
    assert ("click", "4") in calls


@pytest.mark.parametrize("provider_available", [True, False])
def test_semantic_scroll_uses_isolated_bounds_or_emits_no_input(monkeypatch, provider_available):
    """Parent-side AT-SPI is disabled; an unresolved target must never scroll elsewhere."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    class Client:
        def backend_call(self, *_args, **_kwargs):
            if not provider_available:
                raise RuntimeError("provider stopped")
            return {"x": 320, "y": 240}

    calls = []
    monkeypatch.setattr(linux_backend._helpers, "Atspi", None)
    monkeypatch.setattr(
        linux_backend._helpers, "_xdotool",
        lambda *args, **kwargs: calls.append(args) or "",
    )
    monkeypatch.delenv("VTCU_ATSPI_WORKER", raising=False)
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._a11y_client = Client()
    backend._atspi = True
    backend._platform_managed = False
    backend._window_id = 7
    backend._app_accessible = None
    backend._pid = 42
    backend.accessibility_process_pid = lambda: 42

    if provider_available:
        with best_effort_operation("act", action_type="scroll"):
            backend.scroll(direction="down", amount=1, role="pane")
        assert calls == [("mousemove", "320", "240"), ("click", "5")]
    else:
        with best_effort_operation("act", action_type="scroll"):
            with pytest.raises(RuntimeError, match="provider stopped"):
                backend.scroll(direction="down", amount=1, role="pane")
        assert calls == []


def test_type_text_multiline_uses_xclip_paste(monkeypatch):
    """Long or multiline text should paste through the clipboard.

    Regression for real Avalonia testing: xdotool's synthetic typing path is
    too slow and unreliable for multi-line firewall logs. The Linux backend
    should publish the text to xclip, paste with Ctrl+V, and report the method.
    """
    import io
    import subprocess
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = {}

    class CapturingStdin(io.StringIO):
        def close(self):
            calls["stdin_closed"] = True

    class FakeProc:
        def __init__(self):
            self.stdin = CapturingStdin()
            self._poll = None

        def wait(self, timeout=None):
            calls["wait_timeout"] = timeout
            self._poll = 0
            return 0

        def poll(self):
            return self._poll

        def terminate(self):
            calls["terminated"] = True
            self._poll = -15

    def fake_popen(args, **kwargs):
        calls["popen_args"] = args
        calls["popen_kwargs"] = kwargs
        proc = FakeProc()
        calls["proc"] = proc
        return proc

    def fake_xdotool(*args, check=False):
        calls["xdotool_args"] = args
        calls["xdotool_check"] = check
        return ""

    monkeypatch.setattr(linux_backend.shutil, "which", lambda name: "/usr/bin/xclip")
    monkeypatch.setattr(linux_backend._helpers, "_read_clipboard_text", lambda: "before")
    monkeypatch.setattr(
        linux_backend._helpers,
        "_restore_clipboard_text",
        lambda text: calls.update(restored=text) or True,
    )
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend.time, "sleep", lambda _: None)

    backend = LinuxBackend.__new__(LinuxBackend)
    text = "kernel: one\nkernel: two\n"

    with best_effort_operation("act", action_type="type_text"):
        method = backend.type_text(text)

    assert method == "xclip_paste:clipboard_restored"
    assert calls["popen_args"] == ["xclip", "-selection", "clipboard", "-loops", "1"]
    assert calls["popen_kwargs"]["stdin"] == subprocess.PIPE
    assert calls["popen_kwargs"]["text"] is True
    assert calls["proc"].stdin.getvalue() == text
    assert calls["stdin_closed"] is True
    assert calls["xdotool_args"] == ("key", "ctrl+v")
    assert calls["xdotool_check"] is True
    assert calls["wait_timeout"] == 2
    assert calls["restored"] == "before"
    assert "terminated" not in calls


def test_restore_clipboard_text_uses_detached_popen(monkeypatch):
    """_restore_clipboard_text must not wait on (or capture pipes from) xclip.

    Live regression: xclip forks to serve the selection in the
    background; the forked child inherits stdout/stderr pipes, so the old
    subprocess.run(capture_output=True, timeout=2) blocked for the full 2s
    and returned False even though the restore succeeded — every multiline
    paste paid a 2s stall and reported "xclip_paste" without
    ":clipboard_restored".
    """
    import io
    import subprocess
    from src.backends import linux as linux_backend

    calls = {}

    class CapturingStdin(io.StringIO):
        def close(self):
            calls["stdin_closed"] = True

    class FakeProc:
        def __init__(self):
            self.stdin = CapturingStdin()

    def fake_popen(args, **kwargs):
        calls["popen_args"] = args
        calls["popen_kwargs"] = kwargs
        return FakeProc()

    def forbidden_run(*args, **kwargs):
        raise AssertionError("subprocess.run must not be used for restore")

    monkeypatch.setattr(linux_backend.shutil, "which", lambda name: "/usr/bin/xclip")
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(subprocess, "run", forbidden_run)
    # The present state must prove ownership before a restore runs; here
    # the clipboard still serves the value this execution acquired.
    monkeypatch.setattr(
        linux_backend._helpers, "_clipboard_ownership_state", lambda: "original clipboard"
    )

    from src.platform import authority
    with best_effort_operation("act", action_type="type_text"):
        write = authority.require_effect(authority.CLIPBOARD_WRITE)
        write.applied()
        # The restore is the release of exactly the value THIS execution
        # wrote (cleanup ownership), writing back only the preimage that
        # write displaced; without that record it refuses.
        write.acquired("clipboard", "clipboard", state="original clipboard",
                       preimage="original clipboard")
        assert linux_backend._restore_clipboard_text("original clipboard") is True
    assert calls["popen_args"] == ["xclip", "-selection", "clipboard"]
    assert calls["popen_kwargs"]["stdin"] == subprocess.PIPE
    assert calls["popen_kwargs"]["text"] is True
    assert "capture_output" not in calls["popen_kwargs"]
    assert calls["stdin_closed"] is True

    # A write this execution did not record owns nothing: the restore is
    # refused as an unauthorized cleanup, naming the code.
    calls.clear()
    with best_effort_operation("act", action_type="type_text"):
        authority.require_effect(authority.CLIPBOARD_WRITE).applied()
        assert linux_backend._restore_clipboard_text("original clipboard") is False
        assert linux_backend._clipboard_restore_receipt()["code"] == "cleanup_unauthorized"
    assert "popen_args" not in calls

    # None means there was no readable text clipboard to restore.
    calls.clear()
    assert linux_backend._restore_clipboard_text(None) is False
    assert "popen_args" not in calls



def test_press_key_empty_raises():
    """press_key should raise when no key is provided."""
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    with pytest.raises(ValueError):
        backend.press_key("")


@pytest.mark.parametrize("bbox", [None, {"left": 0, "top": 0, "width": 20, "height": 20}])
@pytest.mark.parametrize("session_type", ["x11", "wayland"])
def test_failed_linux_capture_retires_previous_window_authority(bbox, session_type, monkeypatch):
    from unittest.mock import Mock

    from src.backends.linux import LinuxBackend
    from src.platform.contracts import CaptureUnavailableError, CaptureResult

    monkeypatch.setenv("XDG_SESSION_TYPE", session_type)
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None
    backend._atspi_window_title = "Pick Files"
    backend._last_capture_result = CaptureResult(
        provider="xshm_ctypes",
        frame=np.ones((20, 20, 3), dtype=np.uint8),
        frame_origin={"x": 1249, "y": 458},
    )
    # Even an available nonblack stream is not evidence of this native window.
    broker = backend._capture_broker = Mock()
    broker.capture_window.return_value = backend._last_capture_result
    broker.capture_region.return_value = backend._last_capture_result

    with pytest.raises(CaptureUnavailableError) as refused:
        backend.screenshot_region(bbox)
    assert refused.value.code == "native_window_capture_unavailable"
    broker.capture_window.assert_not_called()
    broker.capture_region.assert_not_called()

    assert backend.consume_capture_result() is None


@pytest.mark.parametrize(
    ("method", "args", "kwargs", "route"),
    [
        ("click_at", (595, 178), {"clicks": 2}, '{"type": "click"'),
        ("hover_at", (595, 178), {"move_delay": 0.1}, '{"type": "click"'),
        ("scroll", (), {"coords": [595, 178]}, "scroll_into_view"),
        ("drag", (595, 178, 610, 200), {}, '{"type": "click"'),
        ("control_coords", (), {"name": "vtcu-papers-navigation-files", "role": "table cell"}, '"name": "Open"'),
    ],
)
def test_native_wayland_pointer_refuses_before_any_global_input(
    monkeypatch, method, args, kwargs, route
):
    from src.backends.linux import LinuxBackend, _helpers
    from src.platform.contracts import InputError

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None
    backend._atspi_window_title = "Pick Files"
    dispatched = []
    monkeypatch.setattr(
        _helpers, "_xdotool", lambda *args, **kwargs: dispatched.append(args)
    )
    monkeypatch.setattr(
        _helpers, "_animated_move", lambda *args, **kwargs: dispatched.append(args)
    )
    monkeypatch.setattr("src.backends.linux.input.time.sleep", lambda _: None)

    with pytest.raises(InputError) as refused:
        getattr(backend, method)(*args, **kwargs)

    assert refused.value.outcome == "not_applied"
    assert dispatched == []
    # Every refusal on this attachment names the call that does work, as a
    # call shape rather than vocabulary: agents retried these primitives in
    # three consecutive rounds when the message only said what was missing.
    assert route in str(refused.value)


def test_native_wayland_click_on_zero_action_control_refuses_the_route(monkeypatch):
    """A chooser sidebar list item advertises no AT-SPI action; on native
    Wayland the coordinate tier that would follow cannot exist. It used to
    say "no bounding box" for a control whose bbox the agent had just read
    — the reason is the route, and the
    refusal names the AT-SPI call that does work."""
    from src.backends.linux import LinuxBackend, _helpers
    from src.platform.contracts import RouteUnavailableError

    class Acc:
        def get_role_name(self):
            return "list item"

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None
    backend._atspi_window_title = "Pick Files"
    monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: Acc())
    monkeypatch.setattr(LinuxBackend, "_authoritative_screen_bounds", lambda self, acc: None)
    monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 0)
    dispatched = []
    monkeypatch.setattr(_helpers, "_xdotool", lambda *a, **k: dispatched.append(a))

    with pytest.raises(RouteUnavailableError) as refused:
        backend.click(name="VulcansTrace-Computer-Use", role="list item")

    assert refused.value.outcome == "not_applied"
    assert "no bounding box" not in str(refused.value)
    assert '"select_row"' in refused.value.route
    assert dispatched == []



def test_click_at_uses_xdotool(monkeypatch):
    """click_at should move the mouse and click via xdotool."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append({"args": args, "check": check})
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    with best_effort_operation("act", action_type="click"):
        method = backend.click_at(150, 250)

    assert method == "xdotool"
    assert calls[0]["args"] == ("mousemove", "150", "250")
    assert calls[0]["check"] is True
    assert calls[1]["args"] == ("click", "1")
    assert calls[1]["check"] is True


def test_click_at_focuses_managed_window_before_pointer_action(monkeypatch):
    """Coordinate-backed clicks must not be ignored by an unfocused app."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append({"args": args, "check": check})
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = 67890
    with best_effort_operation("act", action_type="click"):
        method = backend.click_at(150, 250)

    assert method == "xdotool"
    assert [call["args"] for call in calls[:4]] == [
        ("windowactivate", "67890"),
        ("windowfocus", "67890"),
        ("mousemove", "150", "250"),
        ("click", "1"),
    ]
    assert calls[0]["check"] is False
    assert calls[1]["check"] is False


def test_click_with_coords_uses_click_at(monkeypatch):
    """click() with coords should route to click_at."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    with best_effort_operation("act", action_type="click"):
        method = backend.click(coords=[10, 20])

    assert method == "xdotool"
    assert ("mousemove", "10", "20") in calls
    assert ("click", "1") in calls


def test_click_with_region_only_uses_click_at(monkeypatch):
    """click() with region but no visual should click the region center."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    with best_effort_operation("act", action_type="click"):
        method = backend.click(region={"left": 100, "top": 50, "width": 40, "height": 30})

    # center = (120, 65)
    assert method == "xdotool"
    assert ("mousemove", "120", "65") in calls
    assert ("click", "1") in calls


def test_click_at_right_button_uses_button_three(monkeypatch):
    """click_at with button='right' issues xdotool button 3."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    with best_effort_operation("act", action_type="click"):
        method = backend.click_at(150, 250, button="right")

    assert method == "xdotool"
    assert ("click", "3") in calls
    assert ("click", "1") not in calls


def test_click_at_two_clicks_fires_twice(monkeypatch):
    """click_at with clicks=2 issues the click command twice."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    with best_effort_operation("act", action_type="click"):
        method = backend.click_at(150, 250, clicks=2)

    assert method == "xdotool"
    assert calls.count(("click", "1")) == 2


def test_ocr_click_uses_xdotool(monkeypatch):
    """ocr_click should find text, then click its center."""
    import numpy as np
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend
    import src.vision
    import src.vision.ocr as ocr_module

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    def fake_capture_xwd(**kwargs):
        return np.zeros((100, 200, 3), dtype=np.uint8)

    def fake_find_text(*args, **kwargs):
        return {
            "left": 40,
            "top": 20,
            "right": 80,
            "bottom": 40,
            "width": 40,
            "height": 20,
            "center_x": 60,
            "center_y": 30,
            "confidence": 0.95,
            "text": "Target",
        }

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(src.vision, "_capture_screen_xwd", fake_capture_xwd)
    monkeypatch.setattr(ocr_module, "find_text", fake_find_text)
    monkeypatch.setattr(
        LinuxBackend,
        "_window_geometry",
        lambda self: {"x": 10, "y": 5, "width": 200, "height": 100},
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None
    with best_effort_operation("act", action_type="click"):
        result = backend.ocr_click("Target", confidence=0.7)

    assert result["method"] == "ocr:0.95"
    assert result["center_x"] == 70  # 60 + geo.x
    assert result["center_y"] == 35  # 30 + geo.y
    assert ("mousemove", "70", "35") in calls
    assert ("click", "1") in calls


def test_hover_at_uses_xdotool(monkeypatch):
    """hover_at should move the mouse via xdotool without clicking."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append({"args": args, "check": check})
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    with best_effort_operation("act", action_type="hover"):
        method = backend.hover_at(150, 250)

    assert method == "xdotool"
    assert calls == [{"args": ("mousemove", "150", "250"), "check": True}]


def test_hover_with_coords_uses_hover_at(monkeypatch):
    """hover() with coords should route to hover_at."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    with best_effort_operation("act", action_type="hover"):
        method = backend.hover(coords=[10, 20])

    assert method == "xdotool"
    assert ("mousemove", "10", "20") in calls
    assert ("click", "1") not in calls


def test_hover_text_uses_xdotool(monkeypatch):
    """hover_text should find text and move the cursor (not click)."""
    import numpy as np
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend
    import src.vision
    import src.vision.ocr as ocr_module

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    def fake_capture_xwd(**kwargs):
        return np.zeros((100, 200, 3), dtype=np.uint8)

    def fake_find_text(*args, **kwargs):
        return {
            "left": 40,
            "top": 20,
            "right": 80,
            "bottom": 40,
            "width": 40,
            "height": 20,
            "center_x": 60,
            "center_y": 30,
            "confidence": 0.95,
            "text": "Target",
        }

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(src.vision, "_capture_screen_xwd", fake_capture_xwd)
    monkeypatch.setattr(ocr_module, "find_text", fake_find_text)
    monkeypatch.setattr(
        LinuxBackend,
        "_window_geometry",
        lambda self: {"x": 10, "y": 5, "width": 200, "height": 100},
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None
    with best_effort_operation("act", action_type="hover"):
        result = backend.hover_text("Target", confidence=0.7, offset={"x": 0, "y": -5})

    assert result["method"] == "ocr:0.95"
    assert result["center_x"] == 70
    assert result["center_y"] == 30  # 30 + geo.y - 5
    assert ("mousemove", "70", "30") in calls
    assert ("click", "1") not in calls


# ── Regression: BFS in _find_controls must use deque, not list.pop(0) ─

def test_find_controls_uses_deque_bfs(monkeypatch):
    """_find_controls must use collections.deque.popleft(), not list.pop(0).

    Regression for: list.pop(0) shifts every remaining element on each call,
    making BFS O(n²) in queue operations alone. For trees with 500+ controls
    (common for complex WPF/Electron apps on Linux via AT-SPI), this is
    noticeable. deque.popleft() is O(1).

    This test verifies:
      1. BFS still walks in correct level-order (BFS, not DFS).
      2. A tree with 600 nodes completes and finds the right control.
      3. The implementation actually uses deque (static source check).
    """
    import inspect
    from collections import deque
    from src.backends.linux import LinuxBackend

    # (3) Source check: the BFS walk (now in _walk_tree_entries, with
    # _find_controls as the cached filter over it) must use deque.
    src = inspect.getsource(LinuxBackend._walk_tree_entries)
    assert "deque" in src, "_walk_tree_entries must use collections.deque for BFS"
    assert ".pop(0)" not in src, "_walk_tree_entries must not use list.pop(0)"

    # Synthetic AT-SPI-like tree: 1 root + 30 children × 20 grandchildren = 601 nodes.
    class FakeNode:
        def __init__(self, name, role, children=None, auto_id=""):
            self._name = name
            self._role = role
            self._children = children or []
            self._auto_id = auto_id

        def get_name(self): return self._name
        def get_role_name(self): return self._role
        def get_child_count(self): return len(self._children)
        def get_child_at_index(self, i): return self._children[i]

    def _make_auto_id(node):
        return node._auto_id

    grandchildren = [
        FakeNode(f"g{i}", "push button", auto_id=f"g{i}")
        for i in range(20)
    ]
    children = [
        FakeNode(f"c{i}", "page tab", children=grandchildren, auto_id=f"c{i}")
        for i in range(30)
    ]
    root = FakeNode("root", "window", children=children, auto_id="root")
    # Sanity: 1 + 30 + 600 = 631 nodes (grandchildren shared by reference,
    # but BFS visits 631 times — the perf-relevant number for pop() cost).
    total = 1 + len(children) + sum(len(c._children) for c in children)
    assert total == 631

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    monkeypatch.setattr(backend, "_get_roots", lambda: [root])

    # Patch _get_automation_id in discover.linux (the import target).
    import src.discover.linux as discover_linux
    monkeypatch.setattr(discover_linux, "_get_automation_id", _make_auto_id)

    # Find a specific auto_id — should be the single matching grandchild,
    # visited 30 times (once per parent that shares it).
    matches = backend._find_controls(automation_id="g15")
    assert len(matches) == 30, (
        f"g15 is shared by 30 parents; BFS should visit it 30 times, "
        f"got {len(matches)}"
    )
    assert all(m._auto_id == "g15" for m in matches)

    # Find by auto_id at level 1 — exactly 1 visit per child.
    matches = backend._find_controls(automation_id="c15")
    assert len(matches) == 1
    assert matches[0]._auto_id == "c15"


# ── Regression: _get_control_info must call _get_states exactly once ──

def test_get_control_info_calls_states_once(monkeypatch):
    """_get_control_info must cache _get_states in a local variable.

    Regression for: states field and enabled check both invoked
    _get_states(acc), doubling the AT-SPI state-set iteration cost
    per control. Across a 500-control snapshot that's 500 unnecessary
    walks of _STATE_NAMES with getattr + state_set.contains each.
    """
    from src.backends.linux import LinuxBackend
    import src.backends.linux as linux_backend_module
    import src.discover.linux as discover_linux

    call_count = {"states": 0}
    real_states = discover_linux._get_states

    def counting_states(acc):
        call_count["states"] += 1
        return real_states(acc)

    # Patch the symbol the import line inside _get_control_info resolves to.
    monkeypatch.setattr(
        discover_linux, "_get_states", counting_states
    )

    class FakeAcc:
        def get_name(self): return "btn1"
        def get_role_name(self): return "push button"

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False

    info = backend._get_control_info(FakeAcc())

    assert call_count["states"] == 1, (
        f"_get_states should be called exactly once per _get_control_info, "
        f"got {call_count['states']}"
    )
    # Sanity: enabled correctly derived from the cached list
    assert info["states"] == info["states"]  # tautology, just to use info
    assert isinstance(info["enabled"], bool)


def test_get_control_info_reports_emptied_editable_as_readable_empty(monkeypatch):
    """An editable whose Text interface holds zero characters reads back as
    ``text == ""`` so a clearing write can be verified; a zero-count label
    stays unreadable."""
    from src.backends.linux import LinuxBackend
    import src.backends.linux.atspi as atspi_module
    import src.discover.linux as discover_linux

    class Acc:
        def __init__(self, role, states):
            self._role, self._states = role, states
        def get_name(self): return "Search Agent commands"
        def get_role_name(self): return self._role
        def get_value(self): return None

    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: acc._states)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc: "")
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc: {})
    monkeypatch.setattr(atspi_module._helpers, "_text_character_count", lambda acc: 0)
    backend = LinuxBackend.__new__(LinuxBackend)

    edit = backend._get_control_info(Acc("text", ["editable", "enabled"]))
    label = backend._get_control_info(Acc("label", ["enabled"]))

    assert edit["text"] == ""
    assert "text" not in label



# ── Stale window ID auto-retry ────────────────────────────────────────


def test_find_window_stores_title_re_for_refresh(monkeypatch):
    """find_window caches the title pattern for the stale-window recovery."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--pid", "12345"):
            return "67890"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 12345
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._find_title_re = None
    # A pid resolves only to its one VIEWABLE window (Gate 1): model it.
    monkeypatch.setattr(backend, "_window_map_state", lambda wid: "IsViewable")

    backend.find_window(title_re="MyApp")

    assert backend._find_title_re == "MyApp"


def test_capture_window_screen_retries_on_stale_window(monkeypatch):
    """The broker delegates its xwd fallback to stale-window recovery."""
    from src.backends.linux import LinuxBackend
    import numpy as np

    def succeeding_xwd(self):
        return np.full((8, 9, 3), 80, dtype=np.uint8)

    monkeypatch.setattr(LinuxBackend, "_capture_window_xwd", succeeding_xwd)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 12345
    backend._window_id = 11111
    backend._app_accessible = None
    backend._atspi = False
    backend._find_title_re = "MyApp"
    broker = backend.capture_broker
    broker._providers = ["mss", "xwd"]
    monkeypatch.setattr(
        broker,
        "_capture_mss_full",
        lambda: (_ for _ in ()).throw(
            RuntimeError("mss unavailable")
        ),
    )

    result = backend._capture_window_screen()

    assert result.shape == (8, 9, 3)
    assert backend.consume_capture_result().provider == "xwd"


def test_capture_window_xwd_uses_stored_title_re_not_hardcoded(monkeypatch):
    """_capture_window_xwd must use _find_title_re, not a hardcoded 'VulcansTrace'
    - in the one case a title search still runs: no window attached yet."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend
    import src.vision as vision

    find_calls = []

    monkeypatch.setattr(
        vision,
        "_capture_screen_xwd",
        lambda **kw: (_ for _ in ()).throw(RuntimeError("stale")),
    )

    def fake_find_window(self, **kwargs):
        find_calls.append(kwargs.get("title_re", ""))

    monkeypatch.setattr(LinuxBackend, "find_window", fake_find_window)
    monkeypatch.setattr(linux_backend._helpers, "_xdotool", lambda *a, check=False: "")
    monkeypatch.setattr("time.sleep", lambda _: None)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._find_title_re = "CustomApp"

    try:
        backend._capture_window_xwd()
    except RuntimeError:
        pass

    assert len(find_calls) == 1
    assert find_calls[0] == "CustomApp", (
        f"Expected _capture_window_xwd to call find_window with 'CustomApp', "
        f"got {find_calls[0]!r}"
    )


# ── Tree-walk cache ────────────────────────────────────────────────

def test_find_controls_reuses_cached_tree_within_ttl(monkeypatch):
    """A full AT-SPI walk costs tens of seconds on large trees; repeated
    finds inside the TTL must reuse the flattened tree."""
    import time
    from src.backends.linux import LinuxBackend

    class FakeNode:
        def __init__(self, name, role, children=None, auto_id=""):
            self._name = name
            self._role = role
            self._children = children or []
            self._auto_id = auto_id

        def get_name(self): return self._name
        def get_role_name(self): return self._role
        def get_child_count(self): return len(self._children)
        def get_child_at_index(self, i): return self._children[i]

    root = FakeNode("root", "window", children=[
        FakeNode("Alpha", "push button", auto_id="a"),
        FakeNode("Beta", "push button", auto_id="b"),
    ])

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._walk_cache = None
    walks = []
    monkeypatch.setattr(backend, "_get_roots", lambda: walks.append(1) or [root])
    import src.discover.linux as discover_linux
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda n: n._auto_id)

    assert len(backend._find_controls(name="Alpha")) == 1
    assert len(backend._find_controls(automation_id="b")) == 1
    assert len(walks) == 1, "second find within TTL must reuse the cached walk"

    # Expired cache re-walks.
    backend._walk_cache = (time.monotonic() - 60, backend._walk_cache[1])
    assert len(backend._find_controls(name="Beta")) == 1
    assert len(walks) == 2


def test_find_window_invalidates_tree_cache(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = "stale-app"
    backend._atspi = False
    backend._find_title_re = None
    backend._walk_cache = (0.0, [("cached-entry", "push button", "Old", "")])

    monkeypatch.setattr(
        linux_backend._helpers, "_xdotool",
        lambda *args, check=False: "6291471" if "search" in args else "",
    )

    backend.find_window(title_re="VulcansTrace")

    assert backend._walk_cache is None


def test_invalidate_caches_drops_walk_cache():
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = (0.0, [("entry", "push button", "Old", "")])
    backend._app_accessibles = ["stale"]

    backend.invalidate_caches()

    assert backend._walk_cache is None
    assert backend._app_accessibles is None


def test_xwininfo_geometry_parses_client_area(monkeypatch):
    """xwininfo reports the true client origin, not the decorated origin."""
    from src.backends import linux as linux_backend

    sample = (
        "\n"
        "xwininfo: Window id: 0x5000026 \"VulcansTrace\"\n"
        "  Absolute upper-left X:  386\n"
        "  Absolute upper-left Y:  197\n"
        "  Relative upper-left X:  38\n"
        "  Relative upper-left Y:  59\n"
        "  Width: 1800\n"
        "  Height: 1100\n"
    )
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo", lambda *a, **kw: sample)

    geo = linux_backend._xwininfo_geometry("0x5000026")
    assert geo == {"x": 386, "y": 197, "width": 1800, "height": 1100}


def test_xwininfo_geometry_returns_none_on_failure(monkeypatch):
    from src.backends import linux as linux_backend

    monkeypatch.setattr(
        linux_backend._helpers, "_xwininfo",
        lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("no display"))
    )
    assert linux_backend._xwininfo_geometry("123") is None


def test_select_combo_invalidates_cache_after_opening_popup(monkeypatch):
    """The popup poll must see list items that appeared after the click,
    not the pre-click cached tree."""
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = (0.0, [("cached", "combo box", "Severity", "")])
    monkeypatch.setattr(backend, "_find_single", lambda **kw: object())
    monkeypatch.setattr(backend, "_get_control_info", lambda acc: {"expanded": False})
    clicks = []
    monkeypatch.setattr(
        backend, "click_at", lambda x, y: clicks.append((x, y)) or "xdotool"
    )
    item = _NamedItem("High")
    monkeypatch.setattr(backend, "_scoped_discovery", lambda parent, role, name=None: ([item], []))
    monkeypatch.setattr(
        backend, "_invoke_accessible_action", lambda acc, preferred, **kw: "atspi_action"
    )
    monkeypatch.setattr(
        backend,
        "_authoritative_screen_bounds",
        lambda acc: {"left": 0, "top": 0, "width": 100, "height": 30},
    )

    method = backend.select_combo(value="High", name="Severity")

    assert method == "atspi_action"
    assert clicks, "popup should have been opened with a click"
    assert backend._walk_cache is None


def _combo_popup_fakes(monkeypatch, descendants):
    """Shared fakes for select_combo Tier-2 popup tests. ``descendants`` is
    the combo's own subtree lookup (the only place options are
    resolved); the walk is reported complete."""
    from src.backends.linux import LinuxBackend

    combo = object()
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_find_single", lambda **kw: combo)
    monkeypatch.setattr(backend, "_get_control_info", lambda acc: {"expanded": True})
    monkeypatch.setattr(backend, "_scoped_discovery",
                        lambda parent, role, name=None: (descendants(parent, role, name), []))
    invoked = []
    monkeypatch.setattr(
        backend,
        "_invoke_accessible_action",
        lambda acc, preferred, **kw: invoked.append(acc) or "atspi_action",
    )
    return backend, combo, invoked


def test_select_combo_refuses_two_equally_matching_options(monkeypatch):
    """Two options of the combo carrying the requested label are two
    recipients; proximity never picks one."""
    import pytest
    from src.platform.contracts import InputError

    first, second = _NamedItem("Agent"), _NamedItem("Agent")
    backend, _combo, invoked = _combo_popup_fakes(
        monkeypatch, lambda parent, role, name=None: [first, second]
    )
    monkeypatch.setattr(
        backend, "_authoritative_screen_bounds",
        lambda acc: {"left": 100, "top": 100, "width": 120, "height": 30},
    )

    with pytest.raises(InputError) as refused:
        backend.select_combo(value="Agent", name="Some combo", role="combo box")

    assert refused.value.outcome == "not_applied"
    assert invoked == []


def test_select_combo_polls_at_least_twice_before_failing(monkeypatch):
    """A cold-cache walk can outlive the 3s deadline alone; the popup poll
    must still run at least twice."""
    calls = []
    backend, _combo, _invoked = _combo_popup_fakes(
        monkeypatch, lambda parent, role, name=None: calls.append(1) or []
    )
    monkeypatch.setattr(
        backend,
        "_authoritative_screen_bounds",
        lambda acc: {"left": 0, "top": 0, "width": 100, "height": 30},
    )

    import pytest
    from src.platform.contracts import InputError

    with pytest.raises(InputError, match="Could not select"):
        backend.select_combo(value="Missing", name="Some combo", role="combo box")

    assert len(calls) >= 2


def test_set_text_long_text_uses_clipboard_paste(monkeypatch):
    """Long/multiline text must go through clipboard paste; xdotool type
    would exceed the subprocess timeout."""
    import io
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    class FakeAcc:
        def get_text(self):
            raise RuntimeError("no text iface")

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_find_single", lambda **kw: FakeAcc())

    import src.backends.linux as linux_module
    class _FakeCoordType:
        SCREEN = 0
        WINDOW = 1

    monkeypatch.setattr(
        linux_module._helpers, "Atspi",
        type("FakeAtspi", (), {"CoordType": _FakeCoordType}),
    )
    monkeypatch.setattr(
        linux_module._helpers, "_component_is_focused", lambda acc: True
    )
    import src.discover.linux as discover_linux

    monkeypatch.setattr(
        discover_linux, "_get_bounds",
        lambda acc, **kw: {"left": 10, "top": 10, "width": 100, "height": 30},
    )
    monkeypatch.setattr(backend, "_fresh_window_geometry",
                        lambda: {"x": 0, "y": 0, "width": 1920, "height": 1080})

    keys = []
    monkeypatch.setattr(
        linux_backend._helpers, "_xdotool",
        lambda *args, check=False: keys.append(args) or "",
    )
    monkeypatch.setattr(linux_backend.shutil, "which", lambda name: "/usr/bin/xclip")
    # The clipboard read is deterministic: the value the paste path reads
    # back at restore time is the very text we are about to write and own,
    # so the owned restore applies instead of a host-clipboard accident.
    monkeypatch.setattr(
        linux_backend._helpers, "_read_clipboard_text", lambda: long_text
    )
    monkeypatch.setattr(
        linux_backend._helpers, "_clipboard_ownership_state", lambda: long_text
    )

    pasted = {}

    class FakeProc:
        def __init__(self, cmd, stdin=None, text=None):
            self.stdin = io.StringIO()
            self._poll = None

        def wait(self, timeout=None):
            self._poll = 0
            return 0

        def poll(self):
            return 0 if self._poll is not None else None

        def terminate(self):
            self._poll = 0

    def fake_popen(cmd, stdin=None, text=None):
        proc = FakeProc(cmd, stdin=stdin, text=text)
        orig_write = proc.stdin.write

        def capture(value):
            pasted["text"] = value
            return orig_write(value)

        proc.stdin.write = capture
        return proc

    monkeypatch.setattr(linux_backend.subprocess, "Popen", fake_popen)

    long_text = "line one\n" + "x" * 500
    with best_effort_operation("act", action_type="set_text"):
        method = backend.set_text(text=long_text, name="Some Input")

    # The paste path owns the value it wrote, so the restore succeeds and is
    # reported in the method string.
    assert method == "xclip_paste:clipboard_restored"
    assert pasted["text"] == long_text
    assert ("key", "ctrl+a") in keys
    assert ("key", "Delete") in keys
    assert ("key", "ctrl+v") in keys
    assert not any(args[0] == "type" for args in keys), "must not xdotool-type long text"




def test_focus_prefers_unbound_atspi_component_shape(monkeypatch):
    """GIR accessibles focus through Atspi.Component.grab_focus(acc)."""
    from src.backends import linux as linux_module
    from src.backends.linux import LinuxBackend

    accessible = object()
    focused = []

    def fake_grab_focus(acc):
        focused.append(acc)
        return True

    monkeypatch.setattr(
        linux_module._helpers, "_component_grab_focus", fake_grab_focus
    )
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_find_single", lambda **kw: accessible)

    method = backend.focus(name="Some Input", role="edit")

    assert method == "atspi_focus"
    assert focused == [accessible]


def test_semantic_only_focus_never_falls_back_to_coordinates(monkeypatch):
    from src.backends import linux as linux_module
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_find_single", lambda **kw: object())
    monkeypatch.setattr(
        linux_module._helpers, "_component_grab_focus", lambda _acc: False
    )
    backend.click_at = lambda *args, **kwargs: pytest.fail(
        "semantic-only focus must not dispatch a coordinate click"
    )

    method = backend.focus(
        name="Some Input", role="edit", semantic_only=True
    )

    assert method == "atspi_focus_unavailable"


def test_read_value_text_prefers_value_iface():
    """The Value interface wins when a control exposes both."""
    from src.backends.linux import LinuxBackend

    class FakeValue:
        def get_current_value(self):
            return 3.0

    class FakeAcc:
        def get_value(self):
            return FakeValue()

        def get_text(self):
            raise AssertionError("text iface must not be read when value exists")

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._read_value_text(FakeAcc(), delay=0) == "3.0"


def test_read_value_text_retries_transient_failure():
    """A flaky D-Bus read is retried before giving up."""
    from src.backends.linux import LinuxBackend

    class FakeText:
        character_count = 5

        def get_text(self, start, end):
            return "hello"

    attempts = []

    class FakeAcc:
        def get_value(self):
            return None

        def get_text(self):
            attempts.append(1)
            if len(attempts) == 1:
                raise RuntimeError("dbus timeout")
            return FakeText()

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._read_value_text(FakeAcc(), attempts=3, delay=0) == "hello"
    assert len(attempts) >= 2


def test_read_value_text_returns_none_when_unreadable():
    """Genuinely unreadable controls report None after all attempts."""
    from src.backends.linux import LinuxBackend

    class FakeAcc:
        def get_value(self):
            return None

        def get_text(self):
            raise RuntimeError("no text iface")

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._read_value_text(FakeAcc(), attempts=2, delay=0) is None


def test_set_value_text_path_returns_method_and_readback(monkeypatch):
    """set_value reports the write method plus a same-accessible read-back."""
    from src.backends.linux import LinuxBackend

    class FakeText:
        character_count = 5

        def get_text(self, start, end):
            return "hello"

    class FakeAcc:
        def get_value(self):
            return None

        def get_text(self):
            return FakeText()

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_find_single", lambda **kw: FakeAcc())
    monkeypatch.setattr(backend, "set_text", lambda text="", **kw: "atspi_editable_text")

    result = backend.set_value(value="hello", name="Some Input")

    assert result == {"method": "atspi_editable_text", "read_back": "hello"}


def test_set_value_numeric_path_returns_method_and_readback(monkeypatch):
    """The Value-interface write path also returns a read-back."""
    from src.backends.linux import LinuxBackend

    class FakeValue:
        def __init__(self):
            self.current = 0.0

        def set_current_value(self, v):
            self.current = v

        def get_current_value(self):
            return self.current

    fake_value = FakeValue()

    class FakeAcc:
        def get_value(self):
            return fake_value

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_find_single", lambda **kw: FakeAcc())

    with best_effort_operation("act", action_type="set_value"):
        result = backend.set_value(value=3, automation_id="Slider")

    assert result == {"method": "atspi_value", "read_back": "3.0"}
    assert fake_value.current == 3


def test_text_character_count_modern_shape():
    """pyatspi ≥ 2.46 mixes Text into the Accessible (get_character_count)."""
    from src.backends.linux import _text_character_count

    class FakeAcc:
        def get_character_count(self):
            return 8

    assert _text_character_count(FakeAcc()) == 8


def test_text_character_count_legacy_shape():
    """Older pyatspi returns a separate Text object from get_text()."""
    from src.backends.linux import _text_character_count

    class FakeText:
        character_count = 5

    class FakeAcc:
        def get_text(self):
            return FakeText()

    assert _text_character_count(FakeAcc()) == 5


def test_text_character_count_none_when_unreadable():
    from src.backends.linux import _text_character_count

    class FakeAcc:
        def get_text(self):
            raise RuntimeError("no text iface")

    assert _text_character_count(FakeAcc()) is None


def test_text_read_modern_shape(monkeypatch):
    """pyatspi ≥ 2.46: the bound get_text(start, end) collides with a
    deprecated zero-arg shim, so the unbound interface call is used."""
    from types import SimpleNamespace
    from src.backends import linux as linux_backend
    from src.backends.linux import _text_read

    fake_atspi = SimpleNamespace(
        Text=SimpleNamespace(get_text=lambda acc, start, end: "ENG-FLAG")
    )
    monkeypatch.setattr(linux_backend._helpers, "Atspi", fake_atspi)

    class FakeAcc:
        def get_text(self):
            raise AssertionError("legacy shape must not be tried first")

    assert _text_read(FakeAcc(), 0, 8) == "ENG-FLAG"


def test_text_read_legacy_shape(monkeypatch):
    """When the unbound interface call fails (old pyatspi / non-GI fake),
    the legacy separate-Text-object shape is used."""
    from types import SimpleNamespace
    from src.backends import linux as linux_backend
    from src.backends.linux import _text_read

    def broken_unbound(acc, start, end):
        raise TypeError("not a GI accessible")

    fake_atspi = SimpleNamespace(Text=SimpleNamespace(get_text=broken_unbound))
    monkeypatch.setattr(linux_backend._helpers, "Atspi", fake_atspi)

    class FakeText:
        def get_text(self, start, end):
            return "hello"

    class FakeAcc:
        def get_text(self):
            return FakeText()

    assert _text_read(FakeAcc(), 0, 5) == "hello"


def test_discover_get_text_content_modern_shape(monkeypatch):
    """discover._get_text_content must use the backend's shape-agnostic
    helpers, not the dead legacy-only path it had before."""
    from types import SimpleNamespace
    from src.backends import linux as linux_backend
    from src.discover.linux import _get_text_content

    fake_atspi = SimpleNamespace(
        Text=SimpleNamespace(get_text=lambda acc, start, end: "hello world")
    )
    monkeypatch.setattr(linux_backend._helpers, "Atspi", fake_atspi)

    class FakeAcc:
        def get_character_count(self):
            return 11

        def get_text(self):
            raise AssertionError("legacy shape must not be tried")

    assert _get_text_content(FakeAcc()) == "hello world"


def test_discover_get_text_content_none_when_empty():
    from src.discover.linux import _get_text_content

    class FakeAcc:
        def get_character_count(self):
            return 0

    assert _get_text_content(FakeAcc()) is None


def test_get_automation_id_dict_attributes():
    """pyatspi ≥ 2.46 returns a dict from get_attributes(), not a
    semicolon-delimited string."""
    from src.discover.linux import _get_automation_id

    class FakeAcc:
        def get_attributes(self):
            return {"id": "SaveButton", "toolkit": "Avalonia"}

    assert _get_automation_id(FakeAcc()) == "SaveButton"


def test_get_automation_id_legacy_string_attributes():
    """Older pyatspi returns 'key:val;key:val' strings."""
    from src.discover.linux import _get_automation_id

    class FakeAcc:
        def get_attributes(self):
            return "id:SaveButton;toolkit:GTK"

    assert _get_automation_id(FakeAcc()) == "SaveButton"


def test_get_automation_id_no_match_falls_through():
    from src.discover.linux import _get_automation_id

    class FakeAcc:
        def get_attributes(self):
            return {"toolkit": "Avalonia"}

        def get_id(self):
            return 0

    assert _get_automation_id(FakeAcc()) == ""


def test_read_value_text_modern_shape(monkeypatch):
    """End-to-end read-back through the pyatspi ≥ 2.46 Text shape — the
    shape the live Avalonia box actually has (was silently broken)."""
    from types import SimpleNamespace
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    fake_atspi = SimpleNamespace(
        Text=SimpleNamespace(get_text=lambda acc, start, end: "ENG-FLAG")
    )
    monkeypatch.setattr(linux_backend._helpers, "Atspi", fake_atspi)

    class FakeAcc:
        def get_value(self):
            return None

        def get_character_count(self):
            return 8

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._read_value_text(FakeAcc(), delay=0) == "ENG-FLAG"


def test_window_xprops_parses_modal_and_transient_for(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: (
            "_NET_WM_STATE(ATOM) = _NET_WM_STATE_MODAL, _NET_WM_STATE_SKIP_TASKBAR\n"
            "WM_TRANSIENT_FOR(WINDOW): window id # 0x3a00007"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    props = backend._window_xprops(67890)

    assert props == {"modal": True, "transient_for": 0x3A00007, "window_type": None, "pid": None}


def test_window_xprops_absent_properties_return_defaults(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: (
            "_NET_WM_STATE:  not found.\nWM_TRANSIENT_FOR:  not found."
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_xprops(67890) == {
        "modal": False,
        "transient_for": None,
        "window_type": None,
        "pid": None,
    }


def test_window_xprops_xprop_failure_returns_defaults(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def boom(*args, check=False):
        raise RuntimeError("BadWindow")

    monkeypatch.setattr(linux_backend._helpers, "_xprop", boom)

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_xprops(67890) == {
        "modal": False,
        "transient_for": None,
        "window_type": None,
        "pid": None,
    }


def test_window_xprops_parses_pid(monkeypatch):
    """_NET_WM_PID rides the same exec xprops already paid for."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: (
            "_NET_WM_STATE:  not found.\n"
            "_NET_WM_PID(CARDINAL) = 558101"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_xprops(67890)["pid"] == 558101


def test_describe_window_prefers_xprops_pid_over_getwindowpid(monkeypatch):
    """A window carrying _NET_WM_PID skips the xdotool getwindowpid exec."""
    from src.backends import linux as linux_backend

    def boom(*args, **kwargs):
        raise AssertionError(
            f"per-window probe ran although facts were already known: {args}"
        )

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", boom)
    tree = {
        111: {
            "title": "Main",
            "geometry": {"x": 0, "y": 0, "width": 400, "height": 300},
        }
    }
    backend = _make_bare_backend()
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda _wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
            "pid": 558101,
        },
    )
    monkeypatch.setattr(backend, "_window_pid", boom)

    item = backend._describe_window(111, active="", stacking={}, tree=tree)

    assert item["pid"] == 558101
    assert item["pid_source"] == "x11"


def test_root_window_state_parses_active_and_stacking(monkeypatch):
    """One xprop exec yields the active window and the stacking map."""
    from src.backends import linux as linux_backend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: (
            "_NET_ACTIVE_WINDOW(WINDOW): window id # 0x5000022\n"
            "_NET_CLIENT_LIST_STACKING(WINDOW): window id # "
            "0x6f, 0xde"
        ),
    )

    active, stacking = linux_backend._helpers._root_window_state()

    assert active == str(0x5000022)
    assert stacking == {0x6F: 0, 0xDE: 1}


def test_root_window_state_unparseable_yields_empty(monkeypatch):
    """Garbage or atom-free output yields ("", {}) for the legacy fallback."""
    from src.backends import linux as linux_backend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: "_NET_WM_STATE:  not found.",
    )

    assert linux_backend._helpers._root_window_state() == ("", {})


def test_list_windows_uses_merged_root_probe(monkeypatch):
    """The pid-scoped listing resolves active+stacking from one root exec."""
    from src.backends import linux as linux_backend

    def boom(*args, **kwargs):
        raise AssertionError(
            "legacy per-query root probe ran although merged state parsed"
        )

    monkeypatch.setattr(
        linux_backend._helpers,
        "_root_window_state",
        lambda: ("111", {111: 0}),
    )
    monkeypatch.setattr(
        linux_backend._helpers, "_window_stacking_order", boom
    )

    def fake_xdotool(*args, check=False):
        if args == ("search", "--pid", "42"):
            return "111"
        raise AssertionError(f"unexpected xdotool exec: {args}")

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo_window_tree",
        lambda: {
            111: {
                "title": "Main",
                "geometry": {"x": 0, "y": 0, "width": 800, "height": 600},
            }
        },
    )
    backend = _make_bare_backend()
    backend._pid = 42
    backend._window_id = 111
    monkeypatch.setattr(
        backend,
        "window_process_pid",
        lambda: 42,
        raising=False,
    )
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda _wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
            "pid": 558101,
        },
    )

    windows = backend.list_windows()

    assert [window["title"] for window in windows] == ["Main"]
    assert windows[0]["focused"] is True
    assert windows[0]["pid"] == 558101


def test_window_xprops_parses_window_type(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: (
            "_NET_WM_STATE:  not found.\n"
            "WM_TRANSIENT_FOR:  not found.\n"
            "_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_POPUP_MENU"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_xprops(67890)["window_type"] == "popup_menu"


def test_window_xprops_window_type_first_atom_wins(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: (
            "_NET_WM_WINDOW_TYPE(ATOM) = "
            "_NET_WM_WINDOW_TYPE_DROPDOWN_MENU, _NET_WM_WINDOW_TYPE_NORMAL"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_xprops(67890)["window_type"] == "dropdown_menu"


def test_window_xprops_window_type_not_found_is_none(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: "_NET_WM_WINDOW_TYPE:  not found.",
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_xprops(67890)["window_type"] is None


_XWININFO_GEO_OUT = (
    "Absolute upper-left X: 100\n"
    "Absolute upper-left Y: 200\n"
    "Width: 800\n"
    "Height: 600\n"
)


def _fake_xwininfo_run(calls, out=_XWININFO_GEO_OUT, returncode=0):
    class FakeCompleted:
        def __init__(self):
            self.returncode = returncode
            self.stdout = out
            self.stderr = "" if returncode == 0 else "No such window"

    def fake_run(*args, **kwargs):
        calls["n"] += 1
        return FakeCompleted()

    return fake_run


def test_window_geometry_caches_within_ttl(monkeypatch):
    """A second read inside the TTL spawns no second xwininfo subprocess."""
    from src.backends.linux import LinuxBackend
    from src.backends.linux import atspi as atspi_mod

    calls = {"n": 0}
    monkeypatch.setattr(atspi_mod.subprocess, "run", _fake_xwininfo_run(calls))
    monkeypatch.setenv("VTCU_WINDOW_GEOMETRY_TTL_MS", "60000")
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = "42"

    first = backend._window_geometry()
    second = backend._window_geometry()

    assert first == {"x": 100, "y": 200, "width": 800, "height": 600}
    assert second == first
    assert calls["n"] == 1


def test_fresh_window_geometry_bypasses_ttl(monkeypatch):
    """Coordinate-authorizing input never translates through a cached origin."""
    from src.backends.linux import LinuxBackend

    calls = {"n": 0}

    def probe(_wid):
        calls["n"] += 1
        return {
            "x": calls["n"] * 100,
            "y": 200,
            "width": 800,
            "height": 600,
        }

    monkeypatch.setenv("VTCU_WINDOW_GEOMETRY_TTL_MS", "60000")
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = "42"
    monkeypatch.setattr(backend, "_probe_window_geometry", probe)

    cached = backend._window_geometry()
    fresh = backend._fresh_window_geometry()

    assert cached["x"] == 100
    assert fresh["x"] == 200
    assert calls["n"] == 2


def test_window_geometry_cache_expires_after_ttl(monkeypatch):
    """A read after the TTL re-probes the window."""
    from src.backends.linux import LinuxBackend
    from src.backends.linux import atspi as atspi_mod

    calls = {"n": 0}
    monkeypatch.setattr(atspi_mod.subprocess, "run", _fake_xwininfo_run(calls))
    monkeypatch.setenv("VTCU_WINDOW_GEOMETRY_TTL_MS", "50")
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = "42"

    backend._window_geometry()
    # Expire the entry by ageing its timestamp directly.
    wid, stamp, geo = backend._window_geometry_cache
    backend._window_geometry_cache = (wid, stamp - 1.0, geo)
    backend._window_geometry()

    assert calls["n"] == 2


def test_window_geometry_cache_disabled_at_zero_ttl(monkeypatch):
    """VTCU_WINDOW_GEOMETRY_TTL_MS=0 restores the probe-every-call path."""
    from src.backends.linux import LinuxBackend
    from src.backends.linux import atspi as atspi_mod

    calls = {"n": 0}
    monkeypatch.setattr(atspi_mod.subprocess, "run", _fake_xwininfo_run(calls))
    monkeypatch.setenv("VTCU_WINDOW_GEOMETRY_TTL_MS", "0")
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = "42"

    backend._window_geometry()
    backend._window_geometry()

    assert calls["n"] == 2


def test_window_geometry_cache_keyed_by_window_id(monkeypatch):
    """Attaching a different window must never inherit stale geometry."""
    from src.backends.linux import LinuxBackend
    from src.backends.linux import atspi as atspi_mod

    calls = {"n": 0}
    monkeypatch.setattr(atspi_mod.subprocess, "run", _fake_xwininfo_run(calls))
    monkeypatch.setenv("VTCU_WINDOW_GEOMETRY_TTL_MS", "60000")
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = "42"
    backend._window_geometry()

    backend._window_id = "84"
    backend._window_geometry()

    assert calls["n"] == 2


def test_window_geometry_failures_are_not_cached(monkeypatch):
    """A failed probe must not suppress the next attempt."""
    from src.backends.linux import LinuxBackend
    from src.backends.linux import atspi as atspi_mod

    calls = {"n": 0}
    monkeypatch.setattr(
        atspi_mod.subprocess,
        "run",
        _fake_xwininfo_run(calls, out="", returncode=1),
    )
    monkeypatch.setenv("VTCU_WINDOW_GEOMETRY_TTL_MS", "60000")
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = "42"
    monkeypatch.setattr(
        atspi_mod._helpers,
        "_xdotool",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no xdotool")),
    )

    import pytest as _pytest

    with _pytest.raises(RuntimeError):
        backend._window_geometry()
    with _pytest.raises(RuntimeError):
        backend._window_geometry()

    assert calls["n"] == 2


def test_window_geometry_cache_dropped_on_invalidate(monkeypatch):
    """A mutation boundary (possible maximize/resize) clears the cache."""
    from src.backends.linux import LinuxBackend
    from src.backends.linux import atspi as atspi_mod

    calls = {"n": 0}
    monkeypatch.setattr(atspi_mod.subprocess, "run", _fake_xwininfo_run(calls))
    monkeypatch.setenv("VTCU_WINDOW_GEOMETRY_TTL_MS", "60000")
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = "42"
    backend._window_geometry()
    backend.invalidate_caches()
    backend._window_geometry()

    assert calls["n"] == 2


def test_window_override_state_parses_override_redirect_viewable(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo",
        lambda *args, check=False: (
            "xwininfo: Window id: 0x3a0000f (has no name)\n"
            "  Absolute upper-left X:  110\n"
            "  Map State: IsViewable\n"
            "  Override Redirect State: yes\n"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_override_state(67890) == {
        "override_redirect": True,
        "viewable": True,
    }


def test_window_override_state_normal_window(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo",
        lambda *args, check=False: (
            'xwininfo: Window id: 0x3a00007 "Main"\n'
            "  Map State: IsViewable\n"
            "  Override Redirect State: no\n"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_override_state(67890) == {
        "override_redirect": False,
        "viewable": True,
    }


def test_window_override_state_unmapped_is_not_viewable(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo",
        lambda *args, check=False: (
            "xwininfo: Window id: 0x3a0000f (has no name)\n"
            "  Map State: IsUnmapped\n"
            "  Override Redirect State: yes\n"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_override_state(67890) == {
        "override_redirect": True,
        "viewable": False,
    }


def test_window_override_state_failure_returns_conservative_defaults(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def boom(*args, check=False):
        raise RuntimeError("BadWindow")

    monkeypatch.setattr(linux_backend._helpers, "_xwininfo", boom)

    backend = LinuxBackend.__new__(LinuxBackend)
    assert backend._window_override_state(67890) == {
        "override_redirect": False,
        "viewable": False,
    }


def test_get_window_info_includes_modal_state(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("getwindowname", "67890"):
            return "Log Diff"
        if args == ("getactivewindow",):
            return "67890"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: (
            "_NET_WM_STATE(ATOM) = _NET_WM_STATE_MODAL\n"
            "WM_TRANSIENT_FOR(WINDOW): window id # 0x3a00007"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = 67890

    info = backend.get_window_info()

    assert info["title"] == "Log Diff"
    assert info["focused"] is True
    assert info["modal"] is True
    assert info["transient_for"] == 0x3A00007


def test_list_windows_includes_modal_state(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--pid", "42"):
            return "111 222"
        if args == ("getactivewindow",):
            return "111"
        if args[:1] == ("getwindowname",):
            return {"111": "Main", "222": "Dialog"}[args[1]]
        return ""

    def fake_xprop(*args, check=False):
        if args == ("-root", "_NET_CLIENT_LIST_STACKING"):
            return (
                "_NET_CLIENT_LIST_STACKING(WINDOW): window id # "
                "0x6f, 0xde"
            )
        if args[1] == "222":
            return (
                "_NET_WM_STATE(ATOM) = _NET_WM_STATE_MODAL\n"
                "WM_TRANSIENT_FOR(WINDOW): window id # 0x6f"
            )
        return "_NET_WM_STATE:  not found.\nWM_TRANSIENT_FOR:  not found."

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_xprop", fake_xprop)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 111

    windows = backend.list_windows()

    assert len(windows) == 2
    main, dialog = windows
    assert main["modal"] is False
    assert main["transient_for"] is None
    assert dialog["modal"] is True
    assert dialog["transient_for"] == 0x6F
    assert main["z_order"] == 0
    assert dialog["z_order"] == 1


def test_list_windows_marks_untyped_override_redirect_popup(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--pid", "42"):
            return "111 333"
        if args == ("getactivewindow",):
            return "111"
        if args[:1] == ("getwindowname",):
            return {"111": "Main", "333": "Suggestions"}[args[1]]
        return ""

    def fake_xprop(*args, check=False):
        if args == ("-root", "_NET_CLIENT_LIST_STACKING"):
            return "_NET_CLIENT_LIST_STACKING(WINDOW): window id # 0x6f, 0x14d"
        return "_NET_WM_STATE:  not found.\nWM_TRANSIENT_FOR:  not found."

    xwininfo_calls = []

    def fake_xwininfo(*args, check=False):
        xwininfo_calls.append(args)
        # Return only override-redirect state, no geometry lines —
        # _xwininfo_geometry returns None, falling back to xdotool.
        override = "yes" if args == ("-id", "333") else "no"
        return (
            "xwininfo: Window attributes\n"
            "  Map State: IsViewable\n"
            f"  Override Redirect State: {override}\n"
        )

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_xprop", fake_xprop)
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo", fake_xwininfo)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 111

    windows = backend.list_windows()

    assert len(windows) == 2
    main = next(window for window in windows if window["window_id"] == 111)
    popup = next(window for window in windows if window["window_id"] == 333)
    # Both untyped windows are probed; the ordinary main window stays sparse,
    # while a *titled* override-redirect popup is surfaced.
    assert "override_redirect" not in main
    assert "viewable" not in main
    assert popup["override_redirect"] is True
    assert popup["viewable"] is True
    assert ("-id", "111") in xwininfo_calls
    assert ("-id", "333") in xwininfo_calls


def test_list_windows_leaves_non_override_window_unmarked(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--pid", "42"):
            return "333"
        if args == ("getactivewindow",):
            return ""
        if args[:1] == ("getwindowname",):
            return ""
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: "_NET_WM_STATE:  not found.",
    )
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo",
        lambda *args, check=False: (
            "xwininfo: Window id: 0x14d (has no name)\n"
            "  Map State: IsViewable\n"
            "  Override Redirect State: no\n"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 333

    (window,) = backend.list_windows()

    assert "override_redirect" not in window
    assert "viewable" not in window


def test_list_windows_marks_unmapped_popup_not_viewable(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--pid", "42"):
            return "333"
        if args == ("getactivewindow",):
            return ""
        if args[:1] == ("getwindowname",):
            return ""
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: "_NET_WM_STATE:  not found.",
    )
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo",
        lambda *args, check=False: (
            "xwininfo: Window id: 0x14d (has no name)\n"
            "  Map State: IsUnmapped\n"
            "  Override Redirect State: yes\n"
        ),
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 333

    (window,) = backend.list_windows()

    assert window["override_redirect"] is True
    assert window["viewable"] is False


def test_list_windows_probe_failure_leaves_window_unmarked(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--pid", "42"):
            return "333"
        if args == ("getactivewindow",):
            return ""
        if args[:1] == ("getwindowname",):
            return ""
        return ""

    def boom(*args, check=False):
        raise RuntimeError("BadWindow")

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xprop",
        lambda *args, check=False: "_NET_WM_STATE:  not found.",
    )
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo", boom)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 333

    (window,) = backend.list_windows()

    assert "override_redirect" not in window
    assert "viewable" not in window


@pytest.mark.parametrize(("map_state", "viewable"), [("IsUnMapped", False), ("IsViewable", True)])
def test_list_windows_gives_a_typed_popup_its_map_state(monkeypatch, map_state, viewable):
    """GTK 3 creates its combo boxes' popup windows unmapped. Mousepad's Save
    dialog listed one as a dropdown that had just opened: the typed row
    carried no map state, and the scene adopts a typed popup unless it is
    said to be unmapped."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend
    from src.scene import _adopt_orphan_popups

    def fake_xdotool(*args, check=False):
        if args == ("search", "--pid", "42"):
            return "333"
        if args[:1] == ("getwindowname",):
            return "Mousepad"
        if args[:1] == ("getwindowgeometry",):
            return "X=0\nY=0\nWIDTH=120\nHEIGHT=40"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_xprop", lambda *args, check=False: (
        "_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_COMBO"))
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo", lambda *args, check=False: (
        f"xwininfo: Window id: 0x14d \"Mousepad\"\n  Map State: {map_state}\n"
        "  Override Redirect State: yes\n"))
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 111

    (window,) = backend.list_windows()

    assert window["window_type"] == "combo" and window["viewable"] is viewable
    nodes: dict = {}
    _adopt_orphan_popups(nodes, [window])
    assert bool(nodes) is viewable


@pytest.mark.parametrize("liveness", ["absent", "live"])
def test_list_windows_drops_a_bound_window_that_is_gone(monkeypatch, liveness):
    """Mousepad quits when its last tab closes. `windows` then listed its
    closed window from memory, untitled, as if it were still open, so the
    desktop list that shows what is really open was never read."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", lambda *args, check=False: "")
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 42
    backend._window_id = 111
    backend._atspi_window_title = "notes.txt - Mousepad"
    backend.native_window_liveness = lambda window_id: liveness
    backend.get_window_info = lambda: {"window_id": 111, "title": "notes.txt - Mousepad"}

    windows = backend.list_windows()

    assert windows == ([] if liveness == "absent" else [{"window_id": 111, "title": "notes.txt - Mousepad"}])


def test_linux_reports_cursor_and_safe_clipboard_metadata(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(
        linux_backend._helpers,
        "_xdotool",
        lambda *args, check=False: "X=12\nY=34\nSCREEN=1\nWINDOW=222\n",
    )
    monkeypatch.setattr(linux_backend._helpers, "_read_clipboard_text", lambda: "secret")
    monkeypatch.setattr(
        linux_backend._helpers, "_clipboard_targets", lambda: ["UTF8_STRING", "text/plain"]
    )
    backend = LinuxBackend.__new__(LinuxBackend)

    cursor = backend.get_cursor_state()
    clipboard = backend.get_clipboard_state()

    assert cursor == {"x": 12, "y": 34, "screen": 1, "window_id": "222"}
    assert clipboard["length"] == 6
    assert clipboard["sha256"] == hashlib.sha256(b"secret").hexdigest()
    assert "text" not in clipboard


def test_linux_clipboard_metadata_reports_non_text_without_reading_content(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    content_reads = []

    def fake_run(cmd, **kwargs):
        content_reads.append(cmd)
        raise AssertionError("content read must not run for non-text clipboards")

    monkeypatch.setattr(
        linux_backend._helpers, "_clipboard_targets", lambda: ["image/png", "TARGETS"]
    )
    monkeypatch.setattr(linux_backend.subprocess, "run", fake_run)
    backend = LinuxBackend.__new__(LinuxBackend)

    clipboard = backend.get_clipboard_state()

    assert clipboard["available"] is True
    assert clipboard["format"] == "non-text"
    assert clipboard["targets"] == ["image/png", "TARGETS"]
    assert "sha256" not in clipboard
    assert "text" not in clipboard
    assert content_reads == []
    assert linux_backend._read_clipboard_text() is None


def test_linux_clipboard_state_unavailable_when_targets_unreadable(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    monkeypatch.setattr(linux_backend._helpers, "_clipboard_targets", lambda: None)
    backend = LinuxBackend.__new__(LinuxBackend)

    assert backend.get_clipboard_state() == {
        "available": False,
        "selection": "clipboard",
    }


def test_linux_scene_state_collection_includes_busy():
    import src.discover.linux as discover_linux

    assert "BUSY" in discover_linux._STATE_NAMES


# ── AT-SPI resilience: timeouts, bounded walks, retries, fast path ─────


def test_configure_atspi_timeouts_uses_env(monkeypatch):
    """_configure_atspi_timeouts forwards env overrides to set_timeout."""
    import src.discover.linux as discover_linux

    calls = []

    class FakeAtspi:
        @staticmethod
        def set_timeout(call_ms, startup_ms):
            calls.append((call_ms, startup_ms))

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setenv("VT_ATSPI_CALL_TIMEOUT_MS", "250")
    monkeypatch.setenv("VT_ATSPI_STARTUP_TIMEOUT_MS", "750")

    discover_linux._configure_atspi_timeouts()

    assert calls == [(250, 750)]


def test_walk_tree_stops_at_node_budget():
    """_walk_tree stops at the node budget and reports node_cap."""
    import src.discover.linux as discover_linux

    class Node:
        def __init__(self, name, children=None):
            self._name = name
            self._children = children or []

        def get_name(self):
            return self._name

        def get_role_name(self):
            return "push button"

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    root = Node("root", [Node(f"c{i}") for i in range(10)])
    results = []
    status = {"nodes": 0, "reason": "done"}

    discover_linux._walk_tree(root, 0, 10, results, budget=3, status=status)

    assert status["reason"] == "node_cap"
    assert status["nodes"] == 3
    assert len(results) == 3


def test_walk_tree_stops_at_deadline():
    """_walk_tree stops when the monotonic deadline has already passed."""
    import time as _time
    import src.discover.linux as discover_linux

    class Node:
        def get_name(self):
            return "x"

        def get_role_name(self):
            return "push button"

        def get_child_count(self):
            return 0

    results = []
    status = {"nodes": 0, "reason": "done"}

    discover_linux._walk_tree(
        Node(), 0, 10, results, deadline=_time.monotonic() - 1, status=status,
    )

    assert status["reason"] == "deadline"
    assert results == []


def test_walk_tree_stops_at_max_depth():
    """_walk_tree stops at max_depth and reports max_depth (not silent)."""
    import src.discover.linux as discover_linux

    class Node:
        def __init__(self, name, children=None):
            self._name = name
            self._children = children or []

        def get_name(self):
            return self._name

        def get_role_name(self):
            return "push button"

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    # root(0) -> child(1) -> grandchild(2); max_depth=1 cuts off grandchild.
    root = Node("root", [Node("child", [Node("grandchild")])])
    results = []
    status = {"nodes": 0, "reason": "done"}

    discover_linux._walk_tree(root, 0, 1, results, status=status)

    assert status["reason"] == "max_depth"
    # root (depth 0) and child (depth 1) kept; grandchild (depth 2) cut.
    assert [c["name"] for c in results] == ["root", "child"]


def test_walk_max_depth_env_default(monkeypatch):
    """walk_max_depth defaults to 40 and honors VT_ATSPI_WALK_MAX_DEPTH."""
    import src.discover.linux as discover_linux

    monkeypatch.delenv("VT_ATSPI_WALK_MAX_DEPTH", raising=False)
    assert discover_linux.walk_max_depth() == 40

    monkeypatch.setenv("VT_ATSPI_WALK_MAX_DEPTH", "64")
    assert discover_linux.walk_max_depth() == 64


def test_walk_tree_deadline_bounds_invalid_child_index_loop(monkeypatch):
    """A corrupt child count cannot spin forever when every child read fails."""
    import src.discover.linux as discover_linux

    calls = {"children": 0}

    class Node:
        def get_name(self):
            return "corrupt"

        def get_role_name(self):
            return "panel"

        def get_child_count(self):
            return 1_000_000_000

        def get_child_at_index(self, index):
            calls["children"] += 1
            raise RuntimeError("stale child")

    ticks = iter([0.0, 2.0])
    monkeypatch.setattr(discover_linux.time, "monotonic", ticks.__next__)
    results = []
    status = {"nodes": 0, "reason": "done"}

    discover_linux._walk_tree(
        Node(), 0, 10, results, deadline=1.0, status=status,
    )

    assert status["reason"] == "deadline"
    assert calls["children"] == 0
    assert len(results) == 1


def test_walk_tree_stops_parent_scan_after_first_invalid_child():
    """A stale AT-SPI child count preserves its valid prefix without spinning."""
    import src.discover.linux as discover_linux

    calls = {"children": 0}

    class Node:
        def get_name(self):
            return "stale"

        def get_role_name(self):
            return "panel"

        def get_child_count(self):
            return 1_000_000_000

        def get_child_at_index(self, index):
            calls["children"] += 1
            raise RuntimeError("stale child")

    results = []
    status = {"nodes": 0, "reason": "done"}

    discover_linux._walk_tree(Node(), 0, 10, results, status=status)

    assert calls["children"] == 1
    assert len(results) == 1
    assert status["reason"] == "done"
    assert status["child_read_errors"] == 1


def test_walk_tree_fast_path_skips_non_text_reads(monkeypatch):
    """Value/text reads are skipped for non-text roles (keys kept)."""
    import src.discover.linux as discover_linux

    monkeypatch.setenv("VTCU_LAZY_PROBES", "0")
    calls = {"value": 0, "text": 0, "actions": 0}

    def _bump(key):
        def _fake(acc):
            calls[key] += 1
            return [] if key == "actions" else "x"
        return _fake

    monkeypatch.setattr(discover_linux, "_get_value", _bump("value"))
    monkeypatch.setattr(discover_linux, "_get_text_content", _bump("text"))
    monkeypatch.setattr(discover_linux, "_get_actions", _bump("actions"))

    class Node:
        def __init__(self, raw_role):
            self._raw_role = raw_role

        def get_name(self):
            return "n"

        def get_role_name(self):
            return self._raw_role

        def get_child_count(self):
            return 0

    results = []
    discover_linux._walk_tree(Node("push button"), 0, 5, results)
    assert calls["value"] == 0 and calls["text"] == 0
    assert calls["actions"] == 1  # actions stay read (scroll detection)
    assert results[0]["value"] is None
    assert results[0]["actions"] == []

    calls.update({"value": 0, "text": 0, "actions": 0})
    results = []
    discover_linux._walk_tree(Node("text"), 0, 5, results)
    assert calls["value"] == 1 and calls["text"] == 1


def test_discover_retries_after_deadline(monkeypatch):
    """discover() retries a deadline-stopped walk, then is not truncated."""
    import src.discover.linux as discover_linux

    class FakeApp:
        def get_name(self):
            return "App"

        def get_process_id(self):
            return 123

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return FakeApp()

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setenv("VT_ATSPI_WALK_RETRIES", "2")
    monkeypatch.setenv("VT_ATSPI_WALK_RETRY_BACKOFF_S", "0")

    attempts = {"n": 0}

    def fake_walk(acc, depth, max_depth, results, parent_id="",
                  deadline=None, budget=None, status=None):
        attempts["n"] += 1
        if attempts["n"] == 1:
            status["reason"] = "deadline"
        else:
            status["reason"] = "done"
            results.append({"role": "window", "name": "App"})

    monkeypatch.setattr(discover_linux, "_walk_tree", fake_walk)

    result = discover_linux.discover(pid=123)

    assert attempts["n"] == 2
    assert discover_linux._LAST_WALK_STATUS["attempts"] == 2
    assert discover_linux._LAST_WALK_STATUS["truncated"] is False
    assert result["control_count"] == 1
    assert result["truncated"] is False


def _multi_registration_fakes(monkeypatch):
    """Two AT-SPI app registrations under one pid (plus a foreign app).

    Mirrors Avalonia's managed file chooser, which registers a second
    AT-SPI application for the SAME process. Returns the discover module.
    """
    import src.discover.linux as discover_linux

    class FakeApp:
        def __init__(self, name, pid, children=()):
            self._name = name
            self._pid = pid
            self._children = list(children)

        def get_name(self):
            return self._name

        def get_role_name(self):
            return "application"

        def get_process_id(self):
            return self._pid

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    class FakeDesktop:
        def __init__(self, apps):
            self._apps = apps

        def get_child_count(self):
            return len(self._apps)

        def get_child_at_index(self, index):
            return self._apps[index]

    main = FakeApp("App1", 123, [FakeApp("Main", 123)])
    chooser = FakeApp(
        "App2", 123, [FakeApp("Save Evidence Bundle", 123)]
    )
    chooser._children[0].get_role_name = lambda: "file chooser"
    foreign = FakeApp("Other", 999)
    apps = [main, chooser, foreign]

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop(apps)

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc: "")
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc: None)
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: [])
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc: [])
    monkeypatch.setenv("VT_ATSPI_WALK_THREADS", "1")
    return discover_linux


def test_discover_walks_all_pid_registrations(monkeypatch):
    """discover() walks every AT-SPI registration of the pid, not just the
    first — the managed file chooser hangs under a second registration."""
    discover_linux = _multi_registration_fakes(monkeypatch)

    result = discover_linux.discover(pid=123)

    names = [c.get("name") for c in result["controls"]]
    assert names == ["App1", "Main", "App2", "Save Evidence Bundle"]
    assert sum(1 for c in result["controls"] if c.get("depth") == 0) == 2
    chooser = result["controls"][3]
    assert chooser["raw_role"] == "file chooser"
    assert chooser["role"] == "dialog"
    assert discover_linux._LAST_WALK_STATUS["registrations"] == 2
    assert discover_linux._LAST_WALK_STATUS["truncated"] is False


def test_discover_window_title_prefers_focused(monkeypatch):
    """With multiple window-role nodes, the focused/active one's title wins
    over DFS-first (which would always pick the main window)."""
    import src.discover.linux as discover_linux

    class FakeApp:
        def __init__(self, name, role_name, pid, children=(), states=None):
            self._name = name
            self._role_name = role_name
            self._pid = pid
            self._children = list(children)
            self._states = states or []

        def get_name(self):
            return self._name

        def get_role_name(self):
            return self._role_name

        def get_process_id(self):
            return self._pid

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    class FakeDesktop:
        def __init__(self, apps):
            self._apps = apps

        def get_child_count(self):
            return len(self._apps)

        def get_child_at_index(self, index):
            return self._apps[index]

    # Two top-level windows under one app registration. The main window
    # (first in DFS) is NOT focused; the dialog (second) is active+focused.
    main = FakeApp("Main Window", "window", 123)
    dialog = FakeApp("Log Diff", "dialog", 123, states=["active", "focused"])
    app = FakeApp("App", "application", 123, [main, dialog])

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop([app])

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc: "")
    # Both windows share the same bbox so the test isolates the focus
    # heuristic from the largest-bbox fallback.
    monkeypatch.setattr(
        discover_linux, "_get_bounds",
        lambda acc: {"left": 0, "top": 0, "width": 800, "height": 600},
    )
    states_map = {dialog: ["active", "focused"]}
    monkeypatch.setattr(
        discover_linux, "_get_states",
        lambda acc: states_map.get(acc, []),
    )
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc: [])
    monkeypatch.setenv("VT_ATSPI_WALK_THREADS", "1")

    result = discover_linux.discover(pid=123)

    assert result["window"]["title"] == "Log Diff"


def test_discover_window_title_falls_back_to_largest(monkeypatch):
    """When no window is focused, the largest visible bbox wins."""
    import src.discover.linux as discover_linux

    class FakeApp:
        def __init__(self, name, role_name, pid, children=(), states=None):
            self._name = name
            self._role_name = role_name
            self._pid = pid
            self._children = list(children)
            self._states = states or []

        def get_name(self):
            return self._name

        def get_role_name(self):
            return self._role_name

        def get_process_id(self):
            return self._pid

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    class FakeDesktop:
        def __init__(self, apps):
            self._apps = apps

        def get_child_count(self):
            return len(self._apps)

        def get_child_at_index(self, index):
            return self._apps[index]

    # Two windows, no focus info. Main (first in DFS) is small, dialog is
    # larger — the largest-bbox heuristic must pick the dialog.
    main = FakeApp("Main", "window", 123)
    dialog = FakeApp("Log Diff", "dialog", 123)
    app = FakeApp("App", "application", 123, [main, dialog])

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop([app])

    bounds_map = {
        main: {"left": 0, "top": 0, "width": 400, "height": 300},
        dialog: {"left": 100, "top": 100, "width": 800, "height": 600},
    }

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc: "")
    monkeypatch.setattr(
        discover_linux, "_get_bounds",
        lambda acc: bounds_map.get(acc, {"left": 0, "top": 0, "width": 0, "height": 0}),
    )
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: [])
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc: [])
    monkeypatch.setenv("VT_ATSPI_WALK_THREADS", "1")

    result = discover_linux.discover(pid=123)

    assert result["window"]["title"] == "Log Diff"


def test_discover_multi_registration_shares_node_budget(monkeypatch):
    """The node budget bounds the TOTAL across registrations: app2's child
    trips the cap latched by the shared status, truncating honestly."""
    discover_linux = _multi_registration_fakes(monkeypatch)
    monkeypatch.setenv("VT_ATSPI_WALK_MAX_NODES", "3")

    result = discover_linux.discover(pid=123)

    names = [c.get("name") for c in result["controls"]]
    assert names == ["App1", "Main", "App2"]
    assert discover_linux._LAST_WALK_STATUS["registrations"] == 2
    assert discover_linux._LAST_WALK_STATUS["reason"] == "node_cap"
    assert discover_linux._LAST_WALK_STATUS["truncated"] is True


def test_discover_subtree_raises_on_ambiguous_registrations(monkeypatch):
    """With two registrations a child-index path is ambiguous — navigation
    must raise so splice callers fall back to a full walk."""
    discover_linux = _multi_registration_fakes(monkeypatch)

    with pytest.raises(RuntimeError, match="ambiguous AT-SPI registrations"):
        discover_linux.discover_subtree(123, [0])


def test_discover_subtree_single_registration_navigates(monkeypatch):
    """One registration: navigation works exactly as before."""
    import src.discover.linux as discover_linux

    class FakeApp:
        def __init__(self, name, children=()):
            self._name = name
            self._children = list(children)

        def get_name(self):
            return self._name

        def get_role_name(self):
            return "application" if self._children else "frame"

        def get_process_id(self):
            return 123

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return FakeApp("App", [FakeApp("Main")])

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc: "")
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc: None)
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: [])
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc: [])
    monkeypatch.setenv("VT_ATSPI_WALK_THREADS", "1")

    span, status = discover_linux.discover_subtree(123, [0])

    assert span[0]["name"] == "Main"
    assert status["reason"] == "done"


def test_snapshot_scene_tree_sets_last_tree_status(monkeypatch):
    """snapshot_scene_tree copies discover's walk status onto the backend."""
    from src.backends.linux import LinuxBackend
    import src.discover.linux as discover_linux

    status = {"nodes": 5, "reason": "done", "truncated": False}
    monkeypatch.setattr(discover_linux, "_LAST_WALK_STATUS", status)
    monkeypatch.setattr(
        discover_linux, "discover_tree_bfs", lambda pid, **kw: [{"role": "x"}]
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 7
    backend._last_tree_status = None

    assert backend.snapshot_scene_tree() == [{"role": "x"}]
    assert backend._last_tree_status == status


def test_discover_tree_bfs_emits_parent_index_links(monkeypatch):
    """Level-order BFS output must carry __parent_index so the scene does
    not re-parent nodes via the (DFS-assuming) depth stack."""
    import src.discover.linux as discover_linux

    class Node:
        def __init__(self, name, role, children=()):
            self._name = name
            self._role = role
            self._children = list(children)

        def get_name(self):
            return self._name

        def get_role_name(self):
            return self._role

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    a1 = Node("A1", "push button")
    a = Node("A", "panel", [a1])
    b = Node("B", "push button")
    app = Node("App", "application", [a, b])
    app.get_process_id = lambda: 123

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return app

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc: "")
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc: None)
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: [])
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc: [])

    results = discover_linux.discover_tree_bfs(pid=123)

    # BFS order: App, A, B, A1 — A1's true parent is A (index 1), not B
    # (index 2, the preceding depth-1 node a depth stack would pick).
    names = [c["name"] for c in results]
    assert names == ["App", "A", "B", "A1"]
    by_name = {c["name"]: c for c in results}
    assert "__parent_index" not in by_name["App"]
    assert by_name["A"]["__parent_index"] == 0
    assert by_name["B"]["__parent_index"] == 0
    assert by_name["A1"]["__parent_index"] == 1
    assert by_name["App"]["__atspi_root_index"] == 0
    assert by_name["App"]["__atspi_index_path"] == []
    assert by_name["A"]["__atspi_index_path"] == [0]
    assert by_name["B"]["__atspi_index_path"] == [1]
    assert by_name["A1"]["__atspi_index_path"] == [0, 0]
    assert discover_linux._LAST_WALK_STATUS["walk_seconds"] >= 0


@pytest.mark.parametrize(("binding", "label", "keystroke"), [
    ("Ctrl+Shift+Q", "Close", "Ctrl+Shift+Q"),  # Qt
    ("s;<Alt>f:s;<Control><Shift>s", "Save As", "Ctrl+Shift+S"),  # GTK 3
    ("Ctrl+=", "Zoom In", "Ctrl+equal"),
    ("Shift+Del", "Cut", "Shift+Delete"),
    ("Alt+X", "Close", "Alt+X"),  # an Alt shortcut that is no letter of its label
    ("Alt+C", "Close", None),  # Qt's mnemonic, published while the accelerator is unset
    ("Ctrl+K, Ctrl+C", "Comment", None),  # two chords in sequence are no one keystroke
    (";;", "Open", None),  # GTK 4 publishes no accelerator
    ("s;;", "Save", None),  # a mnemonic alone is no shortcut
    ("Hyper+X", "Exit", None),
])
def test_a_published_key_binding_reads_as_one_keystroke_press_key_takes(binding, label, keystroke):
    from src.discover.linux import keystroke_from_key_binding

    assert keystroke_from_key_binding(binding, label) == keystroke


@pytest.mark.parametrize(("binding", "path"), [
    ("t;<Alt>v:t;", ["Alt+V", "t"]),  # Mousepad's Toolbar: no accelerator
    ("a;<Alt>f:a;<Primary><Shift>s", ["Alt+F", "a"]),
    ("x;<Alt>v:C:x;", ["Alt+V", "c", "x"]),  # an item of a submenu
    ("f;<Alt>f;", None),  # a menu of the menu bar itself
    (";;", None),  # GTK 4 publishes no path
    ("Ctrl+Shift+Q", None),  # Qt publishes none either
    ("t;<Hyper>v:t;", None),
    ("é;<Alt>v:é;", None),  # a key press_key cannot name
])
def test_a_gtk3_key_binding_publishes_its_menu_path_as_the_keys_press_key_takes(binding, path):
    """Mousepad's Toolbar publishes no shortcut, only the menu path
    ``t;<Alt>v:t;``: Alt+V and then a lower-case t toggled it live, where an
    upper-case T, pressed with Shift, did nothing."""
    from src.discover.linux import menu_path_from_key_binding

    assert menu_path_from_key_binding(binding) == path


@pytest.mark.parametrize("lazy_probes", ["1", "0"])
def test_the_walk_publishes_a_menu_items_shortcut_and_nothing_else(monkeypatch, lazy_probes):
    """FeatherPad's Close menu item publishes Ctrl+Shift+Q. A button's key
    binding is not a shortcut pressed from the window, GTK 4 publishes
    ``;;`` for every item, and a Qt item with no accelerator publishes its
    mnemonic. The same on the walk that defers probes to hydration and on
    the one that reads every node in full."""
    import src.discover.linux as discover_linux

    monkeypatch.setenv("VTCU_LAZY_PROBES", lazy_probes)

    class Node:
        def __init__(self, name, role, children=(), binding=""):
            self._name, self._role = name, role
            self._children = list(children)
            self._binding = binding

        def get_name(self):
            return self._name

        def get_role_name(self):
            return self._role

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

        def get_key_binding(self, index):
            return self._binding

    app = Node("App", "application", [
        Node("Close", "menu item", binding="Ctrl+Shift+Q"),
        Node("Save", "push button", binding="Ctrl+S"),
        Node("Open", "menu item", binding=";;"),
        Node("Revert", "menu item", binding="Alt+R"),
    ])
    app.get_process_id = lambda: 123

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return app

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc, **kwargs: "")
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc, **kwargs: None)
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc, **kwargs: [])
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc, **kwargs: ["Press"])

    by_name = {c["name"]: c for c in discover_linux.discover_tree_bfs(pid=123)}
    assert by_name["Close"]["shortcut"] == "Ctrl+Shift+Q"
    assert not {"Save", "Open", "Revert"} & {name for name, c in by_name.items() if "shortcut" in c}


def test_a_state_set_holding_none_of_the_read_names_is_kept_and_reads_as_not_showing(monkeypatch):
    """FeatherPad disables its Encoding submenu once no document is open,
    and the submenu's popup then answers only RESIZABLE. Read as an empty
    set it counted as visible, and the reply reported a menu that had just
    opened, with nothing on screen. A set with nothing in it is still no
    answer, and stays visible."""
    import src.discover.linux as discover_linux

    class Value:
        def __init__(self, nick):
            self.value_nick = nick

    class StateSet:
        def __init__(self, *nicks):
            self._nicks = nicks

        def contains(self, value):
            return value in self._nicks

        def get_states(self):
            return [Value(nick) for nick in self._nicks]

    class Node:
        def __init__(self, *nicks):
            self._states = StateSet(*nicks)

        def get_name(self):
            return ""

        def get_role_name(self):
            return "popup menu"

        def get_state_set(self):
            return self._states

    state_type = type("StateType", (), {
        name.replace(" ", "_"): name.lower().replace(" ", "-") for name in discover_linux._STATE_NAMES})
    monkeypatch.setattr(discover_linux, "Atspi", type("Atspi", (), {"StateType": state_type}))

    resizable = discover_linux._get_compact_node_identity(Node("resizable"))
    assert resizable["states"] == ["resizable"] and resizable["visible"] is False
    shown = discover_linux._get_compact_node_identity(Node("showing", "resizable"))
    assert shown["states"] == ["showing"] and shown["visible"] is True
    unanswered = discover_linux._get_compact_node_identity(Node())
    assert unanswered["states"] == [] and unanswered["visible"] is True


def test_bfs_translates_window_local_bounds_before_offscreen_culling(monkeypatch):
    """WSLg GTK local bounds must not discard a screen-offset subtree."""
    import src.discover.linux as discover_linux

    monkeypatch.setenv("VTCU_LAZY_PROBES", "0")
    class Node:
        def __init__(self, name, role, children=()):
            self.name = name
            self.role = role
            self.children = list(children)

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_child_count(self):
            return len(self.children)

        def get_child_at_index(self, index):
            return self.children[index]

    button = Node("Feature toggle", "toggle button")
    panel = Node("", "panel", [button])
    window = Node("VulcansTrace Fixture", "frame", [panel])
    app = Node("python", "application", [window])
    app.get_process_id = lambda: 123

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return app

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    bounds = {
        app: None,
        window: {"left": 0, "top": 0, "right": 420, "bottom": 240,
                 "width": 420, "height": 240},
        panel: {"left": 0, "top": 0, "right": 420, "bottom": 240,
                "width": 420, "height": 240},
        button: {"left": 16, "top": 16, "right": 404, "bottom": 50,
                 "width": 388, "height": 34},
    }
    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc, **kw: bounds[acc])
    monkeypatch.setattr(discover_linux, "_get_interfaces", lambda acc: None)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc: "")
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: ["visible", "showing"])
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc, **kw: [])

    results = discover_linux.discover_tree_bfs(
        pid=123,
        visible_rect={"left": 1941, "top": 178, "right": 2361, "bottom": 418},
    )

    assert [item["name"] for item in results] == [
        "python", "VulcansTrace Fixture", "", "Feature toggle"
    ]
    assert results[1]["bbox"]["left"] == 1941
    assert results[2]["bbox"]["top"] == 178
    assert results[3]["bbox"]["left"] == 1957


@pytest.mark.parametrize("lazy", ["0", "1"], ids=["full-probes", "lazy-probes"])
@pytest.mark.parametrize(
    ("frame_window", "entry_window", "entry_screen"),
    [
        # GTK 3, measured on Mousepad's Save dialog with its client area at
        # (6, 96): genuine screen bounds, the shadow counted into the window.
        ((-38, -59), (65, 10), (71, 106)),
        # GTK 4 and Qt here: window-local bounds under both coordinate types.
        ((0, 0), (65, 10), (65, 10)),
    ],
    ids=["gtk3-screen-bounds", "window-local-bounds"],
)
def test_bfs_places_a_dialog_near_the_screen_corner_where_it_is(
        monkeypatch, lazy, frame_window, entry_window, entry_screen):
    """Mousepad's Save dialog near the screen's top-left corner answered its
    frame at (-32, 37) on screen, within the walk's near-origin tolerance,
    and the walk took it for a provider answering window-local bounds: every
    control was shifted by the dialog's shadow, the name field read at
    (103, 69) instead of (71, 106), and the one-call save was refused as not
    at its bound bounds. A frame the provider places elsewhere in its window
    has genuine screen bounds and they are kept; a provider answering both
    coordinate types alike is still translated by the window's origin."""
    import src.discover.linux as discover_linux

    monkeypatch.setenv("VTCU_LAZY_PROBES", lazy)

    class Node:
        def __init__(self, name, role, children=()):
            self.name = name
            self.role = role
            self.children = list(children)

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_child_count(self):
            return len(self.children)

        def get_child_at_index(self, index):
            return self.children[index]

    entry = Node("", "text")
    frame = Node("Save As", "file chooser", [entry])
    app = Node("mousepad", "application", [frame])
    app.get_process_id = lambda: 123

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return app

    class FakeAtspi:
        CoordType = type("CoordType", (), {"SCREEN": 0, "WINDOW": 1})

        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    def box(left, top, width, height):
        return {"left": left, "top": top, "right": left + width, "bottom": top + height,
                "width": width, "height": height}

    screen = {frame: box(*((-32, 37) if frame_window != (0, 0) else (0, 0)), 1172, 953),
              entry: box(*entry_screen, 1021, 34)}
    window = {frame: box(*frame_window, 1172, 953), entry: box(*entry_window, 1021, 34)}

    def bounds(acc, coord_type=None, **kwargs):
        if acc is app:
            return None
        return (window if coord_type == FakeAtspi.CoordType.WINDOW else screen)[acc]

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_bounds", bounds)
    monkeypatch.setattr(discover_linux, "_get_interfaces", lambda acc: None)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc: "")
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: ["visible", "showing"])
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc, **kw: [])
    monkeypatch.setattr(discover_linux, "_get_value", lambda acc: None)
    monkeypatch.setattr(discover_linux, "_get_text_content", lambda acc: "source-note.txt")
    monkeypatch.setattr(discover_linux, "_get_text_content_bounded",
                        lambda acc: ("source-note.txt", False))

    results = discover_linux.discover_tree_bfs(
        pid=123, visible_rect={"left": 6, "top": 96, "right": 6 + 1172, "bottom": 96 + 953},
    )

    [name_field] = [item for item in results if item["role"] == "edit"]
    assert (name_field["bbox"]["left"], name_field["bbox"]["top"]) == (71, 106)
    assert (name_field["bbox"]["width"], name_field["bbox"]["height"]) == (1021, 34)


def test_discover_tree_bfs_skips_ids_for_avalonia_provider(monkeypatch):
    """Avalonia's Linux peer has no usable control ids, so BFS elides probes."""
    import src.discover.linux as discover_linux

    class Node:
        def __init__(self, name, role, children=()):
            self._name = name
            self._role = role
            self._children = list(children)

        def get_name(self):
            return self._name

        def get_role_name(self):
            return self._role

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    child = Node("Run Agent input", "push button")
    app = Node("Avalonia Application", "application", [child])
    app.get_process_id = lambda: 123

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return app

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    id_probes = []
    action_probes = []
    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(
        discover_linux,
        "_get_automation_id",
        lambda acc: id_probes.append(acc) or "unexpected",
    )
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc: None)
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: [])
    monkeypatch.setattr(
        discover_linux,
        "_get_actions",
        lambda acc: action_probes.append(acc) or [],
    )

    results = discover_linux.discover_tree_bfs(pid=123)

    assert id_probes == []
    assert action_probes == [child]
    assert [item["automation_id"] for item in results] == ["", ""]


def test_discover_tree_bfs_skips_bounds_for_stale_avalonia_peer(monkeypatch):
    """Non-showing Avalonia residue must not call the Component interface."""
    import src.discover.linux as discover_linux

    class Node:
        def __init__(self, name, role, children=()):
            self._name = name
            self._role = role
            self._children = list(children)

        def get_name(self):
            return self._name

        def get_role_name(self):
            return self._role

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    stale = Node("Closed flyout peer", "panel")
    live = Node("Run Agent input", "push button")
    app = Node("Avalonia Application", "application", [stale, live])
    app.get_process_id = lambda: 123

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return app

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    bounds_probes = []
    state_map = {
        app: ["active"],
        stale: [],
        live: ["visible", "showing", "enabled"],
    }
    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(
        discover_linux,
        "_get_states",
        lambda acc: state_map[acc],
    )
    monkeypatch.setattr(
        discover_linux,
        "_get_bounds",
        lambda acc, *args, **kwargs: bounds_probes.append(acc) or None,
    )
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc: [])

    results = discover_linux.discover_tree_bfs(pid=123)

    assert [item["name"] for item in results] == [
        "Avalonia Application",
        "Closed flyout peer",
        "Run Agent input",
    ]
    assert bounds_probes == [live]


def test_avalonia_id_gap_includes_managed_dialog_provider_residue():
    """An empty same-pid dotnet registration must not re-enable id probes."""
    import src.discover.linux as discover_linux

    class Root:
        def __init__(self, name):
            self._name = name

        def get_name(self):
            return self._name

    assert discover_linux._provider_has_known_id_gap(
        [Root("Avalonia Application"), Root("dotnet")]
    )
    assert not discover_linux._provider_has_known_id_gap(
        [Root("Avalonia Application"), Root("GTK fixture")]
    )


def test_active_avalonia_dialog_registration_requires_dotnet_children():
    """Only a populated same-pid dotnet root suppresses transient bounds."""
    import src.discover.linux as discover_linux

    class Root:
        def __init__(self, name, children):
            self._name = name
            self._children = children

        def get_name(self):
            return self._name

        def get_child_count(self):
            return self._children

    main = Root("Avalonia Application", 1)

    assert not discover_linux._has_active_avalonia_dialog_registration([main])
    assert not discover_linux._has_active_avalonia_dialog_registration(
        [main, Root("dotnet", 0)]
    )
    assert discover_linux._has_active_avalonia_dialog_registration(
        [main, Root("dotnet", 1)]
    )


def test_discover_tree_bfs_omits_bounds_during_active_avalonia_dialog(
    monkeypatch,
):
    """Managed dialog churn keeps semantics but performs no GetExtents calls."""
    import src.discover.linux as discover_linux

    class Node:
        def __init__(self, name, role, children=()):
            self._name = name
            self._role = role
            self._children = list(children)

        def get_name(self):
            return self._name

        def get_role_name(self):
            return self._role

        def get_process_id(self):
            return 123

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    main_button = Node("Run Agent input", "push button")
    dialog_button = Node("Cancel", "push button")
    main = Node("Avalonia Application", "application", [main_button])
    dialog = Node("dotnet", "application", [dialog_button])

    class FakeDesktop:
        def get_child_count(self):
            return 2

        def get_child_at_index(self, index):
            return [main, dialog][index]

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    bounds_probes = []
    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(
        discover_linux,
        "_get_states",
        lambda acc: ["visible", "showing", "enabled"],
    )
    monkeypatch.setattr(
        discover_linux,
        "_get_bounds",
        lambda acc: bounds_probes.append(acc) or None,
    )
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc: [])

    results = discover_linux.discover_tree_bfs(pid=123)

    assert [item["name"] for item in results] == [
        "Avalonia Application",
        "dotnet",
        "Run Agent input",
        "Cancel",
    ]
    assert bounds_probes == []


def test_discover_tree_bfs_full_probes_override_avalonia_gap(monkeypatch):
    """The diagnostic full-probe override remains provider-independent."""
    import src.discover.linux as discover_linux

    class App:
        def get_name(self):
            return "Avalonia Application"

        def get_role_name(self):
            return "application"

        def get_process_id(self):
            return 123

        def get_child_count(self):
            return 0

    app = App()

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return app

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    monkeypatch.setenv("VT_ATSPI_FULL_PROBES", "1")
    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda acc: "1")
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc, *args, **kwargs: None)
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: [])
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc: [])

    results = discover_linux.discover_tree_bfs(pid=123)

    assert results[0]["automation_id"] == "1"


def test_walk_tree_aborts_after_dead_streak():
    """A run of failed node reads stops the walk with reason peer_dead."""
    import src.discover.linux as discover_linux

    class DeadNode:
        def get_name(self):
            raise RuntimeError("peer gone")

    class Root:
        def get_name(self):
            return "root"

        def get_role_name(self):
            return "window"

        def get_child_count(self):
            return 20

        def get_child_at_index(self, index):
            return DeadNode()

    results = []
    status = {"nodes": 0, "reason": "done"}

    discover_linux._walk_tree(
        Root(), 0, 10, results, max_dead=3, status=status,
    )

    assert status["reason"] == "peer_dead"
    assert status["dead_streak"] == 3
    assert len(results) == 4  # root + 3 error nodes


def test_walk_tree_dead_streak_resets_on_success():
    """A successful read between failures resets the streak; walk completes."""
    import src.discover.linux as discover_linux

    class DeadNode:
        def get_name(self):
            raise RuntimeError("peer gone")

    class GoodNode:
        def get_name(self):
            return "ok"

        def get_role_name(self):
            return "push button"

        def get_child_count(self):
            return 0

    class Root:
        def __init__(self, children):
            self._children = children

        def get_name(self):
            return "root"

        def get_role_name(self):
            return "window"

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    children = []
    for _ in range(4):
        children.extend([DeadNode(), GoodNode()])
    results = []
    status = {"nodes": 0, "reason": "done"}

    discover_linux._walk_tree(
        Root(children), 0, 10, results, max_dead=2, status=status,
    )

    assert status["reason"] == "done"
    assert status["nodes"] == 9  # root + 4 dead + 4 good
    assert status["dead_streak"] == 0


def test_walk_tree_max_dead_nodes_env_default(monkeypatch):
    """Without max_dead, the streak limit comes from the env override."""
    import src.discover.linux as discover_linux

    monkeypatch.setenv("VT_ATSPI_WALK_MAX_DEAD_NODES", "2")

    class DeadNode:
        def get_name(self):
            raise RuntimeError("peer gone")

    class Root:
        def get_name(self):
            return "root"

        def get_role_name(self):
            return "window"

        def get_child_count(self):
            return 10

        def get_child_at_index(self, index):
            return DeadNode()

    results = []
    status = {"nodes": 0, "reason": "done"}

    discover_linux._walk_tree(Root(), 0, 10, results, status=status)

    assert status["reason"] == "peer_dead"
    assert status["dead_streak"] == 2
    assert len(results) == 3  # root + 2 error nodes


def test_discover_does_not_retry_peer_dead(monkeypatch):
    """discover() does not retry a peer_dead walk: the peer cannot recover."""
    import src.discover.linux as discover_linux

    class FakeApp:
        def get_name(self):
            return "App"

        def get_process_id(self):
            return 123

    class FakeDesktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, index):
            return FakeApp()

    class FakeAtspi:
        @staticmethod
        def get_desktop(index):
            return FakeDesktop()

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setenv("VT_ATSPI_WALK_RETRIES", "2")
    monkeypatch.setenv("VT_ATSPI_WALK_RETRY_BACKOFF_S", "0")

    attempts = {"n": 0}

    def fake_walk(acc, depth, max_depth, results, parent_id="",
                  deadline=None, budget=None, status=None, max_dead=None):
        attempts["n"] += 1
        status["reason"] = "peer_dead"
        results.append({"depth": 0, "error": "gone", "role": "unknown"})

    monkeypatch.setattr(discover_linux, "_walk_tree", fake_walk)

    result = discover_linux.discover(pid=123)

    assert attempts["n"] == 1
    assert discover_linux._LAST_WALK_STATUS["attempts"] == 1
    assert discover_linux._LAST_WALK_STATUS["truncated"] is True
    assert result["truncated"] is True


def test_walk_tree_entries_aborts_on_dead_peer(monkeypatch):
    """The find-tree BFS stops after a streak of failed node reads."""
    from src.backends.linux import LinuxBackend
    import src.discover.linux as discover_linux

    monkeypatch.setenv("VT_ATSPI_WALK_MAX_DEAD_NODES", "3")

    dead_pops = {"n": 0}

    class DeadNode:
        def get_role_name(self):
            dead_pops["n"] += 1
            raise RuntimeError("peer gone")

    class Root:
        def get_role_name(self):
            return "window"

        def get_name(self):
            return "root"

        def get_child_count(self):
            return 10

        def get_child_at_index(self, index):
            return DeadNode()

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_get_roots", lambda: [Root()])
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda n: "")

    entries = backend._walk_tree_entries()

    assert [(role, name) for _, role, name, _ in entries] == [
        ("window", "root"),
    ]
    assert dead_pops["n"] == 3  # streak limit, not all 10 children


def test_walk_tree_entries_seeds_all_registrations(monkeypatch):
    """Finds cover every pid registration: a control that only exists under
    the second registration (managed file chooser) is reachable."""
    from src.backends.linux import LinuxBackend

    class FakeNode:
        def __init__(self, name, role, children=()):
            self._name = name
            self._role = role
            self._children = list(children)

        def get_role_name(self):
            return self._role

        def get_name(self):
            return self._name

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    main = FakeNode("App1", "application", [
        FakeNode("Main", "frame"),
    ])
    chooser = FakeNode("App2", "application", [
        FakeNode("Save Evidence Bundle", "file chooser", [
            FakeNode("Save", "push button"),
        ]),
    ])

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_get_roots", lambda: [main, chooser])
    import src.discover.linux as discover_linux
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda n: "")

    entries = backend._walk_tree_entries()

    names = [name for _, _, name, _ in entries]
    # BFS across both registration roots.
    assert names == [
        "App1", "App2", "Main", "Save Evidence Bundle", "Save",
    ]
    matches = backend._find_controls(name="Save")
    assert len(matches) == 1


def test_walk_budget_starts_after_provider_qualification(monkeypatch):
    """Slow provider detection must not consume the BFS tree-walk budget."""
    from src.backends.linux import LinuxBackend
    import src.backends.linux.atspi as atspi_module
    import src.discover.linux as discover_linux

    class Node:
        def __init__(self, name, role, children=()):
            self.name = name
            self.role = role
            self.children = list(children)

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_child_count(self):
            return len(self.children)

        def get_child_at_index(self, index):
            return self.children[index]

    clock = {"now": 0.0}

    def slow_provider_probe(_roots):
        clock["now"] = 100.0
        return False

    root = Node("App", "application", [Node("Ready", "push button")])
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_get_roots", lambda: [root])
    monkeypatch.setattr(atspi_module.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(
        discover_linux, "_provider_has_known_id_gap", slow_provider_probe
    )
    monkeypatch.setattr(discover_linux, "_walk_budget_seconds", lambda: 1.0)
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda _node: "")

    entries = backend._walk_tree_entries()

    assert [name for _, _, name, _ in entries] == ["App", "Ready"]


def test_walk_tree_entries_skips_ids_for_known_avalonia_gap(monkeypatch):
    """Name/role actions do not pay impossible AutomationId probes."""
    from src.backends.linux import LinuxBackend
    import src.discover.linux as discover_linux

    class Node:
        def __init__(self, name, role, children=()):
            self.name = name
            self.role = role
            self.children = list(children)

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_child_count(self):
            return len(self.children)

        def get_child_at_index(self, index):
            return self.children[index]

    root = Node(
        "Avalonia Application",
        "application",
        [Node("Agent", "push button")],
    )
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_get_roots", lambda: [root])
    monkeypatch.setattr(
        discover_linux,
        "_get_automation_id",
        lambda _node: pytest.fail("Avalonia ID probe must be elided"),
    )

    entries = backend._walk_tree_entries()

    assert [(role, name, auto_id) for _, role, name, auto_id in entries] == [
        ("unknown", "Avalonia Application", ""),
        ("button", "Agent", ""),
    ]



def test_walk_tree_entries_traverses_composite_table_cell_children(monkeypatch):
    """Composite table cells with empty native names walk child renderers so native lookup matches."""
    from src.backends.linux import LinuxBackend

    class Node:
        def __init__(self, name, role, children=()):
            self.name = name
            self.role = role
            self.children = list(children)

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_child_count(self):
            return len(self.children)

        def get_child_at_index(self, index):
            return self.children[index]

    root = Node(
        "Files",
        "table",
        [
            Node(
                "",
                "table cell",
                [
                    Node("", "table cell"),
                    Node("revised-note.txt", "table cell"),
                ],
            ),
            Node(
                "231 bytes",
                "table cell",
                [Node("ignored", "panel")],
            ),
        ],
    )
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_get_roots", lambda: [root])

    entries = backend._walk_tree_entries()
    roles_names = [(role, name) for _, role, name, _ in entries]
    assert ("table cell", "revised-note.txt") in roles_names
    assert ("table cell", "231 bytes") in roles_names
    assert ("panel", "ignored") not in roles_names

    backend._atspi = True
    match = backend._find_single(name="revised-note.txt", role="table cell")
    assert match.get_name() == "revised-note.txt"

def test_find_single_uses_bbox_hit_test_with_semantic_ancestor_validation(
    monkeypatch,
):
    from src.backends.linux import LinuxBackend
    from src.backends import linux as linux_backend

    class Node:
        def __init__(self, name, role, parent=None, actions=0):
            self.name = name
            self.role = role
            self.parent = parent
            self.actions = actions

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_parent(self):
            return self.parent

        def get_n_actions(self):
            return self.actions

        def get_extents(self, _coord):
            return type("Ext", (), {"x": 10, "y": 20, "width": 80, "height": 30})()

    target = Node("Agent", "list item", actions=1)
    label = Node("Agent", "label", parent=target)

    class Root(Node):
        def __init__(self):
            super().__init__("Avalonia Application", "application")

        def get_accessible_at_point(self, _x, _y, _coord):
            return label

        def get_child_count(self):
            return 0

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_get_roots", lambda: [Root()])
    monkeypatch.setattr(
        linux_backend._helpers,
        "Atspi",
        type("Atspi", (), {"CoordType": type("Coord", (), {"SCREEN": 0, "WINDOW": 1})()}),
    )
    monkeypatch.setattr(
        backend,
        "_find_controls",
        lambda **_kwargs: pytest.fail("validated hit must avoid a full walk"),
    )

    resolved = backend._find_single(
        name="Agent",
        bbox={"left": 10, "top": 20, "width": 80, "height": 30},
    )

    assert resolved is target


def test_find_single_uses_live_validated_atspi_path_before_hit_test(monkeypatch):
    """A provider path is fast, but only a matching live name/role may act."""
    from src.backends.linux import LinuxBackend

    class Node:
        def __init__(self, name, role, children=()):
            self.name = name
            self.role = role
            self.children = list(children)

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_child_at_index(self, index):
            return self.children[index]

        def get_n_actions(self):
            return 1

        def get_extents(self, _coord):
            return type(
                "Ext", (), {"x": 10, "y": 20, "width": 80, "height": 30}
            )()

    target = Node("Agent", "list item")
    root = Node("Application", "application", [Node("Other", "panel"), target])
    backend = LinuxBackend.__new__(LinuxBackend)
    from src.backends import linux as linux_backend
    monkeypatch.setattr(
        linux_backend._helpers,
        "Atspi",
        type("Atspi", (), {"CoordType": type("Coord", (), {"SCREEN": 0, "WINDOW": 1})()}),
    )
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_get_roots", lambda: [root])
    monkeypatch.setattr(
        backend,
        "_find_controls_at_bbox",
        lambda *_args, **_kwargs: pytest.fail("validated path must avoid hit test"),
    )
    monkeypatch.setattr(
        backend,
        "_find_controls",
        lambda **_kwargs: pytest.fail("validated path must avoid full walk"),
    )

    resolved = backend._find_single(
        name="Agent",
        role="list item",
        atspi_root_index=0,
        atspi_index_path=[1],
        bbox={"left": 10, "top": 20, "width": 80, "height": 30},
    )

    assert resolved is target


def test_atspi_path_rejects_changed_semantic_identity(monkeypatch):
    from src.backends.linux import LinuxBackend

    class Node:
        def __init__(self, name, role, children=()):
            self.name = name
            self.role = role
            self.children = list(children)

        def get_name(self):
            return self.name

        def get_role_name(self):
            return self.role

        def get_child_at_index(self, index):
            return self.children[index]

    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(
        backend,
        "_get_roots",
        lambda: [Node("Application", "application", [Node("Wrong", "button")])],
    )

    assert backend._find_control_at_path(
        atspi_root_index=0,
        atspi_index_path=[0],
        name="Agent",
        role="button",
    ) == []


@pytest.mark.parametrize("live_name, live_text", [
    ("", "OPERATIONS NOTE\n" + "same prefix " * 5 + "original\n"),
    ("Search", "OPERATIONS NOTE\n" + "same prefix " * 5 + "original\n"),
    ("", "OPERATIONS NOTE\n" + "same prefix " * 5 + "different\n"),
])
def test_unnamed_native_text_target_is_revalidated_before_write(monkeypatch, live_name, live_text):
    from src.backends.linux import LinuxBackend, _helpers
    from src.discover import linux as discover_linux

    original = "OPERATIONS NOTE\n" + "same prefix " * 5 + "original\n"

    class Node:
        def __init__(self, name, text="", children=()):
            self.name, self.text, self.children = name, text, list(children)

        def get_name(self):
            return self.name

        def get_role_name(self):
            return "text"

        def get_child_at_index(self, index):
            return self.children[index]

    backend = LinuxBackend.__new__(LinuxBackend)
    target = Node(live_name, live_text)
    decoy = Node("", original)
    monkeypatch.setattr(backend, "_get_roots", lambda: [Node("Application", children=[target, decoy])])
    monkeypatch.setattr(discover_linux, "_get_text_content", lambda acc: acc.text)

    def write_control(acc, text):
        acc.text = text
        return True

    monkeypatch.setattr(_helpers, "_editable_set_text", write_control)
    selector = {
        "atspi_root_index": 0, "atspi_index_path": [0],
        "name": "", "role": "edit", "text_discriminator": original,
    }
    if live_name == "" and live_text == original:
        backend.set_text(text="Updated", **selector)
        assert target.text == "Updated"
    else:
        with pytest.raises(RuntimeError):
            backend.set_text(text="Updated", **selector)
        assert target.text == live_text
    assert decoy.text == original


# ── Walk cost: bounds fast path, threaded order, id-probe elision ──────

def test_get_bounds_uses_direct_extents():
    """_get_bounds prefers Accessible.get_extents (one D-Bus call)."""
    import types
    from src.discover.linux import _get_bounds

    class Acc:
        def get_extents(self, coord):
            return types.SimpleNamespace(x=1, y=2, width=3, height=4)

        def get_component(self):
            raise AssertionError("legacy path must not run")

    assert _get_bounds(Acc()) == {
        "left": 1, "top": 2, "right": 4, "bottom": 6, "width": 3, "height": 4,
    }


def test_get_bounds_falls_back_to_component():
    """_get_bounds falls back to get_component when direct extents raise."""
    import types
    from src.discover.linux import _get_bounds

    class Comp:
        def get_extents(self, coord):
            return types.SimpleNamespace(x=5, y=6, width=7, height=8)

    class Acc:
        def get_extents(self, coord):
            raise RuntimeError("no proxy mix-in")

        def get_component(self):
            return Comp()

    assert _get_bounds(Acc()) == {
        "left": 5, "top": 6, "right": 12, "bottom": 14, "width": 7, "height": 8,
    }


def test_get_bounds_direct_none_skips_fallback():
    """A clean None from direct extents means no bounds, not 'try legacy'."""
    from src.discover.linux import _get_bounds

    class Acc:
        def get_extents(self, coord):
            return None

        def get_component(self):
            raise AssertionError("legacy path must not run")

    assert _get_bounds(Acc()) is None


class _Gtk4StyleAcc:
    """Mimics a GTK4/Wayland Component: SCREEN always answers (0,0),
    WINDOW answers truthfully. Records which coordinate spaces were read."""

    def __init__(self, window_box):
        self.window_box = window_box
        self.read_coords = []

    def get_extents(self, coord):
        self.read_coords.append(coord)
        if coord == 0:  # Atspi.CoordType.SCREEN
            import types

            return types.SimpleNamespace(
                x=0, y=0,
                width=self.window_box["width"],
                height=self.window_box["height"],
            )
        import types

        return types.SimpleNamespace(
            x=self.window_box["left"],
            y=self.window_box["top"],
            width=self.window_box["width"],
            height=self.window_box["height"],
        )

    def get_component(self):
        raise AssertionError("legacy component path must not run")


def test_get_bounds_default_refuses_zero_origin_screen_fiction(monkeypatch):
    """GTK4 answers every SCREEN query with (0,0,w,h); when a WINDOW read
    disagrees (non-origin), the default re-read must return the window-local
    box instead of bogus screen geometry (Search landing on New Tab)."""
    import src.discover.linux as discover_linux

    class FakeCoordType:
        SCREEN = 0
        WINDOW = 1

    class FakeAtspi:
        CoordType = FakeCoordType

    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    acc = _Gtk4StyleAcc({"left": 122, "top": 432, "width": 218, "height": 35})

    box = discover_linux._get_bounds(acc)

    assert box == {
        "left": 122, "top": 432, "right": 340, "bottom": 467,
        "width": 218, "height": 35,
    }
    # SCREEN was tried first, then the WINDOW re-read.
    assert acc.read_coords == [0, 1]


def test_get_bounds_default_keeps_true_screen_answer(monkeypatch):
    """A non-origin SCREEN answer is returned untouched (X11/Qt shape) and
    no second read is spent."""
    import types

    import src.discover.linux as discover_linux

    class FakeCoordType:
        SCREEN = 0
        WINDOW = 1

    class FakeAtspi:
        CoordType = FakeCoordType

    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)

    class Acc:
        def __init__(self):
            self.read_coords = []

        def get_extents(self, coord):
            self.read_coords.append(coord)
            return types.SimpleNamespace(x=500, y=300, width=40, height=20)

        def get_component(self):
            raise AssertionError("legacy path must not run")

    acc = Acc()
    box = discover_linux._get_bounds(acc)

    assert box == {
        "left": 500, "top": 300, "right": 540, "bottom": 320,
        "width": 40, "height": 20,
    }
    assert acc.read_coords == [0]


def test_get_bounds_explicit_screen_fails_closed_on_gtk4_fiction(monkeypatch):
    """coord_type=SCREEN must report unavailability (None) on providers
    that only answer (0,0) — never relabel window-local as screen."""
    import src.discover.linux as discover_linux

    class FakeCoordType:
        SCREEN = 0
        WINDOW = 1

    class FakeAtspi:
        CoordType = FakeCoordType

    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    acc = _Gtk4StyleAcc({"left": 122, "top": 432, "width": 218, "height": 35})

    assert discover_linux._get_bounds(acc, coord_type=0) is None
    # Exactly one read: the pinned SCREEN query, no window re-read.
    assert acc.read_coords == [0]


def test_get_bounds_explicit_window_returns_local_box(monkeypatch):
    """coord_type=WINDOW returns the truthful window-local box."""
    import src.discover.linux as discover_linux

    class FakeCoordType:
        SCREEN = 0
        WINDOW = 1

    class FakeAtspi:
        CoordType = FakeCoordType

    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    acc = _Gtk4StyleAcc({"left": 122, "top": 432, "width": 218, "height": 35})

    box = discover_linux._get_bounds(acc, coord_type=1)

    assert box == {
        "left": 122, "top": 432, "right": 340, "bottom": 467,
        "width": 218, "height": 35,
    }
    assert acc.read_coords == [1]


def test_get_bounds_default_keeps_origin_claim_when_window_agrees(monkeypatch):
    """A (0,0) screen claim is only kept when the window-local read truly
    agrees the control sits at the window origin (0,0)."""
    import src.discover.linux as discover_linux

    class FakeCoordType:
        SCREEN = 0
        WINDOW = 1

    class FakeAtspi:
        CoordType = FakeCoordType

    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    acc = _Gtk4StyleAcc({"left": 0, "top": 0, "width": 34, "height": 34})

    box = discover_linux._get_bounds(acc)

    assert box == {
        "left": 0, "top": 0, "right": 34, "bottom": 34,
        "width": 34, "height": 34,
    }
    assert acc.read_coords == [0, 1]


def test_interface_set_gates_invalid_component_and_action_probes():
    """Mixed-in methods must not call toolkit code for absent interfaces."""
    import src.discover.linux as discover_linux

    class Acc:
        def get_interfaces(self):
            return [
                "org.a11y.atspi.Accessible",
                "org.a11y.atspi.Text",
            ]

        def get_extents(self, coord):
            raise AssertionError("Component was not advertised")

        def get_n_actions(self):
            raise AssertionError("Action was not advertised")

    acc = Acc()
    interfaces = discover_linux._get_interfaces(acc)

    assert interfaces == frozenset({"accessible", "text"})
    assert discover_linux._get_bounds(acc, interfaces=interfaces) is None
    assert discover_linux._get_actions(acc, interfaces=interfaces) == []


def test_interface_set_allows_advertised_component_and_action_probes(monkeypatch):
    """Advertised modern interfaces retain the fast direct-proxy path."""
    import types
    import src.discover.linux as discover_linux

    class Acc:
        def get_interfaces(self):
            return ["Component", "Action"]

        def get_component(self):
            return self

        def get_extents(self, coord):
            return types.SimpleNamespace(x=2, y=3, width=5, height=7)

        def get_n_actions(self):
            return 1

        def get_action_name(self, index):
            return "click"

    monkeypatch.setattr(
        discover_linux,
        "Atspi",
        type("A", (), {"CoordType": type("CT", (), {"SCREEN": 0})}),
    )
    acc = Acc()
    interfaces = discover_linux._get_interfaces(acc)

    assert discover_linux._get_bounds(acc, interfaces=interfaces) == {
        "left": 2,
        "top": 3,
        "right": 7,
        "bottom": 10,
        "width": 5,
        "height": 7,
    }
    assert discover_linux._get_actions(acc, interfaces=interfaces) == ["click"]


def test_advertised_component_uses_live_proxy_guard(monkeypatch):
    """A stale advertised Component stops before the mixed-in D-Bus method."""
    import src.discover.linux as discover_linux

    class Acc:
        def get_component(self):
            return None

        def get_extents(self, coord):
            raise AssertionError("stale Component must not be called")

    monkeypatch.setattr(
        discover_linux,
        "Atspi",
        type("A", (), {"CoordType": type("CT", (), {"SCREEN": 0})}),
    )

    assert discover_linux._get_bounds(
        Acc(),
        interfaces=frozenset({"component"}),
    ) is None


class _WalkFakeNode:
    """Full-method AT-SPI fake for _walk_tree/_walk_app tests."""

    def __init__(self, name, role="push button", children=None, auto_id=""):
        self._name = name
        self._role = role
        self._children = children or []
        self._auto_id = auto_id
        self.attr_calls = 0

    def get_name(self):
        return self._name

    def get_role_name(self):
        return self._role

    def get_attributes(self):
        self.attr_calls += 1
        return f"id:{self._auto_id}" if self._auto_id else ""

    def get_id(self):
        return None

    def get_extents(self, coord):
        return None

    def get_state_set(self):
        return None

    def get_action(self):
        return None

    def get_child_count(self):
        return len(self._children)

    def get_child_at_index(self, index):
        return self._children[index]


def _ordered_fake_tree():
    grandchildren = [
        _WalkFakeNode(f"g{i}", children=[_WalkFakeNode(f"g{i}leaf")])
        for i in range(3)
    ]
    children = [
        _WalkFakeNode(f"c{i}", role="panel", children=grandchildren)
        for i in range(3)
    ]
    return _WalkFakeNode("root", role="window", children=children)


def test_walk_app_threaded_matches_serial_order():
    """Threaded subtree walk returns byte-identical results to serial DFS."""
    import src.discover.linux as discover_linux

    serial_results = []
    serial_status = {"nodes": 0, "reason": "done"}
    discover_linux._walk_app(
        _ordered_fake_tree(), max_depth=20, results=serial_results,
        status=serial_status, workers=1,
    )

    threaded_results = []
    threaded_status = {"nodes": 0, "reason": "done"}
    discover_linux._walk_app(
        _ordered_fake_tree(), max_depth=20, results=threaded_results,
        status=threaded_status, workers=3,
    )

    assert threaded_results == serial_results
    assert threaded_status["nodes"] == serial_status["nodes"]
    assert threaded_status["reason"] == "done"


def test_walk_threads_defaults_to_serial_and_allows_explicit_override(monkeypatch):
    import src.discover.linux as discover_linux

    monkeypatch.delenv("VT_ATSPI_WALK_THREADS", raising=False)
    assert discover_linux._walk_threads() == 1

    monkeypatch.setenv("VT_ATSPI_WALK_THREADS", "3")
    assert discover_linux._walk_threads() == 3


def test_id_probe_latch_rules(monkeypatch):
    """Latch: id-less roles elide, id roles stay probed, unseen roles probe."""
    import src.discover.linux as discover_linux

    monkeypatch.setattr(discover_linux, "_ID_PROBE_LATCH", {})

    discover_linux._update_id_probe_latch(7, [
        {"role": "panel"},
        {"role": "button", "automation_id": "ok"},
    ])
    assert discover_linux._should_probe_ids(7, "panel") is False
    assert discover_linux._should_probe_ids(7, "button") is True
    assert discover_linux._should_probe_ids(7, "list") is True  # unseen role
    assert discover_linux._should_probe_ids(None, "panel") is True  # no pid

    # A probed role never goes back to elided.
    discover_linux._update_id_probe_latch(7, [{"role": "button"}])
    assert discover_linux._should_probe_ids(7, "button") is True

    # VT_ATSPI_FULL_PROBES=1 restores eager probing.
    monkeypatch.setenv("VT_ATSPI_FULL_PROBES", "1")
    assert discover_linux._should_probe_ids(7, "panel") is True


def test_walk_tree_skips_id_probe_for_elided_role(monkeypatch):
    """An elided (pid, role) skips get_attributes and yields no id."""
    import src.discover.linux as discover_linux

    monkeypatch.setattr(discover_linux, "_ID_PROBE_LATCH", {42: {"panel": False}})
    node = _WalkFakeNode("p", role="panel", auto_id="should-be-skipped")
    results = []
    discover_linux._walk_tree(node, 0, 5, results, pid=42)
    assert node.attr_calls == 0
    assert results[0]["automation_id"] == ""


def test_walk_tree_probes_id_for_latched_role(monkeypatch):
    """A role with a known id keeps the probe; the id is extracted."""
    import src.discover.linux as discover_linux

    monkeypatch.setattr(discover_linux, "_ID_PROBE_LATCH", {42: {"button": True}})
    node = _WalkFakeNode("b", role="button", auto_id="real-id")
    results = []
    discover_linux._walk_tree(node, 0, 5, results, pid=42)
    assert node.attr_calls == 1
    assert results[0]["automation_id"] == "real-id"


def test_linux_activate_prefers_activate_action(monkeypatch):
    """activate invokes the control's 'activate' AT-SPI action."""
    from src.backends.linux import LinuxBackend

    invoked = []

    class Action:
        n_actions = 2

        def get_name(self, index):
            return ["press", "activate"][index]

        def doAction(self, index):
            invoked.append(index)

    class Acc:
        def get_action(self):
            return Action()

    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **selector: Acc())

    with best_effort_operation("act", action_type="activate"):
        method = backend.activate(automation_id="SomeControl")

    assert method == "atspi_action:activate"
    assert invoked == [1]


def test_linux_set_value_uses_value_interface(monkeypatch):
    """set_value sets a numeric value through the AT-SPI Value interface."""
    from src.backends.linux import LinuxBackend

    seen = []

    class Value:
        def set_current_value(self, number):
            seen.append(number)

        def get_current_value(self):
            return 3.0

    class Acc:
        def get_value(self):
            return Value()

    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **selector: Acc())

    with best_effort_operation("act", action_type="set_value"):
        result = backend.set_value(value=3, automation_id="IntensitySlider")
    assert result == {"method": "atspi_value", "read_back": "3.0"}
    assert seen == [3.0]


def test_linux_set_value_falls_back_to_set_text(monkeypatch):
    """set_value falls back to the text path when no Value interface exists."""
    from src.backends.linux import LinuxBackend

    class Acc:
        def get_value(self):
            raise NotImplementedError

    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **selector: Acc())
    monkeypatch.setattr(
        backend, "set_text", lambda text="", **sel: f"stub_set_text:{text}"
    )
    monkeypatch.setattr(backend, "_read_value_text", lambda acc: None)

    result = backend.set_value(value="abc", automation_id="QueryInput")

    assert result == {"method": "stub_set_text:abc", "read_back": None}


def test_linux_select_cell_picks_requested_column_cell(monkeypatch):
    """select_cell finds the row like select_row, then invokes the column's cell."""
    from src.backends.linux import LinuxBackend

    invoked = []

    class Action:
        n_actions = 1

        def get_name(self, index):
            return "select"

        def doAction(self, index):
            invoked.append(index)

    class Cell:
        def __init__(self, name):
            self._name = name

        def get_name(self):
            return self._name

        def get_action(self):
            return Action()

    grid = object()
    row = object()
    cells = [Cell("FW-001"), Cell("High")]
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **selector: grid)
    monkeypatch.setattr(backend, "_accessible_rows", lambda value: [row])
    monkeypatch.setattr(backend, "_accessible_text", lambda acc: "FW-001 | High")
    monkeypatch.setattr(backend, "_row_cells", lambda value: cells)
    monkeypatch.setattr(
        backend, "_column_headers", lambda value: ["ID", "Severity"]
    )
    monkeypatch.setattr(
        backend, "_get_control_info", lambda acc: {"selected": True}
    )

    with best_effort_operation("act", action_type="select_cell"):
        result = backend.select_cell(
            where={"ID": "FW-001"},
            column="Severity",
            automation_id="FindingsDataGrid",
        )
    assert result["column_index"] == 1
    assert result["selected"] is True
    assert invoked == [0]  # one cell action fired, on the Severity cell


def test_linux_column_headers_use_normalized_header_item_role():
    """AT-SPI column headers normalize to ``header item`` and remain usable."""
    from src.backends.linux import LinuxBackend

    class Node:
        def __init__(self, name="", role="", children=None):
            self._name = name
            self._role = role
            self._children = children or []

        def get_name(self):
            return self._name

        def get_role_name(self):
            return self._role

        def get_child_count(self):
            return len(self._children)

        def get_child_at_index(self, index):
            return self._children[index]

    grid = Node(
        role="table",
        children=[
            Node(
                role="panel",
                children=[
                    Node("FINDING", "column header"),
                    Node("SEVERITY", "column header"),
                ],
            )
        ],
    )
    backend = LinuxBackend.__new__(LinuxBackend)

    assert backend._column_headers(grid) == ["FINDING", "SEVERITY"]
    assert backend._column_index_for(grid, "SEVERITY") == 1


def test_linux_select_cell_rejects_unknown_column(monkeypatch):
    """select_cell raises when no column header matches."""
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **selector: object())
    monkeypatch.setattr(backend, "_accessible_rows", lambda value: [object()])
    monkeypatch.setattr(backend, "_accessible_text", lambda acc: "FW-001")
    monkeypatch.setattr(backend, "_row_cells", lambda value: [object()])
    monkeypatch.setattr(backend, "_column_headers", lambda value: ["ID"])

    import pytest as _pytest

    with _pytest.raises(RuntimeError, match="column not found"):
        backend.select_cell(
            where={"ID": "FW-001"}, column="Nope",
            automation_id="FindingsDataGrid",
        )


def test_linux_drag_presses_moves_releases(monkeypatch):
    """drag issues mousedown -> mousemove(s) -> mouseup in order."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    with best_effort_operation("act", action_type="drag"):
        method = backend.drag(10, 20, 300, 20)

    assert method == "xdotool"
    assert ("mousedown", "1") in calls
    assert ("mouseup", "1") in calls
    assert ("mousemove", "10", "20") in calls
    assert ("mousemove", "300", "20") in calls
    assert calls.index(("mousedown", "1")) < calls.index(("mousemove", "300", "20"))
    assert calls.index(("mousemove", "300", "20")) < calls.index(("mouseup", "1"))


def test_linux_resize_window_issues_windowsize(monkeypatch):
    """resize_window resizes the managed window via xdotool windowsize."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = 123
    method = backend.resize_window(1280, 800)

    assert method == "xdotool"
    assert ("windowsize", "123", "1280", "800") in calls


def test_linux_resize_window_requires_managed_window():
    """resize_window raises when no window is attached."""
    from src.backends.linux import LinuxBackend
    import pytest as _pytest

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None

    with _pytest.raises(RuntimeError, match="requires a managed window"):
        backend.resize_window(1280, 800)


class _NamedItem:
    def __init__(self, name):
        self._name = name

    def get_name(self):
        return self._name


def test_select_combo_refuses_a_partial_option_label_before_any_input(monkeypatch):
    """A partial value like 'High' ranks the option 'High - Deep Hunt /
    Forensics' first, but the option's label is not the admitted value:
    refused in preflight, nothing clicked or invoked."""
    from src.backends.linux import LinuxBackend

    combo = object()
    item = _NamedItem("High - Deep Hunt / Forensics")
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_find_single", lambda **kw: combo)
    monkeypatch.setattr(backend, "_get_control_info", lambda acc: {"expanded": True})

    monkeypatch.setattr(
        backend, "_scoped_discovery",
        lambda parent, role, name=None: ([_NamedItem("Low - Critical Threat Triage"), item], []),
    )
    invoked = []
    monkeypatch.setattr(
        backend,
        "_invoke_accessible_action",
        lambda acc, preferred, **kw: invoked.append(acc) or "atspi_action",
    )
    monkeypatch.setattr(
        backend,
        "_authoritative_screen_bounds",
        lambda acc: {"left": 0, "top": 0, "width": 100, "height": 30},
    )

    import pytest
    from src.platform.contracts import InputError

    clicks = []
    monkeypatch.setattr(backend, "click_at", lambda x, y: clicks.append((x, y)) or "xdotool")
    with pytest.raises(InputError) as refused:
        backend.select_combo(value="High", name="Some combo")

    assert refused.value.outcome == "not_applied"
    assert invoked == [] and clicks == []


class _NewApiActionAcc:
    """pyatspi ≥ 2.46 shape: Action mixed into the Accessible itself."""

    def __init__(self, names):
        self._names = names
        self.performed = []

    def get_role_name(self):
        return "push button"

    def get_n_actions(self):
        return len(self._names)

    def get_action_name(self, i):
        return self._names[i]

    def do_action(self, i):
        self.performed.append(i)
        return True


def test_discover_action_enumeration_caps_corrupt_modern_count():
    import src.discover.linux as discover_linux

    class CorruptActions:
        calls = 0

        def get_n_actions(self):
            return 1_000_000_000

        def get_action_name(self, i):
            self.calls += 1
            return f"action-{i}"

    acc = CorruptActions()
    actions = discover_linux._get_actions(acc)

    assert len(actions) == discover_linux._MAX_ACTIONS_PER_NODE
    assert acc.calls == discover_linux._MAX_ACTIONS_PER_NODE


def test_discover_action_enumeration_caps_corrupt_legacy_count():
    import src.discover.linux as discover_linux

    class LegacyAction:
        n_actions = 1_000_000_000
        calls = 0

        def get_name(self, i):
            self.calls += 1
            return f"action-{i}"

    class LegacyAcc:
        def __init__(self):
            self.action = LegacyAction()

        def get_action(self):
            return self.action

    acc = LegacyAcc()
    actions = discover_linux._get_actions(acc)

    assert len(actions) == discover_linux._MAX_ACTIONS_PER_NODE
    assert acc.action.calls == discover_linux._MAX_ACTIONS_PER_NODE


def test_invoke_action_uses_new_pyatspi_api():
    """_invoke_accessible_action must work when the Accessible implements
    Action directly (pyatspi ≥ 2.46); the legacy get_action()/n_actions
    shape raises AttributeError there and previously fell back silently."""
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    acc = _NewApiActionAcc(["click"])
    with best_effort_operation("act", action_type="click"):
        method = backend._invoke_accessible_action(acc, preferred=("press", "click"))
    assert method == "atspi_action:click"
    assert acc.performed == [0]


def test_invoke_action_legacy_shape_still_works():
    """Legacy pyatspi (separate Action object) keeps working."""
    from src.backends.linux import LinuxBackend

    class LegacyAction:
        n_actions = 1

        def __init__(self):
            self.performed = []

        def get_name(self, i):
            return "press"

        def doAction(self, i):
            self.performed.append(i)

    class LegacyAcc:
        def __init__(self):
            self.action = LegacyAction()

        def get_action(self):
            return self.action

    # No get_n_actions attribute -> legacy branch.
    backend = LinuxBackend.__new__(LinuxBackend)
    acc = LegacyAcc()
    with best_effort_operation("act", action_type="click"):
        method = backend._invoke_accessible_action(acc, preferred=("press",))
    assert method == "atspi_action:press"
    assert acc.action.performed == [0]


def test_invoke_action_explicit_false_is_not_applied_without_coordinate_fallback(
    monkeypatch,
):
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import ActionRefusedError

    class RefusingAcc(_NewApiActionAcc):
        def do_action(self, i):
            self.performed.append(i)
            return False

    backend = LinuxBackend.__new__(LinuxBackend)
    clicks = []
    monkeypatch.setattr(
        backend,
        "click_at",
        lambda x, y: clicks.append((x, y)) or "xdotool",
    )
    acc = RefusingAcc(["click"])

    with best_effort_operation("act", action_type="click"):
        with pytest.raises(ActionRefusedError) as exc_info:
            backend._invoke_accessible_action(acc, preferred=("click",))
    assert exc_info.value.outcome == "not_applied"
    assert acc.performed == [0]
    assert clicks == []


def test_invoke_action_standard_element_not_enabled_is_not_applied(monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import ActionRefusedError

    class ElementNotEnabledError(RuntimeError):
        domain = "atspi_error"
        code = 1
        message = "Element not enabled."

    class RefusingAcc(_NewApiActionAcc):
        def do_action(self, i):
            self.performed.append(i)
            raise ElementNotEnabledError(ElementNotEnabledError.message)

    backend = LinuxBackend.__new__(LinuxBackend)
    clicks = []
    monkeypatch.setattr(
        backend,
        "click_at",
        lambda x, y: clicks.append((x, y)) or "xdotool",
    )
    acc = RefusingAcc(["click"])

    with best_effort_operation("act", action_type="click"):
        with pytest.raises(ActionRefusedError) as exc_info:
            backend._invoke_accessible_action(acc, preferred=("click",))
    assert acc.performed == [0]
    assert clicks == []


def test_invoke_action_unclassified_provider_error_remains_unknown(monkeypatch):
    from src.backends.linux import LinuxBackend

    class FailingAcc(_NewApiActionAcc):
        def do_action(self, i):
            self.performed.append(i)
            raise RuntimeError("D-Bus transport disconnected")

    backend = LinuxBackend.__new__(LinuxBackend)
    clicks = []
    monkeypatch.setattr(
        backend,
        "click_at",
        lambda x, y: clicks.append((x, y)) or "xdotool",
    )
    acc = FailingAcc(["click"])

    with best_effort_operation("act", action_type="click"):
        with pytest.raises(RuntimeError, match="transport disconnected"):
            backend._invoke_accessible_action(acc, preferred=("click",))


def test_toggle_without_action_or_bounds_is_known_not_applied(monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import InputError

    backend = LinuxBackend.__new__(LinuxBackend)
    acc = _NewApiActionAcc([])
    clicks = []
    monkeypatch.setattr(backend, "_find_single", lambda **selector: acc)
    monkeypatch.setattr(backend, "_get_control_info", lambda control: {})
    monkeypatch.setattr(backend, "_authoritative_screen_bounds", lambda control: None)
    monkeypatch.setattr(backend, "click_at", lambda x, y: clicks.append((x, y)))

    with pytest.raises(InputError) as exc_info:
        backend.toggle(name="Open", role="button")

    assert exc_info.value.outcome == "not_applied"
    assert acc.performed == []
    assert clicks == []


def test_invoke_action_without_advertised_actions_keeps_coordinate_fallback(
    monkeypatch,
):
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    clicks = []
    monkeypatch.setattr(
        backend,
        "click_at",
        lambda x, y: clicks.append((x, y)) or "xdotool",
    )
    monkeypatch.setattr(
        backend,
        "_authoritative_screen_bounds",
        lambda acc: {"left": 10, "top": 20, "width": 40, "height": 30},
    )
    acc = _NewApiActionAcc([])

    method = backend._invoke_accessible_action(acc, preferred=("click",))

    assert method == "xdotool"
    assert clicks == [(30, 35)]


def test_click_action_enumeration_error_never_injects_coordinates(monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.backends.linux import _helpers

    class InspectionFailingAcc:
        def get_role_name(self):
            return "push button"

        def get_n_actions(self):
            raise RuntimeError("AT-SPI action enumeration disconnected")

    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(
        backend,
        "_find_single",
        lambda **kwargs: InspectionFailingAcc(),
    )
    xdotool_calls = []
    monkeypatch.setattr(
        _helpers,
        "_xdotool",
        lambda *args, **kwargs: xdotool_calls.append(args),
    )

    with pytest.raises(RuntimeError, match="enumeration disconnected"):
        backend.click(name="Uncertain control", role="button")

    assert xdotool_calls == []


def test_click_advertised_refusal_never_injects_coordinates(monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.backends.linux import _helpers
    from src.platform.contracts import ActionRefusedError

    class RefusingAcc(_NewApiActionAcc):
        def do_action(self, i):
            self.performed.append(i)
            return False

    backend = LinuxBackend.__new__(LinuxBackend)
    acc = RefusingAcc(["click"])
    monkeypatch.setattr(backend, "_find_single", lambda **kwargs: acc)
    xdotool_calls = []
    monkeypatch.setattr(
        _helpers,
        "_xdotool",
        lambda *args, **kwargs: xdotool_calls.append(args),
    )

    with best_effort_operation("act", action_type="click"):
        with pytest.raises(ActionRefusedError):
            backend.click(name="Semantic refusal probe", role="button")

    assert acc.performed == [0]
    assert xdotool_calls == []


def test_click_without_actions_still_injects_coordinates(monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.backends.linux import _helpers

    backend = LinuxBackend.__new__(LinuxBackend)
    acc = _NewApiActionAcc([])
    monkeypatch.setattr(backend, "_find_single", lambda **kwargs: acc)
    monkeypatch.setattr(
        backend,
        "_authoritative_screen_bounds",
        lambda accessible: {"left": 10, "top": 20, "width": 40, "height": 30},
    )
    xdotool_calls = []
    monkeypatch.setattr(
        _helpers,
        "_xdotool",
        lambda *args, **kwargs: xdotool_calls.append(args),
    )

    with best_effort_operation("act", action_type="click"):
        method = backend.click(name="Coordinate-only control", role="button")

    assert method == "xdotool"
    assert xdotool_calls == [
        ("mousemove", "30", "35"),
        ("click", "1"),
    ]


@pytest.mark.parametrize("semantic_focus", [True, False])
def test_click_editor_preserves_text_despite_destructive_first_action(
    monkeypatch, semantic_focus
):
    from src.backends.linux import LinuxBackend, _helpers

    class Editor(_NewApiActionAcc):
        text = "Keep this first line.\nKeep this second line."
        focused = False

        def get_role_name(self):
            return "text"

        def do_action(self, i):
            self.text = self.text.split("\n", 1)[1]
            return True

    editor = Editor(["buffer.delete-line", "clipboard.cut"])
    original = editor.text
    backend = LinuxBackend.__new__(LinuxBackend)
    monkeypatch.setattr(backend, "_find_single", lambda **kwargs: editor)

    def focus(acc):
        acc.focused = semantic_focus
        return semantic_focus

    def pointer(*args, **kwargs):
        if args == ("click", "1"):
            editor.focused = True

    monkeypatch.setattr(_helpers, "_component_grab_focus", focus)
    monkeypatch.setattr(_helpers, "_xdotool", pointer)
    monkeypatch.setattr(
        backend, "_authoritative_screen_bounds",
        lambda acc: {"left": 10, "top": 20, "width": 40, "height": 30},
    )

    with best_effort_operation("act", action_type="click"):
        backend.click(name="")

    assert editor.text == original
    assert editor.focused


def test_click_tab_advertised_refusal_never_injects_coordinates(monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.backends.linux import _helpers
    from src.platform.contracts import ActionRefusedError

    class RefusingAcc(_NewApiActionAcc):
        def do_action(self, i):
            self.performed.append(i)
            return False

        def get_name(self):
            return "Findings"

    backend = LinuxBackend.__new__(LinuxBackend)
    acc = RefusingAcc(["click"])
    monkeypatch.setattr(backend, "_find_single", lambda **kwargs: acc)
    xdotool_calls = []
    monkeypatch.setattr(
        _helpers,
        "_xdotool",
        lambda *args, **kwargs: xdotool_calls.append(args),
    )

    with best_effort_operation("act", action_type="click_tab"):
        with pytest.raises(ActionRefusedError):
            backend.click_tab(value="Findings", role="tab item")

    assert acc.performed == [0]
    assert xdotool_calls == []


def test_click_chooses_primary_action_over_zero_index(monkeypatch):
    from src.backends.linux import LinuxBackend

    class MultiActionAcc(_NewApiActionAcc):
        def get_role_name(self):
            return "table cell"

    backend = LinuxBackend.__new__(LinuxBackend)
    acc = MultiActionAcc(["expand or contract", "edit", "activate"])
    monkeypatch.setattr(backend, "_find_single", lambda **kwargs: acc)

    with best_effort_operation("act", action_type="click"):
        method = backend.click(name="stale-handle-save-reopen/final", role="table cell")

    assert method == "atspi_action"
    assert acc.performed == [2]


def test_cell_selection_does_not_climb_an_unrelated_container():
    from types import SimpleNamespace
    from src.backends.linux import _helpers

    selected = []
    selection = SimpleNamespace(
        select_child=lambda index: selected.append(index) or True,
        is_child_selected=lambda index: index in selected,
    )
    owner = SimpleNamespace(get_selection_iface=lambda: selection)
    panel = SimpleNamespace(
        get_role_name=lambda: "panel",
        get_parent=lambda: owner,
        get_index_in_parent=lambda: 3,
    )
    cell = _NewApiActionAcc(["listitem.scroll-to"])
    cell.get_role_name = lambda: "table cell"
    cell.get_parent = lambda: panel
    cell.get_index_in_parent = lambda: 0

    assert _helpers._native_select(cell) is False
    assert selected == []
    assert cell.performed == []


class _MockAtspiApp:
    """The bus half of a mock accessible's D-Bus object identity."""

    bus_name = ":1.99"


class GtkMockTableCell(_NewApiActionAcc):
    def __init__(self, name="", role="table cell", parent=None, row_index=0, col_index=0, children=None):
        super().__init__(["expand or contract", "edit", "activate"])
        self._name = name
        self._role = role
        self._parent = parent
        self._row_index = row_index
        self._col_index = col_index
        self._children = children or []
        for child in self._children:
            child._parent = self
        # Each mock cell is its own D-Bus object.
        self.app, self.path = _MockAtspiApp(), f"/cell/{id(self)}"

    def get_name(self):
        return self._name

    def get_role_name(self):
        return self._role

    def get_parent(self):
        return self._parent

    def get_child_count(self):
        return len(self._children)

    def get_child_at_index(self, i):
        return self._children[i]


class GtkMockHeaderItem:
    def __init__(self, name, parent=None):
        self._name = name
        self._role = "header item"
        self._parent = parent

    def get_name(self):
        return self._name

    def get_role_name(self):
        return self._role

    def get_parent(self):
        return self._parent

    def get_child_count(self):
        return 0

    def get_child_at_index(self, i):
        return None


class GtkMockFilesTable:
    def __init__(self):
        self._name = "Files"
        self._role = "table"
        self.selected_rows = {0}
        # A D-Bus object identity, as every libatspi accessible has.
        # Replacing a selection deselects only snapshot members re-proved by it.
        self.app, self.path = _MockAtspiApp(), "/files-table"

        # 2 Column headers: "Name", "Size"
        self.headers = [
            GtkMockHeaderItem("Name", parent=self),
            GtkMockHeaderItem("Size", parent=self),
        ]

        # Row 0: source-note.txt (not the saved file!)
        self.cell_0_0 = GtkMockTableCell(name="source-note.txt", parent=self, row_index=0, col_index=0)
        self.cell_0_1 = GtkMockTableCell(name="120 bytes", parent=self, row_index=0, col_index=1)

        # Row 1: saved file revised-note.txt, where filename renderer is nested inside cell (1, 0)
        self.renderer_icon = GtkMockTableCell(name="", role="table cell", parent=None, row_index=1, col_index=0)
        self.renderer_filename = GtkMockTableCell(
            name="revised-note.txt", role="table cell", parent=None, row_index=1, col_index=0
        )
        self.cell_1_0 = GtkMockTableCell(
            name="",  # Composite cell name empty
            parent=self,
            row_index=1,
            col_index=0,
            children=[self.renderer_icon, self.renderer_filename],
        )
        self.cell_1_1 = GtkMockTableCell(name="231 bytes", parent=self, row_index=1, col_index=1)

        # Row 2: another file with same size to verify multi-column constraint disambiguation
        self.cell_2_0 = GtkMockTableCell(name="other-note.txt", parent=self, row_index=2, col_index=0)
        self.cell_2_1 = GtkMockTableCell(name="231 bytes", parent=self, row_index=2, col_index=1)

        self._grid_cells = [
            [self.cell_0_0, self.cell_0_1],
            [self.cell_1_0, self.cell_1_1],
            [self.cell_2_0, self.cell_2_1],
        ]

        # GTK table direct children: headers followed by all cells
        # Direct child ordinals do NOT match row indices!
        self._children = [
            self.headers[0],
            self.headers[1],
            self.cell_0_0,
            self.cell_0_1,
            self.cell_1_0,
            self.cell_1_1,
            self.cell_2_0,
            self.cell_2_1,
        ]

    def get_name(self):
        return self._name

    def get_role_name(self):
        return self._role

    def get_parent(self):
        return None

    def get_child_count(self):
        return len(self._children)

    def get_child_at_index(self, i):
        return self._children[i]

    # Native Table interface
    def get_table_iface(self):
        return self

    def get_table(self):
        return self

    def get_n_rows(self):
        return len(self._grid_cells)

    def get_n_columns(self):
        return len(self._grid_cells[0])

    def get_accessible_at(self, row, column):
        if 0 <= row < len(self._grid_cells) and 0 <= column < len(self._grid_cells[row]):
            return self._grid_cells[row][column]
        return None

    def add_row_selection(self, row):
        if 0 <= row < len(self._grid_cells):
            self.selected_rows.add(row)
            return True
        return False

    def is_row_selected(self, row):
        return row in self.selected_rows

    def get_selected_rows(self):
        return sorted(self.selected_rows)

    def remove_row_selection(self, row):
        self.selected_rows.discard(row)
        return True


def _mock_row_index_of_cell(acc):
    if hasattr(acc, "_row_index"):
        return acc._row_index
    return None


@pytest.mark.parametrize("action_type", ["select_row", "select_cell"])
def test_native_missing_row_is_not_applied_before_selection(monkeypatch, action_type):
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import InputError

    backend = LinuxBackend.__new__(LinuxBackend)
    table = GtkMockFilesTable()
    monkeypatch.setattr(backend, "_find_single", lambda **kwargs: table)
    with pytest.raises(InputError) as failure:
        getattr(backend, action_type)(name="Files", row_text="missing-document.pdf")
    assert failure.value.outcome == "not_applied"
    assert table.selected_rows == {0}


def test_click_disabled_control_refuses_before_dispatch(monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import ActionRefusedError
    import gi
    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    class DisabledAcc(_NewApiActionAcc):
        def get_state_set(self):
            return Atspi.StateSet.new([Atspi.StateType.VISIBLE, Atspi.StateType.FOCUSABLE])

    backend = LinuxBackend.__new__(LinuxBackend)
    acc = DisabledAcc(["click"])
    monkeypatch.setattr(backend, "_find_single", lambda **kwargs: acc)
    clicks = []
    monkeypatch.setattr(backend, "click_at", lambda x, y: clicks.append((x, y)))

    with pytest.raises(ActionRefusedError) as exc_info:
        backend.click(name="Open", role="button")

    assert exc_info.value.outcome == "not_applied"
    assert acc.performed == []
    assert clicks == []


def test_click_action_zero_return_value_refused(monkeypatch):
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import ActionRefusedError

    class ZeroActionAcc(_NewApiActionAcc):
        def do_action(self, i):
            self.performed.append(i)
            return 0

    backend = LinuxBackend.__new__(LinuxBackend)
    acc = ZeroActionAcc(["click"])
    monkeypatch.setattr(backend, "_find_single", lambda **kwargs: acc)

    with best_effort_operation("act", action_type="click"):
        with pytest.raises(ActionRefusedError) as exc_info:
            backend.click(name="ZeroReturn", role="button")

    assert exc_info.value.outcome == "not_applied"
    assert acc.performed == [0]


def test_primary_action_preference_exact_matches_not_substring():
    from src.backends.linux import _primary_action_index

    class DestructiveAcc(_NewApiActionAcc):
        pass

    acc = DestructiveAcc(["buffer.delete-line-and-press"])
    # 'press' must NOT match as a substring in 'buffer.delete-line-and-press'
    assert _primary_action_index(acc, preferred=("press", "click")) == 0


def test_native_wayland_keyboard_refuses_not_applied_and_names_a_route(monkeypatch):
    """A bare RuntimeError is a generic, retryable failure, so agents retried
    keystroke injection on an attachment that can never accept it - observed
    in three consecutive fresh-pair rounds. These are pre-dispatch refusals
    with mutation certainty, and each one must name the call that works."""
    from src.backends.linux import LinuxBackend, _helpers
    from src.platform.contracts import InputError

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None
    backend._atspi_window_title = "Save a File"
    dispatched = []
    monkeypatch.setattr(
        _helpers, "_xdotool", lambda *args, **kwargs: dispatched.append(args)
    )

    with pytest.raises(InputError) as keyed:
        backend.press_key("ctrl+shift+s")
    with pytest.raises(InputError) as typed:
        backend.type_text("test")

    assert keyed.value.outcome == "not_applied"
    assert typed.value.outcome == "not_applied"
    assert dispatched == []
    # The route, not the vocabulary: a tool name the agent can call next.
    assert "act" in str(keyed.value) and "click" in str(keyed.value)
    assert "type" in str(typed.value)


def test_get_bounds_rejects_int_min_sentinel(monkeypatch):
    """Unrealized GTK widgets report INT_MIN extents; _get_bounds must
    return None instead of an insane bbox (regression: click fallback
    moved the mouse to -2147483648,-2147483648)."""
    import src.discover.linux as discover_linux

    sentinel = -(2 ** 31)

    class Ext:
        x = sentinel
        y = sentinel
        width = 100
        height = 30

    class Acc:
        def get_extents(self, coord):
            return Ext()

    monkeypatch.setattr(
        discover_linux,
        "Atspi",
        type("A", (), {"CoordType": type("CT", (), {"SCREEN": 0})}),
    )
    assert discover_linux._get_bounds(Acc()) is None


def test_authoritative_screen_bounds_translates_window_local_bounds_with_fresh_origin(monkeypatch):
    """When screen-space bounds are absent or degenerate at (0, 0),
    window-local bounds (including at the window origin) are translated
    through the fresh authoritative X11 client-area geometry."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = "0x12345"
    backend._fresh_window_geometry = lambda: {
        "x": 250,
        "y": 140,
        "width": 1024,
        "height": 768,
    }

    mock_coord_type = type("Coord", (), {"SCREEN": 0, "WINDOW": 1})()
    monkeypatch.setattr(
        linux_backend._helpers,
        "Atspi",
        type("Atspi", (), {"CoordType": mock_coord_type}),
    )

    class WindowLocalNode:
        def __init__(self, left=0, top=0, width=120, height=36):
            self.left = left
            self.top = top
            self.width = width
            self.height = height

        def get_extents(self, coord):
            if coord == 0:
                return type("Ext", (), {"x": 0, "y": 0, "width": self.width, "height": self.height})()
            if coord == 1:
                return type("Ext", (), {"x": self.left, "y": self.top, "width": self.width, "height": self.height})()
            return None

    origin_node = WindowLocalNode(0, 0, 120, 36)
    bounds = backend._authoritative_screen_bounds(origin_node)
    assert bounds == {
        "left": 250,
        "top": 140,
        "right": 370,
        "bottom": 176,
        "width": 120,
        "height": 36,
    }

    offset_node = WindowLocalNode(30, 45, 80, 25)
    bounds = backend._authoritative_screen_bounds(offset_node)
    assert bounds == {
        "left": 280,
        "top": 185,
        "right": 360,
        "bottom": 210,
        "width": 80,
        "height": 25,
    }


def test_authoritative_screen_bounds_missing_authority_refuses_pointer(monkeypatch):
    """When authority cannot be established (e.g. no _window_id or non-positive
    geometry), _authoritative_screen_bounds returns None and click refuses to
    inject any coordinate pointer input."""
    import pytest
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None
    mock_coord_type = type("Coord", (), {"SCREEN": 0, "WINDOW": 1})()
    monkeypatch.setattr(
        linux_backend._helpers,
        "Atspi",
        type("Atspi", (), {"CoordType": mock_coord_type}),
    )

    class ActionlessNode:
        def get_role_name(self):
            return "push button"

        def get_n_actions(self):
            return 0

        def get_extents(self, coord):
            return type("Ext", (), {"x": 0, "y": 0, "width": 100, "height": 30})()

    node = ActionlessNode()
    assert backend._authoritative_screen_bounds(node) is None

    backend._window_id = "0x12345"
    backend._fresh_window_geometry = lambda: {
        "x": 100,
        "y": 100,
        "width": 0,
        "height": 600,
    }
    assert backend._authoritative_screen_bounds(node) is None

    xdotool_calls = []
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xdotool",
        lambda *args, **kwargs: xdotool_calls.append(args),
    )
    monkeypatch.setattr(backend, "_find_single", lambda **kw: node)

    from src.platform.contracts import InputError

    with pytest.raises(
        InputError,
        match="Control has no action interface and no bounding box",
    ) as error:
        backend.click(name="Refused control", role="button")
    assert error.value.outcome == "not_applied"

    assert xdotool_calls == []


# ── click_tab geometric fallback ──────────────────────────────────────


def test_click_tab_geometric_text_fallback(monkeypatch):
    """click_tab finds the right tab via geometric text overlap when names are class names."""
    from src.backends.linux import LinuxBackend
    from src.backends.linux import _action_count, _do_action

    class MockTab:
        def __init__(self, name, bbox):
            self._name = name
            self._bbox = bbox

        def get_name(self):
            return self._name

        def get_extents(self, coord):
            class Ext:
                x = self._bbox[0]
                y = self._bbox[1]
                width = self._bbox[2]
                height = self._bbox[3]
            return Ext()

    class MockText:
        def __init__(self, name, bbox):
            self._name = name
            self._bbox = bbox

        def get_name(self):
            return self._name

        def get_extents(self, coord):
            class Ext:
                x = self._bbox[0]
                y = self._bbox[1]
                width = self._bbox[2]
                height = self._bbox[3]
            return Ext()

    tab1 = MockTab("MyApp.ViewModels.TabVM", (100, 50, 80, 40))
    tab2 = MockTab("MyApp.ViewModels.TabVM", (180, 50, 100, 40))
    tab3 = MockTab("MyApp.ViewModels.TabVM", (280, 50, 90, 40))
    text_rules = MockText("Rules", (110, 55, 40, 20))
    text_threat = MockText("@ Threat Intel", (195, 55, 80, 20))
    text_supp = MockText("Suppressions", (290, 55, 70, 20))

    backend = LinuxBackend.__new__(LinuxBackend)

    def mock_find_single(**kwargs):
        name = kwargs.get("name", "")
        role = kwargs.get("role", "")
        if name == "Threat Intel" and role == "tab item":
            raise RuntimeError("No control found")
        raise RuntimeError("No control found")

    def mock_find_controls(**kwargs):
        role = kwargs.get("role", "")
        if role == "tab item":
            return [tab1, tab2, tab3]
        return []

    def mock_walk_entries():
        return [
            (tab1, "tab item", "MyApp.ViewModels.TabVM", ""),
            (tab2, "tab item", "MyApp.ViewModels.TabVM", ""),
            (tab3, "tab item", "MyApp.ViewModels.TabVM", ""),
            (text_rules, "text", "Rules", ""),
            (text_threat, "text", "@ Threat Intel", ""),
            (text_supp, "text", "Suppressions", ""),
        ]

    monkeypatch.setattr(backend, "_find_single", mock_find_single)
    monkeypatch.setattr(backend, "_find_controls", mock_find_controls)
    monkeypatch.setattr(backend, "_walk_tree_entries", mock_walk_entries)

    action_calls = []

    class MockAction:
        n_actions = 1
        def get_name(self, i):
            return "click"
        def doAction(self, i):
            action_calls.append(i)
            return True

    for tab in (tab1, tab2, tab3):
        tab.get_action = lambda: MockAction()

    monkeypatch.setattr("src.backends.linux._action_count", lambda acc: 1)
    monkeypatch.setattr("src.backends.linux._do_action", lambda acc, i: acc.get_action().doAction(i))

    with best_effort_operation("act", action_type="click_tab"):
        result = backend.click_tab(value="Threat Intel", role="tab item")
    assert result == "atspi_action"
    assert len(action_calls) == 1


def test_click_tab_index_fallback(monkeypatch):
    """click_tab falls back to index-based selection when text match fails."""
    from src.backends.linux import LinuxBackend

    class MockTab:
        def __init__(self, bbox):
            self._bbox = bbox

        def get_name(self):
            return "SomeClass.TabVM"

        def get_extents(self, coord):
            class Ext:
                x = self._bbox[0]
                y = self._bbox[1]
                width = self._bbox[2]
                height = self._bbox[3]
            return Ext()

    tab1 = MockTab((100, 50, 80, 40))
    tab2 = MockTab((180, 50, 100, 40))
    tab3 = MockTab((280, 50, 90, 40))

    backend = LinuxBackend.__new__(LinuxBackend)

    def mock_find_single(**kwargs):
        raise RuntimeError("No control found")

    def mock_find_controls(**kwargs):
        return [tab1, tab2, tab3]

    def mock_walk_entries():
        return []

    monkeypatch.setattr(backend, "_find_single", mock_find_single)
    monkeypatch.setattr(backend, "_find_controls", mock_find_controls)
    monkeypatch.setattr(backend, "_walk_tree_entries", mock_walk_entries)

    action_calls = []

    class MockAction:
        n_actions = 1
        def get_name(self, i):
            return "click"
        def doAction(self, i):
            action_calls.append(i)
            return True

    for tab in (tab1, tab2, tab3):
        tab.get_action = lambda: MockAction()

    monkeypatch.setattr("src.backends.linux._action_count", lambda acc: 1)
    monkeypatch.setattr("src.backends.linux._do_action", lambda acc, i: acc.get_action().doAction(i))

    # index=2 should pick tab3 (sorted by top, left → same order)
    with best_effort_operation("act", action_type="click_tab"):
        result = backend.click_tab(value="", role="tab item", index=2)
    assert result == "atspi_action"
    assert len(action_calls) == 1


def test_unbound_ocr_click_translates_screen_region_to_frame(monkeypatch):
    """An unbound OCR search translates a screen region into its captured frame."""
    import numpy as np
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None

    # Window at screen position (400, 200), screenshot is 800x600
    monkeypatch.setattr(backend, "_capture_window_xwd", lambda: np.zeros((600, 800, 3), dtype=np.uint8))
    monkeypatch.setattr(backend, "_window_geometry", lambda: {"x": 400, "y": 200, "width": 800, "height": 600})
    monkeypatch.setattr(backend, "click_at", lambda x, y: None)

    captured_region = {}

    def mock_find_text(text, screenshot=None, confidence=0.5, region=None, index=0, require_unique=False):
        captured_region["value"] = region
        return {
            "center_x": 100, "center_y": 50, "confidence": 0.9, "text": text,
            "left": 80, "top": 40, "right": 120, "bottom": 60,
            "width": 40, "height": 20,
        }

    monkeypatch.setattr("src.vision.ocr.find_text", mock_find_text)

    # Screen-absolute region: center at (900, 400) which is > 800 (screenshot width)
    screen_region = {"left": 800, "top": 350, "width": 200, "height": 100}
    backend.ocr_click(text="test", region=screen_region)

    # Should have been translated: left=800-400=400, top=350-200=150
    assert captured_region["value"]["left"] == 400
    assert captured_region["value"]["top"] == 150
    assert captured_region["value"]["width"] == 200
    assert captured_region["value"]["height"] == 100


def test_unbound_ocr_click_keeps_region_when_frame_is_at_origin(monkeypatch):
    """An origin-aligned frame uses the requested screen region unchanged."""
    import numpy as np
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._window_id = None

    monkeypatch.setattr(backend, "_capture_window_xwd", lambda: np.zeros((600, 800, 3), dtype=np.uint8))
    monkeypatch.setattr(backend, "_window_geometry", lambda: {"x": 0, "y": 0, "width": 800, "height": 600})
    monkeypatch.setattr(backend, "click_at", lambda x, y: None)

    captured_region = {}

    def mock_find_text(text, screenshot=None, confidence=0.5, region=None, index=0, require_unique=False):
        captured_region["value"] = region
        return {
            "center_x": 100, "center_y": 50, "confidence": 0.9, "text": text,
            "left": 80, "top": 40, "right": 120, "bottom": 60,
            "width": 40, "height": 20,
        }

    monkeypatch.setattr("src.vision.ocr.find_text", mock_find_text)

    # Region passes through unchanged when window at origin
    region = {"left": 100, "top": 50, "width": 200, "height": 100}
    backend.ocr_click(text="test", region=region)

    assert captured_region["value"]["left"] == 100
    assert captured_region["value"]["top"] == 50


# ── Window identity: resolve / activate / WindowRef ──────────────────


def test_native_window_reconciles_mismatched_sandbox_and_atspi_pids(
    monkeypatch,
):
    """Window, agent, and AT-SPI PIDs may name one app differently."""
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        if args == ("getwindowpid", "99"):
            return "8037"
        if args == ("getwindowname", "99"):
            return "VulcansTrace"
        if args == ("search", "--pid", "8037"):
            return "99"
        if args == ("getactivewindow",):
            return "99"
        return ""

    class Client:
        alive = True

        @staticmethod
        def list_apps():
            return [
                {
                    "name": "Avalonia Application",
                    "pid": 12037,
                    "windows": ["VulcansTrace"],
                }
            ]

        @staticmethod
        def snapshot(*, pid, **_kwargs):
            calls.append(("snapshot", pid))
            return {"controls": [], "walk_status": {"truncated": False}}

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers, "_pid_relation", lambda *_: "unknown"
    )
    monkeypatch.setattr(
        linux_backend._helpers, "_xwininfo_geometry", lambda _wid: None
    )

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = 37
    backend._agent_pid = 37
    backend._window_id = None
    backend._app_accessible = None
    backend._app_accessibles = None
    backend._walk_cache = None
    backend._atspi = True
    backend._a11y_client = Client()
    backend._identity_warnings = []
    backend._pid_provenance = {"agent_pid": "test sandbox"}
    backend._pid_relations = {}
    backend._atspi_identity_candidates = []
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda _wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
        },
    )

    backend._adopt_window(99)
    backend.snapshot_scene_tree()

    identity = backend.application_identity(title="VulcansTrace")
    assert identity["agent_pid"] == 37
    assert identity["window_pid"] == 8037
    assert identity["atspi_pid"] == 12037
    assert identity["authoritative"] == "window_id"
    assert identity["relations"]["window_pid_to_atspi_pid"] == (
        "namespace_mismatch_reconciled_by_title"
    )
    assert ("snapshot", 12037) in calls
    assert backend.window_process_pid() == 8037


def test_ambiguous_atspi_title_does_not_guess_a_pid(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("getwindowpid", "99"):
            return "8037"
        if args == ("getwindowname", "99"):
            return "Same Title"
        return ""

    class Client:
        alive = True

        @staticmethod
        def list_apps():
            return [
                {"name": "A", "pid": 1001, "windows": ["Same Title"]},
                {"name": "B", "pid": 1002, "windows": ["Same Title"]},
            ]

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._a11y_client = Client()
    backend._atspi = True
    backend._identity_warnings = []
    backend._pid_provenance = {}
    backend._pid_relations = {}
    backend._atspi_identity_candidates = []

    backend._adopt_window(99)

    identity = backend.application_identity(title="Same Title")
    assert identity["atspi_pid"] is None
    assert backend.accessibility_process_pid() is None
    assert backend.snapshot_scene_tree() == []
    assert backend._last_tree_status["reason"] == "identity_ambiguous"
    with pytest.raises(RuntimeError, match="identity is unresolved"):
        backend.start_event_stream(lambda _event: None)
    assert {item["pid"] for item in backend._atspi_identity_candidates} == {
        1001,
        1002,
    }
    assert "ambiguous" in identity["warnings"][0]


def test_provisional_window_pid_reconciles_when_atspi_registration_arrives(
    monkeypatch,
):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("getwindowpid", "99"):
            return "8037"
        if args == ("getwindowname", "99"):
            return "VulcansTrace"
        return ""

    class Client:
        alive = True
        calls = 0

        @classmethod
        def list_apps(cls):
            cls.calls += 1
            if cls.calls == 1:
                return []
            return [
                {
                    "name": "VulcansTrace",
                    "pid": 12037,
                    "windows": ["VulcansTrace"],
                }
            ]

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._a11y_client = Client()
    backend._atspi = True
    backend._identity_warnings = []
    backend._pid_provenance = {}
    backend._pid_relations = {}
    backend._atspi_identity_candidates = []

    backend._adopt_window(99)

    assert backend._atspi_pid == 8037
    assert backend._pid_provenance["atspi_pid"] == (
        "provisional X11 window PID"
    )
    assert backend.accessibility_process_pid() == 12037
    assert backend._pid_provenance["atspi_pid"] == (
        "AT-SPI unique top-level title"
    )


def test_desktop_window_inventory_parks_wslg_xwm_sentinel(monkeypatch):
    """WSLg's XWM parks reparented raw windows at (-32768,-32768).

    Such windows carry a pid and sometimes a title, so the no-signal filter
    cannot catch them; the exact sentinel coordinate is the honest signal.
    """
    from src.backends import linux as linux_backend

    def fake_xdotool(*args, check=False):
        if args == ("getactivewindow",):
            return "222"
        if args == ("getwindowname", "111"):
            return "Parked Helper"
        if args == ("getwindowname", "222"):
            return "VulcansTrace"
        if args == ("getwindowpid", "111"):
            return "7001"
        if args == ("getwindowpid", "222"):
            return "8037"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_root_window_state",
        lambda: ("222", {111: 1, 222: 2}),
    )
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo_geometry",
        lambda wid: (
            {"x": -32768, "y": -32768, "width": 200, "height": 100}
            if str(wid) == "111"
            else {"x": 100, "y": 50, "width": 800, "height": 600}
        ),
    )
    backend = _make_bare_backend(pid=None)
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
        },
    )

    windows = backend.list_desktop_windows()

    assert [window["title"] for window in windows] == ["VulcansTrace"]


def test_desktop_window_inventory_keeps_other_negative_coordinates(
    monkeypatch,
):
    """Only the exact (-32768,-32768) sentinel is filtered.

    A window at e.g. (-1920, 0) is a legitimate left-of-primary monitor
    placement and must stay attachable.
    """
    from src.backends import linux as linux_backend

    def fake_xdotool(*args, check=False):
        if args == ("getactivewindow",):
            return "222"
        if args == ("getwindowname", "111"):
            return "Left Monitor"
        if args == ("getwindowname", "222"):
            return "VulcansTrace"
        if args == ("getwindowpid", "111"):
            return "7001"
        if args == ("getwindowpid", "222"):
            return "8037"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_root_window_state",
        lambda: ("222", {111: 1, 222: 2}),
    )
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo_geometry",
        lambda wid: (
            {"x": -1920, "y": 0, "width": 800, "height": 600}
            if str(wid) == "111"
            else {"x": 100, "y": 50, "width": 800, "height": 600}
        ),
    )
    backend = _make_bare_backend(pid=None)
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
        },
    )

    windows = backend.list_desktop_windows()

    assert [window["title"] for window in windows] == [
        "Left Monitor",
        "VulcansTrace",
    ]


def test_xwininfo_window_tree_parses_titles_and_geometry(monkeypatch):
    """One xwininfo -root -tree exec yields title+geometry for all windows."""
    from src.backends import linux as linux_backend

    sample = (
        "xwininfo: Window id: 0x438 (the root window) (has no name)\n"
        "\n"
        "  Root window id: 0x438 (the root window) (has no name)\n"
        "  Parent window id: 0x0 (none)\n"
        "     5 children:\n"
        '     0x600004 "ibus-xim": ()  1x1+0+0  +0+0\n'
        "        1 child:\n"
        "        0x600005 (has no name): ()  1x1+-1+-1  +-1+-1\n"
        '     0x600001 "ibus-x11": ("ibus-x11" "")  10x10+10+10  +10+10\n'
        '     0x200009 "Parked Helper": ()  200x100+-32768+-32768  '
        "+-32768+-32768\n"
    )
    monkeypatch.setattr(
        linux_backend._helpers, "_xwininfo", lambda *a, **k: sample
    )

    tree = linux_backend._helpers._xwininfo_window_tree()

    assert tree[0x600004] == {
        "title": "ibus-xim",
        "geometry": {"x": 0, "y": 0, "width": 1, "height": 1},
    }
    assert tree[0x600005]["title"] == ""
    assert tree[0x600005]["geometry"]["x"] == -1
    assert tree[0x600005]["geometry"]["y"] == -1
    assert tree[0x600001]["geometry"] == {
        "x": 10,
        "y": 10,
        "width": 10,
        "height": 10,
    }
    assert tree[0x200009]["geometry"] == {
        "x": -32768,
        "y": -32768,
        "width": 200,
        "height": 100,
    }
    assert 0x438 not in tree  # header lines are not window entries


def test_describe_window_uses_shared_tree_snapshot(monkeypatch):
    """Tree-known ids skip the per-window probe chain entirely."""
    from src.backends import linux as linux_backend

    tree = {
        111: {
            "title": "Terminal",
            "geometry": {"x": 10, "y": 20, "width": 800, "height": 600},
        }
    }

    def fail_probe(*args, **kwargs):
        raise AssertionError(
            f"per-window probe ran for a tree-known id: {args}"
        )

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fail_probe)
    monkeypatch.setattr(
        linux_backend._helpers, "_xwininfo_geometry", fail_probe
    )
    backend = _make_bare_backend()
    monkeypatch.setattr(backend, "_window_pid", lambda _wid: 7001)
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda _wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
        },
    )

    item = backend._describe_window(111, active="", stacking={}, tree=tree)

    assert item["title"] == "Terminal"
    assert item["geometry"] == {
        "x": 10,
        "y": 20,
        "width": 800,
        "height": 600,
    }
    assert item["pid"] == 7001


def test_describe_window_falls_back_when_tree_lacks_id(monkeypatch):
    """Ids absent from the tree (created in between) use today's probes."""
    from src.backends import linux as linux_backend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        if args == ("getwindowname", "222"):
            return "VulcansTrace"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo_geometry",
        lambda _wid: {"x": 0, "y": 0, "width": 400, "height": 300},
    )
    backend = _make_bare_backend()
    monkeypatch.setattr(backend, "_window_pid", lambda _wid: 8037)
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda _wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
        },
    )

    item = backend._describe_window(
        222, active="", stacking={}, tree={111: {}}
    )

    assert item["title"] == "VulcansTrace"
    assert ("getwindowname", "222") in calls
    assert item["geometry"]["width"] == 400


def test_describe_window_filters_parked_window_known_via_tree(monkeypatch):
    """The WSLg parking sentinel applies to tree-sourced geometry too."""
    from src.backends import linux as linux_backend

    monkeypatch.setattr(
        linux_backend._helpers, "_xdotool", lambda *a, **k: ""
    )
    backend = _make_bare_backend()
    monkeypatch.setattr(backend, "_window_pid", lambda _wid: 7001)
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda _wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
        },
    )
    tree = {
        111: {
            "title": "Parked Helper",
            "geometry": {
                "x": -32768,
                "y": -32768,
                "width": 200,
                "height": 100,
            },
        }
    }

    assert (
        backend._describe_window(111, active="", stacking={}, tree=tree)
        is None
    )


def test_list_desktop_windows_uses_tree_without_per_window_probes(
    monkeypatch,
):
    """The listing passes one shared tree; no getwindowname/xwininfo per window."""
    from src.backends import linux as linux_backend

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        if args == ("getactivewindow",):
            return "111"
        if args == ("getwindowpid", "111"):
            return "7001"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_root_window_state",
        lambda: ("111", {111: 1}),
    )
    monkeypatch.setattr(
        linux_backend._helpers,
        "_xwininfo_window_tree",
        lambda: {
            111: {
                "title": "Terminal",
                "geometry": {"x": 10, "y": 20, "width": 800, "height": 600},
            }
        },
    )
    backend = _make_bare_backend(pid=None)
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda _wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
        },
    )

    windows = backend.list_desktop_windows()

    assert [window["title"] for window in windows] == ["Terminal"]
    assert windows[0]["geometry"]["width"] == 800
    assert not any(
        args[:1] == ("getwindowname",) for args in calls
    ), "tree-known windows must not run per-window name probes"

def test_desktop_window_inventory_needs_no_attached_pid(monkeypatch):
    from src.backends import linux as linux_backend
    from src.backends.linux import LinuxBackend

    def fake_xdotool(*args, check=False):
        if args == ("getactivewindow",):
            return "222"
        if args == ("getwindowname", "111"):
            return "Terminal"
        if args == ("getwindowname", "222"):
            return "VulcansTrace"
        if args == ("getwindowpid", "111"):
            return "7001"
        if args == ("getwindowpid", "222"):
            return "8037"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers,
        "_root_window_state",
        lambda: ("222", {1080: 0, 111: 1, 222: 2}),
    )
    monkeypatch.setattr(
        linux_backend._helpers, "_xwininfo_geometry", lambda _wid: None
    )
    backend = _make_bare_backend(pid=None)
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda wid: (
            {
                "modal": False,
                "transient_for": None,
                "window_type": None,
            }
            if str(wid) == "1080"
            else {
                "modal": False,
                "transient_for": None,
                "window_type": "normal",
            }
        ),
    )

    windows = backend.list_desktop_windows()

    assert [window["title"] for window in windows] == [
        "Terminal",
        "VulcansTrace",
    ]
    assert windows[1]["focused"] is True
    assert windows[1]["pid"] == 8037
    assert windows[1]["attach"] == {"window_id": 222}


def test_unique_native_title_attaches_when_agent_pid_is_namespaced(
    monkeypatch,
):
    from src.backends import linux as linux_backend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "VulcansTrace"):
            return "99"
        if args == ("getwindowname", "99"):
            return "VulcansTrace"
        if args == ("getwindowpid", "99"):
            return "8037"
        if args == ("search", "--pid", "37"):
            return ""
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(
        linux_backend._helpers, "_pid_relation", lambda *_: "unknown"
    )
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = _make_bare_backend(pid=37)
    backend._agent_pid = 37
    backend._identity_warnings = []
    monkeypatch.setattr(
        backend,
        "_window_xprops",
        lambda _wid: {
            "modal": False,
            "transient_for": None,
            "window_type": "normal",
        },
    )

    (candidate,) = backend.resolve_window(title_re="VulcansTrace")

    assert candidate.native_id == "99"
    assert candidate.pid == 8037
    assert candidate.source == "ewmh_title_namespace_unverified"
    assert "sandbox" in backend._identity_warnings[0]


def _make_bare_backend(**attrs):
    """Create a LinuxBackend with minimal attrs for window-identity tests."""
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = attrs.get("pid")
    backend._window_id = attrs.get("window_id")
    backend._app_accessible = attrs.get("app_accessible")
    backend._app_accessibles = attrs.get("app_accessibles")
    backend._walk_cache = attrs.get("walk_cache")
    backend._atspi = attrs.get("atspi", False)
    backend._find_title_re = attrs.get("find_title_re")
    backend._foreign_title_matches = attrs.get("foreign_title_matches", [])
    return backend


def test_resolve_window_returns_window_ref_by_title(monkeypatch):
    """resolve_window returns WindowRef candidates without mutating state."""
    from src.backends import linux as linux_backend
    from src.platform.contracts import WindowRef

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "MyApp"):
            return "42"
        if args == ("getwindowname", "42"):
            return "MyApp"
        if args == ("getwindowpid", "42"):
            return "100"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_proc_parent_pid", lambda pid: None)
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo_geometry", lambda wid: {
        "x": 10, "y": 20, "width": 800, "height": 600,
    })
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = _make_bare_backend(pid=100)
    monkeypatch.setattr(backend, "_window_xprops", lambda wid: {
        "modal": False, "transient_for": None, "window_type": "normal",
    })

    candidates = backend.resolve_window(title_re="MyApp")

    assert len(candidates) == 1
    ref = candidates[0]
    assert isinstance(ref, WindowRef)
    assert ref.native_id == "42"
    assert ref.title == "MyApp"
    assert ref.pid == 100
    assert ref.source == "ewmh_title"
    assert ref.bbox == {"left": 10, "top": 20, "width": 800, "height": 600}
    # State must NOT be mutated
    assert backend._window_id is None
    assert backend._app_accessible is None


def test_resolve_window_returns_window_ref_by_pid(monkeypatch):
    """PID strategy returns a WindowRef with source='ewmh_pid'."""
    from src.backends import linux as linux_backend
    from src.platform.contracts import WindowRef

    def fake_xdotool(*args, check=False):
        if args == ("search", "--pid", "555"):
            return "77"
        if args == ("getwindowname", "77"):
            return "PidApp"
        if args == ("getwindowpid", "77"):
            return "555"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo_geometry", lambda wid: None)

    backend = _make_bare_backend(pid=555)
    monkeypatch.setattr(backend, "_window_xprops", lambda wid: {
        "modal": False, "transient_for": None, "window_type": "normal",
    })
    # A pid resolves only to its one VIEWABLE window (Gate 1): model it.
    monkeypatch.setattr(backend, "_window_map_state", lambda wid: "IsViewable")

    candidates = backend.resolve_window()

    assert len(candidates) == 1
    ref = candidates[0]
    assert isinstance(ref, WindowRef)
    assert ref.native_id == "77"
    assert ref.source == "ewmh_pid"
    assert ref.bbox is None


def test_resolve_window_empty_when_no_match(monkeypatch):
    """resolve_window returns [] when nothing matches."""
    from src.backends import linux as linux_backend

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", lambda *a, **kw: "")
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = _make_bare_backend(pid=None)
    assert backend.resolve_window(title_re="Ghost") == []


def test_resolve_window_does_not_mutate_state(monkeypatch):
    """resolve_window is read-only: no adoption, no cache clearing."""
    from src.backends import linux as linux_backend

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "App"):
            return "99"
        if args == ("getwindowname", "99"):
            return "App"
        if args == ("getwindowpid", "99"):
            return "200"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_proc_parent_pid", lambda pid: None)
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo_geometry", lambda wid: None)
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    sentinel_app = object()
    sentinel_walk = {"cached": True}
    backend = _make_bare_backend(
        pid=200,
        window_id=11111,
        app_accessible=sentinel_app,
        walk_cache=sentinel_walk,
    )
    monkeypatch.setattr(backend, "_window_xprops", lambda wid: {
        "modal": False, "transient_for": None, "window_type": "normal",
    })

    backend.resolve_window(title_re="App")

    assert backend._window_id == 11111
    assert backend._app_accessible is sentinel_app
    assert backend._walk_cache is sentinel_walk


def test_activate_window_adopts_and_clears_caches(monkeypatch):
    """activate_window adopts the window, clears caches, activates + focuses."""
    from src.backends import linux as linux_backend
    from src.platform.contracts import WindowRef

    calls = []

    def fake_xdotool(*args, check=False):
        calls.append(args)
        if args == ("getwindowpid", "42"):
            return "100"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)

    backend = _make_bare_backend(
        pid=None,
        window_id=None,
        app_accessible=object(),
        app_accessibles=[1, 2],
        walk_cache={"stale": True},
    )

    ref = WindowRef(platform="x11", native_id="42", pid=100, title="Test")
    backend.activate_window(ref)

    assert backend._window_id == 42
    assert backend._pid == 100
    assert backend._app_accessible is None
    assert backend._app_accessibles is None
    assert backend._walk_cache is None
    assert ("windowactivate", "42") in calls
    assert ("windowfocus", "42") in calls


def test_find_window_facade_uses_resolve_and_activate(monkeypatch):
    """find_window() delegates to resolve_window + activate_window."""
    from src.backends import linux as linux_backend
    from src.platform.contracts import WindowRef

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "FacadeApp"):
            return "55"
        if args == ("getwindowname", "55"):
            return "FacadeApp"
        if args == ("getwindowpid", "55"):
            return "300"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_proc_parent_pid", lambda pid: None)
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo_geometry", lambda wid: None)
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = _make_bare_backend(pid=300)
    monkeypatch.setattr(backend, "_window_xprops", lambda wid: {
        "modal": False, "transient_for": None, "window_type": "normal",
    })

    backend.find_window(title_re="FacadeApp")

    assert backend.window_id == "55"
    assert backend._pid == 300


def test_build_window_ref_populates_all_fields(monkeypatch):
    """_build_window_ref reads title, pid, geometry, and xprops."""
    from src.backends import linux as linux_backend
    from src.platform.contracts import WindowRef

    def fake_xdotool(*args, check=False):
        if args == ("getwindowname", "88"):
            return "RefApp"
        if args == ("getwindowpid", "88"):
            return "400"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo_geometry", lambda wid: {
        "x": 5, "y": 15, "width": 1024, "height": 768,
    })

    backend = _make_bare_backend()
    monkeypatch.setattr(backend, "_window_xprops", lambda wid: {
        "modal": True, "transient_for": 77, "window_type": "dialog",
    })

    ref = backend._build_window_ref(88, source="ewmh_title")

    assert isinstance(ref, WindowRef)
    assert ref.platform == "x11"
    assert ref.native_id == "88"
    assert ref.title == "RefApp"
    assert ref.pid == 400
    assert ref.bbox == {"left": 5, "top": 15, "width": 1024, "height": 768}
    assert ref.modal is True
    assert ref.owner == "77"
    assert ref.source == "ewmh_title"


def test_build_window_ref_degrades_gracefully(monkeypatch):
    """_build_window_ref never raises even when all probes fail."""
    from src.backends import linux as linux_backend
    from src.platform.contracts import WindowRef

    def failing_xdotool(*args, check=False):
        raise OSError("no display")

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", failing_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo_geometry", lambda wid: (_ for _ in ()).throw(OSError))

    backend = _make_bare_backend()
    monkeypatch.setattr(backend, "_window_xprops", lambda wid: {
        "modal": False, "transient_for": None, "window_type": None,
    })

    ref = backend._build_window_ref(99)

    assert isinstance(ref, WindowRef)
    assert ref.native_id == "99"
    assert ref.title == ""
    assert ref.pid is None
    assert ref.bbox is None
    assert ref.owner is None
    assert ref.modal is False


def test_window_ref_round_trip_through_resolve_activate(monkeypatch):
    """Full cycle: resolve → WindowRef → activate → backend state matches."""
    from src.backends import linux as linux_backend
    from src.platform.contracts import WindowRef

    def fake_xdotool(*args, check=False):
        if args == ("search", "--name", "RoundTrip"):
            return "60"
        if args == ("getwindowname", "60"):
            return "RoundTrip"
        if args == ("getwindowpid", "60"):
            return "500"
        return ""

    monkeypatch.setattr(linux_backend._helpers, "_xdotool", fake_xdotool)
    monkeypatch.setattr(linux_backend._helpers, "_proc_parent_pid", lambda pid: None)
    monkeypatch.setattr(linux_backend._helpers, "_xwininfo_geometry", lambda wid: {
        "x": 0, "y": 0, "width": 640, "height": 480,
    })
    monkeypatch.setattr("subprocess.check_output", _no_xwininfo_tree)

    backend = _make_bare_backend(pid=500)
    monkeypatch.setattr(backend, "_window_xprops", lambda wid: {
        "modal": False, "transient_for": None, "window_type": "normal",
    })

    # Resolve
    candidates = backend.resolve_window(title_re="RoundTrip")
    assert len(candidates) == 1
    ref = candidates[0]

    # WindowRef serialises cleanly
    d = ref.to_dict()
    ref2 = WindowRef.from_dict(d)
    assert ref2.native_id == ref.native_id
    assert ref2.title == ref.title
    assert ref2.pid == ref.pid

    # Activate
    backend.activate_window(ref)
    assert backend.window_id == "60"
    assert backend._pid == 500


def test_discover_tree_bfs_composite_table_cell_and_visibility(monkeypatch):
    """Composite table cells inherit child renderer text, and visibility reflects showing state."""
    import src.discover.linux as discover_linux

    class ChildRenderer:
        def __init__(self, name, role="table cell", states=None):
            self._name = name
            self._role = role
            self._states = states
        def get_name(self):
            return self._name
        def get_role_name(self):
            return self._role
        def get_child_count(self):
            return 0
        def get_child_at_index(self, _i):
            return None
        def get_attributes(self):
            return {}
        def get_state_set(self):
            return None
        def get_extents(self, _coord):
            return None

    class CompositeCell:
        def __init__(self, children, states):
            self._children = children
            self._states = states
        def get_name(self):
            return ""
        def get_role_name(self):
            return "table cell"
        def get_child_count(self):
            return len(self._children)
        def get_child_at_index(self, i):
            return self._children[i]
        def get_attributes(self):
            return {}
        def get_state_set(self):
            return None
        def get_extents(self, _coord):
            return None

    class MockApp:
        def __init__(self, cells):
            self._cells = cells
        def get_name(self):
            return "TestApp"
        def get_process_id(self):
            return 999
        def get_role_name(self):
            return "application"
        def get_child_count(self):
            return len(self._cells)
        def get_child_at_index(self, i):
            return self._cells[i]
        def get_attributes(self):
            return {}
        def get_state_set(self):
            return None
        def get_extents(self, _coord):
            return None

    cell1 = CompositeCell(
        [ChildRenderer(""), ChildRenderer("document.pdf")],
        states=["visible", "showing", "enabled"],
    )
    cell_hidden = CompositeCell(
        [ChildRenderer("hidden.txt", states=["visible", "enabled"])],
        states=["visible", "enabled"],
    )
    app = MockApp([cell1, cell_hidden])

    class FakeDesktop:
        def get_child_count(self):
            return 1
        def get_child_at_index(self, _i):
            return app

    class FakeAtspi:
        CoordType = type("C", (), {"SCREEN": 0, "WINDOW": 1})
        @staticmethod
        def get_desktop(_idx):
            return FakeDesktop()

    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", FakeAtspi)
    monkeypatch.setattr(discover_linux, "_get_states", lambda acc: getattr(acc, "_states", None) or ["visible", "showing", "enabled"])
    monkeypatch.setattr(discover_linux, "_get_bounds", lambda acc, **kw: {"left": 10, "top": 10, "width": 100, "height": 20})
    monkeypatch.setattr(discover_linux, "_get_actions", lambda acc, **kw: ["activate"])

    results = discover_linux.discover_tree_bfs(pid=999)
    doc_cells = [r for r in results if r.get("name") == "document.pdf"]
    assert len(doc_cells) == 2
    # Parent cell: composite name, blank provider_name, showing=True
    assert doc_cells[0]["name"] == "document.pdf"
    assert doc_cells[0]["provider_name"] == ""
    assert doc_cells[0]["visible"] is True
    # Child renderer: native get_name(), provider_name="document.pdf", showing=True
    assert doc_cells[1]["name"] == "document.pdf"
    assert doc_cells[1]["provider_name"] == "document.pdf"
    assert doc_cells[1]["visible"] is True

    hidden_cells = [r for r in results if r.get("name") == "hidden.txt"]
    assert len(hidden_cells) == 2
    assert hidden_cells[0]["visible"] is False
    assert hidden_cells[1]["visible"] is False


def test_linux_click_with_empty_selector_refuses_not_applied():
    """A click that reaches the backend with no addressing at all is a
    known-before-dispatch refusal: typed InputError with not_applied
    certainty, never a generic control-not-found unknown."""
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import InputError

    backend = LinuxBackend.__new__(LinuxBackend)
    with pytest.raises(InputError) as error:
        backend.click()
    assert error.value.outcome == "not_applied"


def test_linux_hover_with_empty_selector_refuses_not_applied():
    """hover shares click's known-before-dispatch certainty: an unaddressable
    call is a typed not_applied refusal, not a retryable control-not-found."""
    from src.backends.linux import LinuxBackend
    from src.platform.contracts import InputError

    backend = LinuxBackend.__new__(LinuxBackend)
    with pytest.raises(InputError) as error:
        backend.hover()
    assert error.value.outcome == "not_applied"


# -- LinuxBackend.current_window_ownership ---------------------------------


_BOUND = 6291461


def _xprops(modal=False, transient_for=None, window_type="normal"):
    """One native window of the bound process as ``_window_xprops`` reads it."""
    return {"modal": modal, "transient_for": transient_for, "window_type": window_type, "pid": 77}


def _ownership_backend(monkeypatch, apps, liveness="live", native=None, unmapped=(), **attrs):
    from src.backends.linux import LinuxBackend, _helpers
    backend = LinuxBackend.__new__(LinuxBackend)
    state = {"_window_id": _BOUND, "_atspi_pid": 77, "_atspi_root": None, "_atspi_path": None}
    state.update(attrs)
    for key, value in state.items():
        object.__setattr__(backend, key, value)
    if isinstance(apps, Exception):
        def read():
            raise apps
    else:
        def read():
            return apps
    monkeypatch.setattr(backend, "_available_atspi_apps", read, raising=False)
    # The bound window's own existence, as the X server answers it: stated,
    # never probed on whatever display the test host has.
    monkeypatch.setattr(backend, "native_window_liveness", lambda _xid: liveness, raising=False)
    # The process's native windows likewise: the bound window alone unless a
    # test shows more; "unlisted" is a listing that could not be read.
    facts = {_BOUND: _xprops()} if native is None else native
    monkeypatch.setattr(
        backend, "_process_window_facts",
        lambda _pid: None if facts == "unlisted" else {w: dict(f) for w, f in facts.items()},
        raising=False,
    )
    monkeypatch.setattr(backend, "_window_map_state",
                        lambda wid: "IsUnMapped" if wid in unmapped else "IsViewable", raising=False)
    monkeypatch.setattr(_helpers, "_xdotool",
                        lambda *args, **_kw: f"t{args[1]}" if args[:1] == ("getwindowname",) else "")
    return backend


def _tl(title, role="window", modal=False):
    return {"title": title, "role": role, "modal": modal}


@pytest.mark.parametrize(
    "top_levels, exact",
    [
        ([_tl("alpha.txt - Text Editor"), _tl("beta.txt - Text Editor")], False),
        ([_tl("Same - Text Editor"), _tl("Same - Text Editor")], False),  # same titles
        ([_tl("alpha.txt - Text Editor")], True),
        # an owned dialog / chooser / alert / unnamed popup window is not independent
        ([_tl("alpha.txt - Text Editor"), _tl("Save As", role="dialog"),
          _tl("Confirm", modal=True), _tl("")], True),
        ([], True),
    ],
    ids=["two-frames", "same-title-frames", "single", "frame-plus-surfaces", "none"],
)
def test_current_window_ownership_counts_independent_frames(monkeypatch, top_levels, exact):
    apps = [
        {"pid": 77, "top_levels": top_levels},
        # another process's frames never count
        {"pid": 99, "top_levels": [_tl("x"), _tl("y")]},
    ]
    result = _ownership_backend(monkeypatch, apps).current_window_ownership()
    assert result["exact"] is exact
    if not exact:
        assert result["reason"] == "window_ownership_ambiguous"


def test_current_window_ownership_exact_frame_binding_resolves_it(monkeypatch):
    apps = [{"pid": 77, "top_levels": [_tl("a"), _tl("b")]}]
    backend = _ownership_backend(monkeypatch, apps, _atspi_root=3, _atspi_path=[0])
    assert backend.current_window_ownership() == {"exact": True, "basis": "atspi_frame"}


def test_current_window_ownership_unreadable_registry_fails_closed(monkeypatch):
    backend = _ownership_backend(monkeypatch, RuntimeError("worker gone"))
    assert backend.current_window_ownership()["exact"] is False


def test_current_window_ownership_unlisted_application_fails_closed(monkeypatch):
    # A registry read that omits the bound application (a worker restart
    # returns an empty list) counts zero frames; that is not one frame.
    for apps in ([], [{"pid": 99, "top_levels": [_tl("x")]}]):
        result = _ownership_backend(monkeypatch, apps).current_window_ownership()
        assert result == {"exact": False, "reason": "accessibility_application_unlisted"}


@pytest.mark.parametrize(
    "liveness, expected",
    [
        ("absent", {"exact": False, "reason": "bound_window_absent", "window_id": 6291461}),
        ("inconclusive", {"exact": True, "basis": "single_independent_frame"}),
    ],
    ids=["absent", "inconclusive"],
)
def test_current_window_ownership_of_a_vanished_bound_window(monkeypatch, liveness, expected):
    """One frame left in the application says nothing about a bound window
    that no longer exists: it is a surviving sibling's, so a query or node id
    must not resolve into it. Only the server's no-such-window answer counts
    as gone; an inconclusive probe keeps the frame count."""
    apps = [{"pid": 77, "top_levels": [_tl("survivor.txt - Text Editor")]}]
    assert _ownership_backend(monkeypatch, apps, liveness).current_window_ownership() == expected


# -- an unowned dialog keeps the application-wide walk from being the window's

_APP_WITH_NOTICE = [{"pid": 77, "top_levels": [_tl("alpha.txt - Text Editor"),
                                               _tl("Notice", role="dialog", modal=True)]}]
_M, _N, _S = 0x60000A, 0x60000B, 0x60000C


@pytest.mark.parametrize(
    "native, surface, unowned",
    [
        ({_BOUND: _xprops(), _M: _xprops(modal=True)}, _BOUND, [_M]),
        ({_BOUND: _xprops(), _M: _xprops(window_type="dialog")}, _BOUND, [_M]),
        # owned by the bound window, directly and through another owned dialog
        ({_BOUND: _xprops(), _M: _xprops(modal=True, transient_for=_BOUND),
          _N: _xprops(window_type="dialog", transient_for=_M)}, _BOUND, []),
        # a dialog another window of the process owns is not the attachment's
        ({_BOUND: _xprops(), _S: _xprops(), _M: _xprops(modal=True, transient_for=_S)}, _BOUND, [_M]),
        # an owner cycle that never reaches the attachment
        ({_BOUND: _xprops(), _M: _xprops(modal=True, transient_for=_N),
          _N: _xprops(window_type="dialog", transient_for=_M)}, _BOUND, [_M, _N]),
        # explicitly attached to the modal: it is the attachment
        ({_BOUND: _xprops(), _M: _xprops(modal=True)}, _M, []),
        # a normal sibling is not a dialog (the frame count decides siblings)
        ({_BOUND: _xprops(), _S: _xprops()}, _BOUND, []),
    ],
    ids=["unowned-modal", "unowned-dialog-type", "owned-chain", "owned-by-sibling", "owner-cycle",
         "attached-to-the-modal", "normal-sibling"],
)
def test_current_window_ownership_is_not_exact_beside_a_shown_unowned_dialog(monkeypatch, native, surface, unowned):
    result = _ownership_backend(monkeypatch, _APP_WITH_NOTICE, native=native,
                                _window_id=surface).current_window_ownership()
    if unowned:
        assert result == {"exact": False, "reason": "unassociated_dialog",
                          "dialogs": [{"window_id": w, "title": f"t{w}"} for w in unowned]}
    else:
        assert result == {"exact": True, "basis": "single_independent_frame"}


def test_current_window_ownership_ignores_an_unmapped_unowned_dialog(monkeypatch):
    backend = _ownership_backend(monkeypatch, _APP_WITH_NOTICE,
                                 native={_BOUND: _xprops(), _M: _xprops(modal=True)}, unmapped={_M})
    assert backend.current_window_ownership() == {"exact": True, "basis": "single_independent_frame"}


@pytest.mark.parametrize("native", ["unlisted", {_S: _xprops()}], ids=["unlisted", "bound-window-not-listed"])
def test_current_window_ownership_fails_closed_when_the_process_windows_are_unread(monkeypatch, native):
    result = _ownership_backend(monkeypatch, _APP_WITH_NOTICE, native=native).current_window_ownership()
    assert result["exact"] is False and result["reason"] == "native_windows_unread"


def test_an_exact_anchor_verdict_also_yields_to_an_unowned_dialog(monkeypatch):
    backend = _ownership_backend(monkeypatch, _APP_WITH_NOTICE, _exact_native_anchor=_BOUND,
                                 native={_BOUND: _xprops(), _M: _xprops(modal=True)})
    monkeypatch.setattr(backend, "_exact_native_ownership",
                        lambda _anchor, _pid: {"exact": True, "basis": "corresponding_native_frame"},
                        raising=False)
    assert backend.current_window_ownership()["reason"] == "unassociated_dialog"


# -- capture retry and raw focus stay on the selected identity --------------


def _attached_capture_backend(monkeypatch, *, liveness="live", pid=77, map_state="IsViewable"):
    from src.backends.linux import LinuxBackend

    backend = LinuxBackend.__new__(LinuxBackend)
    for key, value in {"_window_id": 0x400001, "_pid": 77, "_native_window_pid": 77,
                       "_exact_native_anchor": None, "_atspi_window_title": "", "_find_title_re": ""}.items():
        object.__setattr__(backend, key, value)
    monkeypatch.setattr(backend, "native_window_liveness", lambda _xid: liveness, raising=False)
    monkeypatch.setattr(backend, "_window_pid", lambda _wid: pid, raising=False)
    monkeypatch.setattr(backend, "_window_map_state", lambda _wid: map_state, raising=False)
    return backend


def test_an_attached_window_is_captured_by_its_own_id_only(monkeypatch):
    """No pid search and no title rediscovery stands in for an attached window:
    that silently made a sibling the attachment, and the click landed in it."""
    import src.vision as vision
    from src.backends.linux import _helpers

    backend = _attached_capture_backend(monkeypatch)
    captured, searched = [], []

    def xwd(window_id=None, retries=2):
        captured.append(window_id)
        raise RuntimeError("X Error BadWindow")

    monkeypatch.setattr(vision, "_capture_screen_xwd", xwd)
    monkeypatch.setattr(_helpers, "_xdotool", lambda *args, **kwargs: searched.append(args) or "4194306")
    monkeypatch.setattr(backend, "find_window", lambda **kw: searched.append(("find_window", kw)), raising=False)
    monkeypatch.setattr("time.sleep", lambda _s: None)
    with pytest.raises(RuntimeError):
        backend._capture_window_xwd()
    assert captured == [str(0x400001), str(0x400001)]
    assert searched == []
    assert backend._window_id == 0x400001


def test_click_at_never_activates_a_window_id_that_now_names_another_process(monkeypatch):
    from src.backends.linux import _helpers

    backend = _attached_capture_backend(monkeypatch, pid=4242)
    calls = []
    monkeypatch.setattr(_helpers, "_xdotool", lambda *args, check=False: calls.append(args) or "")
    with best_effort_operation("act", action_type="click"):
        backend.click_at(10, 20)
    assert calls == [("mousemove", "10", "20"), ("click", "1")]
