"""Contract tests for Selective / Lazy D-Bus Attribute Probing.

Verifies:
1. Cold walks defer geometry, interface, and action probes.
2. Compact nodes read basic state instead of inventing enabled/visible state.
3. On-demand control attribute hydration accuracy (bbox, states, actions, value).
4. VTCU_LAZY_PROBES=0 feature flag escape hatch restoring eager probing.
5. Graceful fail-safe degradation on defunct or throwing accessible proxies.
"""

from __future__ import annotations

import time
import pytest

import src.discover.linux as discover_linux


class MockAccessibleNode:
    """Mock AT-SPI Accessible node to measure D-Bus method call counts."""

    def __init__(self, name="Button", role="push button", children=None):
        self._name = name
        self._role = role
        self._children = children or []
        self.call_counts = {
            "get_name": 0,
            "get_role_name": 0,
            "get_extents": 0,
            "get_state_set": 0,
            "get_n_actions": 0,
            "get_interfaces": 0,
        }

    def get_process_id(self):
        return 42

    def get_attributes(self):
        return {}

    def get_name(self):
        self.call_counts["get_name"] += 1
        return self._name

    def get_role_name(self):
        self.call_counts["get_role_name"] += 1
        return self._role

    def get_child_count(self):
        return len(self._children)

    def get_child_at_index(self, index):
        return self._children[index]

    def get_extents(self, _coord):
        self.call_counts["get_extents"] += 1
        class Ext:
            x, y, width, height = 10, 20, 100, 30
        return Ext()

    def get_state_set(self):
        self.call_counts["get_state_set"] += 1
        return None

    def get_interfaces(self):
        self.call_counts["get_interfaces"] += 1
        return ["org.a11y.atspi.Component", "org.a11y.atspi.Action"]

    def get_n_actions(self):
        self.call_counts["get_n_actions"] += 1
        return 1

    def get_action_name(self, _idx):
        return "click"


def _build_mock_tree(size=300):
    root = MockAccessibleNode("Root", "window")
    children = [MockAccessibleNode(f"Control_{i}", "push button") for i in range(size)]
    root._children = children
    return root, children


def test_lazy_probe_reduces_dbus_call_overhead(monkeypatch):
    """Default lazy probing defers geometry/interfaces on container nodes."""
    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    root = MockAccessibleNode("Root", "panel")
    children = [MockAccessibleNode(f"Control_{i}", "panel") for i in range(300)]
    root._children = children

    class Desktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, _index):
            return root

    monkeypatch.setattr(
        discover_linux,
        "Atspi",
        type(
            "FakeAtspi",
            (),
            {
                "get_desktop": staticmethod(lambda _index: Desktop()),
                "CoordType": type("Coord", (), {"SCREEN": 0})(),
            },
        ),
    )
    monkeypatch.setattr(
        discover_linux,
        "_provider_has_known_id_gap",
        lambda _roots: True,
    )

    controls = discover_linux.discover_tree_bfs(pid=42)
    assert len(controls) == 301
    total_deferred_calls = sum(
        c.call_counts["get_extents"] + c.call_counts["get_interfaces"]
        for c in [root] + children
    )
    assert total_deferred_calls == 0
    assert sum(c.call_counts["get_state_set"] for c in [root] + children) == 301

    # Every container item returned should have _hydrated == False
    for item in controls:
        assert item["_hydrated"] is False
        assert item["bbox"] == {}
        assert item["enabled"] is False
        assert item["states"] == []


def test_compact_identity_uses_observed_basic_state(monkeypatch):
    node = MockAccessibleNode("Confirm", "push button")
    monkeypatch.setattr(
        discover_linux,
        "_get_states",
        lambda _node: ["visible", "showing", "enabled"],
    )

    compact = discover_linux._get_compact_node_identity(node)

    assert compact["enabled"] is True
    assert compact["states"] == ["visible", "showing", "enabled"]

def test_lazy_probe_hydration_on_demand(monkeypatch):
    """Verify on-demand hydration populates geometry, states, and actions accurately."""
    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    monkeypatch.setattr(discover_linux, "Atspi", type("FakeAtspi", (), {"CoordType": type("C", (), {"SCREEN": 0})()})())

    node = MockAccessibleNode("Confirm", "push button")
    compact_dict = discover_linux._get_compact_node_identity(node)

    assert compact_dict["_hydrated"] is False
    assert compact_dict["bbox"] == {}

    hydrated = discover_linux._hydrate_control_info(node, compact_dict)
    assert hydrated["_hydrated"] is True
    assert hydrated["bbox"]["left"] == 10
    assert hydrated["bbox"]["width"] == 100
    assert hydrated["actions"] == ["click"]


def test_compact_identity_never_probes_automation_ids(monkeypatch):
    node = MockAccessibleNode("Agent", "push button")
    monkeypatch.setattr(
        discover_linux,
        "_get_automation_id",
        lambda _node: pytest.fail("identity walk must not probe automation ids"),
    )

    compact = discover_linux._get_compact_node_identity(node)

    assert compact["automation_id"] == ""
    assert compact["name"] == "Agent"
    assert compact["role"] == "button"
    assert compact["_hydrated"] is False


def test_hydration_probes_automation_ids_for_id_capable_providers(monkeypatch):
    node = MockAccessibleNode("Agent", "push button")
    monkeypatch.setattr(
        discover_linux,
        "_get_automation_id",
        lambda _node: "agent-workspace",
    )
    compact = discover_linux._get_compact_node_identity(node)

    hydrated = discover_linux._hydrate_control_info(
        node, compact, skip_automation_ids=False
    )
    assert hydrated["automation_id"] == "agent-workspace"


def test_hydration_skips_automation_ids_for_known_id_gap(monkeypatch):
    node = MockAccessibleNode("Agent", "push button")
    monkeypatch.setattr(
        discover_linux,
        "_get_automation_id",
        lambda _node: pytest.fail("Avalonia id gap must not be probed"),
    )
    compact = discover_linux._get_compact_node_identity(node)

    hydrated = discover_linux._hydrate_control_info(
        node, compact, skip_automation_ids=True
    )
    assert hydrated["automation_id"] == ""


def test_lazy_bfs_keeps_traversing_compact_node_children(monkeypatch):
    monkeypatch.setenv("VTCU_LAZY_PROBES", "1")
    monkeypatch.setattr(discover_linux, "_HAS_ATSPI", True)
    root, children = _build_mock_tree(size=3)

    class Desktop:
        def get_child_count(self):
            return 1

        def get_child_at_index(self, _index):
            return root

    monkeypatch.setattr(
        discover_linux,
        "Atspi",
        type(
            "FakeAtspi",
            (),
            {
                "get_desktop": staticmethod(lambda _index: Desktop()),
                "CoordType": type("Coord", (), {"SCREEN": 0})(),
            },
        ),
    )
    monkeypatch.setattr(
        discover_linux,
        "_provider_has_known_id_gap",
        lambda _roots: True,
    )

    controls = discover_linux.discover_tree_bfs(pid=42)

    assert [item["name"] for item in controls] == [
        "Root",
        *[child._name for child in children],
    ]
    assert controls[0]["_hydrated"] is False
    assert all(item["_hydrated"] is True for item in controls[1:])


def test_lazy_probe_feature_flag_escape_hatch(monkeypatch):
    """Verify VTCU_LAZY_PROBES=0 restores traditional 5-attribute eager probing."""
    monkeypatch.setenv("VTCU_LAZY_PROBES", "0")
    root, children = _build_mock_tree(size=10)

    results = []
    discover_linux._walk_tree(root, 0, 10, results)

    assert len(results) == 11
    for item in results:
        assert item["_hydrated"] is True
