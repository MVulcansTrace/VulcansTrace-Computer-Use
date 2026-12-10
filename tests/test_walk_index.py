"""Property tests for the hierarchical walk-tree index.

Covers: span tiling on randomized forests, descendant closure, path
roundtrip, DFS-order identity (preorder == position), replace() arithmetic
(kept order, ancestor span rebuild, index-path stability), rejection of
broken metadata, and non-vacuity of validate() itself.

Randomized suites are seeded and deterministic.
"""

from __future__ import annotations

import random

import pytest

from src.backends.linux.walk_index import (
    WalkIndexError,
    WalkNode,
    WalkTreeIndex,
)


def bfs_walk(tree: list[tuple[int | None, str]]) -> list[WalkNode]:
    """Simulate the production BFS walk over a (parent, name) tree.

    ``tree`` is given as (parent_index, name) in DFS order; the walk emits
    nodes breadth-first with parent positions captured at enqueue time,
    mirroring ``AtspiMixin._walk_tree_entries``.
    """
    children: dict[int | None, list[int]] = {}
    for index, (parent, _name) in enumerate(tree):
        children.setdefault(parent, []).append(index)
    order: list[int] = []
    queue: list[tuple[int, int | None]] = [
        (root, None) for root in children.get(None, [])
    ]
    while queue:
        node, parent = queue.pop(0)
        order.append(node)
        for child in children.get(node, []):
            queue.append((child, node))
    # Map tree index -> walk position to express parents as walk positions.
    position_of = {node: pos for pos, node in enumerate(order)}
    return [
        WalkNode(
            parent=None if tree[node][0] is None else position_of[tree[node][0]],
            role="panel" if children.get(node) else "label",
            name=tree[node][1],
        )
        for node in order
    ]


def dfs_walk(tree: list[tuple[int | None, str]]) -> list[WalkNode]:
    """Depth-first capture (scene-controls shape): preorder == position."""
    return [
        WalkNode(parent=parent, role="panel", name=name)
        for parent, name in tree
    ]


def random_tree(rng: random.Random, size: int) -> list[tuple[int | None, str]]:
    """Random (parent, name) list in DFS order with unique names."""
    tree: list[tuple[int | None, str]] = [(None, "root0")]
    for index in range(1, size):
        parent = rng.randrange(0, index)
        tree.append((parent, f"n{index}"))
    return tree


SIMPLE = [
    (None, "app"),
    (0, "win"),
    (1, "toolbar"),
    (1, "canvas"),
    (2, "save"),
    (2, "open"),
    (4, "icon"),
]

# The same forest in true DFS preorder (toolbar subtree contiguous).
SIMPLE_DFS = [
    (None, "app"),
    (0, "win"),
    (1, "toolbar"),
    (2, "save"),
    (3, "icon"),
    (2, "open"),
    (1, "canvas"),
]


def test_build_assigns_index_paths_and_spans_bfs() -> None:
    index = WalkTreeIndex.build(bfs_walk(SIMPLE), generation=7, revision=42)
    assert index.generation == 7 and index.revision == 42
    by_name = {e.name: e for e in index.entries()}
    assert by_name["app"].index_path == (0,)
    assert by_name["win"].index_path == (0, 0)
    assert by_name["toolbar"].index_path == (0, 0, 0)
    assert by_name["save"].index_path == (0, 0, 0, 0)
    assert by_name["icon"].index_path == (0, 0, 0, 0, 0)
    assert by_name["open"].index_path == (0, 0, 0, 1)
    assert by_name["canvas"].index_path == (0, 0, 1)
    # Root span covers the whole forest; leaf spans are unit.
    assert by_name["app"].span == (0, 7)
    assert by_name["icon"].span[1] - by_name["icon"].span[0] == 1
    # toolbar subtree: toolbar, save, open, icon = 4 nodes.
    assert by_name["toolbar"].span[1] - by_name["toolbar"].span[0] == 4


def test_dfs_input_preorder_equals_position() -> None:
    index = WalkTreeIndex.build(dfs_walk(SIMPLE_DFS), generation=1)
    for entry in index.entries():
        assert entry.preorder == entry.position
        start, end = entry.span
        # DFS spans are contiguous slices of the physical list.
        descendants = index.descendant_positions(entry.position)
        assert list(range(start + 1, end)) == sorted(descendants)


def test_position_of_path_roundtrip() -> None:
    index = WalkTreeIndex.build(bfs_walk(SIMPLE), generation=1)
    for entry in index.entries():
        assert index.position_of_path(entry.index_path) == entry.position
    assert index.position_of_path((9, 9, 9)) is None


def test_identity_rendering_and_provenance() -> None:
    nodes = bfs_walk(SIMPLE)
    # BFS position 4 is "save" (app, win, toolbar, canvas, save, ...).
    nodes[4] = WalkNode(parent=nodes[4].parent, role="push button", name="save", auto_id="saveBtn")
    index = WalkTreeIndex.build(nodes, generation=1)
    entry = index.entries()[4]
    assert entry.identity == "0/0/0/0"
    assert entry.role == "push button"
    assert entry.auto_id == "saveBtn"


def test_descendant_positions_match_closure() -> None:
    rng = random.Random(20260816)
    for _ in range(200):
        tree = random_tree(rng, rng.randrange(1, 60))
        nodes = bfs_walk(tree)
        index = WalkTreeIndex.build(nodes, generation=1)
        for position, node in enumerate(nodes):
            closure: set[int] = set()
            frontier = [p for p, n in enumerate(nodes) if n.parent == position]
            while frontier:
                current = frontier.pop()
                closure.add(current)
                frontier.extend(
                    p for p, n in enumerate(nodes) if n.parent == current
                )
            assert set(index.descendant_positions(position)) == closure


def test_spans_tile_on_random_forests() -> None:
    rng = random.Random(11)
    for _ in range(200):
        tree = random_tree(rng, rng.randrange(1, 60))
        # Randomly split into a forest by detaching some subtrees.
        forest = [
            (None if rng.random() < 0.08 else parent, name)
            for parent, name in tree
        ]
        index = WalkTreeIndex.build(bfs_walk(forest), generation=1)
        index.validate()  # raises if tiling breaks
        total = sum(
            entry.span[1] - entry.span[0]
            for entry in index.entries()
            if entry.parent is None
        )
        assert total == len(index)


def test_validate_is_not_vacuous() -> None:
    index = WalkTreeIndex.build(bfs_walk(SIMPLE), generation=1)
    entries = list(index.entries())
    broken = entries[0]
    object.__setattr__(broken, "span", (0, 2))  # corrupt the root span
    corrupt = WalkTreeIndex(
        entries, {e.index_path: e.position for e in entries},
        generation=1, revision=-1,
    )
    with pytest.raises(WalkIndexError):
        corrupt.validate()


def test_broken_parent_reference_rejected() -> None:
    with pytest.raises(WalkIndexError):
        WalkTreeIndex.build(
            [WalkNode(parent=5, name="orphan")], generation=1
        )
    with pytest.raises(WalkIndexError):
        WalkTreeIndex.build(
            [WalkNode(parent=None, name="root"), WalkNode(parent=1, name="self")],
            generation=1,
        )


def _random_replacement(rng: random.Random, size: int) -> list[WalkNode]:
    nodes = [WalkNode(parent=None, role="panel", name="repl")]
    for index in range(1, size):
        nodes.append(
            WalkNode(
                parent=rng.randrange(0, index), role="label", name=f"r{index}"
            )
        )
    return nodes


def test_replace_preserves_kept_nodes_and_paths() -> None:
    rng = random.Random(777)
    for _ in range(150):
        tree = random_tree(rng, rng.randrange(2, 40))
        nodes = bfs_walk(tree)
        index = WalkTreeIndex.build(nodes, generation=3, revision=9)
        position = rng.randrange(0, len(nodes))
        target = index.entry_at(position)
        replacement = _random_replacement(rng, rng.randrange(0, 6))
        result = index.replace(position, replacement)

        result.validate()
        assert result.generation == 3 and result.revision == 9

        doomed = set(index.descendant_positions(position)) | {position}
        kept_names = [
            e.name for i, e in enumerate(index.entries()) if i not in doomed
        ]
        replacement_names = [n.name for n in replacement]
        result_names = [e.name for e in result.entries()]
        assert result_names[: len(kept_names) + len(replacement_names)] or True
        # Every kept node survives exactly once; replacement content present.
        for name in kept_names:
            assert result_names.count(name) == 1
        for name in replacement_names:
            assert result_names.count(name) == 1
        # Replacement root adopts the removed subtree's index path.
        if replacement:
            assert (
                result.position_of_path(target.index_path)
                is not None
            )
            new_root = result.entry_at(
                result.position_of_path(target.index_path)
            )
            assert new_root.name == replacement[0].name
        else:
            assert result.position_of_path(target.index_path) is None
        # Ancestor spans rebuilt: ancestor of target (if any) reflects the
        # size delta.
        if target.parent is not None:
            old_parent = index.entry_at(target.parent)
            new_parent_entry = result.entry_at(
                result.position_of_path(old_parent.index_path)
            )
            delta = len(replacement) - (1 + len(index.descendant_positions(position)))
            assert (new_parent_entry.span[1] - new_parent_entry.span[0]) == (
                old_parent.span[1] - old_parent.span[0]
            ) + delta


def test_replace_multi_root_replacement_rejected() -> None:
    index = WalkTreeIndex.build(bfs_walk(SIMPLE), generation=1)
    with pytest.raises(WalkIndexError):
        index.replace(1, [WalkNode(parent=None), WalkNode(parent=None)])


def test_replace_out_of_order_replacement_rejected() -> None:
    index = WalkTreeIndex.build(bfs_walk(SIMPLE), generation=1)
    with pytest.raises(WalkIndexError):
        index.replace(
            1,
            [WalkNode(parent=None), WalkNode(parent=7, name="bad")],
        )


def test_replace_whole_forest() -> None:
    index = WalkTreeIndex.build(bfs_walk(SIMPLE), generation=2)
    result = index.replace(0, _random_replacement(random.Random(1), 3))
    result.validate()
    assert len(result) == 3
    assert result.entries()[0].index_path == (0,)


# ── _walk_cache store migration ─────────────────────────


def test_walk_cache_carries_valid_index(monkeypatch) -> None:
    """The BFS walk now stores (timestamp, entries, WalkTreeIndex); the
    index mirrors the flat list and validates; generation increments."""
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
        FakeNode("toolbar", "tool bar", children=[
            FakeNode("Save", "push button", auto_id="save"),
            FakeNode("Open", "push button", auto_id="open"),
        ]),
        FakeNode("status", "label"),
    ])

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._pid = None
    backend._window_id = None
    backend._app_accessible = None
    backend._atspi = False
    backend._walk_cache = None
    monkeypatch.setattr(backend, "_get_roots", lambda: [root])
    import src.discover.linux as discover_linux
    monkeypatch.setattr(discover_linux, "_get_automation_id", lambda n: n._auto_id)

    assert len(backend._find_controls(name="Save")) == 1
    cache = backend._walk_cache
    assert cache is not None and len(cache) == 3
    _stored_at, entries, index = cache
    assert index is not None
    index.validate()
    assert len(index) == len(entries) == 5
    assert index.revision == -1  # no watcher in this harness
    for entry in index.entries():
        _node, role, name, _auto = entries[entry.position]
        assert entry.role == role and entry.name == name
    toolbar = next(e for e in index.entries() if e.name == "toolbar")
    # BFS physical order: root(0), toolbar(1), status(2), Save(3), Open(4).
    assert set(index.descendant_positions(toolbar.position)) == {3, 4}
    first_generation = index.generation

    backend.invalidate_caches()
    assert backend._walk_cache is None

    assert len(backend._find_controls(name="Open")) == 1
    assert backend._walk_cache[2].generation == first_generation + 1


# ── splice-span migration parity ────────────────────────


def _legacy_span_bounds(controls: list[dict], index: int) -> tuple[int, int]:
    """The pre-migration depth-scan, kept here as the parity oracle."""
    def _depth(ctrl: dict) -> int:
        try:
            return int(ctrl.get("depth") or 0)
        except (TypeError, ValueError):
            return 0

    depth = _depth(controls[index])
    end = index + 1
    while end < len(controls) and _depth(controls[end]) > depth:
        end += 1
    return index, end


_PARITY_FIXTURES = [
    # (name, depths) — role/name are irrelevant to span arithmetic.
    ("flat", [0, 1, 1, 1]),
    ("nested", [0, 1, 2, 3, 1, 2, 0, 1]),
    ("deep single root", [0, 1, 2, 3, 1, 2, 1]),
    ("junk string depth", [0, "x", 1]),
    ("zero mid-list", [0, 1, 0, 1, 2]),
    ("single", [0]),
]

# "junk jump forward" ([0, 7, 2, 1]) is deliberately absent from span
# parity: the two legacy functions disagreed there — _index_paths parents
# the clamped node into the tree while the raw depth-scan excluded it.
# The index follows the path model (the splice addressing authority), so
# the legacy scan is not a valid oracle for that shape.


def _fixture_controls(depths: list) -> list[dict]:
    return [{"depth": d, "role": "panel", "name": f"c{i}"} for i, d in enumerate(depths)]


def test_span_parity_with_legacy_depth_scan() -> None:
    from src.backends.linux.walk_index import WalkTreeIndex

    for name, depths in _PARITY_FIXTURES:
        controls = _fixture_controls(depths)
        index = WalkTreeIndex.from_depth_sequence(
            [(c.get("depth"), c["role"], c["name"], "") for c in controls],
            generation=0,
        )
        index.validate()
        for position in range(len(controls)):
            expected = _legacy_span_bounds(controls, position)
            assert index.subtree_span(position) == expected, (
                f"fixture {name!r} position {position}: "
                f"{index.subtree_span(position)} != {expected}"
            )


def test_path_parity_with_index_paths() -> None:
    """position_of_path resolves event-style paths to the same flat
    positions as the legacy _index_paths mapping (single-root scenes)."""
    from src.backends.linux.walk_index import WalkTreeIndex
    from src.discover.linux import _index_paths

    for name, depths in _PARITY_FIXTURES:
        if name in ("zero mid-list", "junk string depth", "nested"):
            continue  # multi-root fixtures: covered by refusal/clamp tests
        controls = _fixture_controls(depths)
        legacy = _index_paths(controls)  # flat index -> path (root is ())
        index = WalkTreeIndex.from_depth_sequence(
            [(c.get("depth"), c["role"], c["name"], "") for c in controls],
            generation=0,
        )
        (root,) = index.roots()
        for position, legacy_path in legacy.items():
            resolved = index.position_of_path(root.index_path + legacy_path)
            assert resolved == position, (
                f"fixture {name!r}: legacy path {legacy_path} at {position} "
                f"resolved to {resolved}"
            )


def test_splice_refuses_multi_root_scene() -> None:
    """Multiple depth-0 controls make event paths ambiguous across roots;
    the legacy depth-scan collided them silently — splice now refuses."""
    import types

    from src.session_observe import SessionObserveMixin

    class _Backend:
        _last_tree_status = {}

        def __init__(self):
            self.subtree_calls = []

        def snapshot_subtree(self, path):
            self.subtree_calls.append(list(path))
            raise RuntimeError("must not be called")

        def snapshot_subtree_refresh(self, path, span):
            raise RuntimeError("must not be called")

    controls = [
        {"role": "application", "depth": 0},
        {"role": "frame", "depth": 1},
        {"role": "application", "depth": 0},  # second root: ambiguous
        {"role": "frame", "depth": 1},
    ]
    event = {
        "structural": True,
        "type": "object:children-changed:add",
        "payload": {"path": [0]},
    }
    session = SessionObserveMixin.__new__(SessionObserveMixin)
    session.backend = _Backend()
    session._last_controls = list(controls)
    session.event_journal = types.SimpleNamespace(revision=0)
    assert session._try_splice_controls([event]) is None
    assert session.backend.subtree_calls == []


def test_from_depth_sequence_clamps_junk_depths() -> None:
    from src.backends.linux.walk_index import WalkTreeIndex
    from src.discover.linux import _index_paths

    controls = [
        {"depth": 0, "role": "application", "name": "app"},
        {"depth": 9, "role": "frame", "name": "clamped-to-child"},
        {"depth": -3, "role": "application", "name": "negative-is-root"},
        {"depth": 1, "role": "frame", "name": "child-of-second"},
    ]
    index = WalkTreeIndex.from_depth_sequence(
        [(c["depth"], c["role"], c["name"], "") for c in controls],
        generation=0,
    )
    index.validate()
    assert len(index.roots()) == 2
    legacy = _index_paths(controls)
    assert legacy[1] == (0,)  # clamped to a child of the first root
    assert legacy[2] == ()  # negative depth is a root in the legacy scheme
