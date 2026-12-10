"""Hierarchical walk-tree index with exact descendant spans.

A flat ``(node, role, name, auto_id)`` BFS list carries no ancestry metadata:
a localized splice could not identify the complete old descendant range, so
``_try_subtree_splice()`` refuses every splice. This module adds that
metadata as an immutable index built alongside the walk, without changing
the flat list's order or any consumer-visible behavior:

- ``WalkTreeEntry`` — one immutable record per walked node: physical flat
  position, full index path (child positions from a root), parent position,
  virtual DFS-preorder span, tree generation, capture revision, and
  role/name/automation-id provenance. Generation-scoped identity is the
  index path itself — exactly what AT-SPI structural events carry in their
  payload paths, and exactly what splice addressing needs.
- ``WalkTreeIndex`` — forest index with validation (duplicate identities,
  broken parent chains, and span mis-tiling are build-time errors, never
  silent) and pure span arithmetic: ``subtree_span``,
  ``descendant_positions``, ``position_of_path``, and ``replace`` (the
  splice primitive, property-tested here, unused in production
  until splicing is re-enabled behind the certificate).

Two input orderings are supported transparently:

- **BFS** (``AtspiMixin._walk_tree_entries``): physical order is
  breadth-first, so descendant positions are *not* contiguous; the virtual
  preorder (lexicographic index-path order) provides spans.
- **DFS** (scene ``_last_controls`` with depth annotations): physical order
  already is preorder, so virtual preorder positions equal physical
  positions and spans are contiguous slices.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple


class WalkIndexError(ValueError):
    """Raised when walk metadata cannot form a valid tree index."""


@dataclass(frozen=True)
class WalkNode:
    """Walk-time capture for one node (input to ``WalkTreeIndex.build``)."""

    parent: Optional[int]  # physical position of the parent, None for roots
    role: str = ""
    name: str = ""
    auto_id: str = ""


@dataclass(frozen=True)
class WalkTreeEntry:
    """One immutable index record per walked node."""

    position: int  # physical index in the flat entries list
    index_path: Tuple[int, ...]  # child positions from a root
    parent: Optional[int]  # physical position of the parent entry
    preorder: int  # position in the virtual DFS preorder
    span: Tuple[int, int]  # [start, end) virtual preorder span of descendants+self
    generation: int  # tree generation (per-walk counter)
    revision: int  # capture revision at build time (-1 when no watcher)
    role: str
    name: str
    auto_id: str

    @property
    def identity(self) -> str:
        """Generation-scoped provider identity (the index path rendered)."""
        return "/".join(str(part) for part in self.index_path)


class WalkTreeIndex:
    """Immutable forest index over one walked generation."""

    __slots__ = ("_entries", "_by_path", "generation", "revision")

    def __init__(
        self,
        entries: Sequence[WalkTreeEntry],
        by_path: Dict[Tuple[int, ...], int],
        *,
        generation: int,
        revision: int,
    ) -> None:
        self._entries = tuple(entries)
        self._by_path = dict(by_path)
        self.generation = generation
        self.revision = revision

    # ── construction ────────────────────────────────────────────────

    @classmethod
    def build(
        cls,
        nodes: Sequence[WalkNode],
        *,
        generation: int,
        revision: int = -1,
    ) -> "WalkTreeIndex":
        """Build and validate an index from walk-captured parent links.

        ``nodes[i].parent`` is the physical position of i's parent (or
        ``None`` for roots). Every parent must reference an earlier
        position (walks always emit parents before children).
        """
        count = len(nodes)
        index_paths: List[Tuple[int, ...]] = [()] * count
        child_counts: Dict[Optional[int], int] = {}
        for position, node in enumerate(nodes):
            parent = node.parent
            if parent is not None:
                if not 0 <= parent < position:
                    raise WalkIndexError(
                        f"entry {position} references parent {parent}: "
                        "parents must be earlier positions"
                    )
                sibling_index = child_counts.get(parent, 0)
                child_counts[parent] = sibling_index + 1
                index_paths[position] = index_paths[parent] + (sibling_index,)
            else:
                root_index = child_counts.get(None, 0)
                child_counts[None] = root_index + 1
                index_paths[position] = (root_index,)

        # Virtual DFS preorder: lexicographic index-path order. Children of
        # one parent always occupy consecutive positions there.
        preorder_order = sorted(range(count), key=lambda i: index_paths[i])
        preorder_of = [0] * count
        for preorder_position, position in enumerate(preorder_order):
            preorder_of[position] = preorder_position

        # Span sizes: subtree size of each node (itself + all descendants).
        span_sizes = [1] * count
        for position in reversed(range(count)):
            parent = nodes[position].parent
            if parent is not None:
                span_sizes[parent] += span_sizes[position]

        by_path: Dict[Tuple[int, ...], int] = {}
        entries: List[WalkTreeEntry] = []
        for position, node in enumerate(nodes):
            path = index_paths[position]
            if path in by_path:
                raise WalkIndexError(
                    f"duplicate identity {path!r}: positions "
                    f"{by_path[path]} and {position}"
                )
            by_path[path] = position
            start = preorder_of[position]
            entries.append(
                WalkTreeEntry(
                    position=position,
                    index_path=path,
                    parent=node.parent,
                    preorder=start,
                    span=(start, start + span_sizes[position]),
                    generation=generation,
                    revision=revision,
                    role=node.role,
                    name=node.name,
                    auto_id=node.auto_id,
                )
            )

        index = cls(entries, by_path, generation=generation, revision=revision)
        index.validate()
        return index

    @classmethod
    def from_depth_sequence(
        cls,
        items: Sequence[Tuple[int, str, str, str]],
        *,
        generation: int,
        revision: int = -1,
    ) -> "WalkTreeIndex":
        """Build from a DFS preorder list of ``(depth, role, name, auto_id)``.

        Depth handling mirrors ``discover.linux._index_paths`` exactly:
        depths are clamped to the current stack (junk depths tolerated),
        and every depth-0 item starts a new root. Physical order must be
        DFS preorder, so virtual preorder positions equal physical
        positions and spans are contiguous slices.
        """
        nodes: List[WalkNode] = []
        stack: List[Tuple[int, int]] = []  # (depth, position)
        for position, (depth, role, name, auto_id) in enumerate(items):
            try:
                level = int(depth)
            except (TypeError, ValueError):
                level = 0
            # Mirrors _index_paths: junk depths clamp to the stack, and any
            # non-positive depth starts a new root.
            level = max(0, min(level, len(stack)))
            while stack and stack[-1][0] >= level:
                stack.pop()
            parent = stack[-1][1] if stack else None
            nodes.append(WalkNode(parent=parent, role=role, name=name, auto_id=auto_id))
            stack.append((level, position))
        return cls.build(nodes, generation=generation, revision=revision)

    # ── validation ──────────────────────────────────────────────────

    def validate(self) -> None:
        """Prove span tiling and parent-chain integrity; raise on any break.

        Spans form a laminar family: parents strictly contain children, so
        overlap alone is not an error. The tiling invariants are:
        preorder positions are a bijection over the index; each entry's
        span starts at its own preorder; and each entry's direct children
        exactly partition the remainder of its span, in preorder.
        """
        entries = self._entries
        preorders = sorted(entry.preorder for entry in entries)
        if preorders != list(range(len(entries))):
            raise WalkIndexError("preorder positions are not a bijection")
        children_of: Dict[int, List[WalkTreeEntry]] = {}
        for entry in entries:
            start, end = entry.span
            if not (0 <= start < len(entries)) or end <= start or end > len(entries):
                raise WalkIndexError(
                    f"entry {entry.position} has malformed span {entry.span}"
                )
            if entry.preorder != start:
                raise WalkIndexError(
                    f"entry {entry.position} preorder {entry.preorder} "
                    f"does not start its span {entry.span}"
                )
            if entry.parent is not None:
                if not 0 <= entry.parent < len(entries):
                    raise WalkIndexError(
                        f"entry {entry.position} has dangling parent "
                        f"{entry.parent}"
                    )
                parent = entries[entry.parent]
                if not (
                    parent.span[0] <= entry.span[0]
                    and entry.span[1] <= parent.span[1]
                ):
                    raise WalkIndexError(
                        f"entry {entry.position} span {entry.span} escapes "
                        f"parent span {parent.span}"
                    )
                if entry.index_path[: len(parent.index_path)] != parent.index_path:
                    raise WalkIndexError(
                        f"entry {entry.position} index path "
                        f"{entry.index_path} breaks parent chain "
                        f"{parent.index_path}"
                    )
                children_of.setdefault(entry.parent, []).append(entry)
        for entry in entries:
            children = sorted(
                children_of.get(entry.position, []), key=lambda e: e.preorder
            )
            cursor = entry.span[0] + 1
            for child in children:
                if child.span[0] != cursor:
                    raise WalkIndexError(
                        f"children of {entry.position} do not tile its span: "
                        f"gap before {child.span}"
                    )
                cursor = child.span[1]
            if cursor != entry.span[1]:
                raise WalkIndexError(
                    f"children of {entry.position} do not tile its span: "
                    f"{cursor} != {entry.span[1]}"
                )

    # ── queries ─────────────────────────────────────────────────────

    def __len__(self) -> int:
        return len(self._entries)

    def entry_at(self, position: int) -> WalkTreeEntry:
        return self._entries[position]

    def position_of_path(self, index_path: Tuple[int, ...]) -> Optional[int]:
        """Physical position of the entry with exactly this index path."""
        return self._by_path.get(tuple(index_path))

    def subtree_span(self, position: int) -> Tuple[int, int]:
        """Exact virtual-preorder span [start, end) of the subtree."""
        return self._entries[position].span

    def descendant_positions(self, position: int) -> Tuple[int, ...]:
        """Physical positions of every descendant (not including self)."""
        path = self._entries[position].index_path
        depth = len(path)
        return tuple(
            entry.position
            for entry in self._entries
            if len(entry.index_path) > depth
            and entry.index_path[:depth] == path
        )

    def entries(self) -> Tuple[WalkTreeEntry, ...]:
        return self._entries

    def roots(self) -> Tuple[WalkTreeEntry, ...]:
        """Root entries (those without a parent), in preorder."""
        return tuple(entry for entry in self._entries if entry.parent is None)

    # ── span arithmetic (splice primitive) ──────────────────

    def replace(
        self,
        position: int,
        new_nodes: Sequence[WalkNode],
    ) -> "WalkTreeIndex":
        """Return a new index with the subtree at ``position`` replaced.

        ``new_nodes`` is the replacement subtree in walk order with parents
        expressed relative to the replacement list (``None`` for the
        replacement root). The replacement keeps the old subtree's index
        path; sibling positions after the removed subtree shift to close
        the gap. Ancestor spans are rebuilt. The result is revalidated.

        This primitive is property-tested; production splicing stays
        refused until it is gated behind the revision certificate.
        """
        entries = self._entries
        doomed = set(self.descendant_positions(position)) | {position}
        target_parent = entries[position].parent

        # Kept nodes preserve relative order; the replacement block sits
        # where the removed root sat among them (sibling order, and thus
        # index paths, are preserved). Parent references must point at
        # FINAL positions, i.e. pre-insertion positions shifted past the
        # replacement block.
        kept_old = [p for p in range(len(entries)) if p not in doomed]
        insert_at = sum(1 for p in kept_old if p < position)
        replacement_size = len(new_nodes)
        final_pos: Dict[int, int] = {}
        for pre, old_position in enumerate(kept_old):
            final_pos[old_position] = pre + (
                replacement_size if pre >= insert_at else 0
            )

        combined: List[WalkNode] = [
            WalkNode(parent=None)
        ] * (len(kept_old) + replacement_size)
        for old_position in kept_old:
            entry = entries[old_position]
            combined[final_pos[old_position]] = WalkNode(
                parent=(
                    None
                    if entry.parent is None
                    else final_pos[entry.parent]
                ),
                role=entry.role,
                name=entry.name,
                auto_id=entry.auto_id,
            )

        if new_nodes:
            root_parent = (
                None if target_parent is None else final_pos[target_parent]
            )
            combined[insert_at] = WalkNode(
                parent=root_parent,
                role=new_nodes[0].role,
                name=new_nodes[0].name,
                auto_id=new_nodes[0].auto_id,
            )
            for offset, node in enumerate(new_nodes[1:], start=1):
                if node.parent is None:
                    raise WalkIndexError(
                        "replacement subtree has more than one root"
                    )
                if not 0 <= node.parent < offset:
                    raise WalkIndexError(
                        f"replacement entry {offset} references parent "
                        f"{node.parent}: parents must be earlier positions"
                    )
                combined[insert_at + offset] = WalkNode(
                    parent=insert_at + node.parent,
                    role=node.role,
                    name=node.name,
                    auto_id=node.auto_id,
                )

        return WalkTreeIndex.build(
            combined, generation=self.generation, revision=self.revision
        )
