"""Tests for subtree-splice helpers (paths, spans, coverage, refresh)."""

from __future__ import annotations

import json

import numpy as np

from src.backends.linux.events import _index_path_of
from src.discover.linux import (
    _common_ancestor_path,
    _expected_child_counts,
    _index_paths,
)
from src.observability import capture_state_bundle
from src.session_observe import _bbox_within, _uncovered_events


def _controls(depths):
    return [{"depth": depth, "role": "panel"} for depth in depths]


def test_index_paths_nested_tree():
    paths = _index_paths(_controls([0, 1, 2, 2, 3, 4, 3, 1, 2]))
    assert paths == {
        0: (),
        1: (0,),
        2: (0, 0),
        3: (0, 1),
        4: (0, 1, 0),
        5: (0, 1, 0, 0),
        6: (0, 1, 1),
        7: (1,),
        8: (1, 0),
    }


def test_index_paths_error_nodes_occupy_sibling_slots():
    controls = [
        {"depth": 0, "role": "application"},
        {"depth": 1, "role": "window"},
        {"depth": 2, "error": "read failed", "role": "unknown"},
        {"depth": 2, "role": "panel"},
    ]
    paths = _index_paths(controls)
    assert paths[2] == (0, 0)
    assert paths[3] == (0, 1)


def test_index_paths_tolerates_junk_depths():
    controls = [
        {"depth": 3, "role": "panel"},  # no ancestors seen: clamps to root
        {"depth": "x", "role": "panel"},
        {"depth": None, "role": "panel"},
        {"depth": 1, "role": "panel"},
    ]
    paths = _index_paths(controls)
    assert paths[0] == ()
    assert paths[1] == ()
    assert paths[2] == ()
    assert paths[3] == (0,)


def test_common_ancestor_path():
    assert _common_ancestor_path([(0, 1, 2), (0, 1)]) == (0, 1)
    assert _common_ancestor_path([(0, 1), (0, 2)]) == (0,)
    assert _common_ancestor_path([(0,), (1,)]) == ()
    assert _common_ancestor_path([]) == ()
    assert _common_ancestor_path([(0, 1, 2)]) == (0, 1, 2)


def test_expected_child_counts_from_depths():
    assert _expected_child_counts(_controls([2, 3, 3, 4])) == [2, 0, 1, 0]
    assert _expected_child_counts(_controls([0])) == [0]
    assert _expected_child_counts(_controls([0, 1, 1])) == [2, 0, 0]


class _FakeAcc:
    """Minimal accessible for _index_path_of tests."""

    def __init__(self, index, parent=None, role="panel"):
        self._index = index
        self._parent = parent
        self._role = role

    def get_index_in_parent(self):
        return self._index

    def get_parent(self):
        return self._parent

    def get_role_name(self):
        return self._role


def test_index_path_of_stops_at_application_root():
    app = _FakeAcc(0, None, "application")
    window = _FakeAcc(0, app, "frame")
    panel = _FakeAcc(3, window, "panel")
    assert _index_path_of(panel) == (0, 3)
    assert _index_path_of(window) == (0,)


def test_index_path_of_returns_none_on_failure():
    orphan = _FakeAcc(-1, None, "panel")
    assert _index_path_of(orphan) is None

    class _Exploding(_FakeAcc):
        def get_index_in_parent(self):
            raise RuntimeError("dead peer")

    assert _index_path_of(_Exploding(0)) is None


def _span(mode, bbox):
    return {"mode": mode, "bbox": bbox}


_OUTER = {"left": 100, "top": 100, "right": 500, "bottom": 500,
          "width": 400, "height": 400}
_INSIDE = {"left": 150, "top": 150, "right": 200, "bottom": 200,
           "width": 50, "height": 50}
_OUTSIDE = {"left": 900, "top": 900, "right": 950, "bottom": 950,
            "width": 50, "height": 50}


def test_bbox_within_tolerance():
    assert _bbox_within(_INSIDE, _OUTER) is True
    assert _bbox_within(_OUTSIDE, _OUTER) is False
    edge = {"left": 97, "top": 100, "right": 200, "bottom": 200}
    assert _bbox_within(edge, _OUTER) is True  # 3px outside, within 4px tolerance


def _event(revision, type_, bbox, structural=True):
    return {
        "revision": revision,
        "type": type_,
        "structural": structural,
        "target": {"bbox": bbox},
        "payload": {},
    }


def test_uncovered_events_hard_span_covers_all_types():
    events = [
        _event(1, "object:children-changed:add", _INSIDE),
        _event(2, "object:text-changed", _INSIDE, structural=False),
        _event(3, "object:state-changed:focused", _OUTSIDE, structural=False),
    ]
    spans = [_span("hard", _OUTER)]
    leftovers = _uncovered_events(events, spans, started_revision=3)
    assert [e["revision"] for e in leftovers] == [3]


def test_uncovered_events_soft_span_covers_state_like_types_only():
    events = [
        _event(1, "object:selection-changed", _INSIDE),
        _event(2, "object:state-changed:focused", _INSIDE, structural=False),
        _event(3, "object:bounds-changed", _INSIDE, structural=False),
        _event(4, "object:text-changed", _INSIDE, structural=False),
    ]
    spans = [_span("soft", _OUTER)]
    leftovers = _uncovered_events(events, spans, started_revision=4)
    assert [e["revision"] for e in leftovers] == [4]


def test_uncovered_events_revision_cutoff_and_missing_bbox():
    events = [
        _event(1, "object:children-changed:add", _INSIDE),
        _event(5, "object:children-changed:add", _INSIDE),
        {"revision": 2, "type": "object:state-changed:focused",
         "target": {}, "payload": {}},
    ]
    spans = [_span("hard", _OUTER)]
    leftovers = _uncovered_events(events, spans, started_revision=3)
    # rev 5 post-dates the splice walk; the bbox-less event cannot be
    # attributed to any span — both must be handled, never dropped.
    assert [e["revision"] for e in leftovers] == [5, 2]


def test_capture_state_bundle_uses_controls_override(tmp_path):
    from unittest.mock import patch

    class _Backend:
        _last_tree_status = {}

        def get_window_info(self):
            return {}

        def screenshot_region(self):
            return np.zeros((10, 10, 3), dtype=np.uint8)

        def snapshot_scene_tree(self):
            raise AssertionError("live walk must be skipped on override")

    override = {
        "controls": [
            {"name": "A", "role": "button", "depth": 0,
             "bbox": {"left": 0, "top": 0, "width": 5, "height": 5}}
        ],
        "meta": {"walk_ms": 12.5, "spans": []},
    }
    with patch("src.vision.ocr.list_text", return_value=[]):
        bundle = capture_state_bundle(
            _Backend(), tmp_path, annotate=False, controls_override=override
        )

    assert bundle["splice"]["walk_ms"] == 12.5
    assert bundle["timing"]["tree_ms"] == 12.5
    ui_tree = json.loads((tmp_path / "ui_tree.json").read_text())
    assert ui_tree["controls"][0]["name"] == "A"
    assert bundle["controls"][0]["name"] == "A"


def test_splice_skipped_under_multiple_atspi_registrations():
    """Event index paths are relative to their own registration root, so
    under multiple pid registrations no splice is honestly addressable —
    the session must take a full walk instead."""
    import types

    from src.session_observe import SessionObserveMixin

    class _Backend:
        def __init__(self, registrations):
            self._last_tree_status = {"registrations": registrations}
            self.subtree_calls = []

        def snapshot_subtree(self, path):
            self.subtree_calls.append(list(path))
            raise RuntimeError("stop")

        def snapshot_subtree_refresh(self, path, span):
            raise RuntimeError("stop")

    controls = [
        {"role": "application", "depth": 0},
        {"role": "frame", "depth": 1},
    ]
    event = {
        "structural": True,
        "type": "object:children-changed:add",
        "payload": {"path": [0]},
    }

    session = SessionObserveMixin.__new__(SessionObserveMixin)
    session.backend = _Backend(2)
    session._last_controls = list(controls)
    assert session._try_splice_controls([event]) is None
    assert session.backend.subtree_calls == []

    # Single registration: the guard passes and the splice is attempted.
    session = SessionObserveMixin.__new__(SessionObserveMixin)
    session.backend = _Backend(1)
    session._last_controls = list(controls)
    session.event_journal = types.SimpleNamespace(revision=0)
    assert session._try_splice_controls([event]) is None
    assert session.backend.subtree_calls == [[0]]
