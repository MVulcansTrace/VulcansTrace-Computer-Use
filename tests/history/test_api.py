"""Tests for ``src/history/api.py`` — public history query APIs."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.history.api import (
    action_slice,
    actions_for,
    changes_between,
    events_for,
    events_since,
    explain_state,
)
from src.history.index import HistoryIndex
from src.history.locator import SemanticLocator
from src.runjournal import RunJournalWriter


# --- Helpers -------------------------------------------------------------


def _build_index(
    tmp_path: Path,
    *,
    events: list[dict] | None = None,
    commands: list[tuple[str, str, int, int]] | None = None,
) -> HistoryIndex:
    """Build an in-memory index from events and/or RunJournal commands.

    ``commands`` is a list of (command, outcome, revision_before, revision_after).
    """
    event_dir = tmp_path / "state"
    event_dir.mkdir(exist_ok=True)
    rj_path = tmp_path / "rj.jsonl"

    if events:
        (event_dir / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events) + "\n",
            encoding="utf-8",
        )

    if commands:
        rj = RunJournalWriter(rj_path, protocol_version=9)
        for cmd, outcome, rev_before, rev_after in commands:
            rid = rj.record_request(cmd, {"command": cmd})
            rj.record_response(
                rid, cmd, {"status": outcome},
                revision_before=rev_before, revision_after=rev_after, elapsed=0.1,
            )
        rj.finish()

    idx = HistoryIndex(":memory:", event_dir=event_dir, runjournal_path=rj_path if commands else None)
    idx.build_from_sources()
    return idx


def _make_event(
    revision: int,
    *,
    etype: str = "object:state-changed:focus",
    name: str = "Run",
    role: str = "button",
    action_id: str | None = None,
    structural: bool = False,
) -> dict:
    return {
        "revision": revision,
        "timestamp": f"2026-01-01T00:00:{revision:02d}Z",
        "type": etype,
        "source": "atspi",
        "target": {"id": f"tree:{name.lower()}-{revision}", "name": name, "role": role},
        "payload": {},
        "structural": structural,
        "action_id": action_id,
    }


# --- events_since --------------------------------------------------------


class TestEventsSince:
    def test_returns_events_after_revision(self, tmp_path):
        events = [_make_event(i) for i in range(1, 11)]
        idx = _build_index(tmp_path, events=events)
        page = events_since(idx, since_revision=5, limit=10)
        assert page.count == 5  # revisions 6-10
        assert all(e["revision"] > 5 for e in page.events)
        idx.close()

    def test_pagination_has_more(self, tmp_path):
        events = [_make_event(i) for i in range(1, 21)]
        idx = _build_index(tmp_path, events=events)
        page = events_since(idx, since_revision=0, limit=10)
        assert page.count == 10
        assert page.has_more
        idx.close()

    def test_empty_index(self, tmp_path):
        idx = _build_index(tmp_path)
        page = events_since(idx)
        assert page.count == 0
        idx.close()


# --- events_for ----------------------------------------------------------


class TestEventsFor:
    def test_filters_by_locator(self, tmp_path):
        events = [
            _make_event(1, name="Run", role="button"),
            _make_event(2, name="Stop", role="button"),
            _make_event(3, name="Run", role="button"),
        ]
        idx = _build_index(tmp_path, events=events)
        locator = SemanticLocator(name="Run", role="button")
        results = events_for(idx, locator)
        assert len(results) == 2
        idx.close()

    def test_revision_range(self, tmp_path):
        events = [_make_event(i, name="Run") for i in range(1, 11)]
        idx = _build_index(tmp_path, events=events)
        locator = SemanticLocator(name="Run", role="button")
        results = events_for(idx, locator, revision_range=(3, 7))
        assert len(results) == 5  # revisions 3-7
        idx.close()

    def test_no_matches(self, tmp_path):
        events = [_make_event(1, name="Run")]
        idx = _build_index(tmp_path, events=events)
        locator = SemanticLocator(name="Missing", role="button")
        assert events_for(idx, locator) == []
        idx.close()


# --- actions_for ---------------------------------------------------------


class TestActionsFor:
    def test_finds_actions_matching_locator(self, tmp_path):
        events = [
            _make_event(1, name="Run", role="button"),
            _make_event(2, name="Run", role="button"),
        ]
        commands = [("act", "ok", 0, 2)]
        idx = _build_index(tmp_path, events=events, commands=commands)
        locator = SemanticLocator(name="Run", role="button")
        results = actions_for(idx, locator)
        assert len(results) == 1
        assert results[0]["command"] == "act"
        assert results[0]["matching_events"] == 2
        idx.close()

    def test_no_matching_actions(self, tmp_path):
        events = [_make_event(1, name="Run")]
        commands = [("act", "ok", 0, 1)]
        idx = _build_index(tmp_path, events=events, commands=commands)
        locator = SemanticLocator(name="Missing", role="")
        assert actions_for(idx, locator) == []
        idx.close()


# --- action_slice --------------------------------------------------------


class TestActionSlice:
    def test_finds_events_by_action_id(self, tmp_path):
        events = [
            _make_event(1, action_id="act-abc"),
            _make_event(2, action_id="act-abc"),
            _make_event(3, action_id="act-xyz"),
        ]
        commands = [("act", "ok", 0, 2)]
        idx = _build_index(tmp_path, events=events, commands=commands)
        slice_ = action_slice(idx, "act-abc")
        assert len(slice_.events) == 2
        assert slice_.outcome == "ok"
        assert slice_.evidence_basis
        idx.close()

    def test_no_events_for_action(self, tmp_path):
        events = [_make_event(1)]
        idx = _build_index(tmp_path, events=events)
        slice_ = action_slice(idx, "nonexistent")
        assert slice_.events == []
        assert slice_.uncertainty
        idx.close()


# --- changes_between -----------------------------------------------------


class TestChangesBetween:
    def test_categorizes_events(self, tmp_path):
        events = [
            _make_event(1, etype="object:state-changed:focus", structural=False),
            _make_event(2, etype="object:children-changed:add", structural=True),
            _make_event(3, etype="object:state-changed:checked", structural=False),
        ]
        idx = _build_index(tmp_path, events=events)
        report = changes_between(idx, 0, 3)
        assert report.event_count == 3
        assert len(report.structural_events) == 1
        assert len(report.state_events) == 2
        idx.close()

    def test_no_events_in_range(self, tmp_path):
        events = [_make_event(1)]
        idx = _build_index(tmp_path, events=events)
        report = changes_between(idx, 10, 20)
        assert report.event_count == 0
        assert report.uncertainty
        idx.close()

    def test_swapped_revisions(self, tmp_path):
        events = [_make_event(i) for i in range(1, 4)]
        idx = _build_index(tmp_path, events=events)
        report = changes_between(idx, 3, 1)  # swapped
        assert report.revision_from == 1
        assert report.revision_to == 3
        idx.close()


# --- explain_state -------------------------------------------------------


class TestExplainState:
    def test_by_locator(self, tmp_path):
        events = [
            _make_event(1, name="Run", role="button"),
            _make_event(2, name="Run", role="button"),
        ]
        commands = [("act", "ok", 0, 2)]
        idx = _build_index(tmp_path, events=events, commands=commands)
        locator = SemanticLocator(name="Run", role="button")
        slice_ = explain_state(idx, locator=locator)
        assert len(slice_.events) == 2
        assert slice_.triggering_request is not None
        assert slice_.evidence_basis
        idx.close()

    def test_by_locator_no_matches(self, tmp_path):
        events = [_make_event(1, name="Run")]
        idx = _build_index(tmp_path, events=events)
        locator = SemanticLocator(name="Missing", role="")
        slice_ = explain_state(idx, locator=locator)
        assert slice_.events == []
        assert slice_.uncertainty
        idx.close()

    def test_by_revision(self, tmp_path):
        events = [_make_event(i) for i in range(1, 4)]
        commands = [("observe", "ok", 0, 3)]
        idx = _build_index(tmp_path, events=events, commands=commands)
        slice_ = explain_state(idx, revision=3)
        assert slice_.triggering_request is not None
        assert slice_.evidence_basis
        idx.close()
