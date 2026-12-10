"""Tests for ``src/history/locator.py`` — stable semantic locators."""
from __future__ import annotations

import pytest

from src.history.locator import (
    SemanticLocator,
    event_to_locator,
    resolve_events_by_locator,
)


# --- SemanticLocator.key -------------------------------------------------


class TestLocatorKey:
    def test_same_name_role_same_key(self):
        a = SemanticLocator(name="Run", role="button")
        b = SemanticLocator(name="Run", role="button")
        assert a.key() == b.key()

    def test_different_name_different_key(self):
        a = SemanticLocator(name="Run", role="button")
        b = SemanticLocator(name="Stop", role="button")
        assert a.key() != b.key()

    def test_different_role_different_key(self):
        a = SemanticLocator(name="Search", role="edit")
        b = SemanticLocator(name="Search", role="button")
        assert a.key() != b.key()

    def test_case_insensitive(self):
        a = SemanticLocator(name="Run", role="Button")
        b = SemanticLocator(name="run", role="button")
        assert a.key() == b.key()

    def test_ancestry_in_key(self):
        a = SemanticLocator(name="OK", role="button", ancestry=("Dialog",))
        b = SemanticLocator(name="OK", role="button", ancestry=("Settings",))
        assert a.key() != b.key()

    def test_empty_ancestry_consistent(self):
        a = SemanticLocator(name="OK", role="button", ancestry=())
        b = SemanticLocator(name="OK", role="button")
        assert a.key() == b.key()

    def test_key_excludes_transient_data(self):
        """Node IDs, source, coordinates must NOT affect the key."""
        a = SemanticLocator(name="Run", role="button", source="atspi")
        b = SemanticLocator(name="Run", role="button", source="ocr")
        assert a.key() == b.key()


# --- event_to_locator ----------------------------------------------------


class TestEventToLocator:
    def test_from_target_with_name_role(self):
        event = {"target": {"id": "tree:btn", "name": "Run", "role": "button"}}
        loc = event_to_locator(event)
        assert loc.name == "Run"
        assert loc.role == "button"
        assert loc.source == "atspi"

    def test_empty_target(self):
        event = {"target": {}}
        loc = event_to_locator(event)
        assert loc.name == ""
        assert loc.role == ""


# --- resolve_events_by_locator -------------------------------------------


class TestResolveEvents:
    def _make_event(self, revision, name, role):
        return {
            "revision": revision,
            "type": "object:state-changed:focus",
            "target": {"id": f"tree:{name}", "name": name, "role": role},
        }

    def test_filters_by_name_and_role(self):
        events = [
            self._make_event(1, "Run", "button"),
            self._make_event(2, "Stop", "button"),
            self._make_event(3, "Run", "button"),
            self._make_event(4, "Search", "edit"),
        ]
        locator = SemanticLocator(name="Run", role="button")
        matches = resolve_events_by_locator(events, locator)
        assert len(matches) == 2
        assert {e["revision"] for e in matches} == {1, 3}

    def test_role_optional_in_match(self):
        """When locator role is empty, matches by name only."""
        events = [
            self._make_event(1, "Run", "button"),
            self._make_event(2, "Run", "tab item"),
        ]
        locator = SemanticLocator(name="Run", role="")
        matches = resolve_events_by_locator(events, locator)
        assert len(matches) == 2

    def test_no_matches(self):
        events = [self._make_event(1, "Run", "button")]
        locator = SemanticLocator(name="Missing", role="button")
        assert resolve_events_by_locator(events, locator) == []

    def test_case_insensitive(self):
        events = [self._make_event(1, "RUN", "Button")]
        locator = SemanticLocator(name="run", role="button")
        matches = resolve_events_by_locator(events, locator)
        assert len(matches) == 1
