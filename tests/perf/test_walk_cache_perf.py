"""Correctness and cost tests for AT-SPI mutation-cache invalidation.

Verifies:
1. A known mutation always evicts cached accessibles and tree entries.
2. Structural events still advance the advisory revision counter.
3. Invalidation itself remains negligible compared with a D-Bus re-walk.
"""

from __future__ import annotations

import time
from src.backends.linux.atspi import AtspiMixin
from src.backends.linux.events import LinuxAtspiEventWatcher


class FakeEventSource:
    def __init__(self, pid=42, name="Cell", role="table cell"):
        self.pid = pid
        self.name = name
        self.role = role

    def get_process_id(self):
        return self.pid

    def get_name(self):
        return self.name

    def get_role_name(self):
        return self.role

    def get_index_in_parent(self):
        return 0

    def get_parent(self):
        return None


class FakeStructuralEvent:
    def __init__(self, event_type="object:children-changed:add", pid=42):
        self.type = event_type
        self.source = FakeEventSource(pid=pid)
        self.detail1 = 1
        self.detail2 = 0
        self.any_data = None


def test_mutation_cache_invalidation_latency():
    """Fail-closed invalidation itself remains a cheap constant-time operation."""
    watcher = LinuxAtspiEventWatcher(object(), 42, lambda _e: None)
    watcher.active = True

    mixin = AtspiMixin()
    mixin._semantic_event_watcher = watcher

    t0 = time.monotonic()
    for _ in range(1000):
        mixin._app_accessible = object()
        mixin._app_accessibles = [object()]
        mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn")])
        mixin._cache_revision = watcher.get_revision()
        mixin.invalidate_caches()
        assert mixin._walk_cache is None
        assert mixin._app_accessible is None
        assert mixin._app_accessibles is None
        assert mixin._cache_revision == -1
    elapsed_ms = (time.monotonic() - t0) * 1000.0

    assert elapsed_ms < 25.0


def test_structural_revision_is_advisory_and_mutation_still_evicts():
    """A revision signal is useful evidence, but never authorizes mutation reuse."""
    received = []
    watcher = LinuxAtspiEventWatcher(object(), 42, received.append)
    watcher.active = True

    mixin = AtspiMixin()
    mixin._semantic_event_watcher = watcher
    mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
    mixin._cache_revision = watcher.get_revision()

    # Even with no revision change, a known mutation must evict.
    mixin.invalidate_caches()
    assert mixin._walk_cache is None

    # Structural events continue to advance the watcher's revision.
    watcher._on_event(FakeStructuralEvent("object:children-changed:add"))
    assert watcher.get_revision() == 1

    mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
    mixin._cache_revision = watcher.get_revision()
    mixin.invalidate_caches()
    assert mixin._walk_cache is None
    assert mixin._cache_revision == -1


def test_fresh_cache_is_evicted_at_mutation_boundary():
    """Freshness and an unchanged revision cannot prove mutation safety."""
    watcher = LinuxAtspiEventWatcher(object(), 42, lambda _e: None)
    watcher.active = True

    mixin = AtspiMixin()
    mixin._semantic_event_watcher = watcher
    mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
    mixin._cache_revision = watcher.get_revision()

    mixin.invalidate_caches()
    assert mixin._walk_cache is None


def test_force_argument_cannot_weaken_fail_closed_invalidation():
    """Both compatibility call forms preserve the same safety invariant."""
    watcher = LinuxAtspiEventWatcher(object(), 42, lambda _e: None)
    watcher.active = True

    mixin = AtspiMixin()
    mixin._semantic_event_watcher = watcher
    mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
    mixin._cache_revision = watcher.get_revision()

    mixin.invalidate_caches(force=False)
    assert mixin._walk_cache is None

    mixin._walk_cache = (time.monotonic(), [("node", "button", "OK", "btn_ok")])
    mixin.invalidate_caches(force=True)
    assert mixin._walk_cache is None
