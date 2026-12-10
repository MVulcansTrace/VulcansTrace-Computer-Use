"""Isolation shared by the worker-lifetime tests.

These tests account for this process's descriptor table: they snapshot it,
run an operation, and require every difference to be one a custody entry
recorded. The table is process-wide, so a descriptor held only by an earlier
test's garbage is in the snapshot and leaves it whenever the collector next
runs - inside the operation's window, where the interruption harness itself
collects (``_Interruption.__enter__``). The accounting then charges custody
with a close that no product code made.

Three python-xlib connections leaked by an
``x11_evidence`` fixture were collected after a sweep's snapshot, and fd 12,
a socket to that fixture's X server, was reported "closed or replaced" with
no custody entry. Collecting before each test starts puts every snapshot
after the collection instead of before it. Nothing is collected between a
test's own snapshot and its checks, so a descriptor the product leaks is
still open, and still reported, when the test looks.
"""

from __future__ import annotations

import gc

import pytest


@pytest.fixture(autouse=True)
def _earlier_tests_garbage_is_collected_before_the_first_snapshot():
    gc.collect()
    yield
