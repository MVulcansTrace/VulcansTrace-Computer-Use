"""The worker's registry read under applications that stop answering.

Live on the WSLg host bus, two probe-owned registered applications that never
answer made the supervised ``list_apps`` spend one provider timeout per field
per application, overrun its caller's 5 s deadline, get replaced and time out
again (10.2 s, generation 2).
These tests drive the real ``_op_list_apps`` over a modelled registry whose
calls advance a fake clock, and pin what a consumer can rely on: every
registered application stays listed with its pid, a silent one costs one
timeout and is marked ``unresponsive``, a read that ran out of budget marks
the rest ``unread``, and the application being matched is always read.
"""

from __future__ import annotations

import sys
from types import ModuleType
from typing import Any, List, Optional
from unittest.mock import MagicMock, patch

import pytest


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


class _States:
    def __init__(self, states: List[str]) -> None:
        self._states = set(states)

    def contains(self, state: str) -> bool:
        return state in self._states


class _StateType:
    VISIBLE = "visible"
    SHOWING = "showing"
    MODAL = "modal"
    ACTIVE = "active"
    FOCUSED = "focused"
    DEFUNCT = "defunct"


class _CoordType:
    WINDOW = "window"
    SCREEN = "screen"


class _Rect:
    def __init__(self, width: int, height: int) -> None:
        self.width, self.height = width, height


class _Node:
    """One accessible. ``cost`` seconds pass on every provider call it
    answers; ``silent`` makes child-count answer the error value after a
    full timeout, as libatspi does for an application that never replies."""

    def __init__(self, clock: _Clock, name: str = "", pid: Optional[int] = None,
                 children: Optional[List["_Node"]] = None, *, cost: float = 0.001,
                 silent: bool = False, raises: bool = False,
                 extents: Optional[dict] = None) -> None:
        self.clock, self.name, self.pid = clock, name, pid
        self.children = children or []
        self.cost, self.silent, self.raises = cost, silent, raises
        self.extents = extents or {}
        self.calls = 0

    def _call(self) -> None:
        self.calls += 1
        self.clock.now += 1.0 if self.silent else self.cost

    def get_process_id(self) -> Optional[int]:
        return self.pid  # answered by the bus daemon: no application call

    def get_child_count(self) -> int:
        self._call()
        return -1 if self.silent else len(self.children)

    def get_child_at_index(self, index: int) -> Any:
        self._call()
        return self.children[index] if 0 <= index < len(self.children) else None

    def get_name(self) -> str:
        self._call()
        if self.raises:
            raise RuntimeError("org.freedesktop.DBus.Error.NoReply")
        return self.name

    def get_toolkit_name(self) -> str:
        self._call()
        return "gtk"

    def get_toolkit_version(self) -> str:
        self._call()
        return "3.24"

    def get_state_set(self) -> _States:
        self._call()
        return _States([_StateType.VISIBLE, _StateType.SHOWING])

    def get_role_name(self) -> str:
        self._call()
        return "frame"

    def get_component_iface(self) -> Any:
        node = self

        class _Component:
            @staticmethod
            def get_extents(coord: str) -> _Rect:
                node._call()
                width, height = node.extents.get(coord, (0, 0))
                return _Rect(width, height)

        return _Component()


def _app(clock: _Clock, pid: int, **kwargs: Any) -> _Node:
    frame = _Node(clock, name=f"Frame {pid}", extents={"window": (940, 900), "screen": (600, 420)})
    return _Node(clock, name=f"app-{pid}", pid=pid, children=[frame], **kwargs)


@pytest.fixture
def registry(monkeypatch):
    clock = _Clock()
    fake_gi = ModuleType("gi")
    fake_gi.require_version = MagicMock()
    fake_repository = ModuleType("gi.repository")
    fake_atspi = ModuleType("gi.repository.Atspi")
    fake_atspi.StateType = _StateType
    fake_atspi.CoordType = _CoordType
    fake_repository.Atspi = fake_atspi
    apps: List[_Node] = []
    fake_atspi.get_desktop = lambda _index: _Node(clock, children=apps)
    monkeypatch.setenv("VT_ATSPI_CALL_TIMEOUT_MS", "1000")
    with patch.dict(sys.modules, {"gi": fake_gi, "gi.repository": fake_repository,
                                  "gi.repository.Atspi": fake_atspi}):
        from src.platform import a11y_worker

        monkeypatch.setattr(a11y_worker.time, "monotonic", clock.monotonic)
        monkeypatch.setattr("src.backends.linux._helpers._accessible_address",
                            lambda child: {"path": child.name})
        yield clock, apps, a11y_worker._op_list_apps


def test_a_silent_application_costs_one_timeout_and_stays_listed(registry):
    clock, apps, list_apps = registry
    healthy, silent, other = _app(clock, 11), _app(clock, 22, silent=True), _app(clock, 33)
    apps.extend([healthy, silent, other])
    start = clock.now
    rows = list_apps({})["apps"]
    assert [row["pid"] for row in rows] == [11, 22, 33]
    assert [row["read"] for row in rows] == ["complete", "unresponsive", "complete"]
    assert silent.calls == 1  # no name, toolkit or child read after its silence
    assert rows[1]["top_levels"] == [] and rows[1]["child_count"] == -1
    assert rows[0]["top_levels"][0]["title"] == "Frame 11"
    assert clock.now - start < 1.5


def test_two_silent_applications_stay_inside_the_caller_deadline(registry):
    """The live reproduction had two silent applications."""
    clock, apps, list_apps = registry
    apps.extend([_app(clock, 22, silent=True), _app(clock, 44, silent=True), _app(clock, 11)])
    start = clock.now
    rows = list_apps({})["apps"]
    assert [row["read"] for row in rows] == ["unresponsive", "unresponsive", "complete"]
    assert clock.now - start < 5.0


def test_a_slow_answer_counts_as_silence(registry):
    clock, apps, list_apps = registry
    slow = _app(clock, 22, cost=0.9)
    apps.extend([slow])
    rows = list_apps({})["apps"]
    assert rows[0]["read"] == "unresponsive"
    assert slow.calls == 1


def test_an_application_whose_read_fails_is_listed_not_dropped(registry):
    clock, apps, list_apps = registry
    apps.extend([_app(clock, 22, raises=True), _app(clock, 11)])
    rows = list_apps({})["apps"]
    assert [(row["pid"], row["read"]) for row in rows] == [(22, "failed"), (11, "complete")]


def test_budget_leaves_the_rest_unread_but_always_reads_the_matched_application(registry):
    """Silent applications 1-3 each take a full timeout; once 3 s are spent
    the next ones are listed by pid as ``unread`` - except the application
    whose frames are being matched, which is always read - and the read
    ends inside its caller's deadline."""
    clock, apps, list_apps = registry
    apps.extend([_app(clock, n, silent=True) for n in (1, 2, 3, 4, 5)]
                + [_app(clock, 99), _app(clock, 6)])
    start = clock.now
    rows = list_apps({"extents_pid": 99})["apps"]
    reads = {row["pid"]: row["read"] for row in rows}
    assert reads == {1: "unresponsive", 2: "unresponsive", 3: "unresponsive",
                     4: "unread", 5: "unread", 99: "complete", 6: "unread"}
    assert clock.now - start < 5.0
    target = next(row for row in rows if row["pid"] == 99)
    assert target["top_levels"][0]["extents"] == {"window": [940, 900], "screen": [600, 420]}


def test_frame_extents_are_read_only_for_the_matched_application(registry):
    clock, apps, list_apps = registry
    apps.extend([_app(clock, 11), _app(clock, 99)])
    rows = {row["pid"]: row for row in list_apps({"extents_pid": 99})["apps"]}
    assert "extents" not in rows[11]["top_levels"][0]
    assert rows[99]["top_levels"][0]["extents"] == {"window": [940, 900], "screen": [600, 420]}


# ---------------------------------------------------------------------------
# The registry changes while it is read
#
# Live, with three real GTK applications registered first, middle, last:
# `first` exited while the read was inside it, the registry moved `middle`
# and `last` down one position, the read went on to position 1 - now
# `last` - and returned [first, last] as a complete inventory. `middle`,
# still registered, read as "not registered", and an action on its window
# was refused ``accessibility_application_unlisted``.
# ---------------------------------------------------------------------------


class _Churning(_Node):
    """An application whose first answer coincides with a registry change."""

    def __init__(self, *args: Any, change: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._change = change

    def get_child_count(self) -> int:
        change, self._change = self._change, None
        if change is not None:
            change()
        return super().get_child_count()


def _churning(clock: _Clock, pid: int, change: Any, **kwargs: Any) -> _Node:
    frame = _Node(clock, name=f"Frame {pid}", extents={"window": (940, 900), "screen": (600, 420)})
    return _Churning(clock, name=f"app-{pid}", pid=pid, children=[frame], change=change, **kwargs)


def test_an_application_leaving_mid_read_does_not_hide_a_later_one(registry):
    clock, apps, list_apps = registry
    apps.extend([_churning(clock, 1, lambda: apps.pop(0)), _app(clock, 2), _app(clock, 3)])
    rows = list_apps({})["apps"]
    assert [(row["pid"], row["read"]) for row in rows] == [(2, "complete"), (3, "complete")]


def test_a_silent_application_leaving_mid_read_keeps_the_rest_listed(registry):
    """The live shape: the application that left was not answering."""
    clock, apps, list_apps = registry
    apps.extend([_churning(clock, 1, lambda: apps.pop(0), silent=True),
                 _app(clock, 2, silent=True), _app(clock, 3)])
    start = clock.now
    rows = list_apps({})["apps"]
    assert [(row["pid"], row["read"]) for row in rows] == [(2, "unresponsive"), (3, "complete")]
    assert clock.now - start < 5.0


def test_an_application_registering_mid_read_is_listed(registry):
    clock, apps, list_apps = registry
    apps.extend([_churning(clock, 1, lambda: apps.insert(0, _app(clock, 9))), _app(clock, 2)])
    rows = list_apps({})["apps"]
    assert [(row["pid"], row["read"]) for row in rows] == [
        (9, "complete"), (1, "complete"), (2, "complete")]


def test_a_registration_after_the_budget_is_listed_unread_not_dropped(registry):
    clock, apps, list_apps = registry
    apps.extend([_app(clock, n, silent=True) for n in (1, 2)]
                + [_churning(clock, 3, lambda: apps.append(_app(clock, 9)), silent=True)])
    reads = {row["pid"]: row["read"] for row in list_apps({})["apps"]}
    assert reads == {1: "unresponsive", 2: "unresponsive", 3: "unresponsive", 9: "unread"}


def test_a_registry_that_never_holds_still_is_a_failed_read_not_a_partial_list(registry):
    clock, apps, list_apps = registry
    serial = iter(range(100, 200))

    def another() -> None:
        pid = next(serial)
        apps.append(_churning(clock, pid, another))

    apps.append(_churning(clock, 1, another))
    with pytest.raises(RuntimeError, match="registry changed"):
        list_apps({})


def test_a_same_pid_registration_is_numbered_in_the_registry_as_returned(registry):
    """``atspi_root`` is the ordinal among one pid's registrations; after an
    earlier registration of that pid leaves, the survivor is the first."""
    clock, apps, list_apps = registry
    apps.extend([_churning(clock, 7, lambda: apps.pop(0)), _app(clock, 7), _app(clock, 8)])
    rows = list_apps({})["apps"]
    assert [row["pid"] for row in rows] == [7, 8]
    assert rows[0]["top_levels"][0]["atspi_root"] == 0
    apps[:] = [_app(clock, 7), _app(clock, 7)]
    rows = list_apps({})["apps"]
    assert [row["top_levels"][0]["atspi_root"] for row in rows] == [0, 1]
