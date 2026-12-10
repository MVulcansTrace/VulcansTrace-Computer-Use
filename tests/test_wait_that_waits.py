"""``wait_delta`` waits on an application that sends no events.

An Avalonia application sends no accessibility events here, and a
``wait_delta`` on one answered at once: ``unavailable``, one observation
counted in controls, and a ``next`` naming ``observe``. Thirty recorded runs
on VulcansTrace Linux Edition called it 29 times, 25 of them as the next call
after the one that ran their log, and learned nothing of the three findings
that call had already put in the window.

Without events it now reads the window: until it has changed since the last
action and is still, or until its time is up. It says which happened, and
what appeared.
"""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import patch

from src.mcp_agent_results import _project_agent_result
from tests.test_session import PollOnlyBackend, _session

_ROWS = [
    "High; 2026-01-19 10:15; 192.168.1.100; Potential privilege escalation indicator",
    "Medium; 2026-01-19 10:00; 192.168.1.100; Port scan detected from 192.168.1.100",
    "Medium; 2026-01-19 10:15; 192.168.1.100; Admin port sweep from 192.168.1.100",
]
_SHOWN = ["enabled", "visible", "showing"]


def _box(top: int, height: int = 10) -> dict[str, int]:
    return {"left": 10, "top": top, "width": 280, "height": height}


class _Analysing(PollOnlyBackend):
    """A window with a Run button and a grid, on a lane with no events.

    A click on Run starts the analysis; its three findings are in the window
    ``reads_until_done`` reads of the tree later. ``ticking`` adds a text that
    reads differently every time, as a clock does."""

    def __init__(self, *, reads_until_done: int = 0, ticking: bool = False) -> None:
        super().__init__()
        self.reads_until_done = reads_until_done
        self.ticking = ticking
        self.done_at: int | None = None

    def click(self, **selector):
        self.click_calls.append(selector)
        if selector.get("name") == "Run Agent input":
            self.done_at = self.snapshots + self.reads_until_done
        return "atspi_action"

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        done = self.done_at is not None and self.snapshots > self.done_at
        rows = [
            {"name": line, "role": "table cell", "bbox": _box(112 + 12 * index), "states": _SHOWN}
            for index, line in enumerate(_ROWS)
        ] if done else []
        tree["controls"] += [
            {"name": "Run Agent input", "role": "button", "actions": ["click"],
             "bbox": _box(60), "states": _SHOWN},
            {"name": "Agent result findings", "role": "data grid", "bbox": _box(100, 60),
             "states": _SHOWN,
             "children": [{"name": "DataGridRowsPresenter", "role": "panel",
                           "bbox": _box(112, 40), "states": _SHOWN, "children": rows}]},
        ]
        if done:
            tree["controls"].append({"name": "Done. 3 findings, 1 High/Critical.", "role": "text",
                                     "bbox": _box(180), "states": _SHOWN})
        if self.ticking:
            tree["controls"].append({"name": f"Elapsed {self.snapshots}", "role": "text",
                                     "bbox": _box(200), "states": _SHOWN})
        return tree


def _started(tmp_path, backend: _Analysing):
    session = _session(tmp_path, backend)
    session.observe(label="initial")
    return session


def _run(session) -> dict[str, Any]:
    return session.process({
        "command": "act", "mode": "best_effort",
        "action": {"type": "click", "query": {"name": "Run Agent input", "role": "button"}},
    })


def _appeared(waited: dict[str, Any]) -> list[tuple[str, str]]:
    return [(row["role"], row["name"]) for row in waited["appeared"]["shown"]]


def test_a_wait_after_an_action_that_changed_the_window_says_what_appeared(tmp_path) -> None:
    """The analysis is over before the call that ran it returns, as it was in
    all thirty recorded runs: the wait has nothing left to wait for, and
    what the caller lacks is what the action put in the window."""
    backend = _Analysing()
    with patch("src.vision.ocr.list_text", return_value=[]):
        session = _started(tmp_path, backend)
        assert _run(session)["outcome"] == "applied"
        time.sleep(0.6)  # the caller's next call comes later than the action's reply
        reads = backend.snapshots
        started = time.monotonic()
        waited = session.wait_delta(timeout=30.0)

    assert time.monotonic() - started < 5.0
    assert waited["status"] == "ok" and waited["satisfied"] is True
    assert waited["polled"] == {"reads": 1, "changed": True, "settled": True, "since": "last_action"}
    assert backend.snapshots == reads + 1
    # The findings lead, then the other things with a name; nothing that
    # only lays the window out.
    shown = _appeared(waited)
    assert shown[:3] == [("table cell", line) for line in _ROWS]
    assert ("text", "Done. 3 findings, 1 High/Critical.") in shown
    assert not [role for role, _ in shown if role == "panel"]
    assert waited["appeared"]["total"] == 4
    assert "next" not in waited
    assert waited["event_stream"]["mode"] == "unavailable"
    session.close()


def test_a_wait_reads_the_window_until_it_changes(tmp_path) -> None:
    backend = _Analysing(reads_until_done=3)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session = _started(tmp_path, backend)
        _run(session)
        reads = backend.snapshots
        waited = session.wait_delta(timeout=20.0, quiescence=0.05)

    assert waited["status"] == "ok" and waited["satisfied"] is True
    assert waited["polled"]["changed"] is True and waited["polled"]["settled"] is True
    assert waited["polled"]["reads"] == backend.snapshots - reads >= 3
    assert _appeared(waited)[:3] == [("table cell", line) for line in _ROWS]
    session.close()


def test_a_wait_on_a_window_that_does_not_change_ends_when_its_time_is_up(tmp_path) -> None:
    backend = _Analysing()
    with patch("src.vision.ocr.list_text", return_value=[]):
        session = _started(tmp_path, backend)
        reads = backend.snapshots
        started = time.monotonic()
        waited = session.wait_delta(timeout=0.6, quiescence=0.05)
        elapsed = time.monotonic() - started

    assert waited["status"] == "timeout" and waited["satisfied"] is False
    assert 0.6 <= elapsed < 5.0
    assert waited["polled"]["changed"] is False and waited["polled"]["since"] == "wait_start"
    assert waited["polled"]["reads"] == backend.snapshots - reads >= 2
    assert waited["appeared"] == {"total": 0, "shown": []}
    assert "next" not in waited
    session.close()


def test_a_second_wait_waits_for_something_new(tmp_path) -> None:
    backend = _Analysing()
    with patch("src.vision.ocr.list_text", return_value=[]):
        session = _started(tmp_path, backend)
        _run(session)
        first = session.wait_delta(timeout=30.0)
        second = session.wait_delta(timeout=0.4, quiescence=0.05)

    assert first["status"] == "ok" and first["appeared"]["total"] == 4
    assert second["status"] == "timeout"
    assert second["polled"]["changed"] is False and second["polled"]["since"] == "wait_start"
    session.close()


def test_a_window_that_never_stills_is_reported_when_the_time_is_up(tmp_path) -> None:
    backend = _Analysing(ticking=True)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session = _started(tmp_path, backend)
        _run(session)
        waited = session.wait_delta(timeout=0.5, quiescence=0.05)

    assert waited["status"] == "ok" and waited["satisfied"] is True
    assert waited["polled"]["changed"] is True and waited["polled"]["settled"] is False
    assert _appeared(waited)[:3] == [("table cell", line) for line in _ROWS]
    session.close()


def test_an_expectation_is_judged_from_before_the_last_action(tmp_path) -> None:
    backend = _Analysing()
    with patch("src.vision.ocr.list_text", return_value=[]):
        session = _started(tmp_path, backend)
        _run(session)
        met = session.wait_delta(timeout=30.0, expect={"text_added": "Done. 3 findings"})
        unmet = session.wait_delta(
            timeout=0.4, quiescence=0.05, expect={"text_added": "No findings"})

    assert met["status"] == "ok" and met["satisfied"] is True
    assert met["polled"]["reads"] == 1
    assert unmet["status"] == "timeout" and unmet["satisfied"] is False
    session.close()


def test_the_agent_is_told_which_happened_and_what_appeared(tmp_path) -> None:
    backend = _Analysing()
    with patch("src.vision.ocr.list_text", return_value=[]):
        session = _started(tmp_path, backend)
        _run(session)
        projected = _project_agent_result("wait_delta", session.wait_delta(timeout=30.0))

    assert projected["status"] == "ok"
    assert projected["polled"]["changed"] is True and projected["polled"]["settled"] is True
    assert [row["name"] for row in projected["appeared"]["shown"][:3]] == _ROWS
    assert "next" not in projected
    session.close()
