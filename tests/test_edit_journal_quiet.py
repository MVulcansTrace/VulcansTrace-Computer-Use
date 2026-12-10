"""Event and clock schedules for the edit wait: no threads or wall-clock tolerances."""
from collections import deque
import time
from types import SimpleNamespace
from typing import Any

import pytest

from src import events


BOUNDS = {"left": 40, "top": 60, "width": 320, "height": 24}
FIELD = [":1.7", "/gtk/document", -5, 41, 320, 24]
INSERT = {"type": "object:text-changed:insert", "source": "atspi",
          "target": {"role": "edit", "bbox": BOUNDS}, "_edit_window_target": FIELD}
NOISE = {"type": "object:state-changed:enabled", "source": "atspi"}


class Schedule:
    def __init__(self, monkeypatch):
        self.now = 0.0
        self.queue = deque()
        self.journal = events.SemanticEventJournal(capacity=32)
        self.journal.set_source("native", "LinuxBackend")
        self.start = self.journal.begin_action("this edit")
        monkeypatch.setattr(events, "time", SimpleNamespace(monotonic=lambda: self.now, time=time.time))
        monkeypatch.setattr(self.journal._condition, "wait", self.advance)

    def advance(self, timeout: float):
        # Deliver the next real journal change or a spurious notify, whichever
        # the scenario specified. Otherwise elapse the requested interval.
        assert timeout > 0
        wake = self.now + timeout
        if self.queue and self.queue[0][0] <= wake:
            self.now, callback = self.queue.popleft()
            if callback is not None:
                callback()
        else:
            assert wake > self.now
            self.now = wake

    def wait(self, **options: Any):
        return self.journal.wait_for_edit_quiet(self.start, **{
            "action_id": "this edit", "role": "edit", "window_target": FIELD,
            "deadline": 1.0, "quiescence": 0.15, **options,
        })


@pytest.fixture
def lane(monkeypatch):
    return Schedule(monkeypatch)


@pytest.mark.parametrize("kind", ["object:text-changed:insert", "object:text-changed:delete"])
def test_buffered_native_edit_starts_a_complete_quiet_period(lane, kind):
    lane.journal.ingest({**INSERT, "type": kind})
    lane.queue.extend([(0.04, None), (0.08, None)])
    assert lane.wait() and lane.now == pytest.approx(0.15)


def test_late_edit_and_unrelated_followups_each_delay_the_next_observation(lane):
    lane.queue.extend([(0.21, lambda: lane.journal.ingest(INSERT)),
                       (0.34, lambda: lane.journal.ingest(NOISE)),
                       (0.47, lambda: lane.journal.ingest(NOISE))])
    assert lane.wait() and lane.now == pytest.approx(0.62)


@pytest.mark.parametrize("different", [NOISE, {"type": "object:text-changed"}, {"source": "uia"},
    {"action_id": "previous edit"}, {"target": {"role": "label", "bbox": BOUNDS}},
    {"_edit_window_target": [":1.7", "/gtk/search", *FIELD[2:]]},  # identical rectangle, different field
    {"_edit_window_target": [":1.8", *FIELD[1:]]},  # same path on a different provider
    {"_edit_window_target": [*FIELD[:2], 41, *FIELD[3:]]},  # same field moved
    {"_edit_window_target": None}, {"_edit_window_target": [*FIELD[:-1], 0]},
    {"_edit_window_target": [*FIELD[:2], False, *FIELD[3:]]},
])
def test_noise_never_replaces_evidence_from_the_current_edit(lane, different):
    lane.journal.ingest(INSERT)
    lane.start = lane.journal.revision  # a perfect but pre-action match does not count
    lane.journal.ingest({**INSERT, **different})
    assert not lane.wait() and lane.now == 1.0


def test_missing_write_witness_cannot_wake_even_with_a_real_field_event(lane):
    lane.journal.ingest(INSERT)
    assert not lane.wait(window_target=None) and lane.now == 1.0


def test_late_evidence_cannot_extend_the_deadline_or_shorten_quiet(lane):
    lane.queue.append((0.95, lambda: lane.journal.ingest(INSERT)))
    assert not lane.wait() and lane.now == 1.0


@pytest.mark.parametrize("invalidate", [lambda j: j.end_action("this edit"), lambda j: j.begin_action("next edit"),
    lambda j: j.close(), lambda j: j.set_source("unavailable", "LinuxBackend"),
    lambda j: j.set_source("native", "LinuxBackend", "worker lost"),
    lambda j: j.ingest({**NOISE, "wake_only": True}), lambda j: j.ingest({**NOISE, "structural": True}),
    lambda j: j.ingest({"type": "window:activate", "source": "atspi"}),
])
def test_invalidated_stream_leaves_the_original_budget_for_fallback(lane, invalidate):
    lane.journal.ingest(INSERT)
    lane.queue.append((0.07, lambda: invalidate(lane.journal)))
    assert not lane.wait() and lane.now == 0.07


def test_overwritten_history_cannot_certify_quiet_even_after_resync(lane):
    for _ in range(33):
        lane.journal.ingest(NOISE)
    lane.journal.mark_snapshot()
    lane.journal.ingest(INSERT)
    assert not lane.wait() and lane.now == 0
