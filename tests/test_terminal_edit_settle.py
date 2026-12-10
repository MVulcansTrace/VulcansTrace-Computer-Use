"""Time from the real direct edit to the next observation or submission, with a virtual clock."""
import time
from typing import Any, Callable
from unittest.mock import patch

import pytest

from src import events, session_act
from tests.test_direct_text_route import QUERY, _DirectBackend
from tests.test_session import _FakeEventWatcher, _session


class Clock:
    def __init__(self) -> None:
        self.now = 10.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        assert seconds >= 0
        self.now += seconds

    def __getattr__(self, attr: str) -> Any:
        return getattr(time, attr)


class EditStream(_DirectBackend):
    def __init__(self, clock: Clock, case: str):
        super().__init__()
        self.clock = clock
        self.case = case
        self.text_value = "before: OLD."
        self.steps: list[tuple[str, str, float]] = []
        self.emit: Callable | None = None
        self.watcher: Any = None

    def start_event_stream(self, callback):
        clock = self.clock

        class Watcher(_FakeEventWatcher):
            alive = True

            def arm_transition_signal(self):
                return True

            def wait_transition_signal(self, timeout):
                clock.sleep(timeout)
                return False

        self.emit = callback
        self.watcher = Watcher(1)
        return self.watcher

    def set_text(self, text: str = "", direct: bool = False, **selector: Any):
        answer = super().set_text(text, direct=direct, **selector)
        self.steps.append(("write", text, self.clock.now))
        # The public selector is screen-relative. The private timing key is
        # read on the native peer in WINDOW space on both sides of the write.
        key = [":1.4", "/app/editor", -5, 41, 320, 24]
        event_key = [key[0], "/app/other", *key[2:]] if self.case == "other field" else key
        answer["_edit_window_target"] = None if self.case == "missing readback geometry" else key
        assert self.emit is not None
        self.emit({"source": "atspi", "type": "object:text-changed:insert",
                   "target": {"role": selector["role"], "bbox": {"left": -5, "top": 41, "width": 320, "height": 24}},
                   "_edit_window_target": event_key})
        if self.case == "mismatch":
            answer["control_state"] = {"text": "did not match"}
        if self.case == "retired watcher":
            self.watcher.alive = False
        return answer

    def snapshot_tree(self):
        self.steps.append(("snapshot", self.text_value, self.clock.now))
        tree = super().snapshot_tree()
        for control in tree["controls"]:
            if control.get("role") == "edit":
                control["text"] = self.text_value
        return tree

    def click(self, **selector):
        self.steps.append(("click", self.text_value, self.clock.now))
        return super().click(**selector)


@pytest.mark.parametrize("case,options,expected_delay", [
    ("verified splice", {}, 0.15),
    ("verified whole value", {"replace": True}, 0.15),
    ("other field", {}, 1.0),
    ("missing readback geometry", {}, 1.0),
    ("retired watcher", {}, 1.0),
    ("mismatch", {}, 1.0),
    ("verification off", {"verify": "off"}, 1.0),
    ("no observation", {"observe": False}, 1.0),
    ("explicit settle", {"settle": 0.7}, 0.7),
    ("button submit", {"submit": {"button": {"name": "agent tools"}}}, 1.0),
], ids=lambda x: x if isinstance(x, str) else None)
def test_terminal_edit_delay_and_readback(monkeypatch, tmp_path, case: str, options: dict[str, Any], expected_delay: float):
    clock = Clock()
    backend = EditStream(clock, case)
    session = _session(tmp_path, backend)
    session.settle = 1.0
    monkeypatch.setattr(events, "time", clock)
    monkeypatch.setattr(session_act, "time", clock)
    monkeypatch.setattr(session.event_journal._condition, "wait", lambda timeout: clock.sleep(timeout))
    monkeypatch.delenv("VTCU_EVENT_WAKER", raising=False)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            backend.steps.clear()
            args: dict[str, Any] = {"replace": {"match": "OLD"}, "observe": True, **options}
            result = session.type(query=QUERY, text="NEW", **args)
        writes = [index for index, (kind, _, _) in enumerate(backend.steps) if kind == "write"]
        index, = writes  # a timeout or a bad readback must not replay the write
        _, value, written = backend.steps[index]
        assert value == ("NEW" if options.get("replace") is True else "before: NEW.")
        later = backend.steps[index + 1:]
        # Failure diagnostics can read the tree immediately, before settle.
        # Measure return of the uncertain receipt, not that diagnostic read.
        next_time = later[0][2] if later and case != "mismatch" else clock.now
        assert next_time - written == pytest.approx(expected_delay)
        if case == "mismatch":
            assert result["status"] != "ok" and result["enter"]["outcome"] == "unknown"
        else:
            assert result["status"] == "ok", result
            if case == "verification off":
                assert result["enter"]["verified"] is False
            else:
                assert result["enter"]["readback"] == value and result["enter"]["verified"] is True
            if not args.get("submit") and args["observe"]:
                assert ("snapshot", value) in [(kind, text) for kind, text, _ in later]
                assert result["observation"]["status"] == "ok"
            if args.get("submit"):
                assert sum(kind == "click" for kind, _, _ in later) == 1
    finally:
        session.close()
