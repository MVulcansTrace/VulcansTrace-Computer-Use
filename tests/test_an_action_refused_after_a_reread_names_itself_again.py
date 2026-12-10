"""An action the worker refused after the window was read again names the
same action as its next call.

A ``type`` sent with ``observe: false`` leaves the scene unread. The next
action is admitted against that scene and reads the window again before it
is sent; where the change moved its control, as text in VulcansTrace's Agent
composer moves the Run button, the action presents the control where it is
now while its grant admitted it where it was, and the worker refuses it
(``authority_argument_mismatch``): 2 calls in 2 runs of the second round on
VulcansTrace Linux Edition, answered with no ``next``. The same action sent
again is admitted against the scene read by then, and applies. The reply now
names it; a refusal that no reading of the window explains names nothing.
"""

from __future__ import annotations

from unittest.mock import patch

from src.mcp_agent_results import _project_agent_result
from src.platform.authority import AUTHORITY_ARGUMENT_MISMATCH
from src.platform.contracts import AuthorityRefusedError
from src.session import DesktopSession
from tests.test_session import FakeBackend, _session

MOVED = (
    "the worker refused this input-capable request before running it: it presents "
    "bbox={'left': 1479, 'top': 1079, 'width': 71, 'height': 38}, which this request's "
    "grant did not admit for this target; address the target exactly the way it was "
    "admitted, or re-observe and admit the request again"
)


class _RefusedOnce(FakeBackend):
    """A window whose button the worker refuses once, as it refuses a control
    presented where its grant did not admit it."""

    def __init__(self) -> None:
        super().__init__()
        self.with_input = True
        self.refusals = 1

    def click(self, **selector):
        if self.refusals:
            self.refusals -= 1
            raise AuthorityRefusedError(AUTHORITY_ARGUMENT_MISMATCH, MOVED)
        return super().click(**selector)


def _button(session: DesktopSession) -> str:
    return next(
        node_id for node_id, node in (session.scene or {})["nodes"].items()
        if node.get("name") == "Agent Tools" and node.get("role") == "button"
    )


def test_a_click_refused_after_an_unread_type_names_the_same_click(tmp_path) -> None:
    backend = _RefusedOnce()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            typed = session.process({
                "command": "type", "mode": "best_effort",
                "query": {"name": "Ask the Security Agent", "role": "textbox"},
                "text": "Summarise the findings.", "real_focus": False, "observe": False,
            })
            assert typed["status"] == "ok"
            click = {"type": "click", "target": _button(session)}
            refused = session.process({"command": "act", "mode": "best_effort", "action": click})
            step = _project_agent_result("act", refused)["next"]
            again = session.process({"command": "act", "mode": "best_effort", **step["arguments"]})
    finally:
        session.close()

    assert (refused["status"], refused["outcome"]) == ("error", "not_applied")
    assert step["command"] == "act" and step["arguments"] == {"action": click}
    assert "read the window again" in step["reason"]
    assert again["outcome"] == "applied"
    assert [selector.get("automation_id") for selector in backend.click_calls] == ["AgentToolsToggleButton"]


def test_a_refusal_no_reading_of_the_window_explains_names_nothing(tmp_path) -> None:
    backend = _RefusedOnce()
    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            refused = session.process({
                "command": "act", "mode": "best_effort",
                "action": {"type": "click", "target": _button(session)},
            })
    finally:
        session.close()

    assert (refused["status"], refused["outcome"]) == ("error", "not_applied")
    assert "next" not in refused
    assert backend.click_calls == []
