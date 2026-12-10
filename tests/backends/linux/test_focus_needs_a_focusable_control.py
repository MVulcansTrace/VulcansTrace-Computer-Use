"""A focus on a control whose provider says it cannot take focus.

A DeepSeek work-order run sent ``focus`` to the fixture's confirmation text
(GTK 4), whose state set lists no FOCUSABLE: GrabFocus raised an AT-SPI error
after it was sent, which reads as possibly applied, and the round's stop gate
refused every later call. A declined grab would have fallen through to a
click on the text. Nothing is sent to such a control.
"""
from __future__ import annotations

from typing import Any

import pytest

from src.backends.linux import _helpers
from src.backends.linux.atspi import AtspiMixin
from src.backends.linux.input import InputMixin
from src.platform.contracts import InputError

_CONFIRMATION = ("enabled", "sensitive", "showing", "visible")


class _Text:
    def __init__(self, states: tuple[str, ...]) -> None:
        self.states = list(states)

    def get_name(self) -> str:
        return "Approval 278a099a: MAINT-042"

    def get_role_name(self) -> str:
        return "label"  # GTK 4's raw role; the scene reads it as `text`


class _Host(AtspiMixin, InputMixin):
    """The real focus() over one control; a click is recorded, never sent."""

    _window_id = "8388623"  # an X11 attachment, so the Wayland guard passes

    def __init__(self, control: Any) -> None:
        self.control = control
        self.clicks: list[tuple[int, int]] = []

    def _find_single(self, **sel: Any) -> Any:
        return self.control

    def _authoritative_screen_bounds(self, acc: Any) -> dict[str, int]:
        return {"left": 100, "top": 200, "width": 20, "height": 10}

    def click_at(self, x: int, y: int, *args: Any, **kwargs: Any) -> str:
        self.clicks.append((x, y))
        return "xdotool"


@pytest.fixture
def grabs(monkeypatch) -> list[str]:
    sent: list[str] = []
    monkeypatch.setattr("src.discover.linux._get_states", lambda acc: list(acc.states))
    monkeypatch.setattr(_helpers, "_component_grab_focus", lambda acc: sent.append("grab") or True)
    monkeypatch.setattr(_helpers, "_component_is_focused", lambda acc: True)
    return sent


def test_a_control_that_lists_no_focusable_is_refused_before_anything_is_sent(grabs):
    host = _Host(_Text(_CONFIRMATION))
    with pytest.raises(InputError) as refused:
        host.focus(name="Approval", role="text")
    assert refused.value.outcome == "not_applied"
    assert str(refused.value).startswith(
        "'Approval 278a099a: MAINT-042' (text) cannot take keyboard focus")
    assert grabs == [] and host.clicks == []


def test_a_focus_that_only_prepares_a_direct_write_sends_nothing_and_lets_it_run(grabs):
    host = _Host(_Text(_CONFIRMATION))
    assert host.focus(name="Approval", role="text", semantic_only=True) == "atspi_focus_unavailable"
    assert grabs == [] and host.clicks == []


@pytest.mark.parametrize(
    "states", [("focusable", "showing"), ("focused", "showing"), ()],
    ids=["focusable", "already-focused", "state-set-unreadable"],
)
def test_a_control_that_takes_focus_or_publishes_no_states_is_still_grabbed(grabs, states):
    host = _Host(_Text(states))
    assert host.focus(name="Approval", role="text") == "atspi_focus"
    assert grabs == ["grab"] and host.clicks == []
