"""What the unverified-focus refusal is allowed to say.

``AtspiMixin.focus`` falls back to a coordinate click when both AT-SPI grab
legs fail; if the FOCUSED read-back then fails, the refusal that reaches the
agent is the whole story it gets. Earlier that text blamed the click
for not landing - an attribution the focus journal on the very same leg
repeatedly refutes (the click lands, the control gains focus, focus is then
lost ~1ms later, per the focus journal's own shape note).
The false cause propagated verbatim into agent reports, so it
states only what is known at refusal time.

These tests pin the wording and, equally, the two attributions that may
never come back. They do not touch the stop itself: the refusal is still an
untyped ``RuntimeError`` so the executor keeps classifying it ``unknown``,
and that is asserted here too.
"""
from __future__ import annotations

from typing import Any

import pytest

from src.backends.linux import _helpers
from src.backends.linux.atspi import AtspiMixin
from src.backends.linux.input import InputMixin
from src.script.executor import _classify_failure_outcome

APPROVED = (
    "Fallback focus could not be verified on the requested target. This "
    "failure does not establish its cause or invalidate the requested "
    "target. The requested action is stopped rather than proceeding "
    "without verified focus."
)


class _Host(AtspiMixin, InputMixin):
    """Minimal host: the focus route only needs a target and a click."""

    _window_id = "8388623"  # an X11 attachment, so the Wayland guard passes

    def __init__(self) -> None:
        self.clicks: list[tuple[int, int]] = []

    def _find_single(self, **sel: Any) -> Any:
        return object()

    def _authoritative_screen_bounds(self, acc: Any) -> dict[str, int]:
        return {"left": 100, "top": 200, "width": 20, "height": 10}

    def click_at(self, x: int, y: int, *args: Any, **kwargs: Any) -> str:
        self.clicks.append((x, y))
        return "xdotool"


@pytest.fixture
def journal(monkeypatch) -> list[dict[str, Any]]:
    """Silence the journal's I/O and capture what the leg recorded."""
    records: list[dict[str, Any]] = []
    monkeypatch.setattr(_helpers, "_component_grab_focus", lambda acc: False)
    monkeypatch.setattr(_helpers, "_component_is_focused", lambda acc: False)
    monkeypatch.setattr(_helpers, "_focus_journal_wm_active", lambda: "0x600005")
    monkeypatch.setattr(_helpers, "_focus_journal_arm_events", lambda: None)
    monkeypatch.setattr(_helpers, "_focus_journal_drain", lambda: [])
    monkeypatch.setattr(_helpers, "_focus_journal_ms", lambda: 2416.28)
    monkeypatch.setattr(_helpers, "_focus_journal_poll", lambda acc, since: ([], None))
    monkeypatch.setattr(_helpers, "_focus_journal_write", records.append)
    return records


def test_unverified_focus_refuses_with_the_approved_clause(journal):
    host = _Host()
    with pytest.raises(RuntimeError) as error:
        host.focus(name="Main Menu", role="toggle button")
    assert str(error.value) == APPROVED
    # The click really was dispatched: the refusal above declines to explain
    # what became of it, which is the entire point of the clause.
    assert host.clicks == [(110, 205)]
    assert [record["leg"] for record in journal] == ["fallback_click"]


def test_the_refusal_never_blames_the_click_or_names_typing(journal):
    host = _Host()
    with pytest.raises(RuntimeError) as error:
        host.focus(name="Main Menu", role="toggle button")
    message = str(error.value).lower()
    for withdrawn in ("did not land", "read-back", "typing is refused", "type"):
        assert withdrawn not in message
    # No cause is offered, and the requested target is not disowned.
    for cause in ("because", "popup", "popover", "wrong target", "misidentified"):
        assert cause not in message


def test_the_stop_is_unchanged_by_the_new_wording(journal):
    """Still untyped, so the executor still answers ``unknown``."""
    host = _Host()
    with pytest.raises(RuntimeError) as error:
        host.focus(name="Main Menu", role="toggle button")
    assert type(error.value) is RuntimeError
    assert _classify_failure_outcome(
        error.value, None, action_type="focus", handler_started=True,
    ) == "unknown"
