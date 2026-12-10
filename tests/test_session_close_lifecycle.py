"""The public session's shutdown, stopped part-way.

Live, a ``DesktopSession.close()`` was interrupted after ``closed`` had been
set and before the platform had finished releasing its services. Two things
followed. Calling ``close()`` again returned at once - "already closed" -
with the rest of the teardown never run; and ``process`` did not look at
``closed`` at all, so the next command ran against whatever the teardown
had left, reached an X display that no longer existed and ended the process.

The session here is the real one over a backend with no I/O; what is
interrupted is each of its own teardown steps in turn. The native half -
what a closed display answers - is ``tests/x11_evidence/
test_closed_display_lifecycle.py``.
"""

from __future__ import annotations

import json

import pytest

from src.session import DesktopSession


class _Backend:
    """Satisfies ``DesktopSession`` without I/O and records every attribute
    the session asks it for."""

    def __init__(self) -> None:
        object.__setattr__(self, "asked", [])

    def __getattr__(self, name: str):
        self.asked.append(name)
        raise AttributeError(name)


@pytest.fixture
def session(tmp_path):
    session = DesktopSession(_Backend(), tmp_path / "session", settle=0, annotate=False)
    yield session
    session.close()


def _records(session: DesktopSession) -> list:
    return [json.loads(line) for line in session._runjournal._path.read_text().splitlines()]


def _finished(session: DesktopSession) -> int:
    return sum(1 for record in _records(session) if record.get("type") == "run_finished")


#: Each teardown step after ``closed`` is set, as (owner attribute or None
#: for the session itself, method).
_STEPS = [
    (None, "_dispose_helper_domains"),
    (None, "_retire_event_stream"),
    ("_platform", "close"),
    ("event_journal", "close"),
    ("_runjournal", "finish"),
    ("logger", "close"),
]


def _stop_once(monkeypatch, session: DesktopSession, owner, method: str, interruption: BaseException) -> list:
    """Make one teardown step raise ``interruption`` the first time it is
    reached, before it does anything; return the list its calls land in."""
    target = session if owner is None else getattr(session, owner)
    original = getattr(target, method)
    calls: list = []

    def stopped(*args, **kwargs):
        calls.append(method)
        if len(calls) == 1:
            raise interruption
        return original(*args, **kwargs)

    monkeypatch.setattr(target, method, stopped)
    return calls


@pytest.mark.parametrize("interruption", [KeyboardInterrupt, SystemExit, RuntimeError])
@pytest.mark.parametrize("owner, method", _STEPS)
def test_a_close_stopped_at_any_step_is_finished_by_the_next_close(
        session, monkeypatch, owner, method, interruption):
    stop = interruption("stopped")
    calls = _stop_once(monkeypatch, session, owner, method, stop)

    with pytest.raises(interruption) as raised:
        session.close()
    assert raised.value is stop  # reported as it happened, not swallowed or replaced
    assert session.closed and session.close_state == "closing"
    # The journal says it is complete only once its own step has run.
    assert _finished(session) == (1 if (owner, method) == _STEPS[-1] else 0)

    session.close()
    assert session.close_state == "closed"
    assert calls == [method, method]  # the stopped step ran again, to completion
    assert _finished(session) == 1

    session.close()  # and a finished close stays finished
    assert calls == [method, method] and _finished(session) == 1


def test_a_close_stopped_inside_the_journal_step_does_not_record_the_run_finished_twice(session, monkeypatch):
    """The steps above are stopped before they do anything. The journal's
    work is a record: stopped once that is written, the repeated close
    finishes the step without writing it again."""
    journal = session._runjournal
    write = journal._write
    stop = KeyboardInterrupt("stopped")
    stops = []

    def written_then_stopped(record_type, fields):
        write(record_type, fields)
        if record_type == "run_finished" and not stops:
            stops.append(record_type)
            raise stop

    monkeypatch.setattr(journal, "_write", written_then_stopped)
    with pytest.raises(KeyboardInterrupt) as raised:
        session.close()
    assert raised.value is stop
    assert session.close_state == "closing" and _finished(session) == 1

    session.close()
    assert session.close_state == "closed" and _finished(session) == 1


def test_a_close_stopped_after_the_journal_closed_its_file_is_finished_by_the_next_close(session, monkeypatch):
    """Stopped between the journal closing its file and saying so, the
    journal step raised ``ValueError`` on every later close: the session
    stayed ``closing`` for good."""
    file = session._runjournal._file
    close = file.close
    stops = []

    def closed_then_stopped():
        close()
        if not stops:
            stops.append("close")
            raise KeyboardInterrupt("stopped")

    monkeypatch.setattr(file, "close", closed_then_stopped)
    with pytest.raises(KeyboardInterrupt):
        session.close()
    assert session.close_state == "closing"

    session.close()
    assert session.close_state == "closed" and _finished(session) == 1
    assert session.process({"command": "status"})["refusal"]["close_state"] == "closed"



def test_an_uninterrupted_close_is_terminal_and_repeatable(session):
    assert session.close_state == "open"
    session.close()
    assert session.closed and session.close_state == "closed"
    session.close()
    assert _finished(session) == 1


_COMMANDS = [
    {"command": "observe"},
    {"command": "status"},
    {"command": "windows", "desktop": True},
    {"command": "attach", "mode": "best_effort", "window_id": "0x200001"},
    {"command": "act", "mode": "best_effort", "action": {"type": "click", "coords": {"x": 5, "y": 5}}},
    {"command": "act", "mode": "exact", "action": {"type": "click", "coords": {"x": 5, "y": 5}}},
    {"command": "type", "mode": "best_effort", "text": "x"},
    {"command": "no_such_command"},
]


@pytest.mark.parametrize("stopped", [False, True])
@pytest.mark.parametrize("request_", _COMMANDS, ids=lambda r: f"{r['command']}-{r.get('mode', 'read')}")
def test_a_closed_session_refuses_every_command_before_it_reads_or_records_anything(
        session, monkeypatch, request_, stopped):
    """Also - ``stopped`` - when the teardown did not finish: the resources
    are then in whatever state it reached, and none is used."""
    if stopped:
        _stop_once(monkeypatch, session, "_platform", "close", KeyboardInterrupt("stopped"))
        with pytest.raises(KeyboardInterrupt):
            session.close()
    else:
        session.close()
    journal = session._runjournal._path.read_bytes()
    del session.backend.asked[:]

    response = session.process(dict(request_))

    assert response["status"] == "refused" and response["outcome"] == "not_applied"
    assert response["error"] == "session_closed"
    refusal = response["refusal"]
    assert refusal["code"] == "session_closed" and refusal["retryable"] is False
    assert refusal["close_state"] == ("closing" if stopped else "closed")
    assert ("stopped before it finished" in refusal["message"]) is stopped
    assert session.backend.asked == []  # the backend was not asked for anything
    assert session._runjournal._path.read_bytes() == journal  # and nothing was recorded


def test_asking_a_closed_session_to_close_is_not_an_error(session):
    session.close()
    del session.backend.asked[:]
    response = session.process({"command": "close"})
    assert response == {"closing": True, "status": {"closed": True, "close_state": "closed"}}
    assert session.backend.asked == []


def test_an_open_session_still_answers(session):
    """The gate is the closed state, nothing wider."""
    response = session.process({"command": "status"})
    assert response.get("status") != "refused" and response["protocol"] == session.PROTOCOL_VERSION
