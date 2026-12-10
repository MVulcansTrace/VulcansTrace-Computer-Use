"""``RunJournalWriter.finish`` stopped part-way and called again.

``DesktopSession.close()`` is resumable: a close that an
interruption stopped is finished by the next ``close()``, which runs the
journal's ``finish`` again. ``finish`` wrote its record, closed its file and
only then marked itself closed. A call stopped after the record was written
therefore wrote a second ``run_finished`` when it was repeated, and one
stopped after the file was closed raised ``ValueError`` on every repeat, so
the session's close could never finish.

The interruption is raised at every bytecode boundary a ``finish`` reaches
inside ``src/runjournal.py``, in turn (``sys.monitoring``); the two places
named above are also stopped by plain wrappers, which need no monitoring.
"""

from __future__ import annotations

import ctypes
import sys
import threading
import types
from pathlib import Path
from typing import List, Optional, Tuple

import pytest

import src.runjournal as runjournal
from src.runjournal import RunJournalWriter, read_runjournal, scan_runjournal

_TOOL = 4
_COMMANDS = 2


def _writer(path: Path) -> RunJournalWriter:
    writer = RunJournalWriter(path, protocol_version=11, provenance={})
    for command in ("status", "observe")[:_COMMANDS]:
        writer.record_request(command, {})
    return writer


def _terminal(path: Path, run_id: str) -> List[str]:
    return [record["type"] for record in read_runjournal(path)
            if record.get("run_id") == run_id and record["type"] in ("run_finished", "run_aborted")]


def _assert_finished_once(writer: RunJournalWriter, where: str = "") -> None:
    records = [record for record in read_runjournal(writer.path) if record.get("run_id") == writer.run_id]
    finished = [record for record in records if record["type"] == "run_finished"]
    assert len(finished) == 1, f"{len(finished)} run_finished records {where}"
    assert finished[0]["command_count"] == _COMMANDS
    assert records[-1] is finished[0], f"a record follows run_finished {where}"
    assert scan_runjournal(writer.path) == [], where
    assert writer._closed and writer._file.closed, f"the writer was left open {where}"


def _stopped_after_the_record(writer: RunJournalWriter, monkeypatch) -> None:
    """One ``finish()`` stopped once its ``run_finished`` has been written."""
    write = writer._write

    def written_then_stopped(record_type, fields):
        write(record_type, fields)
        raise KeyboardInterrupt("stopped")

    with monkeypatch.context() as patch:
        patch.setattr(writer, "_write", written_then_stopped)
        with pytest.raises(KeyboardInterrupt):
            writer.finish()
    assert _terminal(writer.path, writer.run_id) == ["run_finished"]


def test_a_finish_stopped_after_its_record_was_written_does_not_write_it_again(tmp_path, monkeypatch):
    writer = _writer(tmp_path / "runjournal.jsonl")
    _stopped_after_the_record(writer, monkeypatch)

    writer.finish()
    _assert_finished_once(writer)
    writer.finish()  # and a finished journal stays finished
    _assert_finished_once(writer)


def test_a_finish_stopped_after_its_file_was_closed_is_completed_by_the_next_call(tmp_path, monkeypatch):
    writer = _writer(tmp_path / "runjournal.jsonl")
    close = writer._file.close

    def closed_then_stopped():
        close()
        raise KeyboardInterrupt("stopped")

    with monkeypatch.context() as patch:
        patch.setattr(writer._file, "close", closed_then_stopped)
        with pytest.raises(KeyboardInterrupt):
            writer.finish()
    assert writer._file.closed and not writer._closed

    writer.finish()  # was: ValueError, I/O operation on closed file - on every repeat
    _assert_finished_once(writer)


def test_a_later_writer_on_the_same_file_does_not_hide_the_record_from_the_repeat(tmp_path, monkeypatch):
    """The repeat looks for its own run's record, wherever later records
    of another run have been appended behind it."""
    path = tmp_path / "runjournal.jsonl"
    first = _writer(path)
    _stopped_after_the_record(first, monkeypatch)
    later = _writer(path)  # the next session on the same directory

    first.finish()
    later.finish()

    assert _terminal(path, first.run_id) == ["run_finished"]
    assert _terminal(path, later.run_id) == ["run_finished"]
    assert scan_runjournal(path) == []
    assert first._closed and first._file.closed


@pytest.mark.skipif(sys.platform == "win32", reason="an open file cannot be removed there")
def test_a_repeat_that_cannot_read_the_journal_back_raises_rather_than_write_blind(tmp_path, monkeypatch):
    """With the file gone the repeat cannot tell a second record from a
    first: it writes neither, and does not report itself closed."""
    writer = _writer(tmp_path / "runjournal.jsonl")
    _stopped_after_the_record(writer, monkeypatch)
    writer.path.unlink()

    with pytest.raises(OSError):
        writer.finish()
    assert not writer._closed
    writer._file.close()


# --- every bytecode boundary ----------------------------------------------


def _journal_code() -> List[types.CodeType]:
    """Every function defined in ``src/runjournal.py``: whatever ``finish``
    calls there is interrupted too."""
    module = Path(runjournal.__file__).resolve()
    found: dict = {}

    def walk(code: types.CodeType) -> None:
        found[id(code)] = code
        for constant in code.co_consts:
            if isinstance(constant, types.CodeType):
                walk(constant)

    for value in list(vars(runjournal).values()) + list(vars(RunJournalWriter).values()):
        code = getattr(getattr(value, "fget", value), "__code__", None)
        if isinstance(code, types.CodeType) and Path(code.co_filename).resolve() == module:
            walk(code)
    return list(found.values())


@pytest.fixture
def finish():
    """``finish(writer, stop_at)``: one ``writer.finish()`` on this thread
    with a ``KeyboardInterrupt`` raised at its ``stop_at``-th bytecode
    boundary (``None``: none is raised). Returns what escaped and how many
    boundaries were reached."""
    if not hasattr(sys, "monitoring"):
        pytest.skip("bytecode-boundary interruptions need sys.monitoring")
    monitoring = sys.monitoring
    codes = _journal_code()
    thread = threading.get_ident()
    plan = {"stop_at": None, "reached": 0, "armed": False}

    def boundary(_code, _offset):
        if not plan["armed"] or threading.get_ident() != thread:
            return
        plan["reached"] += 1
        if plan["stop_at"] is not None and plan["reached"] == plan["stop_at"] + 1:
            plan["armed"] = False
            raise KeyboardInterrupt("at a bytecode boundary")

    def run(writer: RunJournalWriter, stop_at: Optional[int]) -> Tuple[Optional[BaseException], int]:
        plan.update(stop_at=stop_at, reached=0, armed=True)
        escaped: Optional[BaseException] = None
        try:
            writer.finish()
        except BaseException as exc:  # noqa: BLE001 - what escaped is the result
            escaped = exc
        finally:
            plan["armed"] = False
        if sys.exception() is not None:  # a raise at a handler's last instruction
            clear = ctypes.pythonapi.PyErr_SetHandledException
            clear.argtypes, clear.restype = [ctypes.py_object], None
            clear(None)
        return escaped, plan["reached"]

    monitoring.use_tool_id(_TOOL, "runjournal-finish-interruptions")
    try:
        monitoring.register_callback(_TOOL, monitoring.events.INSTRUCTION, boundary)
        for code in codes:
            monitoring.set_local_events(_TOOL, code, monitoring.events.INSTRUCTION)
        yield run
    finally:
        for code in codes:
            monitoring.set_local_events(_TOOL, code, 0)
        monitoring.register_callback(_TOOL, monitoring.events.INSTRUCTION, None)
        monitoring.free_tool_id(_TOOL)


def _boundaries(finish, tmp_path: Path) -> int:
    _escaped, total = finish(_writer(tmp_path / "uninterrupted.jsonl"), None)
    assert total
    return total


def test_a_finish_interrupted_at_any_boundary_is_completed_once_by_the_next_call(finish, tmp_path):
    before = after = 0
    for index in range(_boundaries(finish, tmp_path)):
        where = f"after a stop at boundary {index}"
        writer = _writer(tmp_path / f"{index}.jsonl")
        stopped, _reached = finish(writer, index)
        assert isinstance(stopped, KeyboardInterrupt), where
        written = _terminal(writer.path, writer.run_id)
        assert written in ([], ["run_finished"]), where
        before += not written
        after += bool(written)

        repeated, _reached = finish(writer, None)
        assert repeated is None, f"the repeated finish raised {repeated!r} {where}"
        _assert_finished_once(writer, where)

        later = _writer(writer.path)  # the next session does not find the run unfinished
        later.finish()
        assert _terminal(writer.path, writer.run_id) == ["run_finished"], where
    assert before and after, "the sweep did not stop a finish on both sides of its record"


def test_a_repeat_that_is_interrupted_too_still_ends_with_one_record(finish, tmp_path):
    arms = 0
    for index in range(_boundaries(finish, tmp_path)):
        probe = _writer(tmp_path / f"{index}-probe.jsonl")
        finish(probe, index)
        _escaped, repeat_boundaries = finish(probe, None)
        for second in range(repeat_boundaries):
            where = f"after stops at boundary {index}, then {second} of the repeat"
            writer = _writer(tmp_path / f"{index}-{second}.jsonl")
            finish(writer, index)
            finish(writer, second)
            third, _reached = finish(writer, None)
            assert third is None, f"the third finish raised {third!r} {where}"
            _assert_finished_once(writer, where)
            arms += 1
    assert arms


def test_an_interrupted_finish_that_is_never_repeated_leaves_one_terminal_record(finish, tmp_path):
    """What the next session finds: the run finished, or - nothing having
    been written - a run it marks aborted. Never both, never neither."""
    outcomes = set()
    for index in range(_boundaries(finish, tmp_path)):
        writer = _writer(tmp_path / f"{index}.jsonl")
        finish(writer, index)
        later = _writer(writer.path)
        later.finish()
        terminal = _terminal(writer.path, writer.run_id)
        assert terminal in (["run_finished"], ["run_aborted"]), f"after a stop at boundary {index}: {terminal}"
        outcomes.add(terminal[0])
    assert outcomes == {"run_finished", "run_aborted"}
