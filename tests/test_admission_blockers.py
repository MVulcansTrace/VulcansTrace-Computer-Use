"""Admission blockers, on production routes only.

Each case here is reached the way a caller reaches it - a real unix socket,
the shipped ``serve_jsonl`` proxy loop, the shipped executor failure
classifier, the shipped keyboard fallback, the shipped Linux receipt
wrapper, the shipped journal - because the rejected candidate satisfied the
reducer's arithmetic and still published proxy-local emptiness over what a
remote lane had measured.

Two blockers and four related gaps:

* B1 the proxy/daemon publication boundary must join remote evidence;
* B2 a known-NO primary is ``not_applied``, never a manufactured UNKNOWN;
* A  a later slice must not inherit an earlier slice's marks;
* B  journal certainty prefers measured evidence over status inference;
* C  a ``BaseException`` after platform activity must not lose the evidence;
* D  the replay guard snapshot is taken after publication, across transports.
"""

from __future__ import annotations

import importlib
import io
import json
import subprocess
import time
from typing import Any

import pytest

from src.platform.contracts import InputError
from src.platform.dispatch_scope import (
    AUXILIARY,
    NO,
    PRIMARY,
    UNKNOWN,
    YES,
    auxiliary_scope,
    request_scope,
)
from tests.authority_helpers import best_effort_operation


# ── shared production fixtures ───────────────────────────────────────────


def _xdotool_session(tmp_path, monkeypatch, *, lose_witness=False):
    """A real `DesktopSession` whose click reaches the SHIPPED `_xdotool`.

    Nothing about the evidence is hand-written: `_helpers._xdotool` marks at
    its own injection boundary, and a timeout there is how the shipped code
    records an unestablished invocation.
    """
    from src.backends.linux import _helpers
    from src.session import DesktopSession

    test_session = importlib.import_module("tests.test_session")

    class _Completed:
        returncode = 0
        stdout = ""
        stderr = ""

    def _run(*_a: Any, **_k: Any):
        if lose_witness:
            raise subprocess.TimeoutExpired(cmd="xdotool", timeout=10)
        return _Completed()

    monkeypatch.setattr(_helpers, "_run_timed_subprocess", _run)
    monkeypatch.setattr(_helpers, "_run_contained_helper", _run)
    monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

    class _Backend(test_session.FakeBackend):
        def click_at(self, *_a: Any, **_k: Any) -> str:
            return self.click()

        def click(self, *_a: Any, **_k: Any) -> str:
            _helpers._xdotool("click", "1")
            return "xdotool"

    return DesktopSession(_Backend(), tmp_path / "session", settle=0, annotate=False)


def _serve_over_daemon(session, tmp_path, requests):
    """Drive the SHIPPED `--daemon-sock` session lane end to end.

    `cli.session` builds exactly this: a `DaemonClient` over the daemon's
    unix socket, handed to `serve_jsonl`. The proxy process dispatches
    nothing itself, so its own scope is genuinely empty - which is the
    condition under which the rejected candidate published a known NO over
    a remote YES.
    """
    from src.sdk.client import serve_jsonl
    from src.sdk.daemon_client import DaemonClient
    from src.sdk.daemon_server import DaemonServer

    server = DaemonServer(session, runtime_dir=tmp_path / "runtime", generation=1)
    server.start()
    client = DaemonClient(server.socket_path, timeout=5.0)
    client.handshake(10)
    out = io.StringIO()
    try:
        serve_jsonl(
            client,
            io.StringIO("".join(json.dumps(row) + "\n" for row in requests)),
            out,
        )
    finally:
        server.stop()
    frames = [json.loads(line) for line in out.getvalue().splitlines()]
    return [frame for frame in frames if frame.get("event") != "ready"]


_CLICK = {
    "command": "act",
    "id": "1",
    "action": {"type": "click", "coords": {"x": 1, "y": 2}},
    "mode": "best_effort",
}


# ── The proxy envelope must carry what the daemon measured ───────────


class TestDaemonProxyPublication:
    def test_remote_applied_survives_the_outbound_envelope(
        self, tmp_path, monkeypatch
    ):
        """Remote primary YES + applied must not become local empty NO."""
        session = _xdotool_session(tmp_path, monkeypatch)
        frames = _serve_over_daemon(session, tmp_path, [_CLICK])
        session.close()

        assert frames, "the proxy lane emitted no response frame"
        wire = frames[0]
        assert wire["dispatched"] is YES, (
            "the proxy published its own empty snapshot over a remote write"
        )
        assert wire["execution"]["primary"]["dispatched"] is YES
        assert wire["execution"]["primary"]["effect"] == "applied"
        # Retry permission is DERIVED from the merged evidence, never copied.
        assert wire["execution"]["retry_safe"] is False
        assert "requested_mutation_applied" in wire["execution"]["retry_blocked_by"]

    def test_outer_envelope_cannot_contradict_the_inner_result(
        self, tmp_path, monkeypatch
    ):
        """One frame, one answer: the payload and its envelope must agree."""
        session = _xdotool_session(tmp_path, monkeypatch)
        frames = _serve_over_daemon(session, tmp_path, [_CLICK])
        session.close()

        wire = frames[0]
        inner = wire.get("result")
        assert isinstance(inner, dict)
        assert inner["dispatched"] == wire["dispatched"], (
            "the same frame said dispatched:false outside and true inside"
        )
        assert inner["execution"] == wire["execution"]

    def test_remote_unresolved_effect_keeps_both_halves(
        self, tmp_path, monkeypatch
    ):
        """The shipped `_xdotool` marked, then timed out.

        A known invocation whose EFFECT is unresolved. Both halves must
        cross exactly: the invocation stays YES and never degrades, and the
        unresolved effect blocks the retry.
        """
        session = _xdotool_session(tmp_path, monkeypatch, lose_witness=True)
        frames = _serve_over_daemon(session, tmp_path, [_CLICK])
        session.close()

        wire = frames[0]
        execution = wire["execution"]
        assert wire["dispatched"] is YES
        assert execution["primary"]["dispatched"] is YES
        assert execution["primary"]["effect"] == "unknown"
        assert execution["unresolved_effects"] is True
        assert execution["retry_safe"] is False
        assert wire["result"]["execution"] == execution

    def test_remote_unknown_stays_exactly_unknown(self, tmp_path, monkeypatch):
        """A remote invocation nobody could establish.

        The daemon's own scope holds UNKNOWN - the shape every transport
        decoder records when a mutating leg's witness is lost. The proxy
        may neither resolve it to YES nor collapse it to NO, and the
        envelope and the payload must say the same third state.
        """
        import importlib as _il

        from src.platform.dispatch_scope import mark_unknown
        from src.session import DesktopSession

        test_session = _il.import_module("tests.test_session")

        class _Session(DesktopSession):
            def _dispatch_command(self, command, request):
                mark_unknown("remote_witness_lost")
                return {"status": "ok"}

        session = _Session(
            test_session.FakeBackend(), tmp_path / "session", settle=0, annotate=False
        )
        frames = _serve_over_daemon(session, tmp_path, [_CLICK])
        session.close()

        wire = frames[0]
        execution = wire["execution"]
        assert wire["dispatched"] is UNKNOWN, (
            f"remote UNKNOWN was published as {wire['dispatched']!r}"
        )
        assert execution["primary"]["dispatched"] is UNKNOWN
        assert execution["unresolved_effects"] is True
        assert execution["retry_safe"] is False
        assert "primary_invocation_unknown" in execution["retry_blocked_by"]
        inner = wire["result"]
        assert inner["dispatched"] is UNKNOWN
        assert inner["execution"] == execution

    def test_transport_loss_after_dispatch_keeps_the_snapshot(
        self, tmp_path, monkeypatch
    ):
        """Cancellation/deadline shape: the reply never arrives.

        The daemon is stopped while the request is in flight, so the proxy's
        own `_recv` is the only witness and it measured an unestablished
        invocation. The envelope must say so rather than report nothing.
        """
        import threading

        from src.sdk.client import serve_jsonl
        from src.sdk.daemon_client import DaemonClient
        from src.sdk.daemon_server import DaemonServer

        from src.backends.linux import _helpers

        test_session = importlib.import_module("tests.test_session")
        from src.session import DesktopSession

        class _Completed:
            returncode = 0
            stdout = ""
            stderr = ""

        monkeypatch.setattr(
            _helpers, "_run_timed_subprocess", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(
            _helpers, "_run_contained_helper", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        class _Backend(test_session.FakeBackend):
            def click_at(self, *_a: Any, **_k: Any) -> str:
                return self.click()

            def click(self, *_a: Any, **_k: Any) -> str:
                _helpers._xdotool("click", "1")
                time.sleep(0.5)
                return "xdotool"

        session = DesktopSession(
            _Backend(), tmp_path / "session", settle=0, annotate=False
        )
        server = DaemonServer(session, runtime_dir=tmp_path / "rt", generation=1)
        server.start()
        client = DaemonClient(server.socket_path, timeout=5.0)
        client.handshake(10)

        def _cut() -> None:
            import socket as _socket

            time.sleep(0.15)  # the click has crossed; the reply has not
            client._sock.shutdown(_socket.SHUT_RDWR)

        cutter = threading.Thread(target=_cut)
        cutter.start()
        out = io.StringIO()
        try:
            serve_jsonl(client, io.StringIO(json.dumps(_CLICK) + "\n"), out)
        finally:
            cutter.join()
            server.stop()
            session.close()

        frames = [
            json.loads(line)
            for line in out.getvalue().splitlines()
            if json.loads(line).get("event") != "ready"
        ]
        assert frames, "a lost reply produced no frame at all"
        wire = frames[0]
        assert "dispatched" in wire, (
            "a lost witness published no key, which reads as a known NO"
        )
        assert wire["dispatched"] is UNKNOWN
        assert wire["execution"]["unresolved_effects"] is True
        assert wire["execution"]["retry_safe"] is False


# ── A measured NO primary is not_applied ─────────────────────────────


def _prepared_enter_text_backend(monkeypatch, *, failure):
    """The shipped Linux text route: real preparation, then a refusal."""
    from src.backends.linux import _helpers

    class _Completed:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(
        _helpers, "_run_timed_subprocess", lambda *a, **k: _Completed()
    )
    monkeypatch.setattr(
        _helpers, "_run_contained_helper", lambda *a, **k: _Completed()
    )
    monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

    class _Backend:
        enter_text = None  # force the preparation route

        def get_window_info(self):
            return {"window_id": "0x123"}

        def switch_window(self, **_k):
            _helpers._xdotool("windowactivate", "0x123")
            return "switch_window"

        def scroll_into_view(self, **_k):
            _helpers._xdotool("mousemove", "1", "2")
            return "scrolled"

        def focus(self, **_k):
            _helpers._xdotool("windowfocus", "0x123")
            return "atspi_focus"

        def set_text(self, **_k):
            raise failure

    return _Backend()


class _Log:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def log(self, **row: Any) -> None:
        self.rows.append(row)


class TestPrimaryNoIsNotApplied:
    def test_untyped_refusal_after_preparation_is_not_applied(self, monkeypatch, tmp_path):
        """AUXILIARY prep dispatched; the requested write never started.

        The exception is untyped - it claims nothing - so the classifier
        used to fall through to its conservative default and published
        UNKNOWN for a mutation the tool itself had measured as uninvoked.
        """
        from src.script.executor import Executor

        backend = _prepared_enter_text_backend(
            monkeypatch, failure=RuntimeError("selector resolution exploded")
        )
        executor = Executor.__new__(Executor)
        executor.logger = _Log()
        executor.dry_run = False
        executor.recorder = None
        executor._backend = backend
        executor._failure_dir = str(tmp_path / "failures")
        executor._last_screenshot_path = None

        with best_effort_operation("act", action_type="enter_text"):
            with request_scope() as scope:
                ok = Executor._run_one(
                    executor,
                    {
                        "type": "enter_text",
                        "text": "x",
                        "replace": True,
                        "name": "Field",
                        "role": "edit",
                    },
                    0,
                )
        assert ok is False
        evidence = scope.evidence()
        assert evidence.auxiliary is YES, "the preparation primitives vanished"
        assert evidence.primary is NO, "an uninvoked write was credited"
        outcomes = [row.get("outcome") for row in executor.logger.rows]
        assert outcomes[-1] == "not_applied", (
            "a measured known-NO primary was published as UNKNOWN because "
            "auxiliary preparation had dispatched"
        )

    def test_same_shape_through_the_real_linux_text_route(self, monkeypatch, tmp_path):
        """The SHIPPED `LinuxBackend.set_text`, its receipt wrapper and the
        real `InputRouter` - not a stand-in.

        The requested write is a genuinely wrapped Linux mutating method
        that refuses before reaching any primitive, and preparation has
        really dispatched. The only stubs are the OS boundary (xdotool)
        and the preparation helpers, which are not the leg under test.
        """
        from src.backends.linux import LinuxBackend, _helpers
        from src.script.executor import Executor

        class _Completed:
            returncode = 0
            stdout = ""
            stderr = ""

        monkeypatch.setattr(
            _helpers, "_run_timed_subprocess", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(
            _helpers, "_run_contained_helper", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        backend = LinuxBackend.__new__(LinuxBackend)
        backend._platform_managed = True   # the receipt wrapper is live
        backend._window_id = 7
        backend._pid = 42
        backend._window_generation = 1
        backend._last_input_result = None
        backend._last_capture_result = None
        backend._a11y_client = None
        backend._last_action_family = None
        backend.enter_text = None          # force the preparation route
        backend.get_window_info = lambda: {"window_id": "0x123"}
        backend.switch_window = lambda **_k: (
            _helpers._xdotool("windowactivate", "0x123"), "switch_window"
        )[1]
        backend.scroll_into_view = lambda **_k: (
            _helpers._xdotool("mousemove", "1", "2"), "scrolled"
        )[1]
        backend.focus = lambda **_k: (
            _helpers._xdotool("windowfocus", "0x123"), "atspi_focus"
        )[1]

        executor = Executor.__new__(Executor)
        executor.logger = _Log()
        executor.dry_run = False
        executor.recorder = None
        executor._backend = backend
        executor._failure_dir = str(tmp_path / "failures")
        executor._last_screenshot_path = None

        with best_effort_operation("act", action_type="enter_text"):
            with request_scope() as scope:
                ok = Executor._run_one(
                    executor,
                    {
                        "type": "enter_text",
                        "text": "x",
                        "replace": True,
                        "name": "Field",
                        "role": "edit",
                    },
                    0,
                )
        assert ok is False
        evidence = scope.evidence()
        assert evidence.auxiliary is YES
        assert evidence.primary is NO, (
            "the shipped wrapper credited a refused write with a primitive"
        )
        assert executor.logger.rows[-1].get("outcome") == "not_applied"

    def test_an_earlier_actions_write_does_not_answer_for_a_later_refusal(
        self, monkeypatch, tmp_path
    ):
        """Two actions, one request scope.

        The first write really dispatches; the second refuses before any
        primitive. Reading the scope request-wide made the second inherit
        the first's YES and report `unknown` - the relevant-slice rule the
        whole contract rests on, one level up from `act`'s retries.
        """
        from src.backends.linux import _helpers
        from src.script.executor import Executor

        backend = _prepared_enter_text_backend(
            monkeypatch, failure=RuntimeError("selector resolution exploded")
        )
        executor = Executor.__new__(Executor)
        executor.logger = _Log()
        executor.dry_run = False
        executor.recorder = None
        executor._backend = backend
        executor._failure_dir = str(tmp_path / "failures")
        executor._last_screenshot_path = None
        action = {
            "type": "enter_text", "text": "x", "replace": True,
            "name": "Field", "role": "edit",
        }

        with best_effort_operation("act", action_type="enter_text"):
            with request_scope() as scope:
                # Action 1: a real PRIMARY write in this request.
                _helpers._xdotool("type", "earlier")
                first_baseline = len(scope)
                # Action 2: refuses before any primitive of its own.
                Executor._run_one(executor, dict(action), 1)
        assert scope.evidence().primary is YES, "the earlier write must survive"
        assert scope.evidence(since=first_baseline).primary is NO
        assert executor.logger.rows[-1].get("outcome") == "not_applied", (
            "a later action inherited an earlier action's invocation"
        )

    def test_untyped_failure_after_a_real_primary_primitive_stays_unknown(
        self, monkeypatch, tmp_path
    ):
        """The other side of the rule: YES must never become not_applied."""
        from src.backends.linux import _helpers
        from src.script.executor import Executor

        class _Boom(RuntimeError):
            pass

        backend = _prepared_enter_text_backend(monkeypatch, failure=_Boom("late"))

        def _writing_set_text(**_k):
            _helpers._xdotool("type", "x")  # the primary primitive really ran
            raise _Boom("interrupted after the write")

        backend.set_text = _writing_set_text
        executor = Executor.__new__(Executor)
        executor.logger = _Log()
        executor.dry_run = False
        executor.recorder = None
        executor._backend = backend
        executor._failure_dir = str(tmp_path / "failures")
        executor._last_screenshot_path = None

        with best_effort_operation("act", action_type="enter_text"):
            with request_scope() as scope:
                Executor._run_one(
                    executor,
                    {
                        "type": "enter_text",
                        "text": "x",
                        "replace": True,
                        "name": "Field",
                        "role": "edit",
                    },
                    0,
                )
        assert scope.evidence().primary is YES
        assert executor.logger.rows[-1].get("outcome") == "unknown"


# ── keyboard fallback timing ─────────────────────────────────────────


def _fallback_session(tmp_path, monkeypatch, *, press_key, type_text=None):
    """The shipped `type` keyboard-fallback precondition.

    The backend has no `enter_text` and its selector write refuses, which is
    exactly when the shipped ritual falls back to keystrokes.
    """
    from src.backends.linux import _helpers
    from src.session import DesktopSession

    test_session = importlib.import_module("tests.test_session")

    class _Completed:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(
        _helpers, "_run_timed_subprocess", lambda *a, **k: _Completed()
    )
    monkeypatch.setattr(
        _helpers, "_run_contained_helper", lambda *a, **k: _Completed()
    )
    monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

    class _Backend(test_session.FakeBackend):
        def set_text(self, **_k: Any) -> str:
            raise InputError("No control found matching", outcome="not_applied")

        def press_key(self, *, key: str) -> str:
            return press_key(key)

        def type_text(self, *, text: str) -> str:
            if type_text is None:
                _helpers._xdotool("type", text)
                return "xdotool_type"
            return type_text(text)

    backend = _Backend()
    backend.with_input = True
    return DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)


_TYPE = {
    "command": "type",
    "query": {"name": "Ask the Security Agent", "role": "textbox"},
    "text": "hello",
    "replace": True,
    "mode": "best_effort",
}


class TestKeyboardFallbackTiming:
    def test_failure_before_the_first_key_is_not_applied(
        self, tmp_path, monkeypatch
    ):
        """No key was sent, so nothing can have changed the target.

        The pre-set intention flag made this exact shape publish UNKNOWN and
        latch a terminal stop over an untouched document.
        """
        def _press(_key):
            raise RuntimeError("keyboard route unavailable")

        session = _fallback_session(tmp_path, monkeypatch, press_key=_press)
        session.process({"command": "observe"})
        result = session.process(dict(_TYPE))
        session.close()

        execution = result.get("execution")
        assert execution is not None
        assert execution["primary"]["dispatched"] is NO, (
            "a write that never reached a key was published as invoked"
        )
        assert execution["primary"]["effect"] == "not_applied", (
            "an uninvoked mutation manufactured an UNKNOWN effect"
        )

    def test_failure_after_a_real_key_is_unknown_and_blocks_retry(
        self, tmp_path, monkeypatch
    ):
        """Interrupted after the keyboard wrote: uncertainty is the truth."""
        from src.backends.linux import _helpers

        def _press(key):
            _helpers._xdotool("key", key)
            return "press_key"

        def _type(text):
            _helpers._xdotool("type", text)  # the primitive really ran
            raise RuntimeError("verification interrupted")

        session = _fallback_session(
            tmp_path, monkeypatch, press_key=_press, type_text=_type
        )
        session.process({"command": "observe"})
        result = session.process(dict(_TYPE))
        session.close()

        execution = result["execution"]
        assert execution["primary"]["dispatched"] is YES
        assert execution["primary"]["effect"] == "unknown"
        assert execution["retry_safe"] is False


# ── gap A: a later slice never inherits an earlier slice's marks ─────────


class TestSliceBaseline:
    def test_pre_leg_marks_keep_their_own_sequence_coordinate(self, monkeypatch):
        """The SHIPPED Linux receipt wrapper, driven twice.

        Field A's auxiliary primitive is undrained when field B's wrapped
        call begins. Re-filing it with a FRESH coordinate moved it past
        B's baseline, so B published an invocation that never happened in
        it; the request-level aggregate must still remember A.
        """
        from src.backends.linux import _helpers, _input_receipt_dispatch
        from src.platform.contracts import InputResult

        class _Completed:
            returncode = 0
            stdout = ""
            stderr = ""

        monkeypatch.setattr(
            _helpers, "_run_timed_subprocess", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(
            _helpers, "_run_contained_helper", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        class _Router:
            _dispatching = False

            def _is_combo(self, _key):
                return False

            def dispatch_operation(self, *, action, operation, **_k):
                return operation(), InputResult(
                    driver="test",
                    action=action,
                    outcome="applied",
                    requested={},
                    resolved_screen=None,
                    window_generation=1,
                )

        class _Backend:
            _platform_managed = True
            window_generation = 1
            input_router = _Router()
            _last_action_family = None
            _last_input_result = None

            def press_key(self, *, key: str) -> str:
                return "ok"

        wrapped = _input_receipt_dispatch("press_key", _Backend.press_key)
        backend = _Backend()

        with best_effort_operation("act", action_type="click"):
            with request_scope() as scope:
                # Field A: preparation that no wrapper owns, exactly as `act`'s
                # auto-scroll reaches xdotool outside any receipt method.
                with auxiliary_scope():
                    _helpers._xdotool("mousemove", "1", "2")
                baseline = len(scope)
                wrapped(backend, key="a")

                local = scope.evidence(since=baseline)
                request_wide = scope.evidence()
        assert local.auxiliary is NO, (
            "a later slice inherited an earlier slice's auxiliary primitive"
        )
        assert request_wide.auxiliary is YES, (
            "the request-level aggregate forgot real auxiliary activity"
        )


# ── gap B: journal certainty prefers measured evidence ───────────────────


def _journal_rows(path):
    from src.runjournal import read_runjournal

    return [row for row in read_runjournal(path) if row.get("type") == "dispatch_finished"]


class TestJournalParity:
    def test_journal_agrees_with_the_live_effect(self, tmp_path, monkeypatch):
        """Same request, same primary effect, live and durable."""
        def _press(_key):
            raise RuntimeError("keyboard route unavailable")

        session = _fallback_session(tmp_path, monkeypatch, press_key=_press)
        session.process({"command": "observe"})
        result = session.process(dict(_TYPE))
        session._runjournal.finish()
        rows = [
            row
            for row in _journal_rows(tmp_path / "session" / "runjournal.jsonl")
            if row.get("command") == "type"
        ]
        session.close()

        assert rows, "the durable trace lost the request"
        assert result["execution"]["primary"]["effect"] == "not_applied"
        assert rows[-1]["outcome_certainty"] == "not_applied", (
            "primary NO beside auxiliary YES became durably UNKNOWN because "
            "the request-wide dispatch fact was YES"
        )

    def test_an_applied_auxiliary_effect_keeps_the_durable_row_uncertain(
        self, tmp_path, monkeypatch
    ):
        """Auxiliary preparation APPLIED, the requested mutation did not.

        PRIMARY/AUXILIARY is ownership, not effect state. The
        pointer really moved, so the transaction is not cleanly
        ``not_applied``: the durable row agrees with the response's
        ``unknown`` and with the receipt's applied row, while the scoped
        facts still say the requested primitive never ran.
        """
        from src.backends.linux import _helpers
        from src.platform.dispatch_scope import auxiliary_scope
        from src.session import DesktopSession

        test_session = importlib.import_module("tests.test_session")

        class _Completed:
            returncode = 0
            stdout = ""
            stderr = ""

        monkeypatch.setattr(
            _helpers, "_run_timed_subprocess", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(
            _helpers, "_run_contained_helper", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        class _Session(DesktopSession):
            def _dispatch_command(self, command, request):
                with auxiliary_scope():
                    _helpers._xdotool("mousemove", "1", "2")  # real prep
                return {"status": "error", "outcome": "unknown"}

        session = _Session(
            test_session.FakeBackend(), tmp_path / "session", settle=0, annotate=False
        )
        session.process({"command": "act", "action": {"type": "click"}, "mode": "best_effort"})
        session._runjournal.finish()
        rows = [
            row
            for row in _journal_rows(tmp_path / "session" / "runjournal.jsonl")
            if row.get("command") == "act"
        ]
        session.close()

        assert rows
        assert rows[-1]["outcome_certainty"] == "unknown", (
            "an applied auxiliary effect was journalled as a clean not_applied"
        )
        assert rows[-1]["response_projection"]["execution"]["primary"]["dispatched"] is NO

    def test_an_unresolved_auxiliary_leg_keeps_the_durable_row_uncertain(
        self, tmp_path, monkeypatch
    ):
        """Preparation whose own witness was lost, beside an uninvoked write.

        The auxiliary leg may have applied, so the transaction is uncertain:
        ``unknown``, retry blocked - while the scoped facts
        still record that the requested primitive was never invoked.
        """
        from src.backends.linux import _helpers
        from src.platform.dispatch_scope import auxiliary_scope
        from src.session import DesktopSession

        test_session = importlib.import_module("tests.test_session")

        def _run(*_a: Any, **_k: Any):
            # The shipped `_xdotool` turns this into `mark_unknown`.
            raise subprocess.TimeoutExpired(cmd="xdotool", timeout=10)

        monkeypatch.setattr(_helpers, "_run_timed_subprocess", _run)
        monkeypatch.setattr(_helpers, "_run_contained_helper", _run)
        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        class _Session(DesktopSession):
            def _dispatch_command(self, command, request):
                with auxiliary_scope():
                    try:
                        _helpers._xdotool("mousemove", "1", "2")
                    except Exception:
                        pass  # the prep leg's witness is lost, not its mark
                return {"status": "error", "outcome": "unknown"}

        session = _Session(
            test_session.FakeBackend(), tmp_path / "session", settle=0, annotate=False
        )
        session.process({"command": "act", "action": {"type": "click"}, "mode": "best_effort"})
        session._runjournal.finish()
        rows = [
            row
            for row in _journal_rows(tmp_path / "session" / "runjournal.jsonl")
            if row.get("command") == "act"
        ]
        session.close()

        assert rows
        row = rows[-1]
        execution = row["response_projection"]["execution"]
        assert execution["primary"]["dispatched"] is NO
        assert execution["unresolved_effects"] is True, (
            "the prep leg's lost witness was not recorded as unresolved"
        )
        assert execution["retry_safe"] is False, (
            "unresolved preparation must still block a blind retry"
        )
        assert row["outcome_certainty"] == "unknown", (
            "an unresolved auxiliary leg was journalled as a clean not_applied"
        )


# ── gap C: cancellation must not outrun the evidence ─────────────────────


class TestCancellationRetainsEvidence:
    def test_cancel_after_a_real_write_is_recorded_before_unwinding(
        self, tmp_path, monkeypatch
    ):
        from src.backends.linux import _helpers

        def _press(key):
            _helpers._xdotool("key", key)
            return "press_key"

        def _type(text):
            _helpers._xdotool("type", text)  # the write really happened
            raise KeyboardInterrupt()

        session = _fallback_session(
            tmp_path, monkeypatch, press_key=_press, type_text=_type
        )
        session.process({"command": "observe"})
        with pytest.raises(KeyboardInterrupt):
            session.process(dict(_TYPE))
        session._runjournal.finish()
        rows = [
            row
            for row in _journal_rows(tmp_path / "session" / "runjournal.jsonl")
            if row.get("command") == "type"
        ]
        session.close()

        assert rows, "a cancellation escaped with no durable record"
        row = rows[-1]
        assert row["dispatched"] is YES
        assert row["outcome_certainty"] == "unknown", (
            "a stale pre-dispatch not_applied stayed the final word after a "
            "real mutation"
        )
        assert row["execution"]["primary"]["dispatched"] is YES

    def test_cancel_before_the_first_key_stays_a_known_no(
        self, tmp_path, monkeypatch
    ):
        def _press(_key):
            raise KeyboardInterrupt()

        session = _fallback_session(tmp_path, monkeypatch, press_key=_press)
        session.process({"command": "observe"})
        with pytest.raises(KeyboardInterrupt):
            session.process(dict(_TYPE))
        session._runjournal.finish()
        rows = [
            row
            for row in _journal_rows(tmp_path / "session" / "runjournal.jsonl")
            if row.get("command") == "type"
        ]
        session.close()

        assert rows
        assert rows[-1]["execution"]["primary"]["dispatched"] is NO
        assert rows[-1]["outcome_certainty"] == "not_applied"

    def test_cancel_after_a_write_still_emits_the_live_envelope(
        self, tmp_path, monkeypatch
    ):
        """The public JSONL transport, not only the journal.

        A cancellation raised after a real write used to unwind straight
        through `InProcessClient.process` and `serve_jsonl`, which caught
        `Exception` only: the caller got no frame at all, and absence
        reads as a known NO. The frame must be emitted first - and the
        interrupt must still continue, never be swallowed into a receipt.
        """
        from src.backends.linux import _helpers
        from src.sdk.client import InProcessClient, serve_jsonl

        def _press(key):
            _helpers._xdotool("key", key)
            return "press_key"

        def _type(text):
            _helpers._xdotool("type", text)  # the write really happened
            raise KeyboardInterrupt()

        session = _fallback_session(
            tmp_path, monkeypatch, press_key=_press, type_text=_type
        )
        session.process({"command": "observe"})
        out = io.StringIO()
        with pytest.raises(KeyboardInterrupt):
            serve_jsonl(
                InProcessClient(session),
                io.StringIO(json.dumps(dict(_TYPE, id="1")) + "\n"),
                out,
            )
        frames = [
            json.loads(line)
            for line in out.getvalue().splitlines()
            if json.loads(line).get("event") != "ready"
        ]

        assert frames, "a cancellation escaped with no live envelope"
        wire = frames[0]
        assert wire["ok"] is False
        assert wire["dispatched"] is YES
        assert wire["execution"]["primary"]["dispatched"] is YES
        assert wire["execution"]["retry_safe"] is False

    def test_cancel_after_a_write_still_emits_the_mcp_envelope(
        self, tmp_path, monkeypatch
    ):
        """The MCP surface, which the typed client now re-raises through.

        `InProcessClient` deliberately refuses to swallow a cancellation,
        so the MCP tool boundary is the next place the receipt can be lost
        - and it caught `Exception` only. The agent must be told what
        executed before the interrupt continues.
        """
        from src.mcp_server import McpSessionServer
        from src.backends.linux import _helpers
        from src.sdk.client import InProcessClient

        def _press(key):
            _helpers._xdotool("key", key)
            return "press_key"

        def _type(text):
            _helpers._xdotool("type", text)  # the write really happened
            raise KeyboardInterrupt()

        session = _fallback_session(
            tmp_path, monkeypatch, press_key=_press, type_text=_type
        )
        session.process({"command": "observe"})
        call = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "type", "arguments": {
                "query": _TYPE["query"], "text": "hello", "replace": True,
                "mode": "best_effort",
            }},
        })
        out = io.StringIO()
        server = McpSessionServer(InProcessClient(session), tool_surface="agent")
        with pytest.raises(KeyboardInterrupt):
            server.serve(io.StringIO(call + "\n"), out)
        session.close()

        payloads = []
        for line in out.getvalue().splitlines():
            for block in (json.loads(line).get("result") or {}).get("content", []):
                if block.get("type") == "text":
                    payloads.append(json.loads(block["text"]))
        assert payloads, "a cancellation escaped the MCP surface with no envelope"
        live = payloads[-1]
        assert live["dispatched"] is YES
        assert live["execution"]["primary"]["dispatched"] is YES
        assert live["execution"]["retry_safe"] is False


# ── gap D: replay guard snapshot, across a real transport ────────────────


class TestReplayGuardAcrossTransport:
    def test_unresolved_remote_write_blocks_the_next_mutation(
        self, tmp_path, monkeypatch
    ):
        """Two MCP calls over a real socket; the first loses its witness.

        The MCP process marks NOTHING - the mutation happened in the daemon
        - so an in-process scope cannot mask an empty error envelope here.
        The guard snapshot must be taken from the receipt AFTER the
        evidence was published onto it, or the second call replays an
        unresolved write.
        """
        from src.mcp_server import McpSessionServer
        from src.sdk.daemon_client import DaemonClient
        from src.sdk.daemon_server import DaemonServer

        session = _xdotool_session(tmp_path, monkeypatch, lose_witness=True)
        server = DaemonServer(session, runtime_dir=tmp_path / "rt", generation=1)
        server.start()
        client = DaemonClient(server.socket_path, timeout=5.0)
        client.handshake(10)
        mcp = McpSessionServer(client, tool_surface="agent")

        call = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "act",
                "arguments": {
                    "action": {"type": "click", "coords": {"x": 1, "y": 2}},
                    "mode": "best_effort",
                },
            },
        }
        try:
            first = mcp._call_tool(1, call["params"])
            second = mcp._call_tool(2, call["params"])
        finally:
            client.close()
            server.stop()
            session.close()

        def _payload(reply):
            for block in (reply.get("result") or {}).get("content", []):
                if block.get("type") == "text":
                    return json.loads(block["text"])
            raise AssertionError("no text payload")

        first_payload = _payload(first)
        assert first_payload["execution"]["retry_safe"] is False
        second_payload = _payload(second)
        assert "replay" in second_payload, (
            "an identical mutation was dispatched again over an unresolved "
            "remote write"
        )
        assert second_payload["replay"]["dispatched"] is False
        assert second_payload["execution"] == first_payload["execution"], (
            "the replay copy was frozen before the evidence was published "
            "onto the receipt, so a duplicate read as untouched"
        )

    def test_transport_failure_records_the_guard_snapshot(
        self, tmp_path, monkeypatch
    ):
        """The exceptional path, across the boundary it claims to preserve.

        The socket is cut while the click is in flight, so `client.process`
        RAISES: the MCP receipt is built in the exception handler and never
        gets a postcondition at all. Measured evidence is all it carries,
        and the guard must still be recorded from it - after publication -
        or the very next identical mutation replays an unresolved write.
        """
        import threading

        from src.backends.linux import _helpers
        from src.mcp_server import McpSessionServer
        from src.sdk.daemon_client import DaemonClient
        from src.sdk.daemon_server import DaemonServer
        from src.session import DesktopSession

        test_session = importlib.import_module("tests.test_session")

        class _Completed:
            returncode = 0
            stdout = ""
            stderr = ""

        monkeypatch.setattr(
            _helpers, "_run_timed_subprocess", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(
            _helpers, "_run_contained_helper", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        class _Backend(test_session.FakeBackend):
            def click_at(self, *_a: Any, **_k: Any) -> str:
                return self.click()

            def click(self, *_a: Any, **_k: Any) -> str:
                _helpers._xdotool("click", "1")
                time.sleep(0.5)
                return "xdotool"

        session = DesktopSession(
            _Backend(), tmp_path / "session", settle=0, annotate=False
        )
        server = DaemonServer(session, runtime_dir=tmp_path / "rt", generation=1)
        server.start()
        client = DaemonClient(server.socket_path, timeout=5.0)
        client.handshake(10)
        mcp = McpSessionServer(client, tool_surface="agent")
        params = {
            "name": "act",
            "arguments": {
                "action": {"type": "click", "coords": {"x": 1, "y": 2}},
                "mode": "best_effort",
            },
        }

        def _cut() -> None:
            import socket as _socket

            time.sleep(0.15)
            client._sock.shutdown(_socket.SHUT_RDWR)

        cutter = threading.Thread(target=_cut)
        cutter.start()
        try:
            first = mcp._call_tool(1, params)
            second = mcp._call_tool(2, params)
        finally:
            cutter.join()
            server.stop()
            session.close()

        def _payload(reply):
            for block in (reply.get("result") or {}).get("content", []):
                if block.get("type") == "text":
                    return json.loads(block["text"])
            raise AssertionError("no text payload")

        first_payload = _payload(first)
        assert first_payload["dispatched"] is UNKNOWN
        assert first_payload["execution"]["retry_safe"] is False
        second_payload = _payload(second)
        assert "replay" in second_payload, (
            "a receipt built in the exception handler recorded no guard "
            "snapshot, so the next identical mutation dispatched again"
        )
        assert second_payload["replay"]["dispatched"] is False
