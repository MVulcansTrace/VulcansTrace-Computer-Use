"""Effect-boundary coverage, fail-closed worker replies, and
capability provenance.

* The Linux process-launch sink is inside the generic
  post-invocation lifecycle, so an exception of ANY type raised after the
  child was created finalizes the permit ``may_have_applied`` and latches the
  operation before control escapes. ``OSError`` is not exempt: the sink cannot
  prove from an exception's class that no child was created, so the old "exec
  failed, no program ran" known zero is withdrawn and a failed spawn is
  unresolved whatever it raised. Two further Linux sinks that classified with
  a manual ``except Exception`` join the same lifecycle, so a ``BaseException``
  no longer leaves them to operation teardown.
* A worker reply is untrusted input. Decoding, envelope shape, id,
  status, outcome, execution evidence, effect parsing, restriction merge,
  authority merge and typed-result construction all run inside one fail-closed
  boundary, so a malformed reply to a mutating request never reaches the
  issuer as a clean, unrestricted operation.
* A continuation capability is admitted only if THIS operation minted
  it, unchanged field for field, over an effect row that exists.

The launch controls spawn a real child process: the marker it appends on disk
is the external effect, so a post-invocation failure is proven to follow a
real boundary crossing rather than a stub's opinion. The reply controls drive
the real ``A11yClient`` parsing path, not a reimplementation of it.

Failures here that are only about a missing symbol would be a bad candidate,
not a behavioural control: every assertion below is about permit, effect,
restriction or admission state. Not a live-desktop qualification.
"""

from __future__ import annotations

import shutil
import subprocess
from typing import Any, Dict, List, Optional

import pytest

from src.backends.linux import LinuxBackend, _helpers
from src.backends.linux.mutter_visual import MutterVisualSession, VisualSelectionError
from src.platform import a11y_client, authority
from src.platform.contracts import InputError, PlatformError, WorkerError
from src.platform.dispatch_scope import UNKNOWN, request_scope
from tests.authority_helpers import best_effort_operation
from tests.test_exact_authority_contract import _grant, _installed

REAL_POPEN = subprocess.Popen
TEXT = {"text": "authorized"}


# ---------------------------------------------------------------------------
# The Linux process-launch effect boundary
# ---------------------------------------------------------------------------

def _popen(behaviour):
    """``subprocess.Popen`` as the launch sink sees it, delegating to
    ``behaviour(real_popen, argv, kwargs)``."""
    def _replacement(argv, **kwargs):
        return behaviour(REAL_POPEN, argv, kwargs)
    return _replacement


def _ok(real, argv, kwargs):
    return real(argv, **kwargs)


def _exec_failed(real, argv, kwargs):
    """A spawn that raises ``OSError`` having created no child - what a
    genuine exec failure looks like from outside. From inside the sink it is
    indistinguishable from an ``OSError`` raised after a real spawn, which is
    exactly why the class cannot carry a known zero."""
    raise FileNotFoundError(2, "No such file or directory")


def _raise_after_child(exc: BaseException):
    """The real child is created and runs to completion - its marker on disk
    is the external effect - and only then does the wrapper raise."""
    def _behaviour(real, argv, kwargs):
        proc = real(argv, **kwargs)
        proc.wait()
        raise exc
    return _behaviour


def _raise_before_spawn(exc: BaseException):
    def _behaviour(real, argv, kwargs):
        raise exc
    return _behaviour


#: The lifecycle must not depend on any of these being named. Each is a
#: different family - a value error, a decode error, a lookup error, a
#: subprocess timeout, a plain runtime error, a BaseException that no
#: ``except Exception`` handler catches at all, and three ``OSError``
#: subclasses. The OSError entries are the point of the list: this sink used
#: to read that class as proof that exec failed and no child existed, so an
#: OSError raised AFTER a real spawn recorded a known zero over a child that
#: ran and left the operation open for a second launch.
ARBITRARY_POST_INVOCATION = [
    pytest.param(ValueError("injected post-invocation failure"), id="ValueError"),
    pytest.param(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
                 id="UnicodeDecodeError"),
    pytest.param(KeyError("injected lookup failure"), id="KeyError"),
    pytest.param(subprocess.TimeoutExpired(cmd="sh", timeout=0), id="TimeoutExpired"),
    pytest.param(RuntimeError("injected generic failure"), id="RuntimeError"),
    pytest.param(KeyboardInterrupt(), id="KeyboardInterrupt"),
    pytest.param(FileNotFoundError(2, "No such file or directory"), id="FileNotFoundError"),
    pytest.param(PermissionError(13, "Permission denied"), id="PermissionError"),
    pytest.param(OSError(5, "Input/output error"), id="OSError"),
]


def _marker_lines(marker) -> int:
    return len(marker.read_text().splitlines()) if marker.exists() else 0


@pytest.fixture
def backend(monkeypatch):
    """A Linux backend kept off the desktop inventory: what is under test is
    the authority state, not the host GUI."""
    monkeypatch.setattr(LinuxBackend, "list_desktop_windows", lambda self: [])
    return LinuxBackend()


def _launch_argv(tmp_path):
    marker = tmp_path / "child.marker"
    # Appends, so the line count independently proves how many real children
    # ran - one per admitted launch, and none after a latch.
    return marker, "/bin/sh", ["-c", f"echo child-ran >> {marker}"]


def test_a_successful_launch_is_applied_and_leaves_the_operation_open(
        backend, monkeypatch, tmp_path):
    marker, exe, arguments = _launch_argv(tmp_path)
    monkeypatch.setattr(subprocess, "Popen", _popen(_ok))
    with best_effort_operation("launch", {"exe": exe, "arguments": arguments}) as ctx:
        pid = backend.launch(exe, wait=0.0, arguments=arguments)
        assert isinstance(pid, int)
        # ``launch`` returns once the child exists, not once it has finished:
        # let the real child complete before reading its marker.
        backend._proc.wait(timeout=10)
        assert _marker_lines(marker) == 1                     # the real child ran
        assert ctx.execution.effects[0].outcome == authority.APPLIED
        assert ctx.execution.permits[0].open is False
        assert ctx.execution.restriction is None              # nothing unresolved
        assert authority.mutation_terminal() is False


def test_an_exec_failure_after_crossing_is_unresolved_because_the_sink_cannot_prove_no_child(
        backend, monkeypatch, tmp_path):
    """The known zero this sink used to claim is withdrawn. ``Popen`` raising
    ``OSError`` is not proof that exec failed and no program ran: the class is
    the same whether the spawn failed or something raised after a real child
    was created, and the sink holds nothing that distinguishes them. So a
    failed spawn is unresolved like any other exit - a conservative
    uncertainty in place of a confident ``not_applied`` that a probe showed
    being recorded over two children that ran."""
    marker, exe, arguments = _launch_argv(tmp_path)
    monkeypatch.setattr(subprocess, "Popen", _popen(_exec_failed))
    with best_effort_operation("launch", {"exe": exe, "arguments": arguments}) as ctx:
        with pytest.raises(OSError) as raised:
            backend.launch(exe, wait=0.0, arguments=arguments)
        assert not marker.exists()                            # no child was created
        # The OS diagnosis still reaches the caller intact...
        assert raised.value.errno == 2
        row = ctx.execution.effects[0]
        # ...but it is no longer promoted into an authority fact this sink
        # cannot prove, so the exit is unresolved like any other.
        assert row.outcome == authority.MAY_HAVE_APPLIED
        assert row.cause == "FileNotFoundError after invocation"
        assert ctx.execution.permits[0].open is False
        assert ctx.execution.restriction is not None
        assert authority.mutation_terminal() is True
        with pytest.raises(InputError) as refused:
            backend.launch(exe, wait=0.0, arguments=arguments)
        assert refused.value.outcome == "unknown"
        assert _marker_lines(marker) == 0


def test_an_oserror_after_a_real_child_never_reads_as_a_known_zero(
        backend, monkeypatch, tmp_path):
    """A permanent control. An ``OSError`` raised after the child
    ran used to be read as proof that no program ran: the row said
    ``not_applied`` under the cause "exec failed: no program ran", the
    operation stayed open, and a caller that caught the error launched again -
    two real children, one clean row, and an affirmatively false cause."""
    marker, exe, arguments = _launch_argv(tmp_path)
    calls = {"n": 0}

    def _oserror_after_child(real, argv, kwargs):
        proc = real(argv, **kwargs)
        proc.wait()
        calls["n"] += 1
        if calls["n"] == 1:
            raise PermissionError(13, "injected OSError after the child completed")
        return proc

    monkeypatch.setattr(subprocess, "Popen", _popen(_oserror_after_child))
    with best_effort_operation("launch", {"exe": exe, "arguments": arguments}) as ctx:
        with pytest.raises(PermissionError):
            backend.launch(exe, wait=0.0, arguments=arguments)
        assert _marker_lines(marker) == 1                 # the real child ran
        row = ctx.execution.effects[0]
        assert row.outcome == authority.MAY_HAVE_APPLIED   # never a known zero
        assert row.cause == "PermissionError after invocation"
        assert ctx.execution.closed is False
        assert ctx.execution.restriction is not None
        with pytest.raises(InputError) as refused:
            backend.launch(exe, wait=0.0, arguments=arguments)
        assert refused.value.outcome == "unknown"
        assert _marker_lines(marker) == 1                 # no second child ran
        assert len(ctx.execution.effects) == 1


def test_an_unresolvable_target_is_refused_before_crossing_and_stays_retryable(
        backend, monkeypatch, tmp_path):
    """The known zero survives - on evidence instead of an exception class.
    The sink resolves the target against the PATH the child would actually
    get, before it crosses, so nothing is spawned, the effect is a genuine
    ``not_applied`` and the operation stays open. This is the behaviour the
    withdrawn ``except OSError`` branch claimed without being able to prove."""
    attempts: List[Any] = []
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: attempts.append(a) or REAL_POPEN(*a, **k))
    missing = str(tmp_path / "definitely-not-installed")
    with best_effort_operation("launch", {"exe": missing, "arguments": []}) as ctx:
        with pytest.raises(FileNotFoundError):
            backend.launch(missing, wait=0.0, arguments=[])
        assert attempts == []                                   # never crossed
        row = ctx.execution.effects[0]
        assert row.outcome == authority.NOT_APPLIED
        assert row.cause == "executable not resolvable: no program ran"
        assert ctx.execution.permits[0].open is False
        assert ctx.execution.restriction is None                # no latch
        assert authority.mutation_terminal() is False
        # A known zero is retryable: the same grant still admits the launch.
        authority.require_effect(authority.PROCESS_LAUNCH,
                                 detail="subprocess.Popen", record=False)


def test_a_bare_name_the_child_could_not_resolve_is_also_refused_before_crossing(
        backend, monkeypatch, tmp_path):
    """The check is PATH-relative for a bare name, exactly as the child's own
    ``execvp`` would be - and it reads the PATH from the launch environment,
    not from an assumption about the parent's."""
    attempts: List[Any] = []
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: attempts.append(a) or REAL_POPEN(*a, **k))
    exe = "vtcu-r12-definitely-not-installed"
    assert shutil.which(exe) is None
    with best_effort_operation("launch", {"exe": exe, "arguments": []}) as ctx:
        with pytest.raises(FileNotFoundError):
            backend.launch(exe, wait=0.0, arguments=[])
        assert attempts == []
        assert ctx.execution.effects[0].outcome == authority.NOT_APPLIED
        assert ctx.execution.restriction is None


def test_an_empty_command_line_is_refused_instead_of_reaching_the_spawn(
        backend, monkeypatch, tmp_path):
    """``shlex.split`` of a blank exe yields no argv at all. There is nothing
    to resolve and nothing to spawn, so this is a pre-crossing refusal rather
    than an ``IndexError`` from inside the lifecycle."""
    attempts: List[Any] = []
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: attempts.append(a) or REAL_POPEN(*a, **k))
    with best_effort_operation("launch", {"exe": "   ", "arguments": None}) as ctx:
        with pytest.raises(FileNotFoundError):
            backend.launch("   ", wait=0.0)
        assert attempts == []
        assert ctx.execution.effects[0].outcome == authority.NOT_APPLIED
        assert ctx.execution.restriction is None


@pytest.mark.parametrize("exc", ARBITRARY_POST_INVOCATION)
def test_any_exception_after_the_child_ran_is_unresolved_and_latched_before_it_escapes(
        backend, monkeypatch, tmp_path, exc):
    marker, exe, arguments = _launch_argv(tmp_path)
    monkeypatch.setattr(subprocess, "Popen", _popen(_raise_after_child(exc)))
    with best_effort_operation("launch", {"exe": exe, "arguments": arguments}) as ctx:
        with pytest.raises(type(exc)):
            backend.launch(exe, wait=0.0, arguments=arguments)
        # The external effect is real and already happened.
        assert _marker_lines(marker) == 1
        # Uncertainty was finalized HERE, while the caller holds control -
        # not by operation closeout.
        assert ctx.execution.closed is False
        row = ctx.execution.effects[0]
        assert row.outcome == authority.MAY_HAVE_APPLIED
        assert row.cause == f"{type(exc).__name__} after invocation"
        assert ctx.execution.permits[0].open is False
        assert ctx.execution.restriction is not None
        assert ctx.execution.restriction["allow"] is None
        assert authority.mutation_terminal() is True


def test_a_wrapper_failure_before_spawn_is_unresolved_because_nothing_proves_no_child(
        backend, monkeypatch, tmp_path):
    """Deliberately conservative, and the reason the lifecycle cannot be a
    list of exception classes: nothing an exception carries proves whether a
    child was created, so an exit that crossed the boundary without
    establishing a result is unresolved even though no child exists."""
    marker, exe, arguments = _launch_argv(tmp_path)
    monkeypatch.setattr(subprocess, "Popen",
                        _popen(_raise_before_spawn(RuntimeError("wrapper failed before spawn"))))
    with best_effort_operation("launch", {"exe": exe, "arguments": arguments}) as ctx:
        with pytest.raises(RuntimeError):
            backend.launch(exe, wait=0.0, arguments=arguments)
        assert not marker.exists()
        assert ctx.execution.effects[0].outcome == authority.MAY_HAVE_APPLIED
        assert authority.mutation_terminal() is True


def test_a_caller_that_caught_the_failure_cannot_launch_again(
        backend, monkeypatch, tmp_path):
    marker, exe, arguments = _launch_argv(tmp_path)
    calls = {"n": 0}

    def _fail_once(real, argv, kwargs):
        proc = real(argv, **kwargs)
        proc.wait()
        calls["n"] += 1
        if calls["n"] == 1:
            raise ValueError("injected post-invocation failure")
        return proc

    monkeypatch.setattr(subprocess, "Popen", _popen(_fail_once))
    with best_effort_operation("launch", {"exe": exe, "arguments": arguments}) as ctx:
        with pytest.raises(ValueError):
            backend.launch(exe, wait=0.0, arguments=arguments)
        with pytest.raises(InputError) as refused:
            backend.launch(exe, wait=0.0, arguments=arguments)
        assert refused.value.outcome == "unknown"
        # Exactly one real child ran: the second launch refused before dispatch.
        assert _marker_lines(marker) == 1
        assert len(ctx.execution.effects) == 1


def test_a_different_mutation_channel_is_refused_after_an_unresolved_launch(
        backend, monkeypatch, tmp_path):
    """The latch is the operation's, not the launch sink's: another channel
    under the same grant is refused too."""
    marker, exe, arguments = _launch_argv(tmp_path)
    monkeypatch.setattr(subprocess, "Popen",
                        _popen(_raise_after_child(ValueError("injected"))))
    with best_effort_operation("launch", {"exe": exe, "arguments": arguments}) as ctx:
        with pytest.raises(ValueError):
            backend.launch(exe, wait=0.0, arguments=arguments)
        assert _marker_lines(marker) == 1
        for kind in (authority.KEYBOARD_KEY, authority.FOCUS_ACTIVATE, authority.PROCESS_LAUNCH):
            with pytest.raises(InputError) as refused:
                authority.require_effect(kind, detail="probe other channel", record=False)
            assert refused.value.outcome == "unknown"
        assert len(ctx.execution.effects) == 1


def test_closeout_is_not_the_first_discovery_of_launch_uncertainty(
        backend, monkeypatch, tmp_path):
    """The discovery used to be left to ``GrantExecution.close()``: the row
    read ``not_applied`` while the caller held control and only became
    ``may_have_applied`` at teardown, with the teardown's own cause. The
    sink's classification and cause must already be in place."""
    marker, exe, arguments = _launch_argv(tmp_path)
    monkeypatch.setattr(subprocess, "Popen",
                        _popen(_raise_after_child(ValueError("injected"))))
    with best_effort_operation("launch", {"exe": exe, "arguments": arguments}) as ctx:
        with pytest.raises(ValueError):
            backend.launch(exe, wait=0.0, arguments=arguments)
        while_caller_held_control = (
            ctx.execution.effects[0].outcome,
            ctx.execution.effects[0].cause,
            None if ctx.execution.restriction is None else dict(ctx.execution.restriction),
            ctx.execution.closed,
        )
    assert while_caller_held_control == (
        authority.MAY_HAVE_APPLIED, "ValueError after invocation",
        while_caller_held_control[2], False)
    assert while_caller_held_control[2] is not None
    # Closeout found nothing new, and did not overwrite the sink's cause.
    assert ctx.execution.effects[0].outcome == authority.MAY_HAVE_APPLIED
    assert ctx.execution.effects[0].cause == "ValueError after invocation"


# -- the two sinks that classified with a manual ``except Exception`` ----

def test_a_base_exception_during_the_clipboard_restore_is_finalized_before_it_escapes(
        monkeypatch):
    """The restore's own handler catches ``Exception``; a ``BaseException``
    used to escape with the cleanup permit open, leaving the finalize to
    operation teardown. This does not change the open clipboard residual:
    the restore still issues no ``mark()``."""
    with _installed(_grant(action_type="type_text")) as context:
        write = authority.require_effect(authority.CLIPBOARD_WRITE,
                                         detail="xclip -loops 1", material={"text": "ORIGINAL"})
        write.applied()
        write.acquired("clipboard", "clipboard", state="ORIGINAL", preimage="ORIGINAL")
        monkeypatch.setattr(_helpers, "_clipboard_ownership_state",
                            lambda: authority.resource_unowned())

        def _interrupted(*args, **kwargs):
            raise KeyboardInterrupt()
        monkeypatch.setattr(subprocess, "Popen", _interrupted)

        with pytest.raises(KeyboardInterrupt):
            _helpers._restore_clipboard_text("ORIGINAL")
        row = context.execution.effects[-1]
        assert row.kind == authority.CLIPBOARD_RESTORE
        assert row.outcome == authority.MAY_HAVE_APPLIED
        assert context.execution.closed is False
        assert authority.mutation_terminal() is True


def test_a_base_exception_from_the_broker_keyboard_reply_is_finalized_before_it_escapes():
    session = MutterVisualSession.__new__(MutterVisualSession)
    session._input_unknown = False
    session._milliseconds = lambda: None

    def _interrupted(owner, method, arguments):
        raise KeyboardInterrupt()
    session._json = _interrupted

    with _installed(_grant(operation="compositor_key")) as context:
        with pytest.raises(KeyboardInterrupt):
            session._keyboard_rpc("owner", "Key", ("binding", "token", "Escape"))
        row = context.execution.effects[-1]
        assert row.kind == authority.COMPOSITOR_KEY
        assert row.outcome == authority.MAY_HAVE_APPLIED
        assert context.execution.closed is False
        assert authority.mutation_terminal() is True


def test_an_ordinary_broker_failure_keeps_its_typed_reply_and_classification():
    """Discrimination for the control above: the ``Exception`` path is
    unchanged, so the lifecycle addition moved no existing classification."""
    session = MutterVisualSession.__new__(MutterVisualSession)
    session._input_unknown = False
    session._milliseconds = lambda: None

    def _lost(owner, method, arguments):
        raise RuntimeError("broker reply lost")
    session._json = _lost

    with _installed(_grant(operation="compositor_key")) as context:
        with pytest.raises(VisualSelectionError) as raised:
            session._keyboard_rpc("owner", "Key", ("binding", "token", "Escape"))
        assert raised.value.outcome == "unknown"
        assert context.execution.effects[-1].outcome == authority.MAY_HAVE_APPLIED
        assert session._input_unknown is True


def test_a_clean_broker_decline_stays_clean_and_unlatched():
    """The lifecycle must not turn a provider decline into uncertainty."""
    session = MutterVisualSession.__new__(MutterVisualSession)
    session._input_unknown = False
    session._milliseconds = lambda: None
    session._json = lambda owner, method, arguments: {
        "outcome": "not_applied", "code": "lease_expired", "message": "lease expired"}

    with _installed(_grant(operation="compositor_key")) as context:
        with pytest.raises(VisualSelectionError):
            session._keyboard_rpc("owner", "Key", ("binding", "token", "Escape"))
        assert context.execution.effects[-1].outcome == authority.NOT_APPLIED
        assert context.execution.restriction is None
        assert authority.mutation_terminal() is False


# ---------------------------------------------------------------------------
# The fail-closed worker reply boundary
# ---------------------------------------------------------------------------

def _reply_client(replies: List[Optional[str]], state: Dict[str, int]):
    """A client whose transport hands back ``replies`` in order, following the
    convention of ``tests/test_b4_repair11_consumable_continuation.py``: the
    real ``_call_once`` parsing path, only the pipe is a seam."""
    client = a11y_client.A11yClient.__new__(a11y_client.A11yClient)
    client._proc = type("P", (), {
        "stdin": type("S", (), {"write": lambda self, d: None,
                                "flush": lambda self: None})(),
        "poll": lambda self: None,
    })()
    client._generation = 3
    client._request_counter = 0
    client._request_focus_journal = lambda: None
    client._diagnostic = lambda message: message

    def _terminate():
        state["terminated"] += 1
    client._terminate = _terminate
    queue = list(replies)
    client._queue_get = lambda timeout: queue.pop(0) if queue else None
    return client


def _drive(replies: List[Optional[str]], *, read_only: bool = False) -> Dict[str, Any]:
    """One request through the real reply path, reporting what the issuer is
    left holding: the exception that reached it, its restriction, and whether
    a further mutation is admitted."""
    state = {"terminated": 0}
    client = _reply_client(replies, state)
    row: Dict[str, Any] = {}
    with request_scope() as scope:
        with _installed(_grant(action_type="press_key")) as context:
            escaped: Optional[BaseException] = None
            returned: Any = None
            try:
                returned = client._call_once("backend_call", {"method": "click"}, 10,
                                             read_only=read_only)
            except BaseException as exc:                    # noqa: BLE001
                escaped = exc
            row["escaped"] = f"{type(escaped).__name__}: {escaped}" if escaped else None
            row["typed"] = isinstance(escaped, PlatformError)
            row["returned"] = returned
            row["restriction"] = (None if context.execution.restriction is None
                                  else dict(context.execution.restriction))
            row["remote_lost"] = context.remote_lost
            row["terminated"] = state["terminated"] > 0
            second: Optional[str] = None
            try:
                permit = authority.require_effect(authority.KEYBOARD_KEY,
                                                  detail="probe second mutation", record=False)
                assert permit is None
            except BaseException as exc:                    # noqa: BLE001
                second = f"{type(exc).__name__}"
            row["second_mutation_refused"] = second is not None
            row["second_mutation_refusal"] = second
        row["primary_evidence"] = scope.evidence().primary
    return row


#: Replies the issuer must never see as clean: the envelope is unusable, the
#: reply's own verdict cannot be read, or its authority report cannot be
#: parsed. Each is treated as remotely unresolved and latches the operation
#: before control is restored. The reviewer's exact object-shaped reply is one
#: entry among them - the boundary is a property of the reply path, not of
#: that shape.
UNTRUSTWORTHY_REPLIES = [
    pytest.param("[1, 2, 3]", id="non-object-list"),
    pytest.param("42", id="non-object-number"),
    pytest.param('"a bare string"', id="non-object-string"),
    pytest.param("null", id="non-object-null"),
    pytest.param("{not json at all", id="invalid-json"),
    pytest.param('{"status": "error", "outcome": "unknown"}', id="missing-id"),
    pytest.param('{"id": "999", "status": "error", "outcome": "unknown"}', id="wrong-id"),
    pytest.param('{"id": "0", "status": "error", "outcome": "unknown"}', id="stale-id"),
    pytest.param('{"id": "1", "status": ["error"]}', id="malformed-status-list"),
    pytest.param('{"id": "1", "status": 7}', id="malformed-status-number"),
    pytest.param('{"id": "1", "status": "error", "outcome": ["a", "b"], "execution": "x",'
                 ' "authority_effects": "scalar", "authority_restriction": 7}',
                 id="reviewer-object-shaped-reply"),
    pytest.param('{"id": "1", "status": "error", "outcome": {"a": 1}}', id="outcome-object"),
    pytest.param('{"id": "1", "status": "error", "outcome": 7}', id="outcome-invalid-scalar"),
    pytest.param('{"id": "1", "status": "error", "outcome": "unknown",'
                 ' "authority_effects": "scalar"}', id="malformed-authority-effects-scalar"),
    pytest.param('{"id": "1", "status": "error", "outcome": "unknown",'
                 ' "authority_effects": {"a": 1}}', id="malformed-authority-effects-object"),
    pytest.param('{"id": "1", "status": "error", "outcome": "unknown",'
                 ' "authority_effects": [{"kind": "atspi.text"}, "not-a-row"]}',
                 id="malformed-authority-effects-row"),
    pytest.param('{"id": "1", "status": "error", "outcome": "unknown",'
                 ' "authority_restriction": 7}', id="malformed-authority-restriction"),
    pytest.param('{"id": "1", "status": "error", "outcome": "unknown",'
                 ' "authority_restriction": {"cause": "x", "allow": 7}}',
                 id="malformed-restriction-allow"),
    pytest.param('{"id": "1", "status": "error", "outcome": ["a"], "execution": "x",'
                 ' "authority_effects": 7, "authority_restriction": [1, 2]}',
                 id="several-malformed-fields-at-once"),
]

#: Replies that are routable and whose authority fields ARE trustworthy, but
#: whose ``execution`` witness cannot be read - or which carry no outcome
#: label at all. These must not throw raw, and must not be latched as lost:
#: the worker's own verdict stands, and a parent that overrode an ``unknown``
#: with a terminal latch would destroy the one-shot continuation an
#: unverified focus leaves. What they must not do is collapse the
#: unestablished invocation to a known NO.
UNREADABLE_WITNESS_REPLIES = [
    pytest.param('{"id": "1", "status": "error", "outcome": null}', id="no-outcome-label"),
    pytest.param('{"id": "1", "status": "error", "outcome": "unknown", "execution": "x"}',
                 id="malformed-execution"),
    pytest.param('{"id": "1", "status": "error", "outcome": "unknown", "execution": [1]}',
                 id="malformed-execution-list"),
]

ALL_MALFORMED_REPLIES = UNTRUSTWORTHY_REPLIES + UNREADABLE_WITNESS_REPLIES


@pytest.mark.parametrize("reply", UNTRUSTWORTHY_REPLIES)
def test_an_untrustworthy_reply_to_a_mutating_request_never_reaches_the_issuer_clean(reply):
    row = _drive([reply])
    # A typed failure, never a raw parser or type error.
    assert row["escaped"] is not None, row
    assert row["typed"], f"a raw exception reached the issuer: {row['escaped']}"
    # The operation is restricted before the issuer regains control, and a
    # further mutation under it is refused.
    assert row["restriction"] is not None, row
    assert row["second_mutation_refused"], row


@pytest.mark.parametrize("reply", UNREADABLE_WITNESS_REPLIES)
def test_an_unreadable_witness_is_preserved_as_unknown_and_not_latched_as_lost(reply):
    """Discrimination for the group above: a reply whose authority fields are
    trustworthy is processed normally. Its unreadable ``execution`` witness
    keeps the invocation UNKNOWN rather than collapsing it to a known NO, and
    the worker's own verdict is not overridden by a terminal latch."""
    row = _drive([reply])
    assert row["escaped"] is not None, row
    assert row["typed"], f"a raw exception reached the issuer: {row['escaped']}"
    assert row["primary_evidence"] is UNKNOWN, row
    assert row["remote_lost"] is None, row
    assert row["restriction"] is None, row
    assert row["second_mutation_refused"] is False, row


@pytest.mark.parametrize("reply", ALL_MALFORMED_REPLIES)
def test_a_malformed_reply_to_a_read_only_request_raises_typed_without_a_lost_latch(reply):
    """A genuinely non-mutating call keeps its own contract: the boundary
    preserves its evidence and never applies the lost-reply latch, because
    nothing crossed that a restriction would have to cover. The failure is
    still typed, never a raw parser exception.

    A malformed ``authority_restriction`` still fail-closes through
    ``authority.merge_restriction``, which does not
    distinguish read-only callers, so the restriction itself is not asserted
    here - only that this boundary did not latch it."""
    row = _drive([reply], read_only=True)
    assert row["escaped"] is not None, row
    assert row["typed"], f"a raw exception reached the issuer: {row['escaped']}"
    assert row["remote_lost"] is None, row


def test_a_valid_error_reply_keeps_its_own_outcome_and_is_not_forced_unresolved():
    """Discrimination for the matrix above: a well-formed reply is processed
    normally, so the boundary is not a blanket latch."""
    row = _drive(['{"id": "1", "status": "error", "outcome": "not_applied",'
                  ' "error": "the provider declined", "execution":'
                  ' {"primary": {"dispatched": false}, "auxiliary": {"dispatched": false}}}'])
    assert row["escaped"] is not None and row["typed"]
    assert row["remote_lost"] is None                       # the reply was readable
    assert row["restriction"] is None                       # the worker latched nothing
    assert row["second_mutation_refused"] is False          # and nothing here latched it


def test_a_valid_success_reply_returns_its_result_unchanged():
    row = _drive(['{"id": "1", "status": "ok", "result": {"value": 7},'
                  ' "authority_effects": [{"kind": "atspi.text", "outcome": "applied"}]}'])
    assert row["escaped"] is None, row
    assert row["returned"]["value"] == 7
    assert row["returned"]["worker_generation"] == 3
    assert row["restriction"] is None
    assert row["second_mutation_refused"] is False


def test_a_valid_reply_that_reports_its_own_restriction_is_still_honoured():
    row = _drive(['{"id": "1", "status": "error", "outcome": "unknown",'
                  ' "error": "focus unverified",'
                  ' "authority_restriction": {"cause": "worker latched", "allow": null}}'])
    assert row["typed"] and row["escaped"] is not None
    assert row["restriction"] is not None
    assert "worker latched" in row["restriction"]["cause"]
    assert row["remote_lost"] is None                       # readable, so not "lost"
    assert row["second_mutation_refused"]


def test_a_stale_reply_latches_and_a_later_fresh_reply_does_not_restore_authority():
    """A late reply for another request is rejected and latches the
    operation. A well-formed reply obtained afterwards does not silently
    replay authority back: the restriction only ever narrows."""
    state = {"terminated": 0}
    client = _reply_client(['{"id": "77", "status": "ok", "result": {}}',
                            '{"id": "2", "status": "ok", "result": {"value": 1}}'], state)
    with request_scope():
        with _installed(_grant(action_type="press_key")) as context:
            with pytest.raises(WorkerError):
                client._call_once("backend_call", {"method": "click"}, 10, read_only=False)
            assert context.remote_lost == "worker_reply_id_mismatch"
            assert context.execution.restriction is not None
            assert context.execution.restriction["allow"] is None
            assert state["terminated"] > 0
            # The next request is answered by a well-formed reply carrying the
            # right id. It returns its result and restores no authority.
            result = client._call_once("backend_call", {"method": "click"}, 10, read_only=False)
            assert result["value"] == 1
            assert context.execution.restriction is not None
            assert context.execution.restriction["allow"] is None
            with pytest.raises(InputError):
                authority.require_effect(authority.KEYBOARD_KEY, detail="probe", record=False)


def test_a_worker_that_dies_mid_reply_leaves_the_mutating_request_unresolved():
    row = _drive([None])
    assert row["typed"] and row["escaped"] is not None
    assert row["remote_lost"] in ("worker_died_before_reply", "worker_reply_timed_out")
    assert row["restriction"] is not None
    assert row["terminated"]
    assert row["second_mutation_refused"]


# ---------------------------------------------------------------------------
# Capability originating-row provenance
# ---------------------------------------------------------------------------

def _originating_focus_row() -> None:
    """The effect row a real continuation originates from: an AT-SPI focus
    that was dispatched and never read back. ``atspi.py`` mints over exactly
    such a row."""
    authority.require_effect(authority.ATSPI_FOCUS, detail="probe focus").applied(
        "probe: dispatched, never read back")


def _arm(obj: str) -> None:
    authority.continuation_capability(
        authority.ATSPI_TEXT, authority.CHANNEL_DIRECT_EDITABLE_TEXT, obj,
        "probe focus unverified")


def _direct(**kw: Any) -> Any:
    return authority.require_effect(
        authority.ATSPI_TEXT, detail="EditableText.set_text_contents",
        channel=authority.CHANNEL_DIRECT_EDITABLE_TEXT, material=TEXT, **kw)


@pytest.fixture
def armed():
    with _installed(_grant(action_type="enter_text")) as context:
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            _originating_focus_row()
            _arm(authority.resolved_object_now())
            yield context


def _allow_shaped_like(context, obj: str, **overrides: Any) -> Dict[str, Any]:
    """An allowance carrying every binding the refusal checks, so only
    provenance can tell it from a minted capability."""
    allow = {
        "kind": authority.ATSPI_TEXT,
        "channel": authority.CHANNEL_DIRECT_EDITABLE_TEXT,
        "object": obj,
        "grant_id": context.grant.grant_id,
        "plan_index": context.plan_index,
        "material_sha256": authority._material_digest(authority.bound_material_now(context)),
        "origin_sequence": 999,
        "capability_id": "fabricated-never-minted",
    }
    allow.update(overrides)
    return allow


def test_a_fabricated_capability_is_refused_however_well_its_bindings_match():
    with _installed(_grant(action_type="enter_text")) as context:
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            obj = authority.resolved_object_now()
            authority.merge_restriction(
                {"cause": "synthetic worker restriction",
                 "allow": _allow_shaped_like(context, obj)})
            with pytest.raises(InputError) as refused:
                _direct()
            assert refused.value.outcome == "unknown"
            assert "never minted" in str(refused.value)
            assert authority.mutation_terminal() is False   # the allowance is still there
            assert context.execution.effects == []          # and it admitted nothing


def test_a_fabricated_origin_sequence_is_refused():
    with _installed(_grant(action_type="enter_text")) as context:
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            _originating_focus_row()
            obj = authority.resolved_object_now()
            authority.merge_restriction(
                {"cause": "synthetic", "allow": _allow_shaped_like(
                    context, obj, origin_sequence=4242)})
            with pytest.raises(InputError) as refused:
                _direct()
            assert "never minted" in str(refused.value)
            assert len(context.execution.effects) == 1      # only the focus row


def test_a_real_capability_copied_onto_a_restriction_without_its_row_is_refused():
    """The capability was genuinely minted, so its id is in the registry; what
    is copied is a mutation of it. Provenance is the allowance as minted, not
    the id alone."""
    with _installed(_grant(action_type="enter_text")) as context:
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            _originating_focus_row()
            obj = authority.resolved_object_now()
            _arm(obj)
            minted = dict(context.execution.restriction["allow"])
            # Consume nothing: re-latch with the same id but a row that does
            # not exist, as a merge that copied the capability would.
            copied = {**minted, "origin_sequence": 999}
            authority.restrict_execution("probe copied capability", allow=copied)
            with pytest.raises(InputError) as refused:
                _direct()
            assert refused.value.outcome == "unknown"
            assert context.execution.effects[-1].kind == authority.ATSPI_FOCUS


def test_a_stale_capability_from_another_grant_is_refused():
    with _installed(_grant(action_type="enter_text")) as first:
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            _originating_focus_row()
            _arm(authority.resolved_object_now())
            carried = dict(first.execution.restriction["allow"])

    with _installed(_grant(action_type="enter_text")) as second:
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            _originating_focus_row()
            assert second.grant.grant_id != carried["grant_id"]
            authority.restrict_execution("probe stale capability", allow=carried)
            with pytest.raises(InputError) as refused:
                _direct()
            assert refused.value.outcome == "unknown"
            # The registry is per-execution, so the other grant's capability
            # is not merely mismatched - it was never minted here.
            assert carried["capability_id"] not in second.execution.minted_capabilities


def test_a_stale_capability_from_another_plan_step_is_refused(armed):
    armed.plan_index = 1
    with pytest.raises(InputError) as refused:
        _direct()
    assert "another plan step" in str(refused.value)


def test_a_minted_capability_over_a_real_row_is_consumed_exactly_once(armed):
    """The positive control: provenance enforcement admits what production
    mints, once, and stays terminal afterwards."""
    assert armed.execution.minted_capabilities                # a registry entry exists
    capability_id = armed.execution.restriction["allow"]["capability_id"]
    minted = armed.execution.minted_capabilities[capability_id]
    origin = minted["origin_sequence"]
    assert any(row.sequence == origin for row in armed.execution.effects)

    _direct(record=False)                                     # a dry check consumes nothing
    permit = _direct()
    permit.applied()
    with pytest.raises(InputError) as refused:
        _direct()                                             # replay after consumption
    assert refused.value.outcome == "unknown"
    assert authority.mutation_terminal() is True


def test_a_capability_with_no_originating_row_is_not_consumable():
    """With no recorded effect there is no row for a
    continuation to originate from, so nothing consumable is minted and the
    operation is mutation-terminal instead. This is the case the earlier
    fixtures modelled and production never produces."""
    with _installed(_grant(action_type="enter_text")) as context:
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            assert context.execution.effects == []
            _arm(authority.resolved_object_now())
            assert context.execution.restriction is not None
            assert context.execution.restriction["allow"] is None
            assert context.execution.minted_capabilities == {}
            assert authority.mutation_terminal() is True
            with pytest.raises(InputError):
                _direct()


def test_provenance_does_not_weaken_the_one_shot_race(armed):
    """The concurrency property survives provenance enforcement:
    racing consumers still obtain exactly one permit."""
    import contextvars
    import threading

    contexts = [contextvars.copy_context() for _ in range(16)]
    barrier = threading.Barrier(len(contexts))
    won: List[Any] = []
    refused: List[BaseException] = []
    lock = threading.Lock()

    def race() -> None:
        barrier.wait()
        try:
            permit = contexts.pop().run(_direct)
        except BaseException as exc:                          # noqa: BLE001
            with lock:
                refused.append(exc)
            return
        with lock:
            won.append(permit)

    threads = [threading.Thread(target=race) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(won) == 1
    assert len(refused) == 15
    assert all(isinstance(exc, InputError) for exc in refused)
    assert authority.mutation_terminal() is True
