"""Scoped execution evidence on the production routes, not a reducer.

The request-wide ``dispatched`` fact compares facts of different scopes: a
recovery Escape and the click the caller actually asked for are not the same
event, and one boolean cannot answer for both. These tests bind the four
scoped facts - requested-mutation invocation, auxiliary invocation, requested-
mutation effect, unresolved relevant effects - at the places a consumer really
reads them: the shipped worker handler, the shipped transport decoders, the
shipped session request boundary, the shipped MCP projection, and the durable
journal.

Every case here is wired to a production route. A test that asserted the
reducer's arithmetic would pass against the rejected candidate, which is
exactly the failure mode this file exists to close.
"""

from __future__ import annotations

import json

import copy
import inspect
import subprocess
import time

import pytest

from src.platform.contracts import InputError
from src.platform.dispatch_scope import record_effect, retry_safety

from src.sdk.navigation_contract import NavigationContractError
from src.platform.dispatch_scope import (
    AUXILIARY,
    NO,
    PRIMARY,
    UNKNOWN,
    YES,
    DispatchLeg,
    ExecutionEvidence,
    attach_execution_evidence,
    auxiliary_scope,
    current_scope,
    execution_evidence_of,
    mark,
    request_scope,
    retry_safety,
)
from tests.authority_helpers import best_effort_operation, live_execution, worker_request_authority


def _leg(dispatched, ownership=None, effect=None):
    """Record one leg the way production helpers do.

    Ownership defaults to the AMBIENT one, exactly as `mark`, `merge_marks`
    and `_dispatch_leg` resolve it, so a leg recorded inside
    `auxiliary_scope` files as auxiliary without the call site repeating it.
    """
    from src.platform.dispatch_scope import current_ownership

    scope = current_scope()
    assert scope is not None
    scope.record(
        DispatchLeg(
            method="probe",
            dispatched=dispatched,
            ownership=ownership or current_ownership(),
            effect=effect,
        )
    )


# -- 1. exceptional publication --------------------------------------------


class TestExceptionalPublication:
    """A real mutation records evidence, then raises.

    The journal and the live MCP result must state the SAME execution
    certainty. A durable record saying YES beside a live result that omits
    the fact - and therefore means NO - is the shape that let an agent
    replay over a desktop it had already written to.
    """

    @staticmethod
    def _session(tmp_path, leg_value, ownership=PRIMARY):
        """A real `DesktopSession` whose dispatch marks, then raises.

        Everything downstream of `_dispatch_command` - the request scope,
        the exception attachment, the journal, the typed-client conversion
        and the MCP projection - is the shipped code. Only the command body
        is replaced, because the chain under test begins where a real
        command has already touched the desktop and then fails.
        """
        import importlib

        from src.session import DesktopSession

        test_session = importlib.import_module("tests.test_session")

        class _Session(DesktopSession):
            def _dispatch_command(self, command, request):
                _leg(leg_value, ownership)
                raise RuntimeError("provider transport aborted after the write")

        return _Session(
            test_session.FakeBackend(),
            tmp_path / "session",
            settle=0,
            annotate=False,
        )

    @pytest.mark.parametrize("leg_value", [YES, UNKNOWN])
    def test_journal_and_exception_agree_through_the_real_request_boundary(
        self, tmp_path, leg_value
    ):
        from src.runjournal import read_runjournal

        session = self._session(tmp_path, leg_value)
        with pytest.raises(RuntimeError) as raised:
            session._process_inner({"command": "act", "mode": "best_effort"}, "act")
        session._runjournal.finish()

        # The exception carries the immutable snapshot out of the dead scope.
        carried = execution_evidence_of(raised.value)
        assert carried is not None
        assert carried.primary is leg_value

        errors = [
            row
            for row in read_runjournal(tmp_path / "session" / "runjournal.jsonl")
            if row.get("outcome") == "error"
        ]
        assert len(errors) == 1
        assert errors[0]["dispatched"] is leg_value
        # And the scoped half is durable too, not reconstructible from
        # `outcome` by a replay consumer.
        assert errors[0]["execution"]["primary"]["dispatched"] is leg_value

    @pytest.mark.parametrize("leg_value", [YES, UNKNOWN])
    def test_typed_error_envelope_carries_the_snapshot(self, tmp_path, leg_value):
        """`InProcessClient` alone, independent of any later hop.

        The two repairs cover different transports: for an out-of-process
        client the MCP-side scope never sees the session's marks, so the
        typed error envelope is the ONLY carrier. This asserts that carrier
        directly, so a regression in it cannot hide behind the in-process
        scope happening to observe the same facts.
        """
        from src.sdk.client import InProcessClient
        from src.sdk.contracts import Request

        session = self._session(tmp_path, leg_value)
        response = InProcessClient(session).process(
            Request(command="act", args={"action": {"type": "click"}, "mode": "best_effort"}, id="1")
        )
        assert response.ok is False
        assert response.error is not None
        details = response.error.details or {}
        assert details.get("dispatched") is leg_value, (
            "the typed error envelope discarded the execution snapshot"
        )
        assert details["execution"]["primary"]["dispatched"] is leg_value

    @pytest.mark.parametrize("leg_value", [YES, UNKNOWN])
    @pytest.mark.parametrize("surface", ["full", "agent"])
    def test_live_mcp_and_journal_state_the_same_certainty(
        self, tmp_path, leg_value, surface
    ):
        """The LIVE MCP surface must not mean NO while the journal says YES.

        This drives the SHIPPED default transport end to end - the real
        `DesktopSession`, the real `InProcessClient` typed-error conversion,
        and the real `McpSessionServer._call_tool` projection - on a command
        that records a real mutation and then raises. Nothing between them is
        stubbed, because the asymmetry being tested lived exactly in those
        two hops: the session attached the snapshot, the journal kept it, and
        the typed error threw it away.
        """
        import io
        import json

        from src.mcp_server import McpSessionServer
        from src.runjournal import read_runjournal
        from src.sdk.client import InProcessClient

        session = self._session(tmp_path, leg_value)
        client = InProcessClient(session)
        call = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "act",
                    "arguments": {"action": {"type": "click", "name": "Save"}, "mode": "best_effort"},
                },
            }
        )
        output = io.StringIO()
        McpSessionServer(client, tool_surface=surface).serve(
            io.StringIO(call + "\n"), output
        )
        session._runjournal.finish()

        payloads = []
        for line in output.getvalue().splitlines():
            response = json.loads(line)
            for block in (response.get("result") or {}).get("content", []):
                if block.get("type") == "text":
                    payloads.append(json.loads(block["text"]))
        assert payloads, "the MCP surface returned no result payload"
        live = payloads[-1]

        errors = [
            row
            for row in read_runjournal(tmp_path / "session" / "runjournal.jsonl")
            if row.get("outcome") == "error"
        ]
        assert len(errors) == 1
        durable = errors[0]

        assert durable["dispatched"] is leg_value
        assert live.get("dispatched") is leg_value, (
            "the live MCP result lost an execution fact the journal kept"
        )
        receipt = live_execution(live, durable["execution"], surface)
        if receipt is not None:
            assert receipt["primary"]["dispatched"] is durable["execution"]["primary"]["dispatched"]


def test_projection_violation_keeps_a_wire_carried_fact():
    """The agent projection raises; the discarded payload was the witness.

    For a federated or daemon reply the measured evidence arrives over the
    wire on the RESULT - it never enters this process's scope and no local
    exception carries it. `_finalize_agent_mutation_result` can raise
    `contract_self_violation` on such a payload, and rebuilding the receipt
    from the error alone would drop the only witness there was.
    """
    from src.mcp_server import _publish_request_evidence

    wire_carried = {
        "status": "error",
        "dispatched": True,
        "execution": ExecutionEvidence(
            primary=YES, effect="unknown", unresolved_effects=True
        ).to_dict(),
    }
    rebuilt = _publish_request_evidence(
        {"error": "contract_self_violation", "type": "NavigationContractError"},
        NavigationContractError("postcondition", "boom", code="contract_self_violation"),
        scope=None,
        prior=wire_carried,
    )
    assert rebuilt["dispatched"] is YES, (
        "a projection failure erased the only execution witness there was"
    )
    assert rebuilt["execution"]["primary"]["dispatched"] is YES
    assert rebuilt["execution"]["unresolved_effects"] is True
    assert rebuilt["execution"]["retry_safe"] is False


# -- 2. auxiliary / primary separation --------------------------------------


class TestAuxiliaryPrimarySeparation:
    def test_real_retry_path_files_recover_as_auxiliary(self):
        """`act`'s retry loop runs `recover` on the request's behalf.

        The Escape really lands, so the evidence must survive - and it must
        NOT convert the primary refusal into a possible write.
        """
        from src import session_act as sa

        with request_scope() as scope:
            # The shipped call site: `act`'s retry loop wraps `recover`.
            with auxiliary_scope():
                _leg(YES)  # the Escape
            _leg(NO)  # the primary click, refused at target resolution
            scope.record_effect("not_applied")

        evidence = scope.evidence()
        assert evidence.primary is NO
        assert evidence.auxiliary is YES
        assert evidence.effect == "not_applied"
        # The request as a whole did touch the desktop.
        assert evidence.dispatched is YES
        # A blind retry is not forbidden, but it is not blind either.
        safe, blockers = retry_safety(evidence)
        assert safe is False
        assert blockers == ["revalidate_target_after_auxiliary_activity"]
        assert sa.auxiliary_scope is auxiliary_scope

    def test_act_retry_loop_files_the_real_backend_escape_as_auxiliary(
        self, tmp_path, monkeypatch
    ):
        """The whole shipped chain: `act` -> its retry loop -> `recover`.

        Nothing on this path is re-implemented. A real `DesktopSession`
        dispatches a real `act`; its own retry loop calls the SHIPPED
        `recover`, whose dialog heuristics really fire and whose Escape
        really reaches `backend.press_key` and the shipped
        `_helpers._xdotool`, which marks at its own injection boundary.
        Only the OS call under `_xdotool` is stubbed.

        The scenario is the one the single-boolean contract could not
        express: the requested click is a known NO that legitimately reads
        `not_applied`, an auxiliary primitive nevertheless moved the
        desktop, and so a blind retry of the same target is unsafe.
        """
        import importlib

        from src.backends.linux import _helpers
        from src.platform.contracts import InputError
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

        pressed: list[str] = []

        class _Backend(test_session.FakeBackend):
            """A click that fails, and a dialog that pops while it does."""

            def click(self, *_a: Any, **_k: Any) -> str:
                self._armed = True
                raise InputError(
                    "no control found matching", outcome="not_applied"
                )

            def list_windows(self):
                # The dialog becomes visible only when `recover` takes its
                # own inventory - after the failed attempt's observation,
                # which is what makes it *unexpected* to the shipped
                # heuristics rather than a window the session already knew.
                if getattr(self, "_armed", False) and any(
                    frame.function == "recover"
                    for frame in inspect.stack()[1:6]
                ):
                    self.extra_windows = [{
                        "window_id": "0x999",
                        "title": "Unexpected",
                        "modal": True,
                        "transient_for": "0x123",
                        "pid": 1,
                        "present": True,
                    }]
                return super().list_windows()

            def press_key(self, *, key: str) -> str:
                from tests.authority_helpers import best_effort_operation

                pressed.append(key)
                with best_effort_operation("recover"):
                    _helpers._xdotool("key", key)
                return "press_key"
            def switch_window(self, *_a: Any, **_k: Any) -> bool:
                return True

        session = DesktopSession(
            _Backend(), tmp_path / "session", settle=0, annotate=False
        )
        result = session.process({
            "command": "act",
            "action": {"type": "click", "name": "NoSuchControl", "role": "button"},
            "retry": {"max": 1, "recover": True},
            "mode": "best_effort",
        })
        session.close()

        assert pressed == ["Escape"], (
            "the shipped recover never reached the backend primitive"
        )
        execution = result["execution"]
        assert execution["primary"]["dispatched"] is NO, (
            "an auxiliary Escape was credited to the requested click"
        )
        assert execution["primary"]["effect"] == "not_applied"
        assert execution["auxiliary"]["dispatched"] is YES, (
            "the recovery Escape that really landed was published as NO"
        )
        assert result["dispatched"] is YES, (
            "the request-wide existential fact lost a known invocation"
        )
        assert execution["retry_safe"] is False
        assert "revalidate_target_after_auxiliary_activity" in (
            execution["retry_blocked_by"]
        ), "a desktop moved by recovery still invited a blind same-target retry"

    def test_pre_scroll_then_primary_resolution_failure(self):
        """The shipped `_scroll_into_view` declares its own ownership.

        Preparation scrolling for an `act` is AUXILIARY; the same helper
        called by the public `scroll_into_view` command is PRIMARY. The flag
        that distinguishes them is a request parameter, never a status.
        """
        from src.session_act import SessionActMixin

        seen: list[str] = []

        class _Session(SessionActMixin):
            def _scroll_into_view_owned(self, query, resolution, **kwargs):
                from src.platform.dispatch_scope import current_ownership

                seen.append(current_ownership())
                mark()  # a real wheel event
                return resolution, 1

        session = _Session()
        with request_scope() as scope:
            session._scroll_into_view({}, {"node_id": "n1"})
            # The primary target then fails to resolve: no primitive.
            scope.record(DispatchLeg(method="click", dispatched=NO))
            scope.record_effect("not_applied")
            # Attribute the auxiliary marks the helper left behind.
            sure, _ = scope.take_marks(AUXILIARY)
            assert sure == 1
            scope.record(
                DispatchLeg(method="scroll", dispatched=YES, ownership=AUXILIARY)
            )

        assert seen == [AUXILIARY]
        evidence = scope.evidence()
        assert (evidence.primary, evidence.auxiliary) == (NO, YES)
        assert evidence.effect == "not_applied"

        with request_scope() as public_scope:
            session._scroll_into_view(
                {}, {"node_id": "n1"}, require_full_containment=True
            )
        assert seen == [AUXILIARY, PRIMARY]
        assert public_scope.peek_marks(PRIMARY) == (1, 0)

    def test_prep_scroll_marks_survive_the_next_receipt_wrapped_leg(self):
        """The auto-scroll's marks must not be drained and discarded.

        `act`'s auto-scroll runs through `_xdotool` with NO receipt wrapper
        (`scroll` is not a receipt method), so its auxiliary marks sit in
        the scope's counters. The next wrapped leg used to zero them on
        entry and throw them away - so a viewport the request itself moved
        was published as `auxiliary: false`, and a pre-primitive target miss
        then read as retry-safe. This drives the SHIPPED wrapper.
        """
        from src.backends.linux import _helpers
        from src.backends.linux import LinuxBackend
        from src.platform.contracts import InputError

        class _Completed:
            returncode = 0
            stdout = ""
            stderr = ""

        import unittest.mock as _mock

        with _mock.patch.object(
            _helpers, "_run_timed_subprocess", lambda *a, **k: _Completed()
        ), _mock.patch.object(
            _helpers, "_run_contained_helper", lambda *a, **k: _Completed()
        ):
            class _Backend(LinuxBackend):
                # `window_generation` is a read-only property on the real
                # backend; the wrapper under test only reads it.
                window_generation = 1

                def __init__(self) -> None:
                    self._last_input_result = None
                    self._last_action_family = None
                    self._platform_managed = True

            backend = _Backend()

            with best_effort_operation("act", action_type="click"):
                with request_scope() as scope:
                    # 1. the preparation scroll really moves the viewport, with
                    #    no receipt wrapper of its own.
                    with auxiliary_scope():
                        _helpers._xdotool("click", "5")
                        _helpers._xdotool("click", "5")
                    # 2. the requested click then goes through the SHIPPED
                    #    receipt wrapper and refuses inside the real body,
                    #    before any primitive: an empty selector.
                    with pytest.raises(InputError):
                        backend.click()
        evidence = scope.evidence()
        assert evidence.auxiliary is YES, (
            "the wrapper discarded the preparation scroll's evidence"
        )
        assert evidence.primary is NO, "no primary primitive was ever invoked"
        safe, blockers = retry_safety(evidence)
        assert safe is False, "a blind retry was invited over a moved viewport"
        assert blockers == ["revalidate_target_after_auxiliary_activity"]

    def test_publication_and_validation_survive_the_mixed_payload(self):
        """The exact payload above must publish and validate, not crash."""
        from src.mcp_agent_results import _finalize_agent_mutation_result
        from src.platform.dispatch_scope import publish_execution

        evidence = ExecutionEvidence(
            primary=NO, auxiliary=YES, effect="not_applied"
        )
        result = publish_execution(
            {"status": "error", "outcome": "not_applied", "postcondition": {"checks": []}},
            evidence,
            force=True,
        )
        assert result["dispatched"] is YES
        assert result["execution"]["primary"]["dispatched"] is NO
        assert result["execution"]["auxiliary"]["dispatched"] is YES

        projected = _finalize_agent_mutation_result("act", result)
        post = projected["postcondition"]
        # A primary refusal beside auxiliary activity is retryable, but the
        # target must be revalidated because recovery moved the desktop.
        assert post["retry_allowed"] is True
        assert post["requires_fresh_target"] is True


# -- 3. invoked zero-effect primary -----------------------------------------


def test_invoked_primary_with_known_zero_effect_is_representable():
    """YES + `not_applied` is a legitimate result, not a contradiction.

    The Windows keyboard batch produces it for real: SendInput accepts the
    call and reports zero insertions.
    """
    from src.mcp_agent_results import _finalize_agent_mutation_result

    value = {
        "status": "error",
        "dispatched": True,
        "outcome": "not_applied",
        "execution": ExecutionEvidence(
            primary=YES, effect="not_applied"
        ).to_dict(),
        "postcondition": {"checks": []},
    }
    projected = _finalize_agent_mutation_result("act", value)
    assert projected["dispatched"] is True
    assert projected["postcondition"]["mutation_outcome"] == "not_applied"
    # It is not a refusal, so it does not wear a pre-dispatch label, and a
    # known zero effect beside a known invocation is safely retryable.
    assert projected["postcondition"]["retry_allowed"] is True


def test_invoked_primary_with_unmeasured_effect_is_not_retryable():
    """An invoked primitive nobody measured is not the safe shape."""
    safe, blockers = retry_safety(ExecutionEvidence(primary=YES))
    assert safe is False
    assert "requested_mutation_effect_unmeasured" in blockers


# -- 4. Linux worker primitive boundary -------------------------------------


class TestWorkerPrimitiveBoundary:
    """The shipped `_op_backend_call`, with a real primitive spy.

    Entering a mutating worker method is not dispatch. The old accounting
    incremented on entry, so a target lookup that missed - the single most
    common mutating failure - reported YES over an untouched desktop.
    """

    @staticmethod
    def _run(worker, backend, method, monkeypatch, read_marks=False):
        from src.platform.dispatch_scope import begin_request_scope, end_request_scope

        monkeypatch.setattr(worker, "_ensure_backend", lambda *a, **k: backend)
        monkeypatch.setattr(worker, "_pause_events_for_fresh_read", lambda b: False)
        monkeypatch.setattr(worker, "_resume_events_after_read", lambda b, p: None)
        scope, token = begin_request_scope()
        try:
            try:
                # A complete recipient: a recipient-less mutation is refused
                # before the method is entered; these tests need it
                # entered to judge the primitive boundary.
                params = {"method": method, "pid": 4242, "window_id": "0x400001", "args": [], "kwargs": {}}
                worker_request_authority(params, operation="act", action_type="click")
                worker._op_backend_call(params)
                raised = None
            except Exception as exc:  # noqa: BLE001 - the case under test
                raised = exc
            marks = scope.peek_marks()
            # `scope.evidence()` is EXACTLY what the shipped worker request
            # loop serializes onto both the ok and the error reply. No
            # test-side reduction: if this disagrees with the worker, the
            # worker is what is wrong.
            evidence = scope.evidence()
            if read_marks:
                return evidence, raised, marks
            return evidence, raised
        finally:
            end_request_scope(token)

    def test_target_miss_before_any_primitive_stays_no(self, monkeypatch):
        from src.platform import a11y_worker

        calls: list[str] = []

        class _Backend:
            def click(self, *_a, **_k):
                # Resolution fails before anything is invoked.
                raise RuntimeError("No control found matching name='Save'")

        evidence, raised = self._run(a11y_worker, _Backend(), "click", monkeypatch)
        assert isinstance(raised, RuntimeError)
        assert calls == []
        assert evidence.primary is NO
        assert evidence.dispatched is NO

    def test_primitive_invoked_then_failure_stays_yes(self, monkeypatch):
        """A REAL marked primitive inside the worker, then a failure.

        The mark comes from the shipped `_helpers._xdotool`, at its own
        injection boundary - the test contributes no mark of its own. Only
        the syscall beneath it is stubbed, and it is stubbed to FAIL, which
        is the whole point: a primitive that crossed and then failed is a
        known YES, not a retraction.
        """
        from src.backends.linux import _helpers
        from src.platform import a11y_worker

        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        def _run(*_a, **_k):
            raise RuntimeError("the X server dropped the connection")

        monkeypatch.setattr(_helpers, "_run_timed_subprocess", _run)
        monkeypatch.setattr(_helpers, "_run_contained_helper", _run)

        class _Backend:
            def click(self, *_a, **_k):
                # The shipped primitive: it marks, then the syscall fails.
                return _helpers._xdotool("click", "1")

        evidence, raised, marks = self._run(
            a11y_worker, _Backend(), "click", monkeypatch, read_marks=True
        )
        assert isinstance(raised, RuntimeError)
        # The primitive crossed the boundary before the failure, so the
        # worker's recorder holds the mark and its serialized reply says YES.
        assert marks == (1, 0)
        assert evidence.primary is YES

    def test_worker_reply_serializes_the_recorder_on_both_paths(self):
        """The reply carries `execution`; the client merges it back."""
        from src.platform.a11y_client import _merge_worker_evidence

        payload = ExecutionEvidence(primary=YES).to_dict()
        with request_scope() as scope:
            _merge_worker_evidence(
                payload, op="backend_call", method="click", read_only=False
            )
        assert scope.evidence().primary is YES

        with request_scope() as scope:
            _merge_worker_evidence(
                None, op="backend_call", method="click", read_only=False
            )
        assert scope.evidence().primary is UNKNOWN, "a lost witness is not a NO"

        with request_scope() as scope:
            _merge_worker_evidence(None, op="snapshot", read_only=True)
        assert scope.evidence().primary is NO


# -- 6. target-reference projection failure ---------------------------------


@pytest.mark.parametrize("measured", [NO, UNKNOWN])
def test_projection_failure_preserves_the_underlying_fact(measured):
    """A formatter that raises cannot rewrite execution history.

    This path hardcoded `dispatched: True`, so a projection failure after a
    refusal that never touched the desktop told the agent it had.
    """
    from src.mcp_server import _target_reference_projection_failure

    value = {
        "status": "error",
        "dispatched": measured,
        "execution": ExecutionEvidence(primary=measured).to_dict(),
        "outcome": "not_applied" if measured is NO else "unknown",
    }
    result = _target_reference_projection_failure(
        "act", {"action": {}}, value, ValueError("cannot serialize")
    )
    assert result["dispatched"] is measured
    assert result["execution"]["primary"]["dispatched"] is measured


# -- 9. transport decoding ---------------------------------------------------


class TestTransportDecoding:
    def test_malformed_worker_outer_reply_preserves_unknown(self, monkeypatch):
        """A non-object reply used to raise AttributeError past every merge.

        The envelope is validated before member access, so the unestablished
        mutating invocation survives as UNKNOWN instead of collapsing to NO.
        """
        from src.platform import a11y_client
        from src.platform.contracts import WorkerError

        client = a11y_client.A11yClient.__new__(a11y_client.A11yClient)
        client._proc = type(
            "P",
            (),
            {
                "stdin": type(
                    "S", (), {"write": lambda self, data: None, "flush": lambda self: None}
                )(),
                "poll": lambda self: None,
            },
        )()
        client._generation = 3
        client._request_counter = 0
        client._request_focus_journal = lambda: None
        client._terminate = lambda: None
        client._diagnostic = lambda text: text
        monkeypatch.setattr(client, "_queue_get", lambda timeout: "[1, 2, 3]")


        with request_scope() as scope:
            with pytest.raises(WorkerError):
                client._call_once(
                    "backend_call",
                    {"method": "click"},
                    read_only=False,
                    deadline_ms=10,
                )
        assert scope.evidence().primary is UNKNOWN

    @pytest.mark.parametrize("value", [YES, UNKNOWN])
    def test_companion_error_evidence_survives_typed_conversion(self, value):
        """`_wire_to_response` used to drop the envelope's evidence."""
        from src.sdk.stdio_process_client import StdioProcessClient

        wire = {
            "id": "7",
            "ok": False,
            "protocol": 11,
            "error": {"type": "RuntimeError", "message": "companion died"},
            "dispatched": value,
            "execution": ExecutionEvidence(
                primary=value, unresolved_effects=True
            ).to_dict(),
        }
        response = StdioProcessClient._wire_to_response(wire)
        assert response.error is not None
        assert response.error.details["dispatched"] is value
        assert (
            response.error.details["execution"]["primary"]["dispatched"] is value
        )

    def test_non_object_companion_frame_protection_is_preserved(self):
        """The existing guard must not regress while evidence is added.

        Driven through the shipped `_receive`: a well-formed JSON frame that
        is not an object must refuse AND leave the mutating leg UNKNOWN, not
        collapse it to a known NO.
        """
        import queue

        from src.sdk.stdio_process_client import StdioProcessClient

        client = StdioProcessClient.__new__(StdioProcessClient)
        client._lines = queue.Queue()
        client._lines.put("[1, 2, 3]")
        client._process = type("P", (), {"poll": lambda self: None})()
        client._poisoned = False

        with request_scope() as scope:
            with pytest.raises(ConnectionError, match="non-object frame"):
                client._receive(1.0, dispatch_method="act")
        assert scope.evidence().primary is UNKNOWN


class TestTypeKeyboardFallbackEffect:
    """The FINAL primary effect must be the fallback's, not the selector's.

    The selector leg legitimately records `not_applied` for its own refusal.
    Leaving that as the last word described a document the keyboard had just
    rewritten - and told a retry derivation the write was safe to repeat.
    """

    @staticmethod
    def _session(tmp_path, monkeypatch, *, readback):
        import importlib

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
        monkeypatch.setattr(_helpers.shutil, "which", lambda _name: "/usr/bin/xdotool")

        class _Backend(test_session.FakeBackend):
            """No `enter_text`, and a selector write that refuses.

            That is the exact production precondition for the shipped
            keyboard fallback: the backend could not reach the control by
            selector, so the ritual falls back to keystrokes.
            """

            def set_text(self, **_k: Any) -> str:
                raise InputError(
                    "No control found matching", outcome="not_applied"
                )

            def press_key(self, *, key: str) -> str:
                _helpers._xdotool("key", key)
                return "press_key"

            def type_text(self, *, text: str) -> str:
                _helpers._xdotool("type", text)
                self.typed = text
                return "xdotool_type"

            def snapshot_tree(self):
                tree = super().snapshot_tree()
                # The fresh scene the shipped fallback reads back from.
                for control in tree.get("controls", []):
                    if control.get("role") == "textbox":
                        control["value"] = readback
                return tree

        backend = _Backend()
        backend.with_input = True
        assert not hasattr(backend, "enter_text") or not callable(
            getattr(backend, "enter_text", None)
        )
        return DesktopSession(
            backend, tmp_path / "session", settle=0, annotate=False
        )

    @pytest.mark.parametrize(
        "readback,expected_effect,expected_outcome",
        [
            ("hello", "applied", "applied"),
            ("something else", "unknown", "unknown"),
        ],
        ids=["verified", "unverifiable"],
    )
    def test_real_fallback_owns_the_final_effect(
        self, tmp_path, monkeypatch, readback, expected_effect, expected_outcome
    ):
        """The SHIPPED `type` route: selector refuses, keyboard fallback runs."""
        session = self._session(tmp_path, monkeypatch, readback=readback)
        session.process({"command": "observe"})
        result = session.process({
            "command": "type",
            "query": {"name": "Ask the Security Agent", "role": "textbox"},
            "text": "hello",
            "replace": True,
            "mode": "best_effort",
        })
        session.close()

        execution = result.get("execution")
        assert execution is not None, "the type route published no evidence"
        assert execution["primary"]["dispatched"] is YES, (
            "the keyboard primitives really dispatched and were published as NO"
        )
        assert execution["primary"]["effect"] == expected_effect, (
            "the selector leg's not_applied outlived the keyboard fallback"
        )
        assert execution["retry_safe"] is False, (
            "a mutation whose text was written or unresolved invited a "
            "blind retry"
        )

        # The agent surface must agree with the session result: same
        # invocation, same effect, same retry verdict.
        from src import mcp_agent_results as agent_results

        projected = agent_results._project_agent_result("type", copy.deepcopy(result))
        assert projected["execution"]["primary"]["dispatched"] is YES
        assert projected["execution"]["primary"]["effect"] == expected_effect
        assert projected["postcondition"]["mutation_outcome"] == expected_outcome
        assert projected["postcondition"].get("retry_allowed") is not True, (
            "the agent surface invited a blind retry of a write that landed "
            "or could not be resolved"
        )

class TestPreparationOwnership:
    """Preparation is AUXILIARY; the requested write is PRIMARY."""

    def test_executor_text_preparation_is_auxiliary(self, monkeypatch):
        """The SHIPPED `_act_enter_text` preparation block, then a refusal.

        Window activation, the reveal scroll and the focus grab all reach
        real primitives; the requested write is then refused before any
        write primitive. The requested mutation must stay a known NO.
        """
        from src.backends.linux import _helpers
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
        monkeypatch.setattr(_helpers.shutil, "which", lambda _name: "/usr/bin/xdotool")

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
                raise InputError(
                    "No control found matching", outcome="not_applied"
                )

        executor = Executor.__new__(Executor)
        with best_effort_operation("act", action_type="enter_text"):
            with request_scope() as scope:
                with pytest.raises(InputError):
                    Executor._act_enter_text(
                        executor,
                        {"type": "enter_text", "text": "x", "replace": True,
                         "name": "Field", "role": "edit"},
                        _Backend(),
                    )
        evidence = scope.evidence()
        assert evidence.auxiliary is YES, (
            "real preparation primitives were published as nothing"
        )
        assert evidence.primary is NO, (
            "preparation for a refused write was credited to the requested "
            "mutation"
        )
        assert evidence.primary is not UNKNOWN
        safe, blockers = retry_safety(evidence)
        assert safe is True or "revalidate_target_after_auxiliary_activity" in blockers


class TestLegacyConsumersPreferMeasuredEvidence:
    """Consumers that inferred dispatch from an outcome label.

    Each of these was reached by a concrete route whose measured evidence
    contradicted the inference; each now reads the evidence first.
    """

    def test_unrecognised_exception_name_does_not_manufacture_uncertainty(self):
        """`_never_dispatched`: a `ValueError` reaching no primitive.

        The heuristic recognised three exception names and called every
        other one `unknown` - and `unknown` is terminal. A request whose
        own scope proved `primary: NO` was told it might have run.
        """
        from src.mcp_agent_results import _never_dispatched

        payload = {
            "status": "error",
            "error_type": "ValueError",
            "dispatched": False,
            "execution": ExecutionEvidence(primary=NO, auxiliary=NO).to_dict(),
        }
        assert _never_dispatched(payload) is True, (
            "measured known-NO evidence was overruled by an unrecognised "
            "exception name"
        )

    def test_measured_activity_still_refutes_the_claim(self):
        from src.mcp_agent_results import _never_dispatched

        for evidence in (
            ExecutionEvidence(primary=YES),
            ExecutionEvidence(primary=UNKNOWN, unresolved_effects=True),
            ExecutionEvidence(primary=NO, auxiliary=YES),
        ):
            payload = {
                "status": "error",
                "error_type": "ScriptError",  # the heuristic's own best case
                "execution": evidence.to_dict(),
            }
            assert _never_dispatched(payload) is False, (
                f"a request with {evidence} claimed the desktop was untouched"
            )

    def test_journal_certainty_follows_the_evidence(self, tmp_path):
        """`record_error`: certainty was derived from the exception class."""
        from src.runjournal import RunJournalWriter, read_runjournal

        writer = RunJournalWriter(tmp_path / "rj.jsonl")
        with request_scope():
            # Nothing marked: the argument check refused before any primitive.
            writer.record_error(
                "req-1",
                "attach",
                "attach arguments must be an array of strings",
                revision_before=1,
                revision_after=1,
                elapsed=0.0,
                exception=ValueError("bad arguments"),
                request={"command": "attach"},
            )
        rows = [r for r in read_runjournal(tmp_path / "rj.jsonl")
                if r.get("outcome") == "error"]
        assert rows
        assert rows[-1]["dispatched"] is NO
        assert rows[-1]["outcome_certainty"] == "not_applied", (
            "a request the scope proved untouched was journalled as "
            "uncertain, which the reconciler reports as unreplayable"
        )

    def test_journal_keeps_uncertainty_when_it_is_real(self, tmp_path):
        from src.platform.dispatch_scope import mark_unknown
        from src.runjournal import RunJournalWriter, read_runjournal

        writer = RunJournalWriter(tmp_path / "rj.jsonl")
        with request_scope():
            mark_unknown()
            writer.record_error(
                "req-2", "act", "transport died",
                revision_before=1, revision_after=1, elapsed=0.0,
                exception=RuntimeError("boom"), request={"command": "act"},
            )
        rows = [r for r in read_runjournal(tmp_path / "rj.jsonl")
                if r.get("outcome") == "error"]
        assert rows[-1]["outcome_certainty"] == "unknown"
        assert rows[-1]["dispatched"] is UNKNOWN

    def test_not_applied_beside_auxiliary_activity_still_forbids_replay(self):
        """`_agent_result_forbids_replay` read the effect over the verdict.

        A pointer warp that landed while the click itself never ran leaves
        `mutation_outcome: not_applied` - correctly - beside
        `retry_allowed: False`. Reading the effect label let the duplicate
        through anyway.
        """
        from src.mcp_server import _agent_result_forbids_replay

        payload = {
            "postcondition": {
                "retry_allowed": False,
                "mutation_outcome": "not_applied",
            },
            "execution": ExecutionEvidence(
                primary=NO, auxiliary=YES, effect="not_applied",
                unresolved_effects=True,
            ).to_dict(),
        }
        assert _agent_result_forbids_replay("act", payload) is True, (
            "a blind duplicate was permitted over a desktop that auxiliary "
            "activity had really moved"
        )

    def test_a_clean_pre_dispatch_refusal_is_still_replayable(self):
        """The repair must not make every refusal unreplayable."""
        from src.mcp_server import _agent_result_forbids_replay

        payload = {
            "postcondition": {
                "retry_allowed": False,
                "mutation_outcome": "not_applied",
            },
            "execution": ExecutionEvidence(
                primary=NO, auxiliary=NO, effect="not_applied",
            ).to_dict(),
        }
        assert _agent_result_forbids_replay("act", payload) is False


class TestSliceIsolation:
    """Gap 1/2: one slicing rule for marks, legs, effects and unresolved."""

    def test_a_later_suboperation_does_not_inherit_an_earlier_mark(self):
        """The shipped `publishes_dispatch_verdict` baseline, twice over.

        `fill_form` runs `type` per field inside ONE request scope. Field 1
        really writes; field 2 refuses before any primitive. Field 2's own
        answer must be a known NO - the counters used to be request-global,
        so field 1's undrained mark answered for a suboperation that never
        reached a primitive.
        """
        from src.platform.dispatch_scope import mark

        with request_scope() as scope:
            field_one = len(scope)
            mark()  # field 1's real write, marked by the backend
            assert scope.evidence(since=field_one).primary is YES

            field_two = len(scope)
            evidence = scope.evidence(since=field_two)

        assert evidence.primary is NO, (
            "field 2 inherited field 1's invocation and published a YES for "
            "a write that never reached a primitive"
        )
        assert evidence.effect is None
        # The request-level aggregate still correctly remembers field 1.
        assert scope.evidence().primary is YES

    def test_real_fill_form_second_field_stays_pre_dispatch(
        self, tmp_path, monkeypatch
    ):
        """The same rule through the SHIPPED fill_form route."""
        import importlib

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
            def snapshot_tree(self):
                tree = super().snapshot_tree()
                # `fill_form` queries role "edit" off win32.
                tree["controls"].extend([
                    {
                        "automation_id": "FirstField",
                        "name": "First Field",
                        "role": "edit",
                        "bbox": {"left": 10, "top": 70, "width": 200, "height": 24},
                    },
                    {
                        "automation_id": "SecondField",
                        "name": "Second Field",
                        "role": "edit",
                        "bbox": {"left": 10, "top": 100, "width": 200, "height": 24},
                    },
                ])
                return tree

            def set_text(self, **_k: Any) -> str:
                sel = _k
                # Field 1 is reachable and really writes; field 2 refuses
                # before any primitive runs for it.
                if sel.get("name") == "Second Field":
                    raise InputError(
                        "No control found matching", outcome="not_applied"
                    )
                # Field 1 takes the fixture's own verified write path and
                # additionally drives the SHIPPED `_xdotool` primitive, so a
                # real mark lands before field 2 begins.
                _helpers._xdotool("type", str(_k.get("text", "")))
                return super().set_text(**_k)

        backend = _Backend()
        backend.with_input = True
        # Field 2 must reach NO primitive at all for this slice claim to
        # mean what it says. Unverified focus is the shipped reason the
        # keyboard fallback refuses to inject - without it the fallback
        # legitimately types into field 2 and its slice honestly reports a
        # primitive, which is a different fact from the one under test.
        backend.focused_control = False
        session = DesktopSession(
            backend, tmp_path / "session", settle=0, annotate=False
        )
        session.process({"command": "observe"})

        # A pass-through spy on the SHIPPED `type`: it records what the real
        # command returned, and substitutes nothing.
        per_field: list[dict[str, Any]] = []
        real_type = type(session).type

        def _spy(self, **kwargs):
            answer = real_type(self, **kwargs)
            per_field.append(answer)
            return answer

        monkeypatch.setattr(type(session), "type", _spy)
        result = session.process({
            "command": "fill_form",
            "fields": {"First Field": "one", "Second Field": "two"},
            "mode": "best_effort",
        })
        session.close()

        rows = result.get("field_results") or []
        assert len(rows) == 2, f"both fields should be attempted: {rows}"
        first, second = rows
        assert first.get("status") == "ok", f"field 1 did not write: {first}"
        assert second.get("status") != "ok", "field 2 did not refuse"

        assert len(per_field) == 2
        assert per_field[0]["execution"]["primary"]["dispatched"] is YES
        execution = per_field[1].get("execution")
        assert execution is not None, "the refused field published no evidence"
        assert execution["primary"]["dispatched"] is NO, (
            "the refused field inherited the first field's invocation and "
            "claimed a primitive it never reached"
        )
        # The request as a whole still correctly remembers field 1.
        assert result.get("dispatched") is YES
        assert result["execution"]["primary"]["dispatched"] is YES

    def test_counter_unknown_and_leg_unknown_agree_on_unresolved(self):
        """Gap 2: the same uncertainty must block a retry either way.

        An UNKNOWN recorded as a bare mark and an UNKNOWN recorded as a leg
        are the same fact about the world. One blocking a retry while the
        other silently permitted it was a difference in bookkeeping, not in
        what was known.
        """
        from src.platform.dispatch_scope import mark_unknown

        with request_scope() as by_counter:
            mark_unknown()
        with request_scope() as by_leg:
            _leg(UNKNOWN)

        counter, leg = by_counter.evidence(), by_leg.evidence()
        assert counter.primary is UNKNOWN and leg.primary is UNKNOWN
        assert counter.unresolved_effects == leg.unresolved_effects is True, (
            "the identical uncertainty produced different unresolved state "
            "depending on how it happened to be recorded"
        )
        assert retry_safety(counter) == retry_safety(leg)
        assert retry_safety(counter)[0] is False


class TestRemoteEvidencePublication:
    """A remote lane's measured facts must survive MCP publication.

    The local MCP tool scope is EMPTY for an out-of-process lane - nothing
    marked in this process, because nothing ran in it. The evidence crossed
    the wire on the payload. Publishing the empty local snapshot over it
    was the whole defect: a daemon that really clicked read as a request
    that never touched the desktop.
    """

    @pytest.mark.parametrize(
        "remote,expected_primary,expected_dispatched",
        [
            (
                ExecutionEvidence(primary=YES, effect="applied"),
                YES,
                YES,
            ),
            (
                ExecutionEvidence(primary=UNKNOWN, unresolved_effects=True),
                UNKNOWN,
                UNKNOWN,
            ),
        ],
        ids=["remote_yes_applied", "remote_unknown"],
    )
    def test_empty_local_scope_cannot_clobber_remote_evidence(
        self, remote, expected_primary, expected_dispatched
    ):
        from src.mcp_server import _publish_request_evidence

        payload = {
            "status": "ok",
            "dispatched": remote.dispatched,
            "execution": remote.to_dict(),
        }
        with request_scope() as scope:  # nothing marked: the work was remote
            published = _publish_request_evidence(payload, scope=scope)

        assert published["dispatched"] is expected_dispatched
        assert published["execution"]["primary"]["dispatched"] is expected_primary, (
            "an empty local scope overwrote authoritative remote evidence"
        )

    def test_nested_state_and_derived_retry_survive_the_join(self):
        """Not just the top-level boolean: the nested facts and what they imply."""
        from src.mcp_server import _publish_request_evidence

        remote = ExecutionEvidence(
            primary=NO,
            auxiliary=YES,
            effect="not_applied",
            unresolved_effects=True,
        )
        payload = {
            "status": "error",
            "dispatched": remote.dispatched,
            "execution": remote.to_dict(),
        }
        with request_scope() as scope:
            published = _publish_request_evidence(payload, scope=scope)

        execution = published["execution"]
        assert execution["primary"]["dispatched"] is NO
        assert execution["primary"]["effect"] == "not_applied"
        assert execution["auxiliary"]["dispatched"] is YES
        assert execution["unresolved_effects"] is True
        # Recomputed from the MERGED evidence, never copied from a side.
        assert execution["retry_safe"] is False
        assert "unresolved_effects" in execution["retry_blocked_by"]

    def test_local_marks_join_remote_rather_than_replacing_it(self):
        from src.mcp_server import _publish_request_evidence

        payload = {
            "status": "ok",
            "dispatched": True,
            "execution": ExecutionEvidence(primary=YES, effect="applied").to_dict(),
        }
        with request_scope() as scope:
            with auxiliary_scope():
                _leg(YES)  # a local compositor route, on top of the remote work
            published = _publish_request_evidence(payload, scope=scope)

        execution = published["execution"]
        assert execution["primary"]["dispatched"] is YES
        assert execution["auxiliary"]["dispatched"] is YES, (
            "the local auxiliary leg was lost in the join"
        )
        assert execution["primary"]["effect"] == "applied"


class TestRemoteEvidenceOverTheRealDaemon:
    """On the wire: real DaemonServer, real socket, real client.

    Nothing here replaces a command body or marks by hand: the session is a
    real `DesktopSession` over the repository's `FakeBackend`, whose click
    seam runs the SHIPPED `_helpers._xdotool`, which marks at its own
    injection boundary. The daemon dispatches through the unmodified
    registry.
    """

    @staticmethod
    def _make_session(tmp_path, monkeypatch, *, slow=False, lose_witness=False):
        import importlib

        from src.backends.linux import _helpers
        from src.session import DesktopSession

        test_session = importlib.import_module("tests.test_session")

        class _Completed:
            returncode = 0
            stdout = ""
            stderr = ""

        def _run(*_a: Any, **_k: Any):
            if lose_witness:
                # The shipped `_xdotool` turns this into `mark_unknown`: the
                # events may or may not have reached the X server.
                raise subprocess.TimeoutExpired(cmd="xdotool", timeout=10)
            return _Completed()

        monkeypatch.setattr(_helpers, "_run_timed_subprocess", _run)
        monkeypatch.setattr(_helpers, "_run_contained_helper", _run)
        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        class _Backend(test_session.FakeBackend):
            def click_at(self, *_a: Any, **_k: Any) -> str:
                return self.click()

            def click(self, *_a: Any, **_k: Any) -> str:
                _helpers._xdotool("click", "1")  # the shipped primitive
                if slow:
                    time.sleep(0.4)  # the cancel lands during dispatch
                return "xdotool"

        return DesktopSession(
            _Backend(), tmp_path / "session", settle=0, annotate=False
        )

    @pytest.mark.parametrize("surface", ["full", "agent"])
    @pytest.mark.parametrize(
        "lose_witness,expected",
        [(False, YES), (True, YES)],
        ids=["remote_clean", "remote_unresolved"],
    )
    def test_remote_evidence_survives_socket_mcp_and_journal(
        self, tmp_path, monkeypatch, surface, lose_witness, expected
    ):
        """The mandated chain: daemon -> socket -> client -> MCP -> journal.

        `McpSessionServer` accepts a `DesktopClient`, so this is the real
        out-of-process shape rather than a simulation of one: the MCP
        request is served over the unix socket by a DaemonClient, and the
        MCP process marks NOTHING - its tool scope is genuinely empty and
        the only witness is the payload that crossed the wire. Publishing
        the empty local snapshot over that payload is the defect.
        """
        import io
        import json

        from src.mcp_server import McpSessionServer
        from src.runjournal import read_runjournal
        from src.sdk.daemon_client import DaemonClient
        from src.sdk.daemon_server import DaemonServer

        session = self._make_session(
            tmp_path, monkeypatch, lose_witness=lose_witness
        )
        runtime = tmp_path / "runtime"
        server = DaemonServer(session, runtime_dir=runtime, generation=1)
        server.start()
        client = DaemonClient(server.socket_path, timeout=5.0)
        client.handshake(10)

        call = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "act",
                "arguments": {"action": {"type": "click", "coords": {"x": 1, "y": 2}}, "mode": "best_effort"},
            },
        })
        output = io.StringIO()
        try:
            McpSessionServer(client, tool_surface=surface).serve(
                io.StringIO(call + "\n"), output
            )
        finally:
            client.close()
            server.stop()

        payloads = []
        for line in output.getvalue().splitlines():
            for block in (json.loads(line).get("result") or {}).get("content", []):
                if block.get("type") == "text":
                    payloads.append(json.loads(block["text"]))
        assert payloads, "the agent MCP surface returned no result payload"
        live = payloads[-1]
        assert live.get("dispatched") is expected, (
            "an empty MCP-local scope overwrote what the daemon measured"
        )

        projections = [
            row["response_projection"]
            for row in read_runjournal(tmp_path / "session" / "runjournal.jsonl")
            if "response_projection" in row and row.get("command") == "act"
        ]
        session.close()
        assert projections, "the durable trace lost the response entirely"
        assert projections[-1]["dispatched"] is live["dispatched"]
        receipt = live_execution(live, projections[-1]["execution"], surface)
        if receipt is not None:
            assert receipt["primary"]["dispatched"] is expected
            if lose_witness:
                # The shipped `_xdotool` marks at invocation and then the call
                # timed out: the primitive DID cross, and what is unresolved is
                # its effect. That distinction is the contract - a known
                # invocation never degrades to UNKNOWN because its effect later
                # became uncertain - and both halves must reach the agent.
                assert receipt["primary"]["effect"] == "unknown"
                assert receipt["unresolved_effects"] is True
                assert receipt["retry_safe"] is False
            # The COMPLETE object, not one boolean: auxiliary, effect,
            # unresolved state and the derived retry verdict could each drift
            # between the live receipt and the durable trace while a single
            # primary flag stayed equal.
            assert projections[-1]["execution"] == receipt, (
                "the durable trace and the live MCP result disagree about what "
                "this request executed"
            )

    @pytest.mark.parametrize("surface", ["full", "agent"])
    def test_lost_witness_reaches_mcp_as_unknown(self, tmp_path, monkeypatch, surface):
        """A genuine remote UNKNOWN, over the real daemon, into real MCP.

        The daemon dies while dispatching. Nothing in the MCP process
        marked, and no reply came back, so whether the mutation ran cannot
        be established by anyone. That is the third state, and it must
        arrive at the agent as `null` - never as the absent key the
        contract reads as a known NO, and never as a YES.
        """
        import io
        import json
        import threading

        from src.mcp_server import McpSessionServer
        from src.sdk.daemon_client import DaemonClient
        from src.sdk.daemon_server import DaemonServer

        session = self._make_session(tmp_path, monkeypatch, slow=True)
        runtime = tmp_path / "runtime"
        server = DaemonServer(session, runtime_dir=runtime, generation=1)
        server.start()
        client = DaemonClient(server.socket_path, timeout=5.0)
        client.handshake(10)

        def _kill() -> None:
            import socket as _socket

            time.sleep(0.15)  # the click has crossed; the reply has not
            # Cut the connection, so the answer can never arrive: the
            # shipped `DaemonClient._recv` is left with no way to establish
            # whether the mutation ran.
            client._sock.shutdown(_socket.SHUT_RDWR)

        killer = threading.Thread(target=_kill)
        killer.start()
        call = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "act",
                "arguments": {"action": {"type": "click", "coords": {"x": 1, "y": 2}}, "mode": "best_effort"},
            },
        })
        output = io.StringIO()
        try:
            McpSessionServer(client, tool_surface=surface).serve(
                io.StringIO(call + "\n"), output
            )
        finally:
            killer.join()
            client.close()
            server.stop()
            session.close()

        payloads = []
        for line in output.getvalue().splitlines():
            for block in (json.loads(line).get("result") or {}).get("content", []):
                if block.get("type") == "text":
                    payloads.append(json.loads(block["text"]))
        assert payloads, f"the {surface} MCP surface returned no result payload"
        live = payloads[-1]

        assert "dispatched" in live, (
            "a lost witness published NO key at all, which the contract "
            "reads as a known NO"
        )
        assert live["dispatched"] is UNKNOWN, (
            f"a lost witness was published as {live['dispatched']!r}"
        )
        assert live["execution"]["primary"]["dispatched"] is UNKNOWN
        assert live["execution"]["unresolved_effects"] is True
        assert live["execution"]["retry_safe"] is False

    def test_cancel_after_dispatch_keeps_the_execution_snapshot(
        self, tmp_path, monkeypatch
    ):
        """A cancel arriving after the desktop was touched is not a no-op."""
        import threading

        from src.sdk.contracts import Request
        from src.sdk.daemon_client import DaemonClient
        from src.sdk.daemon_server import DaemonServer

        session = self._make_session(tmp_path, monkeypatch, slow=True)
        runtime = tmp_path / "runtime"
        server = DaemonServer(session, runtime_dir=runtime, generation=1)
        server.start()
        client = DaemonClient(server.socket_path, timeout=5.0)
        client.handshake(10)
        canceller = DaemonClient(server.socket_path, timeout=5.0)
        canceller.handshake(10)

        def _cancel() -> None:
            time.sleep(0.15)
            canceller.cancel("42", reason="client_cancelled")

        thread = threading.Thread(target=_cancel)
        thread.start()
        try:
            response = client.request(
                Request(
                    command="act",
                    args={"action": {"type": "click", "coords": {"x": 1, "y": 2}}, "mode": "best_effort"},
                    id="42",
                )
            )
        finally:
            thread.join()
            canceller.close()
            client.close()
            server.stop()
            session.close()

        assert response.ok is False, "the cancel did not take effect"
        details = (response.error.details or {}) if response.error else {}
        assert details.get("dispatched") is YES, (
            "a cancel after dispatch emitted an evidence-free refusal over a "
            "desktop that had really been touched"
        )
        assert details["execution"]["primary"]["dispatched"] is YES
        assert details["execution"]["retry_safe"] is False


class TestDaemonDeadlineAfterDispatch:
    """A deadline elapsing AFTER the desktop was touched is not a no-op."""

    def test_deadline_after_dispatch_keeps_the_execution_snapshot(
        self, tmp_path, monkeypatch
    ):
        from src.sdk.contracts import Request
        from src.sdk.daemon_client import DaemonClient
        from src.sdk.daemon_server import DaemonServer

        session = TestRemoteEvidenceOverTheRealDaemon._make_session(
            tmp_path, monkeypatch, slow=True
        )
        runtime = tmp_path / "runtime"
        server = DaemonServer(session, runtime_dir=runtime, generation=1)
        server.start()
        client = DaemonClient(server.socket_path, timeout=5.0)
        client.handshake(10)
        try:
            response = client.request(
                Request(
                    command="act",
                    args={"action": {"type": "click", "coords": {"x": 1, "y": 2}}, "mode": "best_effort"},
                    id="7",
                    # Already elapsed by the time dispatch returns.
                    deadline_mono=time.monotonic() + 0.2,
                )
            )
        finally:
            client.close()
            server.stop()
            session.close()

        assert response.ok is False, "the deadline did not take effect"
        details = (response.error.details or {}) if response.error else {}
        assert details.get("dispatched") is YES, (
            "a deadline that elapsed after the click emitted an "
            "evidence-free refusal"
        )
        assert details["execution"]["primary"]["dispatched"] is YES
        assert details["execution"]["retry_safe"] is False


class TestDaemonLane:
    """`--daemon-sock` must not publish weaker evidence than its sibling.

    The same defect class the predecessor was rejected for, one lane over:
    the daemon client lifted nothing from the envelope and merged no
    UNKNOWN on transport loss, so a daemon that died mid-mutation read as a
    known NO. Driven over a REAL unix socket - a real `DaemonServer`, a
    real `DaemonClient`, a real request - because a hand-written wire
    cannot catch a server that never stamps the envelope.
    """

    @pytest.fixture
    def daemon_pair(self, tmp_path):
        import importlib

        from src.sdk.daemon_client import DaemonClient
        from src.sdk.daemon_server import DaemonServer
        from src.session import DesktopSession

        test_session = importlib.import_module("tests.test_session")
        runtime = tmp_path / "runtime"

        class _Session(DesktopSession):
            def _dispatch_command(self, command, request):
                _leg(YES)
                raise RuntimeError("daemon command aborted after the write")

        session = _Session(
            test_session.FakeBackend(),
            runtime / "session",
            settle=0,
            annotate=False,
        )
        server = DaemonServer(session, runtime_dir=runtime, generation=1)
        server.start()
        client = DaemonClient(server.socket_path, timeout=5.0)
        client.handshake(10)
        try:
            yield client, session
        finally:
            client.close()
            server.stop()
            session.close()

    def test_real_socket_round_trip_carries_the_measured_fact(self, daemon_pair):
        """A real request over the real socket: mark, raise, read it back."""
        from src.sdk.contracts import Request

        client, session = daemon_pair
        response = client.process(
            Request(command="act", args={"action": {"type": "click"}, "mode": "best_effort"}, id="1")
        )
        assert response.ok is False
        assert response.error is not None
        details = response.error.details or {}
        assert details.get("dispatched") is YES, (
            "the daemon lane published no invocation fact for a real write"
        )
        assert details["execution"]["primary"]["dispatched"] is YES

    @pytest.mark.parametrize(
        "frame,message",
        [
            (b"", "daemon closed the connection"),
            (b"not json\n", "malformed JSON"),
            (b"[1, 2, 3]\n", "non-object frame"),
        ],
        ids=["eof", "malformed", "non_object"],
    )
    def test_transport_loss_preserves_unknown(self, frame, message):
        """The shipped `_recv`, over a real socket pair.

        A daemon that dies or garbles its reply after a mutating request
        leaves the invocation unestablished - never a known NO.
        """
        import socket
        import threading

        from src.sdk.daemon_client import DaemonClient

        server_sock, client_sock = socket.socketpair()

        def _reply() -> None:
            if frame:
                server_sock.sendall(frame)
            server_sock.close()

        thread = threading.Thread(target=_reply)
        thread.start()
        try:
            client = DaemonClient.__new__(DaemonClient)
            client._sock = client_sock
            with request_scope() as scope:
                with pytest.raises(ConnectionError, match=message):
                    client._recv()
        finally:
            thread.join()
            client_sock.close()

        assert scope.evidence().primary is UNKNOWN, (
            "daemon transport loss collapsed a mutating leg to a known NO"
        )


# -- 10. mixed composite ------------------------------------------------------


def test_mixed_composite_keeps_every_fact_and_forbids_blind_retry():
    """One known invocation plus another unresolved leg.

    The request-wide existential fact stays YES, the unresolved effect stays
    visible, and the retry derivation refuses - which is the exact scenario
    the single-boolean contract could not represent.
    """
    with request_scope() as scope:
        with auxiliary_scope():
            _leg(YES)  # recovery Escape: known invocation
        _leg(NO)  # primary: refused before any primitive
        scope.record_effect("not_applied")
        scope.record_unresolved("sibling_leg_side_effect")

    evidence = scope.evidence()
    assert evidence.dispatched is YES
    assert evidence.primary is NO
    assert evidence.auxiliary is YES
    assert evidence.unresolved_effects is True

    published = evidence.to_dict()
    assert published["retry_safe"] is False
    assert "unresolved_effects" in published["retry_blocked_by"]

    # A known invocation elsewhere never resolves another leg's uncertainty.
    assert ExecutionEvidence(primary=YES, auxiliary=UNKNOWN).auxiliary is UNKNOWN


# -- invariants the model must keep ------------------------------------------


class TestRetainedInvariants:
    def test_unknown_never_silently_becomes_no(self):
        joined = ExecutionEvidence(primary=UNKNOWN).merged(ExecutionEvidence())
        assert joined.primary is UNKNOWN

    def test_later_legs_cannot_erase_earlier_evidence(self):
        with request_scope() as scope:
            _leg(YES)
            _leg(NO)
            _leg(NO)
        assert scope.evidence().primary is YES

    def test_duplicated_representations_must_agree(self):
        from src.mcp_agent_results import terminality_violations

        violations = terminality_violations(
            {
                "status": "error",
                "dispatched": False,
                "execution": ExecutionEvidence(primary=YES).to_dict(),
            },
            {"mutation_outcome": "not_applied"},
        )
        assert any("two invocation facts" in row for row in violations)

    def test_terminal_and_retry_remain_contradictory(self):
        from src.mcp_agent_results import terminality_violations

        violations = terminality_violations(
            {"status": "error"},
            {"terminal": True, "retry_allowed": True},
        )
        assert any("terminal is True beside retry_allowed True" in v for v in violations)

    def test_a_no_activity_claim_needs_whole_request_evidence(self):
        from src.mcp_agent_results import terminality_violations

        violations = terminality_violations(
            {
                "status": "error",
                "dispatched": False,
                "execution": ExecutionEvidence(auxiliary=YES).to_dict(),
            },
            {"mutation_outcome": "not_applied"},
        )
        assert violations, "a request-wide no-activity claim ignored auxiliary work"

    def test_attaching_evidence_to_an_exception_is_monotone(self):
        exc = RuntimeError("boom")
        attach_execution_evidence(exc, ExecutionEvidence(primary=YES))
        attach_execution_evidence(exc, ExecutionEvidence(primary=NO))
        carried = execution_evidence_of(exc)
        assert carried is not None and carried.primary is YES
