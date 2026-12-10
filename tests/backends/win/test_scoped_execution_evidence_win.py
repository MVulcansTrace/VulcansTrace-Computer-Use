"""Windows primitive-boundary and ownership evidence, on the real code.

The Windows lane had three separate ways to get the fact wrong: mutating
primitives nobody marked (UIA container scrolling, pointer warps, cleanup
key-ups), receipts that asserted `dispatched: True` from a code path rather
than measuring it, and no way to say "the requested mutation never ran but
the desktop moved anyway". Each case below drives the shipped function.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win.uia import UiaMixin  # noqa: E402
from tests.authority_helpers import best_effort_operation, live_execution
from src.platform.dispatch_scope import (  # noqa: E402
    AUXILIARY,
    NO,
    PRIMARY,
    UNKNOWN,
    YES,
    ExecutionEvidence,
    request_scope,
    retry_safety,
)


class _Pattern:
    def __init__(self, *, fail_reset: bool = False, fail_scroll: bool = False) -> None:
        self.VerticallyScrollable = True
        self.VerticalScrollPercent = 0.0
        self.reset_calls = 0
        self.scroll_calls = 0
        self._fail_reset = fail_reset
        self._fail_scroll = fail_scroll

    def SetScrollPercent(self, *_a: Any, **_k: Any) -> None:
        self.reset_calls += 1
        if self._fail_reset:
            raise RuntimeError("container refused the reset")

    def Scroll(self, *_a: Any, **_k: Any) -> bool:
        self.scroll_calls += 1
        if self._fail_scroll:
            raise RuntimeError("container refused the advance")
        self.VerticalScrollPercent = 100.0
        return True


class _Container:
    Name = "Items View"

    def __init__(self, pattern: _Pattern) -> None:
        self._pattern = pattern

    def GetScrollPattern(self) -> _Pattern:
        return self._pattern

    def GetChildren(self) -> list[Any]:
        return []


class _Host(UiaMixin):
    def __init__(self) -> None:
        self._window = None
        self._pid = 42

    def _uia(self) -> Any:  # the shipped code reads constants off this
        return type("U", (), {"ScrollPattern": None, "ScrollAmount": None})

    def _cascade_find(self, _root: Any, _sel: dict[str, Any]) -> Any:
        return None  # the item is never realized: discovery fails


# -- 7. Windows container scroll, ownership, and effect separation ----------


def test_container_scroll_discovery_is_recorded_as_auxiliary():
    """Scrolling to FIND a control moves the app; the click never ran.

    Both facts must be true at once: the requested mutation is a known NO
    and the desktop is known to have moved. A single request-wide boolean
    could only tell one of those stories.
    """
    pattern = _Pattern()
    host = _Host()
    with best_effort_operation("act", action_type="click"):
        with request_scope() as scope:
            found = host._scroll_find_control(
                _Container(pattern), {"role": "list item", "name": "Row 9000"}
            )
    assert found is None
    assert pattern.reset_calls == 1 and pattern.scroll_calls >= 1

    evidence = scope.evidence()
    assert evidence.auxiliary is YES, "real viewport movement went unrecorded"
    assert evidence.primary is NO, "discovery scrolling is not the requested mutation"
    assert evidence.dispatched is YES


@pytest.mark.parametrize("failure", ["fail_reset", "fail_scroll"])
def test_container_scroll_failure_after_invocation_leaves_it_unresolved(failure):
    """A primitive invoked and then failed keeps YES and adds uncertainty."""
    pattern = _Pattern(**{failure: True})
    host = _Host()
    with best_effort_operation("act", action_type="click"):
        with request_scope() as scope:
            host._scroll_find_control(
                _Container(pattern), {"role": "list item", "name": "Row 9000"}
            )

    evidence = scope.evidence()
    assert evidence.auxiliary is YES
    assert evidence.unresolved_effects is True
    safe, blockers = retry_safety(evidence)
    assert safe is False and "unresolved_effects" in blockers


def test_pointer_movement_failure_is_auxiliary_yes_with_primary_no(monkeypatch):
    """The warp crossed the boundary; the click never did."""
    from src.backends.win import input as win_input

    class _PyAutoGui:
        @staticmethod
        def moveTo(*_a: Any, **_k: Any) -> None:
            raise RuntimeError("display refused the warp")

        @staticmethod
        def click(*_a: Any, **_k: Any) -> None:  # pragma: no cover - never reached
            raise AssertionError("the click must not run after a failed warp")

    class _Backend(win_input.InputMixin):
        def __init__(self) -> None:
            self._last_input_result = None

        def _coordinate_preflight(self, *_a: Any, **_k: Any) -> dict[str, Any]:
            return {}

    monkeypatch.setitem(sys.modules, "pyautogui", _PyAutoGui)
    backend = _Backend()
    with best_effort_operation("act", action_type="click"):
        with request_scope() as scope:
            with pytest.raises(RuntimeError):
                backend.click_at(10, 20, move_delay=0.1)

    evidence = scope.evidence()
    assert evidence.auxiliary is YES, "the cursor really moved"
    assert evidence.primary is NO, "the click primitive was never invoked"
    assert evidence.unresolved_effects is True


def test_uia_fallback_cascade_keeps_the_primary_ownership(monkeypatch):
    """A coordinate fallback for a requested click is still the request.

    The fallback is a different ROUTE to the same requested mutation, not
    support activity, so it stays PRIMARY. Ownership follows what was
    asked for, never which branch happened to run.
    """
    from src.backends.win import input as win_input

    clicks: list[tuple[int, int]] = []

    class _PyAutoGui:
        @staticmethod
        def moveTo(*_a: Any, **_k: Any) -> None:
            pass

        @staticmethod
        def click(*, x: int, y: int, **_k: Any) -> None:
            clicks.append((x, y))

    class _Backend(win_input.InputMixin):
        def __init__(self) -> None:
            self._last_input_result = None

        def _coordinate_preflight(self, *_a: Any, **_k: Any) -> dict[str, Any]:
            return {}

        def _coordinate_applied(self, **_k: Any) -> None:
            pass

    monkeypatch.setitem(sys.modules, "pyautogui", _PyAutoGui)
    backend = _Backend()
    with best_effort_operation("act", action_type="click"):
        with request_scope() as scope:
            backend.click_at(7, 9)

    assert clicks == [(7, 9)]
    evidence = scope.evidence()
    assert evidence.primary is YES
    assert evidence.auxiliary is NO


def test_current_operation_receipt_owns_its_own_evidence():
    """One receipt reports its own slice, never a sibling's.

    `since` slices the request so a second operation in the same request
    cannot inherit the first one's YES.
    """
    from src.platform.dispatch_scope import DispatchLeg

    with request_scope() as scope:
        scope.record(DispatchLeg(method="first", dispatched=YES))
        baseline = len(scope)
        scope.record(DispatchLeg(method="second", dispatched=NO))

    assert scope.evidence(since=baseline).primary is NO
    assert scope.evidence().primary is YES


def test_invocation_and_effect_are_separate_on_the_keyboard_receipt():
    """SendInput accepted the call and inserted nothing: YES + not_applied."""
    evidence = ExecutionEvidence(primary=YES, effect="not_applied")
    assert evidence.dispatched is YES
    assert evidence.to_dict()["primary"] == {
        "dispatched": True,
        "effect": "not_applied",
    }
    assert retry_safety(evidence)[0] is True


# -- 8. activation boundary --------------------------------------------------


class TestActivationBoundary:
    @staticmethod
    def _manager(monkeypatch, primitive):
        from src.backends.win import activation as act_mod

        monkeypatch.setattr(act_mod, "_activate_aumid", primitive)
        return act_mod

    def test_pre_primitive_setup_failure_is_a_known_no(self, monkeypatch):
        """CoCreateInstance and friends are setup, not dispatch.

        The SHIPPED `_activate_aumid` body runs; only the OS layer beneath
        it (ole32) is replaced, and it is made to fail at CoCreateInstance -
        strictly before `ActivateApplication`. Stubbing `_activate_aumid`
        itself would have asserted the absence of a boundary the test had
        removed.
        """
        from src.backends.win import activation as act_mod

        # The shipped body builds Windows-only ctypes structs (_GUID,
        # _SHELLEXECUTEINFOW) that only exist when the module imported on
        # Windows. Driving it is the whole point, so this runs on a Windows
        # host and declares itself unavailable here rather than
        # re-implementing the scaffolding and testing the re-implementation.
        if not hasattr(act_mod, "_GUID"):
            pytest.skip("native activation structs require a Windows host")

        class _Ole32:
            @staticmethod
            def CLSIDFromString(*_a):
                return 0

            @staticmethod
            def IIDFromString(*_a):
                return 0

            @staticmethod
            def CoInitializeEx(*_a):
                return 0

            @staticmethod
            def CoCreateInstance(*_a):
                return -2147221164  # REGDB_E_CLASSNOTREG

            @staticmethod
            def CoUninitialize():
                return None

        monkeypatch.setattr(act_mod, "os", type("O", (), {"name": "nt"}))
        # `_ole32` only exists when the module loaded on Windows; injecting
        # it lets the SHIPPED body run here, which is the point.
        monkeypatch.setattr(act_mod, "_ole32", _Ole32, raising=False)

        with request_scope() as scope:
            with pytest.raises(RuntimeError, match="CoCreateInstance"):
                act_mod._activate_aumid("Contoso.App_8wekyb3d8bbwe!App")

        evidence = scope.evidence()
        assert evidence.primary is NO, (
            "COM setup failure was reported as an activation dispatch"
        )
        assert evidence.dispatched is NO

    def test_post_primitive_failure_keeps_yes_and_flags_the_effect(
        self, monkeypatch
    ):
        """A known invocation stays known when its effect becomes uncertain.

        The SHIPPED `_activate_shell_file` body runs and its activation
        primitive, `ShellExecuteExW`, is reached and answers failure. The
        invocation crossed - the shell may have started something - so the
        fact stays YES; only the effect is uncertain. (The AUMID sibling
        needs a live COM vtable and is exercised on Windows hosts.)
        """
        from pathlib import Path as _Path

        from src.backends.win import activation as act_mod

        calls: list[str] = []

        # The shipped body builds Windows-only ctypes structs (_GUID,
        # _SHELLEXECUTEINFOW) that only exist when the module imported on
        # Windows. Driving it is the whole point, so this runs on a Windows
        # host and declares itself unavailable here rather than
        # re-implementing the scaffolding and testing the re-implementation.
        if not hasattr(act_mod, "_SHELLEXECUTEINFOW"):
            pytest.skip("native activation structs require a Windows host")

        class _Ole32:
            @staticmethod
            def CoInitializeEx(*_a):
                return 0

            @staticmethod
            def CoUninitialize():
                return None

        class _Shell32:
            @staticmethod
            def ShellExecuteExW(_info):
                calls.append("ShellExecuteExW")
                return 0  # reached the shell, and it refused

        monkeypatch.setattr(act_mod, "os", type("O", (), {"name": "nt"}))
        monkeypatch.setattr(act_mod, "_ole32", _Ole32, raising=False)
        monkeypatch.setattr(act_mod, "_shell32", _Shell32, raising=False)
        monkeypatch.setattr(
            act_mod.ctypes, "get_last_error", lambda: 5, raising=False
        )

        with request_scope() as scope:
            with pytest.raises(RuntimeError, match="ShellExecuteExW"):
                act_mod._activate_shell_file(_Path("/tmp/report.pdf"))

        assert calls == ["ShellExecuteExW"], "the primitive was never reached"
        evidence = scope.evidence()
        assert evidence.primary is YES, (
            "a primitive that crossed and then failed was reported as NO"
        )

    def test_activation_helper_ownership_follows_the_call_site(self, monkeypatch):
        """`_native_activate_window` must not pin its own ownership.

        When `attach`/`switch_window` is the request, the foreground grab IS
        the requested mutation; when an outer mutation prepares a target
        with it, the same helper is auxiliary. A helper cannot know which,
        so ownership is inherited from the ambient scope. The grab runs
        inside an admitted switch, so its activation is admitted and marked
        at its invocation - a refused one would leave no mark at all.
        """
        from src.backends.win import _helpers
        from src.platform.dispatch_scope import auxiliary_scope

        class _User32:
            @staticmethod
            def IsIconic(_hwnd):
                return False

            class _Fn:
                argtypes = None
                restype = None

                def __call__(self, *_a):
                    return True

            BringWindowToTop = _Fn()
            SetForegroundWindow = _Fn()
            ShowWindow = _Fn()

        monkeypatch.setattr(_helpers, "os", type("O", (), {"name": "nt"}))
        monkeypatch.setattr(
            _helpers.ctypes,
            "windll",
            type("W", (), {"user32": _User32}),
            raising=False,
        )

        with best_effort_operation("act", action_type="switch_window"):
            with request_scope() as attach_scope:
                _helpers._native_activate_window(4242)
        assert attach_scope.evidence().primary is YES
        assert attach_scope.evidence().auxiliary is NO

        with best_effort_operation("act", action_type="switch_window"):
            with request_scope() as prep_scope:
                with auxiliary_scope():
                    _helpers._native_activate_window(4242)
        assert prep_scope.evidence().auxiliary is YES
        assert prep_scope.evidence().primary is NO


# -- 5. public coverage through the live/durable publication -----------------


class TestDirectCallerParity:
    """Gap 5: a direct API caller bypasses `process()`'s publication point.

    `perform`, `attach` and `close_launch` are public methods that can
    invoke real primitives. Called directly - by the SDK, by a script, by a
    test - they returned a bare result with no evidence at all, which the
    contract reads as a known NO over a desktop that had really been
    touched.
    """

    @pytest.mark.parametrize(
        "call,expected_status,operation,request_data",
        [
            (lambda s: s.attach(window_id="12345"), "ok", "attach", None),
            (lambda s: s.close_launch(timeout=0), "closed", "close_launch", None),
            (
                lambda s: s.perform({
                    "steps": [{
                        "step_id": "click_ok",
                        "action": {"type": "click", "coords": {"x": 1, "y": 2}},
                    }]
                }),
                None,
                "perform",
                {
                    "plan": {
                        "steps": [{
                            "step_id": "click_ok",
                            "action": {"type": "click", "coords": {"x": 1, "y": 2}},
                        }]
                    }
                },
            ),
        ],
        ids=["attach", "close_launch", "perform"],
    )
    def test_direct_calls_publish_the_same_facts(
        self, tmp_path, monkeypatch, call, expected_status, operation, request_data
    ):
        session = TestPublicSurfaceCoverage._session(tmp_path, monkeypatch)
        with best_effort_operation(operation, request=request_data):
            direct = call(session)

        assert isinstance(direct, dict)
        assert direct.get("dispatched") is YES, (
            "a direct caller received no evidence for a primitive that ran"
        )
        assert direct["execution"]["primary"]["dispatched"] is YES
        if expected_status is not None:
            assert direct.get("status") == expected_status
        session.close()


class TestReceiptOwnership:
    """Gap 3: a later failure must not rewrite an earlier operation's receipt."""

    def test_a_failing_operation_leaves_the_prior_receipt_alone(self, monkeypatch):
        """The SHIPPED `click_at` escalation, with a real prior receipt.

        `_last_input_result` belongs to the operation that produced it. A
        later, unrelated click failing used to downgrade its `dispatched`
        to UNKNOWN - turning a fact that was true when it was recorded into
        a doubt, and inviting revalidation of work that had genuinely
        completed. This operation's uncertainty belongs on this request's
        scope.
        """
        from src.backends.win import input as win_input
        from src.platform.contracts import InputResult

        class _Host(win_input.InputMixin):
            def __init__(self) -> None:
                self._last_input_result = InputResult(
                    driver="win32_uia",
                    action="click_at",
                    outcome="applied",
                    window_generation=1,
                )
                self._last_input_result.dispatched = YES

            def _coordinate_preflight(self, *_a, **_k):
                return {"authorized": True}

            def _coordinate_applied(self, **_k):
                return None

        host = _Host()
        prior = host._last_input_result

        class _PyAutoGui:
            @staticmethod
            def click(**_k):
                raise RuntimeError("the event stream broke after the click")

        monkeypatch.setitem(sys.modules, "pyautogui", _PyAutoGui)

        with request_scope() as scope:
            with best_effort_operation("act", action_type="click"):
                with pytest.raises(RuntimeError):
                    host.click_at(1, 2)

        assert prior.dispatched is YES, (
            "a later failing operation rewrote a previous receipt's known "
            "invocation into UNKNOWN"
        )
        assert prior.outcome == "applied"
        # THIS operation's uncertainty is on the scope, where it belongs.
        evidence = scope.evidence()
        assert evidence.primary is YES  # the click primitive really ran
        assert evidence.unresolved_effects is True
        assert retry_safety(evidence)[0] is False


class TestPublicSurfaceCoverage:
    """`perform`, a lifecycle command, and `attach` performing activation.

    None of these was among the five decorated commands, yet each can reach
    a primitive. They are covered at the one request boundary every command
    passes through, so the covered list cannot drift.

    Nothing here replaces a command body or the registry: a real
    `DesktopSession` over the repository's `FakeBackend` dispatches through
    the unmodified `_dispatch_command`, and the primitive is the SHIPPED
    `_helpers._xdotool`, marking at its own injection boundary, invoked from
    the platform seam the command really calls. Only the OS call beneath
    `_xdotool` is stubbed.
    """

    @staticmethod
    def _session(tmp_path, monkeypatch):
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

        class _MarkingBackend(test_session.FakeBackend):
            """A fake backend whose platform seam runs the real primitive."""

            def click_at(self, *_a: Any, **_k: Any) -> str:
                _helpers._xdotool("click", "1")
                return "xdotool"

            def click(self, *_a: Any, **_k: Any) -> str:
                _helpers._xdotool("click", "1")
                return "xdotool"

            def close_owned_launch(self, *, timeout=5.0, force=False):
                # The managed-launch lifecycle seam `close_launch` really
                # calls. The close is an admitted process termination now;
                # the `windowclose` xdotool verb was removed from the
                # production grammar (ICCCM close is its own fixed role).
                from src.platform import authority as _authority
                from src.platform.dispatch_scope import mark as _mark

                with _authority.effect(_authority.PROCESS_TERMINATE, detail="close_owned_launch"):
                    _mark()
                return {"status": "closed", "closed": [12345]}

            def switch_window(self, *_a: Any, **_k: Any) -> bool:
                _helpers._xdotool("windowactivate", "12345")
                return True

        return DesktopSession(
            _MarkingBackend(), tmp_path / "session", settle=0, annotate=False
        )

    @pytest.mark.parametrize(
        "request_payload",
        [
            {
                "command": "perform",
                "plan": {
                    "steps": [
                        {
                            "step_id": "click_ok",
                            "action": {"type": "click", "coords": {"x": 1, "y": 2}},
                        }
                    ]
                },
            },
            {"command": "attach", "window_id": "12345"},
            {"command": "close_launch", "timeout": 0},
        ],
        ids=["perform", "attach", "close_launch"],
    )
    def test_evidence_reaches_the_live_result_and_the_journal(
        self, tmp_path, monkeypatch, request_payload
    ):
        from src.runjournal import read_runjournal

        session = self._session(tmp_path, monkeypatch)
        response = session.process({**request_payload, "mode": "best_effort"})
        session.close()

        assert response.get("execution"), (
            f"{request_payload['command']} published no execution evidence"
        )
        assert response["dispatched"] is YES
        assert response["execution"]["primary"]["dispatched"] is YES

        rows = [
            row
            for row in read_runjournal(tmp_path / "session" / "runjournal.jsonl")
            if "response_projection" in row
        ]
        projections = [
            row["response_projection"]
            for row in rows
            if row.get("command") == request_payload["command"]
        ]
        assert projections, "the durable trace lost the response entirely"
        assert projections[-1]["dispatched"] is YES
        assert projections[-1]["execution"]["primary"]["dispatched"] is YES

    @pytest.mark.parametrize("surface", ["full", "agent"])
    def test_attach_without_activation_publishes_no_activity(
        self, tmp_path, monkeypatch, surface
    ):
        """Pure bookkeeping attach must not inherit activity it never did.

        `attach` is on the covered list because it CAN activate, not
        because it always does. The rule is symmetric, and it has to hold
        on every projection: a command that merely records which window is
        current crossed no boundary, and a YES anywhere downstream would be
        the same lie in the other direction. The activating branch is
        proved separately above; only the platform differs here.
        """
        import io
        import json

        from src.mcp_server import McpSessionServer
        from src.runjournal import read_runjournal

        session = self._session(tmp_path, monkeypatch)

        # Same real command body, registry and MCP server as the activating
        # case; the only difference is a backend whose attach performs no
        # focus change - exactly the bookkeeping-only platform.
        session.backend.switch_window = lambda *a, **k: True

        call = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "attach", "arguments": {"window_id": "12345", "mode": "best_effort"}},
        })
        output = io.StringIO()
        McpSessionServer(session, tool_surface=surface).serve(
            io.StringIO(call + "\n"), output
        )
        payloads = []
        for line in output.getvalue().splitlines():
            for block in (json.loads(line).get("result") or {}).get("content", []):
                if block.get("type") == "text":
                    payloads.append(json.loads(block["text"]))
        session.close()

        assert payloads, f"the {surface} MCP surface returned no result payload"
        live = payloads[-1]
        projections = [
            row["response_projection"]
            for row in read_runjournal(tmp_path / "session" / "runjournal.jsonl")
            if "response_projection" in row and row.get("command") == "attach"
        ]
        assert projections, "the durable trace lost the response entirely"

        for label, payload in (("MCP", live), ("runjournal", projections[-1])):
            assert payload.get("dispatched") is not YES, (
                f"a bookkeeping attach claimed a platform invocation on {label}"
            )
            execution = payload.get("execution")
            if execution is not None:
                assert execution["primary"]["dispatched"] is NO
                assert execution["auxiliary"]["dispatched"] is NO
        assert live.get("execution") == projections[-1].get("execution"), (
            "MCP and the durable trace disagree about a request that did nothing"
        )

    def test_a_read_publishes_nothing_it_did_not_measure(self, tmp_path, monkeypatch):
        session = self._session(tmp_path, monkeypatch)
        response = session.process({"command": "observe"})
        session.close()
        assert "execution" not in response
        assert "dispatched" not in response

    # `perform` is a diagnostic tool and only exists on the full surface;
    # `act` is the agent surface's own mutating tool. Each surface is driven
    # through a mutation it actually exposes.
    @pytest.mark.parametrize(
        "surface,tool_call",
        [
            (
                "full",
                {
                    "name": "perform",
                    "arguments": {
                        "mode": "best_effort",
                        "plan": {
                            "steps": [
                                {
                                    "step_id": "click_ok",
                                    "action": {
                                        "type": "click",
                                        "coords": {"x": 1, "y": 2},
                                    },
                                }
                            ]
                        },
                    },
                },
            ),
            (
                "agent",
                {
                    "name": "act",
                    "arguments": {
                        "mode": "best_effort",
                        "action": {"type": "click", "coords": {"x": 1, "y": 2}},
                    },
                },
            ),
            # `attach` and `close_launch` are exposed by the server in their
            # own right, and each reaches a primitive. Driving only `perform`
            # and `act` would leave their MCP projection - a different code
            # path from the session return - unproven.
            (
                "full",
                {"name": "attach", "arguments": {"window_id": "12345", "mode": "best_effort"}},
            ),
            (
                "agent",
                {"name": "attach", "arguments": {"window_id": "12345", "mode": "best_effort"}},
            ),
            (
                "full",
                {"name": "close_launch", "arguments": {"timeout": 0, "mode": "best_effort"}},
            ),
        ],
        ids=[
            "full_perform",
            "agent_act",
            "full_attach",
            "agent_attach",
            "full_close_launch",
        ],
    )
    def test_live_mcp_result_carries_the_same_evidence(
        self, tmp_path, monkeypatch, surface, tool_call
    ):
        """The LIVE MCP result, on both surfaces, not just the journal.

        A durable record that says YES beside an MCP result that omits the
        fact - and therefore means NO - is the exact asymmetry the contract
        forbids. This drives a real mutating command through the shipped
        `McpSessionServer` over the same real session. Both surfaces carry
        the request-wide ``dispatched``; the agent surface drops the scoped
        receipt only once it is settled, and the full surface carries the
        journal's own object.
        """
        import io
        import json

        from src.mcp_server import McpSessionServer

        session = self._session(tmp_path, monkeypatch)
        call = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": tool_call,
            }
        )
        output = io.StringIO()
        McpSessionServer(session, tool_surface=surface).serve(
            io.StringIO(call + "\n"), output
        )
        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        payloads = []
        for response in responses:
            for block in (response.get("result") or {}).get("content", []):
                if block.get("type") == "text":
                    payloads.append(json.loads(block["text"]))
        assert payloads, f"the {surface} MCP surface returned no result payload"
        result = payloads[-1]
        assert result["dispatched"] is YES

        from src.runjournal import read_runjournal

        session.close()
        projections = [
            row["response_projection"]
            for row in read_runjournal(tmp_path / "session" / "runjournal.jsonl")
            if "response_projection" in row
            and row.get("command") == tool_call["name"]
        ]
        assert projections, "the durable trace lost the response entirely"
        assert projections[-1]["dispatched"] is result["dispatched"]
        receipt = live_execution(result, projections[-1]["execution"], surface)
        if receipt is not None:
            assert receipt["primary"]["dispatched"] is YES
            # Not merely "a YES is present": the MCP projection is a different
            # code path from the session return, so it must carry the SAME
            # object the durable trace kept - never booleanized, narrowed or
            # rebuilt from the outcome label.
            assert projections[-1]["execution"] == receipt, (
                f"the {surface} MCP projection and the durable trace disagree "
                f"about what this request executed"
            )
