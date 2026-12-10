"""Second admission round, on production routes only.

Three things an earlier build still got wrong:

* a stale AUXILIARY preparation receipt classified the PRIMARY mutation;
* mission resume read ``outcome_certainty`` and ignored ``retry_safe``;
* a caught interrupt lived on the MCP server instance, not on its request.

Every case below is driven through the shipped route: the real
``DesktopSession.type``, the real executor, the real Linux receipt wrapper
and the real (unstubbed) ``switch_window``; the real mission resume
validator over a real checkpoint; the real MCP ``serve``/``_handle_line``/
``_call_tool`` entrypoints.
"""

from __future__ import annotations

import copy
import importlib
import io
import json
import pathlib
from typing import Any

import numpy as np
import pytest

from tests.authority_helpers import best_effort_operation
from src.platform.contracts import InputError
from src.platform.dispatch_scope import AUXILIARY, NO, PRIMARY, UNKNOWN, YES


# ── the real Linux text route, with a real preparation receipt ───────────


def _real_linux_text_session(tmp_path, monkeypatch, *, focused: bool):
    """A shipped ``DesktopSession`` over a shipped ``LinuxBackend``.

    Only the OS boundary is stubbed: xdotool's subprocess, the provider
    scene read, the window inventory and OCR. ``switch_window`` itself, its
    receipt wrapper, the executor and the classifier are the real ones -
    they are what is under test.
    """
    from src.backends.linux import LinuxBackend, _helpers
    from src.session import DesktopSession
    import src.vision.ocr as ocr

    class _Completed:
        returncode = 0
        stdout = "291\n"
        stderr = ""

    monkeypatch.setattr(_helpers, "_run_timed_subprocess", lambda *a, **k: _Completed())
    monkeypatch.setattr(_helpers, "_run_contained_helper", lambda *a, **k: _Completed())
    monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")
    monkeypatch.setattr(ocr, "list_text", lambda *a, **k: [])

    backend = LinuxBackend.__new__(LinuxBackend)
    backend._platform_managed = True          # the receipt wrapper is live
    backend._window_id = 291
    backend._pid = 42
    backend._window_generation = 1
    backend._a11y_generation = 1
    backend._last_input_result = None
    backend._last_input_receipt_slice = None
    backend._last_capture_result = None
    backend._a11y_client = None
    backend._last_action_family = None
    backend.read_window_scene = None
    windows = [{"window_id": "291", "title": "T", "source": "x11"}]
    backend.list_desktop_windows = lambda **_k: windows
    backend.list_windows = lambda **_k: windows
    # Not focused, so the shipped preparation really calls switch_window.
    backend.get_window_info = lambda **_k: {"window_id": "291", "focused": False}
    backend.snapshot_scene_tree = backend.snapshot_tree = lambda **_k: {
        "controls": [
            {
                "automation_id": "Field",
                "name": "Field",
                "role": "textbox",
                "bbox": {"left": 10, "top": 10, "width": 100, "height": 24},
            }
        ]
    }
    backend.screenshot = lambda **_k: np.zeros((400, 300, 3), dtype=np.uint8)
    backend.screenshot_region = lambda bbox=None: np.zeros((400, 300, 3), dtype=np.uint8)
    backend.scroll_into_view = lambda **_k: "scrolled"
    backend.focus = lambda **_k: "xdotool:click"
    backend.get_control_state = lambda **_k: {"focused": focused}

    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    session.process({"command": "observe"})
    return session, backend


def _journal_rows(path: pathlib.Path):
    from src.runjournal import read_runjournal

    return [row for row in read_runjournal(path) if row.get("type") == "dispatch_finished"]


def _walk_dicts(value):
    """Every nested mapping in a trace row, in no particular order."""
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _walk_dicts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_dicts(item)




class TestStaleAuxiliaryReceipt:
    def test_preparation_receipt_never_classifies_the_requested_write(
        self, tmp_path, monkeypatch
    ):
        """The blocker, end to end on the public ``type`` route.

        The shipped preparation brings the window forward through the REAL
        wrapped ``switch_window``, which mints an AUXILIARY receipt whose
        own outcome is honestly ``applied``. The requested write then
        refuses at the focus gate, before any PRIMARY primitive. Consuming
        the single receipt slot blind handed that ``applied`` to the
        classifier and published a write that never happened.
        """
        session, backend = _real_linux_text_session(
            tmp_path, monkeypatch, focused=False
        )
        # ``real_focus: true`` asks for the focus path, whose preparation is
        # what this blocker is about; a plain replacement now takes the
        # direct semantic route and prepares nothing.
        result = session.process(
            {"command": "type", "target": "tree:field", "text": "x", "mode": "best_effort",
             "real_focus": True}
        )
        session._runjournal.finish()
        rows = [row for row in _journal_rows(tmp_path / "session" / "runjournal.jsonl")
                if row.get("command") == "type"]
        session.close()

        # The preparation really dispatched - this is not a vacuous case.
        assert result["execution"]["auxiliary"]["dispatched"] is YES
        assert result["dispatched"] is YES, "request-wide fact must show the prep"
        assert result["execution"]["primary"]["dispatched"] is NO
        assert result["execution"]["primary"]["effect"] == "not_applied", (
            "a stale AUXILIARY preparation receipt classified the requested "
            "PRIMARY mutation"
        )
        assert result["execution"]["retry_safe"] is False
        # The window activation APPLIED. The requested write
        # is still measured as never invoked (above), but the published
        # outcome and the durable row are never a clean `not_applied` over
        # an applied preparation effect - and they agree with each other.
        assert result["enter"]["outcome"] == "unknown"
        assert result["authorization"]["requested_mutation_applied"] is None
        assert rows and rows[-1]["outcome_certainty"] == "unknown", (
            "the durable record disagreed with the live result"
        )

    def test_a_genuine_primary_receipt_is_still_honoured(
        self, tmp_path, monkeypatch
    ):
        """The sibling case: the ownership filter must not eat real receipts.

        The same route, but focus verifies and the write goes down the
        keyboard branch, so the SHIPPED wrapped ``type_text`` runs and mints
        its own PRIMARY receipt before the readback verification fails. That
        receipt is this action's own, and the classifier must still see it.
        """
        session, backend = _real_linux_text_session(
            tmp_path, monkeypatch, focused=True
        )
        result = session.process(
            {
                "command": "type",
                "target": "tree:field",
                "text": "x",
                "replace": False,
                "mode": "best_effort",
            }
        )
        session.close()

        assert result["execution"]["primary"]["dispatched"] is YES, (
            "the ownership repair filtered out a genuine PRIMARY receipt"
        )
        assert result["execution"]["retry_safe"] is False
        # The scope mark alone would pass even if the receipt were filtered
        # out, so read the receipt the classifier actually consumed: the
        # executor's failure row carries it into the session trace.
        receipts = []
        for raw in (tmp_path / "session" / "session.jsonl").read_text().splitlines():
            if not raw.strip():
                continue
            try:
                row = json.loads(raw)
            except ValueError:
                continue
            for candidate in _walk_dicts(row):
                received = candidate.get("input")
                if isinstance(received, dict) and received.get("action"):
                    receipts.append(received)
        primary = [r for r in receipts if r.get("action") == "type_text"]
        assert primary, (
            "the action's own PRIMARY receipt never reached the classifier"
        )
        assert primary[-1].get("outcome") == "applied"
        assert primary[-1].get("dispatched") is True

    def test_a_primary_exception_receipt_is_stamped_with_its_own_slice(
        self, monkeypatch
    ):
        """The exception path must stamp too, and stamp first.

        A PRIMARY primitive that RAISES builds its receipt in the wrapper's
        ``except`` branch. If that receipt reached the slot without its own
        ownership and slice coordinate - or reached it one statement BEFORE
        that identity was bound - filtered consumption could not tell it
        from the AUXILIARY preparation receipt it replaced, which is the
        exact confusion the blocker was. Real ``LinuxBackend``, real receipt
        wrapper, real ``InputRouter``; only xdotool's subprocess is stubbed.
        """
        from src.backends.linux import LinuxBackend, _helpers
        from src.platform.dispatch_scope import auxiliary_scope, request_scope

        class _Completed:
            returncode = 0
            stdout = "291\n"
            stderr = ""

        def _run(binary, cmd, **_k):
            if any(str(part).startswith("key") for part in cmd):
                raise RuntimeError("xdotool key exploded")
            return _Completed()

        monkeypatch.setattr(_helpers, "_run_timed_subprocess", _run)
        monkeypatch.setattr(_helpers, "_run_contained_helper", _run)
        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        writes: list = []

        class _SlotProbe(LinuxBackend):
            """Records the order the wrapper publishes slot and identity."""

            @property
            def _last_input_result(self):
                return self.__dict__.get("_probe_result")

            @_last_input_result.setter
            def _last_input_result(self, value):
                writes.append("result")
                self.__dict__["_probe_result"] = value

            @property
            def _last_input_receipt_slice(self):
                return self.__dict__.get("_probe_slice")

            @_last_input_receipt_slice.setter
            def _last_input_receipt_slice(self, value):
                writes.append("slice")
                self.__dict__["_probe_slice"] = value

        backend = _SlotProbe.__new__(_SlotProbe)
        backend._platform_managed = True        # the receipt wrapper is live
        backend._window_id = 291
        backend._pid = 42
        backend._window_generation = 1
        backend._a11y_generation = 1
        backend._last_input_result = None
        backend._last_input_receipt_slice = None
        backend._last_capture_result = None
        backend._a11y_client = None
        backend._last_action_family = None
        backend._input_router = None
        backend._capture_broker = None
        window = {"window_id": "291", "title": "T", "source": "x11"}
        backend.list_desktop_windows = lambda **_k: [window]
        backend.list_windows = lambda **_k: [window]
        backend.get_window_info = lambda: {"window_id": "291", "focused": False}

        writes.clear()
        with request_scope() as scope:
            with best_effort_operation("act", action_type="switch_window"):
                with auxiliary_scope():
                    backend.switch_window(window_id="291")
            assert writes == ["slice", "result"], (
                "the receipt was reachable through the slot before its own "
                f"identity was bound: {writes}"
            )
            writes.clear()
            prepared = backend._last_input_result
            assert prepared.action == "switch_window"
            assert prepared.outcome == "applied", "the prep must really dispatch"
            assert backend._last_input_receipt_slice[0] == AUXILIARY

            baseline = len(scope)
            with best_effort_operation("act", action_type="press_key"):
                with pytest.raises(InputError):
                    backend.press_key(key="Delete")
            assert writes[:2] == ["slice", "result"], (
                "the exception receipt was reachable through the slot before "
                f"its own identity was bound: {writes}"
            )

            stamped = backend._last_input_receipt_slice
            assert stamped[0] == PRIMARY, (
                "the exception-built receipt kept the preparation's ownership"
            )
            assert stamped[1] >= baseline, (
                "the exception-built receipt kept a pre-baseline coordinate"
            )

            consumed = backend.consume_input_result(
                ownership=PRIMARY, since=baseline
            )

        assert consumed is not None, "a current PRIMARY receipt was filtered out"
        assert consumed.action == "press_key", (
            "filtered consumption answered with the earlier AUXILIARY receipt"
        )
        assert consumed.outcome == "not_applied"
        assert backend._last_input_result is None, "the slot must still drain"

    def test_a_preparation_only_slot_answers_nothing_to_primary(self, monkeypatch):
        """The other half: no PRIMARY receipt exists, so none is returned.

        Same real wrapper and same slot, but the requested mutation never
        reaches a primitive. Filtered consumption must answer ``None`` -
        and must still drain, so the prep receipt cannot survive forward.
        """
        from src.backends.linux import LinuxBackend, _helpers
        from src.platform.dispatch_scope import auxiliary_scope, request_scope

        class _Completed:
            returncode = 0
            stdout = "291\n"
            stderr = ""

        monkeypatch.setattr(
            _helpers, "_run_timed_subprocess", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(
            _helpers, "_run_contained_helper", lambda *a, **k: _Completed()
        )
        monkeypatch.setattr(_helpers.shutil, "which", lambda _n: "/usr/bin/xdotool")

        backend = LinuxBackend.__new__(LinuxBackend)
        backend._platform_managed = True
        backend._window_id = 291
        backend._pid = 42
        backend._window_generation = 1
        backend._a11y_generation = 1
        backend._last_input_result = None
        backend._last_input_receipt_slice = None
        backend._last_capture_result = None
        backend._a11y_client = None
        backend._last_action_family = None
        backend._input_router = None
        backend._capture_broker = None
        window = {"window_id": "291", "title": "T", "source": "x11"}
        backend.list_desktop_windows = lambda **_k: [window]
        backend.list_windows = lambda **_k: [window]
        backend.get_window_info = lambda: {"window_id": "291", "focused": False}

        with request_scope() as scope:
            with best_effort_operation("act", action_type="switch_window"):
                with auxiliary_scope():
                    backend.switch_window(window_id="291")
            baseline = len(scope)
            consumed = backend.consume_input_result(
                ownership=PRIMARY, since=baseline
            )

        assert consumed is None, (
            "an AUXILIARY preparation receipt answered for a PRIMARY mutation"
        )
        assert backend._last_input_result is None, "the slot must still drain"


# ── mission resume consumes retry safety, not the label ──────────────────


def _mission_router(tmp_path, execution, *, observe_ok=True):
    """A real federated router whose mutating step refuses with `execution`.

    Everything here is the shipped mission machinery: `mission_run` persists
    a real checkpoint chain and `mission_resume` reopens it and decides. The
    only fixture is the child desktop, and it is the repository's own.
    """
    checkpoint = importlib.import_module("tests.sdk.test_mission_checkpoint")
    shared = checkpoint._SharedDesktop()
    shared.act_outcomes = ["not_applied"]
    router, wslg, windows, shared = checkpoint._router(tmp_path, shared=shared)
    original = type(windows).process

    def _process(self, request):
        if request.command == "observe" and not observe_ok:
            from src.sdk.contracts import ErrorPayload, Response

            self.requests.append(request)
            return Response(
                ok=False,
                protocol=self.protocol,
                request_id=request.id,
                error=ErrorPayload(type="Refused", message="window gone"),
            )
        response = original(self, request)
        if (
            request.command == "act"
            and isinstance(response.result, dict)
            and response.result.get("outcome") == "not_applied"
            and execution is not None
        ):
            response.result["dispatched"] = True
            response.result["execution"] = copy.deepcopy(execution)
        return response

    windows.process = _process.__get__(windows, type(windows))
    return checkpoint, router, windows, shared


def _acts(child):
    return [r for r in child.requests if r.command == "act"]


_REVALIDATION_EXECUTION = {
    "primary": {"dispatched": False, "effect": "not_applied"},
    "auxiliary": {"dispatched": True},
    "unresolved_effects": False,
    "retry_safe": False,
    "retry_blocked_by": ["revalidate_target_after_auxiliary_activity"],
}


class TestMissionResumeConsumesRetrySafety:
    """Driven through the shipped `mission_run` / `mission_resume` route."""

    @staticmethod
    def _run_and_pause(checkpoint, router):
        from src.sdk.contracts import Request

        receipt = checkpoint._result(
            router.process(
                Request(command="mission_run", args={"manifest": checkpoint._mission()})
            )
        )
        assert receipt["mission_outcome"] == "not_applied", receipt["mission_outcome"]
        return receipt

    @staticmethod
    def _resume(checkpoint, router, run_id):
        from src.sdk.contracts import Request

        return router.process(
            Request(
                command="mission_resume",
                args={"run_id": run_id, "manifest": checkpoint._mission()},
            )
        )

    def test_revalidation_precedes_the_repeated_mutation(self, tmp_path):
        checkpoint, router, windows, _shared = _mission_router(
            tmp_path, _REVALIDATION_EXECUTION
        )
        receipt = self._run_and_pause(checkpoint, router)
        step = [s for s in receipt["task_steps"] if s["step_id"] == "mutate"][-1]
        assert step["execution"]["retry_safe"] is False, (
            "the step receipt did not durably carry its execution evidence"
        )

        before = len(_acts(windows))
        resumed = self._resume(checkpoint, router, receipt["run_id"])
        assert resumed.ok is True, resumed.error
        retry_index = [
            index for index, r in enumerate(windows.requests) if r.command == "act"
        ][before]
        revalidations = [
            index
            for index, r in enumerate(windows.requests)
            if r.command == "observe" and str(r.id or "").endswith(":revalidate")
        ]
        assert revalidations, (
            "the retry was permitted without the fresh resolution its own "
            "evidence demanded"
        )
        assert min(revalidations) < retry_index, (
            "the mutation was repeated before its revalidation"
        )

    def test_failed_revalidation_holds_the_step(self, tmp_path):
        checkpoint, router, windows, _shared = _mission_router(
            tmp_path, _REVALIDATION_EXECUTION, observe_ok=False
        )
        receipt = self._run_and_pause(checkpoint, router)
        before = len(_acts(windows))
        response = self._resume(checkpoint, router, receipt["run_id"])
        assert response.ok is False
        assert response.error.details["resume"]["code"] == "target_revalidation_failed"
        assert len(_acts(windows)) == before, (
            "the mutation was repeated after a failed revalidation"
        )

    @pytest.mark.parametrize(
        "execution",
        [
            {
                "primary": {"dispatched": None, "effect": "not_applied"},
                "retry_safe": False,
                "retry_blocked_by": ["primary_invocation_unknown"],
            },
            {
                "primary": {"dispatched": False, "effect": "not_applied"},
                "unresolved_effects": True,
                "retry_safe": False,
                "retry_blocked_by": ["unresolved_effects"],
            },
        ],
        ids=["invocation_unknown", "unresolved"],
    )
    def test_undischargeable_evidence_never_replays(self, tmp_path, execution):
        checkpoint, router, windows, _shared = _mission_router(tmp_path, execution)
        receipt = self._run_and_pause(checkpoint, router)
        before = len(_acts(windows))
        response = self._resume(checkpoint, router, receipt["run_id"])
        assert response.ok is False
        assert response.error.details["resume"]["code"] == (
            "unresolved_execution_evidence"
        )
        assert len(_acts(windows)) == before, "an unresolved mutation was redispatched"

    def test_a_historical_row_without_execution_keeps_the_label(self, tmp_path):
        """Compatibility: a checkpoint carrying no execution object retries."""
        checkpoint, router, windows, _shared = _mission_router(tmp_path, None)
        receipt = self._run_and_pause(checkpoint, router)
        step = [s for s in receipt["task_steps"] if s["step_id"] == "mutate"][-1]
        assert "execution" not in step
        before = len(_acts(windows))
        resumed = self._resume(checkpoint, router, receipt["run_id"])
        assert resumed.ok is True, resumed.error
        assert len(_acts(windows)) > before, (
            "a historical row lost its label-only retry"
        )


# ── the pending interrupt belongs to exactly one request ─────────────────


def _tool_line(request_id: int, name: str = "brief") -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": {}},
        }
    )


@pytest.fixture()
def mcp_server(tmp_path, monkeypatch):
    from src.mcp_server import McpSessionServer
    from src.sdk.client import InProcessClient
    from src.session import DesktopSession

    test_session = __import__("tests.test_session", fromlist=["FakeBackend"])
    backend = test_session.FakeBackend()
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    server = McpSessionServer(InProcessClient(session), tool_surface="agent")
    yield server, backend, session
    try:
        session.close()
    except Exception:
        pass


class TestPendingInterruptIsRequestLocal:
    @staticmethod
    def _arm(server, backend, monkeypatch):
        """Make the NEXT tool call raise a cancellation, once.

        Armed at the shipped typed client, which is where a real
        cancellation lands: it re-raises rather than swallowing.
        """
        client = server.client
        original = type(client).process
        state = {"armed": True}

        def _boom(self, request):
            if state["armed"]:
                state["armed"] = False
                raise KeyboardInterrupt()
            return original(self, request)

        monkeypatch.setattr(type(client), "process", _boom)
        return state

    def test_serve_writes_the_evidence_then_raises_once(
        self, mcp_server, monkeypatch
    ):
        server, backend, _session = mcp_server
        self._arm(server, backend, monkeypatch)
        out = io.StringIO()
        with pytest.raises(KeyboardInterrupt):
            server.serve(io.StringIO(_tool_line(1) + "\n" + _tool_line(2) + "\n"), out)
        frames = [json.loads(line) for line in out.getvalue().splitlines() if line]
        assert frames, "the cancellation outran its own evidence-bearing reply"
        assert server._pending_interrupt is None, (
            "the interrupt outlived its request on the server instance"
        )

    def test_direct_handle_line_does_not_leak_into_the_next_request(
        self, mcp_server, monkeypatch
    ):
        server, backend, _session = mcp_server
        self._arm(server, backend, monkeypatch)
        with pytest.raises(KeyboardInterrupt) as excinfo:
            server._handle_line(_tool_line(1))
        assert getattr(excinfo.value, "mcp_response", None) is not None, (
            "the direct caller lost the evidence-bearing response entirely"
        )
        assert server._pending_interrupt is None
        later = server._handle_line(_tool_line(2))
        assert later is not None
        assert server._pending_interrupt is None, (
            "a second unrelated request inherited the first one's interrupt"
        )

    def test_direct_call_tool_propagates_and_clears(self, mcp_server, monkeypatch):
        server, backend, _session = mcp_server
        self._arm(server, backend, monkeypatch)
        with pytest.raises(KeyboardInterrupt) as excinfo:
            server._call_tool(1, {"name": "brief", "arguments": {}})
        assert getattr(excinfo.value, "mcp_response", None) is not None, (
            "the direct caller lost the evidence-bearing response entirely"
        )
        assert server._pending_interrupt is None
        # Server reuse: the next call must be ordinary.
        again = server._call_tool(2, {"name": "brief", "arguments": {}})
        assert again is not None
        assert server._pending_interrupt is None

    def test_a_failed_write_still_clears_the_interrupt(
        self, mcp_server, monkeypatch
    ):
        server, backend, _session = mcp_server
        self._arm(server, backend, monkeypatch)

        class _BrokenOut:
            def write(self, _text):
                raise OSError("transport gone")

            def flush(self):
                pass

        with pytest.raises(KeyboardInterrupt):
            server.serve(io.StringIO(_tool_line(1) + "\n"), _BrokenOut())
        assert server._pending_interrupt is None, (
            "a failed write stranded the interrupt on the server"
        )
        # Reuse: the next request is ordinary, and raises nothing.
        assert server._handle_line(_tool_line(2)) is not None
