"""In-process typed client tests.

Hermetic: no desktop, no display, no network.  Two layers:

1. **Stub-based unit tests** — a minimal ``_StubSession`` proves the
   projection logic (ok / error-status / exception paths, hello, wire
   projection, dispatch-dict shaping) in isolation.
2. **Real-session integration tests** — a ``DesktopSession`` over a
   null backend proves the typed client produces the same outcome as the
   raw dict path (the pure-refactor equivalence), and that
   ``serve_jsonl`` is wire-equivalent to ``DesktopSession.serve()``.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from src.sdk.client import (
    InProcessClient,
    response_to_wire,
    serve_jsonl,
)
from src.sdk.contracts import (
    ErrorPayload,
    Request,
    Response,
    ServerCapabilities,
    Transport,
)


# ── Stub session for projection-logic unit tests ───────────────────────────


class _StubSession:
    """Minimal session surface for projection-logic tests."""

    PROTOCOL_VERSION = 10
    COMMANDS = ("observe", "act", "status", "close")

    def __init__(self) -> None:
        self.closed = False
        self.last_dispatch: Optional[Dict[str, Any]] = None

    def process(self, request: Dict[str, Any]) -> Dict[str, Any]:
        self.last_dispatch = request
        cmd = request.get("command")
        if cmd == "observe":
            return {"status": "ok", "label": request.get("label", "observe")}
        if cmd == "status":
            return {"status": "ok", "attached": False}
        if cmd == "fail-status":
            return {
                "status": "action_failed",
                "error": "missed",
                "trace_entry": {"error": "click did not land"},
            }
        if cmd == "fail-silent":
            return {"status": "failed"}  # no error field → diagnose path
        if cmd == "boom":
            raise RuntimeError("kaboom")
        if cmd == "non-dict":
            return "not a dict"  # type: ignore[return-value]
        return {"status": "ok"}

    def _hello(self, request: Dict[str, Any]) -> Dict[str, Any]:
        cp = request.get("client_protocol")
        if cp is not None and cp < 1:
            from src.session_common import ProtocolError

            raise ProtocolError(f"client protocol {cp} below minimum 1")
        return {
            "status": "ok",
            "protocol": 10,
            "min_client_protocol": 1,
            "commands": ["observe", "act", "status", "close"],
            "client_protocol": cp,
            "compat": "ok",
        }

    def close(self) -> None:
        self.closed = True

    def _diagnose_silent_failure(self, request, result) -> str:
        return "diagnosed: silent failure"

    def _write_response(self, stream, envelope: Dict[str, Any]) -> None:
        stream.write(json.dumps(envelope) + "\n")
        stream.flush()


# ── process() projection logic ─────────────────────────────────────────────


class TestProcessProjection:
    def test_ok_result_projected(self):
        c = InProcessClient(_StubSession())
        resp = c.process(Request(command="observe", args={"label": "x"}))
        assert resp.ok is True
        assert resp.protocol == 10
        assert resp.result == {"status": "ok", "label": "x"}
        assert resp.error is None
        assert resp.transport == Transport.IN_PROCESS.value

    def test_request_id_carried_through(self):
        c = InProcessClient(_StubSession())
        resp = c.process(Request(command="status", id="abc-123"))
        assert resp.request_id == "abc-123"

    def test_numeric_request_id_carried_without_string_coercion(self):
        c = InProcessClient(_StubSession())
        resp = c.process(Request(command="status", id=7))
        assert resp.request_id == 7
        assert response_to_wire(resp)["id"] == 7

    def test_transport_provenance_carried(self):
        c = InProcessClient(_StubSession())
        resp = c.process(
            Request(command="status", transport=Transport.UNIX_SOCKET.value)
        )
        assert resp.transport == "unix_socket"

    def test_error_status_projected_with_trace_message(self):
        c = InProcessClient(_StubSession())
        resp = c.process(Request(command="fail-status"))
        assert resp.ok is False
        assert resp.error.type == "ActionFailed"
        assert resp.error.message == "click did not land"
        assert resp.result is None

    def test_error_status_uses_result_error_when_no_trace(self):
        c = InProcessClient(_StubSession())
        resp = c.process(
            Request(command="act", args={"_force": "fail-status-no-trace"})
        )
        # force a result with error but no trace_entry.error
        stub = _StubSession()
        stub.process = lambda r: {"status": "error", "error": "plain error"}  # type: ignore[assignment]
        c2 = InProcessClient(stub)
        resp = c2.process(Request(command="act"))
        assert resp.ok is False
        assert resp.error.message == "plain error"

    def test_silent_failure_uses_diagnose(self):
        c = InProcessClient(_StubSession())
        resp = c.process(Request(command="fail-silent"))
        assert resp.ok is False
        assert resp.error.message == "diagnosed: silent failure"

    def test_exception_projected_as_error(self):
        c = InProcessClient(_StubSession())
        resp = c.process(Request(command="boom"))
        assert resp.ok is False
        assert resp.error.type == "RuntimeError"
        assert resp.error.message == "kaboom"

    def test_non_dict_result_wrapped(self):
        c = InProcessClient(_StubSession())
        resp = c.process(Request(command="non-dict"))
        assert resp.ok is True
        assert resp.result == {"value": "not a dict"}


class TestDispatchDict:
    def test_command_and_args_merged(self):
        stub = _StubSession()
        c = InProcessClient(stub)
        c.process(Request(command="observe", args={"label": "x", "verbosity": "compact"}))
        d = stub.last_dispatch
        assert d["command"] == "observe"
        assert d["label"] == "x"
        assert d["verbosity"] == "compact"

    def test_id_and_client_protocol_included_when_present(self):
        stub = _StubSession()
        c = InProcessClient(stub)
        c.process(
            Request(command="status", id="r1", client_protocol=10)
        )
        d = stub.last_dispatch
        assert d["id"] == "r1"
        assert d["client_protocol"] == 10

    def test_id_omitted_when_none(self):
        stub = _StubSession()
        c = InProcessClient(stub)
        c.process(Request(command="status"))
        assert "id" not in stub.last_dispatch


# ── hello() and close() ────────────────────────────────────────────────────


class TestHelloAndClose:
    def test_hello_returns_capabilities(self):
        c = InProcessClient(_StubSession())
        caps = c.hello(10)
        assert isinstance(caps, ServerCapabilities)
        assert caps.protocol_version == 10
        assert caps.min_client_protocol == 1
        assert caps.commands == ("observe", "act", "status", "close")
        assert caps.transports == ("in_process",)

    def test_hello_undeclared_client(self):
        c = InProcessClient(_StubSession())
        caps = c.hello(None)
        assert caps.protocol_version == 10

    def test_hello_below_minimum_raises(self):
        from src.session_common import ProtocolError

        c = InProcessClient(_StubSession())
        with pytest.raises(ProtocolError):
            c.hello(0)

    def test_close_delegates(self):
        stub = _StubSession()
        c = InProcessClient(stub)
        c.close()
        assert stub.closed is True

    def test_protocol_and_commands_properties(self):
        c = InProcessClient(_StubSession())
        assert c.protocol == 10
        assert c.commands == ("observe", "act", "status", "close")

    def test_session_property_exposes_wrapped(self):
        stub = _StubSession()
        c = InProcessClient(stub)
        assert c.session is stub


# ── wire projection ────────────────────────────────────────────────────────


class TestResponseToWire:
    def test_ok_wire_shape(self):
        resp = Response(
            ok=True, protocol=10, request_id="r1", result={"status": "ok"}
        )
        wire = response_to_wire(resp)
        assert wire == {
            "id": "r1",
            "ok": True,
            "protocol": 10,
            "result": {"status": "ok"},
        }

    def test_error_wire_shape(self):
        resp = Response(
            ok=False,
            protocol=10,
            request_id="r1",
            error=ErrorPayload(type="RuntimeError", message="x"),
        )
        wire = response_to_wire(resp)
        assert wire == {
            "id": "r1",
            "ok": False,
            "protocol": 10,
            "error": {"type": "RuntimeError", "message": "x"},
        }

    def test_error_wire_with_no_error_payload(self):
        resp = Response(ok=False, protocol=10, request_id="r1")
        wire = response_to_wire(resp)
        assert wire["error"]["type"] == "Unknown"


# ── Real-session integration: typed client == dict path ────────────────────


class _NullBackend:
    """Backend stub that satisfies DesktopSession without I/O."""


def _real_session(tmp_path: Path):
    """A real DesktopSession over a null backend (no display needed)."""
    from src.session import DesktopSession

    return DesktopSession(
        _NullBackend(), tmp_path / "session", settle=0, annotate=False
    )


class TestRealSessionEquivalence:
    """The typed client must produce the same outcome as the raw dict path."""

    def test_hello_equivalence(self, tmp_path):
        sess = _real_session(tmp_path)
        c = InProcessClient(sess)
        try:
            caps = c.hello(10)
            raw = sess.process({"command": "hello", "client_protocol": 10})
            assert caps.protocol_version == raw["protocol"]
            assert caps.min_client_protocol == raw["min_client_protocol"]
            assert caps.commands == tuple(raw["commands"])
        finally:
            sess.close()

    def test_status_equivalence(self, tmp_path):
        sess = _real_session(tmp_path)
        c = InProcessClient(sess)
        try:
            resp = c.process(Request(command="status"))
            assert resp.ok is True
            assert resp.protocol == sess.PROTOCOL_VERSION
            # status() returns the session-state dict (no top-level "status"
            # key) — the typed result IS that dict, projected unchanged.
            assert isinstance(resp.result, dict)
            assert "commands" in resp.result
        finally:
            sess.close()

    def test_unknown_command_is_error_not_crash(self, tmp_path):
        sess = _real_session(tmp_path)
        c = InProcessClient(sess)
        try:
            resp = c.process(Request(command="not_a_real_command"))
            assert resp.ok is False
            assert resp.error.type in ("ScriptError", "ActionFailed")
        finally:
            sess.close()

    def test_close_through_typed_client(self, tmp_path):
        sess = _real_session(tmp_path)
        c = InProcessClient(sess)
        c.close()
        assert sess.closed is True


# ── serve_jsonl wire equivalence with DesktopSession.serve() ──────────────


class TestServeJsonlEquivalence:
    """serve_jsonl must be wire-equivalent to DesktopSession.serve()."""

    @pytest.mark.parametrize(
        "lines",
        [
            # A hello + status + close sequence.
            [
                json.dumps({"command": "hello", "client_protocol": 10, "id": "1"}),
                json.dumps({"command": "status", "id": "2"}),
                json.dumps({"command": "close", "id": "3"}),
            ],
        ],
    )
    def test_wire_output_matches_serve(self, tmp_path, lines):
        from src.session import DesktopSession

        # Run the raw serve() path.
        sess_raw = DesktopSession(
            _NullBackend(), tmp_path / "raw", settle=0, annotate=False
        )
        in_raw = io.StringIO("".join(l + "\n" for l in lines))
        out_raw = io.StringIO()
        sess_raw.serve(in_raw, out_raw)
        raw_lines = [json.loads(l) for l in out_raw.getvalue().splitlines() if l.strip()]

        # Run the typed serve_jsonl() path.
        sess_typed = DesktopSession(
            _NullBackend(), tmp_path / "typed", settle=0, annotate=False
        )
        in_typed = io.StringIO("".join(l + "\n" for l in lines))
        out_typed = io.StringIO()
        serve_jsonl(InProcessClient(sess_typed), in_typed, out_typed)
        typed_lines = [
            json.loads(l) for l in out_typed.getvalue().splitlines() if l.strip()
        ]

        # Same number of output lines (ready + one per request).
        assert len(raw_lines) == len(typed_lines), (
            f"line count mismatch: raw={len(raw_lines)} typed={len(typed_lines)}"
        )
        # The ready envelope: compare ok/protocol/event (status differs by
        # session instance, so compare structure not values).
        assert raw_lines[0]["event"] == typed_lines[0]["event"] == "ready"
        assert raw_lines[0]["ok"] == typed_lines[0]["ok"] is True
        assert raw_lines[0]["protocol"] == typed_lines[0]["protocol"]
        # Each command response: ok, protocol, id, and result/error must match.
        for i, (r, t) in enumerate(zip(raw_lines[1:], typed_lines[1:]), 1):
            assert r["ok"] == t["ok"], f"line {i}: ok mismatch"
            assert r["protocol"] == t["protocol"], f"line {i}: protocol mismatch"
            assert r["id"] == t["id"], f"line {i}: id mismatch"
            # Compare the status discriminator only when it is a string;
            # the close command embeds the full session-status dict (with
            # session-specific output/trace paths), so a value comparison
            # there is meaningless — ok/protocol/id already cover structure.
            r_status = r.get("result", {}).get("status")
            t_status = t.get("result", {}).get("status")
            if isinstance(r_status, str):
                assert r_status == t_status, f"line {i}: result.status mismatch"
            # error shape, if present
            if "error" in r:
                assert "error" in t, f"line {i}: error missing in typed"
                assert r["error"]["type"] == t["error"]["type"]

    def test_serve_jsonl_emits_ready_first(self, tmp_path):
        sess = _real_session(tmp_path)
        out = io.StringIO()
        serve_jsonl(InProcessClient(sess), io.StringIO(""), out)
        first = json.loads(out.getvalue().splitlines()[0])
        assert first["event"] == "ready"
        assert first["ok"] is True
        assert first["protocol"] == sess.PROTOCOL_VERSION

    def test_serve_jsonl_closes_on_eof(self, tmp_path):
        sess = _real_session(tmp_path)
        serve_jsonl(InProcessClient(sess), io.StringIO(""), io.StringIO())
        assert sess.closed is True

    def test_serve_jsonl_malformed_line_is_error_not_crash(self, tmp_path):
        sess = _real_session(tmp_path)
        out = io.StringIO()
        serve_jsonl(
            InProcessClient(sess),
            io.StringIO("not json at all\n"),
            out,
        )
        lines = [json.loads(l) for l in out.getvalue().splitlines() if l.strip()]
        # ready + one error response.
        assert len(lines) == 2
        assert lines[1]["ok"] is False
        assert "error" in lines[1]

    def test_serve_jsonl_preserves_numeric_request_id(self, tmp_path):
        sess = _real_session(tmp_path)
        out = io.StringIO()
        serve_jsonl(
            InProcessClient(sess),
            io.StringIO('{"id":7,"command":"status"}\n'),
            out,
        )
        lines = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        assert lines[1]["ok"] is True
        assert lines[1]["id"] == 7
