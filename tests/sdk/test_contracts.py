"""Runtime contract tests.

Hermetic: no desktop, no display, no network, no daemon.  Construction
gates, round-trips, the version state machine, deadline arithmetic,
cancellation-token honesty, runtime-generation refusal, response
invariants, and module invariants — mirroring
``tests/workers/test_contracts.py``.
"""

from __future__ import annotations

import time

import pytest

from src.sdk.contracts import (
    REFUSAL_REASONS,
    SDK_CONTRACTS_VERSION,
    TRANSPORTS,
    CancellationOutcome,
    CancellationReceipt,
    CancellationToken,
    Deadline,
    ErrorPayload,
    Request,
    Response,
    RuntimeGeneration,
    SdkRefusal,
    SdkRefusalReason,
    ServerCapabilities,
    Transport,
    VersionCompat,
    VersionNegotiation,
)


# ── Factories ──────────────────────────────────────────────────────────────


def _request(**over) -> Request:
    base = dict(
        command="observe",
        args={"verbosity": "compact"},
        id="req-1",
        client_protocol=10,
        deadline_mono=None,
        transport=Transport.STDIO.value,
    )
    base.update(over)
    return Request(**base)


def _response_ok(**over) -> Response:
    base = dict(ok=True, protocol=10, request_id="req-1", result={"status": "ok"})
    base.update(over)
    return Response(**base)


def _response_err(**over) -> Response:
    base = dict(
        ok=False,
        protocol=10,
        request_id="req-1",
        error=ErrorPayload(type="ActionFailed", message="boom"),
    )
    base.update(over)
    return Response(**base)


def _caps(**over) -> ServerCapabilities:
    base = dict(
        protocol_version=10,
        min_client_protocol=1,
        commands=("observe", "act", "close"),
        transports=("in_process", "stdio", "unix_socket"),
        generation=0,
    )
    base.update(over)
    return ServerCapabilities(**base)


def _generation(**over) -> RuntimeGeneration:
    base = dict(generation=5, minted_at=100.0)
    base.update(over)
    return RuntimeGeneration(**base)


# ── Request ────────────────────────────────────────────────────────────────


class TestRequest:
    def test_round_trip(self):
        r = _request()
        assert Request.from_dict(r.to_dict()) == r

    def test_round_trip_preserves_all_fields(self):
        r = _request(
            command="act",
            args={"action": {"type": "click"}},
            id="abc-123",
            client_protocol=10,
            deadline_mono=999.5,
            transport=Transport.UNIX_SOCKET.value,
        )
        out = Request.from_dict(r.to_dict())
        assert out.command == "act"
        assert out.args == {"action": {"type": "click"}}
        assert out.id == "abc-123"
        assert out.client_protocol == 10
        assert out.deadline_mono == 999.5
        assert out.transport == "unix_socket"

    def test_defaults(self):
        r = Request(command="status")
        assert r.args == {}
        assert r.id is None
        assert r.client_protocol is None
        assert r.deadline_mono is None
        assert r.transport == Transport.IN_PROCESS.value

    def test_numeric_request_id_round_trip_preserves_type(self):
        request = Request(command="status", id=7)
        assert Request.from_dict(request.to_dict()).id == 7

        response = Response(ok=True, protocol=10, request_id=7, result={"status": "ok"})
        assert Response.from_dict(response.to_dict()).request_id == 7

    @pytest.mark.parametrize(
        "field,bad",
        [
            ("command", ""),
            ("command", None),
            ("command", 123),
            ("args", "not-a-dict"),
            ("id", ""),
            ("id", True),
            ("client_protocol", -1),
            ("client_protocol", True),
            ("deadline_mono", "x"),
            ("transport", "tcp"),
        ],
    )
    def test_construction_refuses_bad_field(self, field, bad):
        kwargs = dict(command="observe")
        kwargs[field] = bad
        with pytest.raises(ValueError):
            Request(**kwargs)

    def test_from_dict_ignores_unknown_keys(self):
        r = Request.from_dict({"command": "observe", "surprise": 1})
        assert r.command == "observe"


# ── ErrorPayload ───────────────────────────────────────────────────────────


class TestErrorPayload:
    def test_round_trip(self):
        e = ErrorPayload(type="version_mismatch", message="too old")
        assert ErrorPayload.from_dict(e.to_dict()) == e

    def test_type_mandatory(self):
        with pytest.raises(ValueError):
            ErrorPayload(type="")

    def test_message_defaults_empty(self):
        assert ErrorPayload(type="x").message == ""

    def test_structured_details_round_trip(self):
        e = ErrorPayload(
            type="cancelled",
            message="in flight",
            details={"cancellation": {"outcome": "indeterminate"}},
        )
        assert ErrorPayload.from_dict(e.to_dict()) == e

    def test_details_must_be_dict(self):
        with pytest.raises(ValueError):
            ErrorPayload(type="x", details="not-structured")


# ── Response ───────────────────────────────────────────────────────────────


class TestResponse:
    def test_ok_round_trip(self):
        r = _response_ok()
        out = Response.from_dict(r.to_dict())
        assert out.ok is True
        assert out.result == {"status": "ok"}
        assert out.error is None
        assert out.protocol == 10

    def test_error_round_trip(self):
        r = _response_err()
        out = Response.from_dict(r.to_dict())
        assert out.ok is False
        assert out.error == ErrorPayload(type="ActionFailed", message="boom")
        assert out.result is None

    def test_ok_with_error_refused(self):
        with pytest.raises(ValueError):
            Response(ok=True, protocol=10, error=ErrorPayload(type="x"))

    def test_error_with_result_refused(self):
        # A failed response MAY carry the session result: a refused/errored
        # result is the detail of its own failure (refusal receipt,
        # authorization decision). `ok` still arbitrates success.
        r = Response(ok=False, protocol=10, result={"status": "refused"})
        assert r.ok is False
        assert r.result == {"status": "refused"}
        out = Response.from_dict(r.to_dict())
        assert out.result == {"status": "refused"}
        assert out.error is None

    def test_protocol_mandatory_non_negative(self):
        with pytest.raises(ValueError):
            Response(ok=True, protocol=-1)

    def test_error_dict_coerced(self):
        # A nested dict for error is coerced into ErrorPayload.
        r = Response(ok=False, protocol=10, error={"type": "x", "message": "m"})
        assert isinstance(r.error, ErrorPayload)
        assert r.error.type == "x"

    def test_transport_validated(self):
        with pytest.raises(ValueError):
            Response(ok=True, protocol=10, transport="carrier-pigeon")


# ── ServerCapabilities ─────────────────────────────────────────────────────


class TestServerCapabilities:
    def test_round_trip(self):
        caps = _caps()
        out = ServerCapabilities.from_dict(caps.to_dict())
        assert out.protocol_version == 10
        assert out.commands == ("observe", "act", "close")
        assert out.generation == 0

    def test_commands_must_be_non_empty_strings(self):
        with pytest.raises(ValueError):
            _caps(commands=())
        with pytest.raises(ValueError):
            _caps(commands=("ok", ""))

    def test_transports_validated(self):
        with pytest.raises(ValueError):
            _caps(transports=("in_process", "tcp"))
        with pytest.raises(ValueError):
            _caps(transports=())

    def test_generation_non_negative(self):
        with pytest.raises(ValueError):
            _caps(generation=-1)


# ── Version negotiation state machine ──────────────────────────────────────


class TestVersionNegotiation:
    def test_undeclared_is_servable(self):
        v = VersionNegotiation.negotiate(None, server_protocol=10, min_client_protocol=1)
        assert v.compat == VersionCompat.UNDECLARED.value
        assert v.servable is True
        assert v.refusal_reason is None
        assert v.warning is None

    def test_ok_when_client_within_range(self):
        v = VersionNegotiation.negotiate(5, server_protocol=10, min_client_protocol=1)
        assert v.compat == VersionCompat.OK.value
        assert v.servable is True
        assert v.refusal_reason is None

    def test_ok_at_exact_server(self):
        v = VersionNegotiation.negotiate(10, server_protocol=10, min_client_protocol=1)
        assert v.compat == VersionCompat.OK.value
        assert v.servable is True

    def test_ok_at_exact_minimum(self):
        v = VersionNegotiation.negotiate(1, server_protocol=10, min_client_protocol=1)
        assert v.compat == VersionCompat.OK.value
        assert v.servable is True

    def test_newer_than_server_served_with_warning(self):
        v = VersionNegotiation.negotiate(12, server_protocol=10, min_client_protocol=1)
        assert v.compat == VersionCompat.NEWER_THAN_SERVER.value
        assert v.servable is True
        assert v.refusal_reason is None
        assert v.warning is not None
        assert "newer" in v.warning

    def test_below_minimum_refused(self):
        v = VersionNegotiation.negotiate(0, server_protocol=10, min_client_protocol=1)
        assert v.compat == VersionCompat.BELOW_MINIMUM.value
        assert v.servable is False
        assert v.refusal_reason == SdkRefusalReason.VERSION_MISMATCH.value

    def test_round_trip(self):
        v = VersionNegotiation.negotiate(12, server_protocol=10, min_client_protocol=1)
        out = VersionNegotiation.from_dict(v.to_dict())
        assert out.compat == v.compat
        assert out.warning == v.warning

    def test_negotiate_rejects_bool_protocol(self):
        with pytest.raises(ValueError):
            VersionNegotiation.negotiate(True, server_protocol=10, min_client_protocol=1)

    def test_direct_construction_rejects_bad_compat(self):
        with pytest.raises(ValueError):
            VersionNegotiation(
                client_protocol=5, server_protocol=10, min_client_protocol=1,
                compat="totally-fine",
            )


# ── Runtime generation ─────────────────────────────────────────────────────


class TestRuntimeGeneration:
    def test_matches_equal(self):
        g = _generation(generation=5)
        assert g.matches(5) is True

    def test_refuses_stale_after_restart(self):
        # Daemon advanced past the client (restart) → stale_generation.
        g = _generation(generation=5)
        assert g.matches(7) is False
        assert g.refusal_reason(7) == SdkRefusalReason.STALE_GENERATION.value

    def test_refuses_client_ahead_partial_upgrade(self):
        # Client ahead of daemon (partial-upgrade corruption) → version_mismatch.
        g = _generation(generation=5)
        assert g.matches(3) is False
        assert g.refusal_reason(3) == SdkRefusalReason.VERSION_MISMATCH.value

    def test_no_refusal_on_match(self):
        g = _generation(generation=5)
        assert g.refusal_reason(5) is None

    def test_matches_rejects_non_int(self):
        g = _generation(generation=5)
        with pytest.raises(ValueError):
            g.matches(True)  # bool is not a valid generation
        with pytest.raises(ValueError):
            g.matches("5")

    def test_round_trip(self):
        g = _generation(generation=9, minted_at=123.4)
        assert RuntimeGeneration.from_dict(g.to_dict()) == g

    def test_non_negative(self):
        with pytest.raises(ValueError):
            RuntimeGeneration(generation=-1, minted_at=1.0)


# ── Deadline ───────────────────────────────────────────────────────────────


class TestDeadline:
    def test_in_seconds(self):
        d = Deadline.in_seconds(5.0, now=100.0)
        assert d.deadline_mono == 105.0
        assert d.expired(104.0) is False
        assert d.expired(105.0) is True
        assert d.expired(200.0) is True

    def test_remaining_clamped_to_zero(self):
        d = Deadline.in_seconds(5.0, now=100.0)
        assert d.remaining(104.0) == pytest.approx(1.0)
        assert d.remaining(106.0) == 0.0  # never negative

    def test_at_absolute(self):
        d = Deadline.at(50.0)
        assert d.expired(49.0) is False
        assert d.expired(50.0) is True

    def test_rejects_negative_seconds(self):
        with pytest.raises(ValueError):
            Deadline.in_seconds(-1.0, now=0.0)

    def test_rejects_non_number_now(self):
        d = Deadline.at(50.0)
        with pytest.raises(ValueError):
            d.expired("soon")

    def test_round_trip(self):
        d = Deadline.at(77.7)
        assert Deadline.from_dict(d.to_dict()) == d

    def test_injected_clock_drives_arithmetic(self):
        # The whole point: tests drive the clock, no real time involved.
        clock = [100.0]
        d = Deadline.in_seconds(10.0, now=clock[0])
        assert d.expired(clock[0]) is False
        clock[0] += 10.0
        assert d.expired(clock[0]) is True


# ── Cancellation token and receipt ─────────────────────────────────────────


class TestCancellationToken:
    def test_starts_uncancelled(self):
        tok = CancellationToken()
        assert tok.is_cancelled is False
        assert tok.receipt is None

    def test_cancel_is_idempotent(self):
        tok = CancellationToken()
        tok.cancel("user-abort")
        tok.cancel("second")  # ignored
        assert tok.is_cancelled is True
        assert tok.cancel_reason == "user-abort"

    def test_cancel_reason_str_validated(self):
        tok = CancellationToken()
        with pytest.raises(ValueError):
            tok.cancel(reason=123)

    def test_completed_when_not_cancelled(self):
        tok = CancellationToken()
        rec = tok.record_outcome(CancellationOutcome.COMPLETED.value)
        assert rec.outcome == CancellationOutcome.COMPLETED.value
        assert rec.invented_outcome is False
        # idempotent — first observer wins
        rec2 = tok.record_outcome(CancellationOutcome.CANCELLED.value)
        assert rec2.outcome == CancellationOutcome.COMPLETED.value

    def test_cancelled_before_dispatch(self):
        tok = CancellationToken()
        tok.cancel("user-abort")
        rec = tok.record_outcome(CancellationOutcome.CANCELLED.value, reason="user-abort")
        assert rec.outcome == CancellationOutcome.CANCELLED.value

    def test_cancel_during_inflight_is_indeterminate(self):
        # The honest receipt: cancel arrived, dispatch reports completion.
        # Never invent an outcome; downgrade to indeterminate.
        tok = CancellationToken()
        tok.cancel("user-abort")
        rec = tok.record_outcome(CancellationOutcome.COMPLETED.value)
        assert rec.outcome == CancellationOutcome.INDETERMINATE.value
        assert rec.invented_outcome is False

    def test_record_outcome_first_observer_wins(self):
        tok = CancellationToken()
        first = tok.record_outcome(CancellationOutcome.COMPLETED.value)
        second = tok.record_outcome(CancellationOutcome.INDETERMINATE.value)
        assert second is first


class TestCancellationReceipt:
    def test_round_trip(self):
        rec = CancellationReceipt(
            outcome=CancellationOutcome.INDETERMINATE.value,
            reason="user-abort",
            detail="in flight",
        )
        assert CancellationReceipt.from_dict(rec.to_dict()) == rec

    def test_unknown_outcome_refused(self):
        with pytest.raises(ValueError):
            CancellationReceipt(outcome="maybe")

    def test_invented_outcome_always_false(self):
        for outcome in CancellationOutcome:
            assert (
                CancellationReceipt(outcome=outcome.value).invented_outcome is False
            )


# ── SdkRefusal ─────────────────────────────────────────────────────────────


class TestSdkRefusal:
    def test_each_reason_constructible(self):
        for reason in SdkRefusalReason:
            ref = SdkRefusal(reason=reason.value, detail="unit test")
            assert ref.reason == reason.value

    def test_unknown_reason_refused(self):
        with pytest.raises(ValueError):
            SdkRefusal(reason="made_up_reason")

    def test_round_trip(self):
        ref = SdkRefusal(
            reason=SdkRefusalReason.STALE_GENERATION.value,
            detail="daemon restarted",
            command="observe",
            request_id="req-1",
        )
        assert SdkRefusal.from_dict(ref.to_dict()) == ref

    def test_defaults_empty(self):
        ref = SdkRefusal(reason=SdkRefusalReason.BACKPRESSURE.value)
        assert ref.detail == ""
        assert ref.command == ""
        assert ref.request_id == ""


# ── Module invariants ──────────────────────────────────────────────────────


class TestModuleInvariants:
    def test_version_pinned(self):
        assert SDK_CONTRACTS_VERSION == 1

    def test_transports_pinned(self):
        # Pin the exact set so adding a transport is a deliberate decision.
        assert TRANSPORTS == ("in_process", "stdio", "unix_socket")

    def test_refusal_reasons_journal_persistent(self):
        # Journal-persistent string values — pin the exact set so a rename
        # is a deliberate schema-bump decision, not an accident.
        assert sorted(REFUSAL_REASONS) == sorted(
            r.value for r in SdkRefusalReason
        )
        assert sorted(r.value for r in SdkRefusalReason) == [
            "backpressure",
            "cancelled",
            "deadline_exceeded",
            "permission_drift",
            "stale_generation",
            "transport_closed",
            "unauthorized",
            "unknown_command",
            "version_mismatch",
        ]

    def test_transport_enum_matches_tuple(self):
        assert sorted(t.value for t in Transport) == sorted(TRANSPORTS)

    def test_no_heavy_imports(self):
        # Contract modules must stay stdlib-only so they are safe to import
        # anywhere (workers/contracts + browser/contracts convention).
        import src.sdk.contracts as mod

        source_path = mod.__file__
        assert source_path is not None
        text = open(source_path).read()
        for banned in (
            "import cv2",
            "import numpy",
            "import torch",
            "import dbus",
            "import websockets",
            "import opentelemetry",
            "import socketserver",
            "import asyncio",
            "from src.session",
            "from src.runjournal",
            "from src.platform",
        ):
            assert banned not in text, f"contract module imports {banned}"

    def test_non_sdk_modules_do_not_bypass_the_typed_clients(self):
        # Non-SDK modules may lazily import the daemon command surface, but
        # should not construct contract dataclasses directly. Typed projection
        # belongs in src/sdk/client.py and daemon_server.py.
        import os

        import src.sdk.contracts as mod

        root = os.path.dirname(os.path.dirname(os.path.dirname(mod.__file__)))
        src_root = os.path.join(root, "src")
        offenders = []
        for dirpath, dirnames, filenames in os.walk(src_root):
            # Skip the sdk package itself.
            if os.path.join("src", "sdk") in dirpath:
                continue
            for fn in filenames:
                if not fn.endswith(".py"):
                    continue
                path = os.path.join(dirpath, fn)
                try:
                    text = open(path).read()
                except OSError:
                    continue
                if (
                    "src.sdk.contracts" in text
                    or "from .sdk.contracts" in text
                    or "from src.sdk.contracts" in text
                ):
                    offenders.append(path)
        assert not offenders, f"contracts bypass typed clients in: {offenders}"
