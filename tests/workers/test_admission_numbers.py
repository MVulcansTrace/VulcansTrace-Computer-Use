"""Admission numeric semantics for claim / heartbeat / renew / run_payload.

What a caller may name for ``ttl``, ``output_limit_bytes`` and
``wall_limit``, what refuses before any slot effect, and what the admitted
edges actually produce: ordinary values unchanged, native deadline arithmetic
overflow refused before an envelope starts, beyond-float-range int wall limits
executing under the exact remaining budget, and issue/expiry validation that
stays at the post-start sample.

The same tests run on the frozen parent to distinguish repaired failures
from unchanged valid-input behavior.
"""

from __future__ import annotations

import json
import math
import subprocess
import sys
import threading
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, Iterator, List

import pytest

from src.workers.contracts import (
    WorkerLease,
    WorkerRefusal,
    WorkerRefusalReason,
)
from src.workers.supervisor import BoundedPayloadResult, QuotaReceipt, Supervisor, WorkerObservation
from src.workers.receipt_io import load_worker_receipt_json

from tests.workers import test_supervisor as ts


# ── Module fixtures: the shared helpers' pool/teardown, bound locally ──────

@pytest.fixture(autouse=True)
def owned_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Give this module's tests a pool of their own, created in ``tmp_path``."""
    pool = tmp_path / "pool"
    pool.mkdir()
    monkeypatch.setattr(ts, "_POOL", pool)
    return pool


@pytest.fixture(autouse=True)
def owned_supervisors() -> Iterator[None]:
    """Shut down, by handle, every supervisor these tests created."""
    try:
        yield
    finally:
        owned, ts._OWNED_SUPERVISORS[:] = list(ts._OWNED_SUPERVISORS), []
        for sup in owned:
            try:
                sup.shutdown()
            except Exception:  # noqa: BLE001 - teardown never masks a test result
                pass


# ── Shared shapes ──────────────────────────────────────────────────────────

#: Every way a caller can mistype a ttl, and the values the old ``ttl <= 0``
#: check let through (bool, nan, inf) or crashed on with TypeError
#: (str, None, Decimal, complex).
BAD_TTL = [
    True, False, "300", b"300", None, Decimal("1.5"), 1 + 0j,
    float("nan"), float("inf"), float("-inf"),
    0, 0.0, -1, -0.5,
]

#: Byte budgets that are not positive ints.  ``1.5``/``2.0``/``nan`` passed
#: the old ``<= 0`` check as floats; ``True`` passed as one.
BAD_OUTPUT_LIMIT = [
    0, -1, 1.5, 2.0, True, False, "64", b"64", None, float("nan"), Decimal("7"),
]


def _lease(lease_id: str = "a" * 32, **kw: Any) -> WorkerLease:
    """A well-formed lease for direct ``renew`` calls, overridable fieldwise."""
    fields: Dict[str, Any] = dict(
        lease_id=lease_id, slot_id="slot-1", generation=0,
        issued_at=100.0, renewed_at=100.0, expires_at=160.0,
    )
    fields.update(kw)
    return WorkerLease(**fields)


def _in_thread(fn, box: Dict[str, Any], key: str) -> threading.Thread:
    """Run ``fn`` in a daemon thread; its return value or its exception is the result."""
    def run() -> None:
        try:
            box[key] = fn()
        except BaseException as exc:  # noqa: BLE001 - a raise is often the result under test
            box[key] = exc
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


class _RecordingRuntime(ts.FakeRuntime):
    """A FakeRuntime that also records the timeout each payload ran under."""

    def __init__(self, spec, *, timeouts: List[float], **kw):
        super().__init__(spec, **kw)
        self._timeouts = timeouts

    def run(self, argv, *, timeout, extra_env=None) -> subprocess.CompletedProcess:
        self._timeouts.append(timeout)
        return super().run(argv, timeout=timeout, extra_env=extra_env)


def _recording_sup(timeouts: List[float], clock=None) -> tuple:
    """A supervisor whose envelopes record dispatch timeouts, like ``_supervisor``."""
    clock = ts.FakeClock() if clock is None else clock

    def factory(spec):
        return _RecordingRuntime(spec, timeouts=timeouts)

    sup = Supervisor(
        [ts._spec()], pool=ts._pool(), clock=clock, runtime_factory=factory,
        evidence_root=ts._pool().parent,
    )
    ts._OWNED_SUPERVISORS.append(sup)
    return sup, clock


# ── ttl refuses before any effect, in every slot state ────────────────────

class TestTtlRefusedBeforeAnyEffect:
    """An invalid ttl raises ValueError before lookup, reap, start or ownership."""

    @pytest.mark.parametrize("ttl", BAD_TTL)
    def test_idle_slot_starts_nothing(self, ttl):
        sup, clock, fakes, _ = ts._supervisor()
        with pytest.raises(ValueError):
            sup.claim("slot-1", ttl=ttl)
        assert fakes == []                       # no envelope was ever built
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.claims) == (0, 0, 0)
        assert slot.lease is None
        assert slot.ownership is None

    def test_expired_lease_is_not_lazily_reaped_and_still_reaps_later(self):
        sup, clock, fakes, _ = ts._supervisor()
        dying = ts._claimed(sup, ttl=10.0)
        clock.advance(20.0)                      # the lease is now expired
        for ttl in ("300", float("nan"), True, 0):
            with pytest.raises(ValueError):
                sup.claim("slot-1", ttl=ttl)
        slot = sup._slot("slot-1")
        assert (fakes[0].stop_count, slot.generation, slot.reaps) == (0, 0, 0)
        # ...and the pending expiry still reaps at the next admissible claim.
        fresh = ts._claimed(sup, ttl=10.0)
        assert fresh.generation == 1
        assert (slot.reaps, fakes[0].stop_count) == (1, 1)

    def test_held_slot_stays_held(self):
        sup, clock, fakes, _ = ts._supervisor()
        held = ts._claimed(sup)
        for ttl in BAD_TTL:
            with pytest.raises(ValueError):
                sup.claim("slot-1", ttl=ttl)
        refusal = sup.claim("slot-1")            # the valid-ttl refusal proves the hold
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.WORKER_REPLACED.value
        assert sup.gate(held) is None

    def test_closed_supervisor_refuses_instead_of_shutdown_refusal(self):
        sup, clock, fakes, _ = ts._supervisor()
        ts._claimed(sup)
        sup.shutdown()
        for value in (float("inf"), 0, "300"):
            with pytest.raises(ValueError):
                sup.claim("slot-1", ttl=value)

    def test_unknown_slot_raises_value_error_not_key_error(self):
        sup, clock, fakes, _ = ts._supervisor()
        for ttl in ("300", 0, True, float("nan")):
            with pytest.raises(ValueError):
                sup.claim("slot-nobody", ttl=ttl)
        with pytest.raises(KeyError):            # ordering: validation precedes lookup
            sup.claim("slot-nobody")


# ── output_limit_bytes refuses before any effect ──────────────────────────

class TestOutputLimitAdmission:
    """A byte budget is a positive int (not bool), judged before any effect."""

    @pytest.mark.parametrize("output_limit_bytes", BAD_OUTPUT_LIMIT)
    def test_idle_slot_starts_nothing(self, output_limit_bytes):
        sup, clock, fakes, _ = ts._supervisor()
        with pytest.raises(ValueError):
            sup.claim("slot-1", output_limit_bytes=output_limit_bytes)
        assert fakes == []
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.claims, slot.lease) == (0, 0, 0, None)
        assert slot.ownership is None

    @pytest.mark.parametrize("output_limit_bytes", [1.5, True, 0, None, float("nan")])
    def test_held_slot_stays_held(self, output_limit_bytes):
        sup, clock, fakes, _ = ts._supervisor()
        held = ts._claimed(sup)
        with pytest.raises(ValueError):
            sup.claim("slot-1", output_limit_bytes=output_limit_bytes)
        assert sup.gate(held) is None
        assert fakes[0].stop_count == 0

    @pytest.mark.parametrize("budget", [1, 10**400])
    def test_integer_budget_enforces_output_and_serializes_receipt(self, budget, tmp_path):
        sup, _, _, _ = ts._supervisor()
        lease = ts._claimed(sup, output_limit_bytes=budget)
        log = tmp_path / "payload.log"
        result = sup.run_payload_bounded(
            lease, [sys.executable, "-c", "print('quota')"], timeout=10.0, log_path=log,
        )
        if budget == 1:
            assert isinstance(result, WorkerObservation)
            quota = result.quota()
            assert quota["kind"] == "output_size" and quota["limit"] == 1
            assert (sup._slot("slot-1").reaps, quota["generation_after"]) == (1, 1)
            assert log.read_bytes() == b"q"
            wire, typed = result.receipt(), result.typed_receipt()
            assert isinstance(typed, QuotaReceipt) and typed.limit == 1
        else:
            assert isinstance(result, BoundedPayloadResult)
            assert result.returncode == 0 and result.output_bytes == 6
            assert log.read_bytes() == b"quota\n"
            wire, typed = result.to_dict(), result
        assert load_worker_receipt_json(json.dumps(wire, allow_nan=False)) == typed

    @pytest.mark.parametrize("state", ["expired", "closed", "unknown"])
    def test_invalid_budget_precedes_state_transitions(self, state):
        sup, clock, fakes, _ = ts._supervisor()
        lease = ts._claimed(sup, ttl=1.0)
        if state == "expired":
            clock.advance(2.0)
        elif state == "closed":
            sup.shutdown()
        slot = sup._slot("slot-1")
        before = (slot.lease, slot.claims, slot.reaps, slot.generation, fakes[0].stop_count)
        for budget in (True, float("nan"), 100.5):
            with pytest.raises(ValueError):
                sup.claim("unknown" if state == "unknown" else "slot-1", output_limit_bytes=budget)
        assert (slot.lease, slot.claims, slot.reaps, slot.generation, fakes[0].stop_count) == before


# ── ordinary values produce exactly what they always did ──────────────────

class TestRenewalValidation:
    def test_direct_renew_rejects_every_invalid_ttl(self):
        for ttl in BAD_TTL:
            with pytest.raises(ValueError, match="ttl"):
                _lease().renew(now=150.0, ttl=ttl)

    def test_fraction_duration_preserves_claim_renewal_and_expiry(self):
        sup, clock, fakes, _ = ts._supervisor()
        lease = ts._claimed(sup, ttl=Fraction(3, 2))
        assert lease.expires_at == 1.5
        clock.advance(0.5)
        renewed = sup.heartbeat(lease, ttl=Fraction(5, 2))
        assert isinstance(renewed, WorkerLease)
        assert renewed.renewed_at == 0.5
        assert renewed.expires_at == 3.0
        wire = json.dumps(renewed.to_dict(), allow_nan=False)
        assert WorkerLease.from_dict(json.loads(wire)) == renewed
        clock.advance(2.0)
        assert sup.gate(renewed) is None
        clock.advance(0.5)
        refusal = sup.gate(renewed)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.LEASE_EXPIRED.value


# ── small durations retain their native post-start value semantics ────────

class TestSubResolutionTtl:
    """Keep legitimate small durations and existing renewal semantics."""

    def test_representable_small_ttl_still_admits(self):
        sup, clock, fakes, _ = ts._supervisor()
        clock.advance(1.7e9)
        lease = ts._claimed(sup, ttl=1e-6)
        assert fakes[0].started is True
        assert lease.expires_at > clock.now      # native sum, strictly future

    def test_a_renewal_that_cannot_advance_is_refused_and_keeps_the_installed_lease(self):
        # The frozen renewal installed a lease born expired; the deadline is
        # now judged at the renewal sample and nothing is published.
        sup, clock, fakes, _ = ts._supervisor()
        clock.advance(1.7e9)
        lease = ts._claimed(sup, ttl=100.0)
        clock.advance(1.0)
        with pytest.raises(ValueError) as raised:
            sup.heartbeat(lease, ttl=5e-324)
        assert getattr(raised.value, "reason", None) == "deadline_not_advancing"
        slot = sup._slot("slot-1")
        assert slot.lease.expires_at == lease.expires_at   # the failed renewal replaced nothing
        assert sup.gate(lease) is None

    def test_direct_renew_keeps_prior_tiny_ttl_behavior(self):
        renewed = _lease().renew(now=1.7e9, ttl=5e-324)
        assert renewed.expires_at == renewed.renewed_at == 1.7e9
        assert renewed.is_expired(1.7e9)

    def test_invalid_ttl_outranks_an_expired_lease_at_heartbeat(self):
        sup, clock, fakes, _ = ts._supervisor()
        lease = ts._claimed(sup, ttl=10.0)
        clock.advance(20.0)                      # gate would refuse LEASE_EXPIRED
        with pytest.raises(ValueError):          # but domain validation judges first
            sup.heartbeat(lease, ttl=float("nan"))
        refusal = sup.heartbeat(lease, ttl=60.0)  # valid ttl: the gate still judges
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.LEASE_EXPIRED.value


# ── ttls beyond float summation refuse before any effect ──────────────────

class TestTtlBeyondFloatRange:
    """A finite int ttl past the float range has no native sum; the claim
    refuses with the arithmetic OverflowError before any effect — the old
    code started the envelope first and overflowed afterwards."""

    def test_claim_refuses_before_start(self):
        sup, clock, fakes, _ = ts._supervisor()
        with pytest.raises(OverflowError):
            sup.claim("slot-1", ttl=10**400)
        assert fakes == []                       # no envelope was built for the refused ttl
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.claims) == (0, 0, 0)

    def test_heartbeat_refuses_and_leaves_the_slot_untouched(self):
        sup, clock, fakes, _ = ts._supervisor()
        lease = ts._claimed(sup, ttl=100.0)
        with pytest.raises(OverflowError):
            sup.heartbeat(lease, ttl=10**400)
        slot = sup._slot("slot-1")
        assert slot.lease.expires_at == lease.expires_at   # the failed renewal replaced nothing

    def test_direct_renew_keeps_the_native_overflow(self):
        with pytest.raises(OverflowError):
            _lease().renew(now=150.0, ttl=10**400)


# ── the issue time stays the post-start sample ────────────────────────────

class _StartAdvancingRuntime(ts.FakeRuntime):
    """A FakeRuntime whose start advances the clock, like a real envelope start."""

    def __init__(self, spec, *, clock, **kw):
        super().__init__(spec, **kw)
        self._clock = clock

    def start(self, *, readiness_timeout: float = 10.0):
        self._clock.advance(3.0)                 # startup latency the claim absorbs
        return super().start(readiness_timeout=readiness_timeout)


class TestIssueTimePostStart:
    def _supervisor(self, clock) -> Supervisor:
        def factory(spec):
            return _StartAdvancingRuntime(spec, clock=clock)
        sup = Supervisor(
            [ts._spec()], pool=ts._pool(), clock=clock, runtime_factory=factory,
            evidence_root=ts._pool().parent,
        )
        ts._OWNED_SUPERVISORS.append(sup)
        return sup

    def test_issue_time_and_expiry_are_post_start(self):
        clock = ts.FakeClock()
        clock.advance(100.0)
        sup = self._supervisor(clock)
        lease = ts._claimed(sup, ttl=300.0)
        assert clock.now == 103.0                # the start moved the clock
        assert lease.issued_at == lease.renewed_at == 103.0
        assert lease.expires_at == 103.0 + 300.0     # post-start now + ttl
        assert sup._slot("slot-1").claim_time == 103.0
        assert sup._slot("slot-1").lease.expires_at == 403.0
        assert sup.gate(lease) is None
        clock.advance(297.0)                     # 400.0: still live
        assert sup.gate(lease) is None
        clock.advance(3.0)                       # 403.0: the post-start deadline holds
        refusal = sup.gate(lease)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.LEASE_EXPIRED.value

    def test_integral_clock_preserves_an_enormous_integer_ttl(self):
        sup, clock, fakes, _ = ts._supervisor()
        clock.now = 0
        lease = ts._claimed(sup, ttl=10**400)
        assert lease.issued_at == 0
        assert lease.expires_at == 10**400
        clock.advance(100)
        assert sup.gate(lease) is None
        wire = json.dumps(lease.to_dict(), allow_nan=False)
        assert WorkerLease.from_dict(json.loads(wire)) == lease

    def test_clock_step_back_preserves_a_valid_post_start_deadline(self, monkeypatch):
        clock = ts.FakeClock()
        clock.now = 2.0**30 + 0.5

        def start(runtime, **kwargs):
            clock.advance(-1.0)
            return ts.FakeRuntime.start(runtime, **kwargs)

        monkeypatch.setattr(_StartAdvancingRuntime, "start", start)
        sup = self._supervisor(clock)
        lease = ts._claimed(sup, ttl=2.0**-23)
        assert lease.issued_at == 2.0**30 - 0.5
        assert lease.expires_at == lease.issued_at + 2.0**-23
        assert lease.expires_at > lease.issued_at
        assert sup.gate(lease) is None
        wire = json.dumps(lease.to_dict(), allow_nan=False)
        assert WorkerLease.from_dict(json.loads(wire)) == lease


# ── the wall budget a dispatch actually runs under ────────────────────────

class TestWallBudgetUnderDispatch:
    """run_payload enforces the wall remainder; a beyond-float-range int
    limit executes under the exact remaining budget, with the caller's
    finite timeout still in charge when the budget really is larger."""

    def test_huge_int_wall_limit_runs_under_the_caller_timeout(self):
        timeouts: List[float] = []
        sup, clock = _recording_sup(timeouts)
        lease = ts._claimed(sup, wall_limit=10**400, ttl=300.0)
        clock.advance(1.0)
        result = sup.run_payload(lease, ["true"], timeout=2.5)
        assert isinstance(result, subprocess.CompletedProcess)
        assert result.returncode == 0
        assert timeouts == [2.5]                 # the finite caller timeout governs

    def test_ordinary_remainder_and_exhaustion_unchanged(self):
        timeouts: List[float] = []
        sup, clock = _recording_sup(timeouts)
        lease = ts._claimed(sup, wall_limit=10.0, ttl=300.0)
        clock.advance(2.0)
        assert isinstance(sup.run_payload(lease, ["true"], timeout=5.0), subprocess.CompletedProcess)
        assert isinstance(sup.run_payload(lease, ["true"], timeout=20.0), subprocess.CompletedProcess)
        assert timeouts == [5.0, 8.0]            # min(timeout, remaining), exactly as before
        clock.advance(9.0)                       # elapsed 11.0 > wall 10.0
        refusal = sup.run_payload(lease, ["true"], timeout=5.0)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.LEASE_EXPIRED.value
        assert "wall limit" in refusal.detail

    def test_zero_wall_limit_permits_claim_refuses_dispatch(self):
        timeouts: List[float] = []
        sup, clock = _recording_sup(timeouts)
        lease = ts._claimed(sup, wall_limit=0)
        refusal = sup.run_payload(lease, ["true"], timeout=5.0)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.LEASE_EXPIRED.value
        assert timeouts == []

    def test_boundary_cancellation_keeps_the_exact_remainder(self):
        # wall = 2**1024 - 2**970 (first int without a float form).  Claimed
        # at now = 0.0 with ttl = sys.float_info.max (deadline exactly the
        # float max), a clock one ulp below that keeps the gate open while
        # elapsed lands on float_max - one ulp; the exact remainder is then
        # 3 * 2**970 — finite and discriminating: saturation to the float
        # max (or the parent's OverflowError) would not record it.
        timeouts: List[float] = []
        sup, clock = _recording_sup(timeouts)
        lease = ts._claimed(sup, ttl=sys.float_info.max, wall_limit=2**1024 - 2**970)
        clock.now = math.nextafter(sys.float_info.max, -math.inf)
        assert isinstance(
            sup.run_payload(lease, ["true"], timeout=sys.float_info.max),
            subprocess.CompletedProcess,
        )
        assert timeouts == [3.0 * 2.0**970]      # exact remainder, not a saturated cap



# ── concurrency ───────────────────────────────────────────────────────────

class TestConcurrentAdmission:
    def test_racing_invalid_claims_never_touch_the_held_slot(self):
        sup, clock, fakes, _ = ts._supervisor()
        held = ts._claimed(sup)
        box: Dict[str, Any] = {}
        threads = [
            _in_thread(lambda value=value: sup.claim("slot-1", ttl=value), box, f"t{index}")
            for index, value in enumerate(("300", float("nan"), True, 0, None, 1 + 0j))
        ]
        for thread in threads:
            thread.join(5.0)
        assert all(isinstance(box[key], ValueError) for key in box)
        assert len(box) == 6
        slot = sup._slot("slot-1")
        assert sup.gate(held) is None
        assert (slot.claims, slot.generation, slot.reaps) == (1, 0, 0)
        assert len(fakes) == 1 and fakes[0].started is True
        refusal = sup.claim("slot-1")            # a valid claim is still refused: held
        assert isinstance(refusal, WorkerRefusal)

    def test_racing_heartbeats_serialize_to_one_strict_deadline(self):
        sup, clock, fakes, _ = ts._supervisor()
        clock.advance(1.7e9)
        lease = ts._claimed(sup, ttl=300.0)
        box: Dict[str, Any] = {}
        threads = [
            _in_thread(lambda: sup.heartbeat(lease, ttl=60.0), box, f"h{index}")
            for index in range(4)
        ]
        for thread in threads:
            thread.join(5.0)
        renewed = list(box.values())
        assert all(isinstance(r, WorkerLease) for r in renewed)
        deadlines = {r.expires_at for r in renewed}
        assert deadlines == {clock.now + 60.0}   # one frozen clock, one deadline
        slot = sup._slot("slot-1")
        assert slot.lease.expires_at == clock.now + 60.0
        assert sup.gate(renewed[0]) is None


# ── receipts stay strictly serializable numbers ───────────────────────────

class TestLeaseSerialization:
    @pytest.mark.parametrize(
        "kw", [{}, {"ttl": 1e-6}, {"ttl": 300, "wall_limit": 10**400}],
    )
    def test_every_admitted_lease_serializes_over_plain_numbers(self, kw):
        sup, clock, fakes, _ = ts._supervisor()
        lease = ts._claimed(sup, **kw)
        wire = json.dumps(lease.to_dict(), allow_nan=False)
        assert WorkerLease.from_dict(json.loads(wire)) == lease
        fields = lease.to_dict()
        for name in ("issued_at", "renewed_at", "expires_at"):
            value = fields[name]
            assert isinstance(value, (int, float)) and not isinstance(value, bool)
            assert math.isfinite(value)
        sup.shutdown()
