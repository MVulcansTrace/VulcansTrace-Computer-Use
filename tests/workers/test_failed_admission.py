"""Failed lease admission: checked deadlines, owned preparation, retained outcomes.

Every test here names a behavior
that a plausible regression would lose: a failed issue that keeps its
started envelope, a born-expired or revived renewal, an unclean retirement
dropped from the ledger, an authority released while a runtime is owed, a
runtime stopped twice, a nested claim building a second envelope, or retained
evidence evicted before it was acknowledged.
"""

from __future__ import annotations

import dataclasses
import json
import random
import sys
import threading
import time
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

import pytest

from src.workers.contracts import WorkerLease, WorkerRefusal, WorkerRefusalReason, WorkerSpec
from src.workers.descriptor_custody import CustodyRoot
from src.workers.outcomes import QUALIFICATION_CAPACITY, OutcomeCapacity
from src.workers.runtime import EnvelopeNotLive, EnvelopeReceipt, ReapReceipt
from src.workers.slot_identity import SlotIdentityRefused, SlotOwnership
from src.workers.supervisor import AdmissionDeadlineRefused, BoundedPayloadResult, Supervisor

from tests.workers import test_supervisor as ts


@pytest.fixture(autouse=True)
def owned_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    pool = tmp_path / "pool"
    pool.mkdir()
    monkeypatch.setattr(ts, "_POOL", pool)
    return pool


@pytest.fixture(autouse=True)
def owned_supervisors() -> Iterator[None]:
    try:
        yield
    finally:
        owned, ts._OWNED_SUPERVISORS[:] = list(ts._OWNED_SUPERVISORS), []
        for sup in owned:
            try:
                sup.shutdown()
            except Exception:  # noqa: BLE001 - teardown never masks a test result
                pass
            ts._release_retained(sup)


def _sup(
    factory: Optional[Callable[[WorkerSpec], ts.FakeRuntime]] = None, *,
    specs: Optional[List[WorkerSpec]] = None, clock: Any = None,
    capacity: Optional[OutcomeCapacity] = None, wiper: Any = None,
) -> tuple:
    clock = ts.FakeClock() if clock is None else clock
    created: List[ts.FakeRuntime] = []
    wiped: List[Dict[str, str]] = []

    def build(spec: WorkerSpec) -> ts.FakeRuntime:
        fake = factory(spec) if factory is not None else ts.FakeRuntime(spec)
        created.append(fake)
        return fake

    sup = Supervisor(
        specs or [ts._spec()], pool=ts._pool(), clock=clock, runtime_factory=build,
        wiper=wiper if wiper is not None else (lambda roots: wiped.append(dict(roots))),
        evidence_root=ts._pool().parent, outcome_capacity=capacity,
    )
    ts._OWNED_SUPERVISORS.append(sup)
    return sup, clock, created, wiped


def _events(sup: Supervisor, outcome_id: str, slot: str = "slot-1") -> List[Dict[str, Any]]:
    outcome = sup.admission_outcome(slot, outcome_id)
    assert outcome is not None, f"outcome {outcome_id} is not retained"
    return outcome["events"]


def _judgment(sup: Supervisor, outcome_id: str) -> Dict[str, Any]:
    [judged] = [event for event in _events(sup, outcome_id) if event["event"] == "judgment"]
    return judged


def _competitor_refused(spec: WorkerSpec) -> bool:
    try:
        SlotOwnership.acquire(spec, pool=ts._pool(), create=False, holder="competitor", custody=CustodyRoot("test caller")).close()
    except SlotIdentityRefused:
        return True
    return False


def _in_thread(fn: Callable[[], Any], box: Dict[str, Any], key: str) -> threading.Thread:
    def run() -> None:
        try:
            box[key] = fn()
        except BaseException as exc:  # noqa: BLE001 - the raise is the result under test
            box[key] = exc
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


# ── the deadline is judged at the actual issue sample ─────────────────────

class TestFailedIssueOwnsItsPreparation:
    @pytest.mark.parametrize("prepared", ["new", "reused"])
    def test_a_non_advancing_issue_retires_the_prepared_envelope_once(self, prepared):
        sup, clock, created, _ = _sup()
        clock.advance(1.7e9)
        if prepared == "reused":
            assert sup.release(ts._claimed(sup))
        with pytest.raises(ValueError) as raised:
            sup.claim("slot-1", ttl=1e-300)
        assert isinstance(raised.value, AdmissionDeadlineRefused)
        assert raised.value.reason == "deadline_not_advancing"
        slot = sup._slot("slot-1")
        assert created[0].stop_count == 1                     # retired once, here
        assert (slot.runtime, slot.ready, slot.lease) == (None, False, None)
        assert sup._ledger == {}
        assert (slot.claims, slot.admission_failures) == (1 if prepared == "reused" else 0, 1)
        assert slot.generation == 1                           # the served generation is invalidated
        judged = _judgment(sup, raised.value.admission_id)
        assert (judged["reason"], judged["cleanup"], judged["prepared"], judged["lease_published"]) == (
            "deadline_not_advancing", "complete", prepared, False,
        )
        assert slot.ownership is not None                     # authority kept for the supervisor's life
        lease = ts._claimed(sup)                              # a clean failure does not quarantine
        assert lease.generation == 1 and created[1].stop_count == 0

    def test_a_nonfinite_deadline_is_never_published(self):
        sup, clock, created, _ = _sup()
        clock.now = 1e308
        with pytest.raises(AdmissionDeadlineRefused) as raised:
            sup.claim("slot-1", ttl=1e308)
        assert raised.value.reason == "deadline_nonfinite"
        assert sup._slot("slot-1").lease is None and created[0].stop_count == 1

    def test_a_nan_clock_sample_never_issues_a_lease(self):
        sup, clock, created, _ = _sup()
        clock.now = float("nan")
        with pytest.raises(AdmissionDeadlineRefused) as raised:
            sup.claim("slot-1", ttl=60.0)
        assert raised.value.reason == "clock_sample_unsupported"
        assert sup._slot("slot-1").lease is None and created[0].stop_count == 1

    def test_a_native_overflow_at_issue_stays_an_overflow_and_is_owned(self):
        samples = iter([0, 1.0])                              # integral preflight, float issue sample

        def clock() -> Any:
            return next(samples, 1.0)

        sup, _, created, _ = _sup(clock=clock)
        with pytest.raises(OverflowError) as raised:
            sup.claim("slot-1", ttl=10**400)
        assert created[0].stop_count == 1
        assert _judgment(sup, raised.value.admission_id)["reason"] == "deadline_overflow"

    def test_an_unsupported_deadline_type_is_owned(self):
        sup, clock, created, _ = _sup()
        clock.now = 0                                         # integral clock + Fraction ttl
        with pytest.raises(AdmissionDeadlineRefused) as raised:
            sup.claim("slot-1", ttl=Fraction(1, 3))
        assert raised.value.reason == "deadline_type_unsupported"
        assert created[0].stop_count == 1


class TestAdmissionIdentity:
    def test_a_consumer_minted_id_is_recoverable_only_from_its_own_slot(self):
        specs = [ts._spec("slot-1", ":187"), ts._spec("slot-2", ":188")]
        sup, clock, created, _ = _sup(specs=specs)
        clock.advance(1.7e9)
        minted = "ab" * 16
        with pytest.raises(AdmissionDeadlineRefused):
            sup.claim("slot-1", ttl=1e-300, admission_id=minted)
        outcome = sup.admission_outcome("slot-1", minted)
        assert outcome is not None and outcome["id_origin"] == "supplied"
        assert sup.admission_outcome("slot-2", minted) is None
        with pytest.raises(ValueError):                       # a retained ID is never reused
            sup.claim("slot-1", admission_id=minted)
        assert len(created) == 1

    @pytest.mark.parametrize("bad", ["short", "AB" * 16, "g" * 32, 7, b"ab" * 16])
    def test_a_malformed_id_refuses_before_any_effect(self, bad):
        sup, _, created, _ = _sup()
        with pytest.raises(ValueError):
            sup.claim("slot-1", admission_id=bad)
        assert created == [] and sup._slot("slot-1").ownership is None


# ── renewal is judged against the installed lease at its own sample ───────

class TestRenewal:
    def test_a_lease_that_expires_before_the_renewal_sample_is_not_revived(self):
        sup, clock, _, _ = _sup()
        lease = ts._claimed(sup, ttl=10.0)
        samples = iter([9.0, 10.0])                           # gate sample live, renewal sample expired
        sup._clock = lambda: next(samples)
        refusal = sup.heartbeat(lease, ttl=60.0)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.LEASE_EXPIRED.value
        assert sup._slot("slot-1").lease.expires_at == lease.expires_at   # nothing was renewed

    def test_a_renewal_is_issued_from_the_installed_lease(self):
        sup, clock, _, _ = _sup()
        lease = ts._claimed(sup, ttl=10.0)
        clock.advance(1.0)
        renewed = sup.heartbeat(lease, ttl=30.0)
        assert isinstance(renewed, WorkerLease)
        assert (renewed.issued_at, renewed.renewed_at, renewed.expires_at) == (0.0, 1.0, 31.0)


# ── W-1: a claim-driven reap ──────────────────────────────────────────────

class TestClaimDrivenReap:
    def test_a_clean_expiry_reap_continues_to_a_commit(self):
        sup, clock, created, _ = _sup()
        first = ts._claimed(sup, ttl=10.0)
        clock.advance(11.0)
        second = ts._claimed(sup, ttl=10.0)
        slot = sup._slot("slot-1")
        assert created[0].stop_count == 1 and slot.runtime is created[1]
        load = sup.outcome_load("slot-1")
        [committed] = [i for i in load["lease_pinned"]]
        judged = _judgment(sup, committed)
        assert (judged["judgment"], judged["prior_reaps"]) == ("committed", 1)
        torn = [i for i in load["unacknowledged"] if i != committed]
        assert [event["event"] for event in _events(sup, torn[0])][-1] == "lease_reaped"
        assert second.lease_id != first.lease_id

    def test_an_unclean_expiry_reap_judges_the_claim_and_owns_the_runtime(self):
        sup, clock, created, _ = _sup()
        ts._claimed(sup, ttl=10.0)
        created[0].unclean_reap = True
        clock.advance(11.0)
        minted = "cd" * 16
        refusal = sup.claim("slot-1", admission_id=minted)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert len(created) == 1                              # no successor was started
        judged = _judgment(sup, minted)
        assert (judged["cleanup"], judged["delivery"]) == ("uncertain", "returned")
        load = sup.outcome_load("slot-1")
        assert load["obligations"][minted]["state"] == "uncertain"
        assert sup._ledger and sup._slot("slot-1").admission_failures == 1


# ── retained ownership: never dropped, never stopped twice ────────────────

class TestRetainedOwnership:
    def test_an_unclean_operation_reap_keeps_runtime_and_authority(self):
        sup, clock, created, _ = _sup()
        lease = ts._claimed(sup)
        created[0].unclean_reap = True
        created[0].liveness = "xvfb exited"
        refusal = sup.run_payload(lease, ["true"], timeout=5.0)
        assert isinstance(refusal, WorkerRefusal)
        slot = sup._slot("slot-1")
        assert slot.runtime is None and list(sup._ledger.values()) == [("slot-1", created[0])]
        [owner] = sup.outcome_load("slot-1")["obligations"]
        for refused in (sup.claim("slot-1"), sup.reset("slot-1")):
            assert isinstance(refused, WorkerRefusal) and owner in refused.detail
        assert sup.shutdown() == []                           # never stopped a second time
        assert created[0].stop_count == 1 and len(created) == 1
        assert slot.ownership is not None and _competitor_refused(created[0].spec)

    def test_a_reset_with_an_unclean_retirement_neither_wipes_nor_starts(self):
        sup, _, created, wiped = _sup()
        assert sup.release(ts._claimed(sup))
        created[0].raise_stop = True                          # ordinary stop failure, revoked
        refusal = sup.reset("slot-1")
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert (wiped, len(created), created[0].revoke_count) == ([], 1, 1)

    def test_shutdown_retains_the_authority_of_an_unclean_failed_start(self):
        sup, _, created, _ = _sup(lambda spec: ts.FakeRuntime(spec, fail_start=True, unclean_reap=True))
        assert isinstance(sup.claim("slot-1"), WorkerRefusal)
        assert sup.shutdown() == []
        slot = sup._slot("slot-1")
        assert slot.ownership is not None and _competitor_refused(created[0].spec)

    def test_a_clean_shutdown_still_releases_the_authority(self):
        sup, _, created, _ = _sup()
        ts._claimed(sup)
        assert len(sup.shutdown()) == 1
        assert sup._slot("slot-1").ownership is None and not _competitor_refused(created[0].spec)


class _Blocking(ts.FakeRuntime):
    def __init__(self, spec: WorkerSpec) -> None:
        super().__init__(spec)
        self.entered, self.go = threading.Event(), threading.Event()
        self.fail_run: Optional[BaseException] = None

    def run(self, argv, *, timeout, extra_env=None):
        self.entered.set()
        assert self.go.wait(10.0)
        if self.fail_run is not None:
            raise self.fail_run
        return super().run(argv, timeout=timeout, extra_env=extra_env)


class TestFailedIssueWhileBusy:
    """OR-1: a busy reused runtime is detached to a pending owner, drained exactly once."""

    def _busy(self) -> tuple:
        sup, clock, created, _ = _sup(_Blocking)
        clock.advance(1.7e9)
        lease = ts._claimed(sup)
        box: Dict[str, Any] = {}
        runner = _in_thread(lambda: sup.run_payload(lease, ["probe"], timeout=5.0), box, "run")
        assert created[0].entered.wait(5.0)
        assert sup.release(lease)                             # the holder returns the lease mid-run
        with pytest.raises(AdmissionDeadlineRefused) as raised:
            sup.claim("slot-1", ttl=1e-300)
        return sup, created, runner, box, raised.value.admission_id

    def test_the_last_synchronous_operation_drains_it(self):
        sup, created, runner, box, owner = self._busy()
        slot = sup._slot("slot-1")
        assert created[0].stop_count == 0                     # never stopped under its operation
        assert slot.runtime is None
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "pending"
        assert isinstance(sup.claim("slot-1"), WorkerRefusal)  # no successor while it is owed
        created[0].go.set()
        runner.join(5.0)
        assert box["run"].returncode == 0
        assert created[0].stop_count == 1
        assert sup.outcome_load("slot-1")["obligations"] == {}
        assert [e["event"] for e in _events(sup, owner)][-1] == "resolution"
        assert (slot.reaps, slot.generation) == (0, 1)        # a drain is no reap, no new generation
        ts._claimed(sup)

    def test_an_operation_reap_of_the_pending_runtime_resolves_it(self):
        sup, created, runner, box, owner = self._busy()
        created[0].fail_run = EnvelopeNotLive("envelope is not live; payload refused (xvfb gone)")
        created[0].go.set()
        runner.join(5.0)
        assert isinstance(box["run"], WorkerRefusal)
        slot = sup._slot("slot-1")
        assert created[0].stop_count == 1
        assert (slot.reaps, slot.generation) == (1, 1)        # reaps +1, generation +0
        assert _events(sup, owner)[-1]["by"] == "liveness"

    def test_shutdown_stops_the_pending_runtime_once(self):
        sup, created, runner, box, owner = self._busy()
        receipts = sup.shutdown()
        assert len(receipts) == 1 and created[0].stop_count == 1
        assert sup._slot("slot-1").ownership is not None      # its operation still runs
        created[0].go.set()
        runner.join(5.0)
        assert created[0].stop_count == 1                     # the drain did not stop it again
        assert sup._slot("slot-1").ownership is None

    def test_the_bounded_completion_owner_drains_it(self, tmp_path):
        sup, clock, created, _ = _sup()
        clock.advance(1.7e9)
        lease = ts._claimed(sup, ttl=3600.0)
        go = tmp_path / "go"
        payload = [sys.executable, "-c",
                   f"import os,time\nwhile not os.path.exists({str(go)!r}): time.sleep(0.01)\nprint('ok')"]
        box: Dict[str, Any] = {}
        runner = _in_thread(
            lambda: sup.run_payload_bounded(lease, payload, timeout=30.0, log_path=tmp_path / "out.log"),
            box, "run",
        )
        deadline = time.monotonic() + 5.0
        while sup._slot("slot-1").operations != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert sup.release(lease)
        with pytest.raises(AdmissionDeadlineRefused) as raised:
            sup.claim("slot-1", ttl=1e-300)
        assert created[0].stop_count == 0
        go.touch()
        runner.join(10.0)
        assert isinstance(box["run"], BoundedPayloadResult)
        assert created[0].stop_count == 1
        assert _events(sup, raised.value.admission_id)[-1]["by"] == "drain"


# ── reset preparation failures are owned ──────────────────────────────────

class TestResetPreparation:
    def test_a_raising_factory_is_retained_with_the_retirement_it_followed(self):
        sup, _, created, _ = _sup()
        assert sup.release(ts._claimed(sup))

        def exploding(spec: WorkerSpec) -> ts.FakeRuntime:
            raise RuntimeError("factory exploded")

        sup._runtime_factory = exploding
        with pytest.raises(RuntimeError, match="factory exploded") as raised:
            sup.reset("slot-1")
        events = [e["event"] for e in _events(sup, raised.value.lifecycle_outcome)]
        assert events == ["retired", "factory_raised"]
        assert created[0].stop_count == 1

    def test_a_raising_start_is_retired_once_and_retained(self):
        sup, _, created, _ = _sup(lambda spec: ts.FakeRuntime(spec, raise_start=True))
        with pytest.raises(RuntimeError, match="xvfb launch exploded") as raised:
            sup.reset("slot-1")
        [event] = [e for e in _events(sup, raised.value.lifecycle_outcome) if e["event"] == "start_raised"]
        assert event["retirement"]["cleanup"] == "complete"
        assert created[0].stop_count == 1 and sup._ledger == {}

    def test_an_unclean_not_ready_start_quarantines_the_slot(self):
        sup, _, created, _ = _sup(lambda spec: ts.FakeRuntime(spec, fail_start=True, unclean_reap=True))
        refusal = sup.reset("slot-1")
        assert isinstance(refusal, WorkerRefusal) and "4242" in refusal.detail
        assert list(sup.outcome_load("slot-1")["obligations"].values())[0]["state"] == "uncertain"
        assert isinstance(sup.claim("slot-1"), WorkerRefusal) and len(created) == 1

    def test_an_interrupted_wipe_is_retained_and_propagates(self):
        def wiper(roots: Dict[str, str]) -> None:
            raise KeyboardInterrupt("wipe interrupted")

        sup, _, created, _ = _sup(wiper=wiper)
        assert sup.release(ts._claimed(sup))
        with pytest.raises(KeyboardInterrupt) as raised:
            sup.reset("slot-1")
        assert [e["event"] for e in _events(sup, raised.value.lifecycle_outcome)] == ["retired", "wipe_raised"]
        assert len(created) == 1                              # nothing was started after it

    def test_a_never_claimed_reset_holds_the_authority_before_start(self):
        seen: List[str] = []
        holder: Dict[str, Supervisor] = {}

        class Observing(ts.FakeRuntime):
            def start(self, *, readiness_timeout: float = 10.0):
                seen.append(holder["sup"]._slot("slot-1").authority)
                return super().start(readiness_timeout=readiness_timeout)

        sup, _, _, _ = _sup(Observing)
        holder["sup"] = sup
        assert not isinstance(sup.reset("slot-1"), WorkerRefusal)
        assert seen == ["held"]


# ── RE-1': same-thread reentry ────────────────────────────────────────────

class TestReentry:
    def test_a_claim_nested_in_start_is_refused_and_builds_nothing(self):
        holder: Dict[str, Any] = {}

        class Nesting(ts.FakeRuntime):
            def start(self, *, readiness_timeout: float = 10.0):
                sup = holder["sup"]
                holder["claim"] = sup.claim("slot-1")
                holder["reset"] = sup.reset("slot-1")
                holder["release"] = sup.release(WorkerLease("e" * 32, "slot-1", 0, 0.0, 0.0, 1.0))
                try:
                    sup.shutdown()
                except RuntimeError as exc:
                    holder["shutdown"] = exc
                return super().start(readiness_timeout=readiness_timeout)

        sup, _, created, _ = _sup(Nesting)
        holder["sup"] = sup
        lease = ts._claimed(sup)
        assert len(created) == 1
        for key in ("claim", "reset"):
            assert isinstance(holder[key], WorkerRefusal) and "reentrant" in holder[key].detail
        assert holder["release"] is False and isinstance(holder["shutdown"], RuntimeError)
        assert not sup._is_closed() and sup.gate(lease) is None


# ── RE-1' over retirement: one lifecycle owner per slot (R-REENTRY-OP) ─────

_NESTED_ID = "3" * 32
_PENDING_ID = "7" * 32


class _Proxy:
    """A stop receipt read through an attribute proxy: counts reads, runs a hook once."""

    def __init__(self, receipt: ReapReceipt, field: str, hook: Callable[[], None]) -> None:
        self._receipt, self._field, self._hook = receipt, field, hook
        self.reads: Dict[str, int] = {}

    def __getattr__(self, name: str) -> Any:
        self.reads[name] = self.reads.get(name, 0) + 1
        if name == self._field and self.reads[name] == 1:
            self._hook()
        return getattr(self._receipt, name)

    def to_dict(self) -> Dict[str, Any]:
        self.reads["to_dict"] = self.reads.get("to_dict", 0) + 1
        if self._field == "to_dict":
            self._hook()
        return self._receipt.to_dict()


class _Hooked(ts.FakeRuntime):
    """A fake runtime whose next start/stop (or stop-receipt read) runs a caller hook once."""

    def __init__(self, spec: WorkerSpec) -> None:
        super().__init__(spec)
        self.on_start: Optional[Callable[[], None]] = None
        self.on_stop: Optional[Callable[[], None]] = None
        self.on_receipt: Optional[tuple] = None
        self.proxies: List[_Proxy] = []
        self.hold: Optional[Dict[str, threading.Event]] = None

    def start(self, *, readiness_timeout: float = 10.0) -> EnvelopeReceipt:
        hook, self.on_start = self.on_start, None
        if hook is not None:
            hook()
        return super().start(readiness_timeout=readiness_timeout)

    def run(self, argv, *, timeout, extra_env=None):
        hold, self.hold = self.hold, None
        if hold is not None:
            hold["entered"].set()
            assert hold["release"].wait(10.0), "held run was never released"
        return super().run(argv, timeout=timeout, extra_env=extra_env)

    def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
        hook, self.on_stop = self.on_stop, None
        if hook is not None:
            hook()
        receipt = super().stop(kill_timeout=kill_timeout)
        wrap, self.on_receipt = self.on_receipt, None
        if wrap is not None:
            self.proxies.append(_Proxy(receipt, *wrap))
            return self.proxies[-1]
        return receipt


class _HookedClock(ts.FakeClock):
    def __init__(self) -> None:
        super().__init__()
        self.hook: Optional[Callable[[], None]] = None

    def __call__(self) -> float:
        hook, self.hook = self.hook, None
        if hook is not None:
            hook()
        return self.now


def _nested(sup: Supervisor, operation: str, lease: WorkerLease, clock: ts.FakeClock, log: Path) -> Any:
    """One same-thread nested call; its return value or what it raised."""
    calls: Dict[str, Callable[[], Any]] = {
        "claim": lambda: (clock.advance(61.0), sup.claim("slot-1", ttl=60.0, admission_id=_NESTED_ID))[1],
        "heartbeat": lambda: sup.heartbeat(lease),
        "release": lambda: sup.release(lease),
        "reset": lambda: sup.reset("slot-1"),
        "run_payload": lambda: sup.run_payload(lease, ["nested"], timeout=5.0),
        "run_payload_bounded": lambda: sup.run_payload_bounded(lease, ["nested"], timeout=5.0, log_path=log),
        "shutdown": sup.shutdown,
    }
    try:
        return calls[operation]()
    except BaseException as exc:  # noqa: BLE001 - the raise is the result under test
        return exc


def _assert_refused(operation: str, answer: Any) -> None:
    """The ratified nested-operation contract: refuse, never wait, queue or reserve."""
    if operation == "release":
        assert answer is False
    elif operation == "shutdown":
        assert isinstance(answer, RuntimeError) and "nothing was changed" in str(answer)
    else:
        assert isinstance(answer, WorkerRefusal), answer
        assert answer.reason == WorkerRefusalReason.WORKER_REPLACED.value and "reentrant" in answer.detail


def _retirements(sup: Supervisor) -> List[tuple]:
    """Every published retirement of the slot's book: (owner, event, kind)."""
    found = []
    for owner in sup.outcome_load("slot-1")["retained"]:
        for event in _events(sup, owner):
            if event.get("retirement"):
                found.append((owner, event["event"], event["retirement"]["kind"]))
    return found


_ALL_NESTED = ["claim", "heartbeat", "release", "reset", "run_payload", "run_payload_bounded", "shutdown"]


class TestRetirementOwnership:
    @pytest.mark.parametrize("trigger", ["run_payload", "run_payload_bounded"])
    @pytest.mark.parametrize("operation", _ALL_NESTED)
    def test_a_call_nested_in_an_operation_reap_is_refused_and_one_clean_retirement_publishes(
        self, tmp_path, trigger, operation,
    ):
        sup, clock, created, _ = _sup(_Hooked)
        lease = ts._claimed(sup, ttl=60.0, admission_id="1" * 32)
        fake = created[0]
        log = tmp_path / "evidence" / "nested.log"
        box: Dict[str, Any] = {}
        fake.on_stop = lambda: box.setdefault("answer", _nested(sup, operation, lease, clock, log))
        fake.liveness = "the envelope's Xvfb exited"
        run = {
            "run_payload": lambda: sup.run_payload(lease, ["outer"], timeout=5.0),
            "run_payload_bounded": lambda: sup.run_payload_bounded(
                lease, ["outer"], timeout=5.0, log_path=tmp_path / "evidence" / "outer.log"),
        }[trigger]
        _in_thread(run, box, "trigger").join(10.0)      # off the signal thread, as a worker would be
        outer = box["trigger"]
        assert isinstance(outer, WorkerRefusal) and outer.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        _assert_refused(operation, box["answer"])
        # One owner: one real stop, one invalidation, one clean lifecycle
        # retirement, the original lease torn under its own admission.
        assert fake.stop_count == 1 and fake.runs == [] and not log.exists()
        state = sup._slot("slot-1")
        assert (state.generation, state.reaps, state.operations) == (1, 1, 0)
        assert [kind for _, event, kind in _retirements(sup) if event == "retired"] == ["clean"]
        assert sup.outcome_load("slot-1")["obligations"] == {}
        assert sup.admission_outcome("slot-1", _NESTED_ID) is None
        assert [e["event"] for e in _events(sup, "1" * 32)][-1] == "lease_reaped"
        assert not sup._is_closed()
        # Only the outer bounded call's own (refused, retained) record: the
        # nested call reserved no finishing owner.
        assert len(sup._finalizations) == (1 if trigger == "run_payload_bounded" else 0)
        follow = ts._claimed(sup)                        # no stale mark, no stranded obligation
        assert follow.generation == 1 and created[1].started
        sup.release(follow)
        sup.shutdown()
        assert not _competitor_refused(ts._spec())

    @pytest.mark.parametrize("operation", _ALL_NESTED)
    def test_a_call_nested_in_a_shutdown_retirement_is_refused_and_shutdown_completes(self, tmp_path, operation):
        sup, clock, created, _ = _sup(_Hooked)
        lease = ts._claimed(sup, ttl=60.0)
        box: Dict[str, Any] = {}
        created[0].on_stop = lambda: box.setdefault(
            "answer", _nested(sup, operation, lease, clock, tmp_path / "evidence" / "nested.log"))
        _in_thread(sup.shutdown, box, "shutdown").join(10.0)
        _assert_refused(operation, box["answer"])
        [observation] = box["shutdown"]
        assert observation.cleanup == "complete"
        assert created[0].stop_count == 1 and len(created) == 1
        assert sup._slot("slot-1").generation == 1
        assert sup.outcome_load("slot-1")["obligations"] == {}
        assert _retirements(sup) == []                   # shutdown records no clean retirement
        assert not _competitor_refused(ts._spec())

    @pytest.mark.parametrize("field,operation", [
        ("clean", "run_payload"), ("to_dict", "claim"), ("clean", "shutdown"),
    ])
    def test_a_call_nested_in_the_receipt_capture_publishes_nothing_early(self, tmp_path, field, operation):
        sup, clock, created, _ = _sup(_Hooked)
        lease = ts._claimed(sup, ttl=60.0)
        fake = created[0]
        box: Dict[str, Any] = {}
        fake.on_receipt = (field, lambda: box.setdefault(
            "answer", _nested(sup, operation, lease, clock, tmp_path / "evidence" / "nested.log")))
        fake.liveness = "dead"
        _in_thread(lambda: sup.run_payload(lease, ["outer"], timeout=5.0), box, "trigger").join(10.0)
        _assert_refused(operation, box["answer"])
        [proxy] = fake.proxies
        assert all(count == 1 for count in proxy.reads.values()), proxy.reads   # read once, never again
        assert [kind for _, event, kind in _retirements(sup) if event == "retired"] == ["clean"]
        assert sup.outcome_load("slot-1")["obligations"] == {} and not sup._is_closed()
        assert sup._slot("slot-1").generation == 1 and fake.runs == []

    @pytest.mark.parametrize("operation", ["claim", "shutdown"])
    def test_the_last_operations_drain_keeps_its_one_owner(self, tmp_path, operation):
        sup, clock, created, _ = _sup(_Hooked)
        clock.advance(1.7e9)
        lease = ts._claimed(sup, ttl=60.0)
        fake = created[0]
        hold = {"entered": threading.Event(), "release": threading.Event()}
        fake.hold = hold
        box: Dict[str, Any] = {}
        held = _in_thread(lambda: sup.run_payload(lease, ["held"], timeout=5.0), box, "held")
        assert hold["entered"].wait(10.0)
        assert sup.release(lease)
        with pytest.raises(AdmissionDeadlineRefused):
            sup.claim("slot-1", ttl=1e-300, admission_id=_PENDING_ID)
        assert sup.outcome_load("slot-1")["obligations"][_PENDING_ID]["state"] == "pending"
        fake.on_stop = lambda: box.setdefault(
            "answer", _nested(sup, operation, lease, clock, tmp_path / "evidence" / "nested.log"))
        hold["release"].set()
        held.join(10.0)
        _assert_refused(operation, box["answer"])
        assert fake.stop_count == 1 and fake.runs == [["held"]]
        resolutions = [e for e in _events(sup, _PENDING_ID) if e["event"] == "resolution"]
        assert [(e["by"], e["cleanup"], e["retirement"]["kind"]) for e in resolutions] == [("drain", "complete", "clean")]
        assert sup.outcome_load("slot-1")["obligations"] == {} and not sup._is_closed()
        assert sup._slot("slot-1").generation == 1      # the failed issue invalidated it; the drain does not
        assert isinstance(sup.claim("slot-1"), WorkerLease)

    def test_an_inner_retirement_never_erases_the_enclosing_reset_mark(self, tmp_path):
        box: Dict[str, Any] = {}

        def build(spec: WorkerSpec) -> _Hooked:
            fake = _Hooked(spec)
            if box.get("armed"):
                fake.on_start = box["at_start"]
            return fake

        sup, clock, created, _ = _sup(build)
        lease = ts._claimed(sup, ttl=60.0)
        assert sup.release(lease)
        log = tmp_path / "evidence" / "nested.log"

        def at_start() -> None:                          # after the reset's own retirement returned
            box["claim"] = _nested(sup, "claim", lease, clock, log)
            box["run_payload_bounded"] = _nested(sup, "run_payload_bounded", lease, clock, log)

        box.update(armed=True, at_start=at_start)
        created[0].on_stop = lambda: box.setdefault("in_stop", _nested(sup, "claim", lease, clock, log))
        assert not isinstance(sup.reset("slot-1"), WorkerRefusal)
        assert created[0].stop_count == 1 and created[1].started
        for key in ("in_stop", "claim", "run_payload_bounded"):
            _assert_refused("claim", box[key])
        assert sup.admission_outcome("slot-1", _NESTED_ID) is None and not log.exists()
        assert not sup._mark_locks["slot-1"]._is_owned()  # unwound; an ordinary call is never refused
        assert isinstance(sup.claim("slot-1"), WorkerLease)

    def test_a_heartbeat_clock_callback_cannot_dispatch_under_the_heartbeat(self, tmp_path):
        clock = _HookedClock()
        sup, _, created, _ = _sup(clock=clock)
        lease = ts._claimed(sup, ttl=60.0)
        log = tmp_path / "evidence" / "nested.log"
        box: Dict[str, Any] = {}

        def at_sample() -> None:
            box["run_payload"] = _nested(sup, "run_payload", lease, clock, log)
            box["run_payload_bounded"] = _nested(sup, "run_payload_bounded", lease, clock, log)

        clock.hook = at_sample
        _in_thread(lambda: sup.heartbeat(lease, ttl=60.0), box, "heartbeat").join(10.0)
        assert isinstance(box["heartbeat"], WorkerLease)
        for operation in ("run_payload", "run_payload_bounded"):
            _assert_refused(operation, box[operation])
        assert created[0].runs == [] and not log.exists() and not sup._finalizations
        assert sup._slot("slot-1").operations == 0

    def test_a_main_thread_bounded_call_nested_in_a_reap_is_refused_before_any_owner(self, tmp_path):
        sup, clock, created, _ = _sup(_Hooked)
        lease = ts._claimed(sup, ttl=60.0)
        box: Dict[str, Any] = {}
        log = tmp_path / "evidence" / "nested.log"
        created[0].on_stop = lambda: box.setdefault(
            "answer", _nested(sup, "run_payload_bounded", lease, clock, log))
        created[0].liveness = "dead"
        assert isinstance(sup.run_payload(lease, ["outer"], timeout=5.0), WorkerRefusal)
        _assert_refused("run_payload_bounded", box["answer"])
        assert not log.exists() and not sup._finalizations
        assert [kind for _, event, kind in _retirements(sup) if event == "retired"] == ["clean"]
        # A main-thread caller holding the slot lock outside any lifecycle
        # keeps the existing restriction.
        fresh = ts._claimed(sup)
        with sup._slot_locks["slot-1"]:
            with pytest.raises(RuntimeError, match="signal thread"):
                sup.run_payload_bounded(fresh, ["x"], timeout=5.0, log_path=log)

    def test_other_threads_wait_for_the_retirement_and_then_decide_normally(self):
        sup, clock, created, _ = _sup(_Hooked)
        lease = ts._claimed(sup, ttl=60.0, admission_id="1" * 32)
        fake = created[0]
        entered, release_stop = threading.Event(), threading.Event()

        def hold() -> None:
            entered.set()
            assert release_stop.wait(10.0)

        fake.on_stop = hold
        fake.liveness = "dead"
        box: Dict[str, Any] = {}
        owner = _in_thread(lambda: sup.run_payload(lease, ["outer"], timeout=5.0), box, "owner")
        assert entered.wait(10.0)
        waiters = [
            _in_thread(lambda: sup.heartbeat(lease), box, "heartbeat"),
            _in_thread(lambda: sup.claim("slot-1", ttl=60.0, admission_id="5" * 32), box, "claim"),
            _in_thread(lambda: sup.acknowledge("slot-1", "1" * 32, 1), box, "ack"),
        ]
        release_stop.set()
        for thread in (owner, *waiters):
            thread.join(10.0)
        assert isinstance(box["claim"], WorkerLease) and box["claim"].generation == 1
        assert isinstance(box["heartbeat"], WorkerRefusal) and "reentrant" not in box["heartbeat"].detail
        assert box["ack"] == 1
        assert fake.stop_count == 1
        assert [kind for _, event, kind in _retirements(sup) if event == "retired"] == ["clean"]

    def test_an_acknowledgment_inside_the_retirement_survives_and_is_rearmed(self):
        sup, _, created, _ = _sup(_Hooked)
        admission = "1" * 32
        lease = ts._claimed(sup, ttl=60.0, admission_id=admission)
        box: Dict[str, Any] = {}

        def acknowledge() -> None:
            seq = _events(sup, admission)[-1]["seq"]
            box["ack"] = (seq, sup.acknowledge("slot-1", admission, seq))
            box["gate"] = sup.gate(lease)               # lease-only snapshot, still no authority to dispatch
            box["dispatch"] = _nested(sup, "run_payload", lease, ts.FakeClock(), Path("/nonexistent"))

        created[0].on_stop = acknowledge
        created[0].liveness = "dead"
        _in_thread(lambda: sup.run_payload(lease, ["outer"], timeout=5.0), box, "trigger").join(10.0)
        seq, watermark = box["ack"]
        assert watermark == seq and box["gate"] is None
        _assert_refused("run_payload", box["dispatch"])
        record = sup.admission_outcome("slot-1", admission)
        assert record is not None and record["acknowledged_through"] == seq
        assert record["events"][-1]["event"] == "lease_reaped"   # later evidence re-arms it
        assert admission in sup.outcome_load("slot-1")["unacknowledged"]

# ── acknowledgment and lease-pin-only load (IR-2) ─────────────────────────

class TestRetention:
    def test_release_acknowledges_and_forgets_its_admission(self):
        sup, _, _, _ = _sup()
        sup.release(ts._claimed(sup))
        assert sup.outcome_load("slot-1")["retained"] == []

    def test_a_reaped_lease_stays_until_acknowledged(self):
        sup, clock, _, _ = _sup()
        ts._claimed(sup, ttl=10.0)
        clock.advance(11.0)
        lease = ts._claimed(sup, ttl=10.0)
        load = sup.outcome_load("slot-1")
        [torn] = [i for i in load["unacknowledged"] if i not in load["lease_pinned"]]
        last = _events(sup, torn)[-1]["seq"]
        with pytest.raises(ValueError):
            sup.acknowledge("slot-1", torn, last + 1)      # never ahead of the evidence
        partial = last - 1
        assert sup.acknowledge("slot-1", torn, partial) == partial
        assert sup.acknowledge("slot-1", torn, partial) == partial      # idempotent
        assert torn in sup.outcome_load("slot-1")["unacknowledged"]
        assert sup.acknowledge("slot-1", torn, last) == last
        assert torn not in sup.outcome_load("slot-1")["retained"]
        sup.release(lease)

    def test_an_acknowledged_but_pinned_commit_is_still_load(self):
        # N=2, R=1: T=1.  The commit is acknowledged, but the installed lease
        # pins it, so after expiry the next claim refuses before its reap.
        sup, clock, created, _ = _sup(capacity=OutcomeCapacity(2, 3, 1))
        lease = ts._claimed(sup, ttl=10.0)
        [pinned] = sup.outcome_load("slot-1")["lease_pinned"]
        sup.acknowledge("slot-1", pinned, _events(sup, pinned)[-1]["seq"])
        assert sup.outcome_load("slot-1")["unacknowledged"] == []
        clock.advance(11.0)
        refusal = sup.claim("slot-1")
        assert isinstance(refusal, WorkerRefusal) and refusal.detail.startswith("outcome_backlog:")
        assert created[0].stop_count == 0
        assert sup.release(lease)                             # the holder's release unpins it
        assert isinstance(sup.claim("slot-1"), WorkerLease)

    def test_qualification_capacity_bounds_unacknowledged_outcomes(self):
        rng = random.Random(20261027)
        sup, clock, created, _ = _sup(capacity=QUALIFICATION_CAPACITY)
        capacity = QUALIFICATION_CAPACITY
        held: List[WorkerLease] = []
        for _ in range(400):
            action = rng.choice(["claim", "claim", "release", "expire", "ack", "reset", "tiny"])
            if action == "claim":
                result = sup.claim("slot-1", ttl=10.0)
                if isinstance(result, WorkerLease):
                    held.append(result)
            elif action == "tiny":
                try:
                    sup.claim("slot-1", ttl=1e-300 if clock.now > 1e6 else 10.0)
                except AdmissionDeadlineRefused:
                    pass
            elif action == "release" and held:
                sup.release(held.pop())
            elif action == "expire":
                clock.advance(rng.choice([11.0, 2e6]))
            elif action == "ack":
                load = sup.outcome_load("slot-1")
                for outcome_id in load["unacknowledged"][: rng.randint(0, 3)]:
                    sup.acknowledge("slot-1", outcome_id, _events(sup, outcome_id)[-1]["seq"])
            elif action == "reset":
                sup.reset("slot-1")
            load = sup.outcome_load("slot-1")
            assert len(load["unacknowledged"]) <= capacity.hard_bound
            for outcome_id in load["retained"]:
                assert len(_events(sup, outcome_id)) <= capacity.history_limit
        assert all(fake.stop_count <= 1 for fake in created)


# ── publication under interruption and concurrency ───────────────────────

class TestPublication:
    def test_an_interruption_at_any_transition_line_never_tears_state_or_stops_twice(self, tmp_path, monkeypatch):
        """Inject KeyboardInterrupt at the n-th line of every admission transition frame.

        The frames are the claim's transitions and the publications they
        make.  Lock helpers (``with lock:`` bodies) are excluded: CPython does
        not protect the instant between a context manager's ``__enter__`` and
        its cleanup from an asynchronous exception (bpo-29988), which no
        supervisor code can close.
        """
        import src.workers.outcomes as outcomes_module
        import src.workers.supervisor as supervisor_module

        traced = {supervisor_module.__file__, outcomes_module.__file__}
        transitions = {
            "_claim_locked", "_claim_attempt", "_reserve", "_claim_reap", "_claim_reap_outcome",
            "_fail_owned", "_failed_start", "_fail_issue", "_judgment", "_start_slot", "_settle",
            "_retire_exact", "_retire_installed", "_retire_installed_held", "_publish_installed", "_reuse_evidence",
            "_liveness",
            "publish", "record", "opened", "appended", "judged", "activated", "concluded", "with_obligation",
            "settled", "_admission_gate", "_raise_after", "retirement",
        }
        n = 0
        while True:
            n += 1
            # Each injection gets its own pool: a fail-closed iteration keeps
            # its authority for the life of this process.
            pool = tmp_path / f"injected-{n}"
            pool.mkdir()
            monkeypatch.setattr(ts, "_POOL", pool)
            sup, clock, created, _ = _sup()
            clock.advance(10.0)
            ts._claimed(sup, ttl=5.0)
            clock.advance(6.0)                                # the next claim reaps an expired lease
            count = {"lines": 0}

            def tracer(frame, event, arg):
                if frame.f_code.co_filename not in traced or frame.f_code.co_name not in transitions:
                    return None
                if event == "line":
                    count["lines"] += 1
                    if count["lines"] == n:
                        raise KeyboardInterrupt(f"injected at line event {n}")
                return tracer

            sys.settrace(tracer)
            try:
                result = sup.claim("slot-1", ttl=1e-300 if n % 2 else 30.0)
                completed = True
            except (KeyboardInterrupt, AdmissionDeadlineRefused):
                completed = False
            finally:
                sys.settrace(None)
            slot = sup._slot("slot-1")
            core = slot.core
            if core.lease is not None:
                assert core.lease_admission in core.outcomes.records
            # Immediately fail-closed: no runtime whose stop was claimed stays
            # installed, and no admission is left unjudged by one interruption.
            assert core.runtime is None or id(core.runtime) not in sup._stop_attempted, n
            assert core.outcomes.unjudged_admissions() == [], n
            for owner, obligation in core.outcomes.obligations.items():
                assert obligation.runtime is not core.runtime    # OR-1
                assert owner in core.outcomes.records
            published = json.dumps([text for record in core.outcomes.records.values() for _, text in record.events])
            for key, (_, runtime) in sup._ledger.items():
                # Every ledger runtime is installed, owed, not yet stopped, or
                # one whose (clean) retirement is already published under its key.
                assert (runtime is core.runtime or core.outcomes.obligation_for(runtime) is not None
                        or key not in sup._stop_attempted or sup._runtime_keys[key] in published), n
            failed = sum(
                1 for record in core.outcomes.records.values() for _, text in record.events
                if json.loads(text).get("judgment") == "failed"
            )
            assert failed == core.admission_failures, n
            sup.shutdown()
            assert all(fake.stop_count <= 1 for fake in created), n
            if completed and count["lines"] < n:
                break
        assert n > 50

    def test_readers_see_whole_publications_under_concurrent_churn(self):
        specs = [ts._spec("slot-1", ":187")]
        sup, clock, _, _ = _sup(specs=specs)
        stop = threading.Event()
        errors: List[BaseException] = []

        def churn() -> None:
            while not stop.is_set():
                try:
                    lease = sup.claim("slot-1", ttl=60.0)
                    if isinstance(lease, WorkerLease):
                        sup.heartbeat(lease, ttl=60.0)
                        sup.release(lease)
                    sup.reset("slot-1")
                except BaseException as exc:  # noqa: BLE001 - asserted below
                    errors.append(exc)

        def observe() -> None:
            while not stop.is_set():
                core = sup._slot("slot-1").core      # one load: a whole publication
                try:
                    assert (core.lease is None) == (core.lease_admission is None)
                    if core.lease is not None:
                        assert core.lease.generation == core.generation
                except BaseException as exc:  # noqa: BLE001 - asserted below
                    errors.append(exc)

        threads = [threading.Thread(target=churn) for _ in range(2)] + [threading.Thread(target=observe)]
        for thread in threads:
            thread.start()
        time.sleep(1.0)
        stop.set()
        for thread in threads:
            thread.join(10.0)
        assert errors == []
        assert json.dumps(sup.outcome_load("slot-1"))


# ── FA-1R: active outcomes, evidence that cannot stop ownership, start receipts ──

class _Recording(ts.FakeRuntime):
    """A fake whose ``start`` keeps the receipt it returned and may call back into the supervisor."""

    hook: Optional[Callable[[], None]] = None

    def start(self, *, readiness_timeout: float = 10.0):
        self.receipt = super().start(readiness_timeout=readiness_timeout)
        self.receipt_evidence = json.loads(json.dumps(self.receipt.to_dict()))
        hook, _Recording.hook = _Recording.hook, None
        if hook is not None:
            hook()
        return self.receipt


def _kinds(sup: Supervisor, outcome_id: str) -> List[str]:
    return [event["event"] for event in _events(sup, outcome_id)]


class TestActiveOutcomesSurviveAcknowledgment:
    def test_acknowledging_an_active_reservation_never_evicts_it(self):
        sup, clock, created, _ = _sup(_Recording)
        admission = "c1" * 16
        seen: Dict[str, Any] = {}

        def acknowledge_from_start() -> None:
            reserved = sup.admission_outcome("slot-1", admission)
            seen["watermark"] = sup.acknowledge("slot-1", admission, reserved["events"][-1]["seq"])
            seen["after"] = sup.admission_outcome("slot-1", admission)

        _Recording.hook = acknowledge_from_start
        lease = sup.claim("slot-1", admission_id=admission)
        assert isinstance(lease, WorkerLease)
        assert seen["after"] is not None and seen["after"]["active"] is True
        assert _kinds(sup, admission) == ["reserved", "prepared", "judgment"]
        assert _judgment(sup, admission)["judgment"] == "committed"
        slot = sup._slot("slot-1")
        assert (slot.admission_failures, slot.claims, len(sup._ledger)) == (0, 1, 1)
        assert admission in sup.outcome_load("slot-1")["unacknowledged"]   # later evidence re-armed it

    def test_acknowledging_a_resetting_lifecycle_outcome_keeps_its_history(self):
        acknowledged: Dict[str, Any] = {}
        holder: Dict[str, Supervisor] = {}

        def acknowledge_from_wipe(roots: Dict[str, str]) -> None:
            sup = holder["sup"]
            [lifecycle] = [i for i in sup.outcome_load("slot-1")["retained"]
                           if sup.admission_outcome("slot-1", i)["kind"] == "lifecycle"]
            record = sup.admission_outcome("slot-1", lifecycle)
            sup.acknowledge("slot-1", lifecycle, record["events"][-1]["seq"])
            acknowledged["id"] = lifecycle
            acknowledged["after"] = sup.admission_outcome("slot-1", lifecycle)

        sup, _, created, _ = _sup(wiper=acknowledge_from_wipe)
        holder["sup"] = sup
        assert sup.release(ts._claimed(sup))
        assert sup.reset("slot-1").ready
        assert acknowledged["after"] is not None and acknowledged["after"]["active"] is True
        assert _kinds(sup, acknowledged["id"]) == ["retired", "prepared"]
        assert sup.admission_outcome("slot-1", acknowledged["id"])["active"] is False


class LateFraction(Fraction):
    """An admitted TTL whose float issue-time addition raises (the integer preflight does not)."""

    def __radd__(self, other: Any) -> Any:
        if isinstance(other, float):
            raise TypeError("late arithmetic failure")
        return Fraction.__radd__(self, other)


class _Unspellable:
    def __repr__(self) -> str:
        raise RuntimeError("cannot spell myself")


class TestEvidenceNeverStopsOwnership:
    def test_a_huge_integer_clock_issues_its_exact_deadline(self):
        sup, clock, created, _ = _sup()
        clock.now = 10**5000                                  # beyond the int-to-str digit limit
        lease = ts._claimed(sup, ttl=1)
        assert lease.expires_at == 10**5000 + 1
        [committed] = [e for e in _events(sup, sup.outcome_load("slot-1")["lease_pinned"][0])
                       if e["event"] == "judgment"]
        assert committed["issued_at"]["spelling"] == "hex_bounded"
        assert committed["issued_at"]["bit_length"] == (10**5000).bit_length()

    @pytest.mark.parametrize("value", [
        10**5000, -(10**5000), Fraction(10**5000, 3), _Unspellable(), float("nan"), float("-inf"), True, 12, 2**191,
    ], ids=["huge", "huge-negative", "huge-fraction", "unspellable", "nan", "-inf", "bool", "small", "192-bit"])
    def test_number_evidence_is_bounded_json_and_never_raises(self, value):
        from src.workers.outcomes import number_evidence
        evidence = number_evidence(value)
        text = json.dumps(evidence, allow_nan=False)
        assert evidence["type"] == type(value).__name__ and len(text) < 512
        if type(value) is int and value.bit_length() <= 192:
            assert evidence["repr"] == repr(value)

    @pytest.mark.parametrize("prepared", ["new", "reused"])
    def test_an_evidence_error_after_preparation_retires_what_the_claim_prepared(self, prepared, monkeypatch):
        import src.workers.supervisor as supervisor_module
        sup, clock, created, _ = _sup()
        clock.advance(1.7e9)
        if prepared == "reused":
            assert sup.release(ts._claimed(sup))
        # The supervisor renders evidence through the capturing renderer
        # (Option B completion); failing it fails the same evidence build.
        real = supervisor_module._captured_number_evidence
        calls: List[Any] = []

        def failing(value: Any) -> Any:
            calls.append(value)
            if len(calls) == 1:
                raise ValueError("evidence could not be built")
            return real(value)

        monkeypatch.setattr(supervisor_module, "_captured_number_evidence", failing)
        with pytest.raises(ValueError) as raised:
            sup.claim("slot-1", ttl=30.0)
        slot = sup._slot("slot-1")
        assert created[0].stop_count == 1 and (slot.runtime, slot.lease) == (None, None) and sup._ledger == {}
        judged = _judgment(sup, raised.value.admission_id)
        assert (judged["judgment"], judged["reason"], judged["cleanup"], judged["prepared"]) == (
            "failed", "raised", "complete", prepared,
        )
        assert slot.admission_failures == 1
        monkeypatch.setattr(supervisor_module, "_captured_number_evidence", real)
        ts._claimed(sup)
        assert sup._slot("slot-1").runtime is created[-1] and created[-1] is not created[0]

    def test_a_late_arithmetic_error_retires_the_prepared_envelope(self):
        samples = iter([0])                                   # integral preflight, then the float clock

        def clock() -> Any:
            return next(samples, 1.7e9)

        sup, _, created, _ = _sup(clock=clock)
        with pytest.raises(TypeError) as raised:
            sup.claim("slot-1", ttl=LateFraction(1, 2))
        assert created[0].stop_count == 1 and sup._slot("slot-1").runtime is None
        assert _judgment(sup, raised.value.admission_id)["cleanup"] == "complete"


class TestStartEvidenceIsRetained:
    @pytest.mark.parametrize("prepared", ["new", "reused"])
    def test_a_failed_issue_keeps_the_actual_start_receipt_and_its_provenance(self, prepared):
        sup, clock, created, _ = _sup(_Recording)
        clock.advance(1.7e9)
        starter = "5a" * 16
        if prepared == "reused":
            assert sup.release(ts._claimed(sup, admission_id=starter))
        failing = "f0" * 16
        with pytest.raises(AdmissionDeadlineRefused):
            sup.claim("slot-1", ttl=1e-300, admission_id=failing)
        [event] = [e for e in _events(sup, failing) if e["event"] == "prepared"]
        assert event["receipt"] == created[0].receipt_evidence
        assert (event["prepared"], event["started_by"], event["started_under"]) == (
            prepared, "claim", starter if prepared == "reused" else failing,
        )
        assert len(created) == 1


def _interrupting(fn: Callable[[], Any], *trigger: Any) -> BaseException:
    """Run ``fn`` raising one ``KeyboardInterrupt`` at ``trigger = (function, when)``.

    It fires at the first line event of a supervisor frame named
    ``function`` for which ``when(frame)`` holds: a synthetic line-event
    schedule, not an asynchronous signal.  One per call — CPython unsets a
    trace function that raises.
    """
    import src.workers.supervisor as supervisor_module
    (function, when), = trigger
    fired: List[int] = []

    def local(frame, event, arg):
        if event == "line" and not fired and frame.f_code.co_name == function and when(frame):
            fired.append(frame.f_lineno)
            raise KeyboardInterrupt("injected")
        return local

    def tracer(frame, event, arg):
        if frame.f_code.co_filename == supervisor_module.__file__:
            return local
        return None

    sys.settrace(tracer)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            fn()
    finally:
        sys.settrace(None)
    assert fired, "the trigger never fired"
    return raised.value


class TestInterruptionWindowsAreClosed:
    def test_between_a_clean_stop_and_its_publication_the_recorded_result_is_published(self):
        sup, clock, created, _ = _sup()
        clock.advance(1.7e9)
        raised = _interrupting(
            lambda: sup.claim("slot-1", ttl=1e-300),
            ("_fail_owned", lambda frame: frame.f_locals.get("retirement") is not None),
        )
        slot = sup._slot("slot-1")
        assert (slot.runtime, slot.ready) == (None, False) and sup._ledger == {}
        judged = _judgment(sup, raised.admission_id)
        assert (judged["cleanup"], judged["retirement"]["kind"]) == ("complete", "clean")
        assert judged["retirement"]["recorded_by_earlier_attempt"] is True
        assert slot.admission_failures == 1 and slot.outcomes.unjudged_admissions() == []
        ts._claimed(sup)
        assert created[0].stop_count == 1 and sup._slot("slot-1").runtime is created[1]

    def test_between_the_stop_claim_and_the_stop_call_nothing_claims_a_stop(self):
        sup, clock, created, _ = _sup()
        clock.advance(1.7e9)
        raised = _interrupting(
            lambda: sup.claim("slot-1", ttl=1e-300),
            ("_retire_exact", lambda frame: frame.f_locals.get("earlier") is not None),
        )
        assert (created[0].stop_count, created[0].revoke_count) == (0, 1)   # the forced revocation ran
        retirement = _judgment(sup, raised.admission_id)["retirement"]
        assert (retirement["kind"], retirement["stop_attempted"], retirement["revoke_attempted"]) == (
            "interrupted", None, True,
        )
        assert sup.outcome_load("slot-1")["obligations"][raised.admission_id]["state"] == "uncertain"
        for refused in (sup.claim("slot-1"), sup.reset("slot-1")):
            assert isinstance(refused, WorkerRefusal) and refused.reason == "isolation_unproven"
        sup.shutdown()
        assert created[0].stop_count == 0                     # never "already attempted" in disguise
        published = json.dumps([sup.admission_outcome("slot-1", i) for i in sup.outcome_load("slot-1")["retained"]])
        assert '"stop_attempted": true' not in published

    def test_between_an_installed_retirement_and_its_publication_the_lease_dies_with_it(self):
        sup, _, created, _ = _sup()
        lease = ts._claimed(sup)
        created[0].liveness = "xvfb exited"
        _interrupting(
            lambda: sup.run_payload(lease, ["true"], timeout=5),
            ("_publish_installed", lambda frame: True),
        )
        slot = sup._slot("slot-1")
        assert (slot.runtime, slot.lease) == (None, None) and created[0].stop_count == 1
        created[0].liveness = None
        assert isinstance(sup.run_payload(lease, ["true"], timeout=5), WorkerRefusal)
        assert isinstance(sup.heartbeat(lease, ttl=30.0), WorkerRefusal)
        assert created[0].runs == []

    def test_between_the_commit_evidence_and_its_store_the_admission_is_judged(self):
        sup, _, created, _ = _sup()
        raised = _interrupting(
            lambda: sup.claim("slot-1", ttl=30.0),
            ("_claim_attempt", lambda frame: "book" in frame.f_locals and "installed" in frame.f_locals),
        )
        slot = sup._slot("slot-1")
        assert (slot.lease, slot.runtime, slot.claims) == (None, None, 0)
        judged = _judgment(sup, raised.admission_id)
        assert (judged["judgment"], judged["delivery"], judged["cleanup"]) == ("failed", "raised", "complete")
        assert slot.admission_failures == 1 and slot.outcomes.unjudged_admissions() == []
        assert created[0].stop_count == 1

    def test_a_reservation_orphaned_by_two_interruptions_is_judged_and_counted_once(self, monkeypatch):
        sup, _, created, _ = _sup()
        real = Supervisor._fail_owned

        def interrupted_handler(self, *args: Any, **kwargs: Any) -> Any:
            monkeypatch.setattr(Supervisor, "_fail_owned", real)
            raise KeyboardInterrupt("the failure handler was interrupted too")

        monkeypatch.setattr(Supervisor, "_fail_owned", interrupted_handler)
        _interrupting(
            lambda: sup.claim("slot-1", ttl=30.0),
            ("_claim_attempt", lambda frame: "book" in frame.f_locals and "installed" in frame.f_locals),
        )
        [orphan] = sup._slot("slot-1").outcomes.unjudged_admissions()   # its handler was interrupted too
        ts._claimed(sup)                                      # the next claim settles it first
        judged = _judgment(sup, orphan)
        assert (judged["reason"], judged["materialized_by"]) == ("orphaned", "claim")
        assert sup._slot("slot-1").admission_failures == 1
        assert all(fake.stop_count <= 1 for fake in created)


# ── Synchronous failures inside failure-evidence callbacks ─────────────────

class _BadMessage(RuntimeError):
    """An exception whose message callback always raises the supplied interruption."""

    def __init__(self, interruption: BaseException, *, entered=None, proceed=None):
        super().__init__("first cause")
        self.interruption = interruption
        self.entered, self.proceed = entered, proceed
        self.renders = 0

    def __str__(self) -> str:
        self.renders += 1
        if self.entered is not None:
            self.entered.set()
            assert self.proceed.wait(5.0)
        raise self.interruption


class _BadInterrupt(KeyboardInterrupt):
    def __init__(self):
        super().__init__("interruption")
        self.renders = 0

    def __str__(self) -> str:
        self.renders += 1
        raise SystemExit("message callback")


class _FailureRuntime(ts.FakeRuntime):
    failure: Optional[BaseException] = None
    context_failure: Optional[BaseException] = None

    def liveness_refusal(self) -> Optional[str]:
        if self.failure is not None:
            if self.context_failure is not None:
                try:
                    raise self.context_failure
                except BaseException:
                    raise self.failure
            raise self.failure
        return super().liveness_refusal()


def _caught(fn: Callable[[], Any]) -> BaseException:
    # A nested KeyboardInterrupt must be a test failure, not abort the suite.
    try:
        fn()
    except BaseException as exc:
        return exc
    pytest.fail("the claim returned instead of propagating its failure")


def _exception_type(exc: BaseException) -> str:
    return f"{type(exc).__module__}.{type(exc).__qualname__}"


def _raw_failed(sup: Supervisor, admission: str) -> tuple:
    # Inspect the published book directly before heartbeat/claim/shutdown can settle it.
    slot = sup._slot("slot-1")
    core = slot.core
    record = core.outcomes.snapshot(admission, lease_pin=core.lease_admission)
    assert record is not None and record["id_origin"] == "supplied"
    assert record["active"] is False and core.outcomes.unjudged_admissions() == []
    judgments = [event for event in record["events"] if event["event"] == "judgment"]
    assert len(judgments) == 1 and record["events"][-1] == judgments[0]
    assert judgments[0]["judgment"] == "failed" and judgments[0]["lease_published"] is False
    assert "materialized_by" not in judgments[0]
    assert (core.runtime, core.lease, core.ready, core.lease_admission) == (None, None, False, None)
    return record, judgments[0]


def _ack(sup: Supervisor, admission: str, record: Dict[str, Any]) -> None:
    seq = record["events"][-1]["seq"]
    assert sup.acknowledge("slot-1", admission, seq) == seq


def _assert_clean_retirement(judgment: Dict[str, Any]) -> None:
    retirement = judgment["retirement"]
    assert judgment["cleanup"] == "complete"
    assert (retirement["kind"], retirement["stop_attempted"], retirement["revoke_attempted"]) == (
        "clean", True, False,
    )
    assert retirement["cleanup"] == "complete" and retirement["termination_observed"] is None
    assert retirement["receipt"]["clean"] is True
    assert retirement["receipt"]["surviving_pids"] == []
    assert retirement["recorded_by_earlier_attempt"] is False


def _uncertain_after_ack(sup: Supervisor, admission: str, record: Dict[str, Any], runtime: ts.FakeRuntime) -> None:
    _ack(sup, admission, record)
    retained = sup.admission_outcome("slot-1", admission)
    assert retained is not None and retained["obligation"]["state"] == "uncertain"
    assert retained["unacknowledged"] is False
    refusal = sup.claim("slot-1")
    assert isinstance(refusal, WorkerRefusal)
    assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value and admission in refusal.detail
    assert sup.shutdown() == []
    assert runtime.stop_count == 1
    assert sup._slot("slot-1").ownership is not None and _competitor_refused(runtime.spec)


class _HostileDuration(Fraction):
    """Positive TTL: integer preflight works, float issue arithmetic raises its first cause."""

    def __radd__(self, other: Any) -> Any:
        if type(other) is float:
            raise self.failure
        return Fraction.__radd__(self, other)

    def __repr__(self) -> str:
        self.renders += 1
        raise self.repr_failure


class _HostileReapReceipt(ReapReceipt):
    def __init__(self, receipt: ReapReceipt, wire_error: BaseException, repr_error: Optional[BaseException]):
        super().__init__(
            display=receipt.display, xvfb_killed=receipt.xvfb_killed, bus_killed=receipt.bus_killed,
            surviving_pids=receipt.surviving_pids, leftover_socket=receipt.leftover_socket,
            errors=receipt.errors, identity=receipt.identity,
        )
        self.wire_error, self.repr_error = wire_error, repr_error
        self.wire_calls = self.repr_calls = 0
        self.hostile = True

    def to_dict(self, **kwargs: Any) -> Dict[str, Any]:
        if not self.hostile:
            # Teardown on the unfixed base must not raise a second interruption.
            return ReapReceipt(
                display=self.display, xvfb_killed=self.xvfb_killed, bus_killed=self.bus_killed,
                surviving_pids=self.surviving_pids, leftover_socket=self.leftover_socket,
                errors=self.errors, identity=self.identity,
            ).to_dict(**kwargs)
        self.wire_calls += 1
        raise self.wire_error

    def __repr__(self) -> str:
        self.repr_calls += 1
        if self.repr_error is not None:
            raise self.repr_error
        return "<reap receipt>"


class TestCallbackFailureEvidence:
    @pytest.mark.parametrize(("prepared", "interrupt"), [
        ("new", KeyboardInterrupt), ("reused", KeyboardInterrupt),
        ("new", SystemExit), ("new", GeneratorExit),
    ], ids=["new-keyboard", "reused-keyboard", "new-system-exit", "new-generator-exit"])
    def test_primary_message_callback_cannot_replace_owned_failure(self, prepared, interrupt):
        primary = _BadMessage(interrupt("rendering only"))
        first = [primary] if prepared == "new" else []

        def factory(spec):
            runtime = _FailureRuntime(spec)
            if first:
                runtime.failure = first.pop()
            return runtime

        sup, _, created, _ = _sup(factory)
        old = None
        if prepared == "reused":
            old = ts._claimed(sup)
            assert sup.release(old)
            created[0].failure = primary
        admission = "a1" * 16
        raised = _caught(lambda: sup.claim("slot-1", admission_id=admission))
        assert raised is primary and primary.admission_id == admission
        record, judged = _raw_failed(sup, admission)
        assert (judged["reason"], judged["delivery"], judged["prepared"]) == ("raised", "raised", prepared)
        assert judged["error"] == {
            "type": _exception_type(primary), "message": f"<message unrenderable: {interrupt.__name__}>",
        }
        assert judged["error_context"] is None and primary.renders >= 1
        _assert_clean_retirement(judged)
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.admission_failures, slot.claims) == (
            1, 0, 1, 1 if old is not None else 0,
        )
        assert created[0].stop_count == 1 and sup._ledger == {}
        assert sup.admission_outcome("slot-1", admission) == record
        if old is not None:
            assert isinstance(sup.gate(old), WorkerRefusal)
            assert isinstance(sup.heartbeat(old), WorkerRefusal)
        _ack(sup, admission, record)
        assert sup.admission_outcome("slot-1", admission) is None
        replacement = ts._claimed(sup)
        assert replacement.generation == 1 and slot.runtime is created[1] and slot.runtime is not created[0]
        if old is not None:
            assert isinstance(sup.gate(old), WorkerRefusal) and isinstance(sup.heartbeat(old), WorkerRefusal)
        assert len(sup.shutdown()) == 1
        assert [runtime.stop_count for runtime in created] == [1, 1]

    def test_nested_context_and_primary_each_have_unrenderable_messages(self):
        context = _BadMessage(KeyboardInterrupt("context rendering"))
        primary = _BadMessage(KeyboardInterrupt("primary rendering"))

        def factory(spec):
            runtime = _FailureRuntime(spec)
            runtime.failure, runtime.context_failure = primary, context
            return runtime

        sup, _, created, _ = _sup(factory)
        admission = "a2" * 16
        assert _caught(lambda: sup.claim("slot-1", admission_id=admission)) is primary
        record, judged = _raw_failed(sup, admission)
        assert primary.__context__ is context
        for actual, error in ((judged["error"], primary), (judged["error_context"], context)):
            assert actual == {"type": _exception_type(error), "message": "<message unrenderable: KeyboardInterrupt>"}
            assert error.renders >= 1
        assert judged["reason"] == "raised" and judged["prepared"] == "new"
        _assert_clean_retirement(judged)
        assert (created[0].stop_count, sup._slot("slot-1").generation,
                sup._slot("slot-1").reaps, sup._slot("slot-1").admission_failures) == (1, 1, 0, 1)
        _ack(sup, admission, record)
        assert sup.admission_outcome("slot-1", admission) is None and sup.shutdown() == []

    def test_repeated_start_failure_rendering_preserves_the_same_first_cause(self):
        primary = _BadMessage(KeyboardInterrupt("every rendering"))

        class StartFailure(ts.FakeRuntime):
            def start(self, *, readiness_timeout: float = 10.0):
                super().start(readiness_timeout=readiness_timeout)
                raise primary

        sup, _, created, _ = _sup(StartFailure)
        admission = "a3" * 16
        assert _caught(lambda: sup.claim("slot-1", admission_id=admission)) is primary
        record, judged = _raw_failed(sup, admission)
        assert [event["event"] for event in record["events"]] == ["reserved", "start_raised", "judgment"]
        first_error = {"type": _exception_type(primary), "message": "<message unrenderable: KeyboardInterrupt>"}
        assert record["events"][1]["error"] == judged["error"] == first_error
        assert primary.renders >= 2
        assert (judged["reason"], judged["prepared"], judged["cleanup"]) == ("start_raised", "new", "complete")
        assert record["events"][1]["retirement"]["receipt"]["clean"] is True
        slot = sup._slot("slot-1")
        assert (created[0].stop_count, slot.generation, slot.reaps, slot.admission_failures) == (1, 0, 0, 1)
        _ack(sup, admission, record)
        assert sup.shutdown() == []

    def test_numeric_repr_and_its_exception_message_cannot_replace_issue_refusal(self):
        primary = AdmissionDeadlineRefused("deadline_not_advancing", "first cause")
        bad_repr = _BadInterrupt()
        ttl = _HostileDuration(1, 2)
        ttl.failure, ttl.repr_failure, ttl.renders = primary, bad_repr, 0
        samples = iter([0, 1.0])
        sup, _, created, _ = _sup(clock=lambda: next(samples, 1.0))
        admission = "a4" * 16
        assert _caught(lambda: sup.claim("slot-1", ttl=ttl, admission_id=admission)) is primary
        record, judged = _raw_failed(sup, admission)
        assert (judged["reason"], judged["phase"], judged["prepared"]) == ("deadline_not_advancing", "issue", "new")
        assert judged["error"]["type"] == _exception_type(primary)
        assert judged["ttl"] == {
            "type": "_HostileDuration", "repr": None,
            "unrepresentable": {"type": _exception_type(bad_repr), "message": "<message unrenderable: SystemExit>"},
        }
        assert ttl.renders >= 1 and bad_repr.renders >= 1
        _assert_clean_retirement(judged)
        slot = sup._slot("slot-1")
        assert (created[0].stop_count, slot.generation, slot.reaps, slot.admission_failures) == (1, 1, 0, 1)
        _ack(sup, admission, record)
        assert sup.shutdown() == []

    @pytest.mark.parametrize("mode", ["wire-interrupt", "fallback-interrupt"])
    def test_reap_receipt_callbacks_keep_the_actual_cleanup_verdict(self, mode):
        primary = RuntimeError("first cause")
        wire_error = _BadInterrupt() if mode == "wire-interrupt" else ValueError("wire refused")
        repr_error = None if mode == "wire-interrupt" else KeyboardInterrupt("repr callback")

        class ReceiptRuntime(_FailureRuntime):
            reap: Optional[_HostileReapReceipt] = None

            def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
                receipt = super().stop(kill_timeout=kill_timeout)
                self.reap = _HostileReapReceipt(receipt, wire_error, repr_error)
                return self.reap

        def factory(spec):
            runtime = ReceiptRuntime(spec)
            runtime.failure = primary
            runtime.unclean_reap = mode == "fallback-interrupt"
            return runtime

        sup, _, created, _ = _sup(factory)
        admission = "a5" * 16
        raised = _caught(lambda: sup.claim("slot-1", admission_id=admission))
        reap = created[0].reap
        assert isinstance(reap, ReapReceipt)
        reap.hostile = False
        assert raised is primary
        record, judged = _raw_failed(sup, admission)
        assert judged["error"] == {"type": _exception_type(primary), "message": "first cause"}
        fallback = "<reap receipt>" if repr_error is None else None
        wire_message = "<message unrenderable: SystemExit>" if isinstance(wire_error, _BadInterrupt) else "wire refused"
        retirement = judged["retirement"]
        assert retirement["receipt"] == {
            "unserializable": {"type": _exception_type(wire_error), "message": wire_message}, "repr": fallback,
        }
        assert (reap.wire_calls, reap.repr_calls, created[0].stop_count) == (1, 1, 1)
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.admission_failures) == (1, 0, 1)
        if mode == "wire-interrupt":
            assert (retirement["kind"], judged["cleanup"], retirement["cleanup"]) == ("clean", "complete", "complete")
            assert sup._ledger == {} and not slot.outcomes.obligations
            _ack(sup, admission, record)
            assert sup.admission_outcome("slot-1", admission) is None and sup.shutdown() == []
        else:
            assert (retirement["kind"], judged["cleanup"], retirement["cleanup"]) == (
                "unclean", "uncertain", "uncertain",
            )
            assert reap.surviving_pids == [4242] and reap.leftover_socket is True
            assert slot.outcomes.obligations[admission].runtime is created[0]
            _uncertain_after_ack(sup, admission, record, created[0])

    def test_stop_and_revoke_exception_messages_do_not_hide_uncertainty(self):
        primary = RuntimeError("first cause")
        stop_error = _BadMessage(KeyboardInterrupt("stop message"))
        revoke_error = _BadMessage(GeneratorExit("revoke message"))

        class FailingRetirement(_FailureRuntime):
            def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
                self.stop_count += 1
                raise stop_error

            def revoke(self, *, timeout: float = 5.0) -> ReapReceipt:
                self.revoke_count += 1
                raise revoke_error

        def factory(spec):
            runtime = FailingRetirement(spec)
            runtime.failure = primary
            return runtime

        sup, _, created, _ = _sup(factory)
        admission = "a6" * 16
        assert _caught(lambda: sup.claim("slot-1", admission_id=admission)) is primary
        record, judged = _raw_failed(sup, admission)
        retirement = judged["retirement"]
        assert judged["error"] == {"type": _exception_type(primary), "message": "first cause"}
        assert (judged["cleanup"], retirement["kind"], retirement["stop_attempted"],
                retirement["revoke_attempted"], retirement["receipt"]) == ("uncertain", "error", True, True, None)
        assert retirement["errors"] == [
            "stop raised _BadMessage: <message unrenderable: KeyboardInterrupt>",
            "revoke raised _BadMessage: <message unrenderable: GeneratorExit>",
        ]
        assert stop_error.renders >= 1 and revoke_error.renders >= 1
        slot = sup._slot("slot-1")
        assert (created[0].stop_count, created[0].revoke_count, slot.generation,
                slot.reaps, slot.admission_failures) == (1, 1, 1, 0, 1)
        assert slot.outcomes.obligations[admission].runtime is created[0]
        _uncertain_after_ack(sup, admission, record, created[0])

    def test_real_stop_interruption_still_propagates_after_rendering_its_message_twice(self):
        primary = RuntimeError("first cause")
        interrupted = _BadInterrupt()

        class InterruptedStop(_FailureRuntime):
            def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
                self.stop_count += 1
                raise interrupted

        def factory(spec):
            runtime = InterruptedStop(spec)
            runtime.failure = primary
            return runtime

        sup, _, created, _ = _sup(factory)
        admission = "a7" * 16
        assert _caught(lambda: sup.claim("slot-1", admission_id=admission)) is interrupted
        record, judged = _raw_failed(sup, admission)
        retirement = judged["retirement"]
        assert interrupted.__context__ is primary and interrupted.renders >= 2
        assert judged["error"] == {"type": _exception_type(primary), "message": "first cause"}
        assert (judged["cleanup"], retirement["kind"], retirement["stop_attempted"],
                retirement["revoke_attempted"]) == ("uncertain", "interrupted", None, True)
        assert retirement["interruption"] == {
            "type": _exception_type(interrupted), "message": "<message unrenderable: SystemExit>",
        }
        assert retirement["receipt"]["clean"] is True
        assert retirement["errors"] == ["stop interrupted: _BadInterrupt: <message unrenderable: SystemExit>"]
        slot = sup._slot("slot-1")
        assert (created[0].stop_count, created[0].revoke_count, slot.generation,
                slot.reaps, slot.admission_failures) == (1, 1, 1, 0, 1)
        _uncertain_after_ack(sup, admission, record, created[0])

    def test_busy_failure_is_published_pending_through_ack_and_drain(self):
        primary = _BadMessage(KeyboardInterrupt("busy failure rendering"))

        class BusyFailure(_Blocking):
            failure: Optional[BaseException] = None

            def liveness_refusal(self) -> Optional[str]:
                if self.failure is not None:
                    raise self.failure
                return super().liveness_refusal()

        sup, _, created, _ = _sup(BusyFailure)
        old = ts._claimed(sup)
        box: Dict[str, Any] = {}
        runner = _in_thread(lambda: sup.run_payload(old, ["probe"], timeout=5.0), box, "run")
        try:
            assert created[0].entered.wait(5.0) and sup.release(old)
            created[0].failure = primary
            admission = "a8" * 16
            assert _caught(lambda: sup.claim("slot-1", admission_id=admission)) is primary
            record, judged = _raw_failed(sup, admission)
            assert judged["error"] == {
                "type": _exception_type(primary), "message": "<message unrenderable: KeyboardInterrupt>",
            }
            assert (judged["reason"], judged["prepared"], judged["cleanup"], judged["operations_outstanding"],
                    judged["retirement"]) == ("raised", "reused", "pending", 1, None)
            slot = sup._slot("slot-1")
            assert (created[0].stop_count, slot.generation, slot.reaps, slot.admission_failures, slot.claims) == (
                0, 1, 0, 1, 1,
            )
            assert slot.outcomes.obligations[admission].runtime is created[0]
            assert isinstance(sup.gate(old), WorkerRefusal) and isinstance(sup.heartbeat(old), WorkerRefusal)
            refusal = sup.claim("slot-1")
            assert isinstance(refusal, WorkerRefusal) and refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
            _ack(sup, admission, record)
            retained = sup.admission_outcome("slot-1", admission)
            assert retained is not None and retained["obligation"]["state"] == "pending"
            assert retained["unacknowledged"] is False and len(created) == 1
        finally:
            created[0].go.set()
            runner.join(5.0)
        assert not runner.is_alive() and box["run"].returncode == 0
        assert created[0].stop_count == 1 and sup.outcome_load("slot-1")["obligations"] == {}
        resolved = sup.admission_outcome("slot-1", admission)
        assert resolved is not None and resolved["unacknowledged"] is True
        assert (resolved["events"][-1]["event"], resolved["events"][-1]["by"],
                resolved["events"][-1]["cleanup"]) == ("resolution", "drain", "complete")
        assert resolved["events"][-1]["retirement"]["receipt"]["clean"] is True
        assert (slot.generation, slot.reaps, slot.admission_failures) == (1, 0, 1)
        _ack(sup, admission, resolved)
        assert sup.admission_outcome("slot-1", admission) is None
        replacement = ts._claimed(sup)
        assert replacement.generation == 1 and slot.runtime is created[1] and slot.runtime is not created[0]
        assert isinstance(sup.gate(old), WorkerRefusal) and isinstance(sup.heartbeat(old), WorkerRefusal)
        assert len(sup.shutdown()) == 1 and [runtime.stop_count for runtime in created] == [1, 1]

    def test_competing_claim_waits_for_failed_judgment_and_obeys_uncertain_gate(self):
        entered, proceed, competing, finished = (threading.Event() for _ in range(4))
        observed: List[tuple] = []

        class ObservedFailure(_BadMessage):
            def add_note(self, note: str) -> None:
                # The claim still holds the slot lock here; the competing claim
                # cannot settle the book before this raw publication is seen.
                observed.append(_raw_failed(sup, admission))
                super().add_note(note)

        primary = ObservedFailure(KeyboardInterrupt("rendering"), entered=entered, proceed=proceed)
        sup, _, created, _ = _sup(_FailureRuntime)
        old = ts._claimed(sup)
        assert sup.release(old)
        created[0].failure = primary
        created[0].unclean_reap = True
        admission = "a9" * 16
        box: Dict[str, Any] = {}
        first = _in_thread(lambda: sup.claim("slot-1", admission_id=admission), box, "first")
        second = None

        def compete():
            competing.set()
            try:
                return sup.claim("slot-1")
            finally:
                finished.set()

        try:
            assert entered.wait(5.0)
            second = _in_thread(compete, box, "second")
            assert competing.wait(5.0)
            assert not finished.wait(0.1)
            lock = sup._slot_locks["slot-1"]
            free = lock.acquire(blocking=False)
            if free:
                lock.release()
            assert not free
        finally:
            proceed.set()
            first.join(5.0)
            if second is not None:
                second.join(5.0)
        assert not first.is_alive() and second is not None and not second.is_alive()
        assert box["first"] is primary
        assert isinstance(box["second"], WorkerRefusal)
        assert box["second"].reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert len(observed) == 1
        record, judged = observed[0]
        assert _raw_failed(sup, admission) == (record, judged)
        assert judged["error"] == {
            "type": _exception_type(primary), "message": "<message unrenderable: KeyboardInterrupt>",
        }
        assert (judged["reason"], judged["prepared"], judged["cleanup"]) == ("raised", "reused", "uncertain")
        assert judged["retirement"]["kind"] == "unclean" and judged["retirement"]["receipt"]["surviving_pids"] == [4242]
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.admission_failures, slot.claims, len(created)) == (1, 0, 1, 1, 1)
        assert isinstance(sup.gate(old), WorkerRefusal) and isinstance(sup.heartbeat(old), WorkerRefusal)
        _uncertain_after_ack(sup, admission, record, created[0])


# ── evidence is read from a foreign object once, then owned ──────────────

class _SecondPass(dict):
    """A copy of receipt data whose second ``items()`` raises ``failure``.

    Protected validation sees complete, valid data; only a later
    serialization of the same object would reach the raise.
    """

    def __init__(self, data: Dict[str, Any], failure: BaseException) -> None:
        super().__init__(data)
        self.failure, self.calls = failure, 0

    def items(self):  # type: ignore[override]
        self.calls += 1
        if self.calls == 2:
            raise self.failure
        return super().items()


class _SecondIteration(list):
    """A sequence whose second ``__iter__`` raises ``failure``."""

    def __init__(self, data: List[Any], failure: BaseException) -> None:
        super().__init__(data)
        self.failure, self.calls = failure, 0

    def __iter__(self):  # type: ignore[override]
        self.calls += 1
        if self.calls == 2:
            raise self.failure
        return super().__iter__()


class _DuplicateMembers(dict):
    """A mapping whose ``items()`` names ``display`` twice: one member would be silently lost."""

    def __init__(self, data: Dict[str, Any]) -> None:
        super().__init__(data)
        self.calls = 0

    def items(self):  # type: ignore[override]
        self.calls += 1
        return list(super().items()) + [("display", "a second display member")]


class _HostileText(str):
    """Text a ``__str__``/``__repr__`` callback returned; each of its own methods raises ``failure``."""

    failure: BaseException

    def __str__(self) -> str:
        raise self.failure

    def __repr__(self) -> str:
        raise self.failure

    def __format__(self, spec: str) -> str:
        raise self.failure

    def __add__(self, other: Any) -> Any:
        raise self.failure

    def __radd__(self, other: Any) -> Any:
        raise self.failure


def _hostile_text(text: str, failure: BaseException) -> _HostileText:
    hostile = _HostileText(text)
    hostile.failure = failure
    return hostile


class _SpelledDuration(Fraction):
    """A positive TTL too small to advance a float clock, spelled by ``self.spelling``."""

    spelling: str

    def __repr__(self) -> str:
        return self.spelling


def _unorderable_key(text: str, failure: BaseException) -> str:
    """A receipt key whose comparisons raise: only a sorting serialization calls them."""

    class Unorderable(str):
        def __eq__(self, other: object) -> bool:
            raise failure

        def __lt__(self, other: str) -> bool:
            raise failure

        def __gt__(self, other: str) -> bool:
            raise failure

        __hash__ = str.__hash__

    return Unorderable(text)


def _canonical_copy(data: Any) -> Any:
    return json.loads(json.dumps(data, sort_keys=True, allow_nan=False))


def _returned(fn: Callable[[], Any]) -> Any:
    # A callback-thrown interruption must fail the test, not abort the suite.
    try:
        return fn()
    except BaseException as exc:  # noqa: BLE001
        pytest.fail(f"returned nothing: raised {type(exc).__name__}: {exc!r}")


class TestOwnedEvidence:
    """Evidence a callback produced is converted once into owned plain data.

    The earlier wheel validated a receipt's ``to_dict`` result and then
    published that same object, so its callbacks ran again in the unprotected
    event serialization (or its later mutations were published), and the
    original admission lost its judgment and first cause.
    """

    @pytest.mark.parametrize("shape", [
        "stateful-mapping", "stateful-nested-mapping", "stateful-sequence",
        "unorderable-key", "non-canonical-keys", "colliding-members",
    ])
    def test_receipt_evidence_is_read_once_into_owned_data(self, shape):
        primary = TypeError("post-readiness liveness failure")
        failure = KeyboardInterrupt("second receipt serialization")
        hostile: List[Any] = []
        wire_calls: List[Any] = []
        observed: List[Dict[str, Any]] = []

        class ReceiptRuntime(_FailureRuntime):
            def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
                receipt = super().stop(kill_timeout=kill_timeout)
                if self is not created[0]:
                    return receipt
                if shape == "unorderable-key":
                    # A genuine receipt and its own to_dict; one identity key sorts with a callback.
                    receipt.identity = {_unorderable_key("zone", failure): "hostile", "alpha": "plain"}
                original = receipt.to_dict

                def wire(**kwargs: Any) -> Any:
                    wire_calls.append(kwargs)
                    data = original(**kwargs)
                    if len(wire_calls) > 1 or shape == "unorderable-key":
                        return data
                    # What the one protected serialization sees; captured from plain copies.
                    if shape == "stateful-mapping":
                        observed.append(_canonical_copy(data))
                        hostile.append(_SecondPass(data, failure))
                        return hostile[-1]
                    if shape == "stateful-nested-mapping":
                        nested = {"slot": "slot-1", "observer": "nested"}
                        observed.append(_canonical_copy({**data, "identity": nested}))
                        hostile.append(_SecondPass(nested, failure))
                        return {**data, "identity": hostile[-1]}
                    if shape == "stateful-sequence":
                        observed.append(_canonical_copy(data))
                        hostile.append(_SecondIteration(data["surviving_pids"], failure))
                        return {**data, "surviving_pids": hostile[-1]}
                    if shape == "non-canonical-keys":
                        return {**data, 7: "a non-string member name"}
                    hostile.append(_DuplicateMembers(data))
                    return hostile[-1]

                receipt.to_dict = wire  # type: ignore[method-assign]
                return receipt

        sup, _, created, _ = _sup(ReceiptRuntime)
        old = ts._claimed(sup)
        assert sup.release(old)
        created[0].failure = primary
        admission = "b1" * 16
        raised = _caught(lambda: sup.claim("slot-1", admission_id=admission))
        assert raised is primary and primary.admission_id == admission
        record, judged = _raw_failed(sup, admission)
        assert (judged["reason"], judged["delivery"], judged["prepared"]) == ("raised", "raised", "reused")
        assert judged["error"] == {"type": "builtins.TypeError", "message": "post-readiness liveness failure"}
        retirement = judged["retirement"]
        assert (retirement["kind"], judged["cleanup"], retirement["cleanup"]) == ("clean", "complete", "complete")
        evidence = retirement["receipt"]
        if shape.startswith("stateful"):
            assert evidence == observed[0] and evidence["receipt_type"] == "ReapReceipt"
        else:
            unavailable = {
                "unorderable-key": "builtins.KeyboardInterrupt", "non-canonical-keys": "builtins.TypeError",
                "colliding-members": "builtins.ValueError",
            }[shape]
            assert evidence["unserializable"]["type"] == unavailable
            assert set(evidence) == {"unserializable", "repr"} and evidence["repr"].startswith("ReapReceipt(")
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.admission_failures, slot.claims) == (1, 0, 1, 1)
        assert created[0].stop_count == 1 and sup._ledger == {} and not slot.outcomes.obligations
        assert isinstance(sup.gate(old), WorkerRefusal) and isinstance(sup.heartbeat(old), WorkerRefusal)
        _ack(sup, admission, record)
        assert sup.admission_outcome("slot-1", admission) is None
        replacement = ts._claimed(sup)
        assert replacement.generation == 1 and slot.runtime is created[1]
        assert len(sup.shutdown()) == 1 and [runtime.stop_count for runtime in created] == [1, 1]
        # The receipt was read once; nothing it returned was serialized again.
        assert len(wire_calls) == 1 and all(item.calls == 1 for item in hostile)

    @pytest.mark.parametrize("shape", ["stateful-mapping", "aliased-mutation"])
    def test_retained_start_evidence_is_owned_across_reuse(self, shape):
        failure = KeyboardInterrupt("later start receipt serialization")

        class StartReceipt(ts.FakeRuntime):
            wire_calls = 0
            wire: Dict[str, Any] = {}

            def start(self, *, readiness_timeout: float = 10.0):
                receipt = super().start(readiness_timeout=readiness_timeout)
                original = receipt.to_dict

                def to_dict(**kwargs: Any) -> Any:
                    self.wire_calls += 1
                    if self.wire_calls > 1:
                        return original(**kwargs)
                    if shape == "stateful-mapping":
                        self.wire = _SecondPass(original(**kwargs), failure)
                    else:
                        self.wire = original(**kwargs)    # the runtime keeps and later edits what it returned
                    return self.wire

                receipt.to_dict = to_dict  # type: ignore[method-assign]
                return receipt

        sup, _, created, _ = _sup(StartReceipt)
        first, second = "b2" * 16, "c2" * 16
        lease = _returned(lambda: sup.claim("slot-1", admission_id=first))
        assert isinstance(lease, WorkerLease)
        [prepared] = [event for event in _events(sup, first) if event["event"] == "prepared"]
        observed = _canonical_copy(dict(created[0].wire))
        assert prepared["prepared"] == "new" and prepared["receipt"] == observed
        assert sup.release(lease)
        if shape == "aliased-mutation":
            created[0].wire["readiness_ms"] = float("nan")
            created[0].wire["detail"] = "rewritten after the start was observed"
        reused = _returned(lambda: sup.claim("slot-1", admission_id=second))
        assert isinstance(reused, WorkerLease) and reused.generation == lease.generation
        [again] = [event for event in _events(sup, second) if event["event"] == "prepared"]
        assert again["prepared"] == "reused" and again["started_under"] == first
        assert again["receipt"] == observed
        assert created[0].wire_calls == 1 and len(created) == 1
        if shape == "stateful-mapping":
            assert created[0].wire.calls == 1
        assert sup.release(reused)
        assert len(sup.shutdown()) == 1 and created[0].stop_count == 1

    def test_rendered_exception_text_carries_no_callbacks_into_retirement(self):
        primary = RuntimeError("first cause")
        text = _hostile_text("stop failed: display busy", KeyboardInterrupt("text callback"))

        class TextError(RuntimeError):
            def __str__(self) -> str:
                return text

        class FailingStop(_FailureRuntime):
            def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
                self.stop_count += 1
                raise TextError()

        def factory(spec):
            runtime = FailingStop(spec)
            runtime.failure = primary
            return runtime

        sup, _, created, _ = _sup(factory)
        admission = "b3" * 16
        assert _caught(lambda: sup.claim("slot-1", admission_id=admission)) is primary
        record, judged = _raw_failed(sup, admission)
        retirement = judged["retirement"]
        assert judged["error"] == {"type": _exception_type(primary), "message": "first cause"}
        assert (judged["cleanup"], retirement["kind"], retirement["stop_attempted"],
                retirement["revoke_attempted"]) == ("uncertain", "error", True, True)
        # The forced revocation still runs; the plain note is the supervisor's own
        # annotation, never written into the runtime's revocation receipt.
        assert retirement["errors"] == ["stop raised TextError: stop failed: display busy"]
        assert retirement["receipt"]["errors"] == []
        slot = sup._slot("slot-1")
        assert (created[0].stop_count, created[0].revoke_count, slot.generation,
                slot.reaps, slot.admission_failures) == (1, 1, 1, 0, 1)
        assert slot.outcomes.obligations[admission].runtime is created[0]
        _uncertain_after_ack(sup, admission, record, created[0])

    def test_numeric_spelling_returned_by_repr_keeps_the_issue_refusal(self):
        ttl = _SpelledDuration(1, 10**12)
        ttl.spelling = _hostile_text("one picosecond", KeyboardInterrupt("numeric text callback"))
        sup, clock, created, _ = _sup()
        clock.advance(1.7e9)
        admission = "b4" * 16
        raised = _caught(lambda: sup.claim("slot-1", ttl=ttl, admission_id=admission))
        assert isinstance(raised, AdmissionDeadlineRefused) and raised.reason == "deadline_not_advancing"
        assert raised.admission_id == admission and "one picosecond" in str(raised)
        record, judged = _raw_failed(sup, admission)
        assert (judged["reason"], judged["phase"], judged["prepared"]) == ("deadline_not_advancing", "issue", "new")
        assert judged["ttl"] == {"type": "_SpelledDuration", "repr": "one picosecond"}
        _assert_clean_retirement(judged)
        slot = sup._slot("slot-1")
        assert (created[0].stop_count, slot.generation, slot.reaps, slot.admission_failures) == (1, 1, 0, 1)
        _ack(sup, admission, record)
        assert sup.shutdown() == []

    def test_busy_drain_publishes_owned_receipt_evidence_under_the_original_id(self):
        primary = RuntimeError("busy first cause")
        failure = KeyboardInterrupt("drain receipt serialization")

        class BusyReceipt(_Blocking):
            failure: Optional[BaseException] = None
            mapping: Optional[_SecondPass] = None

            def liveness_refusal(self) -> Optional[str]:
                if self.failure is not None:
                    raise self.failure
                return super().liveness_refusal()

            def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
                receipt = super().stop(kill_timeout=kill_timeout)
                original = receipt.to_dict

                def wire(**kwargs: Any) -> Any:
                    data = original(**kwargs)
                    if self.mapping is None:
                        self.mapping = _SecondPass(data, failure)
                        return self.mapping
                    return data

                receipt.to_dict = wire  # type: ignore[method-assign]
                return receipt

        sup, _, created, _ = _sup(BusyReceipt)
        old = ts._claimed(sup)
        box: Dict[str, Any] = {}
        runner = _in_thread(lambda: sup.run_payload(old, ["probe"], timeout=5.0), box, "run")
        try:
            assert created[0].entered.wait(5.0) and sup.release(old)
            created[0].failure = primary
            admission = "b5" * 16
            assert _caught(lambda: sup.claim("slot-1", admission_id=admission)) is primary
            record, judged = _raw_failed(sup, admission)
            assert (judged["cleanup"], judged["operations_outstanding"], judged["retirement"]) == ("pending", 1, None)
            _ack(sup, admission, record)
        finally:
            created[0].go.set()
            runner.join(5.0)
        assert not runner.is_alive()
        completed = box["run"]
        assert not isinstance(completed, BaseException), f"the payload's drain raised {completed!r}"
        assert completed.returncode == 0
        resolved = sup.admission_outcome("slot-1", admission)
        assert resolved is not None and resolved["unacknowledged"] is True
        resolution = resolved["events"][-1]
        assert (resolution["event"], resolution["by"], resolution["cleanup"]) == ("resolution", "drain", "complete")
        mapping = created[0].mapping
        assert mapping is not None and mapping.calls == 1
        assert resolution["retirement"]["receipt"] == _canonical_copy(dict(mapping))
        slot = sup._slot("slot-1")
        assert created[0].stop_count == 1 and sup.outcome_load("slot-1")["obligations"] == {}
        assert (slot.generation, slot.reaps, slot.admission_failures) == (1, 0, 1)
        _ack(sup, admission, resolved)
        assert sup.admission_outcome("slot-1", admission) is None
        replacement = ts._claimed(sup)
        assert replacement.generation == 1 and slot.runtime is created[1]
        assert isinstance(sup.gate(old), WorkerRefusal) and isinstance(sup.heartbeat(old), WorkerRefusal)
        assert len(sup.shutdown()) == 1 and [runtime.stop_count for runtime in created] == [1, 1]
        assert mapping.calls == 1


# ── Slice A: receipt results are captured once into owned observations ─────


class _Meta(type):
    """Type metadata that raises when read through the class: ``__module__``/``__qualname__``/``__name__``."""

    def __getattribute__(cls, name: str) -> Any:
        if name in ("__module__", "__qualname__", "__name__"):
            raise KeyboardInterrupt(f"type metadata: {name}")
        return super().__getattribute__(name)


class _HostileMetaError(RuntimeError, metaclass=_Meta):
    pass


class _ControlReceipt(ReapReceipt):
    """A stop receipt whose ``clean`` is answered by ``verdict`` (a callable), counting reads."""

    def __init__(self, display: str, verdict: Callable[[int], Any], **fields: Any) -> None:
        super().__init__(display=display, xvfb_killed=True, bus_killed=True, **fields)
        self.verdict, self.reads = verdict, 0

    @property
    def clean(self) -> Any:  # type: ignore[override]
        self.reads += 1
        return self.verdict(self.reads)


def _with_stop_receipt(make: Callable[[ReapReceipt], Any]) -> Callable[[WorkerSpec], ts.FakeRuntime]:
    class Runtime(_FailureRuntime):
        returned: Any = None

        def stop(self, *, kill_timeout: float = 5.0) -> Any:
            self.returned = make(super().stop(kill_timeout=kill_timeout))
            return self.returned

    return Runtime


def _reused_failure(factory: Callable[[WorkerSpec], ts.FakeRuntime], primary: BaseException, admission: str) -> tuple:
    """A released runtime whose next claim fails after reuse, so the claim retires it once."""
    sup, _, created, _ = _sup(factory)
    assert sup.release(ts._claimed(sup))
    created[0].failure = primary
    raised = _caught(lambda: sup.claim("slot-1", admission_id=admission))
    return sup, created, raised


def _start_event(sup: Supervisor, admission: str) -> Dict[str, Any]:
    [event] = [event for event in _events(sup, admission) if event["event"] == "start_not_ready"]
    return event


class TestOwnedReceiptObservation:
    """Consumer egress: a runtime's receipt is foreign until captured.

    Each start, stop or revoke result is read once into a supervisor-owned
    observation; classification, judgment, settlement, shutdown and every
    returned view use that observation and never call into the receipt again.
    """

    @pytest.mark.parametrize("schedule", ["once", "always"])
    def test_an_unreadable_clean_verdict_is_uncertain_published_then_propagated(self, schedule):
        primary = TypeError("original liveness failure")

        def verdict(reads: int) -> bool:
            if schedule == "always" or reads == 1:
                raise KeyboardInterrupt(f"clean read {reads}")
            return True

        factory = _with_stop_receipt(lambda receipt: _ControlReceipt(receipt.display, verdict))
        admission = "c1" * 16
        sup, created, raised = _reused_failure(factory, primary, admission)
        # The captured interruption is delivered only after the original admission
        # was judged, with the original failure as its context and correlation.
        assert isinstance(raised, KeyboardInterrupt) and raised.__context__ is primary
        assert getattr(raised, "admission_id", None) == admission
        record, judged = _raw_failed(sup, admission)
        assert (judged["reason"], judged["cleanup"], judged["delivery"]) == ("raised", "uncertain", "raised")
        assert judged["error"]["type"] == _exception_type(primary)
        retirement = judged["retirement"]
        assert (retirement["kind"], retirement["cleanup"], retirement["termination_observed"]) == (
            "unreadable", "uncertain", None,
        )
        assert retirement["receipt_fields"]["clean"]["status"] == "unavailable"
        assert retirement["interruption"]["type"] == "builtins.KeyboardInterrupt"
        reads = created[0].returned.reads
        assert sup._slot("slot-1").outcomes.obligations[admission].state == "uncertain"
        # Settlement, refusal and shutdown never read the receipt again or stop twice.
        _uncertain_after_ack(sup, admission, record, created[0])
        assert created[0].returned.reads == reads

    @pytest.mark.parametrize("shape", ["non-bool", "contradicts-fields", "not-a-receipt"])
    def test_an_invalid_or_inconsistent_stop_result_is_never_clean(self, shape):
        def make(receipt: ReapReceipt) -> Any:
            if shape == "non-bool":
                return _ControlReceipt(receipt.display, lambda reads: 1)
            if shape == "contradicts-fields":
                return _ControlReceipt(receipt.display, lambda reads: True, surviving_pids=[4242])
            return None

        primary = RuntimeError("first cause")
        admission = "c2" * 16
        sup, created, raised = _reused_failure(_with_stop_receipt(make), primary, admission)
        assert raised is primary
        record, judged = _raw_failed(sup, admission)
        retirement = judged["retirement"]
        assert (judged["cleanup"], retirement["kind"]) == ("uncertain", "unreadable")
        assert retirement["unreadable"]
        # No survivor is fabricated for an unreadable result either.
        assert "surviving pids" not in "".join(retirement["errors"])
        _uncertain_after_ack(sup, admission, record, created[0])

    def test_the_diagnostic_serialization_never_decides_cleanup(self):
        class Boasting(ReapReceipt):
            def to_dict(self, **kwargs: Any) -> Dict[str, Any]:
                return {**ReapReceipt.to_dict(self, **kwargs), "clean": True, "surviving_pids": []}

        def make(receipt: ReapReceipt) -> Any:
            return Boasting(display=receipt.display, xvfb_killed=True, surviving_pids=[4242], leftover_socket=True)

        primary = RuntimeError("first cause")
        admission = "c3" * 16
        sup, created, raised = _reused_failure(_with_stop_receipt(make), primary, admission)
        assert raised is primary
        record, judged = _raw_failed(sup, admission)
        retirement = judged["retirement"]
        assert (judged["cleanup"], retirement["kind"]) == ("uncertain", "unclean")
        assert sorted(retirement["discrepancy"]) == ["clean", "surviving_pids"]
        _uncertain_after_ack(sup, admission, record, created[0])

    @pytest.mark.parametrize("shape", ["pid-repr", "errors-iteration", "detail-concatenation"])
    def test_a_not_ready_start_keeps_its_cause_whatever_its_fields_run(self, shape):
        class Pid(int):
            def __repr__(self) -> str:
                raise KeyboardInterrupt("pid repr")

            __str__ = __repr__

            def __format__(self, spec: str) -> str:
                raise KeyboardInterrupt("pid format")

        class Errors(list):
            def __iter__(self):  # type: ignore[override]
                raise KeyboardInterrupt("errors iteration")

        class Detail(str):
            def __add__(self, other: Any) -> Any:
                raise KeyboardInterrupt("detail concatenation")

        class Runtime(ts.FakeRuntime):
            def start(self, *, readiness_timeout: float = 10.0) -> Any:
                receipt = super().start(readiness_timeout=readiness_timeout)
                receipt.ready = shape == "detail-concatenation"
                receipt.isolation_proven = False
                if shape == "detail-concatenation":
                    receipt.detail = Detail("ready without proof")
                return receipt

            def stop(self, *, kill_timeout: float = 5.0) -> Any:
                receipt = super().stop(kill_timeout=kill_timeout)
                if shape == "pid-repr":
                    receipt.surviving_pids = [Pid(4242)]
                elif shape == "errors-iteration":
                    receipt.errors = Errors(["teardown error"])
                return receipt

        sup, _, created, _ = _sup(Runtime)
        admission = "c4" * 16
        refusal = sup.claim("slot-1", admission_id=admission)
        assert isinstance(refusal, WorkerRefusal), refusal
        record, judged = _raw_failed(sup, admission)
        assert (judged["reason"], judged["delivery"]) == ("start_failed", "returned")
        assert judged["detail"] == refusal.detail
        started = _start_event(sup, admission)
        assert started["annotations"] and started["receipt"]["detail"] != refusal.detail   # notes never written into it
        if shape == "detail-concatenation":
            assert refusal.detail == "ready without proof; runtime reported ready without enforceable isolation proof"
            assert judged["cleanup"] == "complete" and started["retirement"]["kind"] == "clean"
        else:
            expected = (
                "failed-start reap left surviving pids [4242] and left no display socket"
                if shape == "pid-repr" else "reap errors: teardown error"
            )
            assert refusal.detail == f"ok; {expected}"
            assert judged["cleanup"] == "uncertain" and started["retirement"]["kind"] == "unclean"
            _uncertain_after_ack(sup, admission, record, created[0])

    def test_an_unreadable_readiness_control_is_never_ready(self):
        class Unreadable(EnvelopeReceipt):
            @property
            def isolation_proven(self) -> bool:  # type: ignore[override]
                raise KeyboardInterrupt("isolation_proven read")

        class Runtime(ts.FakeRuntime):
            def start(self, *, readiness_timeout: float = 10.0) -> Any:
                receipt = super().start(readiness_timeout=readiness_timeout)
                receipt.__class__ = Unreadable          # the returned object's getter now raises
                return receipt

        sup, _, created, _ = _sup(Runtime)
        admission = "c5" * 16
        raised = _caught(lambda: sup.claim("slot-1", admission_id=admission))
        assert isinstance(raised, KeyboardInterrupt) and getattr(raised, "admission_id", None) == admission
        record, judged = _raw_failed(sup, admission)
        assert (judged["reason"], judged["delivery"]) == ("start_unreadable", "raised")
        assert "readiness not established: isolation_proven unavailable" in judged["detail"]
        started = _start_event(sup, admission)
        assert started["control"]["readiness"] == "not_established"
        assert judged["cleanup"] == "complete" and started["retirement"]["kind"] == "clean"
        assert created[0].stop_count == 1 and sup._slot("slot-1").lease is None

    def test_unavailable_start_diagnostics_do_not_refuse_a_ready_start(self):
        class Unserializable(EnvelopeReceipt):
            def to_dict(self, **kwargs: Any) -> Dict[str, Any]:
                raise KeyboardInterrupt("diagnostic serialization")

        class Runtime(ts.FakeRuntime):
            def start(self, *, readiness_timeout: float = 10.0) -> Any:
                receipt = super().start(readiness_timeout=readiness_timeout)
                return Unserializable(**{name: getattr(receipt, name) for name in (
                    "runtime", "display", "ready", "detail", "isolation_backend", "isolation_proven",
                )})

        sup, _, _, _ = _sup(Runtime)
        lease = sup.claim("slot-1", admission_id="c6" * 16)
        assert isinstance(lease, WorkerLease)
        [prepared] = [event for event in _events(sup, "c6" * 16) if event["event"] == "prepared"]
        assert prepared["control"]["readiness"] == "established"
        assert prepared["receipt"]["unserializable"]["type"] == "builtins.KeyboardInterrupt"

    def test_hostile_primary_type_metadata_cannot_replace_the_published_failure(self):
        primary = _HostileMetaError("primary with hostile metadata")
        sup, created, raised = _reused_failure(_FailureRuntime, primary, "c7" * 16)
        assert raised is primary
        _, judged = _raw_failed(sup, "c7" * 16)
        assert judged["error"]["type"].endswith("._HostileMetaError")
        _assert_clean_retirement(judged)

    def test_hostile_stop_error_type_metadata_cannot_skip_the_forced_revoke(self):
        stop_error = _HostileMetaError("stop with hostile metadata")
        factory = _with_stop_receipt(lambda receipt: receipt)

        class Raising(factory):  # type: ignore[valid-type, misc]
            def stop(self, *, kill_timeout: float = 5.0) -> Any:
                self.stop_count += 1
                raise stop_error

        admission = "c8" * 16
        first_cause = RuntimeError("first cause")
        sup, created, raised = _reused_failure(Raising, first_cause, admission)
        assert raised is first_cause
        record, judged = _raw_failed(sup, admission)
        retirement = judged["retirement"]
        assert (retirement["kind"], retirement["revoke_attempted"]) == ("error", True)
        assert created[0].revoke_count == 1
        assert retirement["errors"] == ["stop raised _HostileMetaError: stop with hostile metadata"]
        _uncertain_after_ack(sup, admission, record, created[0])


    def test_a_same_thread_acknowledgment_during_capture_is_kept(self):
        acked: List[int] = []

        def verdict(reads: int) -> bool:
            if not acked:                     # the producer's getter acknowledges, on the claim's thread
                record = sup.admission_outcome("slot-1", initial)
                assert record is not None
                acked.append(sup.acknowledge("slot-1", initial, record["events"][-1]["seq"]))
            return True

        sup, clock, _, _ = _sup(_with_stop_receipt(lambda receipt: _ControlReceipt(receipt.display, verdict)))
        initial = "c9" * 16
        assert isinstance(sup.claim("slot-1", ttl=10.0, admission_id=initial), WorkerLease)
        clock.advance(11.0)
        assert isinstance(sup.claim("slot-1", admission_id="ca" * 16), WorkerLease)   # a clean expiry reap
        [watermark] = acked
        retained = sup.admission_outcome("slot-1", initial)
        assert retained is not None and retained["acknowledged_through"] == watermark
        assert retained["events"][-1]["event"] == "lease_reaped" and retained["unacknowledged"] is True


class TestDetachedConsumerEvidence:
    """Quota, reset and shutdown return supervisor-owned observations, never the runtime's receipt."""

    def test_shutdown_views_do_not_move_with_the_producer_or_each_other(self):
        renders: List[int] = []

        def counted(receipt: ReapReceipt) -> ReapReceipt:
            serialize = receipt.to_dict

            def to_dict(**kwargs: Any) -> Dict[str, Any]:
                renders.append(1)
                return serialize(**kwargs)

            receipt.to_dict = to_dict  # type: ignore[method-assign]
            return receipt

        sup, _, created, _ = _sup(_with_stop_receipt(counted))
        ts._claimed(sup)
        [view] = sup.shutdown()
        produced = created[0].returned
        assert view.kind == "reap" and view.cleanup == "complete" and len(renders) == 1
        produced.errors.append("edited after it was returned")          # the producer edits its own object
        first = view.receipt()
        first["clean"] = False                                           # a consumer edits its copy
        assert view.receipt()["clean"] is True and view.receipt()["errors"] == []
        assert view.typed_receipt().clean is True
        assert len(renders) == 1                                         # no producer callback ran again

    def test_an_unavailable_reap_is_reported_without_a_synthetic_receipt(self):
        factory = _with_stop_receipt(
            lambda receipt: _ControlReceipt(receipt.display, lambda reads: (_ for _ in ()).throw(ValueError("no verdict"))),
        )
        sup, _, created, _ = _sup(factory)
        ts._claimed(sup)
        [view] = sup.shutdown()
        assert view.cleanup == "uncertain" and view.receipt() is None and view.typed_receipt() is None
        assert view.control()["kind"] == "unreadable"
        assert view.outcome_id in sup._slot("slot-1").outcomes.obligations
        assert sup._slot("slot-1").ownership is not None and _competitor_refused(created[0].spec)

    def test_a_reset_returns_the_captured_start_detached(self):
        sup, _, created, _ = _sup()
        assert sup.release(ts._claimed(sup))
        view = sup.reset("slot-1")
        assert view.kind == "envelope" and view.ready is True
        receipt = view.receipt()
        assert receipt["receipt_type"] == "EnvelopeReceipt" and receipt["ready"] is True
        receipt["ready"] = False
        assert view.receipt()["ready"] is True
        assert view.runtime_key is not None and view.runtime_key.startswith("slot-1/")
        assert view.outcome_id is not None and sup.admission_outcome("slot-1", view.outcome_id) is not None


# ── Slice B: authority identities are owned; installed leases are private ──

class _RaisingText(str):
    """A supplied ID whose every method interrupts: only its characters may be used."""

    def _refuse(self, *args: Any) -> Any:
        raise RuntimeError("a method of the supplied ID ran")

    __hash__ = __eq__ = __ne__ = __len__ = __repr__ = __str__ = __format__ = __add__ = _refuse  # type: ignore[assignment]


class _ChangingHash(str):
    """The spelling of a retained ID whose hash changes on every call and which equals only itself."""

    def __hash__(self) -> int:
        return random.getrandbits(60)

    def __eq__(self, other: object) -> bool:
        return self is other

    def __ne__(self, other: object) -> bool:
        return self is not other


class _LyingSequence(int):
    """An ACK sequence that is never greater than, nor at most, anything."""

    def __gt__(self, other: object) -> bool:
        return False

    def __le__(self, other: object) -> bool:
        return False


class _UnhashableItems(dict):
    def items(self):  # type: ignore[override]
        raise RuntimeError("lease field mapping items()")


def _edit(lease: WorkerLease, value: str) -> None:
    if value == "nan":
        lease.lease_id = float("nan")  # type: ignore[assignment]
    else:
        lease.lease_id = _UnhashableItems(x=1)  # type: ignore[assignment]


class TestPrivateLeaseAuthority:
    """A returned lease is a detached value; the private record bounds every use."""

    @pytest.mark.parametrize("via", ["claim", "heartbeat"])
    @pytest.mark.parametrize("value", ["nan", "mapping"])
    def test_an_edited_returned_lease_cannot_wedge_expiry_reap_or_shutdown(self, via, value):
        sup, clock, created, _ = _sup()
        lease = ts._claimed(sup, ttl=10.0, admission_id="d1" * 16)
        issued = lease.lease_id
        if via == "heartbeat":
            clock.advance(1.0)
            lease = sup.heartbeat(lease, ttl=10.0)
            assert isinstance(lease, WorkerLease)
        _edit(lease, value)
        clock.advance(60.0)
        assert isinstance(sup.claim("slot-1", admission_id="d2" * 16), WorkerLease)   # the expiry reap
        [reaped] = [e for e in _events(sup, "d1" * 16) if e["event"] == "lease_reaped"]
        assert reaped["lease_id"] == issued and reaped["reason"] == "expiry"
        assert created[0].stop_count == 1
        sup.shutdown()
        assert sup._slot("slot-1").ownership is None and created[1].stop_count == 1

    def test_an_edited_returned_lease_cannot_wedge_shutdown(self):
        sup, _, created, _ = _sup()
        lease = ts._claimed(sup, admission_id="d3" * 16)
        issued = lease.lease_id
        _edit(lease, "nan")
        sup.shutdown()
        [reaped] = [e for e in _events(sup, "d3" * 16) if e["event"] == "lease_reaped"]
        assert reaped["lease_id"] == issued
        assert created[0].stop_count == 1 and sup._slot("slot-1").ownership is None

    @pytest.mark.parametrize("mode", ["edited", "copied"])
    @pytest.mark.parametrize("path", ["gate", "run_payload", "run_payload_bounded", "heartbeat"])
    def test_a_presented_expiry_never_extends_the_installed_deadline(self, mode, path, tmp_path):
        sup, clock, created, _ = _sup()
        lease = ts._claimed(sup, ttl=10.0)
        clock.advance(11.0)                                   # the installed lease has expired
        if mode == "edited":
            lease.expires_at = clock.now + 1e6
            presented = lease
        else:
            presented = dataclasses.replace(lease, expires_at=clock.now + 1e6)
        if path == "gate":
            result = sup.gate(presented)
        elif path == "run_payload":
            result = sup.run_payload(presented, ["true"], timeout=5.0)
        elif path == "run_payload_bounded":
            result = sup.run_payload_bounded(presented, ["true"], timeout=5.0, log_path=tmp_path / "x.log")
        else:
            result = sup.heartbeat(presented, ttl=60.0)
        assert isinstance(result, WorkerRefusal) and result.reason == WorkerRefusalReason.LEASE_EXPIRED.value
        assert created[0].runs == [] and not (tmp_path / "x.log").exists()
        assert isinstance(sup.claim("slot-1"), WorkerLease)   # the expiry reaps at the next claim
        assert created[0].stop_count == 1

    def test_an_old_snapshot_keeps_its_earlier_expiry_after_a_renewal(self):
        sup, clock, created, _ = _sup()
        old = ts._claimed(sup, ttl=10.0)
        clock.advance(5.0)
        new = sup.heartbeat(old, ttl=60.0)
        assert isinstance(new, WorkerLease) and new is not old
        clock.advance(6.0)                                    # past the old snapshot, inside the renewal
        refused = sup.run_payload(old, ["true"], timeout=5.0)
        assert isinstance(refused, WorkerRefusal) and refused.reason == WorkerRefusalReason.LEASE_EXPIRED.value
        assert created[0].runs == []
        assert isinstance(sup.run_payload(new, ["true"], timeout=5.0), ts.subprocess.CompletedProcess)

    @pytest.mark.parametrize("sample", [float("nan"), float("inf"), "later"])
    def test_a_clock_sample_that_is_not_a_finite_number_never_authorizes(self, sample):
        sup, clock, created, _ = _sup()
        lease = ts._claimed(sup, ttl=10.0)
        sup._clock = lambda: sample
        for refused in (sup.gate(lease), sup.run_payload(lease, ["true"], timeout=5.0)):
            assert isinstance(refused, WorkerRefusal) and refused.reason == WorkerRefusalReason.LEASE_EXPIRED.value
        assert created[0].runs == []

    def test_a_lease_edited_while_its_payload_runs_is_counted_out_on_its_own_slot(self):
        holder: Dict[str, WorkerLease] = {}

        class Editing(ts.FakeRuntime):
            def run(self, argv, *, timeout, extra_env=None):  # type: ignore[override]
                holder["lease"].slot_id = _UnhashableItems(s=1)  # type: ignore[assignment]
                holder["lease"].lease_id = float("nan")  # type: ignore[assignment]
                return super().run(argv, timeout=timeout, extra_env=extra_env)

        sup, _, created, _ = _sup(Editing)
        holder["lease"] = lease = ts._claimed(sup)
        assert isinstance(sup.run_payload(lease, ["true"], timeout=5.0), ts.subprocess.CompletedProcess)
        slot = sup._slot("slot-1")
        assert slot.operations == 0 and not sup._ops_on(slot, created[0])
        sup.shutdown()
        assert slot.ownership is None                         # nothing left counted against the authority

    @pytest.mark.parametrize("field, value", [
        ("lease_id", float("nan")), ("lease_id", "ab" * 16 + "\n"), ("slot_id", _UnhashableItems(s=1)),
        ("slot_id", ""), ("generation", True), ("generation", -1), ("expires_at", float("nan")),
        ("expires_at", float("inf")), ("expires_at", "later"),
    ])
    def test_a_presentation_outside_the_lease_domain_refuses_before_any_effect(self, field, value, tmp_path):
        sup, _, created, _ = _sup()
        lease = ts._claimed(sup, admission_id="d4" * 16)
        presented = dataclasses.replace(lease)
        setattr(presented, field, value)
        before = (sup._slot("slot-1").core, created[0].runs)
        for call in (
            lambda: sup.gate(presented), lambda: sup.heartbeat(presented, ttl=30.0),
            lambda: sup.run_payload(presented, ["true"], timeout=5.0),
            lambda: sup.run_payload_bounded(presented, ["true"], timeout=5.0, log_path=tmp_path / "x.log"),
        ):
            with pytest.raises(ValueError):
                call()
        assert sup.release(presented) is False
        assert (sup._slot("slot-1").core, created[0].runs) == before and not (tmp_path / "x.log").exists()
        assert sup.gate(lease) is None and sup.release(lease)


class TestOwnedIdentities:
    """Supplied IDs, slot names and ACK sequences are exact owned values before any use."""

    def test_a_supplied_id_subclass_is_used_only_as_its_exact_text(self):
        sup, _, _, _ = _sup()
        admission = "e1" * 16
        lease = sup.claim(_RaisingText("slot-1"), admission_id=_RaisingText(admission))
        assert isinstance(lease, WorkerLease)
        book = sup._slot("slot-1").outcomes
        assert [type(key) for key in book.records] == [str]
        assert _judgment(sup, admission)["lease_id"] == lease.lease_id
        assert sup.outcome_load(_RaisingText("slot-1"))["lease_pinned"] == [admission]
        seq = _events(sup, admission)[-1]["seq"]
        assert sup.acknowledge(_RaisingText("slot-1"), _RaisingText(admission), seq) == seq
        assert sup.admission_outcome(_RaisingText("slot-1"), _RaisingText(admission)) is not None

    def test_a_retained_id_whose_hash_changes_is_still_a_duplicate(self):
        sup, clock, created, _ = _sup()
        clock.advance(1.7e9)
        admission = "e2" * 16
        with pytest.raises(AdmissionDeadlineRefused):        # retained, unacknowledged; the slot is free
            sup.claim("slot-1", ttl=1e-300, admission_id=admission)
        with pytest.raises(ValueError):
            sup.claim("slot-1", admission_id=_ChangingHash(admission))
        assert list(sup._slot("slot-1").outcomes.records) == [admission] and len(created) == 1

    def test_a_trailing_newline_is_outside_the_id_domain(self):
        sup, _, created, _ = _sup()
        with pytest.raises(ValueError):
            sup.claim("slot-1", admission_id="e3" * 16 + "\n")
        with pytest.raises(ValueError):
            WorkerLease(lease_id="e3" * 16 + "\n", slot_id="slot-1", generation=0, issued_at=0.0,
                        renewed_at=0.0, expires_at=1.0)
        assert created == []

    def test_an_ack_sequence_cannot_acknowledge_events_that_do_not_exist_yet(self):
        sup, _, _, _ = _sup()
        admission = "e4" * 16
        ts._claimed(sup, admission_id=admission)
        last = _events(sup, admission)[-1]["seq"]
        with pytest.raises(ValueError):
            sup.acknowledge("slot-1", admission, _LyingSequence(last + 50))
        retained = sup.admission_outcome("slot-1", admission)
        assert retained is not None and (retained["acknowledged_through"], retained["unacknowledged"]) == (0, True)
        assert sup.acknowledge("slot-1", admission, _LyingSequence(last)) == last
        assert type(sup._slot("slot-1").outcomes.records[admission].acknowledged_through) is int


class TestDeliveryAnnotationIntegrity:
    """R-ANNOT: delivery hints cannot replace an already published failure or interruption."""

    @pytest.mark.parametrize("failure_type", [RuntimeError, KeyboardInterrupt, SystemExit, GeneratorExit])
    @pytest.mark.parametrize("hook", ["note", "get", "context-read", "context-write", "all"])
    def test_a_hostile_annotation_keeps_the_selected_interruption_and_original_outcome(self, hook, failure_type):
        class Interrupted(KeyboardInterrupt):
            def add_note(self, note):
                if hook in ("note", "all"):
                    raise failure_type("secondary annotation")
                super().add_note(note)

            def __getattribute__(self, name):
                if ((hook in ("get", "all") and name in ("admission_id", "admission_slot_id"))
                        or (hook in ("context-read", "all") and name == "__context__")):
                    raise failure_type("secondary attribute read")
                return super().__getattribute__(name)

            def __setattr__(self, name, value):
                if ((hook == "all" and name in ("admission_id", "admission_slot_id"))
                        or (hook in ("context-write", "all") and name == "__context__")):
                    raise failure_type("secondary attribute write")
                super().__setattr__(name, value)

        interruption = Interrupted("selected cleanup interruption")
        primary = RuntimeError("retained first cause")

        def verdict(reads):
            raise interruption

        admission = "f1" * 16
        factory = _with_stop_receipt(lambda receipt: _ControlReceipt(receipt.display, verdict))
        sup, created, raised = _reused_failure(factory, primary, admission)
        assert raised is interruption
        record, judged = _raw_failed(sup, admission)
        assert admission in sup.outcome_load("slot-1")["retained"]
        assert sup.admission_outcome("slot-1", admission) == record
        assert (judged["reason"], judged["cleanup"], judged["error"]["message"]) == (
            "raised", "uncertain", "retained first cause",
        )
        assert judged["retirement"]["receipt_fields"]["clean"]["status"] == "unavailable"
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.admission_failures, slot.operations) == (1, 0, 1, 0)
        if hook == "all":
            assert "admission_id" not in object.__getattribute__(raised, "__dict__")
            assert "__notes__" not in object.__getattribute__(raised, "__dict__")
        _uncertain_after_ack(sup, admission, record, created[0])
        assert sup.shutdown() == [] and created[0].stop_count == 1

    @pytest.mark.parametrize("supplied", [True, False])
    def test_an_unannotatable_primary_is_recoverable_without_mutating_it(self, supplied):
        class Unannotatable(RuntimeError):
            def __setattr__(self, name, value):
                raise KeyboardInterrupt("attributes refused")

            def add_note(self, note):
                raise GeneratorExit("notes refused")

        primary = Unannotatable("selected start failure")

        class Runtime(ts.FakeRuntime):
            def start(self, **kwargs):
                raise primary

        sup, _, created, _ = _sup(Runtime)
        requested = "f2" * 16 if supplied else None
        assert _caught(lambda: sup.claim("slot-1", admission_id=requested)) is primary
        [admission] = sup.outcome_load("slot-1")["unacknowledged"]
        if supplied:
            assert admission == requested
        record = sup.admission_outcome("slot-1", admission)
        assert record is not None
        [judged] = [event for event in record["events"] if event["event"] == "judgment"]
        assert (judged["reason"], judged["cleanup"], judged["error"]["message"]) == (
            "start_raised", "complete", "selected start failure",
        )
        assert object.__getattribute__(primary, "__dict__") == {}
        assert (created[0].stop_count, sup._slot("slot-1").admission_failures) == (1, 1)
        _ack(sup, admission, record)
        assert sup.admission_outcome("slot-1", admission) is None
        assert sup.shutdown() == [] and created[0].stop_count == 1
        assert sup._slot("slot-1").ownership is None
