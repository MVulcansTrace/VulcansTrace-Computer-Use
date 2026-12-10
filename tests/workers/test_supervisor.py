"""L6 — Supervisor and lease unit tests.

The whole claim/heartbeat/release/reap/reset state machine, plus the
fail-closed gate, exercised with a fake runtime factory and an injected
clock — no display required.  Live evidence is the proof driver.
"""

from __future__ import annotations

import _thread
import errno
import fcntl
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple, cast

import pytest

from src.workers.contracts import (
    REQUIRED_XDG_ROOTS,
    BoundedPayloadPartial,
    WorkerLease,
    WorkerRefusal,
    WorkerRefusalReason,
    WorkerSpec,
)
from src.workers.receipt_io import load_worker_receipt_json
from src.workers.runtime import (
    ConfinementRefused,
    EnvelopeNotLive,
    EnvelopeReceipt,
    ReapReceipt,
    RUNTIME_IDENTITY,
    WorkerRuntime,
)
from src.workers.descriptor_custody import CustodyRoot
from src.workers.slot_identity import (
    META_DIRNAME,
    SlotIdentityRefused,
    SlotOwnership,
)
import src.workers.supervisor as supervisor_module
import src.workers.contracts as contracts
from src.workers.supervisor import (
    BoundedPayloadResult,
    DEFAULT_LEASE_TTL_S,
    DEFAULT_WALL_LIMIT_S,
    EvidenceRouteRefused,
    QuotaReceipt,
    Supervisor,
    UNSHARED_WRITER_REFUSED,
    WorkerObservation,
)


def _route_refusal(result: Any, kind: str, phase: str) -> WorkerRefusal:
    """A bounded-log route refusal before any effect, read from its structure, never its text."""
    assert isinstance(result, WorkerRefusal), result
    assert result.reason == WorkerRefusalReason.EVIDENCE_ROUTE_REFUSED.value, result
    assert result.effects is not None, result
    assert (result.effects["kind"], result.effects["phase"]) == (kind, phase), result.effects
    return result


def _partial(result: Any, kind: str, phase: str, *, ran: bool) -> BoundedPayloadPartial:
    """A bounded-log stop after an effect: a partial outcome naming its effects, never a refusal."""
    assert isinstance(result, BoundedPayloadPartial), result
    effects = result.effects
    assert (effects["kind"], effects["phase"], effects["payload_started"]) == (kind, phase, ran), effects
    return result


def _identity(path: Path) -> List[int]:
    st = os.stat(path, follow_symlinks=False)
    return [st.st_dev, st.st_ino]


class _FakeCommand(list):
    """A stand-in payload command: the argv plus the descriptors it carries.

    Mirrors the real command object's surface — a list that also states its
    ``pass_fds`` and is closed once it is spent.  A fake envelope owns no
    pinned descriptor, so the set is empty, but closing is real state: a
    closed command no longer yields descriptors, exactly as the real one
    refuses once it is spent.
    """

    def __init__(self, argv: List[str]) -> None:
        super().__init__(argv)
        self.closed = False

    @property
    def pass_fds(self) -> tuple:
        if self.closed:
            raise RuntimeError("a closed payload command carries no descriptors")
        return ()

    def close(self) -> None:
        self.closed = True


class FakeRuntime:
    """Stand-in for WorkerRuntime inside the supervisor.

    Mirrors the real runtime's stop contract: the first ``stop`` succeeds,
    a second raises ``RuntimeError("envelope already stopped")`` — so a
    supervisor that stops an envelope twice fails loudly.  ``fail_start``
    returns a not-ready receipt (the display-never-ready defect),
    ``raise_start`` raises from ``start`` after "launching" (the orphan
    leak), and ``unclean_reap`` makes ``stop`` report a surviving Xvfb and
    a leftover socket.
    """

    def __init__(
        self, spec: WorkerSpec, *,
        fail_start: bool = False,
        raise_start: bool = False,
        unclean_reap: bool = False,
        raise_stop: bool = False,
        raise_not_live: bool = False,
        liveness: Optional[str] = None,
    ):
        self.spec = spec
        self.fail_start = fail_start
        self.raise_start = raise_start
        self.unclean_reap = unclean_reap
        self.raise_stop = raise_stop
        self.raise_not_live = raise_not_live
        self.liveness = liveness
        self.started = False
        self.stopped = False
        self.stop_count = 0
        self.revoke_count = 0
        self.runs: List[List[str]] = []
        # What ``confinement_refusal`` answers, and the refusal every payload
        # path raises: a real envelope whose slot moved after its proof.
        self.confinement: Optional[str] = None
        self.refuse_payloads: Optional[str] = None

    def start(self, *, readiness_timeout: float = 10.0) -> EnvelopeReceipt:
        self.started = True
        if self.raise_start:
            raise RuntimeError("xvfb launch exploded")
        return EnvelopeReceipt(
            runtime=RUNTIME_IDENTITY,
            display=self.spec.display,
            readiness_ms=1.0,
            ready=not self.fail_start,
            detail="ok" if not self.fail_start else "xvfb exited early",
            bus_address=f"unix:path={Path(self.spec.artifact_root).parent / 'fake-bus'}",
            isolation_backend="bwrap",
            isolation_proven=not self.fail_start,
        )

    def run(self, argv, *, timeout, extra_env=None) -> subprocess.CompletedProcess:
        if self.raise_not_live:
            msg = self.raise_not_live if isinstance(self.raise_not_live, str) else "the envelope's Xvfb exited with code -9"
            raise EnvelopeNotLive(f"envelope is not live; payload refused ({msg})")
        if self.refuse_payloads is not None:
            raise ConfinementRefused(self.refuse_payloads)
        self.runs.append(list(argv))
        return subprocess.CompletedProcess(list(argv), 0, stdout="ok", stderr="")

    def payload_env(self, extra=None) -> Dict[str, str]:
        return dict(extra or {})

    def payload_command(self, argv, launch_class="M5") -> List[str]:
        if self.refuse_payloads is not None:
            raise ConfinementRefused(self.refuse_payloads)
        return _FakeCommand(argv)

    def confinement_refusal(self) -> Optional[str]:
        return self.confinement
    def liveness_refusal(self) -> Optional[str]:
        return self.liveness


    def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
        if self.raise_stop:
            if isinstance(self.raise_stop, Exception):
                raise self.raise_stop
            raise RuntimeError("stop seam")
        self.stop_count += 1
        if self.stop_count > 1:
            raise RuntimeError("envelope already stopped")
        self.stopped = True
        receipt = ReapReceipt(display=self.spec.display, xvfb_killed=True, bus_killed=True)
        if getattr(receipt, "errors", None) is None:
            receipt.errors = []
        if self.unclean_reap:
            receipt.surviving_pids = [4242]
            receipt.leftover_socket = True
        return receipt

    def revoke(self, *, timeout: float = 5.0) -> ReapReceipt:
        self.revoke_count += 1
        receipt = ReapReceipt(display=self.spec.display, xvfb_killed=True, bus_killed=True)
        if getattr(receipt, "errors", None) is None:
            receipt.errors = []
        if self.unclean_reap:
            receipt.surviving_pids = [4242]
            receipt.leftover_socket = True
        return receipt


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


#: The pool this test's slots are direct children of, set by ``owned_pool``.
#: A shared literal pool in host ``/tmp`` would let two tests — or two runs —
#: resolve, claim and wipe the same slot directory; the ownership correction
#: refuses exactly that substitution, so every spec here lives in a pool the
#: test owns and takes away with it.
_POOL: Optional[Path] = None


@pytest.fixture(autouse=True)
def owned_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Give this test a pool of its own, created inside ``tmp_path``.

    Nothing this module declares resolves outside the returned directory, so
    no claim, reap or reset can touch a path the test does not own — and no
    teardown has to remove anything outside the temporary root pytest keeps.
    """
    pool = tmp_path / "pool"
    pool.mkdir()
    monkeypatch.setattr(sys.modules[__name__], "_POOL", pool)
    return pool


def _pool() -> Path:
    """This test's owned pool (bound by :func:`owned_pool`)."""
    if _POOL is None:
        raise RuntimeError("a slot spec was built outside the owned_pool fixture")
    return _POOL


#: Every supervisor this test built, shut down by handle at teardown when the
#: test leaves it live: only the recorded objects are touched, never a pattern
#: of paths or processes.
_OWNED_SUPERVISORS: List["Supervisor"] = []


@pytest.fixture(autouse=True)
def owned_supervisors() -> Iterator[None]:
    """Shut down, by handle, the supervisors this test created, then release what they deliberately retain."""
    try:
        yield
    finally:
        owned, _OWNED_SUPERVISORS[:] = list(_OWNED_SUPERVISORS), []
        for sup in owned:
            try:
                sup.shutdown()
            except Exception:  # noqa: BLE001 - teardown never masks the test's own result
                pass
            _release_retained(sup)


def _release_retained(sup: "Supervisor") -> None:
    """Test hygiene: close what a shut-down supervisor keeps for the life of the process.

    A slot that owes a runtime's cleanup, or whose authority is unknown, keeps
    its authority - descriptors and locks - for the life of the process:
    fail-closed, by design, and no product path releases it (there is no
    quarantine exit).  Over ``tests/workers`` that was one authority per such
    test, about 1,350 descriptors in one pytest process, until a late
    ``select()`` failed past fd 1,024.  The test owns those objects, so after
    its supervisor is shut down they are released through their own custody,
    each once: test cleanup, never a product recovery path.
    """
    for slot in sup._slots.values():
        ownership = slot.ownership
        if ownership is not None:
            try:
                ownership.close()
            except BaseException:  # noqa: BLE001 - an uncertain release stays the test's own business
                pass
        try:
            slot.custody.drain()
        except BaseException:  # noqa: BLE001
            pass


def _declared_spec(
    slot: str,
    display: str,
    slot_root: Path,
    *,
    artifact_root: Optional[Path] = None,
) -> WorkerSpec:
    """A spec declaring ``slot_root`` as its slot; nothing is created."""
    return WorkerSpec(
        slot_id=slot,
        runtime=RUNTIME_IDENTITY,
        display=display,
        bus_address=f"unix:path={slot_root}/bus-socket",
        xdg_roots={key: str(slot_root / key) for key in REQUIRED_XDG_ROOTS},
        app_identity="app",
        fixture_set="",
        clipboard="x11-display",
        artifact_root=str(artifact_root if artifact_root is not None else slot_root / "artifacts"),
        policy_context="policy-default",
    )


def _make_slot(spec: WorkerSpec) -> WorkerSpec:
    """Create the slot a spec declares, inside this test's owned pool."""
    for path in spec.xdg_roots.values():
        Path(path).mkdir(parents=True, exist_ok=True)
    Path(spec.artifact_root).mkdir(parents=True, exist_ok=True)
    return spec


def _spec(slot: str = "slot-1", display: str = ":187") -> WorkerSpec:
    """The default slot of this test, created in its owned pool."""
    return _make_slot(_declared_spec(slot, display, _pool() / slot))


def _supervisor(
    specs: Optional[List[WorkerSpec]] = None, *,
    fail_start: bool = False, unclean_reap: bool = False,
    pool: Optional[Path] = None,
    raise_stop: bool = False,
    evidence_root: Optional[Path] = None,
) -> tuple:
    """A supervisor over fake envelopes; bounded logs go beneath ``evidence_root``.

    The evidence root defaults to the test's temporary directory, which also
    holds the pool: routes into the pool still refuse, routes beside it publish.
    """
    specs = specs or [_spec()]
    pool = _pool() if pool is None else pool
    clock = FakeClock()
    fakes: List[FakeRuntime] = []
    wiped: List[Dict[str, str]] = []

    def factory(spec: WorkerSpec) -> FakeRuntime:
        fake = FakeRuntime(spec, fail_start=fail_start, unclean_reap=unclean_reap, raise_stop=raise_stop)
        fakes.append(fake)
        return fake

    def wiper(roots: Dict[str, str]) -> None:
        wiped.append(dict(roots))

    sup = Supervisor(
        specs, pool=pool, clock=clock, runtime_factory=factory, wiper=wiper,
        evidence_root=pool.parent if evidence_root is None else evidence_root,
    )
    _OWNED_SUPERVISORS.append(sup)
    return sup, clock, fakes, wiped


def _claimed(sup: Supervisor, slot: str = "slot-1", **kw) -> WorkerLease:
    result = sup.claim(slot, **kw)
    assert isinstance(result, WorkerLease), f"claim refused: {result}"
    return result


# ── Pool construction ──────────────────────────────────────────────────────

class TestPoolConstruction:
    def test_empty_pool_refused(self):
        with pytest.raises(ValueError):
            Supervisor([], pool=_pool(), clock=FakeClock(), runtime_factory=lambda s: FakeRuntime(s))

    def test_duplicate_slot_refused(self):
        with pytest.raises(ValueError):
            Supervisor([_spec(), _spec(display=":188")], pool=_pool(), clock=FakeClock())

    def test_duplicate_display_refused(self):
        with pytest.raises(ValueError):
            Supervisor([_spec(), _spec(slot="slot-2")], pool=_pool(), clock=FakeClock())

    def test_unknown_slot_refused(self):
        sup, *_ = _supervisor()
        with pytest.raises(KeyError):
            sup.claim("nope")


# ── Pool layout ────────────────────────────────────────────────────────────

def _slot_at(slot: str, display: str, slot_dir: Path, *, artifact_root: Optional[Path] = None) -> WorkerSpec:
    """A spec whose slot sits at ``slot_dir``, with that slot created there."""
    return _make_slot(_declared_spec(slot, display, slot_dir, artifact_root=artifact_root))


class TestPoolLayout:
    """The supervisor authorizes only a pool whose slots its sandboxes can keep apart (review F1)."""

    @pytest.mark.parametrize(("layout", "artifact_beside_slot"), [
        ("grouped", False),
        ("two_pools", False),
        ("shared_directory", False),
        ("siblings", True),
    ], ids=["grouped-one-level-deeper", "two-pools", "one-shared-directory", "artifact-root-beside-the-slot"])
    def test_a_pool_whose_slots_cannot_be_kept_apart_is_never_claimed(self, owned_pool, layout, artifact_beside_slot):
        pool = owned_pool
        if layout == "grouped":
            dir_a, dir_b = pool / "grpA" / "slot-a", pool / "grpB" / "slot-b"
        elif layout == "two_pools":
            dir_a, dir_b = pool.parent / "pool-one" / "slot-a", pool.parent / "pool-two" / "slot-b"
            pool = dir_a.parent
        elif layout == "shared_directory":
            dir_a = dir_b = pool / "slot-a"
        else:
            dir_a, dir_b = pool / "slot-a", pool / "slot-b"
        artifact_a = pool / "slot-a-artifacts" if artifact_beside_slot else None
        sup, _, fakes, _ = _supervisor([
            _slot_at("slot-a", ":187", dir_a, artifact_root=artifact_a),
            _slot_at("slot-b", ":188", dir_b),
        ], pool=pool)
        for slot_id in ("slot-a", "slot-b"):
            refusal = sup.claim(slot_id)
            assert isinstance(refusal, WorkerRefusal)
            assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert fakes == []

    def test_a_sibling_moved_out_of_the_pool_stops_claims_and_reset_wipes(self):
        pool = _pool()
        spec_b = _slot_at("slot-b", ":188", pool / "slot-b")
        sup, _, fakes, wiped = _supervisor([_slot_at("slot-a", ":187", pool / "slot-a"), spec_b])
        sup.release(_claimed(sup, "slot-a"))
        # The sibling's slot really moves: the same declaration now names a
        # directory in another pool, and the supervisor holds no authority
        # for the one it left.
        moved = pool.parent / "moved" / "slot-b"
        moved.parent.mkdir()
        (pool / "slot-b").rename(moved)
        spec_b.xdg_roots = {key: str(moved / key) for key in REQUIRED_XDG_ROOTS}
        spec_b.artifact_root = str(moved / "artifacts")

        claim = sup.claim("slot-a")
        assert isinstance(claim, WorkerRefusal)
        assert claim.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        reset = sup.reset("slot-a")
        assert isinstance(reset, WorkerRefusal)
        assert reset.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert wiped == []
        assert fakes[0].stopped is True
        assert len(fakes) == 1

    @pytest.mark.parametrize("pool", [None, "", 0], ids=["none", "empty", "not-a-path"])
    def test_a_supervisor_not_told_its_pool_never_exists(self, pool):
        with pytest.raises(TypeError):
            Supervisor([_spec()], clock=FakeClock())
        with pytest.raises(TypeError):
            Supervisor([_spec()], pool=pool, clock=FakeClock())

    def test_a_lone_slot_below_its_declared_pool_is_never_started_or_wiped(self):
        # The review's grouped layout through the supervisor: one slot, so no
        # sibling to compare - only the declared pool says it sits too deep.
        sup, _, fakes, wiped = _supervisor([_slot_at("slot-a", ":187", _pool() / "grpA" / "slot-a")])
        claim = sup.claim("slot-a")
        reset = sup.reset("slot-a")
        for refusal in (claim, reset):
            assert isinstance(refusal, WorkerRefusal)
            assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert (fakes, wiped) == ([], [])

    def test_source_contained_pool_is_refused_before_reset_can_erase_its_data(self, tmp_path, monkeypatch):
        import src.workers.runtime as runtime_module

        checkout = tmp_path / "checkout"
        pool = checkout / "private-pool"
        slot = pool / "slot-a"
        spec = _slot_at("slot-a", ":187", slot)
        data = slot / "data_dir"
        data.mkdir(parents=True, exist_ok=True)
        marker = data / "retained.txt"
        marker.write_text("retained source-contained input", encoding="utf-8")
        monkeypatch.setattr(runtime_module, "__file__", str(checkout / "src" / "workers" / "runtime.py"))
        sup = Supervisor([spec], pool=pool, runtime_factory=FakeRuntime)
        try:
            for refusal in (sup.reset("slot-a"), sup.claim("slot-a")):
                assert isinstance(refusal, WorkerRefusal)
                assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
            assert marker.read_text(encoding="utf-8") == "retained source-contained input"
        finally:
            sup.shutdown()

    @pytest.mark.parametrize(("declared_pool", "siblings"), [
        ("own", ()),
        ("another", "own"),
        ("own", "extra"),
    ], ids=["no-siblings-declared", "another-pool", "a-sibling-the-supervisor-does-not-hold"])
    def test_a_factory_runtime_declaring_another_domain_is_never_started(self, owned_pool, declared_pool, siblings):
        launched: List[List[str]] = []
        extra = _slot_at("slot-z", ":199", owned_pool / "slot-z")
        spec_b = _slot_at("slot-b", ":188", owned_pool / "slot-b")
        # A pool this supervisor does not hold, owned by this test so nothing
        # outside its temporary root is named.
        other_pool = owned_pool.parent / "other-pool"
        other_pool.mkdir()

        def factory(spec: WorkerSpec) -> WorkerRuntime:
            declared = {"own": [spec_b] if spec.slot_id == "slot-a" else [], "extra": [spec_b, extra]}.get(siblings, [])
            return WorkerRuntime(
                spec, pool=owned_pool if declared_pool == "own" else other_pool,
                siblings=declared, bus_owner="supervisor",
                runner=lambda argv, **kw: launched.append(list(argv)),
                popen=lambda argv, **kw: launched.append(list(argv)),
            )

        wiped: List[Dict[str, str]] = []
        sup = Supervisor(
            [_slot_at("slot-a", ":187", owned_pool / "slot-a"), spec_b], pool=_pool(),
            clock=FakeClock(), runtime_factory=factory, wiper=wiped.append,
        )
        claim = sup.claim("slot-a")
        assert isinstance(claim, WorkerRefusal)
        assert claim.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert sup._slot("slot-a").runtime is None
        assert (launched, wiped) == ([], [])
        sup.shutdown()


class TestConfinementLifecycle:
    """A slot whose envelope no longer matches its proof is reaped, never leased or dispatched into."""

    @pytest.mark.parametrize("route", ["run_payload", "run_payload_bounded"])
    def test_a_payload_refused_for_confinement_reaps_the_slot_and_launches_nothing(self, tmp_path, route):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        fakes[0].refuse_payloads = "the worker's slot is no longer the one that was proven"
        log = tmp_path / "payload.log"
        if route == "run_payload":
            result = sup.run_payload(lease, ["true"], timeout=5.0)
        else:
            result = sup.run_payload_bounded(lease, ["true"], timeout=5.0, log_path=log)
        assert isinstance(result, WorkerRefusal)
        assert result.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert (fakes[0].runs, log.exists(), fakes[0].stopped) == ([], False, True)
        slot = sup._slot("slot-1")
        assert (slot.ready, slot.runtime, slot.generation, slot.last_reap_reason) == (False, None, 1, "confinement")
        assert isinstance(sup.gate(lease), WorkerRefusal)
        assert sup.release(lease) is False

    def test_a_claim_reproves_a_started_slot_whose_proof_no_longer_holds(self):
        sup, _, fakes, _ = _supervisor()
        sup.release(_claimed(sup))
        fakes[0].confinement = "filesystem confinement refused: the worker's slot is no longer the one that was proven"
        lease = _claimed(sup)
        assert fakes[0].stopped is True
        assert len(fakes) == 2 and fakes[1].started is True
        assert lease.generation == 1
        result = sup.run_payload(lease, ["true"], timeout=5.0)
        assert (fakes[0].runs, fakes[1].runs) == ([], [["true"]])
        assert result.returncode == 0


# ── Claim ──────────────────────────────────────────────────────────────────

class TestClaim:
    def test_claim_starts_envelope_and_issues_lease(self):
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup)
        assert isinstance(lease, WorkerLease)
        assert lease.slot_id == "slot-1"
        assert lease.generation == 0
        assert lease.expires_at == clock.now + DEFAULT_LEASE_TTL_S
        assert fakes[0].started is True

    def test_lease_identity_unguessable(self):
        sup, *_ = _supervisor()
        a = _claimed(sup, "slot-1")
        assert len(a.lease_id) >= 32
        assert all(c in "0123456789abcdef" for c in a.lease_id)

    def test_double_claim_refused(self):
        sup, *_ = _supervisor()
        _claimed(sup)
        refusal = sup.claim("slot-1")
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.WORKER_REPLACED.value

    def test_claim_after_release_succeeds(self):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        assert sup.release(lease) is True
        second = _claimed(sup)
        assert second.lease_id != lease.lease_id

    def test_failed_start_refuses_isolation_unproven(self):
        sup, clock, fakes, _ = _supervisor(fail_start=True)
        refusal = sup.claim("slot-1")
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert fakes[0].started is True

    def test_invalid_ttl_refused(self):
        sup, *_ = _supervisor()
        with pytest.raises(ValueError):
            sup.claim("slot-1", ttl=0)

    @pytest.mark.parametrize("wall_limit", [
        -1, -1.0, True, False, None, "1", [], {}, 1 + 0j,
        float("nan"), float("inf"), float("-inf"),
    ], ids=[
        "negative-int", "negative-float", "true", "false", "none", "text",
        "list", "dict", "complex", "nan", "infinity", "negative-infinity",
    ])
    def test_invalid_wall_limit_has_no_claim_effects(self, wall_limit):
        sup, _, fakes, wiped = _supervisor()
        slot = sup._slot("slot-1")
        before = sorted(path.relative_to(_pool()) for path in _pool().rglob("*"))
        for _ in range(2):
            with pytest.raises(ValueError):
                sup.claim("slot-1", wall_limit=wall_limit)
            assert (slot.runtime, slot.lease, slot.ownership) == (None, None, None)
            assert (slot.claims, slot.reaps, slot.generation, slot.operations) == (0, 0, 0, 0)
            assert (fakes, wiped) == ([], [])
            assert sorted(path.relative_to(_pool()) for path in _pool().rglob("*")) == before
        lease = _claimed(sup, wall_limit=1.0)
        assert lease.generation == 0
        assert (slot.claims, slot.reaps) == (1, 0)

    @pytest.mark.parametrize("wall_limit", [-1.0, float("nan"), "1"], ids=["negative", "nan", "text"])
    def test_invalid_wall_limit_does_not_reap_an_expired_lease(self, wall_limit):
        sup, clock, fakes, wiped = _supervisor()
        lease = _claimed(sup, ttl=1.0)
        slot = sup._slot("slot-1")
        ownership = slot.ownership
        clock.advance(2.0)
        for _ in range(2):
            with pytest.raises(ValueError):
                sup.claim("slot-1", wall_limit=wall_limit)
            assert slot.runtime is fakes[0]
            assert slot.ownership is ownership
            assert (slot.claims, slot.reaps, slot.generation, slot.operations) == (1, 0, 0, 0)
            assert (fakes[0].stop_count, fakes[0].revoke_count, wiped) == (0, 0, [])
        replacement = _claimed(sup, wall_limit=1.0)
        assert replacement.generation == 1
        assert (slot.claims, slot.reaps, fakes[0].stop_count) == (2, 1, 1)


# ── Failed-start ownership (the orphaned Xvfb leak) ────────

class TestFailedStartOwnership:
    """Every runtime the supervisor starts is stopped exactly once.

    A not-ready start receipt (or a ``start`` that raises) makes the
    supervisor reap the envelope it just launched: the slot keeps no
    runtime, so reap/reset/shutdown never stop it a second time, and the
    failed start is not a slot reap — no lease was ever bound to it.
    """

    def test_failed_start_stops_its_runtime_once_and_is_no_slot_reap(self):
        sup, _, fakes, _ = _supervisor(fail_start=True)
        refusal = sup.claim("slot-1")
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert refusal.detail == "xvfb exited early"
        assert fakes[0].stop_count == 1 and fakes[0].revoke_count == 0
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.last_reap_reason) == (0, 0, "")
        assert (slot.runtime, slot.ready) == (None, False)
        # The start receipt is kept: later claims/refusals carry its detail.
        assert slot.receipt is not None and slot.receipt.ready is False

    def test_repeated_failed_claims_stop_each_runtime_once_and_shutdown_stops_nothing(self):
        sup, _, fakes, _ = _supervisor(fail_start=True)
        for _ in range(3):
            assert isinstance(sup.claim("slot-1"), WorkerRefusal)
        assert len(fakes) == 3
        assert all(fake.stop_count == 1 and fake.revoke_count == 0 for fake in fakes)
        # shutdown() must neither re-stop the dead envelopes (it would raise)
        # nor report receipts for them.
        assert sup.shutdown() == []
        assert all(fake.stop_count == 1 for fake in fakes)
        assert sup._slot("slot-1").generation == 0

    def test_reset_after_failed_start_does_not_double_stop(self):
        sup, _, fakes, wiped = _supervisor(fail_start=True)
        assert isinstance(sup.claim("slot-1"), WorkerRefusal)
        assert fakes[0].stop_count == 1 and fakes[0].revoke_count == 0

        def healthy_factory(spec: WorkerSpec) -> FakeRuntime:
            fake = FakeRuntime(spec)
            fakes.append(fake)
            return fake

        sup._runtime_factory = healthy_factory
        receipt = sup.reset("slot-1")
        assert isinstance(receipt, WorkerObservation)
        assert receipt.ready is True
        assert wiped != []                      # reset still wipes the roots
        assert fakes[0].stop_count == 1 and fakes[0].revoke_count == 0
        assert fakes[1].stop_count == 0 and fakes[1].revoke_count == 0
        fresh = _claimed(sup)
        assert fresh.generation == 1            # reset still bumps exactly as before

    def test_raising_start_stops_the_runtime_and_propagates(self):
        sup, _, fakes, _ = _supervisor()

        def factory(spec: WorkerSpec) -> FakeRuntime:
            fake = FakeRuntime(spec, raise_start=True)
            fakes.append(fake)
            return fake

        sup._runtime_factory = factory
        with pytest.raises(RuntimeError, match="xvfb launch exploded"):
            sup.claim("slot-1")
        assert fakes[0].stop_count == 1 and fakes[0].revoke_count == 0
        slot = sup._slot("slot-1")
        assert (slot.runtime, slot.ready, slot.generation) == (None, False, 0)
        sup._runtime_factory = lambda spec: FakeRuntime(spec)
        lease = _claimed(sup)
        assert lease.generation == 0            # a healthy factory leases at generation 0

    def test_unclean_failed_start_reap_is_visible_in_the_refusal(self):
        sup, _, fakes, _ = _supervisor(fail_start=True, unclean_reap=True)
        refusal = sup.claim("slot-1")
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert "4242" in refusal.detail         # the surviving pid is named
        assert "socket" in refusal.detail       # and whether a socket was left
        assert fakes[0].stop_count == 1 and fakes[0].revoke_count == 0
        assert (sup._slot("slot-1").generation, sup._slot("slot-1").reaps) == (0, 0)

    def test_shutdown_after_failed_start_stops_only_the_live_runtime(self):
        sup, _, fakes, _ = _supervisor(fail_start=True)
        assert isinstance(sup.claim("slot-1"), WorkerRefusal)

        def healthy_factory(spec: WorkerSpec) -> FakeRuntime:
            fake = FakeRuntime(spec)
            fakes.append(fake)
            return fake

        sup._runtime_factory = healthy_factory
        _claimed(sup)
        receipts = sup.shutdown()
        assert len(receipts) == 1
        assert fakes[0].stop_count == 1 and fakes[0].revoke_count == 0
        assert fakes[1].stop_count == 1 and fakes[1].revoke_count == 0

    def test_d1_not_ready_start_with_raising_stop(self):
        sup, _, fakes, _ = _supervisor(fail_start=True, raise_stop=True)
        refusal = sup.claim("slot-1")
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert "stop raised RuntimeError: stop seam" in refusal.detail
        fake = fakes[0]
        assert fake.revoke_count == 1
        slot = sup._slot("slot-1")
        assert slot.runtime is None
        assert slot.ready is False
        assert (slot.generation, slot.reaps, slot.last_reap_reason) == (0, 0, "")
        receipts = sup.shutdown()
        assert receipts == []

    def test_d2_raising_start_with_raising_stop(self):
        sup, _, fakes, _ = _supervisor()

        def factory(spec: WorkerSpec) -> FakeRuntime:
            fake = FakeRuntime(spec, raise_start=True, raise_stop=True)
            fakes.append(fake)
            return fake

        sup._runtime_factory = factory
        with pytest.raises(RuntimeError, match="xvfb launch exploded"):
            sup.claim("slot-1")
        fake = fakes[0]
        assert fake.revoke_count == 1
        slot = sup._slot("slot-1")
        assert slot.runtime is None
        assert slot.ready is False
        assert (slot.generation, slot.reaps, slot.last_reap_reason) == (0, 0, "")


# ── Gate (fail-closed dispatch) ────────────────────────────────────────────

class TestGate:
    def test_live_lease_passes(self):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        assert sup.gate(lease) is None

    def test_expired_lease_refuses(self):
        sup, clock, *_ = _supervisor()
        lease = _claimed(sup, ttl=10.0)
        clock.advance(10.0)  # exclusive deadline
        refusal = sup.gate(lease)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.LEASE_EXPIRED.value

    def test_unknown_slot_refuses(self):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        foreign = WorkerLease(
            lease_id=lease.lease_id,
            slot_id="ghost-slot",
            generation=0,
            issued_at=0.0,
            renewed_at=0.0,
            expires_at=1e9,
        )
        refusal = sup.gate(foreign)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.WORKER_REPLACED.value

    def test_reaped_generation_refuses_old_lease(self):
        sup, clock, fakes, wiped = _supervisor()
        lease = _claimed(sup, ttl=10.0)
        clock.advance(11.0)
        # The expired claim reaps on next claim; generation bumps.
        fresh = _claimed(sup)
        assert fresh.generation == 1
        refusal = sup.gate(lease)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason in (
            WorkerRefusalReason.LEASE_EXPIRED.value,
            WorkerRefusalReason.GENERATION_MISMATCH.value,
            WorkerRefusalReason.WORKER_REPLACED.value,
        )

    def test_replaced_lease_refuses(self):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        sup.release(lease)
        _claimed(sup)  # a different lease now holds the slot
        refusal = sup.gate(lease)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.WORKER_REPLACED.value


# ── Heartbeat / release ────────────────────────────────────────────────────

class TestHeartbeatRelease:
    def test_heartbeat_extends_deadline(self):
        sup, clock, *_ = _supervisor()
        lease = _claimed(sup, ttl=10.0)
        clock.advance(5.0)
        renewed = sup.heartbeat(lease, ttl=10.0)
        assert isinstance(renewed, WorkerLease)
        assert renewed.expires_at == 15.0
        assert sup.gate(renewed) is None

    def test_heartbeat_of_expired_refuses(self):
        sup, clock, *_ = _supervisor()
        lease = _claimed(sup, ttl=10.0)
        clock.advance(10.0)
        refusal = sup.heartbeat(lease)
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.LEASE_EXPIRED.value

    def test_release_foreign_lease_refused(self):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        assert sup.release(WorkerLease(
            lease_id="ff" * 16, slot_id="slot-1", generation=0,
            issued_at=0.0, renewed_at=0.0, expires_at=1e9,
        )) is False

    def test_release_wrong_generation_refused(self):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        stale = WorkerLease(
            lease_id=lease.lease_id, slot_id="slot-1", generation=99,
            issued_at=0.0, renewed_at=0.0, expires_at=1e9,
        )
        assert sup.release(stale) is False


# ── Reset ──────────────────────────────────────────────────────────────────

class TestReset:
    def test_reset_reaps_wipes_and_reproves(self):
        sup, clock, fakes, wiped = _supervisor()
        lease = _claimed(sup)
        assert sup.release(lease) is True
        receipt = sup.reset("slot-1")
        assert isinstance(receipt, WorkerObservation)
        assert receipt.ready is True
        assert fakes[0].stopped is True          # old envelope reaped
        assert wiped and wiped[0]  # XDG roots wiped
        assert len(fakes) == 2                   # fresh envelope built
        assert fakes[1].started is True

    def test_reset_bumps_generation(self):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        sup.release(lease)
        sup.reset("slot-1")
        fresh = _claimed(sup)
        assert fresh.generation == 1

    def test_reset_under_live_lease_refused(self):
        sup, *_ = _supervisor()
        _claimed(sup)
        refusal = sup.reset("slot-1")
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.WORKER_REPLACED.value

    def test_reset_failure_refuses_isolation_unproven(self):
        sup, clock, fakes, wiped = _supervisor()
        lease = _claimed(sup)
        sup.release(lease)
        # Make the rebuild fail by swapping the factory's next runtime.
        sup._runtime_factory = lambda spec: FakeRuntime(spec, fail_start=True)
        refusal = sup.reset("slot-1")
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value

    def test_artifact_contents_survive_reset(self):
        # The default wipe clears exactly the declared XDG roots and never
        # the artifact root: its contents are the evidence a reset exists to
        # preserve.
        spec = _spec()
        slot_root = _pool() / "slot-1"
        artifact = slot_root / "artifacts" / "campaign-internal" / "report.json"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text('{"phase": 1}', encoding="utf-8")
        xdg_junk = Path(spec.xdg_roots["cache_dir"]) / "leftover.txt"
        xdg_junk.write_text("wiped", encoding="utf-8")
        sup = Supervisor([spec], pool=_pool(), clock=FakeClock(), runtime_factory=FakeRuntime)
        _OWNED_SUPERVISORS.append(sup)
        try:
            sup.release(_claimed(sup))
            receipt = sup.reset("slot-1")
            assert isinstance(receipt, WorkerObservation)
            assert receipt.ready is True
            assert artifact.read_text(encoding="utf-8") == '{"phase": 1}'
            assert not xdg_junk.exists()           # the XDG wipe itself still ran
        finally:
            sup.shutdown()

    def test_reset_before_the_first_claim_builds_the_slot(self):
        # A slot that was never claimed has no authority yet: the pool layout
        # is judged first, and only a valid layout has its authority taken
        # with ``create=True``, which builds the slot and its roots exactly as
        # a first claim would.
        spec = _declared_spec("slot-n", ":197", _pool() / "slot-n")
        sup = Supervisor([spec], pool=_pool(), clock=FakeClock(), runtime_factory=FakeRuntime)
        _OWNED_SUPERVISORS.append(sup)
        try:
            receipt = sup.reset("slot-n")
            assert isinstance(receipt, WorkerObservation)
            assert receipt.ready is True
            for root in (*spec.xdg_roots.values(), spec.artifact_root):
                assert Path(root).is_dir()
            lease = sup.claim("slot-n")
            assert isinstance(lease, WorkerLease)
            # The reset built a new envelope, so the first claim is on the
            # generation reset produced, not on the never-started generation 0.
            states = {row["slot_id"]: row for row in sup.slot_states()}
            assert lease.generation == states["slot-n"]["generation"] >= 1
        finally:
            sup.shutdown()

    def test_reset_of_a_refused_layout_creates_no_metadata(self):
        # A layout the supervisor refuses is never modified: reset judges the
        # layout before any authority exists, so no identity directory, lock
        # or pinned record appears in the pool — and no slot directory is
        # created either.
        spec = _declared_spec("slot-a", ":187", _pool() / "grpA" / "slot-a")
        sup, _, fakes, wiped = _supervisor([spec])
        try:
            refusal = sup.reset("slot-a")
            assert isinstance(refusal, WorkerRefusal)
            assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
            assert (fakes, wiped) == ([], [])
            assert sup._slot("slot-a").ownership is None
            assert not (_pool() / META_DIRNAME).exists()
            assert not (_pool() / "grpA").exists()
        finally:
            sup.shutdown()

    def test_reset_of_a_root_that_is_a_file_creates_no_metadata(self):
        # A declared root that exists as a regular file is refused read-only,
        # before any authority is taken: no identity directory, lock, lifetime
        # lock or record appears, and nothing is wiped or started.
        spec = _declared_spec("slot-1", ":187", _pool() / "slot-1")
        for root in spec.xdg_roots.values():
            Path(root).mkdir(parents=True, exist_ok=True)
        Path(spec.artifact_root).mkdir(parents=True, exist_ok=True)
        cache = Path(spec.xdg_roots["cache_dir"])
        cache.rmdir()
        cache.write_text("not a directory\n", encoding="utf-8")
        sup, _, fakes, wiped = _supervisor([spec])
        try:
            refusal = sup.reset("slot-1")
            assert isinstance(refusal, WorkerRefusal)
            assert "not a directory" in refusal.detail
            assert (fakes, wiped) == ([], [])
            assert sup._slot("slot-1").ownership is None
            assert not (_pool() / META_DIRNAME).exists()
            assert cache.is_file()
        finally:
            sup.shutdown()


# ── Payload execution ──────────────────────────────────────────────────────

class TestRunPayload:
    def test_run_with_stale_lease_refuses(self):
        sup, clock, *_ = _supervisor()
        lease = _claimed(sup, ttl=5.0)
        clock.advance(5.0)
        result = sup.run_payload(lease, ["session"], timeout=30.0)
        assert isinstance(result, WorkerRefusal)
        assert result.reason == WorkerRefusalReason.LEASE_EXPIRED.value

    def test_wall_limit_enforced(self):
        sup, clock, *_ = _supervisor()
        lease = _claimed(sup, ttl=3600.0, wall_limit=100.0)
        clock.advance(100.0)
        result = sup.run_payload(lease, ["session"], timeout=30.0)
        assert isinstance(result, WorkerRefusal)
        assert result.reason == WorkerRefusalReason.LEASE_EXPIRED.value


class _NoRoom(MemoryError):
    """One injected allocation failure of an operation's count-in."""


class _CountInFault:
    """Fails one step of the genuine ``run_payload`` count-in once, while armed.

    ``operation``: making the operation's token (``_PayloadOperation``, shadowed in the supervisor module);
    ``token``: the slot set's growth failing before it inserts the token; ``token_inserted``: failing after it,
    which is what CPython's ``set.add`` leaves when its table resize fails (the slot's set is replaced by a
    subclass that fails only while armed).
    """

    def __init__(self, sup: Supervisor, site: str, monkeypatch: pytest.MonkeyPatch) -> None:
        self.site, self.armed, self.fired = site, False, []
        fault = self
        made = supervisor_module._PayloadOperation

        class Tokens(set):
            def add(self, token: object) -> None:
                if site == "token":
                    fault.fail("token")
                super().add(token)
                if site == "token_inserted":
                    fault.fail("token_inserted")

        def operation() -> Any:
            fault.fail("operation")
            return made()

        monkeypatch.setattr(supervisor_module, "_PayloadOperation", operation)
        slot = sup._slot("slot-1")
        slot.in_flight = Tokens(slot.in_flight)

    def fail(self, name: str) -> None:
        if self.armed and name == self.site and not self.fired:
            self.fired.append(name)
            raise _NoRoom(f"injected allocation failure in the count-in: {name}")


class TestCountInIntegrity:
    """``run_payload`` counts an operation in only once it can count it out."""

    @staticmethod
    def _observed(sup: Supervisor, runtime: FakeRuntime, monkeypatch: pytest.MonkeyPatch) -> tuple:
        """The completion's drain/release calls and, inside each payload, the slot's count and the runtime's."""
        order: List[str] = []
        inside: List[tuple] = []
        drain, release = supervisor_module.Supervisor._drain, supervisor_module.Supervisor._release_authority
        slot, run = sup._slot("slot-1"), runtime.run

        def drained(self_: Any, *args: Any) -> None:
            order.append("drain")
            drain(self_, *args)

        def released(self_: Any, *args: Any) -> None:
            order.append("release")
            release(self_, *args)

        def running(argv: Any, *, timeout: float, extra_env: Any = None) -> subprocess.CompletedProcess:
            inside.append((slot.operations, sup._ops_on(slot, runtime)))
            return run(argv, timeout=timeout, extra_env=extra_env)

        monkeypatch.setattr(supervisor_module.Supervisor, "_drain", drained)
        monkeypatch.setattr(supervisor_module.Supervisor, "_release_authority", released)
        monkeypatch.setattr(runtime, "run", running)
        return order, inside

    @pytest.mark.parametrize("site", ["operation", "token", "token_inserted"])
    def test_a_failed_count_in_counts_nothing_runs_nothing_and_leaves_nothing_to_count_out(self, site, monkeypatch):
        """``run_payload`` raised the slot's count before it made the operation's
        token and registered it on its runtime, so one allocation failure there left the slot counted for good -
        every later reset refused, the authority never released.  The count is now the token's membership in the
        slot's set, entered in one step inside the frame whose ``finally`` discards it: a failure
        making the token, or of the set's growth before or after it inserted the token, propagates with nothing
        counted, run or left behind."""
        sup, _clock, fakes, _wiped = _supervisor()
        lease = _claimed(sup)
        slot, runtime = sup._slot("slot-1"), fakes[0]
        fault = _CountInFault(sup, site, monkeypatch)
        order, inside = self._observed(sup, runtime, monkeypatch)
        fault.armed = True
        with pytest.raises(_NoRoom):
            sup.run_payload(lease, ["true"], timeout=5.0)
        fault.armed = False
        assert fault.fired == [site]
        assert (runtime.runs, inside, order) == ([], [], [])     # nothing ran, and nothing was left to count out
        assert (slot.operations, set(slot.in_flight)) == (0, set())
        assert sup.run_payload(lease, ["true"], timeout=5.0).returncode == 0
        assert inside == [(1, 1)] and order == ["drain", "release"]
        assert (slot.operations, set(slot.in_flight)) == (0, set())
        assert sup.release(lease) is True
        assert isinstance(sup.reset("slot-1"), WorkerObservation)   # no phantom operation refuses the reset
        sup.shutdown()
        assert slot.ownership is None                                # and shutdown releases the authority

    @pytest.mark.parametrize("site", ["operation", "token", "token_inserted"])
    def test_a_failed_count_in_beside_a_running_operation_leaves_that_operation_exactly_as_counted(
        self, site, monkeypatch,
    ):
        """A second operation on the runtime the first one is still using fails its count-in: the first one's
        token stays exactly as it was - a failed count-in removes only its own token, never another - and the
        first one is counted out to nothing when it finishes."""
        sup, _clock, fakes, _wiped = _supervisor()
        lease = _claimed(sup)
        slot, runtime = sup._slot("slot-1"), fakes[0]
        fault = _CountInFault(sup, site, monkeypatch)
        entered, leave = threading.Event(), threading.Event()
        run = runtime.run

        def running(argv: Any, *, timeout: float, extra_env: Any = None) -> subprocess.CompletedProcess:
            if threading.current_thread().name == "first":
                entered.set()
                assert leave.wait(5.0), "the first operation was never let go"
            return run(argv, timeout=timeout, extra_env=extra_env)

        monkeypatch.setattr(runtime, "run", running)
        box: Dict[str, Any] = {}
        first = threading.Thread(
            target=lambda: box.__setitem__("first", sup.run_payload(lease, ["true"], timeout=5.0)),
            name="first", daemon=True,
        )
        first.start()
        assert entered.wait(5.0)
        (token,) = slot.in_flight
        counted = (1, {token}, 1)
        assert (slot.operations, set(slot.in_flight), sup._ops_on(slot, runtime)) == counted
        fault.armed = True
        try:
            with pytest.raises(_NoRoom):
                sup.run_payload(lease, ["true"], timeout=5.0)
            beside = (slot.operations, set(slot.in_flight), sup._ops_on(slot, runtime))
        finally:
            fault.armed = False
            leave.set()
            first.join(5.0)
        assert fault.fired == [site]
        assert beside == counted                  # the running operation's token and count, exactly
        assert box["first"].returncode == 0
        assert (slot.operations, set(slot.in_flight)) == (0, set())


# ── A refused per-call value stops the payload before anything happens ──────

def _bind_standin_display_socket(
    argv: List[str], env: Dict[str, str],
) -> Optional[socket.socket]:
    """Create the socket a real Xvfb would have bound for this display.

    The envelope name-binds its X11 directory read-write only for the display
    launch, and mounts it at ``/tmp/.X11-unix``; readiness pins the socket
    inode ``X<n>`` there.  The stand-in keeper runs no process, so it binds
    that inode itself through the inherited directory descriptor — a short
    ``/proc/self/fd`` alias, since the AF_UNIX path limit is measured on the
    name given, not on the test's temporary root — and leaves it in place for
    the runtime's own teardown to remove.
    """
    display = env.get("DISPLAY", "")
    if not display.startswith(":"):
        return None
    for index, item in enumerate(argv[:-2]):
        if item == "--bind-fd" and argv[index + 2] == "/tmp/.X11-unix":
            display_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                display_socket.bind(f"/proc/self/fd/{argv[index + 1]}/X{display[1:]}")
                display_socket.listen(16)
            except BaseException:
                display_socket.close()
                raise
            return display_socket
    return None


class _FakeKeeper:
    """Minimal Popen stand-in for a keeper process.

    A display keeper holds its stand-in display socket as the real process
    would, and closes it - never unlinks it - when it is terminated, killed or
    signalled: a process's descriptors close when it ends, so none is left for
    the garbage collector to close later, inside another test.
    """

    def __init__(self, argv, env):
        self.argv = list(argv)
        self.returncode: Optional[int] = None
        self._display_socket = _bind_standin_display_socket(self.argv, env)

    def _end(self, returncode: int) -> None:
        self.returncode = returncode
        if self._display_socket is not None:
            self._display_socket.close()
            self._display_socket = None

    def poll(self) -> Optional[int]:
        return self.returncode

    def terminate(self) -> None:
        self._end(0)

    def kill(self) -> None:
        self._end(-9)

    def send_signal(self, sig: int) -> None:
        self._end(-9)

    def wait(self, timeout: float = 0) -> int:
        return self.returncode or 0


def _envelope_supervisor(tmp_path: Path, monkeypatch) -> tuple[Supervisor, List[List[str]]]:
    """A supervisor whose slot is a real envelope with a stood-in process layer.

    The refusal under test belongs to the envelope's own environment
    mediation, so the envelope must be the real one; only the process layer
    (display, confinement probe, font warm) is stood in.  Every launch is
    recorded by its argv, so a test can prove what was dispatched and what
    was not.
    """
    import src.workers.runtime as runtime_module

    monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
    monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
    # Tool discovery is the one host fact this envelope would consult; the
    # stand-in process layer needs no real binary behind it.
    monkeypatch.setattr(
        "src.workers.runtime.shutil.which",
        lambda name, path=None: f"/usr/bin/{name}",
    )

    pool = tmp_path / "pool"
    spec = _slot_at("slot-1", ":187", pool / "slot-1")

    launched: List[List[str]] = []

    def runner(argv, *, env, timeout, pass_fds=()):
        # The launch seam forwards whatever descriptors the envelope holds;
        # this stand-in process layer needs none of them.
        launched.append(list(argv))
        if "xset" in argv:
            unauthenticated = env.get("XAUTHORITY") == runtime_module._UNAUTHENTICATED_XAUTHORITY
            # A real X server refuses a credential-less client with its own reason (R1's signature).
            rejection = "Authorization required, but no authorization protocol specified\n" if unauthenticated else ""
            return subprocess.CompletedProcess(argv, 1 if unauthenticated else 0, stdout="", stderr=rejection)
        if runtime_module._CONFINEMENT_PROBE in argv:
            verdict = {"proven": True, "failures": []}
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(verdict) + "\n", stderr="")
        if runtime_module._FONTCONFIG_WARM in argv:
            verdict = {"returncode": 0, "cache_files": 3, "elapsed_ms": 25, "stderr_tail": ""}
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(verdict) + "\n", stderr="")
        if list(argv)[:1] == ["xauth"]:
            # xauth writes the credential into the scratch file it is told to
            # use; the runtime reads that file back and installs it, so rc 0
            # alone is not a credential.
            Path(argv[2]).write_bytes(b"fake-mit-magic-cookie-1")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    def popen(argv, *, env, pass_fds=()):
        # Keeper launches forward the envelope's descriptors the same way; the
        # stand-in keeper owns none of them.
        return cast(subprocess.Popen[str], cast(object, _FakeKeeper(argv, env)))

    def factory(slot_spec: WorkerSpec) -> WorkerRuntime:
        return WorkerRuntime(slot_spec, pool=pool, siblings=(), runner=runner, popen=popen)

    sup = Supervisor([spec], pool=pool, clock=FakeClock(), runtime_factory=factory, evidence_root=tmp_path)
    _OWNED_SUPERVISORS.append(sup)
    return sup, launched


class TestPerCallValuesBeforeDispatch:
    """A per-call value the envelope does not authorize never reaches a payload,
    and it leaves no output log behind.  The admission of an authorized value
    is the envelope's own public contract, observed in the runtime's
    ``payload_env`` tests; what the supervisor adds is the refusal boundary
    proven here."""

    def test_a_refused_per_call_value_never_dispatches_a_payload(self, tmp_path, monkeypatch):
        sup, launched = _envelope_supervisor(tmp_path, monkeypatch)
        try:
            lease = _claimed(sup)
            with pytest.raises(ValueError):
                sup.run_payload(
                    lease, ["echo", "must-not-run"], timeout=5.0,
                    extra_env={"VTCU_D6_SYNTHETIC_SECRET": "synthetic-not-a-real-credential"},
                )
            assert [call for call in launched if "must-not-run" in call] == []
        finally:
            sup.shutdown()

    def test_a_refused_per_call_value_creates_no_output_log(self, tmp_path, monkeypatch):
        sup, launched = _envelope_supervisor(tmp_path, monkeypatch)
        try:
            lease = _claimed(sup)
            log = tmp_path / "payload.log"
            with pytest.raises(ValueError):
                sup.run_payload_bounded(
                    lease, ["echo", "must-not-run"], timeout=5.0, log_path=log,
                    extra_env={"VTCU_D6_SYNTHETIC_SECRET": "synthetic-not-a-real-credential"},
                )
            assert not log.exists()
            assert [call for call in launched if "must-not-run" in call] == []
        finally:
            sup.shutdown()


# ── Multi-slot isolation bookkeeping ──────────────────────────────────────

class TestMultiSlot:
    def test_slots_are_independent(self):
        sup, clock, fakes, _ = _supervisor([_spec("slot-a", ":187"), _spec("slot-b", ":188")])
        lease_a = _claimed(sup, "slot-a")
        lease_b = _claimed(sup, "slot-b")
        assert lease_a.slot_id == "slot-a"
        assert lease_b.slot_id == "slot-b"
        assert lease_a.generation == lease_b.generation == 0
        assert sup.gate(lease_a) is None
        assert sup.gate(lease_b) is None

    def test_slot_states_reported(self):
        sup, *_ = _supervisor([_spec("slot-a", ":187"), _spec("slot-b", ":188")])
        _claimed(sup, "slot-a")
        states = {s["slot_id"]: s for s in sup.slot_states()}
        assert states["slot-a"]["claimed"] is True
        assert states["slot-b"]["claimed"] is False

class TestShutdown:
    def test_shutdown_stops_every_envelope(self):
        sup, clock, fakes, _ = _supervisor([_spec("slot-a", ":187"), _spec("slot-b", ":188")])
        _claimed(sup, "slot-a")
        _claimed(sup, "slot-b")
        receipts = sup.shutdown()
        assert len(receipts) == 2
        assert all(f.stopped for f in fakes)
        assert all(f.stop_count == 1 and f.revoke_count == 0 for f in fakes)
        states = {s["slot_id"]: s for s in sup.slot_states()}
        assert states["slot-a"]["claimed"] is False
        assert states["slot-b"]["ready"] is False


    def test_shutdown_with_one_raising_stop(self):
        sup, clock, fakes, _ = _supervisor([_spec("slot-a", ":187"), _spec("slot-b", ":188")])
        _claimed(sup, "slot-a")
        _claimed(sup, "slot-b")
        assert len(fakes) == 2
        fake_a, fake_b = fakes[0], fakes[1]
        fake_a.raise_stop = True

        receipts = sup.shutdown()
        assert len(receipts) == 2
        receipt_a = next(r for r in receipts if r.slot_id == "slot-a")
        receipt_b = next(r for r in receipts if r.slot_id == "slot-b")

        assert receipt_a.cleanup == "uncertain"
        assert receipt_a.control()["kind"] == "error" and receipt_a.receipt() is None
        assert "stop raised RuntimeError: stop seam" in receipt_a.evidence()["annotations"]
        assert receipt_a.outcome_id in sup._slot("slot-a").outcomes.obligations
        assert fake_a.revoke_count == 1

        assert receipt_b.cleanup == "complete" and receipt_b.outcome_id is None
        assert receipt_b.typed_receipt().clean is True
        assert fake_b.stop_count == 1
        assert fake_b.revoke_count == 0
# ── Bounded payloads and quota reap ───────────────────────────

class TestRunPayloadBounded:
    def test_normal_run_writes_log_and_tail(self, tmp_path):
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup)
        log = tmp_path / "payload.log"
        result = sup.run_payload_bounded(
            lease, [sys.executable, "-c", "print('hello bounded world')"],
            timeout=30.0, log_path=log,
        )
        assert isinstance(result, BoundedPayloadResult)
        assert result.returncode == 0
        assert result.timed_out is False
        assert "hello bounded world" in log.read_text()
        assert "hello bounded world" in result.tail
        # v3 finishing/publication fields belong to the stop carriers, never a success.
        wire = result.to_dict()
        assert "finalization" not in wire and "completed" not in wire
        assert not hasattr(result, "finalization") and not hasattr(result, "completed")

    def test_output_breach_reaps_with_receipt(self, tmp_path):
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=1024)
        gen_before = sup._slot("slot-1").generation
        log = tmp_path / "spew.log"
        result = sup.run_payload_bounded(
            lease,
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 200000); sys.stdout.flush()"],
            timeout=30.0, log_path=log,
        )
        assert isinstance(result, WorkerObservation) and result.kind == "quota"
        quota = result.quota()
        assert quota["kind"] == "output_size"
        assert quota["observed"] > 1024
        assert result.cleanup == "complete"
        assert result.typed_receipt().reap_receipt.clean
        assert quota["generation_after"] == gen_before + 1
        assert fakes[0].stop_count == 1 and fakes[0].revoke_count == 0
        # The slot is dead: the lease no longer passes the gate.
        refusal = sup.gate(lease)
        assert isinstance(refusal, WorkerRefusal)
        # Log was capped: it never holds more than the limit (+ one chunk).
        assert log.stat().st_size <= 1024 + 65536
        # The capped log published cleanly: native "published" carries the written
        # inode and the final-judgment time, with no effects record.
        publication = _published(result)
        assert publication["outcome"] == "published" and publication["effects"] is None
        assert publication["log_identity"] == _identity(log)
        assert publication["verified_at_utc"] is not None

    def test_wall_breach_mid_run_reaps(self, tmp_path):
        # Wall-time enforcement needs a REAL clock — FakeClock never
        # advances, so the deadline would never fire.
        fakes: List[FakeRuntime] = []

        def factory(spec):
            fake = FakeRuntime(spec)
            fakes.append(fake)
            return fake

        sup = Supervisor(
            [_spec()], pool=_pool(), clock=time.monotonic, runtime_factory=factory,
            wiper=lambda r: None, evidence_root=_pool().parent,
        )
        lease = _claimed(sup, ttl=3600.0, wall_limit=1.0)
        gen_before = sup._slot("slot-1").generation
        log = tmp_path / "slow.log"
        started = time.time()
        result = sup.run_payload_bounded(
            lease, [sys.executable, "-c", "import time; time.sleep(20)"],
            timeout=60.0, log_path=log,
        )
        elapsed = time.time() - started
        assert isinstance(result, WorkerObservation)
        assert result.quota()["kind"] == "wall_time"
        assert elapsed < 15.0  # killed at the wall limit, not the 20s sleep
        assert result.quota()["generation_after"] == gen_before + 1
        sup.shutdown()  # the slot was reaped; nothing of this test is left live

    @staticmethod
    def _real_clock_supervisor() -> Tuple[Supervisor, List[FakeRuntime]]:
        fakes: List[FakeRuntime] = []

        def factory(spec):
            fake = FakeRuntime(spec)
            fakes.append(fake)
            return fake

        sup = Supervisor(
            [_spec()], pool=_pool(), clock=time.monotonic, runtime_factory=factory,
            wiper=lambda r: None, evidence_root=_pool().parent,
        )
        return sup, fakes

    def test_a_per_call_timeout_under_ample_quota_is_a_timeout_not_a_quota_breach(self, tmp_path):
        """M6: the documented contract - a timed-out result, the slot, its lease and generation left alone."""
        sup, fakes = self._real_clock_supervisor()
        lease = _claimed(sup, ttl=3600.0, wall_limit=1800.0)
        slot = sup._slot("slot-1")
        gen_before, reaps_before = slot.generation, slot.reaps
        log = tmp_path / "slow.log"
        started = time.monotonic()
        result = sup.run_payload_bounded(
            lease, [sys.executable, "-c", "print('started', flush=True); import time; time.sleep(20)"],
            timeout=0.5, log_path=log,
        )
        elapsed = time.monotonic() - started
        assert isinstance(result, BoundedPayloadResult), result
        assert result.timed_out is True and result.returncode != 0
        assert "started" in log.read_text() and "started" in result.tail
        assert elapsed < 10.0  # ended at the per-call timeout, not the 20 s sleep
        assert (slot.generation, slot.reaps) == (gen_before, reaps_before)
        assert fakes[0].stop_count == 0 and fakes[0].revoke_count == 0
        assert not isinstance(sup.gate(lease), WorkerRefusal), "the lease outlives a per-call timeout"
        assert sup.release(lease) is True
        sup.shutdown()

    def test_wall_quota_consumption_is_counted_from_the_claim(self, tmp_path):
        """M6: time spent before the dispatch counts against the claim's wall budget and is reported."""
        sup, fakes = self._real_clock_supervisor()
        lease = _claimed(sup, ttl=3600.0, wall_limit=2.0)
        time.sleep(1.0)  # consumed before the dispatch
        log = tmp_path / "slow.log"
        result = sup.run_payload_bounded(
            lease, [sys.executable, "-c", "import time; time.sleep(20)"], timeout=60.0, log_path=log,
        )
        assert isinstance(result, WorkerObservation), result
        quota = result.quota()
        assert quota["kind"] == "wall_time" and quota["limit"] == 2.0
        assert quota["observed"] >= 2.0, quota  # since the claim, not since the dispatch (about 1 s)
        assert "since the claim" in quota["detail"]
        sup.shutdown()

    @pytest.mark.parametrize("timeout,expected", [(0.8, "timed_out"), (6.0, "wall_time")],
                             ids=["per-call-first", "quota-first"])
    def test_the_deadline_that_expires_first_names_the_outcome(self, tmp_path, timeout, expected):
        """M6 boundary: a per-call timeout just shorter than the remaining quota times out; a longer one meets
        the quota first, which is then the breach."""
        sup, fakes = self._real_clock_supervisor()
        lease = _claimed(sup, ttl=3600.0, wall_limit=1.5)
        result = sup.run_payload_bounded(
            lease, [sys.executable, "-c", "import time; time.sleep(20)"], timeout=timeout,
            log_path=tmp_path / "x.log",
        )
        slot = sup._slot("slot-1")
        if expected == "timed_out":
            assert isinstance(result, BoundedPayloadResult) and result.timed_out is True, result
            assert slot.reaps == 0 and slot.generation == 0
        else:
            assert isinstance(result, WorkerObservation) and result.quota()["kind"] == "wall_time", result
            assert result.quota()["observed"] >= 1.5 and slot.reaps == 1
        sup.shutdown()

    def test_wall_exhausted_before_dispatch_refuses_or_reaps(self, tmp_path):
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0, wall_limit=100.0)
        clock.advance(100.0)
        result = sup.run_payload_bounded(
            lease, ["true"], timeout=30.0, log_path=tmp_path / "x.log",
        )
        assert isinstance(result, WorkerObservation)
        assert result.quota()["kind"] == "wall_time"
        # No capped log was opened before the breach: the native value is null, and
        # the typed receipt says the same rather than omitting the field.
        assert result.quota()["publication"] is None
        assert result.receipt()["publication"] is None
        assert result.typed_receipt().publication is None

    @pytest.mark.parametrize("wall_limit", [0, 0.0, -0.0], ids=["int-zero", "float-zero", "negative-zero"])
    @pytest.mark.parametrize("reap", ["clean", "unclean", "raises"])
    def test_zero_wall_limit_reaps_once_with_lossless_evidence(self, tmp_path, wall_limit, reap):
        sup, _, fakes, _ = _supervisor(unclean_reap=reap == "unclean", raise_stop=reap == "raises")
        lease = _claimed(sup, wall_limit=wall_limit)
        sentinel = tmp_path / "payload-ran"
        log = tmp_path / "zero.log"
        result = sup.run_payload_bounded(
            lease, [sys.executable, "-c", f"from pathlib import Path; Path({str(sentinel)!r}).touch()"],
            timeout=5.0, log_path=log,
        )
        assert isinstance(result, WorkerObservation)
        quota = result.quota()
        assert (quota["kind"], quota["limit"], quota["observed"], quota["generation_after"]) == ("wall_time", 0, 0, 1)
        assert not sentinel.exists()
        assert not log.exists()
        slot = sup._slot("slot-1")
        assert (slot.runtime, slot.lease, slot.operations) == (None, None, 0)
        assert (slot.claims, slot.reaps, slot.generation, slot.last_reap_reason) == (1, 1, 1, "quota:wall_time")
        control = result.control()
        assert control["reaped"] is True
        assert result.cleanup == ("complete" if reap == "clean" else "uncertain")
        if reap == "raises":
            # The stop raised: the forced revocation's receipt is evidence, never a
            # clean/unclean reap, so no stamped receipt can say this truthfully.
            assert control["retirement"]["kind"] == "error"
            assert result.receipt() is None and result.typed_receipt() is None
            # The missing reap receipt is not a missing observation of the log.
            assert quota["publication"] is None
            assert any(note.startswith("stop raised") for note in result.evidence()["retirement"]["annotations"])
            assert fakes[0].revoke_count == 1
        else:
            typed = result.typed_receipt()
            assert isinstance(typed, QuotaReceipt)
            assert typed.publication is None, "no capped log existed when the wall budget was already exhausted"
            assert quota["publication"] is None
            assert typed.reap_receipt is not None and typed.reap_receipt.clean is (reap == "clean")
            if reap == "unclean":
                assert typed.reap_receipt.surviving_pids == [4242]
                assert typed.reap_receipt.leftover_socket is True
            wire = result.receipt()
            loaded = load_worker_receipt_json(json.dumps(wire))
            assert isinstance(loaded, QuotaReceipt)
            assert loaded == typed
            assert loaded.to_dict() == wire
        stops = (fakes[0].stop_count, fakes[0].revoke_count)
        repeated = sup.run_payload_bounded(lease, ["true"], timeout=5.0, log_path=log)
        assert isinstance(repeated, WorkerRefusal)
        assert (slot.reaps, slot.generation) == (1, 1)
        assert (fakes[0].stop_count, fakes[0].revoke_count) == stops

    def test_invalid_output_limit_refused_at_claim(self):
        sup, *_ = _supervisor()
        with pytest.raises(ValueError):
            sup.claim("slot-1", output_limit_bytes=0)

    def test_quota_reap_with_raising_stop(self, tmp_path):
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=1024)
        fake = fakes[0]
        fake.raise_stop = True

        log = tmp_path / "spew.log"
        result = sup.run_payload_bounded(
            lease,
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 200000); sys.stdout.flush()"],
            timeout=30.0,
            log_path=log,
        )
        assert isinstance(result, WorkerObservation)
        assert result.quota()["kind"] == "output_size"
        assert result.control()["retirement"]["kind"] == "error"
        assert result.cleanup == "uncertain"
        assert "stop raised RuntimeError: stop seam" in result.evidence()["retirement"]["annotations"]
        assert result.receipt() is None             # never a clean-looking revocation receipt
        publication = result.quota()["publication"]
        assert publication["outcome"] == "published" and publication["effects"] is None
        assert publication["log_identity"] == _identity(log) and publication["verified_at_utc"]
        assert log.read_bytes() == b"x" * 1024
        assert fake.revoke_count == 1


# ── A quota breach over its capped log's publication (NF-1) ─────────────────

class TestQuotaBreachOverPublication:
    """NF-1: a quota breach is decided when it is seen.  Whatever then stops the
    capped log - its publication refused or failing, a failure after the
    publication, a failure ending the payload - the slot is still reaped
    (generation +1, runtime retired, the old lease refused) and the typed reap is
    the receipt, with that stop told in its detail in its own receipt's words.  An
    interruption after the breach still propagates, after the reap.  A stop before
    any breach, a per-call timeout and a clean publication behave as before."""

    _REFUSED = "payload log refused: evidence route refused: "

    @staticmethod
    def _relocating_judge(phase: str, evidence: Path, destination: Path) -> Tuple[Any, List[str]]:
        """A judge that renames ``evidence`` away once, immediately before the ``phase`` judgment."""
        real_judge = supervisor_module._EvidenceRoute.judge
        fired: List[str] = []

        def judge(route, judged):
            if judged == phase and not fired:
                fired.append(judged)
                os.rename(evidence, destination)
            real_judge(route, judged)

        return judge, fired

    @staticmethod
    def _raising_judge(phase: str, raised: BaseException) -> Tuple[Any, List[str]]:
        """A judge that raises ``raised`` once, instead of the ``phase`` judgment."""
        real_judge = supervisor_module._EvidenceRoute.judge
        fired: List[str] = []

        def judge(route, judged):
            if judged == phase and not fired:
                fired.append(judged)
                raise raised
            real_judge(route, judged)

        return judge, fired

    @staticmethod
    def _typed_reap(sup: Supervisor, lease: WorkerLease, result: Any, kind: str, fake: FakeRuntime) -> Dict[str, Any]:
        """The breach's typed reap, read from structure: the slot reaped once and the old lease dead."""
        assert isinstance(result, WorkerObservation) and result.kind == "quota", result
        quota = result.quota()
        assert quota["kind"] == kind and quota["generation_after"] == 1, quota
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime, slot.lease) == (1, 1, None, None)
        assert result.control()["reaped"] is True and result.cleanup == "complete"
        assert (fake.stop_count, fake.revoke_count) == (1, 0)
        refusal = sup.gate(lease)
        assert isinstance(refusal, WorkerRefusal), refusal
        assert refusal.reason == WorkerRefusalReason.GENERATION_MISMATCH.value
        typed = result.typed_receipt()
        assert isinstance(typed, QuotaReceipt) and typed.reap_receipt is not None and typed.reap_receipt.clean
        assert typed.detail == quota["detail"] == result.receipt()["detail"]
        return quota

    def test_failed_final_judgment_is_not_a_verified_quota_publication(self, tmp_path, monkeypatch):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        log = tmp_path / "capped.log"
        entered = []
        real = supervisor_module._EvidenceRoute._judge

        def judge(route, phase):
            if phase == "post_replace":
                entered.append((route.stage, _identity(log)))
                raise OSError(errno.EIO, "could not complete the final judgment")
            return real(route, phase)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "_judge", judge)
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        quota = self._typed_reap(sup, lease, result, "output_size", fakes[0])
        assert log.read_bytes() == _PAYLOAD[:8] and entered == [("post_replace", _identity(log))]
        pub = quota["publication"]
        assert pub == result.receipt()["publication"] and pub["outcome"] == "stopped"
        assert pub["log_identity"] is None and pub["verified_at_utc"] is None
        assert pub["effects"]["phase"] == "post_replace"
        assert [(e["kind"], e["identity"]) for e in pub["effects"]["surviving"]] == [("final_name", _identity(log))]

    @pytest.mark.parametrize("stop", ["pre_link", "link", "post_link", "after_publication", "untyped", "none"])
    def test_an_output_breach_reaps_whatever_its_publication_did(self, tmp_path, monkeypatch, stop):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        moved = tmp_path / "evidence-moved"
        log = evidence / "payload.log"
        real_link = supervisor_module.EvidenceGuard.link
        fired: List[str] = []
        state: Dict[str, Any] = {}
        with monkeypatch.context() as patch:
            if stop in ("pre_link", "post_link"):
                judge, fired = self._relocating_judge(stop, evidence, moved)
                patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            elif stop == "link":
                def link(guard, root, parent, reader, name, linked):
                    fired.append("link")
                    os.rename(evidence, moved)
                    return real_link(guard, root, parent, reader, name, linked)

                patch.setattr(supervisor_module.EvidenceGuard, "link", link)
            elif stop == "after_publication":
                state = TestBoundedReceiptTruth._fail_one_close_after(patch, sup, "reader", "post_replace")
            elif stop == "untyped":
                judge, fired = self._raising_judge("pre_link", RuntimeError("an untyped failure judging the log"))
                patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        quota = self._typed_reap(sup, lease, result, "output_size", fakes[0])
        assert (quota["observed"], quota["limit"]) == (len(_PAYLOAD), 8)
        # The quota publication channel: native null / published / stopped, mirrored on
        # the observation and stamped on the wire.
        publication = _published(result)
        assert result.receipt()["publication"] == publication
        assert result.typed_receipt().publication == publication
        effects = publication["effects"]
        breach = f"payload wrote {len(_PAYLOAD)} bytes"
        if stop == "none":
            # Control: the capped log publishes and the detail is the breach alone, as before.
            assert quota["detail"] == breach
            assert publication["outcome"] == "published" and effects is None
            assert publication["log_identity"] == _identity(log)
            assert publication["verified_at_utc"] is not None
            assert log.read_bytes() == _PAYLOAD[:8]
            return
        injected = state.get("failed") if stop == "after_publication" else fired
        assert injected == [{"after_publication": "reader", "untyped": "pre_link"}.get(stop, stop)], "not injected"
        header = {
            "pre_link": "route_relocated [phase=pre_link]",
            "link": "route_relocated [phase=link errno=ESTALE/116]",
            "post_link": "route_relocated [phase=post_link]",
            "after_publication": "route_io_error [phase=post_replace errno=EIO/5]",
            "untyped": "route_io_error [phase=pre_link]",
        }[stop]
        assert quota["detail"].startswith(f"{breach}; {self._REFUSED}{header} {log}: "), quota["detail"]
        # A stop at or after any effect is "stopped"; only the completed final judgment
        # (post_replace) yields the identity pair, and that is what distinguishes it.
        assert publication["outcome"] == "stopped" and effects is not None
        assert effects["pre_effect"] is False and effects["payload_started"] is True
        if stop in ("pre_link", "link", "untyped"):
            # Stopped before any name existed: nothing published, nothing left, and the detail says so.
            assert (effects["kind"], effects["phase"]) == {
                "pre_link": ("route_relocated", "pre_link"),
                "link": ("route_relocated", "link"),
                "untyped": ("route_io_error", "pre_link"),
            }[stop]
            assert publication["log_identity"] is None and publication["verified_at_utc"] is None
            assert quota["detail"].endswith("; the payload ran; this operation left nothing on the route")
            assert not log.exists() and (not moved.exists() or os.listdir(moved) == [])
        elif stop == "post_link":
            # The staging name is left where the move took it, and named; nothing removed it.
            assert (effects["kind"], effects["phase"]) == ("route_relocated", "post_link")
            assert publication["log_identity"] is None and publication["verified_at_utc"] is None
            [staging] = os.listdir(moved)
            assert staging.startswith(".vtcu-log-") and (moved / staging).read_bytes() == _PAYLOAD[:8]
            assert f"left in place, never removed: staging name {evidence / staging} (inode" in quota["detail"]
        else:
            # Published, then a close failed: the capped log stays published and the detail names its inode.
            identity = _identity(log)
            assert log.read_bytes() == _PAYLOAD[:8] and os.stat(log).st_nlink == 1
            assert f"the log was published: inode {identity[0]}:{identity[1]} passed" in quota["detail"]
            # Post-judgment stop: the pair says the final judgment completed, and it is
            # the written inode the surviving final name still names.
            assert (effects["kind"], effects["phase"]) == ("route_io_error", "post_replace")
            assert publication["log_identity"] == identity and publication["verified_at_utc"] is not None
            assert [(made["kind"], made["identity"]) for made in effects["surviving"]] == [("final_name", identity)]
            # NF-1: the retired runtime is never reused, the old lease is dead, and a
            # fresh claim builds a new envelope at the next generation.
            assert (fakes[0].stop_count, fakes[0].revoke_count) == (1, 0)
            fresh = _claimed(sup)
            assert fresh.generation == 1 and fakes[1].started
            assert sup._slot("slot-1").runtime is fakes[1]

    def test_a_wall_breach_reaps_when_its_publication_is_refused(self, tmp_path, monkeypatch):
        sup, fakes = TestRunPayloadBounded._real_clock_supervisor()
        _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup, ttl=3600.0, wall_limit=0.5)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        judge, fired = self._relocating_judge("pre_link", evidence, tmp_path / "evidence-moved")
        payload = [sys.executable, "-c", "import sys, time\nsys.stdout.write('wall')\nsys.stdout.flush()\ntime.sleep(20)"]
        started = time.monotonic()
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            result = sup.run_payload_bounded(lease, payload, timeout=60.0, log_path=evidence / "payload.log")
        assert time.monotonic() - started < 15.0, "killed at the wall limit, not the 20 s sleep"
        assert fired == ["pre_link"], "the relocation schedule did not execute"
        quota = self._typed_reap(sup, lease, result, "wall_time", fakes[0])
        assert quota["limit"] == 0.5 and quota["observed"] >= 0.5
        assert quota["detail"].startswith("payload exceeded the claim's wall limit mid-run: "), quota["detail"]
        assert f"; {self._REFUSED}route_relocated [phase=pre_link] {evidence / 'payload.log'}: " in quota["detail"]
        assert not (evidence / "payload.log").exists()
        publication = _published(result)
        assert publication["outcome"] == "stopped"
        assert publication["log_identity"] is None and publication["verified_at_utc"] is None
        assert (publication["effects"]["kind"], publication["effects"]["phase"]) == ("route_relocated", "pre_link")
        assert publication["effects"]["pre_effect"] is False and publication["effects"]["payload_started"] is True

    def test_a_failure_writing_the_breaching_chunk_cannot_hide_the_breach(self, tmp_path, monkeypatch):
        """The breach is recorded before the chunk that crosses the limit is written."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        real_leaf = sup._open_sink_leaf
        writes: List[int] = []

        class Full:
            def __init__(self, stream: Any) -> None:
                self._stream = stream

            def write(self, data: bytes) -> int:
                writes.append(len(data))
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

            def __getattr__(self, name: str) -> Any:
                return getattr(self._stream, name)

        log = tmp_path / "evidence" / "payload.log"
        with monkeypatch.context() as patch:
            patch.setattr(sup, "_open_sink_leaf", lambda *a: Full(real_leaf(*a)))
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        assert writes == [8], "the failing write was not the breaching chunk's"
        quota = self._typed_reap(sup, lease, result, "output_size", fakes[0])
        assert f"; {self._REFUSED}route_io_error [phase=payload errno=ENOSPC/28] {log}: " in quota["detail"]
        assert not log.exists()
        publication = _published(result)
        assert publication["outcome"] == "stopped" and publication["log_identity"] is None
        assert (publication["effects"]["kind"], publication["effects"]["phase"]) == ("route_io_error", "payload")
        assert publication["effects"]["errno"] == {"name": "ENOSPC", "number": errno.ENOSPC}

    def test_a_failure_ending_the_payload_after_the_breach_cannot_hide_it(self, tmp_path, monkeypatch):
        """The breach is recorded before the payload is killed and waited for."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        stalled: List[int] = []

        class SlowToEnd(subprocess.Popen):
            def wait(self, timeout=None):
                if timeout == 5 and not stalled:
                    stalled.append(self.pid)
                    raise subprocess.TimeoutExpired(self.args, timeout)
                return super().wait(timeout=timeout)

        log = tmp_path / "evidence" / "payload.log"
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module.subprocess, "Popen", SlowToEnd)
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        assert len(stalled) == 1, "the wait after the breach did not stall"
        quota = self._typed_reap(sup, lease, result, "output_size", fakes[0])
        assert f"; {self._REFUSED}route_io_error [phase=payload] {log}: TimeoutExpired: " in quota["detail"]
        assert not log.exists()
        publication = _published(result)
        assert publication["outcome"] == "stopped" and publication["log_identity"] is None
        assert (publication["effects"]["kind"], publication["effects"]["phase"]) == ("route_io_error", "payload")
        assert publication["effects"]["errno"] is None
        [owner] = sup._finalizations
        assert owner.finished and owner.process_settled  # the finishing owner still ended the payload

    def test_an_interruption_after_the_breach_propagates_after_the_reap(self, tmp_path, monkeypatch):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        interruption = KeyboardInterrupt("interrupted while the capped log was published")
        judge, fired = self._raising_judge("pre_link", interruption)
        log = tmp_path / "evidence" / "payload.log"
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            with pytest.raises(KeyboardInterrupt) as caught:
                sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        assert fired == ["pre_link"] and caught.value is interruption
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime, slot.lease) == (1, 1, None, None)
        assert fakes[0].stop_count == 1
        refused = sup.gate(lease)
        assert isinstance(refused, WorkerRefusal) and refused.reason == WorkerRefusalReason.GENERATION_MISMATCH.value
        [owner] = sup._finalizations
        assert owner.stop is interruption
        assert isinstance(owner.outcome, WorkerObservation) and owner.outcome.quota()["kind"] == "output_size"
        assert owner.outcome.quota()["detail"] == f"payload wrote {len(_PAYLOAD)} bytes"
        assert any("outcome=WorkerObservation(kind='quota'" in note for note in caught.value.__notes__)
        assert not log.exists()

    @staticmethod
    def _interrupted_reap_supervisor(second: BaseException) -> Tuple[Supervisor, List[FakeRuntime], List[bool]]:
        """A supervisor whose runtime's stop raises ``second`` once while armed (the reap's own interruption).

        The caller disarms it in ``finally``: a stop made later - the teardown's
        shutdown, where no reap ran - is never interrupted by this stand-in.
        """
        created: List[FakeRuntime] = []
        armed = [True]

        class InterruptedStop(FakeRuntime):
            def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
                if armed:
                    armed.clear()
                    self.stop_count += 1
                    raise second
                return super().stop(kill_timeout=kill_timeout)

        def factory(spec: WorkerSpec) -> FakeRuntime:
            created.append(InterruptedStop(spec))
            return created[-1]

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=factory, wiper=lambda r: None,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        return sup, created, armed

    def test_the_original_interruption_outranks_an_interrupted_reap(self, tmp_path, monkeypatch):
        """I+Q: the interruption that stopped the capped log is raised; the reap's is noted on it."""
        first = KeyboardInterrupt("interrupted while the capped log was published")
        second = KeyboardInterrupt("interrupted while the slot was reaped")
        sup, created, armed = self._interrupted_reap_supervisor(second)
        lease = _claimed(sup, output_limit_bytes=8)
        judge, fired = self._raising_judge("pre_link", first)
        try:
            with monkeypatch.context() as patch:
                patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
                with pytest.raises(KeyboardInterrupt) as caught:
                    sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                            log_path=tmp_path / "evidence" / "payload.log")
        finally:
            armed.clear()
        assert fired == ["pre_link"] and caught.value is first
        assert created[0].stop_count == 1
        assert any(note == "the quota reap after the breach raised KeyboardInterrupt: interrupted while the slot "
                   "was reaped" for note in caught.value.__notes__), caught.value.__notes__
        # The reap's retirement was published before its own interruption propagated: the lease is dead.
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.runtime) == (1, None)
        assert isinstance(sup.gate(lease), WorkerRefusal)

    def test_an_interrupted_reap_after_a_refused_publication_carries_the_refusal(self, tmp_path, monkeypatch):
        """E then Q: the reap's interruption goes out as it always did, with the refusal told on it."""
        second = KeyboardInterrupt("interrupted while the slot was reaped")
        sup, created, armed = self._interrupted_reap_supervisor(second)
        lease = _claimed(sup, output_limit_bytes=8)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        judge, fired = self._relocating_judge("pre_link", evidence, tmp_path / "evidence-moved")
        try:
            with monkeypatch.context() as patch:
                patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
                with pytest.raises(KeyboardInterrupt) as caught:
                    sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                            log_path=evidence / "payload.log")
        finally:
            armed.clear()
        assert fired == ["pre_link"] and caught.value is second
        assert any(note.startswith(f"{self._REFUSED}route_relocated [phase=pre_link]")
                   for note in caught.value.__notes__), caught.value.__notes__
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.runtime) == (1, None) and created[0].stop_count == 1
        assert isinstance(sup.gate(lease), WorkerRefusal)

    def test_a_stale_breach_with_a_refused_publication_never_retires_the_replacement(self, tmp_path, monkeypatch):
        sup, clock, fakes, _ = _supervisor()
        go = tmp_path / "go"
        payload = [
            sys.executable, "-c",
            "import os, sys, time\n"
            f"while not os.path.exists({str(go)!r}):\n"
            "    time.sleep(0.01)\n"
            "sys.stdout.write('x' * 5000)\n",
        ]
        first = _claimed(sup, ttl=10.0, output_limit_bytes=1000)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        judge, fired = self._relocating_judge("pre_link", evidence, tmp_path / "evidence-moved")
        box: Dict[str, Any] = {}
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            runner = _in_thread(
                lambda: sup.run_payload_bounded(first, payload, timeout=60.0, log_path=evidence / "out.log"),
                box, "result",
            )
            time.sleep(0.1)
            clock.advance(11.0)
            second = _claimed(sup, ttl=10.0)
            slot = sup._slot("slot-1")
            assert fakes[0].stop_count == 1 and slot.runtime is fakes[1]
            generation = slot.generation
            go.touch()                               # the expired lease's payload now breaches
            runner.join(10.0)
        assert fired == ["pre_link"], "the relocation schedule did not execute"
        receipt = box["result"]
        assert isinstance(receipt, WorkerObservation) and receipt.quota()["kind"] == "output_size", receipt
        assert receipt.control() == {"reaped": False, "retirement": None}   # its envelope was already retired
        assert receipt.receipt()["reap_receipt"] is None
        assert receipt.quota()["generation_after"] == generation
        assert f"; {self._REFUSED}route_relocated [phase=pre_link]" in receipt.quota()["detail"]
        publication = _published(receipt)
        assert publication["outcome"] == "stopped" and publication["log_identity"] is None
        assert (publication["effects"]["kind"], publication["effects"]["phase"]) == ("route_relocated", "pre_link")
        assert slot.runtime is fakes[1] and fakes[1].stop_count == 0 and slot.generation == generation
        assert sup.gate(second) is None

    def test_after_a_breach_with_a_refused_publication_the_old_lease_is_dead_everywhere(self, tmp_path, monkeypatch):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        judge, fired = self._relocating_judge("pre_link", evidence, tmp_path / "evidence-moved")
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                             log_path=evidence / "payload.log")
        assert fired == ["pre_link"]
        self._typed_reap(sup, lease, result, "output_size", fakes[0])
        publication = _published(result)
        assert publication["outcome"] == "stopped" and publication["log_identity"] is None
        assert (publication["effects"]["kind"], publication["effects"]["phase"]) == ("route_relocated", "pre_link")
        assert (fakes[0].stop_count, fakes[0].revoke_count) == (1, 0), "the retired runtime is stopped exactly once"
        again = tmp_path / "ran-again"
        refusals = (
            sup.gate(lease),
            sup.heartbeat(lease, ttl=60.0),
            sup.run_payload_bounded(lease, _writer_argv(again), timeout=30.0, log_path=tmp_path / "again" / "x.log"),
            sup.run_payload(lease, ["probe"], timeout=5.0),
        )
        assert all(isinstance(refused, WorkerRefusal) for refused in refusals), refusals
        assert not again.exists() and not (tmp_path / "again").exists() and fakes[0].runs == []
        fresh = _claimed(sup)
        assert fresh.generation == 1 and fresh.lease_id != lease.lease_id and fakes[1].started
        assert sup.gate(fresh) is None

    def test_a_refused_publication_and_a_failed_command_close_are_both_told_in_order(self, tmp_path, monkeypatch):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        built = _unclosable(fakes[0], RuntimeError("close seam"))
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        judge, fired = self._relocating_judge("pre_link", evidence, tmp_path / "evidence-moved")
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                             log_path=evidence / "payload.log")
        assert fired == ["pre_link"] and [command.closes for command in built] == [1]
        quota = self._typed_reap(sup, lease, result, "output_size", fakes[0])
        detail = quota["detail"]
        told = detail.index(f"; {self._REFUSED}route_relocated [phase=pre_link]")
        closing = detail.index(f"; {supervisor_module.COMMAND_NOT_CLOSED}: RuntimeError: close seam")
        assert detail.startswith(f"payload wrote {len(_PAYLOAD)} bytes; ") and told < closing
        publication = _published(result)
        assert publication["outcome"] == "stopped" and publication["log_identity"] is None
        assert (publication["effects"]["kind"], publication["effects"]["phase"]) == ("route_relocated", "pre_link")

    # ── Controls: no breach, no reap (unchanged behaviour) ──

    def test_control_a_refused_publication_without_a_breach_reaps_nothing(self, tmp_path, monkeypatch):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        judge, fired = self._relocating_judge("pre_link", evidence, tmp_path / "evidence-moved")
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                             log_path=evidence / "payload.log")
        assert fired == ["pre_link"]
        partial = _partial(result, "route_relocated", "pre_link", ran=True)
        # v3: no finishing step failed, so the list is explicitly empty - never null,
        # and no publication means no completed block exists.
        assert partial.finalization == []
        assert partial.completed is None and "completed" not in partial.to_dict()
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime) == (0, 0, fakes[0]) and fakes[0].stop_count == 0
        assert sup.gate(lease) is None

    def test_control_a_failed_write_without_a_breach_reaps_nothing(self, tmp_path, monkeypatch):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        real_leaf = sup._open_sink_leaf

        class Full:
            def __init__(self, stream: Any) -> None:
                self._stream = stream

            def write(self, data: bytes) -> int:
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

            def __getattr__(self, name: str) -> Any:
                return getattr(self._stream, name)

        with monkeypatch.context() as patch:
            patch.setattr(sup, "_open_sink_leaf", lambda *a: Full(real_leaf(*a)))
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                             log_path=tmp_path / "evidence" / "payload.log")
        partial = _partial(result, "route_io_error", "payload", ran=True)
        assert partial.effects["errno"] == {"name": "ENOSPC", "number": errno.ENOSPC}
        assert partial.finalization == [] and partial.completed is None
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime) == (0, 0, fakes[0]) and fakes[0].stop_count == 0
        assert sup.gate(lease) is None

    def test_control_a_per_call_timeout_with_a_refused_publication_reaps_nothing(self, tmp_path, monkeypatch):
        """M6 kept: a per-call timeout is not a breach, so a refused publication stays its partial."""
        sup, fakes = TestRunPayloadBounded._real_clock_supervisor()
        _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup, ttl=3600.0, wall_limit=1800.0)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        judge, fired = self._relocating_judge("pre_link", evidence, tmp_path / "evidence-moved")
        payload = [sys.executable, "-c", "print('started', flush=True); import time; time.sleep(20)"]
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            result = sup.run_payload_bounded(lease, payload, timeout=0.5, log_path=evidence / "payload.log")
        assert fired == ["pre_link"]
        _partial(result, "route_relocated", "pre_link", ran=True)
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps) == (0, 0) and fakes[0].stop_count == 0
        assert not isinstance(sup.gate(lease), WorkerRefusal)
        assert sup.release(lease) is True


class _InertPayloadProcess:
    """A stand-in payload process for the tear seams: the bytes wait in a pipe, nothing is executed.

    ``read1`` hands them to the capped log and EOF ends the payload; ``poll``,
    ``wait`` and ``stdout.close`` are what completion settling uses.  ``kill`` is
    the seam where the supervisor just recorded a quota breach: ``hook`` runs
    there once, so a test arms its next interruption without depending on a
    private call order.  No child ever exists and no argv is run.
    """

    def __init__(self, output: bytes, hook: Optional[Any] = None) -> None:
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, output)
        finally:
            os.close(write_fd)
        self.stdout: Optional[Any] = os.fdopen(read_fd, "rb")
        self.returncode: Optional[int] = None
        self.hook = hook
        self.kills = 0
        self.waits = 0

    def poll(self) -> Optional[int]:
        return self.returncode

    def kill(self) -> None:
        self.kills += 1
        hook, self.hook = self.hook, None
        if hook is not None:
            hook()
        if self.returncode is None:
            self.returncode = -9

    def wait(self, timeout: Optional[float] = None) -> int:
        self.waits += 1
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class TestBreachReapInterruption:
    """A detected breach is not lost to an interruption that lands before the reap.

    Earlier an interruption delivered while the reap's slot
    lock was acquired propagates before ``_quota_reap``: no generation bump, the
    runtime still installed and the old lease still admitted - usable authority
    after a detected breach.  These tests drive the same public call over an
    inert stand-in payload (no exec) and a stand-in runtime, tag one interruption
    per seam (modelled at the slot lock's entry - a transient raise, never a
    kernel-blocked SIGINT), prove the seam executed, and read the exact
    lifecycle state: generation, reap count, runtime and lease identity,
    stop/revoke counts and ledger membership.  Inside the interruption seam each
    test also records, non-effectfully, what authority still answers: ``gate``
    of the breaching lease must already refuse while the exact runtime is still
    in the ledger and its stop unstarted - a fence before physical teardown.
    Already covered edges are reused, not
    restated: an interrupted publication, an interrupted reap after a
    publication, and the stale-lease non-retirement case in
    ``TestQuotaBreachOverPublication``.  Every row records its scalars as a JUnit
    property before asserting, so a passing row still carries its evidence.

    The seam is armed where the supervisor recorded the breach (the payload's
    kill), so the acquisition it faults is the retirement's: log publication
    takes no slot lock, and the first acquisition after that point is the
    ``_quota_reap`` path (or the reserved finisher's discharge of it).  The
    snapshot proves the operation was still in flight (``operations == 1``) and
    the breach already fenced (``gate`` refused).
    """

    @staticmethod
    def _stand_ins(
        patch: Any, sup: Supervisor, lease: WorkerLease, interruptions: List[BaseException],
    ) -> Tuple[Dict[str, Any], List[Any]]:
        """Install the inert payload (armed at the breach's kill) and the tagged slot-lock seam.

        The seam is the slot lock's own ``__enter__``: the first acquisition
        after a breach was recorded - the retirement's - records,
        non-effectively, the authority that still answers (``gate`` of the
        breaching lease) and the exact runtime/stop ledger, then raises the next
        queued tagged failure; a further attempt (the completion owner's
        discharge, or a retry) raises the next one, and once the queue is empty
        every acquisition takes the real lock.  The queued tags are
        interruptions, except in the defensive-limit row, where they are
        ordinary exceptions.  These are modelled acquisition failures (a
        transient raise before the lock is taken), not a kernel-blocked SIGINT:
        no signal is scheduled or delivered.  The runtime's stop records whether
        it ran under the lock.
        """
        state: Dict[str, Any] = {
            "armed": False, "raised": 0, "interruptions": list(interruptions),
            "snapshot": None, "runtime": None, "stages": [],
        }
        processes: List[_InertPayloadProcess] = []
        stopped_under: List[bool] = []
        slot_lock = sup._slot_locks["slot-1"]
        real_enter = supervisor_module.CustodyLock.__enter__
        real_stop = FakeRuntime.stop

        def snapshot() -> None:
            # Inside the seam: record, never assert (the predecessor must reach the
            # end of the call so its row is readable), and never let the instrument
            # change what is measured.  The runtime identity is the one the breach
            # was recorded against, captured before the reap could detach it.
            try:
                slot = sup._slot("slot-1")
                runtime = state["runtime"]
                state["snapshot"] = {
                    "gate": sup.gate(lease),
                    "slot_runtime": slot.runtime,
                    "runtime": runtime,
                    "generation": slot.generation,
                    "reaps": slot.reaps,
                    "lease": slot.lease,
                    "in_ledger": runtime is not None and id(runtime) in sup._ledger,
                    "stop_record": sup._stop_record(runtime),
                    "operations": slot.operations,
                }
            except BaseException as failed:          # noqa: BLE001 - the instrument never changes the outcome
                state["snapshot"] = {"error": failed}

        def enter(lock: Any) -> Any:
            if lock is slot_lock and state["armed"]:
                state["armed"] = False                    # spent: a nested gate acquisition is no seam
                if state["interruptions"]:
                    tag = state["interruptions"].pop(0)
                    state["raised"] += 1
                    who = "main" if threading.current_thread() is threading.main_thread() else "owner"
                    state["stages"].append(f"{who}:{type(tag).__name__}")
                    if state["raised"] == 1:
                        snapshot()
                    state["armed"] = bool(state["interruptions"])
                    raise tag
            return real_enter(lock)

        def stop(runtime: Any, *, kill_timeout: float = 5.0) -> Any:
            stopped_under.append(slot_lock._is_owned())
            state["stages"].append("stop-locked" if slot_lock._is_owned() else "stop-unlocked")
            return real_stop(runtime, kill_timeout=kill_timeout)

        def arm() -> None:
            state["runtime"] = sup._slot("slot-1").runtime
            state["armed"] = True

        def launch(argv: Any, **kwargs: Any) -> Any:
            processes.append(_InertPayloadProcess(_PAYLOAD, arm))
            return processes[-1]

        patch.setattr(supervisor_module.CustodyLock, "__enter__", enter)
        patch.setattr(FakeRuntime, "stop", stop)
        patch.setattr(supervisor_module.subprocess, "Popen", launch)
        state["stopped_under"] = stopped_under
        return state, processes

    @staticmethod
    def _fenced_at_seam(state: Dict[str, Any], fake: Any) -> Dict[str, Any]:
        """The seam's snapshot: new authority already refused, the exact runtime still owned, not retired."""
        snapshot = state["snapshot"]
        assert isinstance(snapshot, dict) and "error" not in snapshot, f"seam snapshot: {snapshot}"
        assert snapshot["runtime"] is fake, f"the seam named another runtime: {snapshot}"
        assert snapshot["in_ledger"] is True, f"the exact runtime left the ledger before its reap: {snapshot}"
        assert snapshot["operations"] == 1, f"the seam was not inside the breaching operation: {snapshot}"
        verdict = snapshot["gate"]
        assert isinstance(verdict, WorkerRefusal), f"new authority not yet fenced at the seam: {verdict!r} {snapshot}"
        return snapshot

    @staticmethod
    def _verdict(value: Any) -> str:
        """A stable, non-sensitive spelling of a gate answer."""
        if isinstance(value, WorkerRefusal):
            return f"refused:{value.reason}"
        return "admitted" if value is None else f"returned:{type(value).__name__}"

    @staticmethod
    def _record_observation(
        record_property: Any, sup: Supervisor, lease: WorkerLease, fake: Any, state: Dict[str, Any],
        *, owner: Any, raised: Optional[BaseException],
    ) -> Dict[str, Any]:
        """Retain the row's scalars as a JUnit property before any assertion, on either arm.

        Nothing identifying is recorded - no path, lease ID, key or receipt body -
        only the seam order, the fence answer and the lifecycle counters, so the
        predecessor's row and the successor's can be compared directly.
        """
        slot = sup._slot("slot-1")
        snapshot = state["snapshot"] if isinstance(state["snapshot"], dict) else {}
        observation = {
            "seam_raised": state["raised"],
            "stages": list(state["stages"]),
            "seam_gate": None if "gate" not in snapshot else TestBreachReapInterruption._verdict(snapshot["gate"]),
            "seam_runtime_exact": None if "runtime" not in snapshot else snapshot["runtime"] is fake,
            "seam_slot_runtime_exact": None if "slot_runtime" not in snapshot else snapshot["slot_runtime"] is fake,
            "seam_in_ledger": snapshot.get("in_ledger"),
            "seam_stop_claimed": None if "stop_record" not in snapshot else snapshot["stop_record"] is not None,
            "seam_generation": snapshot.get("generation"),
            "seam_reaps": snapshot.get("reaps"),
            "seam_operations": snapshot.get("operations"),
            "generation": slot.generation,
            "reaps": slot.reaps,
            "slot_runtime_exact": slot.runtime is fake,
            "lease_installed": slot.lease is not None,
            "operations": slot.operations,
            "stop_count": fake.stop_count,
            "revoke_count": fake.revoke_count,
            "ledger_exact": id(fake) in sup._ledger,
            "stop_claimed": sup._stop_record(fake) is not None,
            "gate": TestBreachReapInterruption._verdict(sup.gate(lease)),
            "owner_outcome": None if owner is None or owner.outcome is None else getattr(owner.outcome, "kind", None),
            "owner_stop": None if owner is None or owner.stop is None else type(owner.stop).__name__,
            "owner_settled": None if owner is None else bool(owner.process_settled),
            "raised": None if raised is None else type(raised).__name__,
            "stopped_under_lock": list(state["stopped_under"]),
        }
        record_property("nf1_observation", json.dumps(observation, sort_keys=True))
        return observation

    @staticmethod
    def _reaped_once(sup: Supervisor, lease: WorkerLease, fake: FakeRuntime) -> Any:
        """The breach's retirement, read from state: one clean stop, generation 1, the old lease dead."""
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime, slot.lease) == (1, 1, None, None), (
            slot.generation, slot.reaps, slot.runtime, slot.lease,
        )
        assert (fake.stop_count, fake.revoke_count) == (1, 0)
        assert id(fake) not in sup._ledger                       # a clean retirement leaves the ledger
        refused = sup.gate(lease)
        assert isinstance(refused, WorkerRefusal), refused
        assert refused.reason == WorkerRefusalReason.GENERATION_MISMATCH.value
        [owner] = sup._finalizations
        assert owner.runtime is fake                             # the operation ran in the retired envelope
        return owner

    def test_an_interruption_while_the_reap_lock_is_acquired_still_reaps_the_breach(
        self, tmp_path, monkeypatch, record_property,
    ):
        """Discriminating: without the fix, generation 0, the runtime installed and the lease admitted survive."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        interruption = KeyboardInterrupt("interrupted acquiring the slot lock for the breach reap")
        with monkeypatch.context() as patch:
            state, processes = self._stand_ins(patch, sup, lease, [interruption])
            with pytest.raises(KeyboardInterrupt) as caught:
                sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                        log_path=tmp_path / "evidence" / "payload.log")
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, fakes[0], state, owner=owner, raised=caught.value)
        assert state["raised"] == 1, "the slot-lock seam was not reached: nothing was proven"
        assert caught.value is interruption
        self._fenced_at_seam(state, fakes[0])
        owner = self._reaped_once(sup, lease, fakes[0])
        assert owner.stop is interruption
        assert state["stopped_under"] == [True], "the retirement was not made under the slot's lock"
        assert isinstance(owner.outcome, WorkerObservation) and owner.outcome.kind == "quota"
        assert owner.outcome.quota()["detail"] == f"payload wrote {len(_PAYLOAD)} bytes"
        assert processes[0].kills == 1 and processes[0].waits >= 1    # the breach ended the payload, once
        assert owner.process_settled

    def test_the_publication_interruption_keeps_precedence_over_the_reap_lock_seam(
        self, tmp_path, monkeypatch, record_property,
    ):
        """Two interruptions: the first is delivered; the one the reap's lock acquisition raised is not."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        first = KeyboardInterrupt("interrupted while the capped log was published")
        second = KeyboardInterrupt("interrupted acquiring the slot lock for the breach reap")
        judge, fired = TestQuotaBreachOverPublication._raising_judge("pre_link", first)
        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", judge)
            state, _ = self._stand_ins(patch, sup, lease, [second])
            with pytest.raises(KeyboardInterrupt) as caught:
                sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                        log_path=tmp_path / "evidence" / "payload.log")
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, fakes[0], state, owner=owner, raised=caught.value)
        assert fired == ["pre_link"] and state["raised"] == 1
        assert caught.value is first
        self._fenced_at_seam(state, fakes[0])
        owner = self._reaped_once(sup, lease, fakes[0])
        assert owner.stop is first
        assert state["stopped_under"] == [True], "the retirement was not made under the slot's lock"
        assert isinstance(owner.outcome, WorkerObservation) and owner.outcome.kind == "quota"

    def test_the_reap_lock_interruption_outranks_the_reap_s_own_interruption(
        self, tmp_path, monkeypatch, record_property,
    ):
        """I+Q with the first interruption at the lock: the first is delivered, the reap's is noted.

        The runtime's own stop is interrupted, so its retirement is published as
        interrupted: the generation still advances, the lease dies, the runtime
        leaves the slot under an uncertain cleanup obligation, and revocation is
        attempted - no usable authority survives either interruption.
        """
        third = KeyboardInterrupt("interrupted while the slot was reaped")
        sup, runtimes, armed = TestQuotaBreachOverPublication._interrupted_reap_supervisor(third)
        lease = _claimed(sup, output_limit_bytes=8)
        first = KeyboardInterrupt("interrupted acquiring the slot lock for the breach reap")
        try:
            with monkeypatch.context() as patch:
                state, _ = self._stand_ins(patch, sup, lease, [first])
                with pytest.raises(KeyboardInterrupt) as caught:
                    sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                            log_path=tmp_path / "evidence" / "payload.log")
        finally:
            armed.clear()
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, runtimes[0], state, owner=owner, raised=caught.value)
        assert state["raised"] == 1 and caught.value is first
        self._fenced_at_seam(state, runtimes[0])
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime, slot.lease) == (1, 1, None, None)
        assert (runtimes[0].stop_count, runtimes[0].revoke_count) == (1, 1)
        assert id(runtimes[0]) in sup._ledger                    # unclean: the runtime is kept, owed
        obligations = sup.outcome_load("slot-1")["obligations"].values()
        assert any(entry["state"] == "uncertain" for entry in obligations)
        refused = sup.gate(lease)
        assert isinstance(refused, WorkerRefusal) and refused.reason == WorkerRefusalReason.GENERATION_MISMATCH.value
        [owner] = sup._finalizations
        assert owner.stop is first and owner.process_settled
        assert any("the quota reap after the breach raised" in note for note in first.__notes__), first.__notes__

    def test_an_ordinary_stop_failure_never_outranks_the_reap_lock_interruption(
        self, tmp_path, monkeypatch, record_property,
    ):
        """Priority: an ordinary failure at the secondary seam (the runtime's stop) is told, not raised.

        The reap still runs - under the slot's lock - and its unclean retirement
        is published (generation 1, runtime detached, revocation attempted, the
        exact runtime kept under an uncertain obligation), the detail says so,
        and the interruption from the lock acquisition is the one delivered.
        """
        first = KeyboardInterrupt("interrupted acquiring the slot lock for the breach reap")
        sup, _, fakes, _ = _supervisor(raise_stop=True)
        lease = _claimed(sup, output_limit_bytes=8)
        with monkeypatch.context() as patch:
            state, _ = self._stand_ins(patch, sup, lease, [first])
            with pytest.raises(KeyboardInterrupt) as caught:
                sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                        log_path=tmp_path / "evidence" / "payload.log")
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, fakes[0], state, owner=owner, raised=caught.value)
        assert state["raised"] == 1 and caught.value is first
        self._fenced_at_seam(state, fakes[0])
        assert state["stopped_under"] == [True], "the failing stop was not attempted under the slot's lock"
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime, slot.lease) == (1, 1, None, None)
        assert (fakes[0].stop_count, fakes[0].revoke_count) == (0, 1)     # raised before returning; revoked once
        assert id(fakes[0]) in sup._ledger                                 # unclean: kept under its obligation
        obligations = sup.outcome_load("slot-1")["obligations"].values()
        assert any(entry["state"] == "uncertain" for entry in obligations)
        [owner] = sup._finalizations
        assert owner.stop is first
        assert isinstance(owner.outcome, WorkerObservation) and owner.outcome.kind == "quota"
        detail = owner.outcome.quota()["detail"]
        assert detail.startswith(f"payload wrote {len(_PAYLOAD)} bytes; the reap was not clean (error:"), detail

    def test_a_second_pre_stop_interruption_is_not_a_reason_to_leave_the_runtime_live(
        self, tmp_path, monkeypatch, record_property,
    ):
        """Both pre-stop attempts interrupted: the finisher keeps acquiring to the unclaimed stop.

        The caller's reap acquisition and the finisher's first discharge
        acquisition are each interrupted.  The finisher retains the first
        interruption, notes the second and acquires again to make the one
        still-unclaimed stop: generation +1, the runtime retired once, the lease
        dead, I1 delivered with I2 noted - a live runtime is never returned.
        """
        first = KeyboardInterrupt("interrupted acquiring the slot lock for the breach reap")
        second = KeyboardInterrupt("interrupted acquiring the slot lock for the owner's discharge")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        with monkeypatch.context() as patch:
            state, _ = self._stand_ins(patch, sup, lease, [first, second])
            with pytest.raises(KeyboardInterrupt) as caught:
                sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                        log_path=tmp_path / "evidence" / "payload.log")
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, fakes[0], state, owner=owner, raised=caught.value)
        assert state["raised"] == 2, f"both pre-stop seams were not reached: {state['raised']}"
        assert caught.value is first
        self._fenced_at_seam(state, fakes[0])
        owner = self._reaped_once(sup, lease, fakes[0])      # one stop, generation 1, the old lease dead
        assert owner.stop is first
        assert state["stopped_under"] == [True]              # the one stop was made under the slot's lock
        assert any("interrupted acquiring the slot lock for the owner's discharge" in note
                   for note in first.__notes__), first.__notes__
        assert isinstance(owner.outcome, WorkerObservation) and owner.outcome.kind == "quota"
        assert owner.outcome.quota()["detail"] == f"payload wrote {len(_PAYLOAD)} bytes"

    def test_a_repeated_ordinary_pre_stop_failure_retains_the_fence_until_a_real_retirement(
        self, tmp_path, monkeypatch, record_property,
    ):
        """Two ordinary acquisition failures before the stop was claimed: the defensive limit holds.

        Unlike a second interruption, which the finisher keeps retrying through
        to the unclaimed stop, an ordinary failure on both attempts leaves the
        exact runtime installed and unclaimed: no fictional generation or stop,
        the breaching lease refused, and neither a heartbeat nor a new dispatch
        reaches even the command builder.  A returned lease and a real reset then
        retire that exact runtime once - 0 -> 1 only then.
        """
        first = RuntimeError("storage refused acquiring the slot lock for the breach reap")
        second = RuntimeError("storage refused acquiring the slot lock for the owner's discharge")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        with monkeypatch.context() as patch:
            state, _ = self._stand_ins(patch, sup, lease, [first, second])
            with pytest.raises(RuntimeError) as caught:
                sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                        log_path=tmp_path / "evidence" / "payload.log")
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, fakes[0], state, owner=owner, raised=caught.value)
        assert state["raised"] == 2, f"the repeated seam was not reached twice: {state['raised']}"
        assert caught.value is first
        self._fenced_at_seam(state, fakes[0])
        assert state["stopped_under"] == []
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime) == (0, 0, fakes[0])   # no fictional reap or stop
        assert isinstance(sup.gate(lease), WorkerRefusal)                        # stale dispatch stays invalid
        assert (fakes[0].stop_count, fakes[0].revoke_count) == (0, 0)
        assert id(fakes[0]) in sup._ledger and sup._stop_record(fakes[0]) is None
        assert owner is not None and owner.stop is first
        # The fence admits no new work - not even an inert command builder is reached.
        built = _counting(fakes[0])
        assert isinstance(sup.heartbeat(lease, ttl=60.0), WorkerRefusal)
        refused = sup.run_payload_bounded(
            lease, ["inert-payload"], timeout=5.0, log_path=tmp_path / "stale" / "payload.log",
        )
        assert isinstance(refused, WorkerRefusal) and built == []
        # Recovery: return the stale lease (no execution on it), then a real reset retires the
        # exact runtime once, and only now does the generation move 0 -> 1.
        assert sup.release(lease) is True
        recovered = sup.reset("slot-1")
        recovery_slot = sup._slot("slot-1")
        recovery = {
            "recovered": recovered.kind if isinstance(recovered, WorkerObservation) else type(recovered).__name__,
            "stop_count": fakes[0].stop_count,
            "revoke_count": fakes[0].revoke_count,
            "ledger_exact": id(fakes[0]) in sup._ledger,
            "generation": recovery_slot.generation,
            "slot_runtime_exact": len(fakes) > 1 and recovery_slot.runtime is fakes[1],
            "next_started": len(fakes) > 1 and bool(fakes[1].started),
            "gate": self._verdict(sup.gate(lease)),
        }
        record_property("nf1_recovery", json.dumps(recovery, sort_keys=True))
        assert isinstance(recovered, WorkerObservation) and recovered.kind == "envelope", recovered
        assert (fakes[0].stop_count, fakes[0].revoke_count) == (1, 0)
        assert id(fakes[0]) not in sup._ledger
        slot = sup._slot("slot-1")
        assert slot.generation == 1 and slot.runtime is fakes[1] and fakes[1].started
        assert isinstance(sup.gate(lease), WorkerRefusal)                         # the old lease stays dead

    def test_an_interruption_at_delivery_after_the_committed_reap_changes_nothing(
        self, tmp_path, monkeypatch, record_property,
    ):
        """After the retirement is committed, an interruption at delivery adds nothing.

        The payload breaches and the reap commits once; the calling thread is
        then interrupted as it receives the outcome.  There is no second stop,
        no second generation bump and no reconstructed ``reaped: false`` view:
        the committed quota observation stays the operation's outcome, with its
        genuine reap receipt, and only the exception changes.
        """
        interruption = KeyboardInterrupt("interrupted receiving the committed quota outcome")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        returned: List[Any] = []
        real_await = sup._await_finalization
        fired: List[bool] = []

        def await_then_interrupt(dispatched: Any) -> Any:
            outcome = real_await(dispatched)                  # the finisher completed: the retirement is committed
            returned.append(outcome)
            if not fired:
                fired.append(True)
                raise interruption                            # a delivery-boundary interruption, after the commit
            return outcome

        with monkeypatch.context() as patch:
            state, _ = self._stand_ins(patch, sup, lease, [])
            patch.setattr(sup, "_await_finalization", await_then_interrupt)
            with pytest.raises(KeyboardInterrupt) as caught:
                sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                        log_path=tmp_path / "evidence" / "payload.log")
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, fakes[0], state, owner=owner, raised=caught.value)
        assert state["raised"] == 0 and state["snapshot"] is None
        assert caught.value is interruption
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime, slot.lease) == (1, 1, None, None)   # one bump, no replay
        assert (fakes[0].stop_count, fakes[0].revoke_count) == (1, 0)                          # one stop, no replay
        assert id(fakes[0]) not in sup._ledger
        assert state["stopped_under"] == [True]
        assert owner is not None and owner.stop is None and owner.delivered
        assert isinstance(owner.outcome, WorkerObservation) and owner.outcome.kind == "quota"
        assert owner.outcome.control()["reaped"] is True          # never a reconstructed reaped:false view
        assert owner.outcome.receipt()["reap_receipt"] is not None
        assert returned == [owner.outcome]
        assert isinstance(sup.gate(lease), WorkerRefusal)

    @pytest.mark.parametrize("interrupted", [False, True], ids=["clean", "stop-interrupted"])
    def test_a_wall_exhausted_before_dispatch_reaps_without_a_log(
        self, tmp_path, monkeypatch, record_property, interrupted,
    ):
        """The changed pre-dispatch branch: the quota is spent before any payload runs.

        The reap runs inside admission's lock with no launch and no log.  A clean
        one returns the typed wall receipt (``wall limit exhausted before
        dispatch``, generation +1, lease dead); an interruption at that reap's
        stop still publishes the retirement first and revokes - no usable
        authority either way, and no payload is ever started.
        """
        stop = KeyboardInterrupt("interrupted while the pre-dispatch reap stopped the slot")
        if interrupted:
            sup, runtimes, armed = TestQuotaBreachOverPublication._interrupted_reap_supervisor(stop)
        else:
            sup, _, runtimes, _ = _supervisor()
            armed = None
        lease = _claimed(sup, ttl=3600.0, wall_limit=0)
        try:
            with monkeypatch.context() as patch:
                state, processes = self._stand_ins(patch, sup, lease, [])
                if interrupted:
                    with pytest.raises(KeyboardInterrupt) as caught:
                        sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                                log_path=tmp_path / "evidence" / "payload.log")
                else:
                    result = sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                                     log_path=tmp_path / "evidence" / "payload.log")
        finally:
            if armed is not None:
                armed.clear()
        raised = caught.value if interrupted else None
        assert processes == []                                    # nothing was launched
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, runtimes[0], state, owner=owner, raised=raised)
        assert state["raised"] == 0 and state["snapshot"] is None  # the lock seam is not on this branch
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime, slot.lease) == (1, 1, None, None)
        assert isinstance(sup.gate(lease), WorkerRefusal)
        if interrupted:
            assert raised is stop
            assert (runtimes[0].stop_count, runtimes[0].revoke_count) == (1, 1)
            assert id(runtimes[0]) in sup._ledger
            obligations = sup.outcome_load("slot-1")["obligations"].values()
            assert any(entry["state"] == "uncertain" for entry in obligations)
            assert owner is not None and owner.stop is stop
        else:
            assert isinstance(result, WorkerObservation) and result.kind == "quota"
            quota = result.quota()
            assert quota["kind"] == "wall_time"
            assert (quota["limit"], quota["observed"]) == (0, 0)
            assert quota["detail"] == "wall limit exhausted before dispatch"
            assert result.cleanup == "complete" and result.control()["reaped"] is True
            assert (runtimes[0].stop_count, runtimes[0].revoke_count) == (1, 0)
            assert id(runtimes[0]) not in sup._ledger
            assert owner is not None and owner.outcome is result
            assert state["stopped_under"] == [True]

    def test_control_a_clean_capped_breach_reaps_once_with_no_interruption_seam(
        self, tmp_path, monkeypatch, record_property,
    ):
        """Control: with nothing armed the capped log publishes and the typed reap is returned, unchanged."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8)
        with monkeypatch.context() as patch:
            state, _ = self._stand_ins(patch, sup, lease, [])
            result = sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                             log_path=tmp_path / "evidence" / "payload.log")
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, fakes[0], state, owner=owner, raised=None)
        assert state["raised"] == 0 and state["snapshot"] is None
        owner = self._reaped_once(sup, lease, fakes[0])
        assert owner.outcome is result and isinstance(result, WorkerObservation)
        assert state["stopped_under"] == [True], "the clean reap was not made under the slot's lock"
        assert result.kind == "quota" and result.quota()["detail"] == f"payload wrote {len(_PAYLOAD)} bytes"
        assert result.cleanup == "complete" and result.control()["reaped"] is True
        assert (tmp_path / "evidence" / "payload.log").read_bytes() == _PAYLOAD[:8]

    def test_control_a_dispatch_without_a_breach_never_arms_the_reap_seam(
        self, tmp_path, monkeypatch, record_property,
    ):
        """Control: no breach, no reap - the slot, its runtime, its lease and the ledger stay as claimed."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        with monkeypatch.context() as patch:
            state, _ = self._stand_ins(patch, sup, lease, [])
            result = sup.run_payload_bounded(lease, ["inert-payload"], timeout=30.0,
                                             log_path=tmp_path / "evidence" / "payload.log")
        owner = next(iter(sup._finalizations), None)
        self._record_observation(record_property, sup, lease, fakes[0], state, owner=owner, raised=None)
        assert state["raised"] == 0 and state["snapshot"] is None and state["stopped_under"] == []
        assert isinstance(result, BoundedPayloadResult) and (result.returncode, result.timed_out) == (0, False)
        assert result.output_bytes == len(_PAYLOAD)
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps, slot.runtime) == (0, 0, fakes[0])
        assert slot.lease is not None and (slot.lease.lease_id, slot.lease.generation) == (lease.lease_id, 0)
        assert (fakes[0].stop_count, fakes[0].revoke_count) == (0, 0)
        assert sup.gate(lease) is None
        assert id(fakes[0]) in sup._ledger


class TestBoundedLogOwnership:
    """A bounded log goes only beneath the declared evidence root, one held,
    verified component at a time; a route spelled inside the pool (every
    slot is there) or through a link is refused, and nothing is ever opened
    by pathname."""

    def _claimed_supervisor(self) -> tuple:
        sup, _, fakes, _ = _supervisor()
        return sup, _claimed(sup)

    @pytest.mark.parametrize("planted", ["leaf", "intermediate"], ids=["symlink-at-the-log", "symlink-above-the-log"])
    def test_a_planted_symlink_is_refused_and_its_target_untouched(self, tmp_path, planted):
        sup, lease = self._claimed_supervisor()
        try:
            victim = tmp_path / "victim" / "evidence.txt"
            victim.parent.mkdir(parents=True)
            victim.write_text("do not truncate", encoding="utf-8")
            evidence = tmp_path / "evidence"
            evidence.mkdir()
            log = evidence / "payload.log"
            if planted == "leaf":
                os.symlink(victim, log)
            else:
                os.symlink(victim.parent, evidence / "redirect")
                log = evidence / "redirect" / "payload.log"
            result = sup.run_payload_bounded(lease, ["true"], timeout=5.0, log_path=log)
            assert isinstance(result, WorkerRefusal)
            assert result.detail.startswith("payload log refused: ")
            # The redirected write never happened.
            assert victim.read_text(encoding="utf-8") == "do not truncate"
            assert sorted(item.name for item in victim.parent.iterdir()) == ["evidence.txt"]
        finally:
            sup.shutdown()

    def test_an_alias_spelling_of_the_slot_is_refused(self, tmp_path):
        sup, lease = self._claimed_supervisor()
        try:
            slot_root = Path(sup._slot("slot-1").spec.xdg_roots["cache_dir"]).parent
            alias = tmp_path / "slot-alias"
            os.symlink(slot_root, alias)
            result = sup.run_payload_bounded(
                lease, ["true"], timeout=5.0, log_path=alias / "payload.log",
            )
            assert isinstance(result, WorkerRefusal)
            assert result.detail.startswith("payload log refused: ")
            assert not (slot_root / "payload.log").exists()
        finally:
            sup.shutdown()

    @pytest.mark.parametrize("where", ["cache-root", "artifact-root", "slot", "pool"])
    def test_a_log_spelled_inside_the_pool_or_a_slot_is_refused_before_anything_exists(self, tmp_path, where):
        """Every slot directory is payload-writable: evidence is refused there, never redirected."""
        sup, lease = self._claimed_supervisor()
        spec = sup._slot("slot-1").spec
        parent = {
            "cache-root": Path(spec.xdg_roots["cache_dir"]),
            "artifact-root": Path(spec.artifact_root),
            "slot": _pool() / "slot-1",
            "pool": _pool() / "shared",
        }[where]
        before = sorted(str(path) for path in _pool().rglob("*"))
        sentinel = tmp_path / "payload-started"
        result = sup.run_payload_bounded(
            lease, [sys.executable, "-c", f"open({str(sentinel)!r}, 'w').write('ran')"],
            timeout=5.0, log_path=parent / "logs" / "payload.log",
        )
        _route_refusal(result, "route_in_worker_pool", "admission")
        assert not sentinel.exists()
        assert sorted(str(path) for path in _pool().rglob("*")) == before

    def test_an_external_evidence_path_is_accepted(self, tmp_path):
        sup, lease = self._claimed_supervisor()
        try:
            outside = tmp_path / "evidence" / "payload.log"
            result = sup.run_payload_bounded(
                lease, [sys.executable, "-c", "print('external evidence')"],
                timeout=30.0, log_path=outside,
            )
            assert isinstance(result, BoundedPayloadResult)
            assert "external evidence" in outside.read_text(encoding="utf-8")
            assert result.log_path == str(outside)
        finally:
            sup.shutdown()


class TestExternalLogContinuity:
    """Real filesystem/authority schedules; only the payload envelope is fake.

    The descendant-move challenge deliberately requires the full B2 property.
    Advisory inode locks cannot satisfy it; it is not skipped or expected-failed.
    """

    payload = b"bounded external evidence\n"
    original = b"another owner's preexisting bytes\n"

    @classmethod
    def _argv(cls) -> List[str]:
        return [sys.executable, "-c", f"import sys; sys.stdout.buffer.write({cls.payload!r})"]

    @staticmethod
    def _exchange(first: Path, second: Path) -> None:
        parked = second.with_name(second.name + ".parked")
        os.rename(first, parked)
        os.rename(second, first)
        os.rename(parked, second)

    @staticmethod
    def _ground(fd: int) -> dict:
        """Observe actual directory inodes, not names changed by the schedule."""
        result = {}
        for name in sorted(os.listdir(fd)):
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            raw = None
            if stat.S_ISREG(st.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                with os.fdopen(child, "rb") as stream:
                    raw = stream.read()
            result[name] = (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size, raw)
        return result

    @pytest.mark.parametrize(
        "owner_state", ["known", "late", "released", "late-released", "unrecorded", "late-unrecorded"],
    )
    @pytest.mark.parametrize("existing_leaf", [False, True], ids=["create", "replace"])
    def test_actual_opened_owner_is_refused_after_names_are_restored(
        self, tmp_path, monkeypatch, owner_state, existing_leaf,
    ):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        slot_b = _pool() / "slot-b"
        state: Dict[str, Any] = {"owner": None, "ground": None, "fired": 0}

        def establish() -> None:
            spec = _slot_at("slot-b", ":188", slot_b)
            owner = SlotOwnership.acquire(spec, pool=_pool(), create=True, holder="log contender", custody=CustodyRoot("test caller"))
            state["owner"] = owner
            if not owner_state.endswith("unrecorded"):
                owner.establish(create=True)
            if owner_state.endswith("released"):
                owner.close()
            (slot_b / "marker").write_bytes(self.original)
            if existing_leaf:
                (slot_b / "payload.log").write_bytes(self.original)
            state["ground"] = os.open(slot_b, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            state["before"] = self._ground(state["ground"])

        if not owner_state.startswith("late"):
            establish()
        else:
            assert not slot_b.exists()
        real_open = os.open

        def exchanged_open(path, flags, mode=0o777, *, dir_fd=None):
            if dir_fd is not None and path == "evidence" and flags & os.O_DIRECTORY:
                state["fired"] += 1
                assert state["fired"] == 1
                if owner_state.startswith("late"):
                    # Earlier directories have already been judged, and B did
                    # not exist at any of those judgments.
                    establish()
                self._exchange(slot_b, evidence)
                try:
                    opened = real_open(path, flags, mode, dir_fd=dir_fd)
                finally:
                    # The guard receives B's fd while every pathname again
                    # looks legitimate. A pathname recheck cannot catch this.
                    self._exchange(slot_b, evidence)
                return opened
            return real_open(path, flags, mode, dir_fd=dir_fd)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(os, "open", exchanged_open)
                result = sup.run_payload_bounded(
                    lease, self._argv(), timeout=30.0, log_path=evidence / "payload.log",
                )
            assert state["fired"] == 1
            assert isinstance(result, WorkerRefusal), result
            assert result.detail.startswith("payload log refused: ")
            assert self._ground(state["ground"]) == state["before"]
            assert list(evidence.iterdir()) == []
        finally:
            if state["ground"] is not None:
                os.close(state["ground"])
            if state["owner"] is not None:
                state["owner"].close()

    @pytest.mark.parametrize("contender", ["thread", "process"])
    def test_shared_guard_excludes_a_later_slot_acquisition_and_the_restored_move_is_refused(
        self, tmp_path, monkeypatch, contender,
    ):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        slot_b = _pool() / "slot-b"
        spec = _declared_spec("slot-b", ":188", slot_b)
        real_leaf = sup._open_sink_leaf
        attempts = []

        def attempt() -> None:
            try:
                owner = SlotOwnership.acquire(spec, pool=_pool(), create=True, holder="late contender", custody=CustodyRoot("test caller"))
            except SlotIdentityRefused as exc:
                attempts.append(str(exc))
            else:
                owner.close()
                attempts.append("unexpected acquisition")

        def leaf_while_contending(route):
            # E has already acquired its real SH lock. Nothing stops the move
            # to a fresh slot spelling, but owning its inode must now fail.
            os.rename(evidence, slot_b)
            try:
                if contender == "thread":
                    thread = threading.Thread(target=attempt, daemon=True)
                    thread.start()
                    thread.join(3.0)
                    assert not thread.is_alive(), "a directory lock acquisition waited"
                else:
                    code = (
                        "import json,sys\n"
                        "from src.workers.contracts import WorkerSpec\n"
                        "from src.workers.descriptor_custody import CustodyRoot\n"
                        "from src.workers.slot_identity import SlotOwnership,SlotIdentityRefused\n"
                        "try:\n"
                        "    owner=SlotOwnership.acquire(WorkerSpec(**json.loads(sys.argv[1])),"
                        "pool=sys.argv[2],create=True,holder='process contender',"
                        "custody=CustodyRoot('process contender'))\n"
                        "except SlotIdentityRefused as exc:\n"
                        "    print(exc)\n"
                        "else:\n"
                        "    owner.close()\n"
                        "    raise SystemExit(2)\n"
                    )
                    completed = subprocess.run(
                        [sys.executable, "-c", code, json.dumps(asdict(spec)), str(_pool())],
                        cwd=Path(__file__).resolve().parents[2],
                        capture_output=True, text=True, timeout=3.0,
                    )
                    assert completed.returncode == 0, completed.stderr or completed.stdout
                    attempts.append(completed.stdout)
            finally:
                os.rename(slot_b, evidence)
            assert len(attempts) == 1 and "owned by" in attempts[0]
            return real_leaf(route)

        with monkeypatch.context() as patch:
            patch.setattr(sup, "_open_sink_leaf", leaf_while_contending)
            result = sup.run_payload_bounded(
                lease, self._argv(), timeout=30.0, log_path=evidence / "payload.log",
            )
        # The contender was excluded while E held SH. The move that offered
        # E's inode to it is remembered by the route's watch although the
        # name was restored: the next judgment refuses before the writer
        # exists, so the payload never ran and nothing was created.
        assert isinstance(result, WorkerRefusal), result
        assert result.reason == "evidence_route_refused"
        effects = result.effects
        assert (effects["kind"], effects["phase"]) == ("route_relocated", "pre_writer")
        assert effects["pre_effect"] is True and effects["payload_started"] is False
        assert effects["errno"] == {"name": "ESTALE", "number": errno.ESTALE}
        assert list(evidence.iterdir()) == []
        # The operation released SH, not the lifetime of the directory. The
        # same inode may become a slot once that operation has ended.
        os.rename(evidence, slot_b)
        owner = SlotOwnership.acquire(spec, pool=_pool(), create=True, holder="after the operation", custody=CustodyRoot("test caller"))
        owner.close()

    def test_hardlink_added_after_leaf_fstat_keeps_original_inode_bytes(self, tmp_path, monkeypatch):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        parent = tmp_path / "evidence"
        parent.mkdir(exist_ok=True)
        log = parent / "payload.log"
        copy = tmp_path / "late-hardlink"
        log.write_bytes(self.original)
        original_stat = log.stat()
        real_pin = supervisor_module._EvidenceRoute.pin_destination
        observed: Dict[str, Any] = {}

        def link_after_pin(route, name):
            fd = real_pin(route, name)
            observed["nlink"] = os.fstat(fd).st_nlink
            os.link(log, copy)
            return fd

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "pin_destination", link_after_pin)
            result = sup.run_payload_bounded(
                lease, self._argv(), timeout=30.0, log_path=log,
            )
        assert observed.get("nlink") == 1, "the late-hardlink schedule did not execute"
        assert isinstance(result, BoundedPayloadResult), result
        assert copy.read_bytes() == self.original
        assert copy.stat().st_ino == original_stat.st_ino
        assert copy.stat().st_mode == original_stat.st_mode
        assert log.read_bytes() == self.payload
        assert log.stat().st_ino != original_stat.st_ino
        assert result.output_bytes == len(self.payload)
        assert result.tail.encode() == self.payload

    def test_first_published_name_has_no_surviving_writer(self, tmp_path, monkeypatch):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        log = tmp_path / "payload.log"
        copy = tmp_path / "published-hardlink"
        real_link = supervisor_module.EvidenceGuard.link
        observed = []

        def link_then_share(guard, root, parent, reader, name, linked):
            observed.append(fcntl.fcntl(reader, fcntl.F_GETFL) & os.O_ACCMODE)
            real_link(guard, root, parent, reader, name, linked)
            os.link(name, copy.name, src_dir_fd=parent, dst_dir_fd=parent)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module.EvidenceGuard, "link", link_then_share)
            result = sup.run_payload_bounded(lease, self._argv(), timeout=30.0, log_path=log)
        assert isinstance(result, BoundedPayloadResult), result
        assert observed == [os.O_RDONLY]
        assert copy.read_bytes() == log.read_bytes() == self.payload
        assert copy.stat().st_ino == log.stat().st_ino

    @pytest.mark.parametrize("kind", ["hardlink", "symlink", "fifo", "directory"])
    def test_nonprivate_existing_leaf_is_refused_without_mutation(self, tmp_path, kind):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        victim = tmp_path / "victim"
        victim.write_bytes(self.original)
        log = tmp_path / "payload.log"
        if kind == "hardlink":
            os.link(victim, log)
        elif kind == "symlink":
            os.symlink(victim, log)
        elif kind == "fifo":
            os.mkfifo(log)
        else:
            log.mkdir()
        ground = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            before = self._ground(ground)
            result = sup.run_payload_bounded(lease, self._argv(), timeout=30.0, log_path=log)
            assert isinstance(result, WorkerRefusal), result
            assert self._ground(ground) == before
        finally:
            os.close(ground)

    @pytest.mark.parametrize("bad_record", ["invalid-json", "fifo"])
    def test_unreadable_owner_set_is_not_treated_as_empty(self, tmp_path, bad_record):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        record = _pool() / META_DIRNAME / "slot-unreadable.json"
        if bad_record == "fifo":
            os.mkfifo(record)
        else:
            record.write_bytes(b"not JSON")
        result = sup.run_payload_bounded(
            lease, self._argv(), timeout=30.0, log_path=tmp_path / "payload.log",
        )
        assert isinstance(result, WorkerRefusal), result
        assert not (tmp_path / "payload.log").exists()

    def test_legitimate_publication_is_exact_and_bounded(self, tmp_path):
        sup, *_ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=1024)
        parent = tmp_path / "new" / "nested"
        log = parent / "payload.log"
        result = sup.run_payload_bounded(
            lease, [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 200000)"],
            timeout=30.0, log_path=log,
        )
        assert isinstance(result, WorkerObservation), result
        assert result.quota()["kind"] == "output_size"
        assert log.read_bytes() == b"x" * 1024
        assert stat.S_IMODE(log.stat().st_mode) == 0o600
        assert sorted(item.name for item in parent.iterdir()) == ["payload.log"]

    def test_refused_ancestor_and_failed_launch_release_all_operation_descriptors(
        self, tmp_path,
    ):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        warm = sup.run_payload_bounded(
            lease, self._argv(), timeout=30.0, log_path=tmp_path / "warm.log",
        )
        assert isinstance(warm, BoundedPayloadResult)
        victim = tmp_path / "victim"
        victim.mkdir()
        alias = tmp_path / "alias"
        alias.symlink_to(victim)
        before = len(os.listdir("/proc/self/fd"))
        refused = sup.run_payload_bounded(
            lease, self._argv(), timeout=30.0, log_path=alias / "payload.log",
        )
        assert isinstance(refused, WorkerRefusal), refused
        assert list(victim.iterdir()) == []
        with pytest.raises(FileNotFoundError):
            sup.run_payload_bounded(
                lease, [str(tmp_path / "no-executable")], timeout=30.0,
                log_path=tmp_path / "never-published.log",
            )
        assert not (tmp_path / "never-published.log").exists()
        assert len(os.listdir("/proc/self/fd")) == before

    def test_cross_filesystem_owner_comparison_uses_actual_opened_inode(self, tmp_path):
        """A bind alias of an owned tmpfs root must not look like pool ext4."""
        unshare = Path("/usr/bin/unshare")
        if not unshare.is_file():
            pytest.skip("cross-filesystem owner comparison needs a private mount namespace")
        script = r"""
import ctypes, errno, json, os, sys
from pathlib import Path
import tests.workers.test_supervisor as test
from src.workers.contracts import WorkerRefusal
from src.workers.descriptor_custody import CustodyRoot
from src.workers.slot_identity import SlotOwnership

root = Path(sys.argv[1])
pool = root / "pool"
pool.mkdir(exist_ok=True)
test._POOL = pool
sup, *_ = test._supervisor()
lease = test._claimed(sup)
spec = test._slot_at("slot-b", ":188", pool / "slot-b")
cache = Path(spec.xdg_roots["cache_dir"])
external = root / "external"
external.mkdir()
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                       ctypes.c_ulong, ctypes.c_char_p]
libc.mount.restype = ctypes.c_int
if libc.mount(b"tmpfs", os.fsencode(cache), b"tmpfs", 0, b"mode=0700") != 0:
    error = ctypes.get_errno()
    if error in (errno.EPERM, errno.EACCES, errno.ENODEV):
        print("mount prerequisite: " + os.strerror(error))
        raise SystemExit(77)
    raise OSError(error, os.strerror(error))
owner = SlotOwnership.acquire(spec, pool=pool, create=True, holder="tmpfs owner", custody=CustodyRoot("tmpfs owner"))
try:
    pins = owner.establish(create=True)
    cache_pin = pins.pinned("cache_dir")
    pool_pin = pins.pinned("@pool")
    assert cache_pin.fsid != pool_pin.fsid
    if libc.mount(os.fsencode(cache), os.fsencode(external), None, 4096, None) != 0:
        raise OSError(ctypes.get_errno(), "bind alias failed")
    before = sorted(os.listdir(cache))
    outcome = sup.run_payload_bounded(
        lease, [sys.executable, "-c", "print('foreign write must refuse')"],
        timeout=20.0, log_path=external / "payload.log",
    )
    assert isinstance(outcome, WorkerRefusal), outcome
    assert sorted(os.listdir(cache)) == before
    print(json.dumps({"pool_fsid": pool_pin.fsid, "owner_fsid": cache_pin.fsid,
                      "refusal": outcome.reason, "effects": outcome.effects}))
finally:
    owner.close()
    sup.shutdown()
"""
        result = subprocess.run(
            [str(unshare), "--user", "--map-root-user", "--mount",
             "--propagation", "private", sys.executable, "-B", "-c", script, str(tmp_path)],
            cwd=Path(__file__).resolve().parents[2], capture_output=True, text=True, timeout=60,
        )
        if result.returncode == 77 or (
            result.returncode != 0 and "unshare failed: Operation not permitted" in result.stderr
        ):
            pytest.skip((result.stdout + result.stderr).strip())
        assert result.returncode == 0, result.stdout + result.stderr
        evidence = json.loads(result.stdout)
        assert evidence["pool_fsid"] != evidence["owner_fsid"]
        assert evidence["refusal"] == WorkerRefusalReason.EVIDENCE_ROUTE_REFUSED.value
        # The bind alias is another mount than the evidence root: refused before any lock.
        assert (evidence["effects"]["kind"], evidence["effects"]["phase"]) == ("route_mount_crossing", "open")
        assert evidence["effects"]["pre_effect"] is True

    @pytest.mark.parametrize("move", [False, True], ids=["external-control", "existing-owner-descendant-move"])
    def test_existing_owner_descendant_move_requires_refusal(self, tmp_path, monkeypatch, move):
        """Flock excludes ownership, not uncooperative host rename."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        spec_b = _slot_at("slot-b", ":188", _pool() / "slot-b")
        foreign = SlotOwnership.acquire(spec_b, pool=_pool(), create=True, holder="existing owner", custody=CustodyRoot("test caller"))
        foreign.establish(create=True)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        (evidence / "payload.log").write_bytes(self.original)
        destination = Path(spec_b.xdg_roots["cache_dir"]) / "imported"
        ground = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        real_leaf = sup._open_sink_leaf
        observed: Dict[str, Any] = {}

        def move_after_admission(route):
            # This is an independent open description of the already-held E.
            contender = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=ground)
            try:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(contender)
            if move:
                os.rename(evidence, destination)
            observed["before"] = self._ground(ground)
            observed["parent"] = (os.fstat(route.leaf).st_dev, os.fstat(route.leaf).st_ino)
            return real_leaf(route)

        sentinel = tmp_path / "payload-started"
        argv = [
            sys.executable, "-c",
            "import pathlib, sys\n"
            f"pathlib.Path({str(sentinel)!r}).write_text('ran')\n"
            f"sys.stdout.buffer.write({self.payload!r})",
        ]
        try:
            with monkeypatch.context() as patch:
                patch.setattr(sup, "_open_sink_leaf", move_after_admission)
                result = sup.run_payload_bounded(
                    lease, argv, timeout=30.0, log_path=evidence / "payload.log",
                )
            observed["after"] = self._ground(ground)
            observed["outcome"] = type(result).__name__
            assert observed["parent"] == (os.fstat(ground).st_dev, os.fstat(ground).st_ino)
            if move:
                assert not evidence.exists()
                assert destination.is_dir()
                assert observed["after"] == observed["before"], observed
                # Judged right before the writer exists: nothing ran, nothing was named.
                _route_refusal(result, "route_relocated", "pre_writer")
                assert not sentinel.exists()
            else:
                assert isinstance(result, BoundedPayloadResult), result
                assert sentinel.read_text() == "ran"
                assert (evidence / "payload.log").read_bytes() == self.payload
                assert not destination.exists()
        finally:
            os.close(ground)
            foreign.close()

    def test_directory_moved_beneath_an_owner_while_the_payload_runs_publishes_nothing(
        self, tmp_path, monkeypatch,
    ):
        import select as select_module

        sup, *_ = _supervisor()
        lease = _claimed(sup)
        spec_b = _slot_at("slot-b", ":188", _pool() / "slot-b")
        foreign = SlotOwnership.acquire(spec_b, pool=_pool(), create=True, holder="destination owner", custody=CustodyRoot("test caller"))
        foreign.establish(create=True)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        (evidence / "payload.log").write_bytes(self.original)
        destination = Path(spec_b.xdg_roots["cache_dir"]) / "imported"
        ground = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        before = self._ground(ground)
        real_select, real_link = select_module.select, supervisor_module.EvidenceGuard.link
        moved: List[bool] = []
        linked: List[str] = []

        def move_once_the_payload_runs(*args, **kwargs):
            if not moved:
                moved.append(True)
                os.rename(evidence, destination)
            return real_select(*args, **kwargs)

        def record_link(guard, root, parent, reader, name, done):
            linked.append(name)
            return real_link(guard, root, parent, reader, name, done)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(select_module, "select", move_once_the_payload_runs)
                patch.setattr(supervisor_module.EvidenceGuard, "link", record_link)
                result = sup.run_payload_bounded(
                    lease, self._argv(), timeout=30.0, log_path=evidence / "payload.log",
                )
            assert moved == [True], "the relocation schedule did not execute"
            assert destination.is_dir() and not evidence.exists()
            # The payload ran, so this is a partial outcome even though no name was made.
            effects = _partial(result, "route_relocated", "pre_link", ran=True).effects
            assert effects["created"] == effects["surviving"] == effects["removed"] == []
            # Judged before the first name exists: not even a staging name was made, so
            # the original inode and bytes stand untouched.
            assert linked == []
            assert self._ground(ground) == before
        finally:
            os.close(ground)
            foreign.close()

    def test_directory_moved_while_its_owners_are_read_is_refused_before_any_name(
        self, tmp_path, monkeypatch,
    ):
        """Continuity is checked after the owners are read: a relocation meanwhile is seen."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        spec_b = _slot_at("slot-b", ":188", _pool() / "slot-b")
        foreign = SlotOwnership.acquire(spec_b, pool=_pool(), create=True, holder="destination owner", custody=CustodyRoot("test caller"))
        foreign.establish(create=True)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        (evidence / "payload.log").write_bytes(self.original)
        destination = Path(spec_b.xdg_roots["cache_dir"]) / "imported"
        ground = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        before = self._ground(ground)
        real_owners = sup._pool_log_owners
        reads: List[int] = []
        sentinel = tmp_path / "payload-started"
        argv = [
            sys.executable, "-c",
            f"import pathlib; pathlib.Path({str(sentinel)!r}).write_text('ran')",
        ]

        def owners(authority):
            reads.append(1)
            # Read 1 judges the root alone; read 2 judges the held ``evidence``.
            if len(reads) == 2:
                os.rename(evidence, destination)
            return real_owners(authority)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(sup, "_pool_log_owners", owners)
                result = sup.run_payload_bounded(
                    lease, argv, timeout=30.0, log_path=evidence / "payload.log",
                )
            assert len(reads) == 2, "the relocation schedule did not execute"
            assert destination.is_dir() and not evidence.exists()
            _route_refusal(result, "route_relocated", "open")
            assert not sentinel.exists()
            assert self._ground(ground) == before
        finally:
            os.close(ground)
            foreign.close()

    @pytest.mark.parametrize(
        "after", ["link", "replace", "replace-then-swapped", "replace-then-readonly"],
        ids=["after-staging-name", "after-final-name", "final-name-swapped",
             "final-name-made-read-only"],
    )
    def test_a_directory_moved_once_a_name_exists_is_refused_and_the_name_left_and_reported(
        self, tmp_path, monkeypatch, after,
    ):
        """A refusal after a name exists removes nothing (a removal by name could hit
        what another actor put there): the name stays where the move took it and the
        refusal names it with the identities of the file and its directory."""
        if after == "replace-then-readonly" and os.geteuid() == 0:
            pytest.skip("a read-only directory does not stop root")
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        spec_b = _slot_at("slot-b", ":188", _pool() / "slot-b")
        foreign = SlotOwnership.acquire(spec_b, pool=_pool(), create=True, holder="destination owner", custody=CustodyRoot("test caller"))
        foreign.establish(create=True)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        (evidence / "payload.log").write_bytes(self.original)
        destination = Path(spec_b.xdg_roots["cache_dir"]) / "imported"
        ground = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        ground_identity = f"{os.fstat(ground).st_dev}:{os.fstat(ground).st_ino}"
        real_link, real_replace, real_unlink, real_rmdir = (
            supervisor_module.EvidenceGuard.link,
            supervisor_module.EvidenceGuard.replace,
            os.unlink,
            os.rmdir,
        )
        moved: List[bool] = []
        removals: List[str] = []
        swapped = b"a different file the actor put there\n"

        def relocate_once() -> None:
            if not moved:
                moved.append(True)
                os.rename(evidence, destination)

        def link(guard, root, parent, reader, name, linked):
            made = real_link(guard, root, parent, reader, name, linked)
            if after == "link":
                relocate_once()
            return made

        def replace(guard, root, parent, reader, staging, final, replaced, initial):
            made = real_replace(guard, root, parent, reader, staging, final, replaced, initial)
            relocate_once()
            if after == "replace-then-swapped":
                real_unlink(destination / "payload.log")
                (destination / "payload.log").write_bytes(swapped)
            if after == "replace-then-readonly":
                os.chmod(destination, 0o500)
            return made

        try:
            with monkeypatch.context() as patch:
                patch.setattr(supervisor_module.EvidenceGuard, "link", link)
                patch.setattr(supervisor_module.EvidenceGuard, "replace", replace)
                patch.setattr(os, "unlink", lambda *a, **k: removals.append(f"unlink {a}") or real_unlink(*a, **k))
                patch.setattr(os, "rmdir", lambda *a, **k: removals.append(f"rmdir {a}") or real_rmdir(*a, **k))
                result = sup.run_payload_bounded(
                    lease, self._argv(), timeout=30.0, log_path=evidence / "payload.log",
                )
            assert moved == [True], "the relocation schedule did not execute"
            assert destination.is_dir() and not evidence.exists()
            effects = _partial(
                result, "route_relocated", "post_link" if after == "link" else "post_replace", ran=True,
            ).effects
            assert removals == [], "a stop after a name existed removed something"
            names = sorted(os.listdir(ground))
            if after == "link":
                staging = [name for name in names if name.startswith(".vtcu-log-")]
                assert len(staging) == 1 and names == sorted(["payload.log", *staging])
                written = os.stat(staging[0], dir_fd=ground)
                assert (destination / staging[0]).read_bytes() == self.payload and written.st_nlink == 1
                assert (destination / "payload.log").read_bytes() == self.original
                left = {"kind": "staging_name", "path": str(evidence / staging[0])}
                identity = [written.st_dev, written.st_ino]
            else:
                assert names == ["payload.log"]
                expected = swapped if after == "replace-then-swapped" else self.payload
                assert (destination / "payload.log").read_bytes() == expected
                left = {"kind": "final_name", "path": str(evidence / "payload.log")}
                identity = _identity(destination / "payload.log")
            [named] = effects["surviving"]
            assert {"kind": named["kind"], "path": named["path"]} == left
            assert named["directory"] == [int(part) for part in ground_identity.split(":")]
            # The receipt carries what this operation linked; an actor's swap is visible against it.
            assert (named["identity"] == identity) is (after != "replace-then-swapped"), (named, identity)
            assert effects["created"] == effects["removed"] == []
            # The route moved after the name was made: its spelling is not where it is.
            assert effects["uncertain"] == [{"cause": "path_relocated", "subject": named["path"], "errno": None}]
        finally:
            if destination.exists():
                os.chmod(destination, 0o700)
            os.close(ground)
            foreign.close()

    def test_a_relocation_known_before_the_replace_is_never_published_or_removed(
        self, tmp_path, monkeypatch,
    ):
        """The guard latches on an observed self-move, so a rename after it mutates
        nothing: no final name appears and the staging name is left where it is."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        (evidence / "payload.log").write_bytes(self.original)
        destination = tmp_path / "evidence-moved"
        real_replace = supervisor_module.EvidenceGuard.replace
        moved: List[bool] = []

        def move_then_replace(guard, root, parent, reader, staging, final, replaced, initial):
            if not moved:
                moved.append(True)
                os.rename(evidence, destination)
            return real_replace(guard, root, parent, reader, staging, final, replaced, initial)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module.EvidenceGuard, "replace", move_then_replace)
            result = sup.run_payload_bounded(
                lease, self._argv(), timeout=30.0, log_path=evidence / "payload.log",
            )
        assert moved == [True], "the relocation schedule did not execute"
        effects = _partial(result, "route_relocated", "replace", ran=True).effects
        [staging] = [name for name in os.listdir(destination) if name.startswith(".vtcu-log-")]
        assert sorted(os.listdir(destination)) == sorted(["payload.log", staging])
        assert (destination / "payload.log").read_bytes() == self.original
        assert (destination / staging).read_bytes() == self.payload
        assert effects["surviving"] == [{
            "kind": "staging_name", "path": str(evidence / staging),
            "directory": _identity(destination), "identity": _identity(destination / staging),
        }]
        assert effects["removed"] == effects["created"] == []
        assert effects["uncertain"] == [{"cause": "path_relocated", "subject": str(evidence / staging), "errno": None}]

    @pytest.mark.parametrize(
        "program", ["systemd-tmpfiles", "systemd-tmpfile", "some-other-locker"],
        ids=["cleaner-name", "cleaner-name-truncated", "any-other-name"],
    )
    def test_a_conflicting_lock_refuses_whatever_its_holder_is_named(
        self, tmp_path, monkeypatch, program,
    ):
        """No process name is authority: a lock that persists through the bounded retry
        refuses, whether the holder calls itself a directory cleaner or not."""
        monkeypatch.setattr(supervisor_module, "ROUTE_LOCK_BACKOFF_S", (0.01, 0.01))
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        held = tmp_path / "held"
        evidence = held / "evidence"
        evidence.mkdir(parents=True)
        script = tmp_path / "bin" / program
        script.parent.mkdir()
        script.write_text(
            f"#!{sys.executable}\n"
            "import fcntl, os, sys\n"
            "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX)\n"
            "print('locked', flush=True)\n"
            "sys.stdin.read()\n"
        )
        script.chmod(0o755)
        sentinel = tmp_path / "payload-started"
        holder = subprocess.Popen(
            [str(script), str(held)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        try:
            assert holder.stdout.readline().strip() == "locked"
            assert Path(f"/proc/{holder.pid}/comm").read_text().strip() == program[:15]
            result = sup.run_payload_bounded(
                lease, [sys.executable, "-c", f"open({str(sentinel)!r}, 'w').write('ran')"],
                timeout=30.0, log_path=evidence / "payload.log",
            )
        finally:
            holder.stdin.close()
            holder.wait(timeout=10)
        refusal = _route_refusal(result, "route_contended", "open")
        assert refusal.effects["errno"] == {"name": "EAGAIN", "number": errno.EAGAIN}
        assert "persisted through 3 attempts" in refusal.detail
        assert not sentinel.exists()
        assert list(evidence.iterdir()) == []

    @pytest.mark.skipif(os.geteuid() == 0, reason="a search-only directory needs an unprivileged uid")
    @pytest.mark.parametrize("arm", ["above-the-root", "inside-the-route"])
    def test_a_search_only_directory_is_allowed_above_the_root_and_refused_on_the_route(
        self, tmp_path, arm,
    ):
        """Within the route every directory must be readable, so lockable and judgeable
        (an owner's root behind one could not be told apart); above the root, where
        nothing is locked, a search-only directory is just a path."""
        ancestor = tmp_path / "search-only"
        root = ancestor / "root" if arm == "above-the-root" else tmp_path
        evidence = (root if arm == "above-the-root" else ancestor) / "evidence"
        evidence.mkdir(parents=True)
        ancestor.chmod(0o311)  # writable and searchable, not readable
        try:
            with pytest.raises(PermissionError):
                os.listdir(ancestor)
            sup, *_ = _supervisor(evidence_root=root)
            lease = _claimed(sup)
            result = sup.run_payload_bounded(
                lease, self._argv(), timeout=30.0, log_path=evidence / "payload.log",
            )
        finally:
            ancestor.chmod(0o700)
        if arm == "above-the-root":
            assert isinstance(result, BoundedPayloadResult), result
            assert (evidence / "payload.log").read_bytes() == self.payload
        else:
            refusal = _route_refusal(result, "route_not_lockable", "open")
            assert refusal.effects["errno"] == {"name": "EACCES", "number": errno.EACCES}
            assert list(evidence.iterdir()) == []

    @pytest.mark.parametrize("error", [errno.ENOLCK, errno.ENOSYS, errno.EOPNOTSUPP])
    @pytest.mark.parametrize("position", ["root", "intermediate", "leaf-parent"])
    def test_a_directory_that_cannot_be_locked_refuses_evidence(
        self, tmp_path, monkeypatch, error, position,
    ):
        """No lock means no exclusion: an unlockable directory on the route refuses, typed,
        before anything exists - an owner could hold it without any lock to show."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        (tmp_path / "mid" / "leaf").mkdir(parents=True)
        target = {"root": tmp_path, "intermediate": tmp_path / "mid", "leaf-parent": tmp_path / "mid" / "leaf"}[position]
        target_inode = target.stat().st_ino
        real_flock = fcntl.flock
        sentinel = tmp_path / "payload-started"

        def unsupported_at_the_target(fd, operation):
            if operation & fcntl.LOCK_SH and os.fstat(fd).st_ino == target_inode:
                raise OSError(error, os.strerror(error))
            return real_flock(fd, operation)

        with monkeypatch.context() as patch:
            patch.setattr(fcntl, "flock", unsupported_at_the_target)
            result = sup.run_payload_bounded(
                lease, [sys.executable, "-c", f"open({str(sentinel)!r}, 'w').write('ran')"],
                timeout=30.0, log_path=tmp_path / "mid" / "leaf" / "payload.log",
            )
        phase = "admission" if position == "root" else "open"
        token = "EOPNOTSUPP" if error == errno.EOPNOTSUPP else errno.errorcode[error]
        refusal = _route_refusal(result, "route_lock_unsupported", phase)
        assert refusal.effects["errno"] == {"name": token, "number": error}
        assert not sentinel.exists()
        assert list((tmp_path / "mid" / "leaf").iterdir()) == []

    @pytest.mark.parametrize("arm", ["legitimate", "inside-another-pool"])
    def test_evidence_is_never_placed_inside_another_pool(self, tmp_path, arm):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        other_pool = tmp_path / "pool-q"
        released = SlotOwnership.acquire(
            _slot_at("slot-q", ":189", other_pool / "slot-q"), pool=other_pool, create=True,
            holder="released owner of another pool", custody=CustodyRoot("test caller"),
        )
        released.establish(create=True)
        released.close()  # unlocked, but recorded in its own pool's metadata
        (other_pool / "nested").mkdir()
        (tmp_path / "plain").mkdir()
        parent = other_pool / "nested" if arm == "inside-another-pool" else tmp_path / "plain"
        before = self._tree_of(other_pool)
        result = sup.run_payload_bounded(
            lease, self._argv(), timeout=30.0, log_path=parent / "payload.log",
        )
        assert self._tree_of(other_pool) == before
        if arm == "legitimate":
            assert isinstance(result, BoundedPayloadResult), result
            assert (parent / "payload.log").read_bytes() == self.payload
        else:
            assert isinstance(result, WorkerRefusal), result
            assert result.detail.startswith("payload log refused: ")

    @staticmethod
    def _tree_of(root: Path) -> Dict[str, tuple]:
        snapshot: Dict[str, tuple] = {}
        for current, _dirs, files in os.walk(root, followlinks=False):
            base = Path(current)
            st = os.lstat(base)
            snapshot[str(base.relative_to(root)) or "."] = ("dir", st.st_ino, stat.S_IMODE(st.st_mode))
            for name in files:
                path = base / name
                st = os.lstat(path)
                snapshot[str(path.relative_to(root))] = (
                    stat.S_IFMT(st.st_mode), st.st_ino, st.st_nlink, path.read_bytes()
                    if stat.S_ISREG(st.st_mode) else None,
                )
        return snapshot

    def test_records_are_read_through_the_held_metadata_directory_not_its_name(
        self, tmp_path, monkeypatch,
    ):
        """A released owner whose ground was moved out of the pool is still recorded."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        slot_b = _pool() / "slot-b"
        released = SlotOwnership.acquire(
            _slot_at("slot-b", ":188", slot_b), pool=_pool(), create=True, holder="released",
            custody=CustodyRoot("test caller"),
        )
        released.establish(create=True)
        released.close()
        relocated = tmp_path / "relocated-b"
        os.rename(slot_b, relocated)
        ground = os.open(relocated, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        before = self._ground(ground)
        replacement = tmp_path / "replacement-metadata"
        replacement.mkdir()
        real_open = os.open
        fired: List[bool] = []

        def swap_the_metadata_name(path, flags, mode=0o777, *, dir_fd=None):
            if dir_fd is not None and path == "relocated-b" and not fired:
                fired.append(True)
                self._exchange(_pool() / META_DIRNAME, replacement)
            return real_open(path, flags, mode, dir_fd=dir_fd)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(os, "open", swap_the_metadata_name)
                result = sup.run_payload_bounded(
                    lease, self._argv(), timeout=30.0,
                    log_path=relocated / "cache_dir" / "payload.log",
                )
        finally:
            if fired:
                self._exchange(_pool() / META_DIRNAME, replacement)
            assert self._ground(ground) == before
            os.close(ground)
        assert fired == [True], "the metadata exchange schedule did not execute"
        assert isinstance(result, WorkerRefusal), result
        assert list((relocated / "cache_dir").iterdir()) == []

    def test_a_record_carrying_another_pool_spelling_neither_hides_nor_blocks(self, tmp_path):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        record = Path(sup._slot("slot-1").ownership.evidence()["record"])
        aliased = json.loads(record.read_text())
        aliased["pool_root"] = "/an/alias/spelling/of/this/pool"
        (record.parent / "slot-aliased.json").write_text(json.dumps(aliased))
        result = sup.run_payload_bounded(
            lease, self._argv(), timeout=30.0, log_path=tmp_path / "evidence" / "payload.log",
        )
        assert isinstance(result, BoundedPayloadResult), result
        assert (tmp_path / "evidence" / "payload.log").read_bytes() == self.payload

    @pytest.mark.parametrize(
        "owner_kind", ["live-owner-of-another-pool", "unrecorded-late-owner-of-this-pool"],
    )
    def test_an_owners_root_is_never_written_into_even_when_its_slot_is_not_on_the_route(
        self, tmp_path, monkeypatch, owner_kind,
    ):
        """A re-parented route never meets the slot directory; the root's own lock does."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        if owner_kind == "live-owner-of-another-pool":
            other_pool = tmp_path / "pool-q"
            spec = _slot_at("slot-q", ":189", other_pool / "slot-q")
            owner = SlotOwnership.acquire(spec, pool=other_pool, create=True, holder="other pool owner", custody=CustodyRoot("test caller"))
            owner.establish(create=True)
            slot_dir = other_pool / "slot-q"
        else:
            spec = _slot_at("slot-b", ":188", _pool() / "slot-b")
            owner = SlotOwnership.acquire(spec, pool=_pool(), create=True, holder="acquired, not established", custody=CustodyRoot("test caller"))
            slot_dir = _pool() / "slot-b"
        root = slot_dir / "cache_dir"
        (root / "marker").write_bytes(self.original)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        ground = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        before = self._ground(ground)
        real_open = os.open
        fired: List[bool] = []

        def exchange_at_the_component(path, flags, mode=0o777, *, dir_fd=None):
            if dir_fd is not None and path == "evidence" and not fired:
                fired.append(True)
                self._exchange(root, evidence)
            return real_open(path, flags, mode, dir_fd=dir_fd)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(os, "open", exchange_at_the_component)
                result = sup.run_payload_bounded(
                    lease, self._argv(), timeout=30.0, log_path=evidence / "payload.log",
                )
        finally:
            if fired:
                self._exchange(root, evidence)
            assert self._ground(ground) == before
            os.close(ground)
            owner.close()
        assert fired == [True], "the exchange schedule did not execute"
        assert isinstance(result, WorkerRefusal), result
        assert result.detail.startswith("payload log refused: ")

    @staticmethod
    def _without_o_tmpfile(patch, error=errno.EOPNOTSUPP, allow=0):
        """A filesystem that cannot create unnamed files (WSL drive mounts answer EOPNOTSUPP).

        The first ``allow`` unnamed opens still succeed.  Every named creation
        and directory creation is recorded: none may happen on a refused route.
        """
        real_open, real_unnamed = os.open, supervisor_module.EvidenceGuard.open_unnamed
        real_mkdir = supervisor_module.EvidenceGuard.mkdir
        created: List[str] = []
        unnamed: List[int] = []

        def refusing(path, flags, mode=0o777, *, dir_fd=None):
            if flags & os.O_CREAT:
                created.append(f"file {path}")
            return real_open(path, flags, mode, dir_fd=dir_fd)

        def refusing_unnamed(guard, root, parent, fd):
            unnamed.append(error)
            if len(unnamed) > allow:
                raise OSError(error, os.strerror(error))
            return real_unnamed(guard, root, parent, fd)

        def recording_mkdir(guard, root, parent, name, made):
            created.append(f"directory {name}")
            return real_mkdir(guard, root, parent, name, made)

        patch.setattr(os, "open", refusing)
        patch.setattr(supervisor_module.EvidenceGuard, "open_unnamed", refusing_unnamed)
        patch.setattr(supervisor_module.EvidenceGuard, "mkdir", recording_mkdir)
        return created, unnamed

    def _sentinel_argv(self, sentinel: Path) -> List[str]:
        return [
            sys.executable, "-c",
            f"import pathlib, sys\npathlib.Path({str(sentinel)!r}).write_text('ran')\n"
            f"sys.stdout.buffer.write({self.payload!r})",
        ]

    @pytest.mark.parametrize(
        "error", [errno.EOPNOTSUPP, errno.EISDIR, errno.EINVAL], ids=["EOPNOTSUPP", "EISDIR", "EINVAL"],
    )
    @pytest.mark.parametrize("route", ["create", "replace", "create-beneath-missing-parents"])
    def test_storage_without_unnamed_inodes_refuses_typed_before_anything_exists(
        self, tmp_path, monkeypatch, error, route,
    ):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        ground = tmp_path / "evidence"
        ground.mkdir(exist_ok=True)
        parent = ground / "logs" / "deeper" if route == "create-beneath-missing-parents" else ground
        log = parent / "payload.log"
        previous = None
        if route == "replace":
            log.write_bytes(self.original)
            previous = (log.stat().st_ino, log.read_bytes())
        held = os.open(ground, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        before = self._ground(held)
        sentinel = tmp_path / "payload-started"
        try:
            with monkeypatch.context() as patch:
                created, unnamed = self._without_o_tmpfile(patch, error)
                result = sup.run_payload_bounded(
                    lease, self._sentinel_argv(sentinel), timeout=30.0, log_path=log,
                )
            assert isinstance(result, WorkerRefusal), result
            assert result.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
            assert result.detail.startswith("payload log refused: " + UNSHARED_WRITER_REFUSED), result
            assert "nothing was created and the payload was not started" in result.detail
            assert unnamed == [error], "exactly one unnamed open, and it refused"
            assert created == [], "a refused route created a name or a directory"
            assert not sentinel.exists(), "the payload started on a refused route"
            assert self._ground(held) == before
            if previous is not None:
                assert (log.stat().st_ino, log.read_bytes()) == previous
        finally:
            os.close(held)
        # Refusal is not a latch: supported storage on the same lease publishes.
        result = sup.run_payload_bounded(lease, self._argv(), timeout=30.0, log_path=log)
        assert isinstance(result, BoundedPayloadResult), result
        assert log.read_bytes() == self.payload

    @pytest.mark.parametrize("error", [errno.EACCES, errno.ENOSPC], ids=["EACCES", "ENOSPC"])
    def test_other_unnamed_inode_failures_refuse_untyped_with_nothing_created(
        self, tmp_path, monkeypatch, error,
    ):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        ground = tmp_path / "evidence"
        ground.mkdir()
        sentinel = tmp_path / "payload-started"
        with monkeypatch.context() as patch:
            created, unnamed = self._without_o_tmpfile(patch, error)
            result = sup.run_payload_bounded(
                lease, self._sentinel_argv(sentinel), timeout=30.0, log_path=ground / "payload.log",
            )
        assert isinstance(result, WorkerRefusal), result
        assert result.detail.startswith("payload log refused: "), result
        assert UNSHARED_WRITER_REFUSED not in result.detail
        assert os.strerror(error) in result.detail
        assert unnamed == [error] and created == []
        assert not sentinel.exists()
        assert list(ground.iterdir()) == []

    def test_a_refusal_after_this_operation_created_directories_names_them(
        self, tmp_path, monkeypatch,
    ):
        # The ancestor's filesystem had unnamed inodes and the directory just
        # created beneath it does not: the outcome must not read as a clean refusal.
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        ground = tmp_path / "evidence"
        ground.mkdir()
        sentinel = tmp_path / "payload-started"
        with monkeypatch.context() as patch:
            created, unnamed = self._without_o_tmpfile(patch, allow=1)
            result = sup.run_payload_bounded(
                lease, self._sentinel_argv(sentinel), timeout=30.0,
                log_path=ground / "made" / "payload.log",
            )
        partial = _partial(result, "unshared_writer_unavailable", "pre_writer", ran=False)
        assert partial.detail.startswith("payload log refused: " + UNSHARED_WRITER_REFUSED), partial
        assert partial.effects["errno"] == {"name": "EOPNOTSUPP", "number": errno.EOPNOTSUPP}
        assert partial.effects["created"] == [{
            "kind": "directory", "path": str(ground / "made"),
            "directory": _identity(ground), "identity": _identity(ground / "made"),
        }]
        assert partial.effects["surviving"] == partial.effects["removed"] == partial.effects["uncertain"] == []
        assert created == ["directory made"] and len(unnamed) == 2
        assert not sentinel.exists()
        assert [item.name for item in ground.iterdir()] == ["made"]
        assert list((ground / "made").iterdir()) == []

    def test_a_refused_route_never_reaches_publication_under_a_relocation(
        self, tmp_path, monkeypatch,
    ):
        import select as select_module

        sup, *_ = _supervisor()
        lease = _claimed(sup)
        spec_b = _slot_at("slot-b", ":188", _pool() / "slot-b")
        foreign = SlotOwnership.acquire(spec_b, pool=_pool(), create=True, holder="destination owner", custody=CustodyRoot("test caller"))
        foreign.establish(create=True)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        (evidence / "payload.log").write_bytes(self.original)
        destination = Path(spec_b.xdg_roots["cache_dir"]) / "imported"
        ground = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        before = self._ground(ground)
        real_select = select_module.select
        moved: List[bool] = []

        def move_once_the_payload_runs(*args, **kwargs):
            if not moved:
                moved.append(True)
                os.rename(evidence, destination)
            return real_select(*args, **kwargs)

        try:
            with monkeypatch.context() as patch:
                created, _ = self._without_o_tmpfile(patch)
                patch.setattr(select_module, "select", move_once_the_payload_runs)
                result = sup.run_payload_bounded(
                    lease, self._argv(), timeout=30.0, log_path=evidence / "payload.log",
                )
            # The payload never ran, so the schedule that relocated a named
            # writer beneath a live owner has no seam left to fire at.
            assert moved == []
            assert isinstance(result, WorkerRefusal), result
            assert result.detail.startswith("payload log refused: " + UNSHARED_WRITER_REFUSED)
            assert created == []
            assert self._ground(ground) == before
            assert not destination.exists()
        finally:
            os.close(ground)
            foreign.close()


# ── Evidence root and route continuity (C1) ───────────────────────

_PAYLOAD = b"bounded evidence under a declared root\n"


def _writer_argv(sentinel: Path) -> List[str]:
    return [
        sys.executable, "-c",
        f"import pathlib, sys\npathlib.Path({str(sentinel)!r}).write_text('ran')\n"
        f"sys.stdout.buffer.write({_PAYLOAD!r})",
    ]


def _flock_rows(identity: tuple) -> List[tuple]:
    """``(access, pid)`` of every flock /proc/locks lists on the inode ``(st_dev, st_ino)``."""
    dev, ino = identity
    wanted = f"{os.major(dev):02x}:{os.minor(dev):02x}:{ino}"
    rows = []
    for line in Path("/proc/locks").read_text().splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[1] == "FLOCK" and fields[5] == wanted:
            rows.append((fields[3], int(fields[4])))
    return rows


class TestEvidenceRoot:
    """The operator declares one evidence root; it is verified and held, and
    every route lies beneath it."""

    def test_a_supervisor_without_an_evidence_root_refuses_bounded_evidence(self, tmp_path):
        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=FakeRuntime)
        _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup)
        sentinel = tmp_path / "payload-started"
        result = sup.run_payload_bounded(
            lease, _writer_argv(sentinel), timeout=30.0, log_path=tmp_path / "evidence" / "payload.log",
        )
        _route_refusal(result, "evidence_root_undeclared", "admission")
        assert not sentinel.exists() and not (tmp_path / "evidence").exists()

    @pytest.mark.parametrize("case", [
        "relative", "not-normalized", "symlink-at-the-root", "symlink-above-the-root", "group-writable",
        "unreadable", "a-file", "inside-the-own-pool", "a-worker-pool", "beneath-a-worker-pool",
        "no-unnamed-inode", "unlockable",
    ])
    def test_an_inadmissible_evidence_root_is_refused_at_declaration(self, tmp_path, monkeypatch, case):
        if case == "unreadable" and os.geteuid() == 0:
            pytest.skip("an unreadable directory does not stop root")
        real = tmp_path / "real"
        (real / "inner").mkdir(parents=True)
        other_pool = tmp_path / "other-pool"
        (other_pool / META_DIRNAME).mkdir(parents=True)
        (other_pool / "nested").mkdir()
        os.symlink(real, tmp_path / "link")
        (tmp_path / "file").write_bytes(b"")
        root, cause = {
            "relative": ("relative/root", "not_absolute_normal"),
            "not-normalized": (f"{real}/../real", "not_absolute_normal"),
            "symlink-at-the-root": (str(tmp_path / "link"), "unreachable"),
            "symlink-above-the-root": (str(tmp_path / "link" / "inner"), "unreachable"),
            "group-writable": (str(real), "group_or_other_writable"),
            "unreadable": (str(real), "not_readable"),
            "a-file": (str(tmp_path / "file"), "unreachable"),
            "inside-the-own-pool": (str(_pool() / "logs"), "inside_own_pool"),
            "a-worker-pool": (str(other_pool), "worker_pool"),
            "beneath-a-worker-pool": (str(other_pool / "nested"), "worker_pool"),
            "no-unnamed-inode": (str(real), "no_unnamed_inode"),
            "unlockable": (str(real), "lock_unsupported"),
        }[case]
        if case == "group-writable":
            real.chmod(0o770)
        if case == "unreadable":
            real.chmod(0o300)
        real_open = os.open

        def no_unnamed_inodes(path, flags, mode=0o777, *, dir_fd=None):
            if (flags & os.O_TMPFILE) == os.O_TMPFILE:
                raise OSError(errno.EOPNOTSUPP, os.strerror(errno.EOPNOTSUPP))
            return real_open(path, flags, mode, dir_fd=dir_fd)

        def no_locks(fd, operation):
            raise OSError(errno.ENOLCK, os.strerror(errno.ENOLCK))

        before = len(os.listdir("/proc/self/fd"))
        try:
            with monkeypatch.context() as patch:
                if case == "no-unnamed-inode":
                    patch.setattr(os, "open", no_unnamed_inodes)
                if case == "unlockable":
                    patch.setattr(fcntl, "flock", no_locks)
                with pytest.raises(EvidenceRouteRefused) as refused:
                    Supervisor([_spec()], pool=_pool(), runtime_factory=FakeRuntime, evidence_root=root)
        finally:
            real.chmod(0o700)
        assert refused.value.kind == "evidence_root_inadmissible"
        assert refused.value.cause == cause, str(refused.value)
        assert refused.value.phase == "declaration" and refused.value.pre_effect
        if case == "no-unnamed-inode":
            assert "errno=EOPNOTSUPP/95" in str(refused.value)
        assert sorted(item.name for item in real.iterdir()) == ["inner"]
        assert len(os.listdir("/proc/self/fd")) == before

    @pytest.mark.parametrize("change", [
        "root-made-group-writable", "root-renamed", "parent-of-root-renamed", "ancestor-became-a-pool",
        "root-moved-into-the-pool",
    ])
    def test_the_root_and_its_ancestors_are_judged_again_at_every_operation(self, tmp_path, change):
        parent = tmp_path / "parent"
        root = parent / "root"
        root.mkdir(parents=True)
        sup, *_ = _supervisor(evidence_root=root)
        lease = _claimed(sup)
        log_parent = root
        cause = None
        if change == "root-made-group-writable":
            root.chmod(0o770)
            kind, cause = "evidence_root_inadmissible", "group_or_other_writable"
        elif change == "root-renamed":
            root.rename(parent / "renamed")
            log_parent = parent / "renamed"
            kind = "route_outside_evidence_root"
        elif change == "parent-of-root-renamed":
            parent.rename(tmp_path / "moved")
            os.makedirs(root)  # the declared spelling now names a stranger
            kind = "route_relocated"
        elif change == "ancestor-became-a-pool":
            (parent / META_DIRNAME).mkdir()
            kind = "route_in_worker_pool"
        else:
            root.rename(_pool() / "moved-root")
            os.makedirs(root)
            # The held root is now an entry of the pool: refused before continuity is even asked.
            kind = "route_in_worker_pool"
        sentinel = tmp_path / "payload-started"
        try:
            result = sup.run_payload_bounded(
                lease, _writer_argv(sentinel), timeout=30.0, log_path=log_parent / "payload.log",
            )
        finally:
            root.chmod(0o700) if root.exists() else None
        assert _route_refusal(result, kind, "admission").effects["cause"] == cause
        assert not sentinel.exists()
        assert not (log_parent / "payload.log").exists()

    @pytest.mark.parametrize("route", ["beside-the-root", "through-an-alias-of-the-root", "dot-dot-out"])
    def test_a_route_outside_the_root_is_refused_never_redirected(self, tmp_path, route):
        root = tmp_path / "root"
        root.mkdir()
        sup, *_ = _supervisor(evidence_root=root)
        lease = _claimed(sup)
        os.symlink(root, tmp_path / "alias")
        log = {
            "beside-the-root": tmp_path / "beside" / "payload.log",
            "through-an-alias-of-the-root": tmp_path / "alias" / "payload.log",
            "dot-dot-out": root / ".." / "escaped.log",
        }[route]
        result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        _route_refusal(result, "route_outside_evidence_root", "admission")
        assert list(root.iterdir()) == [] and not (tmp_path / "beside").exists()
        assert not (tmp_path / "escaped.log").exists() and not (tmp_path / "ran").exists()


class TestEvidenceRouteContinuity:
    """Shared locks held from admission to close; identity and name continuity at
    every judgment; nothing created before its parent is judged; nothing removed
    after a refusal."""

    @pytest.mark.parametrize("moved", ["route-directory", "ancestor-above-root"])
    def test_restoring_a_held_directory_does_not_restore_its_admission(self, tmp_path, moved):
        # No payload, mutation of a foreign slot, or timing instrument: compare
        # two read-only judgments on the same held inode and same spelling.
        ancestor = tmp_path / "batch"
        root = ancestor / "evidence"
        folder = root / "session"
        folder.mkdir(parents=True)
        sup, *_ = _supervisor(evidence_root=root)
        lease = _claimed(sup)
        custody = CustodyRoot("test bounded route")
        sink = sup._log_sink(sup._slot("slot-1"), custody)
        assert sink is not None
        route = supervisor_module._EvidenceRoute(
            sink, folder / "run.log", sup._pool_log_owners, sup._recorder("dispatch", "slot-1"),
        )
        try:
            assert route.admit() == ("session", "run.log") and route.enter("session")
            # Ordinary concurrent work in the directory does not invalidate it.
            keep = folder / "keep"
            keep.write_bytes(b"authorized")
            keep.rename(folder / "retained")
            route.judge("pre_writer")
            original = folder if moved == "route-directory" else ancestor
            alternate = original.with_name("archiving")
            original.rename(alternate)
            alternate.rename(original)
            with pytest.raises(EvidenceRouteRefused) as refused:
                route.judge("pre_writer")
            assert refused.value.kind == "route_relocated" and refused.value.pre_effect
            assert (folder / "retained").read_bytes() == b"authorized"
            assert not (folder / "run.log").exists()
        finally:
            route.close()
            sup.release(lease)

    def test_every_route_directory_stays_shared_locked_until_the_log_is_closed(self, tmp_path, monkeypatch):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        (tmp_path / "a").mkdir()
        log = tmp_path / "a" / "b" / "payload.log"
        real_judge = supervisor_module._EvidenceRoute.judge
        seen: Dict[str, Any] = {}

        def observed_judge(route, phase):
            real_judge(route, phase)
            for held in route.chain:
                rows = _flock_rows(held.identity)
                assert rows == [("READ", os.getpid())], (phase, held.path, rows)
                contender = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=held.fd)
                try:
                    with pytest.raises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(contender)
            seen[phase] = [held.identity for held in route.chain]

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", observed_judge)
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        assert isinstance(result, BoundedPayloadResult), result
        assert log.read_bytes() == _PAYLOAD
        assert set(seen) == {
            "admission", "open", "pre_probe", "pre_mkdir", "post_mkdir", "pre_writer", "pre_payload",
            "pre_link", "post_link", "post_replace",
        }
        for identity in seen["post_replace"]:
            assert _flock_rows(identity) == [], "a route lock outlived the operation"
        for directory in (tmp_path, tmp_path / "a", tmp_path / "a" / "b"):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)

    @pytest.mark.parametrize("move", ["same-parent", "cross-parent"])
    @pytest.mark.parametrize("seam", ["pre_writer", "pre_payload", "pre_link", "post_link", "post_replace"])
    def test_a_relocation_before_any_judgment_is_refused_at_that_judgment(
        self, tmp_path, monkeypatch, seam, move,
    ):
        """Identity and name, at every judgment: a rename within the same parent keeps
        every inode on the chain and is still refused; after a name exists nothing is
        removed and the name is reported."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        (tmp_path / "elsewhere").mkdir()
        destination = tmp_path / ("evidence-renamed" if move == "same-parent" else "elsewhere/evidence")
        ground = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        real_judge = supervisor_module._EvidenceRoute.judge
        real_unlink, real_rmdir = supervisor_module.EvidenceGuard.unlink, os.rmdir
        real_os_unlink = os.unlink
        fired: List[str] = []
        removals: List[str] = []

        def judge_after_a_move(route, phase):
            if phase == seam and not fired:
                fired.append(phase)
                os.rename(evidence, destination)
            real_judge(route, phase)

        def record_unlink(guard, root, parent, reader, name, removed):
            removals.append(name)
            return real_unlink(guard, root, parent, reader, name, removed)

        sentinel = tmp_path / "payload-started"
        try:
            with monkeypatch.context() as patch:
                patch.setattr(supervisor_module._EvidenceRoute, "judge", judge_after_a_move)
                patch.setattr(supervisor_module.EvidenceGuard, "unlink", record_unlink)
                patch.setattr(os, "unlink", lambda *a, **k: removals.append(str(a)) or real_os_unlink(*a, **k))
                patch.setattr(os, "rmdir", lambda *a, **k: removals.append(str(a)) or real_rmdir(*a, **k))
                result = sup.run_payload_bounded(
                    lease, _writer_argv(sentinel), timeout=30.0, log_path=evidence / "payload.log",
                )
            assert fired == [seam], "the relocation schedule did not execute"
            assert removals == []
            ran = seam in ("pre_link", "post_link", "post_replace")
            assert sentinel.exists() == ran
            names = sorted(os.listdir(ground))
            if not ran:
                # Nothing happened yet: a refusal, and it says so structurally.
                _route_refusal(result, "route_relocated", seam)
                assert names == []
            else:
                effects = _partial(result, "route_relocated", seam, ran=True).effects
                assert effects["created"] == effects["removed"] == []
                if seam == "pre_link":
                    assert names == [] and effects["surviving"] == effects["uncertain"] == []
                else:
                    [named] = effects["surviving"]
                    if seam == "post_link":
                        assert len(names) == 1 and names[0].startswith(".vtcu-log-")
                        assert (named["kind"], named["path"]) == ("staging_name", str(evidence / names[0]))
                    else:
                        assert names == ["payload.log"] and (destination / "payload.log").read_bytes() == _PAYLOAD
                        assert (named["kind"], named["path"]) == ("final_name", str(evidence / "payload.log"))
                    assert named["identity"] == _identity(destination / names[0])
                    assert effects["uncertain"] == [
                        {"cause": "path_relocated", "subject": named["path"], "errno": None},
                    ]
        finally:
            os.close(ground)

    def test_a_same_named_directory_swapped_in_is_refused(self, tmp_path, monkeypatch):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        real_judge = supervisor_module._EvidenceRoute.judge
        fired: List[bool] = []

        def swap_then_judge(route, phase):
            if phase == "pre_writer" and not fired:
                fired.append(True)
                evidence.rename(tmp_path / "held-original")
                evidence.mkdir()
            real_judge(route, phase)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", swap_then_judge)
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=evidence / "payload.log",
            )
        assert fired == [True]
        _route_refusal(result, "route_relocated", "pre_writer")
        assert list(evidence.iterdir()) == [] and list((tmp_path / "held-original").iterdir()) == []

    def test_no_directory_is_created_under_a_parent_that_moved_since_its_judgment(self, tmp_path, monkeypatch):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        (tmp_path / "a").mkdir()
        real_unnamed = supervisor_module.EvidenceGuard.open_unnamed
        real_mkdir = supervisor_module.EvidenceGuard.mkdir
        made: List[str] = []

        def move_during_the_probe(guard, root, parent, fd):
            real_unnamed(guard, root, parent, fd)
            if not made and (tmp_path / "a").exists():
                (tmp_path / "a").rename(tmp_path / "a-moved")

        def recording_mkdir(guard, root, parent, name, outcome):
            made.append(name)
            return real_mkdir(guard, root, parent, name, outcome)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module.EvidenceGuard, "open_unnamed", move_during_the_probe)
            patch.setattr(supervisor_module.EvidenceGuard, "mkdir", recording_mkdir)
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=tmp_path / "a" / "new" / "payload.log",
            )
        _route_refusal(result, "route_relocated", "pre_mkdir")
        assert made == [], "a directory was created under a parent that had moved"
        assert list((tmp_path / "a-moved").iterdir()) == []

    def test_a_failure_after_a_directory_was_created_names_it(self, tmp_path, monkeypatch):
        """O-1: an ordinary error after this operation created a directory is typed and
        names it, never an untyped refusal that reads as 'nothing happened'."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        real_unnamed = supervisor_module.EvidenceGuard.open_unnamed
        unnamed: List[int] = []

        def second_unnamed_inode_fails(guard, root, parent, fd):
            unnamed.append(1)
            if len(unnamed) == 2:
                raise OSError(errno.EACCES, os.strerror(errno.EACCES))
            return real_unnamed(guard, root, parent, fd)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module.EvidenceGuard, "open_unnamed", second_unnamed_inode_fails)
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=tmp_path / "made" / "payload.log",
            )
        made = (tmp_path / "made").stat()
        partial = _partial(result, "route_io_error", "pre_writer", ran=False)
        assert partial.effects["errno"] == {"name": "EACCES", "number": errno.EACCES}
        assert partial.effects["created"] == [{
            "kind": "directory", "path": str(tmp_path / "made"),
            "directory": _identity(tmp_path), "identity": [made.st_dev, made.st_ino],
        }]
        assert list((tmp_path / "made").iterdir()) == [] and not (tmp_path / "ran").exists()
        # A raw failure after a created directory still propagates, naming it, and a
        # payload that could not be launched is never said to have run.
        with pytest.raises(FileNotFoundError) as raised:
            sup.run_payload_bounded(
                lease, [str(tmp_path / "no-executable")], timeout=30.0,
                log_path=tmp_path / "made-again" / "payload.log",
            )
        [note] = [note for note in raised.value.__notes__ if "directory " + str(tmp_path / "made-again") in note]
        assert "the payload was not started" in note and "the payload ran" not in note

    def test_a_conflicting_lock_released_within_the_retry_publishes(self, tmp_path):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        holder = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        fcntl.flock(holder, fcntl.LOCK_EX)
        release = threading.Timer(0.08, lambda: fcntl.flock(holder, fcntl.LOCK_UN))
        release.start()
        try:
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=evidence / "payload.log",
            )
        finally:
            release.join()
            os.close(holder)
        assert isinstance(result, BoundedPayloadResult), result
        assert (evidence / "payload.log").read_bytes() == _PAYLOAD

    @pytest.mark.parametrize("target", ["own-slot", "own-pool"])
    def test_this_supervisors_own_slot_or_pool_exchanged_onto_the_route_is_refused(
        self, tmp_path, monkeypatch, target,
    ):
        """Own pins are owners like any other: none is exempt from the lock or the judgment."""
        monkeypatch.setattr(supervisor_module, "ROUTE_LOCK_BACKOFF_S", (0.01,))
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        exchanged = _pool() / "slot-1" if target == "own-slot" else _pool()
        before = sorted(item.name for item in exchanged.iterdir())
        real_open = os.open
        fired: List[bool] = []

        def exchange_at_the_component(path, flags, mode=0o777, *, dir_fd=None):
            if dir_fd is not None and path == "evidence" and not fired:
                fired.append(True)
                TestExternalLogContinuity._exchange(exchanged, evidence)
                try:
                    return real_open(path, flags, mode, dir_fd=dir_fd)
                finally:
                    TestExternalLogContinuity._exchange(exchanged, evidence)
            return real_open(path, flags, mode, dir_fd=dir_fd)

        with monkeypatch.context() as patch:
            patch.setattr(os, "open", exchange_at_the_component)
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=evidence / "payload.log",
            )
        assert fired == [True]
        kind = "route_contended" if target == "own-slot" else "route_in_worker_pool"
        _route_refusal(result, kind, "open")
        assert sorted(item.name for item in exchanged.iterdir()) == before
        assert list(evidence.iterdir()) == []


class _FailingWriter:
    """The bounded-log writer with a forced ``write``/``flush`` error and, optionally, a failing close."""

    def __init__(self, stream: Any, fail: str, *, close_fails: bool = False) -> None:
        self._stream = stream
        self._fail = fail
        self._close_fails = close_fails

    def write(self, data: bytes) -> int:
        if self._fail == "write":
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        return self._stream.write(data)

    def flush(self) -> None:
        if self._fail == "flush":
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        self._stream.flush()

    def close(self) -> None:
        self._stream.close()
        if self._close_fails:
            raise OSError(errno.EIO, os.strerror(errno.EIO))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def _utc(stamp: str) -> float:
    assert stamp.endswith("Z"), stamp
    return datetime.fromisoformat(stamp[:-1] + "+00:00").timestamp()


class TestBoundedReceiptTruth:
    """A receipt says what happened.  No effect: a refusal, structured.  Any
    effect: a partial outcome naming it, never a refusal.  A publication: the inode
    written and when its route was last judged, never a lasting claim on the name."""

    def test_a_published_log_carries_the_inode_it_wrote_and_when_its_route_was_last_judged(
        self, tmp_path, monkeypatch,
    ):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        log = tmp_path / "evidence" / "payload.log"
        real_judge = supervisor_module._EvidenceRoute.judge
        final: Dict[str, float] = {}

        def timed_judge(route, phase):
            real_judge(route, phase)
            if phase == "post_replace":
                final["judged"] = time.time()

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", timed_judge)
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        returned = time.time()
        assert isinstance(result, BoundedPayloadResult), result
        assert list(result.log_identity) == _identity(log)
        assert final["judged"] <= _utc(result.verified_at_utc) <= returned
        assert result.log_path == str(log) and log.read_bytes() == _PAYLOAD

    def test_interruption_during_destination_pin_leaks_no_file_and_never_starts_payload(self, tmp_path, monkeypatch):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        log = tmp_path / "previous"
        log.write_bytes(b"previous publication")
        before = _identity(log)
        capture = supervisor_module.capture_open
        opened = []

        def interrupt_after_open(entry, path, flags, *args, **kwargs):
            fd = capture(entry, path, flags, *args, **kwargs)
            if path == log.name and flags & os.O_PATH:
                opened.append(fd)
                raise KeyboardInterrupt
            return fd

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module, "capture_open", interrupt_after_open)
            with pytest.raises(KeyboardInterrupt):
                sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        [fd] = opened
        try:
            current = os.fstat(fd)
        except OSError as closed:
            assert closed.errno == errno.EBADF
        else:
            assert [current.st_dev, current.st_ino] != before, "the interrupted operation retained its O_PATH pin"
        assert not (tmp_path / "ran").exists()
        assert _identity(log) == before and log.read_bytes() == b"previous publication"

    def test_two_publications_to_one_name_are_told_apart_by_identity(self, tmp_path):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        log = tmp_path / "evidence" / "shared.log"
        first = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran-1"), timeout=30.0, log_path=log)
        second = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran-2"), timeout=30.0, log_path=log)
        assert isinstance(first, BoundedPayloadResult) and isinstance(second, BoundedPayloadResult)
        assert first.log_path == second.log_path and first.log_identity != second.log_identity
        # The spelling is shared; only the identity says whose bytes the name holds now.
        assert list(second.log_identity) == _identity(log) != list(first.log_identity)

    @pytest.mark.parametrize("failure, phase, number", [
        ("write", "payload", errno.ENOSPC),
        ("write-then-close", "payload", errno.ENOSPC),
        ("flush", "payload", errno.EIO),
        ("link", "link", errno.EMLINK),
    ])
    def test_a_failure_after_the_payload_ran_is_partial_never_a_refusal(
        self, tmp_path, monkeypatch, failure, phase, number,
    ):
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        real_leaf = sup._open_sink_leaf

        def failing_leaf(route):
            stream = real_leaf(route)
            mode = "write" if failure.startswith("write") else failure
            return _FailingWriter(stream, mode, close_fails=failure == "write-then-close")

        def failing_link(guard, root, parent, reader, name, linked):
            raise OSError(errno.EMLINK, os.strerror(errno.EMLINK))

        sentinel = tmp_path / "ran"
        with monkeypatch.context() as patch:
            if failure == "link":
                patch.setattr(supervisor_module.EvidenceGuard, "link", failing_link)
            else:
                patch.setattr(sup, "_open_sink_leaf", failing_leaf)
            result = sup.run_payload_bounded(
                lease, _writer_argv(sentinel), timeout=30.0, log_path=evidence / "payload.log",
            )
        assert sentinel.exists()
        # A writer that also cannot close does not hide what stopped the operation.
        effects = _partial(result, "route_io_error", phase, ran=True).effects
        assert effects["errno"] == {"name": errno.errorcode[number], "number": number}
        assert effects["created"] == effects["surviving"] == effects["removed"] == effects["uncertain"] == []
        assert list(evidence.iterdir()) == []

    @pytest.mark.parametrize("cleanup", ["removed", "already-gone", "failed"])
    def test_a_failed_replace_reports_what_its_cleanup_did(self, tmp_path, monkeypatch, cleanup):
        """After ``renameat2`` fails (F5b, still open) the staging name is unlinked
        only while it still names the linked inode: the receipt says whether it was
        removed, already gone or left, and that the removal was not atomically
        verified by the ordinary VFS."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        real_replace = supervisor_module.EvidenceGuard.replace
        real_unlink = supervisor_module.EvidenceGuard.unlink
        staged: Dict[str, Any] = {}

        def failing_replace(guard, root, parent, reader, staging, final, replaced, initial):
            staged["name"] = staging
            staged["identity"] = _identity(evidence / staging)
            if cleanup == "already-gone":
                os.rename(evidence / staging, evidence / "taken-away")
            raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))

        def failing_unlink(guard, root, parent, reader, name, removed):
            if cleanup == "failed":
                raise OSError(errno.EACCES, os.strerror(errno.EACCES))
            return real_unlink(guard, root, parent, reader, name, removed)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module.EvidenceGuard, "replace", failing_replace)
            patch.setattr(supervisor_module.EvidenceGuard, "unlink", failing_unlink)
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=evidence / "payload.log",
            )
        effects = _partial(result, "route_io_error", "replace", ran=True).effects
        assert effects["errno"] == {"name": "EXDEV", "number": errno.EXDEV}
        path = str(evidence / staged["name"])
        name = {
            "kind": "staging_name", "path": path, "directory": _identity(evidence), "identity": staged["identity"],
        }
        if cleanup == "removed":
            assert (effects["surviving"], effects["removed"]) == ([], [name])
            assert effects["uncertain"] == [{"cause": "removed_unverified", "subject": path, "errno": None}]
            assert sorted(os.listdir(evidence)) == []
        elif cleanup == "already-gone":
            assert effects["surviving"] == effects["removed"] == []
            assert effects["uncertain"] == [{
                "cause": "absent_at_cleanup", "subject": path,
                "errno": {"name": "ENOENT", "number": errno.ENOENT},
            }]
            assert _identity(evidence / "taken-away") == staged["identity"]
        else:
            assert (effects["surviving"], effects["removed"]) == ([name], [])
            assert effects["uncertain"] == [{
                "cause": "cleanup_failed", "subject": path, "errno": {"name": "EACCES", "number": errno.EACCES},
            }]
            assert _identity(Path(path)) == staged["identity"]

    def test_a_late_occupant_of_an_absent_destination_is_never_published_over(
        self, tmp_path, monkeypatch,
    ):
        """The initial destination was absent: publication is an atomic
        RENAME_NOREPLACE, so a normal authored file placed before the rename
        survives untouched and the partial reports the truthful EEXIST cleanup."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        log = evidence / "payload.log"
        occupant = b"a normal authored file that arrived late\n"
        placed: Dict[str, Any] = {}
        real_replace = supervisor_module.EvidenceGuard.replace

        def occupy_then_replace(guard, root, parent, reader, staging, name, replaced, initial):
            placed["initial"] = initial
            if "identity" not in placed:
                (evidence / name).write_bytes(occupant)
                placed["identity"] = _identity(evidence / name)
            return real_replace(guard, root, parent, reader, staging, name, replaced, initial)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module.EvidenceGuard, "replace", occupy_then_replace)
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log,
            )
        assert placed["initial"] == -1
        effects = _partial(result, "route_io_error", "replace", ran=True).effects
        assert effects["errno"] == {"name": "EEXIST", "number": errno.EEXIST}
        assert log.read_bytes() == occupant and _identity(log) == placed["identity"]
        [removed] = effects["removed"]
        assert removed["kind"] == "staging_name" and effects["surviving"] == []
        assert effects["uncertain"] == [{
            "cause": "removed_unverified", "subject": removed["path"], "errno": None,
        }]
        assert sorted(os.listdir(evidence)) == ["payload.log"]

    def test_a_distinct_occupant_of_an_existing_destination_is_refused_not_replaced(
        self, tmp_path, monkeypatch,
    ):
        """The initial destination existed: the initial object's identity is
        compared immediately before a plain replacement. A different normal
        authored file that took the name is refused and left untouched; the
        comparison is not an atomic inode-CAS, which is documented, not claimed."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        log = evidence / "payload.log"
        log.write_bytes(b"the initial authorized bytes\n")
        initial_identity = _identity(log)
        unrelated = tmp_path / "unrelated.log"
        unrelated.write_bytes(b"an unrelated normal authored file\n")
        observed: Dict[str, Any] = {}
        real_replace = supervisor_module.EvidenceGuard.replace

        def substitute_then_replace(guard, root, parent, reader, staging, name, replaced, initial):
            if "held" not in observed:
                flags = fcntl.fcntl(initial, fcntl.F_GETFL)
                held = os.fstat(initial)
                observed["held"] = True
                observed["read_only"] = flags & os.O_ACCMODE
                observed["o_path"] = bool(flags & os.O_PATH)
                observed["held_identity"] = [held.st_dev, held.st_ino]
            if "identity" not in observed:
                os.replace(unrelated, evidence / name)
                observed["identity"] = _identity(evidence / name)
            return real_replace(guard, root, parent, reader, staging, name, replaced, initial)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module.EvidenceGuard, "replace", substitute_then_replace)
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log,
            )
        assert observed["read_only"] == os.O_RDONLY and observed["o_path"]
        assert observed["held_identity"] == initial_identity
        effects = _partial(result, "route_io_error", "replace", ran=True).effects
        assert effects["errno"] == {"name": "ESTALE", "number": errno.ESTALE}
        assert log.read_bytes() == b"an unrelated normal authored file\n"
        assert _identity(log) == observed["identity"]
        [removed] = effects["removed"]
        assert removed["kind"] == "staging_name" and effects["surviving"] == []
        assert sorted(os.listdir(evidence)) == ["payload.log"] and not unrelated.exists()

    @staticmethod
    def _fail_one_close_after(patch: Any, sup: Supervisor, seam: str, phase: str) -> Dict[str, Any]:
        """Once the ``phase`` judgment has run, make one close at ``seam`` fail with ``EIO``.

        ``writer``: the log writer's next close (the publication's own close, before
        the link, has already succeeded); ``reader``: the read-only descriptor the name
        is linked through; ``route``: the first route descriptor released.  The
        descriptor is really closed before the error is raised, as Linux does.
        """
        state: Dict[str, Any] = {"armed": False, "failed": [], "readers": set(), "route": set()}
        route_cls = supervisor_module._EvidenceRoute
        real_judge, real_open, real_close, real_leaf = route_cls.judge, os.open, os.close, sup._open_sink_leaf

        def fail_once(target: str) -> None:
            if state["armed"] and seam == target and not state["failed"]:
                state["failed"].append(target)
                raise OSError(errno.EIO, os.strerror(errno.EIO))

        def judge(route, judged):
            try:
                real_judge(route, judged)
            finally:
                if judged == phase:
                    state["armed"], state["judged"], state["route"] = True, time.time(), set(route.descriptors)

        def opening(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if str(path).startswith("/proc/self/fd/"):
                state["readers"].add(fd)
            return fd

        def closing(fd):
            real_close(fd)
            if fd in state["readers"]:
                fail_once("reader")
            elif fd in state["route"]:
                fail_once("route")

        class Writer:
            def __init__(self, stream: Any) -> None:
                self._stream = stream

            def close(self) -> None:
                self._stream.close()
                fail_once("writer")

            def __getattr__(self, name: str) -> Any:
                return getattr(self._stream, name)

        patch.setattr(route_cls, "judge", judge)
        patch.setattr(os, "open", opening)
        patch.setattr(os, "close", closing)
        patch.setattr(sup, "_open_sink_leaf", lambda *a: Writer(real_leaf(*a)))
        return state

    @staticmethod
    def _released(*directories: Path) -> None:
        """No shared lock of the operation survives it: each directory can be locked exclusively."""
        for directory in directories:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)

    @pytest.mark.parametrize("seam", ["writer", "reader", "route"])
    def test_a_close_failure_after_the_publication_keeps_the_published_log_in_the_partial(
        self, tmp_path, monkeypatch, seam,
    ):
        """RB-1: once the ``post_replace`` judgment passed the log is published, and a
        failure while the operation closes cannot erase that: the partial names the
        final name with the written inode and carries the identity and judgment time.
        Not a success (the failure is reported), not an exception, not empty."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        log = tmp_path / "evidence" / "made" / "payload.log"
        with monkeypatch.context() as patch:
            state = self._fail_one_close_after(patch, sup, seam, "post_replace")
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        returned = time.time()
        assert state["failed"] == [seam], "the close failure was not injected"
        partial = _partial(result, "route_io_error", "post_replace", ran=True)
        effects = partial.effects
        identity = _identity(log)
        assert log.read_bytes() == _PAYLOAD and os.stat(log).st_nlink == 1
        assert effects["errno"] == {"name": "EIO", "number": errno.EIO}
        assert effects["surviving"] == [
            {"kind": "final_name", "path": str(log), "directory": _identity(log.parent), "identity": identity},
        ]
        assert [(made["kind"], made["path"]) for made in effects["created"]] == [
            ("directory", str(tmp_path / "evidence")), ("directory", str(tmp_path / "evidence" / "made")),
        ]
        assert effects["removed"] == effects["uncertain"] == []
        assert partial.log_identity == identity
        assert state["judged"] <= _utc(partial.verified_at_utc) <= returned
        # A route/cleanup failure is not a finishing step: the list stays empty, and
        # the pair requires the completed block (the payload's own exit evidence).
        assert partial.finalization == []
        assert _completed(partial) == {"returncode": 0, "output_bytes": len(_PAYLOAD), "timed_out": False}
        wire = partial.to_dict()
        assert wire["finalization"] == [] and wire["completed"] == partial.completed
        assert sorted(os.listdir(log.parent)) == ["payload.log"]
        self._released(tmp_path / "evidence", log.parent)

    @pytest.mark.parametrize("seam", ["writer", "route"])
    def test_a_stop_between_the_link_and_its_judgment_is_not_a_publication(self, tmp_path, monkeypatch, seam):
        """Control: a refusal at ``post_link`` followed by a failing close keeps the
        refusal, names the staging name, and claims no publication."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        destination = tmp_path / "evidence-moved"
        real_judge = supervisor_module._EvidenceRoute.judge

        def move_at_post_link(route, phase):
            if phase == "post_link":
                os.rename(evidence, destination)
            real_judge(route, phase)

        with monkeypatch.context() as patch:
            patch.setattr(supervisor_module._EvidenceRoute, "judge", move_at_post_link)
            state = self._fail_one_close_after(patch, sup, seam, "post_link")
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=evidence / "payload.log",
            )
        assert state["failed"] == [seam], "the close failure was not injected"
        partial = _partial(result, "route_relocated", "post_link", ran=True)
        [staging] = os.listdir(destination)
        assert staging.startswith(".vtcu-log-") and (destination / staging).read_bytes() == _PAYLOAD
        [named] = partial.effects["surviving"]
        assert (named["kind"], named["path"], named["identity"]) == (
            "staging_name", str(evidence / staging), _identity(destination / staging),
        )
        assert partial.log_identity is None and partial.verified_at_utc is None
        assert "published" not in partial.detail
        self._released(destination)

    @pytest.mark.parametrize("stop", ["write", "pre_payload"])
    def test_a_route_that_cannot_be_released_never_replaces_the_stop(self, tmp_path, monkeypatch, stop):
        """A failed release after a stop that had effects is a note on that stop: the
        partial still names what happened, never a raw exception or a refusal."""
        sup, *_ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        evidence.mkdir()
        destination = tmp_path / "evidence-moved"
        real_judge = supervisor_module._EvidenceRoute.judge
        real_leaf = sup._open_sink_leaf

        def move_at_pre_payload(route, phase):
            if phase == "pre_payload":
                os.rename(evidence, destination)
            real_judge(route, phase)

        with monkeypatch.context() as patch:
            if stop == "write":
                patch.setattr(sup, "_open_sink_leaf", lambda *a: _FailingWriter(real_leaf(*a), "write"))
            else:
                patch.setattr(supervisor_module._EvidenceRoute, "judge", move_at_pre_payload)
            state = self._fail_one_close_after(patch, sup, "route", "pre_payload")
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=evidence / "made" / "payload.log",
            )
        assert state["failed"] == ["route"], "the release failure was not injected"
        if stop == "write":
            effects = _partial(result, "route_io_error", "payload", ran=True).effects
            assert effects["errno"] == {"name": "ENOSPC", "number": errno.ENOSPC}
            self._released(evidence, evidence / "made")
        else:
            effects = _partial(result, "route_relocated", "pre_payload", ran=False).effects
            assert [made["path"] for made in effects["created"]] == [str(evidence / "made")]
            assert effects["uncertain"] == [
                {"cause": "path_relocated", "subject": str(evidence / "made"), "errno": None},
            ]
            self._released(destination, destination / "made")
        assert result.log_identity is None and result.verified_at_utc is None


class _UnclosableCommand(_FakeCommand):
    """A payload command whose ``close()`` does its work and then fails, as close(2) closes, then errs.

    ``refuse_descriptors`` makes ``pass_fds`` refuse first, as a command whose
    descriptor no longer names its pinned inode does, before anything is dispatched.
    """

    def __init__(self, argv: List[str], error: BaseException, *, refuse_descriptors: bool = False) -> None:
        super().__init__(argv)
        self.error = error
        self.refuse_descriptors = refuse_descriptors
        self.closes = 0

    @property
    def pass_fds(self) -> tuple:
        if self.refuse_descriptors:
            raise SlotIdentityRefused("slot ownership refused: the command's descriptor moved")
        return super().pass_fds

    def close(self) -> None:
        self.closes += 1
        super().close()
        raise self.error


def _unclosable(fake: FakeRuntime, error: BaseException, **kw: Any) -> List[_UnclosableCommand]:
    """Make every payload command ``fake`` builds fail to close; the commands built so far."""
    built: List[_UnclosableCommand] = []

    def payload_command(argv: List[str], launch_class: str = "M5") -> _UnclosableCommand:
        built.append(_UnclosableCommand(argv, error, **kw))
        return built[-1]

    fake.payload_command = payload_command  # type: ignore[method-assign]
    return built


def _waiting_argv(go: Path) -> List[str]:
    """A payload that writes ``_PAYLOAD`` once ``go`` exists."""
    return [
        sys.executable, "-c",
        f"import os, sys, time\nwhile not os.path.exists({str(go)!r}):\n    time.sleep(0.01)\n"
        f"sys.stdout.buffer.write({_PAYLOAD!r})",
    ]


def _detail(result: Any) -> str:
    """The detail an operation's outcome tells: a quota observation's breach detail, else its own."""
    return result.quota()["detail"] if isinstance(result, WorkerObservation) else result.detail


#: v3 finishing-step tokens: the contract's closed vocabulary (M2-D1/M2-D2).
_COMMAND_CLOSE = "command_close"
_AUTHORITY_RELEASE = "authority_release"
#: The ``effects.cause`` token M2 gives a finishing step (never the error's errno).
_COMMAND_NOT_CLOSED = "command_not_closed"
_AUTHORITY_NOT_RELEASED = "authority_not_released"


def _finalization(step: str, error: str, *, number: Optional[int] = None) -> Dict[str, Any]:
    """One v3 finalization entry: a finishing step that failed, as the receipt says it.

    A close that raised is ``may_have_applied`` (the contract's only outcome for a
    finishing failure); ``errno`` is the failure's own record, never the route's.
    """
    return {
        "step": step,
        "outcome": "may_have_applied",
        "error": error,
        "errno": None if number is None else {"name": errno.errorcode[number], "number": number},
    }


def _completed(result: Any) -> Dict[str, Any]:
    """The v3 ``completed`` block of a partial that carries a publication pair (closed shape, no tail)."""
    completed = result.completed
    assert set(completed) == {"returncode", "output_bytes", "timed_out"}, completed
    assert "tail" not in completed
    return completed


def _published(result: WorkerObservation) -> Dict[str, Any]:
    """The v3 quota publication record an observation with an authentic receipt carries (closed shape)."""
    publication = result.quota()["publication"]
    assert set(publication) == {"outcome", "log_identity", "verified_at_utc", "effects"}, publication
    return publication


class TestBoundedFinalization:
    """M-2: finishing an operation - closing its payload command, counting it out,
    releasing the slot authority shutdown left to it - never replaces the outcome
    the operation established, and a failure there never stops the rest of it."""

    @staticmethod
    def _drained(sup: Supervisor, lease: WorkerLease) -> None:
        """The operation is counted out: once its lease is released the slot resets."""
        assert sup._slot("slot-1").operations == 0
        assert sup.release(lease) is True
        assert isinstance(sup.reset("slot-1"), WorkerObservation)

    @pytest.mark.parametrize("error, number", [
        (RuntimeError("close seam"), None),
        (OSError(errno.EIO, os.strerror(errno.EIO)), errno.EIO),
    ], ids=["runtime-error", "eio"])
    def test_a_command_that_cannot_close_never_erases_a_publication(self, tmp_path, error, number):
        """The log was published, then the command failed to close.  The receipt is the
        partial every failure after a publication is - the published log with its
        identity and judgment time - never an exception that drops it and never a success."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _unclosable(fakes[0], error)
        log = tmp_path / "evidence" / "payload.log"
        result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        # M2: the established result was a published success; the finishing failure
        # makes the partial's kind the finishing one, and the step is named structurally.
        partial = _partial(result, "finalization_incomplete", "post_replace", ran=True)
        identity = _identity(log)
        assert log.read_bytes() == _PAYLOAD and os.stat(log).st_nlink == 1
        assert partial.log_identity == identity and partial.verified_at_utc is not None
        assert [(made["kind"], made["identity"]) for made in partial.effects["surviving"]] == [("final_name", identity)]
        # M2-D2: the trigger is the finishing step, never a route errno; the errno is in finalization.
        assert partial.effects["cause"] == _COMMAND_NOT_CLOSED
        assert partial.effects["errno"] is None
        assert partial.effects["phase"] == "post_replace"
        assert partial.finalization == [_finalization(_COMMAND_CLOSE, type(error).__name__, number=number)]
        completed = _completed(partial)
        assert completed == {"returncode": 0, "output_bytes": len(_PAYLOAD), "timed_out": False}
        wire = partial.to_dict()
        assert wire["finalization"] == partial.finalization
        assert wire["completed"] == completed
        assert load_worker_receipt_json(json.dumps(wire)) == partial
        assert supervisor_module.COMMAND_NOT_CLOSED in partial.detail
        assert [command.closes for command in built] == [1]
        self._drained(sup, lease)

    def test_a_published_partial_reports_the_payload_exit_status_it_reached(self, tmp_path):
        """M2-D2: the payload's exit status survives a finishing failure as ``completed``."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _unclosable(fakes[0], RuntimeError("close seam"))
        log = tmp_path / "evidence" / "payload.log"
        payload = b"exited seven\n"
        argv = [
            sys.executable, "-c",
            f"import sys; sys.stdout.buffer.write({payload!r}); sys.stdout.flush(); raise SystemExit(3)",
        ]
        result = sup.run_payload_bounded(lease, argv, timeout=30.0, log_path=log)
        partial = _partial(result, "finalization_incomplete", "post_replace", ran=True)
        assert partial.log_identity == _identity(log) and log.read_bytes() == payload
        assert partial.finalization == [_finalization(_COMMAND_CLOSE, "RuntimeError")]
        assert _completed(partial) == {"returncode": 3, "output_bytes": len(payload), "timed_out": False}
        assert [command.closes for command in built] == [1]
        self._drained(sup, lease)

    def test_a_timed_out_payload_keeps_its_timeout_through_a_finishing_failure(self, tmp_path):
        """M2-D2: a per-call timeout is not a quota breach; if the command then cannot
        close, the partial still says the payload timed out (and how it ended)."""
        sup, fakes = TestRunPayloadBounded._real_clock_supervisor()
        _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup, ttl=3600.0, wall_limit=1800.0)
        built = _unclosable(fakes[0], RuntimeError("close seam"))
        log = tmp_path / "evidence" / "payload.log"
        payload = b"timed out\n"
        argv = [
            sys.executable, "-c",
            f"import sys, time; sys.stdout.buffer.write({payload!r}); sys.stdout.flush(); time.sleep(20)",
        ]
        result = sup.run_payload_bounded(lease, argv, timeout=0.5, log_path=log)
        partial = _partial(result, "finalization_incomplete", "post_replace", ran=True)
        assert partial.log_identity == _identity(log) and log.read_bytes() == payload
        completed = _completed(partial)
        assert completed["timed_out"] is True and completed["output_bytes"] == len(payload)
        assert completed["returncode"] == -signal.SIGKILL       # ended by the supervisor's kill, never a claim of exit
        assert [command.closes for command in built] == [1]
        slot = sup._slot("slot-1")
        assert (slot.generation, slot.reaps) == (0, 0), "a per-call timeout is not a quota breach"
        sup.shutdown()

    @pytest.mark.parametrize("outcome", ["published-partial", "stopped-partial", "refusal", "quota"])
    def test_a_command_that_cannot_close_keeps_the_outcome_it_follows(self, tmp_path, monkeypatch, outcome):
        """A partial, a refusal or a quota reap keeps its carrier, kind, phase and
        publication; its detail names the failed close; the operation is counted out."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8) if outcome == "quota" else _claimed(sup)
        generation = sup._slot("slot-1").generation
        built = _unclosable(fakes[0], RuntimeError("close seam"))
        log = tmp_path / "evidence" / "payload.log"
        with monkeypatch.context() as patch:
            if outcome == "published-partial":
                TestBoundedReceiptTruth._fail_one_close_after(patch, sup, "writer", "post_replace")
            elif outcome == "stopped-partial":
                real_leaf = sup._open_sink_leaf
                patch.setattr(sup, "_open_sink_leaf", lambda *a: _FailingWriter(real_leaf(*a), "write"))
            elif outcome == "refusal":
                log = tmp_path.parent / f"{tmp_path.name}-outside" / "payload.log"
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        if outcome == "published-partial":
            partial = _partial(result, "route_io_error", "post_replace", ran=True)
            assert partial.log_identity == _identity(log)
            # The route failure came first and is retained: the finishing step never
            # replaces the kind, the cause or the errno it established.
            assert partial.effects["errno"] == {"name": "EIO", "number": errno.EIO}
            assert partial.finalization == [_finalization(_COMMAND_CLOSE, "RuntimeError")]
            assert _completed(partial) == {"returncode": 0, "output_bytes": len(_PAYLOAD), "timed_out": False}
            assert partial.detail.index("route_io_error") < partial.detail.index(supervisor_module.COMMAND_NOT_CLOSED)
        elif outcome == "stopped-partial":
            partial = _partial(result, "route_io_error", "payload", ran=True)
            assert partial.log_identity is None
            assert partial.effects["errno"] == {"name": "ENOSPC", "number": errno.ENOSPC}
            assert partial.finalization == [_finalization(_COMMAND_CLOSE, "RuntimeError")]
            # No publication, so no completed block exists at all - not even as null.
            assert partial.completed is None and "completed" not in partial.to_dict()
        elif outcome == "refusal":
            refusal = _route_refusal(result, "route_outside_evidence_root", "admission")
            assert refusal.finalization == [_finalization(_COMMAND_CLOSE, "RuntimeError")]
            assert not hasattr(refusal, "completed")
        else:
            assert isinstance(result, WorkerObservation) and result.quota()["kind"] == "output_size"
            assert result.quota()["generation_after"] == generation + 1 and fakes[0].stop_count == 1
            assert result.receipt()["detail"] == result.quota()["detail"]
            # A quota carrier has no finishing block of its own; its publication is separate.
            assert not hasattr(result, "finalization")
            assert _published(result)["outcome"] in {"published", "stopped"}
        assert supervisor_module.COMMAND_NOT_CLOSED in _detail(result)
        assert [command.closes for command in built] == [1]
        assert sup._slot("slot-1").operations == 0
        if outcome == "quota":                       # the breach reaped the slot, and its lease with it
            assert isinstance(sup.reset("slot-1"), WorkerObservation)
        else:
            self._drained(sup, lease)

    def test_a_stop_on_its_way_out_keeps_its_type_and_names_the_failed_close(self, tmp_path):
        """A launch failure still propagates as itself (NF-6 is not changed here); the
        failed close is a note on it, and the operation is counted out."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _unclosable(fakes[0], RuntimeError("close seam"))
        with pytest.raises(FileNotFoundError) as raised:
            sup.run_payload_bounded(
                lease, [str(tmp_path / "no-such-payload")], timeout=30.0, log_path=tmp_path / "evidence" / "x.log",
            )
        assert any(supervisor_module.COMMAND_NOT_CLOSED in note for note in getattr(raised.value, "__notes__", []))
        assert [command.closes for command in built] == [1]
        self._drained(sup, lease)

    def test_an_interrupt_while_closing_still_counts_the_operation_out(self, tmp_path):
        """An interruption is not a failed close: it propagates, after the count drained,
        naming the outcome it interrupted."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _unclosable(fakes[0], KeyboardInterrupt())
        log = tmp_path / "evidence" / "payload.log"
        with pytest.raises(KeyboardInterrupt) as raised:
            sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        assert any("BoundedPayloadResult" in note for note in getattr(raised.value, "__notes__", []))
        assert log.read_bytes() == _PAYLOAD
        assert [command.closes for command in built] == [1]
        self._drained(sup, lease)

    @pytest.mark.parametrize("stop", ["descriptors", "log-sink", "wall-time"])
    def test_a_command_that_cannot_close_before_dispatch_keeps_the_refusal_or_the_reap(
        self, tmp_path, monkeypatch, stop,
    ):
        """A stop before dispatch closes the command it built; a failed close is told on
        the refusal, and an exhausted wall time still reaps the slot."""
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0, wall_limit=100.0)
        generation = sup._slot("slot-1").generation
        built = _unclosable(fakes[0], RuntimeError("close seam"), refuse_descriptors=stop == "descriptors")
        sentinel = tmp_path / "ran"
        with monkeypatch.context() as patch:
            if stop == "log-sink":
                def refuse(slot, custody):
                    raise SlotIdentityRefused("slot ownership refused: the pool moved")
                patch.setattr(sup, "_log_sink", refuse)
            elif stop == "wall-time":
                clock.advance(100.0)
            result = sup.run_payload_bounded(
                lease, _writer_argv(sentinel), timeout=30.0, log_path=tmp_path / "evidence" / "x.log",
            )
        assert not sentinel.exists()
        if stop == "wall-time":
            assert isinstance(result, WorkerObservation) and result.quota()["kind"] == "wall_time"
            assert result.quota()["generation_after"] == generation + 1 and fakes[0].stop_count == 1
            assert isinstance(sup.gate(lease), WorkerRefusal)
            # Nothing was dispatched, so no capped log was opened: native null, not omitted.
            assert result.quota()["publication"] is None
            assert result.receipt()["publication"] is None
        else:
            assert isinstance(result, WorkerRefusal)
            assert result.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
            assert result.finalization == [_finalization(_COMMAND_CLOSE, "RuntimeError")]
        assert supervisor_module.COMMAND_NOT_CLOSED in _detail(result)
        assert [command.closes for command in built] == [1]
        assert sup._slot("slot-1").operations == 0

    @pytest.mark.parametrize("failing, record_losses", [
        ("command", ()), ("authority", ()), ("both", ()),
        ("both", (supervisor_module.COMMAND_NOT_CLOSED,)),
        ("both", (supervisor_module.COMMAND_NOT_CLOSED, supervisor_module.AUTHORITY_NOT_RELEASED)),
    ], ids=["command", "authority", "both", "close-record-unavailable", "both-records-unavailable"])
    def test_shutdown_during_an_operation_that_cannot_be_finished_still_releases_the_authority(
        self, tmp_path, monkeypatch, failing, record_losses,
    ):
        """Shutdown leaves the authority to the operation still using it.  Neither a
        command that cannot close nor an authority release that fails keeps the
        operation counted, keeps the authority from being released, or erases the
        published log from the receipt."""
        go = tmp_path / "go"
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0)
        built = _unclosable(fakes[0], RuntimeError("close seam")) if failing != "authority" else []
        log = tmp_path / "evidence" / "payload.log"
        box: Dict[str, Any] = {}
        real_close = SlotOwnership.close
        missed = []
        original_record = supervisor_module._Dispatched.failed

        def record(owner, what, error):
            if what in record_losses:
                missed.append(what)
                raise MemoryError("ordinary failure list unavailable")
            return original_record(owner, what, error)

        def close_then_fail(owner: SlotOwnership) -> None:
            real_close(owner)
            raise RuntimeError("authority release seam")

        runner = _in_thread(
            lambda: sup.run_payload_bounded(lease, _waiting_argv(go), timeout=60.0, log_path=log), box, "result",
        )
        try:
            deadline = time.monotonic() + 5.0
            while sup._slot("slot-1").operations != 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            sup.shutdown()
            assert sup._slot("slot-1").operations == 1 and sup._slot("slot-1").ownership is not None
            with monkeypatch.context() as patch:
                if record_losses:
                    patch.setattr(supervisor_module._Dispatched, "failed", record)
                if failing != "command":
                    patch.setattr(SlotOwnership, "close", close_then_fail)
                go.touch()
                runner.join(10.0)
        finally:
            go.touch()                                   # the payload is never left waiting
            runner.join(10.0)
        assert not runner.is_alive()
        assert tuple(missed) == record_losses
        partial = _partial(box["result"], "finalization_incomplete", "post_replace", ran=True)
        assert partial.log_identity == _identity(log)
        told = {
            supervisor_module.COMMAND_NOT_CLOSED: failing != "authority",
            supervisor_module.AUTHORITY_NOT_RELEASED: failing != "command",
        }
        assert {what: what in partial.detail for what in told} == told
        # M2-D1/D2: the ordered finishing failures, and the first one as the cause.
        expected: List[Dict[str, Any]] = []
        if failing != "authority":
            expected.append(_finalization(_COMMAND_CLOSE, "RuntimeError"))
        if failing != "command":
            expected.append(_finalization(_AUTHORITY_RELEASE, "RuntimeError"))
        assert partial.finalization == expected
        assert partial.effects["cause"] == (
            _AUTHORITY_NOT_RELEASED if failing == "authority" else _COMMAND_NOT_CLOSED
        )
        assert partial.effects["errno"] is None
        assert _completed(partial) == {"returncode": 0, "output_bytes": len(_PAYLOAD), "timed_out": False}
        if failing == "both":
            assert partial.detail.index(supervisor_module.COMMAND_NOT_CLOSED) < partial.detail.index(
                supervisor_module.AUTHORITY_NOT_RELEASED
            )
        assert partial.to_dict()["finalization"] == expected
        assert [command.closes for command in built] == ([1] if failing != "authority" else [])
        assert sup._slot("slot-1").operations == 0
        competitor = SlotOwnership.acquire(fakes[0].spec, pool=_pool(), create=False, holder="competitor", custody=CustodyRoot("test caller"))
        competitor.close()

    def test_a_command_that_cannot_close_counts_out_only_its_own_operation(self, tmp_path):
        """With two operations in flight, the one whose command cannot close counts out
        once: the other still holds off a reset until it finishes too."""
        go_first, go_second = tmp_path / "go-first", tmp_path / "go-second"
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0)
        commands: List[_FakeCommand] = []

        def payload_command(argv: List[str], launch_class: str = "M5") -> _FakeCommand:
            commands.append(_UnclosableCommand(argv, RuntimeError("close seam")) if not commands else _FakeCommand(argv))
            return commands[-1]

        fakes[0].payload_command = payload_command  # type: ignore[method-assign]
        box: Dict[str, Any] = {}
        slot = sup._slot("slot-1")
        first = _in_thread(lambda: sup.run_payload_bounded(
            lease, _waiting_argv(go_first), timeout=60.0, log_path=tmp_path / "evidence" / "first.log"), box, "first")
        second: Optional[threading.Thread] = None
        try:
            deadline = time.monotonic() + 5.0
            while slot.operations != 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            second = _in_thread(lambda: sup.run_payload_bounded(
                lease, _waiting_argv(go_second), timeout=60.0, log_path=tmp_path / "evidence" / "second.log"),
                box, "second")
            while slot.operations != 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert slot.operations == 2
            go_first.touch()
            first.join(10.0)
            _partial(box["first"], "finalization_incomplete", "post_replace", ran=True)
            assert slot.operations == 1
            assert sup.release(lease) is True
            generation = slot.generation
            refused = sup.reset("slot-1")
            assert isinstance(refused, WorkerRefusal)
            assert slot.generation == generation and fakes[0].stop_count == 0     # nothing was stopped or wiped
            go_second.touch()
            second.join(10.0)
        finally:
            go_first.touch()                             # neither payload is ever left waiting
            go_second.touch()
            first.join(10.0)
            if second is not None:
                second.join(10.0)
        assert isinstance(box["second"], BoundedPayloadResult)
        assert slot.operations == 0
        assert isinstance(sup.reset("slot-1"), WorkerObservation)


class _Interrupted(BaseException):
    """The interruption these tests deliver: raised, as KeyboardInterrupt is, by a SIGINT handler."""


class _CountingCommand(_FakeCommand):
    """A payload command that counts its closes."""

    def __init__(self, argv: List[str]) -> None:
        super().__init__(argv)
        self.closes = 0

    def close(self) -> None:
        self.closes += 1
        super().close()


def _counting(fake: FakeRuntime) -> List[_CountingCommand]:
    """Make every payload command ``fake`` builds count its closes; the commands built so far."""
    built: List[_CountingCommand] = []

    def payload_command(argv: List[str], launch_class: str = "M5") -> _CountingCommand:
        built.append(_CountingCommand(argv))
        return built[-1]

    fake.payload_command = payload_command  # type: ignore[method-assign]
    return built


class TestInterruptedFinalization:
    """R-M2-7: an interruption of the calling thread while a bounded operation is
    finished - delivered by CPython's signal machinery, by ``_thread.interrupt_main()``
    or by a real SIGINT as a terminal's Ctrl-C - never
    leaves the operation counted, the slot authority held or a lock taken; it
    propagates, keeping its type, naming the outcome it interrupted."""

    @staticmethod
    def _run(sup: Supervisor, lease: WorkerLease, tmp_path: Path, *, lock: Any, method: str,
             interrupts: int = 1, shutdown_first: bool = False) -> tuple:
        """One bounded operation whose finish needs ``lock()`` while another thread holds it.

        The payload waits for ``go``; the holder takes ``lock()`` (after a shutdown when
        ``shutdown_first``), lets the payload publish and, once the finish waits for the
        lock, interrupts the main thread ``interrupts`` times before releasing it.
        Returns what the call returned or raised, the log, and the count when it did.
        """
        go = tmp_path / "go"
        log = tmp_path / "evidence" / "payload.log"
        slot = sup._slot("slot-1")
        gate = {"in_call": False, "delivered": 0}

        def handler(signum: int, frame: Any) -> None:
            if gate["in_call"]:
                raise _Interrupted()

        def interrupt() -> None:
            if method == "sigint":
                signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
            else:
                _thread.interrupt_main()

        def hold() -> None:
            try:
                deadline = time.monotonic() + 10.0
                while slot.operations < 1 and time.monotonic() < deadline:
                    time.sleep(0.005)
                if shutdown_first:
                    sup.shutdown()
                with lock():
                    go.touch()
                    while not log.exists() and time.monotonic() < deadline:
                        time.sleep(0.005)
                    time.sleep(0.2)                      # the finish now waits for the lock
                    for _ in range(interrupts):
                        if gate["in_call"]:
                            gate["delivered"] += 1
                            interrupt()
                        time.sleep(0.15)
                    time.sleep(0.3)
            finally:
                go.touch()                               # the payload is never left waiting

        previous = signal.signal(signal.SIGINT, handler)
        holder = threading.Thread(target=hold, daemon=True)
        try:
            holder.start()
            gate["in_call"] = True
            try:
                outcome: Any = sup.run_payload_bounded(lease, _waiting_argv(go), timeout=60.0, log_path=log)
            except _Interrupted as stopped:
                outcome = stopped
            finally:
                gate["in_call"] = False
            counted = slot.operations
            holder.join(15.0)
        finally:
            go.touch()
            signal.signal(signal.SIGINT, previous)
        assert not holder.is_alive() and gate["delivered"] == interrupts
        return outcome, log, counted

    @staticmethod
    def _usable_from_another_thread(sup: Supervisor) -> bool:
        probe = threading.Thread(target=sup.slot_states, daemon=True)
        probe.start()
        probe.join(5.0)
        return not probe.is_alive()

    @pytest.mark.parametrize("method", ["interrupt_main", "sigint"])
    def test_an_interruption_while_the_finish_waits_for_the_slot_never_strands_it(self, tmp_path, method):
        """The schedule: the log is published and the
        finish waits for the slot lock another thread holds when the main thread is
        interrupted.  The interruption propagates once the operation is counted out,
        naming the published result; no lock stays taken, the slot resets and the
        authority is released at shutdown."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0)
        built = _counting(fakes[0])
        stopped, log, counted = self._run(
            sup, lease, tmp_path, lock=lambda: sup._slot_locks["slot-1"], method=method,
        )
        assert isinstance(stopped, _Interrupted)
        dev, ino = _identity(log)
        assert any(
            "interrupted while finishing an operation whose outcome was BoundedPayloadResult(" in note
            and f"log_identity=({dev}, {ino})" in note
            for note in getattr(stopped, "__notes__", [])
        )
        assert counted == 0
        assert log.read_bytes() == _PAYLOAD
        assert [command.closes for command in built] == [1]
        assert self._usable_from_another_thread(sup), "the slot lock was left taken"
        assert sup.release(lease) is True
        assert isinstance(sup.reset("slot-1"), WorkerObservation)
        sup.shutdown()
        SlotOwnership.acquire(fakes[0].spec, pool=_pool(), create=False, holder="competitor", custody=CustodyRoot("test caller")).close()

    @pytest.mark.parametrize("held", ["slot", "state", "authority"])
    def test_an_interruption_while_the_finish_releases_the_authority_never_keeps_it(self, tmp_path, held):
        """Shutdown during the operation leaves the authority release to its finish,
        which then waits for the slot lock, the supervisor's state lock or the
        authority's own lock when Ctrl-C reaches the main thread.  The call raises only
        once the operation is counted out and the authority released."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0)
        locks = {
            "slot": lambda: sup._slot_locks["slot-1"],
            "state": lambda: sup._state_lock,
            "authority": lambda: sup._slot("slot-1").ownership._lock,
        }
        stopped, _, counted = self._run(sup, lease, tmp_path, lock=locks[held], method="sigint", shutdown_first=True)
        assert isinstance(stopped, _Interrupted)
        assert any("BoundedPayloadResult(" in note for note in getattr(stopped, "__notes__", []))
        assert counted == 0 and sup._slot("slot-1").ownership is None
        SlotOwnership.acquire(fakes[0].spec, pool=_pool(), create=False, holder="competitor", custody=CustodyRoot("test caller")).close()

    def test_a_second_interruption_stops_the_wait_not_the_finish(self, tmp_path, monkeypatch):
        """Ctrl-C twice while the finish still waits for the slot: the call stops
        waiting, naming the outcome and the interruption it held, but the finish does
        not stop - the operation is counted out once, as soon as the slot is free."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0)
        built = _counting(fakes[0])
        reported = []
        monkeypatch.setattr(sys, "unraisablehook", reported.append)
        stopped, _, counted = self._run(
            sup, lease, tmp_path, lock=lambda: sup._slot_locks["slot-1"], method="sigint", interrupts=2,
        )
        assert isinstance(stopped, _Interrupted)
        notes = getattr(stopped, "__notes__", [])
        assert any("held while waiting: _Interrupted" in note for note in notes)
        assert any("BoundedPayloadResult(" in note for note in notes)
        assert counted == 1                              # its finish still waited for the slot
        deadline = time.monotonic() + 5.0
        while sup._slot("slot-1").operations and time.monotonic() < deadline:
            time.sleep(0.01)
        assert sup._slot("slot-1").operations == 0
        while not reported and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(reported) == 1
        assert any("BoundedPayloadResult(" in note for note in reported[0].exc_value.__notes__)
        assert [command.closes for command in built] == [1]
        assert sup.release(lease) is True
        assert isinstance(sup.reset("slot-1"), WorkerObservation)

    def test_a_finish_that_fails_after_its_call_stopped_waiting_is_still_reported(self, tmp_path, monkeypatch):
        """With the call gone (Ctrl-C twice), what its finish recorded - here a command
        that cannot close - is reported as an unraisable exception, never dropped."""
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0)
        built = _unclosable(fakes[0], RuntimeError("close seam"))
        reported: List[Any] = []
        monkeypatch.setattr(sys, "unraisablehook", reported.append)
        stopped, _, _ = self._run(
            sup, lease, tmp_path, lock=lambda: sup._slot_locks["slot-1"], method="sigint", interrupts=2,
        )
        assert isinstance(stopped, _Interrupted)
        assert any("stopped waiting" in note for note in getattr(stopped, "__notes__", []))
        deadline = time.monotonic() + 5.0
        while not reported and time.monotonic() < deadline:
            time.sleep(0.01)
        [unraisable] = reported
        assert "after its call stopped waiting" in str(unraisable.exc_value)
        assert any(supervisor_module.COMMAND_NOT_CLOSED in note for note in unraisable.exc_value.__notes__)
        assert [command.closes for command in built] == [1]
        assert sup._slot("slot-1").operations == 0

    @pytest.mark.parametrize("interrupt_count", [1, 3, 8])
    def test_an_interruption_raised_by_the_authority_release_still_releases_it(
        self, tmp_path, monkeypatch, interrupt_count,
    ):
        """Shutdown during the operation; the authority's close raises an interruption
        repeatedly before closing. Finite interruptions do not exhaust a retry
        ceiling, and the count-out is never repeated."""
        go = tmp_path / "go"
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0)
        real_close = SlotOwnership.close
        raised: List[bool] = []

        def interrupted_once(owner: SlotOwnership) -> None:
            if len(raised) < interrupt_count:
                raised.append(True)
                raise _Interrupted()
            real_close(owner)

        box: Dict[str, Any] = {}

        def run() -> None:
            try:
                box["outcome"] = sup.run_payload_bounded(
                    lease, _waiting_argv(go), timeout=60.0, log_path=tmp_path / "evidence" / "payload.log")
            except BaseException as stopped:  # noqa: BLE001 - recorded, asserted below
                box["outcome"] = stopped

        runner = threading.Thread(target=run, daemon=True)
        try:
            runner.start()
            deadline = time.monotonic() + 5.0
            while sup._slot("slot-1").operations != 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            sup.shutdown()
            with monkeypatch.context() as patch:
                patch.setattr(SlotOwnership, "close", interrupted_once)
                go.touch()
                runner.join(10.0)
        finally:
            go.touch()
            runner.join(10.0)
        assert isinstance(box["outcome"], _Interrupted) and raised == [True] * interrupt_count
        assert any("BoundedPayloadResult(" in note for note in box["outcome"].__notes__)
        assert sup._slot("slot-1").operations == 0 and sup._slot("slot-1").ownership is None
        SlotOwnership.acquire(fakes[0].spec, pool=_pool(), create=False, holder="competitor", custody=CustodyRoot("test caller")).close()

    def test_an_attempted_again_release_never_counts_the_operation_out_twice(self, tmp_path, monkeypatch):
        """The release that follows the count-out is attempted again after an
        interruption from inside it; the operation is not counted out again: with a
        second operation in flight the count drops by exactly one."""
        go_first, go_second = tmp_path / "go-first", tmp_path / "go-second"
        sup, _, _, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0)
        slot = sup._slot("slot-1")
        real_release = sup._release_authority
        attempts: List[int] = []

        def interrupted_once(target: Any) -> None:
            attempts.append(target.operations)
            real_release(target)
            if len(attempts) == 1:
                raise _Interrupted()

        box: Dict[str, Any] = {}

        def run(key: str, go: Path) -> None:
            try:
                box[key] = sup.run_payload_bounded(
                    lease, _waiting_argv(go), timeout=60.0, log_path=tmp_path / "evidence" / f"{key}.log")
            except BaseException as stopped:  # noqa: BLE001 - recorded, asserted below
                box[key] = stopped

        first = threading.Thread(target=run, args=("first", go_first), daemon=True)
        second = threading.Thread(target=run, args=("second", go_second), daemon=True)
        try:
            first.start()
            deadline = time.monotonic() + 5.0
            while slot.operations != 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            second.start()
            while slot.operations != 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            monkeypatch.setattr(sup, "_release_authority", interrupted_once)
            go_first.touch()
            first.join(10.0)
            assert isinstance(box["first"], _Interrupted)
            assert any("BoundedPayloadResult(" in note for note in box["first"].__notes__)
            assert attempts and set(attempts) == {1}     # counted out once, before every attempt
            assert slot.operations == 1
            go_second.touch()
            second.join(10.0)
        finally:
            go_first.touch()                             # neither payload is ever left waiting
            go_second.touch()
            first.join(10.0)
            second.join(10.0)
        assert isinstance(box["second"], BoundedPayloadResult)
        assert slot.operations == 0

    def test_a_caller_already_holding_the_slot_lock_is_finished_on_its_own_thread(self, tmp_path):
        """A call made under the slot's own (re-entrant) lock still finishes: a finishing
        thread would wait for that lock forever, so this one is finished on the caller's."""
        sup, _, _, _ = _supervisor()
        lease = _claimed(sup)
        box: Dict[str, Any] = {}

        def call() -> None:
            with sup._slot_locks["slot-1"]:
                box["outcome"] = sup.run_payload_bounded(
                    lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=tmp_path / "evidence" / "payload.log")

        caller = threading.Thread(target=call, daemon=True)
        caller.start()
        caller.join(30.0)
        assert not caller.is_alive(), "the call never finished"
        assert isinstance(box["outcome"], BoundedPayloadResult)
        assert sup._slot("slot-1").operations == 0

    @pytest.mark.parametrize("after_start", [False, True], ids=["no-thread", "started-then-error"])
    def test_owner_start_failure_precedes_every_command_and_effect(self, tmp_path, monkeypatch, after_start):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _counting(fakes[0])
        real_start = _thread.start_new_thread
        owner_left = threading.Event()
        marker, log = tmp_path / "ran", tmp_path / "evidence" / "payload.log"

        def fail_start(target, args):
            if after_start:
                def owner():
                    try:
                        target(*args)
                    finally:
                        owner_left.set()
                real_start(owner, ())
            raise RuntimeError("thread start unavailable")

        with monkeypatch.context() as patch:
            patch.setattr(_thread, "start_new_thread", fail_start)
            with pytest.raises(RuntimeError, match="thread start unavailable"):
                sup.run_payload_bounded(lease, _writer_argv(marker), timeout=30.0, log_path=log)
        if after_start:
            assert owner_left.wait(5.0), "an ambiguously started owner was stranded"
        assert built == []
        assert not marker.exists() and not log.exists()
        assert sup._slot("slot-1").operations == 0
        assert sup.release(lease)
        assert isinstance(sup.reset("slot-1"), WorkerObservation)

    def test_main_thread_private_lock_refusal_is_before_admission(self, tmp_path):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _counting(fakes[0])
        marker, log = tmp_path / "ran", tmp_path / "evidence" / "payload.log"
        with sup._slot_locks["slot-1"]:
            with pytest.raises(RuntimeError):
                sup.run_payload_bounded(lease, _writer_argv(marker), timeout=30.0, log_path=log)
        assert built == []
        assert not marker.exists() and not log.exists()
        assert sup._slot("slot-1").operations == 0
        assert sup.release(lease)
        assert isinstance(sup.reset("slot-1"), WorkerObservation)

    def test_repeated_interrupts_before_wait_leave_truth_and_late_failure_visible(
        self, tmp_path, monkeypatch, caplog,
    ):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _counting(fakes[0])
        release_close = threading.Event()
        reported = threading.Event()
        reports = []
        real_close = _CountingCommand.close
        real_wait = sup._await_finalization
        wait_attempts = []
        marker, log = tmp_path / "ran", tmp_path / "evidence" / "payload.log"

        def close(command):
            assert release_close.wait(10.0)
            real_close(command)
            raise RuntimeError("late-close-counterexample")

        def before_wait(dispatched):
            wait_attempts.append(True)
            if len(wait_attempts) <= 2:
                _thread.interrupt_main()
            return real_wait(dispatched)

        def unraisable(row):
            reports.append(row)
            reported.set()

        monkeypatch.setattr(_CountingCommand, "close", close)
        monkeypatch.setattr(sup, "_await_finalization", before_wait)
        monkeypatch.setattr(sys, "unraisablehook", unraisable)
        try:
            with pytest.raises(KeyboardInterrupt):
                sup.run_payload_bounded(lease, _writer_argv(marker), timeout=30.0, log_path=log)
        finally:
            release_close.set()
        assert reported.wait(10.0)
        assert log.read_bytes() == _PAYLOAD and marker.read_text() == "ran"
        assert [command.closes for command in built] == [1]
        assert sup._slot("slot-1").operations == 0
        identity = os.stat(log)
        description = "\n".join(reports[0].exc_value.__notes__)
        assert "late-close-counterexample" in description
        assert str((identity.st_dev, identity.st_ino)) in description
        assert "BoundedPayloadResult(" in description
        assert "late-close-counterexample" in caplog.text
        assert sup.release(lease)
        assert isinstance(sup.reset("slot-1"), WorkerObservation)

    def test_a_pre_entry_stack_snapshot_cannot_finalize_a_newly_admitted_operation(
        self, tmp_path, monkeypatch,
    ):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _counting(fakes[0])
        enter = threading.Event()
        captured = threading.Event()
        resume_snapshot = threading.Event()
        closed = threading.Event()
        go = tmp_path / "go"
        real_admit = sup._admitted_bounded_operation
        real_frames = sys._current_frames
        real_close = _CountingCommand.close
        box = {}

        def before_entry(*args, **kwargs):
            assert enter.wait(10.0)
            return real_admit(*args, **kwargs)

        def old_snapshot():
            frames = real_frames()
            if not captured.is_set():
                captured.set()
                assert resume_snapshot.wait(10.0)
            return frames

        def close(command):
            closed.set()
            real_close(command)

        def call():
            try:
                box["outcome"] = sup.run_payload_bounded(
                    lease, _waiting_argv(go), timeout=30.0, log_path=tmp_path / "evidence" / "payload.log",
                )
            except BaseException as exc:
                box["outcome"] = exc

        monkeypatch.setattr(sup, "_admitted_bounded_operation", before_entry)
        monkeypatch.setattr(sys, "_current_frames", old_snapshot)
        monkeypatch.setattr(_CountingCommand, "close", close)
        runner = threading.Thread(target=call, daemon=True)
        try:
            runner.start()
            assert captured.wait(5.0)
            enter.set()
            deadline = time.monotonic() + 5.0
            while sup._slot("slot-1").operations != 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert sup._slot("slot-1").operations == 1
            resume_snapshot.set()
            assert not closed.wait(0.3), "a stale pre-entry stack snapshot closed a live command"
            assert sup._slot("slot-1").operations == 1
        finally:
            enter.set()
            resume_snapshot.set()
            go.touch()
            runner.join(10.0)
        assert not runner.is_alive()
        assert isinstance(box["outcome"], BoundedPayloadResult), box
        assert [command.closes for command in built] == [1]
        assert sup._slot("slot-1").operations == 0

    @staticmethod
    def _traced(sup: Supervisor, lease: Any, tmp_path: Path, tracer: Any) -> BaseException:
        """Run one dispatch under ``tracer`` on a thread of its own; return what it raised.

        A call whose finish was never handed off waits for it forever: that fails here
        instead of hanging the run.
        """
        box: Dict[str, Any] = {}

        def call() -> None:
            sys.settrace(tracer)
            try:
                box["outcome"] = sup.run_payload_bounded(
                    lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=tmp_path / "evidence" / "payload.log")
            except BaseException as exc:
                box["raised"] = exc
            finally:
                sys.settrace(None)

        caller = threading.Thread(target=call, daemon=True)
        caller.start()
        caller.join(30.0)
        assert not caller.is_alive(), "the call never returned: its finish was never handed off"
        assert "raised" in box, f"the call returned {box.get('outcome')!r}"
        return box["raised"]

    def test_an_interruption_at_the_first_line_after_the_outcome_still_hands_its_finish_off(self, tmp_path):
        """No signal can land between the operation's end and its hand-off, but a trace
        function can raise there (a debugger's quit does).  The finish is handed off all
        the same: the interruption propagates naming the outcome once the operation is
        counted out, and the slot resets."""
        sup, _, _, _ = _supervisor()
        lease = _claimed(sup)
        state = {"returned": False, "fired": False}

        def after_return(frame: Any, event: str, arg: Any) -> Any:
            if event == "line" and state["returned"] and not state["fired"]:
                state["fired"] = True
                raise _Interrupted()
            return after_return

        def on_operation_return(frame: Any, event: str, arg: Any) -> Any:
            if event == "return":
                state["returned"] = True
            return on_operation_return

        def tracer(frame: Any, event: str, arg: Any) -> Any:
            if frame.f_code is Supervisor.run_payload_bounded.__code__:
                return after_return
            if frame.f_code is Supervisor._bounded_operation.__code__:
                return on_operation_return
            return None

        raised = self._traced(sup, lease, tmp_path, tracer)
        assert state["fired"] and isinstance(raised, _Interrupted)
        assert any("BoundedPayloadResult(" in note for note in getattr(raised, "__notes__", []))
        assert sup._slot("slot-1").operations == 0
        assert sup.release(lease) is True
        assert isinstance(sup.reset("slot-1"), WorkerObservation)



class TestFinalizationRetention:
    """Clean handoffs release history; unsettled completion evidence is never a cache victim."""

    @staticmethod
    def _owners(sup, monkeypatch):
        finished = []
        real_finish = sup._finish_dispatched

        def finish(*args, **kwargs):
            done = threading.Event()
            finished.append(done)
            try:
                return real_finish(*args, **kwargs)
            finally:
                done.set()

        monkeypatch.setattr(sup, "_finish_dispatched", finish)
        return finished

    @staticmethod
    def _join(owners):
        assert owners
        for done in owners:
            assert done.wait(10.0), "completion owner did not leave"

    @pytest.mark.parametrize("inline", [False, True], ids=["threaded-owner", "non-main-inline"])
    def test_repeated_successes_release_history_after_handoff(self, tmp_path, monkeypatch, inline):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _counting(fakes[0])
        owners = self._owners(sup, monkeypatch)
        errors = []

        def exercise():
            try:
                for index in range(12):
                    log = tmp_path / "evidence" / f"{index}.log"
                    result = sup.run_payload_bounded(
                        lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log,
                    )
                    self._join(owners)
                    assert isinstance(result, BoundedPayloadResult) and result.returncode == 0
                    assert log.read_bytes() == _PAYLOAD
                    assert not sup._finalizations
            except BaseException as exc:
                errors.append(exc)

        def reentrant():
            with sup._slot_locks["slot-1"]:
                exercise()

        if inline:
            caller = threading.Thread(target=reentrant, daemon=True)
            caller.start()
            caller.join(30.0)
            assert not caller.is_alive()
        else:
            exercise()
        assert not errors, errors
        assert [command.closes for command in built] == [1] * 12
        assert sup._slot("slot-1").operations == 0
        assert sup.release(lease)
        assert isinstance(sup.reset("slot-1"), WorkerObservation)
        sup.shutdown()
        assert not sup._finalizations

    @pytest.mark.parametrize("sink_failure", [False, True], ids=["late-report", "late-report-failure"])
    def test_return_and_reset_cannot_discard_pending_diagnostics(self, tmp_path, monkeypatch, sink_failure):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _counting(fakes[0])
        owners = self._owners(sup, monkeypatch)
        reporting = threading.Event()
        release_report = threading.Event()
        real_log = supervisor_module._LOG.log

        def delayed_log(*args, **kwargs):
            reporting.set()
            assert release_report.wait(10.0)
            if sink_failure:
                raise RuntimeError("late diagnostic failure")
            return real_log(*args, **kwargs)

        monkeypatch.setattr(supervisor_module._LOG, "log", delayed_log)
        try:
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                log_path=tmp_path / "evidence" / "payload.log",
            )
            assert isinstance(result, BoundedPayloadResult)
            assert reporting.wait(5.0)
            [record] = sup._finalizations.values()
            assert record.finished and record.delivered and record.handoff_complete
            assert not owners[0].is_set()
            assert sup.release(lease)
            assert isinstance(sup.reset("slot-1"), WorkerObservation)
            sup.shutdown()
            assert list(sup._finalizations.values()) == [record]
        finally:
            release_report.set()
            self._join(owners)
        assert [command.closes for command in built] == [1]
        if sink_failure:
            assert list(sup._finalizations.values()) == [record]
            # The late sink failure is an owned summary of this operation; the
            # release, reset and shutdown above discarded none of it.
            [summary] = record.diagnostics()["records"]
            assert (summary["site"], summary["type"], summary["occurrences"]) == (
                "report_sink", "builtins.RuntimeError", 1,
            )
        else:
            assert not sup._finalizations and record.diagnostics() is None

    def test_delivered_marker_does_not_retire_an_interrupted_handoff(self, tmp_path, monkeypatch):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _counting(fakes[0])
        owners = self._owners(sup, monkeypatch)
        real_outcome = sup._finished_outcome

        def interrupted_return(*args):
            result = real_outcome(*args)
            _thread.interrupt_main()
            return result

        monkeypatch.setattr(sup, "_finished_outcome", interrupted_return)
        with pytest.raises(KeyboardInterrupt):
            sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                log_path=tmp_path / "evidence" / "payload.log",
            )
        self._join(owners)
        [record] = sup._finalizations.values()
        assert record.delivered and record.finished and not record.handoff_complete
        assert isinstance(record.outcome, BoundedPayloadResult)
        assert (tmp_path / "evidence" / "payload.log").read_bytes() == _PAYLOAD
        assert [command.closes for command in built] == [1]
        assert sup._slot("slot-1").operations == 0
        assert sup.release(lease)
        assert isinstance(sup.reset("slot-1"), WorkerObservation)
        sup.shutdown()
        assert list(sup._finalizations.values()) == [record]

    def test_colliding_diagnostic_ids_cannot_overwrite_or_retire_failed_history(self, tmp_path, monkeypatch):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        owners = self._owners(sup, monkeypatch)
        monkeypatch.setattr(supervisor_module.secrets, "token_hex", lambda size: "f" * (size * 2))
        failed = _unclosable(fakes[0], RuntimeError("retained close failure"))
        result = sup.run_payload_bounded(
            lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
            log_path=tmp_path / "evidence" / "failed.log",
        )
        self._join(owners)
        assert isinstance(result, BoundedPayloadPartial)
        [record] = sup._finalizations.values()
        successful = _counting(fakes[0])
        for index in range(3):
            result = sup.run_payload_bounded(
                lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                log_path=tmp_path / "evidence" / f"success-{index}.log",
            )
            self._join(owners)
            assert isinstance(result, BoundedPayloadResult)
            assert list(sup._finalizations.values()) == [record]
        assert [command.closes for command in failed + successful] == [1] * 4
        assert record.failures and not record.command_close_complete
        assert sup.release(lease)
        assert isinstance(sup.reset("slot-1"), WorkerObservation)
        sup.shutdown()
        assert list(sup._finalizations.values()) == [record]


# ── Liveness and EnvelopeNotLive (contract §5) ──────────────────────────

class TestLiveness:
    def test_claim_on_dead_envelope_refuses_reaps_and_reproves(self):
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup, "slot-1")
        assert sup.release(lease) is True
        assert len(fakes) == 1
        fake0 = fakes[0]
        assert fake0.stop_count == 0
        assert fake0.revoke_count == 0

        # Daemons died while the slot was released
        fake0.liveness = "the envelope's Xvfb exited with code -9"
        gen_before = sup._slot("slot-1").generation
        reaps_before = sup._slot("slot-1").reaps

        refusal = sup.claim("slot-1")
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        expected_detail = (
            "the slot's envelope is not live: the envelope's Xvfb exited with code -9; "
            "the slot was reaped and re-proves at its next claim"
        )
        assert refusal.detail == expected_detail
        slot = sup._slot("slot-1")
        assert slot.generation == gen_before + 1
        assert slot.reaps == reaps_before + 1
        assert slot.last_reap_reason == "liveness"
        assert fake0.stop_count == 1
        assert fake0.revoke_count == 0

        # Next claim starts a NEW runtime and leases
        new_lease = sup.claim("slot-1")
        assert isinstance(new_lease, WorkerLease)
        assert len(fakes) == 2
        fake1 = fakes[1]
        assert fake1.started is True
        assert fake1.stop_count == 0
        assert fake1.revoke_count == 0
        assert new_lease.generation == slot.generation

    def test_run_payload_on_dead_envelope_refuses_reaps_and_kills_lease(self):
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup, "slot-1")
        fake = fakes[0]
        gen_before = sup._slot("slot-1").generation
        reaps_before = sup._slot("slot-1").reaps

        # Daemons die during the lease
        fake.liveness = "the envelope's Xvfb exited with code -9"

        result = sup.run_payload(lease, ["echo", "hi"], timeout=30.0)
        assert isinstance(result, WorkerRefusal)
        assert result.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert result.lease_id == lease.lease_id
        assert result.generation == lease.generation
        expected_detail = (
            "the slot's envelope is not live: the envelope's Xvfb exited with code -9; "
            "nothing was dispatched; the slot was reaped and re-proves at its next claim"
        )
        assert result.detail == expected_detail
        assert fake.runs == []
        assert fake.stop_count == 1
        assert fake.revoke_count == 0

        slot = sup._slot("slot-1")
        assert slot.generation == gen_before + 1
        assert slot.reaps == reaps_before + 1
        assert slot.last_reap_reason == "liveness"

        # The lease is dead at gate()
        refusal_gate = sup.gate(lease)
        assert isinstance(refusal_gate, WorkerRefusal)
        assert refusal_gate.reason in (
            WorkerRefusalReason.GENERATION_MISMATCH.value,
            WorkerRefusalReason.WORKER_REPLACED.value,
        )

    def test_run_payload_bounded_on_dead_envelope_refuses_reaps_and_never_ran(self, tmp_path):
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup, "slot-1")
        fake = fakes[0]
        gen_before = sup._slot("slot-1").generation
        reaps_before = sup._slot("slot-1").reaps

        marker = tmp_path / "marker.txt"
        log = tmp_path / "payload.log"

        # Daemons die during the lease
        fake.liveness = "the envelope's session bus daemon exited with code 1"

        result = sup.run_payload_bounded(
            lease,
            [sys.executable, "-c", f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')"],
            timeout=30.0,
            log_path=log,
        )
        assert isinstance(result, WorkerRefusal)
        assert result.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert result.lease_id == lease.lease_id
        assert result.generation == lease.generation
        expected_detail = (
            "the slot's envelope is not live: the envelope's session bus daemon exited with code 1; "
            "nothing was dispatched; the slot was reaped and re-proves at its next claim"
        )
        assert result.detail == expected_detail
        assert not marker.exists()
        assert not log.exists()
        assert fake.stop_count == 1
        assert fake.revoke_count == 0

        slot = sup._slot("slot-1")
        assert slot.generation == gen_before + 1
        assert slot.reaps == reaps_before + 1
        assert slot.last_reap_reason == "liveness"

        # The lease is dead at gate()
        assert isinstance(sup.gate(lease), WorkerRefusal)

    def test_run_payload_envelope_not_live_mid_race_refuses_and_reaps(self):
        sup, clock, fakes, _ = _supervisor()
        lease = _claimed(sup, "slot-1")
        fake = fakes[0]
        gen_before = sup._slot("slot-1").generation
        reaps_before = sup._slot("slot-1").reaps

        # Liveness check before dispatch passes (liveness is None),
        # but runtime.run() raises EnvelopeNotLive (race condition)
        fake.raise_not_live = "the envelope's Xvfb exited with code -9"

        result = sup.run_payload(lease, ["echo", "hi"], timeout=30.0)
        assert isinstance(result, WorkerRefusal)
        assert result.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert result.lease_id == lease.lease_id
        assert result.generation == lease.generation
        assert "envelope is not live" in result.detail
        assert "the envelope's Xvfb exited with code -9" in result.detail
        assert "nothing was dispatched; the slot was reaped and re-proves at its next claim" in result.detail
        assert fake.stop_count == 1
        assert fake.revoke_count == 0

        slot = sup._slot("slot-1")
        assert slot.generation == gen_before + 1
        assert slot.reaps == reaps_before + 1
        assert slot.last_reap_reason == "liveness"

        # The lease is dead at gate()
        assert isinstance(sup.gate(lease), WorkerRefusal)

    def test_slot_states_ready_truthful_without_reap(self):
        sup, clock, fakes, _ = _supervisor([_spec("slot-a", ":187"), _spec("slot-b", ":188")])
        lease_a = _claimed(sup, "slot-a")
        lease_b = _claimed(sup, "slot-b")
        sup.release(lease_a)
        sup.release(lease_b)

        # Before failure: both ready
        states_before = {s["slot_id"]: s for s in sup.slot_states()}
        assert states_before["slot-a"]["ready"] is True
        assert states_before["slot-b"]["ready"] is True

        # Now daemons in slot-a die
        fake_a = fakes[0]
        fake_a.liveness = "the envelope's Xvfb exited with code -9"

        # Query slot_states
        states_after = {s["slot_id"]: s for s in sup.slot_states()}
        assert states_after["slot-a"]["ready"] is False
        assert states_after["slot-b"]["ready"] is True

        # No reaping occurred inside the query:
        slot_a = sup._slot("slot-a")
        assert slot_a.generation == 0
        assert slot_a.reaps == 0
        assert fake_a.stop_count == 0
        assert fake_a.revoke_count == 0


# ── Slot serialization, ledger and terminal shutdown ───────────────────────

class GatedRuntime(FakeRuntime):
    """A FakeRuntime whose ``start`` blocks until the test releases it."""

    def __init__(self, spec: WorkerSpec, *, entered: threading.Event, release: threading.Event, **kw):
        super().__init__(spec, **kw)
        self.entered = entered
        self.release = release

    def start(self, *, readiness_timeout: float = 10.0) -> EnvelopeReceipt:
        self.entered.set()
        assert self.release.wait(5.0), "start was never released"
        return super().start(readiness_timeout=readiness_timeout)


def _gated_supervisor(clock: Optional[FakeClock] = None) -> tuple:
    entered, release = threading.Event(), threading.Event()
    created: List[GatedRuntime] = []

    def factory(spec: WorkerSpec) -> GatedRuntime:
        fake = GatedRuntime(spec, entered=entered, release=release)
        created.append(fake)
        return fake

    sup = Supervisor(
        [_spec()], pool=_pool(), clock=clock or FakeClock(), runtime_factory=factory,
        wiper=lambda r: None, evidence_root=_pool().parent,
    )
    _OWNED_SUPERVISORS.append(sup)
    return sup, created, entered, release


def _in_thread(fn, box: Dict[str, Any], key: str) -> threading.Thread:
    thread = threading.Thread(target=lambda: box.__setitem__(key, fn()), daemon=True)
    thread.start()
    return thread


class TestSlotSerialization:
    def test_concurrent_claims_on_one_slot_start_one_runtime(self):
        sup, created, entered, release = _gated_supervisor()
        box: Dict[str, Any] = {}
        first = _in_thread(lambda: sup.claim("slot-1"), box, "first")
        assert entered.wait(5.0)
        second = _in_thread(lambda: sup.claim("slot-1"), box, "second")
        second.join(0.2)
        # The second claim waits on the slot; it never builds a second envelope.
        assert second.is_alive() and len(created) == 1
        release.set()
        first.join(5.0)
        second.join(5.0)
        assert not first.is_alive() and not second.is_alive()
        assert isinstance(box["first"], WorkerLease)
        refusal = box["second"]
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.WORKER_REPLACED.value
        assert refusal.detail == "slot already claimed"
        assert len(created) == 1
        assert sup._slot("slot-1").runtime is created[0]
        assert created[0].stop_count == 0 and created[0].revoke_count == 0

    def test_shutdown_waits_for_an_in_flight_start_retires_it_and_is_terminal(self):
        sup, created, entered, release = _gated_supervisor()
        box: Dict[str, Any] = {}
        claimer = _in_thread(lambda: sup.claim("slot-1"), box, "claim")
        assert entered.wait(5.0)
        stopper = _in_thread(sup.shutdown, box, "receipts")
        stopper.join(0.2)
        assert stopper.is_alive()                # shutdown waits for the slot's start
        release.set()
        claimer.join(5.0)
        stopper.join(5.0)
        assert isinstance(box["claim"], WorkerLease)
        assert len(box["receipts"]) == 1
        assert created[0].stop_count == 1
        assert sup._slot("slot-1").runtime is None
        assert sup._ledger == {}
        assert isinstance(sup.gate(box["claim"]), WorkerRefusal)

        for refusal in (sup.claim("slot-1"), sup.reset("slot-1")):
            assert isinstance(refusal, WorkerRefusal)
            assert refusal.reason == WorkerRefusalReason.WORKER_REPLACED.value
            assert "shut down" in refusal.detail
        assert len(created) == 1                 # nothing started after shutdown
        assert sup.shutdown() == []

    def test_shutdown_during_a_live_bounded_payload_keeps_a_competitor_out(self, tmp_path):
        # The authority is the slot's exclusive lock: shutdown must not close
        # it under the one operation still using it.  A competitor stays
        # locked out while the payload runs, and it is the operation's
        # completion — not shutdown() — that releases the authority.
        go = tmp_path / "go"
        payload = [
            sys.executable, "-c",
            "import os, sys, time\n"
            f"while not os.path.exists({str(go)!r}):\n"
            "    time.sleep(0.01)\n"
            "print('drained')\n",
        ]
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, ttl=3600.0)
        box: Dict[str, Any] = {}
        runner = _in_thread(
            lambda: sup.run_payload_bounded(lease, payload, timeout=60.0, log_path=tmp_path / "out.log"),
            box, "result",
        )
        deadline = time.monotonic() + 5.0
        while sup._slot("slot-1").operations != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert sup._slot("slot-1").operations == 1

        sup.shutdown()

        # Terminal — but the in-flight operation keeps the authority alive:
        # no second owner can take the slot, and the supervisor has not
        # released it either.
        assert sup._slot("slot-1").operations == 1
        assert sup._slot("slot-1").ownership is not None
        with pytest.raises(SlotIdentityRefused):
            SlotOwnership.acquire(fakes[0].spec, pool=_pool(), create=False, holder="competitor", custody=CustodyRoot("test caller"))

        go.touch()
        runner.join(10.0)
        result = box["result"]
        assert isinstance(result, BoundedPayloadResult)
        assert sup._slot("slot-1").operations == 0
        assert sup._slot("slot-1").ownership is None

        # With the operation drained, the authority is gone: the slot can be
        # taken again.
        competitor = SlotOwnership.acquire(fakes[0].spec, pool=_pool(), create=False, holder="competitor", custody=CustodyRoot("test caller"))
        competitor.close()

    @pytest.mark.parametrize("raised", [
        EnvelopeNotLive("envelope is not live; payload refused (envelope is not running)"),
        ConfinementRefused("the private read-only import layer is unavailable"),
    ], ids=["not-live", "confinement"])
    def test_a_stale_dispatch_never_retires_the_replacement(self, raised):
        clock = FakeClock()
        entered, release = threading.Event(), threading.Event()
        created: List[FakeRuntime] = []

        class BlockingRun(FakeRuntime):
            def run(self, argv, *, timeout, extra_env=None):
                if self is created[0]:
                    entered.set()
                    assert release.wait(5.0)
                    raise raised
                return super().run(argv, timeout=timeout, extra_env=extra_env)

        def factory(spec: WorkerSpec) -> FakeRuntime:
            fake = BlockingRun(spec)
            created.append(fake)
            return fake

        sup = Supervisor([_spec()], pool=_pool(), clock=clock, runtime_factory=factory, wiper=lambda r: None)
        first = _claimed(sup, ttl=10.0)
        box: Dict[str, Any] = {}
        runner = _in_thread(lambda: sup.run_payload(first, ["probe"], timeout=5.0), box, "result")
        assert entered.wait(5.0)
        clock.advance(11.0)                      # the lease expires while its payload runs
        second = _claimed(sup, ttl=10.0)         # reaps the old envelope, starts a new one
        slot = sup._slot("slot-1")
        assert created[0].stop_count == 1 and slot.runtime is created[1]
        generation = slot.generation

        release.set()
        runner.join(5.0)
        refusal = box["result"]
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert refusal.lease_id == first.lease_id
        assert slot.runtime is created[1] and created[1].stop_count == 0
        assert slot.generation == generation
        assert sup.gate(second) is None
        sup.release(second)
        sup.shutdown()

    def test_a_stale_quota_breach_never_retires_the_replacement(self, tmp_path):
        sup, clock, fakes, _ = _supervisor()
        go = tmp_path / "go"
        payload = [
            sys.executable, "-c",
            "import os, sys, time\n"
            f"while not os.path.exists({str(go)!r}):\n"
            "    time.sleep(0.01)\n"
            "sys.stdout.write('x' * 5000)\n",
        ]
        first = _claimed(sup, ttl=10.0, output_limit_bytes=1000)
        box: Dict[str, Any] = {}
        runner = _in_thread(
            lambda: sup.run_payload_bounded(first, payload, timeout=60.0, log_path=tmp_path / "out.log"),
            box, "result",
        )
        time.sleep(0.1)
        clock.advance(11.0)
        second = _claimed(sup, ttl=10.0)
        slot = sup._slot("slot-1")
        assert fakes[0].stop_count == 1 and slot.runtime is fakes[1]
        generation = slot.generation
        go.touch()                               # the old lease's payload now breaches
        runner.join(10.0)
        receipt = box["result"]
        assert isinstance(receipt, WorkerObservation)
        assert receipt.quota()["kind"] == "output_size"
        assert receipt.control() == {"reaped": False, "retirement": None}   # its envelope was already retired
        assert receipt.receipt()["reap_receipt"] is None
        assert receipt.quota()["generation_after"] == generation
        assert slot.runtime is fakes[1] and fakes[1].stop_count == 0
        assert sup.gate(second) is None

    def test_an_interrupted_retirement_stays_owned_and_is_never_stopped_twice(self):
        created: List[FakeRuntime] = []

        class InterruptedOnce(FakeRuntime):
            def __init__(self, spec: WorkerSpec):
                super().__init__(spec)
                self.interrupts = 1
                self.stop_attempts = 0

            def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
                self.stop_attempts += 1
                if self.interrupts:
                    self.interrupts -= 1
                    raise KeyboardInterrupt("interrupted during a reap")
                return super().stop(kill_timeout=kill_timeout)

        def factory(spec: WorkerSpec) -> FakeRuntime:
            fake = InterruptedOnce(spec)
            created.append(fake)
            return fake

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=factory, wiper=lambda r: None)
        _OWNED_SUPERVISORS.append(sup)  # its retained authority is released at teardown
        sup.release(_claimed(sup))
        with pytest.raises(KeyboardInterrupt) as raised:
            sup.reset("slot-1")
        slot = sup._slot("slot-1")
        # Published before it propagated: detached, invalidated and owed.
        assert slot.runtime is None and slot.generation == 1
        owner = raised.value.lifecycle_outcome
        assert sup.outcome_load("slot-1")["obligations"][owner]["state"] == "uncertain"
        assert list(sup._ledger.values()) == [("slot-1", created[0])]
        for refused in (sup.claim("slot-1"), sup.reset("slot-1")):
            assert isinstance(refused, WorkerRefusal)
            assert refused.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert sup.shutdown() == []
        assert created[0].stop_attempts == 1        # one stop attempt, ever
        assert len(created) == 1                    # nothing replaced it
        assert slot.ownership is not None           # fail-closed: authority retained
        with pytest.raises(SlotIdentityRefused):
            SlotOwnership.acquire(created[0].spec, pool=_pool(), create=False, holder="competitor", custody=CustodyRoot("test caller"))

    def test_slot_states_stays_consistent_under_concurrent_claims_and_resets(self):
        sup, _, _, _ = _supervisor([_spec("slot-1", ":187"), _spec("slot-2", ":188")])
        stop = threading.Event()
        errors: List[BaseException] = []

        def churn(slot_id: str) -> None:
            while not stop.is_set():
                try:
                    lease = sup.claim(slot_id)
                    if isinstance(lease, WorkerLease):
                        sup.release(lease)
                    sup.reset(slot_id)
                except BaseException as exc:  # recorded, asserted below
                    errors.append(exc)

        def observe() -> None:
            while not stop.is_set():
                try:
                    for row in sup.slot_states():
                        assert row["claimed"] == bool(row["lease_id"])
                except BaseException as exc:
                    errors.append(exc)

        threads = [threading.Thread(target=churn, args=(s,), daemon=True) for s in ("slot-1", "slot-2")]
        threads += [threading.Thread(target=observe, daemon=True) for _ in range(2)]
        for thread in threads:
            thread.start()
        time.sleep(0.5)
        stop.set()
        for thread in threads:
            thread.join(5.0)
        assert not any(thread.is_alive() for thread in threads)
        assert errors == []

    def test_a_running_payload_does_not_hold_the_slot(self):
        entered, release = threading.Event(), threading.Event()

        class BlockingRun(FakeRuntime):
            def run(self, argv, *, timeout, extra_env=None):
                entered.set()
                assert release.wait(5.0)
                return super().run(argv, timeout=timeout, extra_env=extra_env)

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=BlockingRun, wiper=lambda r: None)
        lease = _claimed(sup)
        box: Dict[str, Any] = {}
        runner = _in_thread(lambda: sup.run_payload(lease, ["probe"], timeout=5.0), box, "result")
        assert entered.wait(5.0)
        side = _in_thread(lambda: (sup.heartbeat(lease, ttl=60.0), sup.slot_states()), box, "side")
        side.join(2.0)
        assert not side.is_alive(), "heartbeat/slot_states waited behind a running payload"
        renewed = box["side"][0]
        assert isinstance(renewed, WorkerLease)
        release.set()
        runner.join(5.0)
        assert isinstance(box["result"], subprocess.CompletedProcess)
        assert sup.release(renewed) is True
        sup.shutdown()


class TestFinishingDeliveryIntegrity:
    """R-FINISH: a failed diagnostic cannot change close-error or interruption precedence."""

    @pytest.mark.parametrize("outcome", ["published", "quota", "stop"])
    @pytest.mark.parametrize("shape", [
        "ordinary", "meta", "str", "repr", "cause", "errno", "errno-value", "errno-huge", "fallback",
    ])
    def test_a_genuine_close_error_keeps_its_partial_quota_or_selected_stop(
        self, tmp_path, monkeypatch, shape, outcome,
    ):
        class Meta(type):
            def __getattribute__(cls, name):
                if shape == "meta" and name in ("__name__", "__qualname__", "__module__"):
                    raise KeyboardInterrupt("secondary type metadata")
                return super().__getattribute__(name)

        class Number(int):
            def __eq__(self, other):
                raise KeyboardInterrupt("secondary errno comparison")

            def __hash__(self):
                raise SystemExit("secondary errno hash")

        class CloseError(OSError if shape in ("errno", "errno-value", "errno-huge") else RuntimeError, metaclass=Meta):
            def __str__(self):
                if shape == "str":
                    raise SystemExit("secondary message")
                return super().__str__()

            def __repr__(self):
                if shape == "repr":
                    raise GeneratorExit("secondary representation")
                return super().__repr__()

            def __getattribute__(self, name):
                if (shape == "cause" and name == "__cause__") or (shape == "errno" and name == "errno"):
                    raise KeyboardInterrupt("secondary exception metadata")
                if shape == "errno-value" and name == "errno":
                    return Number(errno.EIO)
                if shape == "errno-huge" and name == "errno":
                    return 10**5000
                return super().__getattribute__(name)

        error = CloseError("actual command close failure")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup, output_limit_bytes=8) if outcome == "quota" else _claimed(sup)
        built = _unclosable(fakes[0], error)
        log = tmp_path / "evidence" / "payload.log"
        argv = [str(tmp_path / "missing")] if outcome == "stop" else _writer_argv(tmp_path / "ran")

        def failed_fallback(exc):
            raise GeneratorExit("secondary rendering fallback")

        with monkeypatch.context() as patch:
            if shape == "fallback":
                # The text guard renders through the capturing renderer (Option B completion).
                patch.setattr(supervisor_module, "_captured_exception_text", failed_fallback)
            try:
                result = sup.run_payload_bounded(lease, argv, timeout=30.0, log_path=log)
            except BaseException as raised:
                assert outcome == "stop" and isinstance(raised, FileNotFoundError)
                [owner] = sup._finalizations
                assert raised is owner.stop
            else:
                if outcome == "published":
                    partial = _partial(result, "finalization_incomplete", "post_replace", ran=True)
                    assert partial.log_identity == _identity(log) and partial.verified_at_utc is not None
                    assert log.read_bytes() == _PAYLOAD
                else:
                    assert outcome == "quota" and isinstance(result, WorkerObservation)
                    assert (result.quota()["kind"], result.cleanup) == ("output_size", "complete")
                    assert fakes[0].stop_count == 1
                assert supervisor_module.COMMAND_NOT_CLOSED in _detail(result)
        [owner] = sup._finalizations
        assert owner.finished and not owner.counted
        assert owner.failures == [(supervisor_module.COMMAND_NOT_CLOSED, error)]
        assert not owner.command_close_complete and owner.interrupted == []
        assert sup._slot("slot-1").operations == 0
        assert [command.closes for command in built] == [1]
        sup.shutdown()
        assert fakes[0].stop_count == 1 and sup._slot("slot-1").ownership is None

    @pytest.mark.parametrize("interrupt_type", [KeyboardInterrupt, SystemExit, GeneratorExit])
    @pytest.mark.parametrize("primary_failed", [True, False])
    def test_a_real_close_interruption_still_wins_when_its_diagnostics_are_hostile(
        self, tmp_path, interrupt_type, primary_failed,
    ):
        class Interrupted(interrupt_type):
            def add_note(self, note):
                raise RuntimeError("secondary note")

            def __str__(self):
                raise KeyboardInterrupt("secondary message")

            def __repr__(self):
                raise SystemExit("secondary representation")

            def __getattribute__(self, name):
                if name == "__context__":
                    raise GeneratorExit("secondary context")
                return super().__getattribute__(name)

        interruption = Interrupted("actual close interruption")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _unclosable(fakes[0], interruption)
        log = tmp_path / "evidence" / "payload.log"
        argv = [str(tmp_path / "missing")] if primary_failed else _writer_argv(tmp_path / "ran")
        try:
            sup.run_payload_bounded(lease, argv, timeout=30.0, log_path=log)
        except BaseException as raised:
            assert raised is interruption
        else:
            pytest.fail("an actual close interruption was suppressed")
        [owner] = sup._finalizations
        assert owner.interrupted == [interruption] and owner.failures == []
        assert (owner.finished, owner.counted, owner.command_close_complete) == (True, False, False)
        if primary_failed:
            assert isinstance(owner.stop, FileNotFoundError)
        else:
            assert isinstance(owner.outcome, BoundedPayloadResult) and log.read_bytes() == _PAYLOAD
        assert [command.closes for command in built] == [1]
        assert sup._slot("slot-1").operations == 0
        sup.shutdown()
        assert fakes[0].stop_count == 1 and sup._slot("slot-1").ownership is None

    @pytest.mark.parametrize("interrupt_type", [KeyboardInterrupt, SystemExit, GeneratorExit])
    def test_an_assembly_interruption_cannot_be_replaced_by_its_class_metadata(self, interrupt_type, tmp_path):
        class Interrupted(interrupt_type):
            def __getattribute__(self, name):
                if name == "__class__":
                    raise RuntimeError("secondary class metadata")
                return super().__getattribute__(name)

        interruption = Interrupted("actual command assembly interruption")

        class Command(_FakeCommand):
            closes = 0

            @property
            def pass_fds(self):
                raise interruption

            def close(self):
                self.closes += 1
                super().close()

        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        command = Command(["true"])
        fakes[0].payload_command = lambda argv, launch_class="M5": command
        try:
            sup.run_payload_bounded(
                lease, ["true"], timeout=5.0, log_path=tmp_path / "evidence" / "x.log",
            )
        except BaseException as raised:
            assert raised is interruption
        else:
            pytest.fail("the command assembly interruption was suppressed")
        [owner] = sup._finalizations
        assert owner.stop is interruption and owner.finished
        assert not owner.admitted and not owner.counted and owner.command_close_complete
        assert command.closes == 1
        assert sup._slot("slot-1").operations == 0
        sup.shutdown()
        assert fakes[0].stop_count == 1 and sup._slot("slot-1").ownership is None

    @pytest.mark.parametrize("inline", [False, True])
    def test_an_unannotatable_stop_survives_the_handoff_without_stranding_its_owner(
        self, inline, tmp_path, monkeypatch,
    ):
        class Unannotatable(RuntimeError):
            def __setattr__(self, name, value):
                raise KeyboardInterrupt("attributes refused")

            def add_note(self, note):
                raise GeneratorExit("notes refused")

        primary = Unannotatable("selected command assembly failure")

        class Command(_FakeCommand):
            closes = 0

            @property
            def pass_fds(self):
                raise primary

            def close(self):
                self.closes += 1
                super().close()

        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        command = Command(["true"])
        fakes[0].payload_command = lambda argv, launch_class="M5": command
        retired = threading.Event()
        real_retire = sup._retire_finalization

        def owner_reported(dispatched):
            real_retire(dispatched)
            retired.set()

        monkeypatch.setattr(sup, "_retire_finalization", owner_reported)

        def attempt():
            try:
                sup.run_payload_bounded(
                    lease, ["true"], timeout=5.0, log_path=tmp_path / "evidence" / "x.log",
                )
            except BaseException as raised:
                return raised
            pytest.fail("the command assembly failure was suppressed")

        if inline:
            def holding_lock():
                with sup._slot_locks["slot-1"]:
                    return attempt()

            box = {}
            runner = _in_thread(holding_lock, box, "raised")
            runner.join(5.0)
            assert not runner.is_alive()
            raised = box["raised"]
        else:
            raised = attempt()
            assert retired.wait(5.0), "the finishing owner did not quiesce after caller departure"
        assert raised is primary
        [owner] = sup._finalizations
        assert owner.stop is primary and owner.finished and owner.caller_frame is None
        assert not owner.handoff_complete and not owner.caller.locked()
        assert not owner.admitted and not owner.counted and owner.command_close_complete
        assert command.closes == 1
        assert sup._slot("slot-1").operations == 0
        assert object.__getattribute__(primary, "__dict__") == {}
        sup.shutdown()
        assert fakes[0].stop_count == 1 and sup._slot("slot-1").ownership is None


def _journal_entries(sup: Supervisor, kind: Optional[str] = None) -> List[Dict[str, Any]]:
    """The diagnostic journal's entries (a detached snapshot), optionally of one operation kind."""
    return [entry for entry in sup._diagnostics()["entries"] if kind is None or entry["kind"] == kind]


def _identity_of(cls: type) -> str:
    """The journal's spelling of ``cls``: ``module.qualname`` under its deterministic 128-code-point bound."""
    return supervisor_module._bounded_spelling(f"{cls.__module__}.{cls.__qualname__}", supervisor_module._SPELL_TYPE)[0]


def _charged(fields: Dict[str, Any]) -> int:
    """Canonical-JSON UTF-8 bytes of summary fields, every int at 20 digits - recomputed here, not the journal's."""
    widened = {
        key: 10 ** 19 if isinstance(value, int) and not isinstance(value, bool) else value
        for key, value in fields.items()
    }
    text = json.dumps(widened, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return len(text.encode("utf-8", "surrogatepass"))


def _recount(journal: Any) -> Dict[str, Any]:
    """``journal``'s snapshot after recounting what it retains; its own totals must agree.

    Each entry's record list and summary index must hold the same summaries
    under their own keys, every charge is recomputed from the retained
    fields (never taken from the journal's counters), and every limit,
    total and counter must hold.
    """
    snap = journal.snapshot()
    limits = snap["limits"]
    for entry in journal._entries.values():
        assert sorted(map(id, entry.records)) == sorted(map(id, entry.keys.values()))
        assert len(set(map(id, entry.records))) == len(entry.records)
        assert all(key == (found.site, found.phase, found.type, found.outcome_id) for key, found in entry.keys.items())
    records = charged = 0
    for entry in snap["entries"]:
        header = {key: value for key, value in entry.items() if key != "records"}
        own = _charged({**header, "state": "completed"}) + sum(_charged(record) for record in entry["records"])
        assert all(_charged(record) == record["bytes"] for record in entry["records"])
        assert entry["records"] and len(entry["records"]) <= limits["owner_records"]
        assert entry["bytes"] == own <= limits["owner_bytes"]
        records += len(entry["records"])
        charged += own
    assert (snap["totals"]["records"], snap["totals"]["bytes"]) == (records, charged)
    assert records <= limits["total_records"] and charged <= limits["total_bytes"]
    assert all(value >= 0 for value in snap["counters"].values())
    return snap


def _out_of_memory(base: type, method: str, *, times: Optional[int] = 1) -> type:
    """``base`` whose ``method`` raises ``MemoryError`` before doing anything (``times`` times, or always)."""
    left = [times]

    def guarded(self: Any, *args: Any, **kwargs: Any) -> Any:
        if left[0] is None or left[0] > 0:
            if left[0] is not None:
                left[0] -= 1
            raise MemoryError("injected allocation failure")
        return getattr(base, method)(self, *args, **kwargs)

    return type(f"Failing{base.__name__}", (base,), {method: guarded})


class _Absorbed(KeyboardInterrupt):
    """A reporting hook's own failure; rendering it is recorded in ``renders`` (it must never happen)."""

    renders: List[str] = []

    def __repr__(self):
        _Absorbed.renders.append("repr")
        return "_Absorbed()"

    def __str__(self):
        _Absorbed.renders.append("str")
        return "absorbed"


def _failing(raised: List[BaseException], where: str) -> BaseException:
    """A fresh hook failure, retained by the test (so its ``id`` stays unique) and returned to raise."""
    absorbed = _Absorbed(where)
    raised.append(absorbed)
    return absorbed


class TestAbsorbedReportingFailuresAreRecorded:
    """Option B completion: every contained reporting failure is an owned summary under its owner.

    The caught object is observed by identity at ingestion (``first_id`` /
    ``last_id``) and then dropped; the selected outcome is delivered as before.
    """

    @staticmethod
    def _hostile(base: type, raised: List[BaseException], renders: List[str]) -> type:
        class Absorbed(KeyboardInterrupt):
            def __repr__(self):
                renders.append("repr")
                return "Absorbed()"

            def __str__(self):
                renders.append("str")
                return "absorbed"

        def fail(where: str) -> None:
            absorbed = Absorbed(where)
            raised.append(absorbed)
            raise absorbed

        class Hostile(base):
            def add_note(self, note):
                fail("note")

            def __repr__(self):
                fail("repr")

            def __getattribute__(self, name):
                if name == "__context__":
                    fail("context")
                return super().__getattribute__(name)

        return Hostile

    @staticmethod
    def _settled(owner: Any) -> None:
        """Wait until the finishing owner reported, saw the caller leave and completed its recorder."""
        deadline = time.monotonic() + 10.0
        while (owner.caller_frame is not None or not owner.recorder.completed) and time.monotonic() < deadline:
            time.sleep(0.01)                 # the owner reports after the caller returns
        assert owner.caller_frame is None and owner.recorder.completed

    @pytest.mark.parametrize("primary_failed", [True, False])
    def test_a_close_interruption_records_every_absorbed_annotation_failure(self, tmp_path, primary_failed):
        raised: List[BaseException] = []
        renders: List[str] = []
        interruption = self._hostile(KeyboardInterrupt, raised, renders)("actual close interruption")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _unclosable(fakes[0], interruption)
        argv = [str(tmp_path / "missing")] if primary_failed else _writer_argv(tmp_path / "ran")
        with pytest.raises(BaseException) as caught:
            sup.run_payload_bounded(lease, argv, timeout=30.0, log_path=tmp_path / "evidence" / "payload.log")
        assert caught.value is interruption
        [owner] = sup._finalizations
        self._settled(owner)
        # Every object a hostile hook raised (on either thread) was ingested by
        # identity under this dispatch; the selected interruption never was.
        entry = owner.diagnostics()
        assert entry["kind"] == "dispatch" and entry["dispatch_key"] == owner.key
        records = entry["records"]
        ingested = {record["first_id"] for record in records} | {record["last_id"] for record in records}
        assert raised and sum(record["occurrences"] for record in records) == len(raised)
        assert ingested <= {id(found) for found in raised} and id(interruption) not in ingested
        assert {record["type"] for record in records} == {_identity_of(type(raised[0]))}
        assert all(record["interruption"] and record["outcome"] == "absent" for record in records)
        # Naming the summaries later runs none of the recorded objects' code.
        described = owner.describe()
        assert renders == [] and "diagnostic_failures=[(" in described
        assert [command.closes for command in built] == [1]
        assert sup._slot("slot-1").operations == 0
        sup.shutdown()
        assert fakes[0].stop_count == 1 and sup._slot("slot-1").ownership is None
        assert owner.diagnostics() == entry, "shutdown neither releases nor rewrites diagnostics"

    def test_an_unreadable_close_errno_is_recorded_and_the_partial_is_still_returned(self, tmp_path):
        absorbed = KeyboardInterrupt("errno metadata interrupted")

        class CloseError(OSError):
            def __getattribute__(self, name):
                if name == "errno":
                    raise absorbed
                return super().__getattribute__(name)

        error = CloseError(errno.EIO, "actual command close failure")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _unclosable(fakes[0], error)
        log = tmp_path / "evidence" / "payload.log"
        result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
        partial = _partial(result, "finalization_incomplete", "post_replace", ran=True)
        assert partial.log_identity == _identity(log) and log.read_bytes() == _PAYLOAD
        [owner] = sup._finalizations
        assert owner.failures == [(supervisor_module.COMMAND_NOT_CLOSED, error)]
        [record] = owner.diagnostics()["records"]
        assert (record["site"], record["phase"], record["first_id"], record["occurrences"]) == (
            "dispatch_finalization", "finalization", id(absorbed), 1,
        )
        assert [command.closes for command in built] == [1]
        sup.shutdown()
        assert fakes[0].stop_count == 1 and sup._slot("slot-1").ownership is None

    def test_an_ordinary_close_failure_records_nothing(self, tmp_path):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        _unclosable(fakes[0], RuntimeError("actual command close failure"))
        result = sup.run_payload_bounded(
            lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=tmp_path / "evidence" / "payload.log",
        )
        _partial(result, "finalization_incomplete", "post_replace", ran=True)
        [owner] = sup._finalizations
        assert owner.diagnostics() is None and not owner.recorder.absorbed
        sup.shutdown()

    @pytest.mark.parametrize("path", ["publish", "reader", "exit_slot", "exit_ordinary", "route_close", "open_log"])
    def test_nested_log_and_route_paths_record_under_their_dispatch(self, tmp_path, monkeypatch, path):
        """R-REC-1: the dispatch owns its route; a nested catch site records there, nowhere else."""
        raised: List[BaseException] = []

        class HostileErrno(OSError):
            @property
            def errno(self):
                raise _failing(raised, "errno")

        class HostileCauseSlot(SlotIdentityRefused):
            @property
            def __cause__(self):
                raise _failing(raised, "cause")

        class HostileCause(RuntimeError):
            @property
            def __cause__(self):
                raise _failing(raised, "cause")

        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        evidence = tmp_path / "evidence"
        log = evidence / ("new" if path == "open_log" else ".") / "payload.log"
        error = {"publish": HostileErrno(errno.EIO, "publication flush failed"),
                 "reader": HostileErrno(errno.EIO, "reader close failed"),
                 "exit_slot": HostileCauseSlot("slot ownership refused: the stream lost its slot"),
                 "exit_ordinary": HostileCause("the stream failed"),
                 "route_close": HostileErrno(errno.EIO, "route descriptor close failed"),
                 "open_log": HostileErrno(errno.EIO, "the writer could not be opened")}[path]
        injected: List[str] = []
        real_leaf, real_close = sup._open_sink_leaf, os.close

        class Writer(_FailingWriter):
            flushes = 0

            def write(self, data: bytes) -> int:
                if path in ("exit_slot", "exit_ordinary") and not injected:
                    injected.append(path)
                    raise error
                return self._stream.write(data)

            def flush(self) -> None:
                Writer.flushes += 1
                if path == "publish" and Writer.flushes == 2 and not injected:
                    injected.append(path)
                    raise error
                self._stream.flush()

        targets: List[int] = []

        def closing(fd: int) -> None:
            real_close(fd)
            if targets and fd == targets[0] and not injected:
                injected.append(path)
                raise error

        def leaf(route):
            if path == "open_log":
                injected.append(path)
                raise error
            return Writer(real_leaf(route), "none")

        with monkeypatch.context() as patch:
            patch.setattr(sup, "_open_sink_leaf", leaf)
            if path == "reader":
                real_reader = supervisor_module._BoundedLog._close_reader

                def close_reader(log_, pending=None):
                    targets[:] = [] if log_._reader is None else [log_._reader]
                    return real_reader(log_, pending)

                patch.setattr(supervisor_module._BoundedLog, "_close_reader", close_reader)
                patch.setattr(os, "close", closing)
            if path == "route_close":
                real_route_close = supervisor_module._EvidenceRoute.close

                def close_route(route, pending=None):
                    if pending is None:
                        targets[:] = route.descriptors[-1:]
                    return real_route_close(route, pending)

                patch.setattr(supervisor_module._EvidenceRoute, "close", close_route)
                patch.setattr(os, "close", closing)
            try:
                result: Any = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=log)
            except BaseException as stopped:
                result = stopped
        assert injected == [path]
        if path == "exit_ordinary":
            assert result is error                 # not a refusal: the stop propagates, its identity kept
        else:
            phase = {"publish": "pre_link", "reader": "post_replace", "exit_slot": "payload",
                     "route_close": "post_replace", "open_log": "pre_writer"}[path]
            _partial(result, "route_io_error", phase, ran=path != "open_log")
        [owner] = [found for found in sup._finalizations if found.diagnostics() is not None]
        self._settled(owner)
        [record] = owner.diagnostics()["records"]
        assert (record["site"], record["first_id"], record["occurrences"], record["interruption"]) == (
            "route_metadata", id(raised[0]), 1, True,
        )
        assert len(raised) == 1 and _Absorbed.renders == []
        # A second, clean dispatch on the same lease records nothing of its own
        # and leaves the first operation's summary exactly as it was.
        before = owner.diagnostics()
        second = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran2"), timeout=30.0, log_path=evidence / "two.log")
        assert isinstance(second, BoundedPayloadResult)
        assert [entry["dispatch_key"] for entry in _journal_entries(sup, "dispatch")] == [owner.key]
        assert owner.diagnostics() == before

    def test_an_inner_message_failure_is_handed_over_with_unchanged_text(self, tmp_path):
        """Inner-renderer transfer: the message guard's caught object reaches the dispatch's journal."""
        raised: List[BaseException] = []

        class Unrenderable(OSError):
            def __str__(self):
                raise _failing(raised, "str")

        error = Unrenderable(errno.EIO, "actual command close failure")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        _unclosable(fakes[0], error)
        result = sup.run_payload_bounded(
            lease, _writer_argv(tmp_path / "ran"), timeout=30.0, log_path=tmp_path / "evidence" / "payload.log",
        )
        partial = _partial(result, "finalization_incomplete", "post_replace", ran=True)
        # The rendered text is what it always was; only the caught object is newly kept (as a summary).
        assert f"{supervisor_module.COMMAND_NOT_CLOSED}: Unrenderable: <message unrenderable: _Absorbed>" in partial.detail
        [owner] = sup._finalizations
        self._settled(owner)
        records = owner.diagnostics()["records"]
        assert {record["site"] for record in records} == {"exception_message"}
        ingested = {record["first_id"] for record in records} | {record["last_id"] for record in records}
        assert raised and ingested <= {id(found) for found in raised}
        assert sum(record["occurrences"] for record in records) == len(raised)
        assert _Absorbed.renders == []

    @pytest.mark.parametrize("mark", ["note", "read", "write"])
    def test_a_failed_start_records_its_correlation_failures_under_the_claim(self, mark):
        """Non-dispatch ownership: claim annotation failures belong to the claim and its admission."""
        raised: List[BaseException] = []

        class StartFailure(RuntimeError):
            def add_note(self, note):
                if mark == "note":
                    raise _failing(raised, "note")
                super().add_note(note)

            def __getattribute__(self, name):
                if mark == "read" and name in ("admission_id", "admission_slot_id"):
                    raise _failing(raised, "read")
                return super().__getattribute__(name)

            def __setattr__(self, name, value):
                if mark == "write" and name in ("admission_id", "admission_slot_id"):
                    raise _failing(raised, "write")
                super().__setattr__(name, value)

        failure = StartFailure("xvfb launch exploded")

        class Failing(FakeRuntime):
            def start(self, **kw):
                self.started = True
                raise failure

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Failing,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        admission = "c1" * 16
        with pytest.raises(StartFailure) as caught:
            sup.claim("slot-1", ttl=30.0, admission_id=admission)
        assert caught.value is failure
        assert sup.admission_outcome("slot-1", admission) is not None
        [entry] = _journal_entries(sup, "claim")
        site = {"note": "attach_note", "read": "attach_mark_read", "write": "attach_mark_write"}[mark]
        assert {record["site"] for record in entry["records"]} == {site}
        assert all(record["outcome"] == "established" and record["outcome_id"] == admission
                   for record in entry["records"])
        ingested = {record["first_id"] for record in entry["records"]} | {record["last_id"] for record in entry["records"]}
        assert raised and ingested <= {id(found) for found in raised}
        assert sum(record["occurrences"] for record in entry["records"]) == len(raised)
        assert entry["slot_id"] == "slot-1" and entry["dispatch_key"] is None and entry["state"] == "completed"
        assert _journal_entries(sup, "dispatch") == []

    def test_a_reset_records_its_correlation_failures_under_its_lifecycle_outcome(self):
        raised: List[BaseException] = []
        starts: List[int] = []

        class StartFailure(RuntimeError):
            def __setattr__(self, name, value):
                if name == "lifecycle_outcome":
                    raise _failing(raised, "write")
                super().__setattr__(name, value)

        failure = StartFailure("restart exploded")

        class SecondFails(FakeRuntime):
            def start(self, **kw):
                starts.append(1)
                if len(starts) > 1:
                    self.started = True
                    raise failure
                return super().start(**kw)

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=SecondFails,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        with pytest.raises(StartFailure) as caught:
            sup.reset("slot-1")
        assert caught.value is failure
        [entry] = _journal_entries(sup, "reset")
        [record] = entry["records"]
        assert (record["site"], record["first_id"], record["outcome"]) == ("attach_mark_write", id(raised[0]), "established")
        assert sup.admission_outcome("slot-1", record["outcome_id"])["kind"] == "lifecycle"

    def test_a_hostile_clock_sample_is_recorded_under_the_gate_and_the_heartbeat(self):
        """Non-dispatch ownership: a clock value's rendering failure belongs to the operation that judged it."""
        failures: List[BaseException] = []

        class Sample(float):
            def __float__(self):
                failure = RuntimeError("clock sample cannot be spelled")
                failures.append(failure)
                raise failure

        sup, clock, _, _ = _supervisor()
        lease = _claimed(sup)
        real = clock.now
        sup._clock = lambda: Sample(real)
        refused = sup.gate(lease)
        assert isinstance(refused, WorkerRefusal) and refused.reason == WorkerRefusalReason.LEASE_EXPIRED.value
        renewed = sup.heartbeat(lease, ttl=30.0)
        assert isinstance(renewed, WorkerRefusal) and renewed.reason == WorkerRefusalReason.LEASE_EXPIRED.value
        for kind, failure in zip(("gate", "heartbeat"), failures):
            [entry] = _journal_entries(sup, kind)
            [record] = entry["records"]
            assert (record["site"], record["first_id"], record["outcome"]) == ("number_render", id(failure), "absent")
            assert entry["lease_id"] == lease.lease_id and entry["state"] == "completed"
        assert len(failures) == 2

    def test_a_quota_reap_interruption_annotation_is_recorded_under_the_dispatch(self, tmp_path):
        """A nested retirement inside a dispatch records under that dispatch, naming the retirement's outcome."""
        raised: List[BaseException] = []

        class StopInterrupted(KeyboardInterrupt):
            def __setattr__(self, name, value):
                if name == "lifecycle_outcome":
                    raise _failing(raised, "write")
                super().__setattr__(name, value)

        interruption = StopInterrupted("stop interrupted by a signal handler")

        class Interrupting(FakeRuntime):
            def stop(self, **kw):
                self.stop_count += 1
                raise interruption

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Interrupting,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup, output_limit_bytes=8)
        with pytest.raises(StopInterrupted) as caught:
            sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                    log_path=tmp_path / "evidence" / "payload.log")
        assert caught.value is interruption
        [owner] = sup._finalizations
        self._settled(owner)
        [record] = [found for found in owner.diagnostics()["records"] if found["site"] == "attach_mark_write"]
        assert (record["first_id"], record["occurrences"], record["outcome"]) == (id(raised[0]), 1, "established")
        assert sup.admission_outcome("slot-1", record["outcome_id"])["kind"] == "lifecycle"
        assert _journal_entries(sup, "claim") == [] and _journal_entries(sup, "reset") == []

    def test_a_shutdown_retirement_records_what_its_receipt_rendering_contained(self):
        raised: List[BaseException] = []

        class Unserializable(RuntimeError):
            def __str__(self):
                raise _failing(raised, "str")

        class Receipt:
            def __init__(self, real):
                self._real = real

            def __getattr__(self, name):
                return getattr(self._real, name)

            def to_dict(self):
                raise Unserializable("cannot serialize")

            def __repr__(self):
                raise _failing(raised, "repr")

        class HostileReceipt(FakeRuntime):
            def stop(self, **kw):
                return Receipt(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=HostileReceipt,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        [observation] = sup.shutdown()
        assert observation.cleanup == "complete" and observation.receipt() is None
        [entry] = _journal_entries(sup, "shutdown")
        assert sorted(record["site"] for record in entry["records"]) == ["exception_message", "receipt_fallback_repr"]
        assert {record["first_id"] for record in entry["records"]} == {id(found) for found in raised}
        assert sup._slot("slot-1").ownership is None

    def test_repeated_descriptions_retain_no_secondary_graph(self, tmp_path):
        """R-RET-1: a retained failed owner keeps owned summaries, not its secondaries' tracebacks."""
        import gc
        import weakref
        refs: List[Any] = []

        class BlobFailure(Exception):
            pass

        class BlobStop(KeyboardInterrupt):
            def __repr__(self):
                blob = bytearray(1024 * 1024)  # noqa: F841 - owned by the secondary's traceback frame
                failure = BlobFailure("fresh secondary owns a one-MiB traceback local")
                refs.append(weakref.ref(failure))
                raise failure

        stop = BlobStop("retained primary")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)

        def refuse(extra=None):
            raise stop

        fakes[0].payload_env = refuse  # type: ignore[method-assign]
        with pytest.raises(BlobStop) as caught:
            sup.run_payload_bounded(lease, ["/bin/true"], timeout=10.0, log_path=tmp_path / "evidence" / "log")
        assert caught.value is stop
        caught = None
        [owner] = sup._finalizations
        self._settled(owner)
        for _ in range(4):
            owner.describe()
        sup.shutdown()
        gc.collect()
        assert len(refs) == 7 and [ref() for ref in refs] == [None] * 7
        [record] = owner.diagnostics()["records"]
        assert (record["site"], record["type"], record["occurrences"]) == ("delivery_repr", _identity_of(BlobFailure), 7)
        assert owner in sup._finalizations                 # inherited failed-owner retention is unchanged
        assert owner.diagnostics()["bytes"] <= sup._diagnostics()["limits"]["owner_bytes"]

    def test_a_recording_failure_loses_the_record_and_changes_nothing_delivered(self, tmp_path, monkeypatch):
        raised: List[BaseException] = []
        interruption = self._hostile(KeyboardInterrupt, raised, [])("actual close interruption")
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        built = _unclosable(fakes[0], interruption)

        def unavailable(*args, **kwargs):
            raise KeyboardInterrupt("recording interrupted")

        monkeypatch.setattr(supervisor_module._DiagnosticJournal, "_ingest", unavailable)
        with pytest.raises(BaseException) as caught:
            sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                    log_path=tmp_path / "evidence" / "payload.log")
        assert caught.value is interruption
        [owner] = sup._finalizations
        self._settled(owner)
        assert raised and owner.recorder.absorbed and owner.recorder.lost
        assert owner.diagnostics() is None
        assert sup._diagnostics()["counters"]["lost_unavailable"] >= 1
        assert [command.closes for command in built] == [1]
        assert sup._slot("slot-1").operations == 0

    def test_a_held_journal_never_blocks_a_reporting_guard(self, tmp_path):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        absorbed = KeyboardInterrupt("errno metadata interrupted")

        class CloseError(OSError):
            def __getattribute__(self, name):
                if name == "errno":
                    raise absorbed
                return super().__getattribute__(name)

        _unclosable(fakes[0], CloseError(errno.EIO, "actual command close failure"))
        assert sup._journal._lock.acquire()
        try:
            started = time.monotonic()
            result = sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                             log_path=tmp_path / "evidence" / "payload.log")
            _partial(result, "finalization_incomplete", "post_replace", ran=True)
            assert time.monotonic() - started < 10.0
        finally:
            sup._journal._lock.release()
        [owner] = sup._finalizations
        self._settled(owner)
        assert owner.recorder.absorbed and owner.recorder.lost and owner.diagnostics() is None


class TestDiagnosticJournalBounds:
    """The journal's owned-summary limits, overflow, eviction and release are deterministic."""

    @staticmethod
    def _failure(index: int) -> BaseException:
        return type(f"Distinct{index}", (RuntimeError,), {})(index)

    def test_repeats_collapse_and_new_keys_beyond_an_owner_budget_are_lost(self):
        journal = supervisor_module._DiagnosticJournal(owner_records=2)
        owner = journal.owner("claim", slot_id="slot-1")
        first = self._failure(0)
        for _ in range(3):
            owner.absorb("add_note", first)
        for index in range(1, 4):
            owner.absorb("add_note", self._failure(index))
        snap = journal.snapshot()
        [entry] = snap["entries"]
        assert [record["occurrences"] for record in entry["records"]] == [3, 1]
        assert entry["records"][0]["first_id"] == entry["records"][0]["last_id"] == id(first)
        assert entry["lost"] == 2 and snap["counters"]["lost_owner_budget"] == 2 and owner.lost
        assert snap["totals"]["records"] == 2 and snap["totals"]["bytes"] == entry["bytes"]

    def test_the_oldest_completed_entry_is_evicted_and_an_active_one_never_is(self):
        journal = supervisor_module._DiagnosticJournal(total_records=2)
        active = journal.owner("dispatch", slot_id="slot-1")
        older = journal.owner("claim", slot_id="slot-1")
        newer = journal.owner("reset", slot_id="slot-1")
        active.absorb("add_note", self._failure(0))
        older.absorb("add_note", self._failure(1))
        older.complete()
        newer.absorb("add_note", self._failure(2))           # evicts the completed claim, never the dispatch
        newer.complete()
        assert [entry["kind"] for entry in journal.snapshot()["entries"]] == ["dispatch", "reset"]
        late = journal.owner("gate", slot_id="slot-1")
        late.absorb("add_note", self._failure(3))            # evicts the completed reset
        blocked = journal.owner("heartbeat", slot_id="slot-1")
        blocked.absorb("add_note", self._failure(4))         # only active entries remain: lost
        snap = journal.snapshot()
        assert [entry["kind"] for entry in snap["entries"]] == ["dispatch", "gate"]
        assert (snap["counters"]["evicted_entries"], snap["counters"]["evicted_records"]) == (2, 2)
        assert snap["counters"]["lost_aggregate_budget"] == 1 and blocked.lost

    def test_charges_respect_every_byte_limit_and_long_text_is_cut_deterministically(self):
        journal = supervisor_module._DiagnosticJournal()
        owner = journal.owner("dispatch", slot_id="s" * 500, dispatch_key="d" * 32, lease_id="a" * 4096)
        huge = type("T" * 10000, (RuntimeError,), {})("x")
        owner.absorb("add_note", huge, phase="\x00" * 500)
        owner.absorb("add_note", huge, phase="\x00" * 500)
        snap = journal.snapshot()
        [entry] = snap["entries"]
        [record] = entry["records"]
        assert record["truncated"] and entry["truncated"] and record["occurrences"] == 2
        assert len(record["type"]) == 128 and "..." in record["type"] and len(entry["lease_id"]) == 72
        assert record["bytes"] <= snap["limits"]["record_bytes"] and entry["bytes"] <= snap["limits"]["owner_bytes"]
        spelled = json.dumps({key: value for key, value in record.items()}, sort_keys=True,
                             separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogatepass")
        assert len(spelled) <= record["bytes"]

    def test_release_drops_only_completed_entries_and_is_not_an_outcome_action(self):
        journal = supervisor_module._DiagnosticJournal()
        done = journal.owner("claim", slot_id="slot-1")
        running = journal.owner("dispatch", slot_id="slot-1")
        done.absorb("add_note", self._failure(0))
        running.absorb("add_note", self._failure(1))
        done.complete()
        newest = journal.snapshot()["totals"]["sequence"]
        assert journal.release(through_seq=0) == 0
        assert journal.release(through_seq=newest) == 1
        snap = journal.snapshot()
        assert [entry["kind"] for entry in snap["entries"]] == ["dispatch"]
        assert (snap["counters"]["released_entries"], snap["counters"]["released_records"]) == (1, 1)
        with pytest.raises(TypeError):
            journal.release(through_seq=True)

    def test_a_supervisor_release_keeps_outcomes_and_finalizations(self, tmp_path):
        sup, _, fakes, _ = _supervisor()
        lease = _claimed(sup)
        absorbed = KeyboardInterrupt("errno metadata interrupted")

        class CloseError(OSError):
            def __getattribute__(self, name):
                if name == "errno":
                    raise absorbed
                return super().__getattribute__(name)

        _unclosable(fakes[0], CloseError(errno.EIO, "actual command close failure"))
        sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                log_path=tmp_path / "evidence" / "payload.log")
        [owner] = sup._finalizations
        TestAbsorbedReportingFailuresAreRecorded._settled(owner)
        before = sup.outcome_load("slot-1")
        assert owner.diagnostics()["state"] == "completed"
        assert sup._release_diagnostics() == 1
        assert owner.diagnostics() is None and list(sup._finalizations) == [owner]
        assert sup.outcome_load("slot-1") == before and sup._slot("slot-1").lease is not None

    @pytest.mark.parametrize("step", [
        "merge", "summary_index", "record_list", "summary", "entry", "entry_index", "eviction", "release",
    ])
    def test_a_change_that_fails_leaves_the_journal_whole_and_counts_one_loss(self, step, monkeypatch):
        """OB-COMP-F1: an allocation failure at any step of a store, eviction or release changes nothing."""
        journal = supervisor_module._DiagnosticJournal(total_records=2 if step == "eviction" else 256)
        kept = journal.owner("claim", slot_id="slot-1")
        first = self._failure(0)
        kept.absorb("add_note", first)
        kept.absorb("add_note", self._failure(1))
        newcomer = journal.owner("reset", slot_id="slot-1")
        entry = journal._entries[kept.token]
        attempt, owner = self._failure(2), newcomer
        if step == "merge":
            attempt, owner = first, kept
            entry.records[0].occurrences = _out_of_memory(int, "__add__")(entry.records[0].occurrences)
        elif step == "summary_index":
            owner = kept
            entry.keys = _out_of_memory(dict, "__setitem__")(entry.keys)
        elif step == "record_list":
            owner = kept
            entry.records = _out_of_memory(list, "append")(entry.records)
        elif step == "summary":
            monkeypatch.setattr(supervisor_module, "_Summary", _out_of_memory(supervisor_module._Summary, "__init__"))
        elif step == "entry":
            monkeypatch.setattr(supervisor_module, "_Entry", _out_of_memory(supervisor_module._Entry, "__init__"))
        elif step == "entry_index":
            journal._entries = _out_of_memory(dict, "__setitem__")(journal._entries)
        else:  # the arithmetic of removing the (completed) entry fails
            kept.complete()
            journal._bytes = _out_of_memory(int, "__sub__")(journal._bytes)
        before = _recount(journal)
        if step == "release":
            with pytest.raises(MemoryError):
                journal.release()
        else:
            owner.absorb("add_note", attempt)
            assert owner.lost
        expected = json.loads(json.dumps(before))
        if step != "release":
            expected["counters"]["lost_unavailable"] += 1
            for found in expected["entries"]:
                found["lost"] += found["token"] == owner.token
        assert _recount(journal) == expected           # nothing kept, charged, evicted or sequenced for it

        if step == "release":
            assert journal.release() == 1
            assert _recount(journal)["totals"] == {"entries": 0, "records": 0, "bytes": 0, "sequence": 2}
            return
        owner.absorb("add_note", attempt)               # ordinary allocation again: stored (or merged) whole
        snap = _recount(journal)
        [mine] = [found for found in snap["entries"] if found["token"] == owner.token]
        if step == "merge":
            assert mine["records"][0]["occurrences"] == 2 and snap["totals"] == before["totals"]
        else:
            assert mine["records"][-1]["first_id"] == id(attempt)
            assert snap["totals"]["sequence"] == before["totals"]["sequence"] + 1
        if step == "eviction":
            assert [found["token"] for found in snap["entries"]] == [newcomer.token]
            assert (snap["counters"]["evicted_entries"], snap["counters"]["evicted_records"]) == (1, 2)

    def test_repeated_index_failures_across_owners_keep_every_limit_and_total(self):
        """OB-COMP-F1: the review's witness - 39 failed insertions per owner, ten owners - retains none."""
        journal = supervisor_module._DiagnosticJournal()
        for index in range(10):
            owner = journal.owner("dispatch", slot_id=f"slot-{index % 2}", dispatch_key=f"{index:032x}")
            owner.absorb("add_note", self._failure(1000 + index))
            entry = journal._entries[owner.token]
            entry.keys = _out_of_memory(dict, "__setitem__", times=None)(entry.keys)
            for attempt in range(39):
                owner.absorb("delivery_repr", self._failure(index * 100 + attempt))
            owner.complete()
        snap = _recount(journal)
        assert [len(entry["records"]) for entry in snap["entries"]] == [1] * 10
        assert [entry["lost"] for entry in snap["entries"]] == [39] * 10
        assert snap["counters"]["lost_unavailable"] == 390 and snap["totals"]["sequence"] == 10
        assert journal.release() == 10
        snap = _recount(journal)
        assert snap["totals"] == {"entries": 0, "records": 0, "bytes": 0, "sequence": 10}
        assert (snap["counters"]["released_entries"], snap["counters"]["released_records"]) == (10, 10)

    def test_completion_while_the_journal_is_held_is_recognized_once_it_is_free(self):
        """OB-COMP-F2: completing needs no journal lock, so a held journal can never lose it."""
        journal = supervisor_module._DiagnosticJournal()
        owner = journal.owner("claim", slot_id="slot-1")
        owner.absorb("add_note", self._failure(0))
        held, free = threading.Event(), threading.Event()

        def inspection() -> None:
            with journal._lock:
                held.set()
                free.wait(10.0)

        inspector = threading.Thread(target=inspection)
        inspector.start()
        try:
            assert held.wait(10.0)
            owner.complete()
            assert owner.completed
        finally:
            free.set()
            inspector.join(10.0)
        [entry] = journal.snapshot()["entries"]
        assert entry["state"] == "completed"
        owner.complete()                                  # idempotent: nothing to repeat or repair
        assert journal.release() == 1 and journal.snapshot()["entries"] == []
        early = journal.owner("reset", slot_id="slot-1")
        early.complete()
        early.absorb("add_note", self._failure(1))       # a write after completion joins a completed entry
        assert [found["state"] for found in journal.snapshot()["entries"]] == ["completed"]
        running = journal.owner("dispatch", slot_id="slot-1")
        running.absorb("add_note", self._failure(2))
        assert journal.release() == 1                     # an active owner is never released
        assert [found["state"] for found in _recount(journal)["entries"]] == ["active"]


def _observe_reap(receipt: Any) -> Any:
    """The reap observer driven as ``_StopRecord.capture`` drives it (R-CARRIER-1): through a reader the caller
    owns, whose kept interruption is the caller's; returns ``(observation, that interruption, captures)``."""
    reads = supervisor_module._Reads(receipt)
    observation, captured = supervisor_module._observe_reap(reads)
    try:
        return observation, reads.interruption, captured
    finally:
        del captured


def _observe_start(receipt: Any, runtime_key: str = "direct") -> Any:
    """The start observer driven as ``_start_slot`` drives it: through a reader the caller owns, whose kept
    interruption is the caller's; returns ``(observation, that interruption, captures)``."""
    reads = supervisor_module._Reads(receipt)
    observation, captured = supervisor_module._observe_start(reads, runtime_key=runtime_key)
    try:
        return observation, reads.interruption, captured
    finally:
        del captured


class TestRecordingLifetimes:
    """Completion and capture lifetimes through real supervisor operations (OB-COMP-F2, OB-COMP-F3)."""

    def test_a_claim_completed_while_the_journal_is_held_releases_its_entry(self, monkeypatch):
        raised: List[BaseException] = []

        class StartFailure(RuntimeError):
            def add_note(self, note):
                raise _failing(raised, "note")

        failure = StartFailure("xvfb launch exploded")

        class Failing(FakeRuntime):
            def start(self, **kw):
                self.started = True
                raise failure

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Failing,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        complete = supervisor_module._Recorder.complete
        completed: List[str] = []

        def complete_while_held(recorder: Any) -> None:
            held, free = threading.Event(), threading.Event()

            def hold() -> None:
                with sup._journal._lock:
                    held.set()
                    free.wait(10.0)

            holder = threading.Thread(target=hold)
            holder.start()
            try:
                assert held.wait(10.0)
                complete(recorder)
                completed.append(recorder.kind)
            finally:
                free.set()
                holder.join(10.0)

        monkeypatch.setattr(supervisor_module._Recorder, "complete", complete_while_held)
        with pytest.raises(StartFailure) as caught:
            sup.claim("slot-1", ttl=30.0, admission_id="c2" * 16)
        assert caught.value is failure and completed == ["claim"] and raised
        [entry] = _journal_entries(sup, "claim")
        assert entry["state"] == "completed"
        assert sup._release_diagnostics() == 1 and _journal_entries(sup, "claim") == []

    @staticmethod
    def _witness(secondaries: List[Any], ids: List[int]) -> type:
        """A selected getter interruption whose rendering raises a fresh secondary owning a one-MiB local."""
        import weakref

        class Secondary(Exception):
            pass

        class GetterStop(KeyboardInterrupt):
            def __str__(self):
                blob = bytearray(1 << 20)  # noqa: F841 - owned by the secondary's traceback frame
                failure = Secondary("fresh secondary")
                secondaries.append(weakref.ref(failure))
                ids.append(id(failure))
                raise failure

        return GetterStop

    @pytest.mark.parametrize("observer", ["start", "reap"])
    @pytest.mark.parametrize("exit_path", ["handed_over", "invalid_value", "capture_defect", "no_room"])
    def test_a_kept_getter_interruption_keeps_no_capture_alive(self, observer, exit_path, monkeypatch):
        """OB-COMP-F3: what the capture contained is collectible while the selected interruption lives."""
        import gc
        import weakref
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        invalid = exit_path == "invalid_value"

        class Receipt:
            @property
            def ready(self):
                raise stop

            clean = ready
            isolation_proven = "not a bool" if invalid else True
            surviving_pids = "not pids" if invalid else []
            leftover_socket = False
            errors: List[str] = []
            detail = "fixture"

            def to_dict(self):
                return {"detail": "fixture"}

        class TypeUnavailable(MemoryError):  # builtin exception instances take no weak reference
            pass

        class CaptureDefect(RuntimeError):
            pass

        if invalid:  # the type read's own (allocation) failure, handed back as a capture
            def spelled(value: Any) -> Any:
                try:
                    blob = bytearray(1 << 20)  # noqa: F841
                    raise TypeUnavailable("type metadata unavailable")
                except TypeUnavailable as failed:
                    secondaries.append(weakref.ref(failed))
                    ids.append(id(failed))
                    return "<type metadata unavailable>", (("type_metadata", failed),)

            monkeypatch.setattr(supervisor_module, "_captured_type_name", spelled)
        elif exit_path == "capture_defect":
            def defective(*args: Any) -> Any:
                blob = bytearray(1 << 20)  # noqa: F841
                defect = CaptureDefect("capture defect")
                secondaries.append(weakref.ref(defect))
                ids.append(id(defect))
                raise defect

            monkeypatch.setattr(supervisor_module, "_discrepancy", defective)
        elif exit_path == "no_room":
            reads_init = supervisor_module._Reads.__init__

            def no_room(reads: Any, receipt: Any) -> None:
                reads_init(reads, receipt)
                reads.captures = _out_of_memory(list, "__iter__", times=None)()

            monkeypatch.setattr(supervisor_module._Reads, "__init__", no_room)
        journal = supervisor_module._DiagnosticJournal()
        owner = journal.owner("claim" if observer == "start" else "reset", slot_id="slot-1")
        if observer == "start":
            observed = _observe_start(Receipt())
        else:
            observed = _observe_reap(Receipt())
        observation, interruption, captured = observed
        # Every exit keeps the selected interruption, a reap whose capture itself failed included: its observation
        # is then the unavailable placeholder (never a completed one), and the interruption still reaches the
        # caller. The interruption is still alive here, and its traceback still holds the capture's frames.
        if observer == "reap":
            assert (observation is supervisor_module._CAPTURE_INTERRUPTED) == (exit_path == "capture_defect")
        assert interruption[0] is stop
        owner.absorb_all(captured)
        handed = [id(found) for _, found in captured]
        del observed, observation, captured, interruption
        selected = stop
        held = selected.__traceback__, selected.__context__, selected.__cause__
        gc.collect()
        assert secondaries and [ref() for ref in secondaries] == [None] * len(secondaries)
        assert (selected.__traceback__, selected.__context__, selected.__cause__) == held
        recorded = {record["first_id"] for entry in journal.snapshot()["entries"] for record in entry["records"]}
        assert recorded == set(handed) and set(handed) <= set(ids)
        assert handed if exit_path != "no_room" else not handed           # no room: lost uncounted (declared)

    @pytest.mark.parametrize("operation", ["claim", "reset"])
    def test_a_delivered_getter_interruption_keeps_no_capture_alive(self, operation):
        """OB-COMP-F3 through a claim's start receipt and a reset's reap receipt (callback-thrown)."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                if name in ("ready", "clean"):
                    raise stop
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def start(self, **kw):
                real = super().start(**kw)
                return Getter(real) if operation == "claim" else real

            def stop(self, **kw):
                real = super().stop(**kw)
                return Getter(real) if operation == "reset" else real

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        if operation == "claim":
            with pytest.raises(type(stop)) as caught:
                sup.claim("slot-1", ttl=30.0, admission_id="c3" * 16)
        else:
            assert sup.release(_claimed(sup))
            with pytest.raises(type(stop)) as caught:
                sup.reset("slot-1")
        selected = caught.value
        held = selected.__traceback__, selected.__context__, selected.__cause__
        gc.collect()
        assert selected is stop and len(ids) == 1                         # rendered once, never again
        assert secondaries[0]() is None                                   # transferred, then collectible
        [entry] = _journal_entries(sup, operation)
        assert [record["first_id"] for record in entry["records"] if record["site"] == "exception_message"] == ids
        assert sup._release_diagnostics() == 1
        sup.shutdown()
        gc.collect()
        assert secondaries[0]() is None and caught.value is stop
        assert (selected.__traceback__, selected.__context__, selected.__cause__) == held

    @pytest.mark.parametrize("failures", [None, 1], ids=["always", "once"])
    @pytest.mark.parametrize("selected", [True, False], ids=["selected", "observation_only"])
    def test_a_failed_reap_hand_over_keeps_its_observation_and_interruption(self, selected, failures, monkeypatch):
        """ADJ-F3-HANDOVER: only the hand-over found no room, so the completed observation and the selected
        getter interruption reach the caller; the captures alone are lost uncounted, as for a start."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        witness = self._witness(secondaries, ids)
        reads_made: List[str] = []

        def receipt(stop: BaseException) -> Any:
            class Receipt:
                surviving_pids = [4242]
                leftover_socket = True
                errors = ["reap error"]

                @property
                def clean(self):
                    reads_made.append("clean")
                    if selected:
                        raise stop
                    return False

                def to_dict(self):
                    reads_made.append("to_dict")
                    return {"clean": False, "surviving_pids": [4242], "leftover_socket": True, "errors": ["reap error"]}

            return Receipt()

        expected, kept, handed = _observe_reap(receipt(witness("reference interruption")))
        expected_evidence = None if kept is None else kept[1]
        del kept, handed
        stop = witness("selected receipt getter interruption")
        target = receipt(stop)
        reads_made.clear()
        reads_init = supervisor_module._Reads.__init__

        def no_room(reads: Any, observed: Any) -> None:
            reads_init(reads, observed)
            if observed is target:
                reads.captures = _out_of_memory(list, "__iter__", times=failures)()

        monkeypatch.setattr(supervisor_module._Reads, "__init__", no_room)
        observation, interruption, captured = _observe_reap(target)
        assert observation is not supervisor_module._CAPTURE_INTERRUPTED and observation == expected
        if selected:
            assert interruption[0] is stop and interruption[1] == expected_evidence
        else:
            assert interruption is None
        assert captured == () and reads_made == ["clean", "to_dict"]     # lost uncounted; read once, never again
        held = stop.__traceback__, stop.__context__, stop.__cause__
        del observation, interruption, captured
        gc.collect()
        assert len(secondaries) == (2 if selected else 0)                  # reference's and this one's rendering
        assert [ref() for ref in secondaries] == [None] * len(secondaries)  # collectible while `stop` lives
        assert (stop.__traceback__, stop.__context__, stop.__cause__) == held

    @pytest.mark.parametrize("hand_over", ["built", "no_room"])
    def test_a_reap_capture_defect_is_still_an_interrupted_capture(self, hand_over, monkeypatch):
        """Only a failed hand-over keeps the observation: a defect of the capture body itself is still the
        unavailable ``_CAPTURE_INTERRUPTED``, its cause handed over as ``receipt_capture_defect`` when there is room.
        No getter raised here, so no interruption is returned (``no_room`` with no kept capture is a structural
        control: CPython builds an empty tuple without allocating)."""

        class CaptureDefect(RuntimeError):
            pass

        defect = CaptureDefect("capture defect")

        class Receipt:
            clean = False
            surviving_pids = [4242]
            leftover_socket = True
            errors = ["reap error"]

            def to_dict(self):
                return {"clean": False}

        def defective(*args: Any) -> Any:
            raise defect

        monkeypatch.setattr(supervisor_module, "_discrepancy", defective)
        if hand_over == "no_room":
            reads_init = supervisor_module._Reads.__init__

            def no_room(reads: Any, receipt: Any) -> None:
                reads_init(reads, receipt)
                reads.captures = _out_of_memory(list, "__iter__", times=None)()

            monkeypatch.setattr(supervisor_module._Reads, "__init__", no_room)
        observation, interruption, captured = _observe_reap(Receipt())
        assert observation is supervisor_module._CAPTURE_INTERRUPTED
        assert interruption is None
        assert captured == (((supervisor_module._SITE_RECEIPT_CAPTURE, defect),) if hand_over == "built" else ())

    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_a_failed_reap_hand_over_still_delivers_the_selected_interruption(self, operation, monkeypatch):
        """ADJ-F3-HANDOVER at the receiving boundary: the stop receipt's capture completed but its hand-over
        found no room; reset and shutdown still raise the selected getter interruption after publishing the
        retirement that capture observed, never the interrupted-capture placeholder."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        reads_made: List[str] = []
        receipts: List[Any] = []

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                reads_made.append(name)
                if name == "clean":
                    raise stop
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                reads_made.append("to_dict")
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                receipts.append(Getter(super().stop(**kw)))
                return receipts[-1]

        reads_init = supervisor_module._Reads.__init__

        def no_room(reads: Any, receipt: Any) -> None:
            reads_init(reads, receipt)
            if receipts and receipt is receipts[0]:
                reads.captures = _out_of_memory(list, "__iter__", times=None)()

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._Reads, "__init__", no_room)
        with pytest.raises(type(stop)) as caught:
            if operation == "reset":
                sup.reset("slot-1")
            else:
                sup.shutdown()
        assert caught.value is stop
        assert reads_made == ["clean", "surviving_pids", "leftover_socket", "errors", "to_dict"]
        [retired] = [event for outcome in sup.outcome_load("slot-1")["retained"]
                     for event in sup.admission_outcome("slot-1", outcome)["events"] if event["event"] == "retired"]
        fields = retired["retirement"]["receipt_fields"]
        assert fields["clean"]["status"] == "unavailable"
        assert [fields[name]["status"] for name in ("surviving_pids", "leftover_socket", "errors")] == ["available"] * 3
        assert retired["retirement"]["receipt"] == json.loads(json.dumps(receipts[0]._real.to_dict()))
        assert retired["retirement"]["interruption"] is not None
        assert retired["delivery"] == ("raised" if operation == "reset" else "raised_after_publication")
        gc.collect()
        assert secondaries and [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize("hand_over", ["built", "no_room"])
    @pytest.mark.parametrize("selected", [True, False], ids=["selected", "no_selection"])
    def test_a_capture_body_allocation_failure_keeps_the_selected_interruption(self, selected, hand_over, monkeypatch):
        """Capture-body delivery: the owned fields JSON of a reap observation cannot be built (an allocation failure
        after a getter failed). The observation is the unavailable ``_CAPTURE_INTERRUPTED`` and the interruption the
        reader selected is still returned - the reader's own kept tuple - whether or not the defect can be handed
        over; a getter failure that selected nothing (an ordinary exception) returns no interruption."""
        import gc
        import weakref
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        reads_made: List[str] = []

        class Secondary(Exception):
            pass

        class GetterFault(LookupError):  # an ordinary failure: the field's evidence, never selected
            def __str__(self):
                blob = bytearray(1 << 20)  # noqa: F841 - owned by the secondary's traceback frame
                failure = Secondary("fresh secondary")
                secondaries.append(weakref.ref(failure))
                ids.append(id(failure))
                raise failure

        class NoRoomForFields(MemoryError):  # builtin exception instances take no weak reference
            pass

        class Receipt:
            surviving_pids = [4242]
            leftover_socket = True
            errors = ["reap error"]

            @property
            def clean(self):
                reads_made.append("clean")
                raise stop if selected else GetterFault("ordinary receipt getter failure")

            def to_dict(self):
                reads_made.append("to_dict")
                return {"clean": False, "surviving_pids": [4242], "leftover_socket": True, "errors": ["reap error"]}

        target = Receipt()
        readers: List[Any] = []
        kept: List[Any] = []
        reads_init = supervisor_module._Reads.__init__
        owned_json = supervisor_module._owned_json

        def bind(reads: Any, receipt: Any) -> None:
            reads_init(reads, receipt)
            if receipt is target:
                readers.append(weakref.ref(reads))
                if hand_over == "no_room":  # one capture is kept, so building the hand-over tuple allocates
                    reads.captures = _out_of_memory(list, "__iter__", times=None)()

        def fields_json(value: Any) -> str:  # that reader's own fields, once: no observation exists yet
            reads = readers[0]() if readers else None
            if reads is not None and value is reads.fields and not kept:
                kept.append(reads.interruption)
                failure = NoRoomForFields("injected allocation failure")
                secondaries.append(weakref.ref(failure))
                del reads
                raise failure
            return owned_json(value)

        monkeypatch.setattr(supervisor_module._Reads, "__init__", bind)
        monkeypatch.setattr(supervisor_module, "_owned_json", fields_json)
        observation, interruption, captured = _observe_reap(target)
        monkeypatch.undo()
        assert len(kept) == 1 and reads_made == ["clean", "to_dict"]        # failed once; read once, never again
        assert observation is supervisor_module._CAPTURE_INTERRUPTED         # incomplete, never a completed one
        if selected:
            assert interruption is kept[0] and interruption[0] is stop      # the reader's own tuple, not rebuilt
        else:
            assert interruption is None and kept == [None]
        sites = [site for site, _ in captured]
        assert sites == (["exception_message", "receipt_capture_defect"] if hand_over == "built" else [])
        journal = supervisor_module._DiagnosticJournal()
        journal.owner("reset", slot_id="slot-1").absorb_all(captured)
        handed = [id(found) for _, found in captured]
        held = stop.__traceback__, stop.__context__, stop.__cause__
        del observation, interruption, captured
        kept.clear()
        gc.collect()
        assert len(secondaries) == 2 and [ref() for ref in secondaries] == [None, None]  # while `stop` lives
        assert (stop.__traceback__, stop.__context__, stop.__cause__) == held
        recorded = {record["first_id"] for entry in journal.snapshot()["entries"] for record in entry["records"]}
        assert recorded == set(handed)

    @pytest.mark.parametrize("hand_over", ["built", "no_room"])
    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_a_capture_body_failure_still_delivers_the_selected_interruption(self, operation, hand_over, monkeypatch):
        """Capture-body delivery at the receiving boundary: after the stop receipt's getter selected its interruption,
        its observation could not be built (an allocation failure). Reset and shutdown publish the unavailable
        retirement and its uncertain cleanup obligation, then raise that same interruption linked to that outcome;
        the receipt is read once, its message rendered once and the runtime stopped once."""
        import gc
        import weakref
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        stop.add_note("selected note")
        reads_made: List[str] = []
        receipts: List[Any] = []
        stopped: List[Any] = []
        readers: List[Any] = []
        failed: List[bool] = []

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                reads_made.append(name)
                if name == "clean":
                    raise stop
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                reads_made.append("to_dict")
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                stopped.append(self)
                receipts.append(Getter(super().stop(**kw)))
                return receipts[-1]

        reads_init = supervisor_module._Reads.__init__
        owned_json = supervisor_module._owned_json

        def bind(reads: Any, receipt: Any) -> None:
            reads_init(reads, receipt)
            if receipts and receipt is receipts[0] and not readers:
                readers.append(weakref.ref(reads))
                if hand_over == "no_room":  # one capture is kept, so building the hand-over tuple allocates
                    reads.captures = _out_of_memory(list, "__iter__", times=None)()

        def fields_json(value: Any) -> str:
            reads = readers[0]() if readers else None
            if reads is not None and value is reads.fields and not failed:
                failed.append(True)
                del reads
                raise MemoryError("injected allocation failure")
            return owned_json(value)

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._Reads, "__init__", bind)
        monkeypatch.setattr(supervisor_module, "_owned_json", fields_json)
        with pytest.raises(type(stop)) as caught:
            if operation == "reset":
                sup.reset("slot-1")
            else:
                sup.shutdown()
        monkeypatch.undo()
        assert caught.value is stop and failed == [True]
        assert reads_made == ["clean", "surviving_pids", "leftover_socket", "errors", "to_dict"]
        assert len(stopped) == 1 and len(ids) == 1
        [(outcome, retired)] = [(outcome, event) for outcome in sup.outcome_load("slot-1")["retained"]
                                for event in sup.admission_outcome("slot-1", outcome)["events"]
                                if event["event"] == "retired"]
        retirement = retired["retirement"]
        assert retirement["kind"] == "unreadable" and retirement["cleanup"] == "uncertain"  # never a clean stop
        assert retirement["unreadable"] == supervisor_module._CAPTURE_INTERRUPTED.unreadable
        assert all(field["status"] == "unavailable" for field in retirement["receipt_fields"].values())
        assert retirement["interruption"] is not None
        assert any(error.startswith("interrupted while reading the stop receipt: ") for error in retirement["errors"])
        assert retired["delivery"] == ("raised" if operation == "reset" else "raised_after_publication")
        assert sup.outcome_load("slot-1")["obligations"][outcome] == {
            "state": "uncertain", "runtime_key": retirement["runtime_key"]}
        assert stop.lifecycle_outcome == outcome                         # raised after that outcome was published
        assert stop.__notes__ == [
            "selected note", f"retained outcome: lifecycle_outcome={outcome}, admission_slot_id=slot-1"]
        gc.collect()
        assert secondaries and [ref() for ref in secondaries] == [None] * len(secondaries)

    @staticmethod
    def _no_room_for_result(lost: List[Any], observer: str = "_observe_reap") -> Any:
        """The receipt observer (``observer``) as it runs, except that its first result cannot be carried back to its
        caller (one allocation failure building the returned tuple, after the observer's own ``finally``). The
        wrapper calls the observer, so a selected interruption keeps its frame through ``f_back``: it binds no local
        to the failure."""
        import weakref
        observe = getattr(supervisor_module, observer)

        class NoRoomForResult(MemoryError):  # builtin exception instances take no weak reference
            pass

        def watched(failure: BaseException) -> BaseException:
            lost.append(weakref.ref(failure))
            return failure

        def no_room_for_result(*args: Any, **kwargs: Any) -> Any:
            if lost:  # one finite fault: a later capture's result is carried back
                return observe(*args, **kwargs)
            observe(*args, **kwargs)
            raise watched(NoRoomForResult("injected allocation failure"))

        return no_room_for_result

    @pytest.mark.parametrize("selected", [True, False], ids=["selected", "no_selection"])
    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_a_reap_result_that_cannot_be_carried_back_keeps_the_selected_interruption(
        self, operation, selected, monkeypatch,
    ):
        """R-CARRIER-1: the stop receipt's capture ran, but its result cannot be carried back to
        ``_StopRecord.capture``. The interruption the getter selected is kept by the caller's own reader, so reset
        and shutdown publish the unavailable retirement and its uncertain cleanup obligation and then raise that
        same interruption; the capture's failure is never told as ``stop raised``, forces no revocation and is not
        kept alive. With nothing selected, nothing is raised and the stop is still not an error."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []

        class GetterFault(LookupError):  # an ordinary getter failure: the field's evidence, never selected
            pass

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                reads_made.append(name)
                if name == "clean":
                    raise stop if selected else GetterFault("ordinary receipt getter failure")
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                reads_made.append("to_dict")
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return Getter(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module, "_observe_reap", self._no_room_for_result(lost))
        if selected:
            with pytest.raises(type(stop)) as caught:
                sup.reset("slot-1") if operation == "reset" else sup.shutdown()
            assert caught.value is stop
        else:
            result = sup.reset("slot-1") if operation == "reset" else sup.shutdown()
            if operation == "reset":
                assert result.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
            else:
                assert len(result) == 1
        monkeypatch.undo()
        assert reads_made == ["clean", "surviving_pids", "leftover_socket", "errors", "to_dict"]  # read once, no more
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]  # stop returned
        [(outcome, retired)] = [(outcome, event) for outcome in sup.outcome_load("slot-1")["retained"]
                                for event in sup.admission_outcome("slot-1", outcome)["events"]
                                if event["event"] == "retired"]
        retirement = retired["retirement"]
        assert retirement["kind"] == "unreadable" and retirement["cleanup"] == "uncertain"  # never a clean stop
        assert retirement["unreadable"] == supervisor_module._CAPTURE_INTERRUPTED.unreadable
        assert retirement["stop_attempted"] is True and retirement["revoke_attempted"] is False
        assert sup.outcome_load("slot-1")["obligations"][outcome] == {
            "state": "uncertain", "runtime_key": retirement["runtime_key"]}
        if selected:
            assert retirement["errors"] == [
                f"interrupted while reading the stop receipt: {retirement['interruption']['type']}"]
            assert retired["delivery"] == ("raised" if operation == "reset" else "raised_after_publication")
            assert stop.lifecycle_outcome == outcome                     # raised after that outcome was published
        else:
            assert retirement["errors"] == [] and retirement["interruption"] is None
            assert retired["delivery"] == "none"
        gc.collect()
        assert len(lost) == 1 and lost[0]() is None                      # the capture's failure is not kept
        assert [ref() for ref in secondaries] == [None] * len(secondaries)  # collectible while `stop` lives

    def test_a_revoke_result_that_cannot_be_carried_back_keeps_the_selected_interruption(self, monkeypatch):
        """R-CARRIER-1 through the revocation's capture: ``stop`` raised, the forced revocation returned and its
        receipt's getter selected an interruption, but the observer's result cannot be carried back. Reset still
        publishes the retirement - the stop's error as the supervisor's own note, the revocation receipt
        unavailable - and then raises that same interruption, never the capture's own failure."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected revoke receipt getter interruption")
        runtimes: List[Any] = []
        lost: List[Any] = []

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                if name == "clean":
                    raise stop
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def __init__(self, spec: WorkerSpec) -> None:
                super().__init__(spec, raise_stop=True)
                runtimes.append(self)

            def revoke(self, **kw):
                return Getter(super().revoke(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module, "_observe_reap", self._no_room_for_result(lost))
        with pytest.raises(type(stop)) as caught:
            sup.reset("slot-1")
        monkeypatch.undo()
        assert caught.value is stop
        assert [runtime.revoke_count for runtime in runtimes] == [1]
        [(outcome, retired)] = [(outcome, event) for outcome in sup.outcome_load("slot-1")["retained"]
                                for event in sup.admission_outcome("slot-1", outcome)["events"]
                                if event["event"] == "retired"]
        retirement = retired["retirement"]
        assert retirement["kind"] == "interrupted" and retirement["cleanup"] == "uncertain"
        assert retirement["revoke_attempted"] is True and retirement["receipt_phase"] == "revoke"
        assert retirement["unreadable"] == supervisor_module._CAPTURE_INTERRUPTED.unreadable
        assert retirement["errors"] == [
            "stop raised RuntimeError: stop seam",
            f"interrupted while reading the revoke receipt: {retirement['interruption']['type']}"]
        assert retired["delivery"] == "raised" and stop.lifecycle_outcome == outcome
        gc.collect()
        assert len(lost) == 1 and lost[0]() is None
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_a_stop_that_returned_is_never_a_stop_error_when_its_capture_fails(self, operation, monkeypatch):
        """Capture-versus-stop attribution: ``stop`` returned and its receipt's getter selected an interruption,
        then the capture's own note found no room (an allocation failure appending to the record's errors). The
        interruption and the observation were already the record's, so reset and shutdown publish that unreadable
        retirement under its uncertain obligation and raise that interruption; the failure is not told as ``stop
        raised`` and forces no revocation."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        runtimes: List[Any] = []

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                if name == "clean":
                    raise stop
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return Getter(super().stop(**kw))

        record_init = supervisor_module._StopRecord.__init__

        def no_room_for_a_note(record: Any, key: str) -> None:
            record_init(record, key)
            record.errors = _out_of_memory(list, "append", times=1)()

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", no_room_for_a_note)
        with pytest.raises(type(stop)) as caught:
            sup.reset("slot-1") if operation == "reset" else sup.shutdown()
        monkeypatch.undo()
        assert caught.value is stop
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        [(outcome, retired)] = [(outcome, event) for outcome in sup.outcome_load("slot-1")["retained"]
                                for event in sup.admission_outcome("slot-1", outcome)["events"]
                                if event["event"] == "retired"]
        retirement = retired["retirement"]
        assert retirement["kind"] == "unreadable" and retirement["cleanup"] == "uncertain"
        assert retirement["errors"] == [] and retirement["revoke_attempted"] is False  # the note alone was lost
        fields = retirement["receipt_fields"]                           # the observation was stored before it
        assert fields["clean"]["status"] == "unavailable"
        assert [fields[name]["status"] for name in ("surviving_pids", "leftover_socket", "errors")] == ["available"] * 3
        assert retired["delivery"] == ("raised" if operation == "reset" else "raised_after_publication")
        assert sup.outcome_load("slot-1")["obligations"][outcome] == {
            "state": "uncertain", "runtime_key": retirement["runtime_key"]}
        assert stop.lifecycle_outcome == outcome
        gc.collect()
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @staticmethod
    def _retired(sup: Supervisor) -> Any:
        """The one ``retired`` lifecycle event retained for slot-1, with its outcome ID."""
        [(outcome, retired)] = [(outcome, event) for outcome in sup.outcome_load("slot-1")["retained"]
                                for event in sup.admission_outcome("slot-1", outcome)["events"]
                                if event["event"] == "retired"]
        return outcome, retired

    @pytest.mark.parametrize("selected", [True, False], ids=["selected", "no_selection"])
    def test_a_start_result_that_cannot_be_carried_back_keeps_the_selected_interruption(self, selected, monkeypatch):
        """Start transfer: the start receipt's ``ready`` getter selected an interruption and the start observer ran,
        but its result cannot be carried back to ``_start_slot`` (one allocation failure building the returned
        tuple). The interruption is kept by ``_start_slot``'s own reader, so the claim judges the start unreadable
        (readiness not established), retires the runtime once - clean - and then raises that same interruption under
        the original admission; the carrier's failure is never the cause, never raised and not kept. With nothing
        selected the claim is refused and nothing is raised."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected start receipt getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []

        class GetterFault(LookupError):  # an ordinary getter failure: the field's evidence, never selected
            pass

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                reads_made.append(name)
                if name == "ready":
                    raise stop if selected else GetterFault("ordinary start receipt getter failure")
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                reads_made.append("to_dict")
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def start(self, **kw):
                runtimes.append(self)
                return Getter(super().start(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        admission = "5d" * 16
        monkeypatch.setattr(supervisor_module, "_observe_start", self._no_room_for_result(lost, "_observe_start"))
        if selected:
            with pytest.raises(type(stop)) as caught:
                sup.claim("slot-1", ttl=30.0, admission_id=admission)
            assert caught.value is stop
        else:
            refused = sup.claim("slot-1", ttl=30.0, admission_id=admission)
            assert isinstance(refused, WorkerRefusal) and refused.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        monkeypatch.undo()
        assert reads_made == ["ready", "isolation_proven", "detail", "to_dict"]           # read once, never again
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        events = sup.admission_outcome("slot-1", admission)["events"]
        [started] = [event for event in events if event["event"] == "start_not_ready"]
        [judged] = [event for event in events if event["event"] == "judgment"]
        assert (judged["reason"], judged["cleanup"], judged["error"]) == ("start_unreadable", "complete", None)
        assert started["retirement"]["kind"] == "clean" and started["control"]["readiness"] == "not_established"
        assert started["receipt"] == {"unavailable": "capture failed"}                    # the result was lost
        assert sup.outcome_load("slot-1")["obligations"] == {}                          # the clean stop stays clean
        if selected:
            assert judged["delivery"] == "raised" and "GetterStop" in started["interruption"]["type"]
            assert stop.admission_id == admission                       # raised after that admission was judged
            assert stop.__notes__ == [
                "selected note", f"retained outcome: admission_id={admission}, admission_slot_id=slot-1"]
            assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        else:
            assert judged["delivery"] == "returned" and started["interruption"] is None
        gc.collect()
        assert len(lost) == 1 and lost[0]() is None                      # the carrier's failure is not kept
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize("selected", [True, False], ids=["selected", "no_selection"])
    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_a_retirement_that_cannot_be_built_still_delivers_the_selected_interruption(
        self, operation, selected, monkeypatch,
    ):
        """Installed-retirement fallback: ``stop`` returned, its receipt's getter selected an interruption and the
        record owns it; then building the retirement failed (an allocation failure copying the record's notes). The
        fallback republishes the record's result - never a second stop - and, because this operation's own attempt
        recorded the interruption and nothing has raised it yet, still raises that same interruption after the
        publication, never the failure. A later shutdown stops nothing and raises nothing again. With nothing
        selected the failure still propagates after the publication."""
        import gc
        import weakref
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []

        class NoRoomForNotes(MemoryError):  # builtin exception instances take no weak reference
            pass

        def watched(failure: BaseException) -> BaseException:
            lost.append(weakref.ref(failure))
            return failure

        class Notes(list):
            def __iter__(self):  # copying the record's notes builds a new list: one finite allocation failure
                if not lost:
                    raise watched(NoRoomForNotes("injected allocation failure"))
                return list.__iter__(self)

        class GetterFault(LookupError):
            pass

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                reads_made.append(name)
                if name == "clean":
                    raise stop if selected else GetterFault("ordinary receipt getter failure")
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                reads_made.append("to_dict")
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return Getter(super().stop(**kw))

        record_init = supervisor_module._StopRecord.__init__

        def notes_without_room(record: Any, key: str) -> None:
            record_init(record, key)
            record.errors = Notes()

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", notes_without_room)
        with pytest.raises(type(stop) if selected else NoRoomForNotes) as caught:
            sup.reset("slot-1") if operation == "reset" else sup.shutdown()
        monkeypatch.undo()
        assert caught.value is (stop if selected else lost[0]())
        del caught
        assert reads_made == ["clean", "surviving_pids", "leftover_socket", "errors", "to_dict"]
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        outcome, retired = self._retired(sup)
        retirement = retired["retirement"]
        assert (retirement["kind"], retirement["cleanup"]) == ("unreadable", "uncertain")
        assert retirement["recorded_by_earlier_attempt"] is True                     # republished from the record
        assert sup.outcome_load("slot-1")["obligations"][outcome] == {
            "state": "uncertain", "runtime_key": retirement["runtime_key"]}
        if selected:
            assert retirement["errors"] == [
                f"interrupted while reading the stop receipt: {retirement['interruption']['type']}"]
            assert retired["delivery"] == ("raised" if operation == "reset" else "raised_after_publication")
            assert stop.lifecycle_outcome == outcome                     # raised after that outcome was published
            assert stop.__notes__ == [
                "selected note", f"retained outcome: lifecycle_outcome={outcome}, admission_slot_id=slot-1"]
            assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        else:
            assert retirement["errors"] == [] and retirement["interruption"] is None
            assert retired["delivery"] == "none"
        delivered = list(stop.__notes__), getattr(stop, "lifecycle_outcome", None)
        assert isinstance(sup.shutdown(), list)                         # later: no second stop, delivery or read
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        assert len(reads_made) == 5 and (list(stop.__notes__), getattr(stop, "lifecycle_outcome", None)) == delivered
        gc.collect()
        assert len(lost) == 1 and lost[0]() is None
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_a_revoke_capture_note_failure_still_delivers_the_selected_interruption(self, operation, monkeypatch):
        """Revoke-capture note: ``stop`` raised an ordinary error, the forced revocation returned and its receipt's
        getter selected an interruption, which the record owns with the revocation's observation; then the capture's
        own note could not be built (an allocation failure). That failure is the capture's own - contained, never a
        stop or revoke error - so reset and shutdown publish the interrupted retirement with the stop's error as its
        recorded cause and raise that same interruption; the runtime is revoked once and never stopped again."""
        import gc
        import weakref
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected revoke receipt getter interruption")
        stop.add_note("selected note")
        runtimes: List[Any] = []
        lost: List[Any] = []

        class NoRoomForNote(MemoryError):
            pass

        def watched(failure: BaseException) -> BaseException:
            lost.append(weakref.ref(failure))
            return failure

        class Notes(list):
            def append(self, value):  # the revocation capture's own note: one finite allocation failure
                if value.startswith("interrupted while reading the revoke receipt") and not lost:
                    raise watched(NoRoomForNote("injected allocation failure"))
                return list.append(self, value)

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                if name == "clean":
                    raise stop
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def __init__(self, spec: WorkerSpec) -> None:
                super().__init__(spec, raise_stop=True)
                runtimes.append(self)

            def revoke(self, **kw):
                return Getter(super().revoke(**kw))

        record_init = supervisor_module._StopRecord.__init__

        def notes_without_room(record: Any, key: str) -> None:
            record_init(record, key)
            record.errors = Notes()

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", notes_without_room)
        with pytest.raises(type(stop)) as caught:
            sup.reset("slot-1") if operation == "reset" else sup.shutdown()
        monkeypatch.undo()
        assert caught.value is stop and len(lost) == 1
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(0, 1)]
        outcome, retired = self._retired(sup)
        retirement = retired["retirement"]
        assert (retirement["kind"], retirement["cleanup"]) == ("interrupted", "uncertain")
        assert retirement["revoke_attempted"] is True and retirement["receipt_phase"] == "revoke"
        assert retirement["recorded_by_earlier_attempt"] is False                     # published by its own attempt
        assert retirement["errors"] == ["stop raised RuntimeError: stop seam"]       # the note alone was lost
        assert retirement["receipt_fields"]["clean"]["status"] == "unavailable"     # stored before the note
        assert "GetterStop" in retirement["interruption"]["type"]
        assert retired["delivery"] == ("raised" if operation == "reset" else "raised_after_publication")
        assert sup.outcome_load("slot-1")["obligations"][outcome] == {
            "state": "uncertain", "runtime_key": retirement["runtime_key"]}
        assert stop.lifecycle_outcome == outcome
        assert stop.__notes__ == [
            "selected note", f"retained outcome: lifecycle_outcome={outcome}, admission_slot_id=slot-1"]
        assert type(stop.__context__) is RuntimeError and str(stop.__context__) == "stop seam"  # the stop's error
        gc.collect()
        assert lost[0]() is None
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    def test_an_earlier_attempts_interruption_is_not_raised_again_by_a_failed_publication(self, monkeypatch):
        """The fallback delivers only what this call's own attempt recorded. An earlier attempt claimed the stop and
        recorded its getter's interruption, and its publication never happened; a later reset whose publication then
        fails republishes that record - never stopping again - and raises its own failure, never the earlier
        attempt's interruption: no stale selection is inherited."""
        class Earlier(KeyboardInterrupt):
            pass

        stop = Earlier("an earlier attempt's getter interruption")
        runtimes: List[Any] = []

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                if name == "clean":
                    raise stop
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                return self._real.to_dict()

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return Getter(super().stop(**kw))

        class PublicationFailure(RuntimeError):
            pass

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        runtime = sup._slot("slot-1").runtime
        owner = supervisor_module._DiagnosticJournal().owner("reset", slot_id="slot-1")
        assert sup._retire_exact(runtime, owner).interruption is stop      # recorded, never published or raised
        assert sup._slot("slot-1").runtime is runtime
        publish = supervisor_module.Supervisor._publish_installed
        failed: List[bool] = []

        def failing_once(self: Any, *args: Any, **kwargs: Any) -> Any:
            if not failed:
                failed.append(True)
                raise PublicationFailure("injected publication failure")
            return publish(self, *args, **kwargs)

        monkeypatch.setattr(supervisor_module.Supervisor, "_publish_installed", failing_once)
        with pytest.raises(PublicationFailure):
            sup.reset("slot-1")
        monkeypatch.undo()
        assert failed == [True] and [runtime.stop_count for runtime in runtimes] == [1]
        outcome, retired = self._retired(sup)
        assert retired["retirement"]["recorded_by_earlier_attempt"] is True and retired["delivery"] == "none"
        assert retired["retirement"]["interruption"]["type"].endswith("Earlier")   # its evidence is still published
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert not hasattr(stop, "lifecycle_outcome") and not getattr(stop, "__notes__", None)

    @staticmethod
    def _selected_getter(stop: BaseException, field: str, reads_made: List[str], selected: bool = True) -> type:
        """A receipt whose ``field`` getter raises ``stop`` (or, unselected, an ordinary getter failure)."""

        class GetterFault(LookupError):  # an ordinary getter failure: the field's evidence, never selected
            pass

        class Getter:
            def __init__(self, real: Any) -> None:
                self._real = real

            def __getattr__(self, name: str) -> Any:
                reads_made.append(name)
                if name == field:
                    raise stop if selected else GetterFault(f"ordinary {field} getter failure")
                return getattr(self._real, name)

            def to_dict(self) -> Any:
                reads_made.append("to_dict")
                return self._real.to_dict()

        return Getter

    @staticmethod
    def _notes_without_room(lost: List[Any], times: int) -> Any:
        """``_StopRecord.__init__`` whose notes list cannot be copied (``list(self.errors)``) its first ``times``
        times: each attempt is one finite allocation failure, a fresh ``MemoryError`` subclass watched by
        weak reference."""
        import weakref
        record_init = supervisor_module._StopRecord.__init__

        class NoRoomForNotes(MemoryError):  # builtin exception instances take no weak reference
            pass

        class Notes(list):
            def __iter__(self):
                if len(lost) < times:
                    failure = NoRoomForNotes("injected allocation failure")
                    lost.append(weakref.ref(failure))
                    raise failure
                return list.__iter__(self)

        def notes_without_room(record: Any, key: str) -> None:
            record_init(record, key)
            record.errors = Notes()

        return notes_without_room

    @staticmethod
    def _notes_scheduled(lost: List[Any], schedule: List[Optional[BaseException]]) -> Any:
        """``_StopRecord.__init__`` whose notes list cannot be copied (``list(self.errors)``) for each entry of
        ``schedule``, in order: ``None`` is one finite allocation failure (a fresh ``MemoryError`` subclass watched by
        weak reference in ``lost``); anything else is raised as given (an interruption arriving there)."""
        import weakref
        record_init = supervisor_module._StopRecord.__init__
        pending = list(schedule)

        class NoRoomForNotes(MemoryError):  # builtin exception instances take no weak reference
            pass

        class Notes(list):
            def __iter__(self):
                if pending:
                    given = pending.pop(0)
                    if given is not None:
                        raise given
                    failure = NoRoomForNotes("injected allocation failure")
                    lost.append(weakref.ref(failure))
                    raise failure
                return list.__iter__(self)

        def notes_scheduled(record: Any, key: str) -> None:
            record_init(record, key)
            record.errors = Notes()

        return notes_scheduled

    @staticmethod
    def _notes_without_room_while(lost: List[Any], armed: List[bool], *, cap: int = 1000) -> Any:
        """``_StopRecord.__init__`` whose notes list cannot be copied (``list(self.errors)``) while ``armed[0]``: a
        persistent allocation failure, each attempt a fresh ``MemoryError`` subclass watched by weak reference.
        Capped at ``cap`` attempts, so a predecessor that keeps republishing fails its assertion instead of hanging
        the session (it republished about 465,000 times a second, without a yield, for as long as it lasted)."""
        import weakref
        record_init = supervisor_module._StopRecord.__init__

        class NoRoomForNotes(MemoryError):  # builtin exception instances take no weak reference
            pass

        class Notes(list):
            def __iter__(self):
                if armed[0] and len(lost) < cap:
                    failure = NoRoomForNotes("injected allocation failure")
                    lost.append(weakref.ref(failure))
                    raise failure
                return list.__iter__(self)

        def notes_without_room_while(record: Any, key: str) -> None:
            record_init(record, key)
            record.errors = Notes()

        return notes_without_room_while

    @staticmethod
    def _retired_events(sup: Supervisor) -> List[Any]:
        """Every ``retired`` lifecycle event retained for slot-1."""
        return [event for outcome in sup.outcome_load("slot-1")["retained"]
                for event in sup.admission_outcome("slot-1", outcome)["events"] if event["event"] == "retired"]

    @pytest.mark.parametrize("selected", [True, False], ids=["selected", "no_selection"])
    def test_a_start_recovery_without_room_for_its_observation_keeps_the_selected_interruption(
        self, selected, monkeypatch,
    ):
        """SD3-LB: the start observer's result could not be carried back (one allocation failure building the
        returned tuple), and then the recovery's own failed-capture observation could not be built either (an
        allocation failure constructing it). The interruption the ``ready`` getter selected is the reader's, so it
        is handed back all the same: the claim judges the start unreadable (readiness not established), retires the
        runtime once - clean - and raises that same interruption under the original admission, the published event
        still naming the runtime; neither failure is the cause, raised or kept. With nothing selected the claim is
        refused, as when the recovery could be built."""
        import gc
        import weakref
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected start receipt getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        unbuilt: List[Any] = []
        getter = self._selected_getter(stop, "ready", reads_made, selected)

        class NoRoomForObservation(MemoryError):
            pass

        def no_room_for_observation(runtime_key: Any) -> Any:
            failure = NoRoomForObservation("injected allocation failure")
            unbuilt.append(weakref.ref(failure))
            raise failure

        class Hostile(FakeRuntime):
            def start(self, **kw):
                runtimes.append(self)
                return getter(super().start(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        admission = "5e" * 16
        monkeypatch.setattr(supervisor_module, "_observe_start", self._no_room_for_result(lost, "_observe_start"))
        monkeypatch.setattr(supervisor_module, "_start_capture_failed", no_room_for_observation)
        if selected:
            with pytest.raises(type(stop)) as caught:
                sup.claim("slot-1", ttl=30.0, admission_id=admission)
            assert caught.value is stop
            del caught
        else:
            refused = sup.claim("slot-1", ttl=30.0, admission_id=admission)
            assert isinstance(refused, WorkerRefusal) and refused.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        monkeypatch.undo()
        assert len(lost) == 1 and len(unbuilt) == 1                       # both recoveries found no room, once each
        assert reads_made == ["ready", "isolation_proven", "detail", "to_dict"]           # read once, never again
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        events = sup.admission_outcome("slot-1", admission)["events"]
        [started] = [event for event in events if event["event"] == "start_not_ready"]
        [judged] = [event for event in events if event["event"] == "judgment"]
        assert (judged["reason"], judged["cleanup"], judged["error"]) == ("start_unreadable", "complete", None)
        assert started["retirement"]["kind"] == "clean" and started["control"]["readiness"] == "not_established"
        assert started["receipt"] == {"unavailable": "capture failed"}                    # the result was lost
        assert started["runtime_key"] == started["retirement"]["runtime_key"]           # the runtime is named
        assert sup.outcome_load("slot-1")["obligations"] == {}                          # the clean stop stays clean
        if selected:
            assert judged["delivery"] == "raised" and "GetterStop" in started["interruption"]["type"]
            assert stop.admission_id == admission                       # raised after that admission was judged
            assert stop.__notes__ == [
                "selected note", f"retained outcome: admission_id={admission}, admission_slot_id=slot-1"]
            assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        else:
            assert judged["delivery"] == "returned" and started["interruption"] is None
        gc.collect()
        assert lost[0]() is None and unbuilt[0]() is None                    # neither failure is kept
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize(("selected", "failures"), [(True, 2), (False, 2)], ids=["selected", "no_selection"])
    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_a_retirement_whose_fallback_also_fails_is_delivered_by_the_operations_own_settling(
        self, operation, selected, failures, monkeypatch,
    ):
        """SD3-LC: the record owns the selected interruption; building the retirement failed, and so did the
        fallback rebuilding it (two allocation failures copying the record's notes). The operation still owes that
        interruption's first delivery: its own outer settling (reset's, or shutdown's) republishes the record -
        never a second stop - and raises that same interruption after the publication, under the outcome that keeps
        the runtime; no failure is raised or kept. A later shutdown stops, reads and raises nothing again. With
        nothing selected the second failure propagates: reset's settling publishes the record first; shutdown leaves
        it, as before, to the later shutdown. (When the settling's publication fails as well, the interruption is
        raised unstored: the next test.)"""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        getter = self._selected_getter(stop, "clean", reads_made, selected)

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return getter(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_without_room(lost, failures))
        with pytest.raises(BaseException) as caught:
            sup.reset("slot-1") if operation == "reset" else sup.shutdown()
        monkeypatch.undo()
        assert len(lost) == failures and caught.value is (stop if selected else lost[-1]())
        del caught
        assert reads_made == ["clean", "surviving_pids", "leftover_socket", "errors", "to_dict"]
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        if not selected and operation == "shutdown":
            assert sup._slot("slot-1").runtime is runtimes[0]           # unpublished, as before: the later shutdown's
            assert isinstance(sup.shutdown(), list)
        outcome, retired = self._retired(sup)
        retirement = retired["retirement"]
        assert (retirement["kind"], retirement["cleanup"]) == ("unreadable", "uncertain")
        assert retirement["recorded_by_earlier_attempt"] is True                     # republished from the record
        assert retired["reason"] == ("interrupted_publication" if operation == "reset" else "shutdown")
        assert sup.outcome_load("slot-1")["obligations"][outcome] == {
            "state": "uncertain", "runtime_key": retirement["runtime_key"]}
        if selected:
            assert "GetterStop" in retirement["interruption"]["type"]
            assert retired["delivery"] == ("raised" if operation == "reset" else "raised_after_publication")
            assert stop.lifecycle_outcome == outcome                     # raised after that outcome was published
            assert stop.__notes__ == [
                "selected note", f"retained outcome: lifecycle_outcome={outcome}, admission_slot_id=slot-1"]
            assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        else:
            assert retirement["interruption"] is None and retired["delivery"] == "none"
        delivered = list(getattr(stop, "__notes__", [])), getattr(stop, "lifecycle_outcome", None)
        assert isinstance(sup.shutdown(), list)                         # later: no second stop, delivery or read
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        assert len(reads_made) == 5
        assert (list(getattr(stop, "__notes__", [])), getattr(stop, "lifecycle_outcome", None)) == delivered
        gc.collect()
        assert [ref() for ref in lost] == [None] * failures                    # no failure is kept
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_an_owed_retirement_whose_own_settling_fails_too_is_raised_unstored_and_settled_later(
        self, operation, monkeypatch,
    ):
        """Republication bound: the record owns the selected
        interruption and building the retirement keeps failing - the retirement, its fallback, the operation's own
        settling, that settling's fallback and every attempt after them (an allocation failure copying the record's
        notes each time). Earlier the settling was kept up while the record named the operation - republished
        without a yield under the slot's lock and mark for as long as the failure lasted (capped here at 1,000
        attempts). Now the settling is made once: after those four failures the same interruption is raised all the
        same - noted ``RETIREMENT_NOT_STORED``, under no lifecycle outcome, no failure its context or kept - the name
        is cleared, and the runtime stays installed with its record, never stopped again. Once the failure is gone the
        next shutdown publishes that record (no second stop or read, nothing raised); a later one changes nothing."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        armed = [True]
        getter = self._selected_getter(stop, "clean", reads_made)

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return getter(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_without_room_while(lost, armed))
        with pytest.raises(type(stop)) as caught:
            sup.reset("slot-1") if operation == "reset" else sup.shutdown()
        armed[0] = False                                                  # the failure is gone
        monkeypatch.undo()
        assert caught.value is stop
        del caught
        assert len(lost) == 4, f"{len(lost)} publication attempts"        # retirement, fallback, settling, fallback
        assert reads_made == ["clean", "surviving_pids", "leftover_socket", "errors", "to_dict"]
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        slot = sup._slot("slot-1")
        assert slot.runtime is runtimes[0] and self._retired_events(sup) == []      # unpublished, kept installed
        assert sup._stop_record(runtimes[0]).owed_by is None                         # handed over, never adopted
        assert not hasattr(stop, "lifecycle_outcome")                                # no outcome stored it
        assert stop.__notes__[0] == "selected note" and len(stop.__notes__) == 2
        assert stop.__notes__[1].startswith(supervisor_module.RETIREMENT_NOT_STORED + ": "), stop.__notes__[1]
        assert "NoRoomForNotes" in stop.__notes__[1]
        assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        later = sup.shutdown()                                            # publishes the record: nothing raised
        outcome, retired = self._retired(sup)
        assert [receipt.outcome_id for receipt in later] == [outcome]
        assert (retired["reason"], retired["delivery"]) == ("shutdown", "none")
        assert retired["retirement"]["recorded_by_earlier_attempt"] is True
        assert "GetterStop" in retired["retirement"]["interruption"]["type"]          # evidence, not delivery
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert slot.runtime is None and [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        delivered = list(stop.__notes__)
        assert isinstance(sup.shutdown(), list) and len(self._retired_events(sup)) == 1   # repeated: nothing changes
        assert len(reads_made) == 5 and list(stop.__notes__) == delivered
        gc.collect()
        assert [ref() for ref in lost] == [None] * 4                       # no failure is kept
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_a_fallback_publication_failure_is_delivered_by_the_operations_own_settling(self, operation, monkeypatch):
        """Fallback publication: the record owns the selected interruption; publishing the retirement failed, and so
        did the fallback's publication (each at its first allocation, building the retirement's evidence, before
        anything is stored). As for a fallback that cannot be built, the operation's own settling republishes the
        record - never a second stop - and raises that same interruption after the one publication."""
        import gc
        import weakref
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        stop.add_note("selected note")
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        getter = self._selected_getter(stop, "clean", reads_made)
        evidence = supervisor_module._Retirement.evidence

        class NoRoomForEvidence(MemoryError):
            pass

        def evidence_without_room(retirement: Any) -> Any:
            if len(lost) < 2:
                failure = NoRoomForEvidence("injected allocation failure")
                lost.append(weakref.ref(failure))
                raise failure
            return evidence(retirement)

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return getter(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._Retirement, "evidence", evidence_without_room)
        with pytest.raises(type(stop)) as caught:
            sup.reset("slot-1") if operation == "reset" else sup.shutdown()
        monkeypatch.undo()
        assert caught.value is stop and len(lost) == 2
        del caught
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        outcome, retired = self._retired(sup)                                        # one publication
        assert retired["retirement"]["recorded_by_earlier_attempt"] is True
        assert retired["delivery"] == ("raised" if operation == "reset" else "raised_after_publication")
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert stop.__notes__ == [
            "selected note", f"retained outcome: lifecycle_outcome={outcome}, admission_slot_id=slot-1"]
        assert isinstance(sup.shutdown(), list) and len(reads_made) == 5
        gc.collect()
        assert [ref() for ref in lost] == [None, None]
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    def test_a_later_operation_never_adopts_an_interruption_an_earlier_operation_never_delivered(self, monkeypatch):
        """Ownership is the operation's, not the record's: a shutdown whose retirement could not be built (one
        allocation failure copying the record's notes) and whose fallback was then interrupted propagates that
        interruption - it takes precedence - and never raised the one its own attempt recorded; the record is still
        unpublished. A later shutdown is another operation: it republishes that record - never a second stop - and
        does not raise the earlier operation's interruption, delivered or not."""
        stop = KeyboardInterrupt("an earlier operation's getter interruption")

        class Arrived(KeyboardInterrupt):
            pass

        arrived = Arrived("an interruption arriving during the fallback")
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        getter = self._selected_getter(stop, "clean", reads_made)

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return getter(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_scheduled(lost, [None, arrived]))
        with pytest.raises(Arrived) as caught:
            sup.shutdown()
        monkeypatch.undo()
        assert caught.value is arrived and len(lost) == 1
        del caught
        assert sup._slot("slot-1").runtime is runtimes[0]                   # its retirement is still unpublished
        later = sup.shutdown()                                        # raises nothing: the interruption is not adopted
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        outcome, retired = self._retired(sup)
        assert [receipt.outcome_id for receipt in later] == [outcome]
        assert (retired["reason"], retired["delivery"]) == ("shutdown", "none")
        assert retired["retirement"]["recorded_by_earlier_attempt"] is True
        assert retired["retirement"]["interruption"]["type"].endswith("KeyboardInterrupt")  # evidence, not delivery
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert not hasattr(stop, "lifecycle_outcome") and not getattr(stop, "__notes__", None)
        assert len(reads_made) == 5

    @pytest.mark.parametrize("settling_failures", [1, 2])
    def test_an_evidence_only_settling_failure_never_replaces_the_propagating_interruption(
        self, settling_failures, monkeypatch,
    ):
        """``deliver=False``: the record owns the selected interruption; building the retirement failed and an
        interruption arrived while the fallback rebuilt it. That interruption propagates and takes precedence, so
        reset's own settling publishes the record as evidence only. When that settling fails as well - once (its
        fallback stores the publication) or twice (the settling is made once, so the record stays with the installed
        runtime for the next shutdown to publish, the failure recorded under the reset; an earlier build kept the settling
        up while the record named the reset) - the failure is neither raised nor kept: the propagating interruption
        keeps its precedence, the record is published as evidence only, and the selected interruption is never
        raised."""
        import gc
        stop = KeyboardInterrupt("the selected getter interruption")

        class Arrived(KeyboardInterrupt):
            pass

        arrived = Arrived("an interruption arriving during the fallback")
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        getter = self._selected_getter(stop, "clean", reads_made)

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return getter(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        schedule: List[Optional[BaseException]] = [None, arrived] + [None] * settling_failures
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_scheduled(lost, schedule))
        with pytest.raises(Arrived) as caught:
            sup.reset("slot-1")
        monkeypatch.undo()
        assert caught.value is arrived and len(lost) == 1 + settling_failures
        del caught
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        if settling_failures == 1:
            outcome, retired = self._retired(sup)                                    # the settling's one publication
            assert (retired["reason"], retired["delivery"]) == ("interrupted_publication", "none")
            assert isinstance(sup.shutdown(), list)                               # later: nothing stopped or raised
        else:
            assert self._retired_events(sup) == [] and sup._slot("slot-1").runtime is runtimes[0]
            sites = [record["site"] for entry in _journal_entries(sup, "reset") for record in entry["records"]]
            assert "unstored_publication" in sites                         # recorded under the reset, never raised
            assert isinstance(sup.shutdown(), list)                         # the next shutdown publishes it
            outcome, retired = self._retired(sup)
            assert (retired["reason"], retired["delivery"]) == ("shutdown", "none")
        assert retired["retirement"]["recorded_by_earlier_attempt"] is True
        assert retired["retirement"]["interruption"]["type"].endswith("KeyboardInterrupt")  # evidence, not delivery
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert not hasattr(stop, "lifecycle_outcome") and not getattr(stop, "__notes__", None)
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        assert len(reads_made) == 5 and len(self._retired_events(sup)) == 1
        gc.collect()
        assert [ref() for ref in lost[1:]] == [None] * settling_failures      # the settling's failures are not kept
        del arrived, schedule           # the first failure is only the arriving interruption's own implicit context
        gc.collect()
        assert lost[0]() is None

    @pytest.mark.parametrize("route", ["quota", "liveness", "confinement"])
    def test_a_reaping_dispatch_delivers_its_interruption_despite_a_failed_fallback(self, route, tmp_path, monkeypatch):
        """Quota and operation reaps have no outer settling of their own. A bounded dispatch reaps its runtime (the
        wall limit exhausted before dispatch, a dead envelope, or a confinement refused); the stop receipt's getter
        selected an interruption, then building the retirement failed and so did the fallback rebuilding it (two
        allocation failures copying the record's notes). The dispatch still owes that interruption: its own settling
        republishes the record once - never a second stop - and the same interruption is raised after that stored
        publication under the outcome that keeps the runtime; neither failure is kept."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        getter = self._selected_getter(stop, "clean", reads_made)

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return getter(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup, wall_limit=0) if route == "quota" else _claimed(sup)
        installed = sup._slot("slot-1").runtime
        if route == "liveness":
            installed.liveness = "the envelope's Xvfb exited"
        elif route == "confinement":
            installed.refuse_payloads = "the slot moved after its proof"
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_without_room(lost, 2))
        with pytest.raises(type(stop)) as caught:
            sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                    log_path=tmp_path / "evidence" / "payload.log")
        monkeypatch.undo()
        assert caught.value is stop and len(lost) == 2
        del caught
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        outcome, retired = self._retired(sup)                                        # one publication
        assert retired["by"] == {"quota": "quota:wall_time", "liveness": "liveness", "confinement": "confinement"}[route]
        assert (retired["delivery"], retired["retirement"]["recorded_by_earlier_attempt"]) == ("raised", True)
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert stop.lifecycle_outcome == outcome                     # raised after that outcome was published
        correlation = f"retained outcome: lifecycle_outcome={outcome}, admission_slot_id=slot-1"
        assert stop.__notes__[:2] == ["selected note", correlation]    # then the dispatch's own description, as before
        assert [note for note in stop.__notes__ if note.startswith("retained outcome")] == [correlation]
        assert (stop.__cause__, stop.__suppress_context__) == (cause, True)
        assert stop.__context__ is context
        assert isinstance(sup.shutdown(), list) and len(reads_made) == 5      # later: nothing stopped or raised
        gc.collect()
        assert [ref() for ref in lost] == [None, None]
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize("route", ["quota", "liveness", "confinement"])
    def test_a_reaping_dispatch_whose_settling_fails_too_raises_its_interruption_unstored(
        self, route, tmp_path, monkeypatch,
    ):
        """Republication bound for the reaps (the same ``_retire_owed``): the retirement, its fallback, the
        dispatch's own settling and that settling's fallback all fail, as every attempt after them would. Earlier
        the dispatch's settling was kept up under the slot's lock and mark while the failure lasted (capped here at
        1,000 attempts). Now the same interruption is raised after those four attempts, unstored - noted
        ``RETIREMENT_NOT_STORED``, under no lifecycle outcome - the runtime left installed with its record, and the
        next shutdown publishes it without a second stop or read."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected receipt getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        armed = [True]
        getter = self._selected_getter(stop, "clean", reads_made)

        class Hostile(FakeRuntime):
            def stop(self, **kw):
                runtimes.append(self)
                return getter(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup, wall_limit=0) if route == "quota" else _claimed(sup)
        installed = sup._slot("slot-1").runtime
        if route == "liveness":
            installed.liveness = "the envelope's Xvfb exited"
        elif route == "confinement":
            installed.refuse_payloads = "the slot moved after its proof"
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_without_room_while(lost, armed))
        with pytest.raises(type(stop)) as caught:
            sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                    log_path=tmp_path / "evidence" / "payload.log")
        armed[0] = False
        monkeypatch.undo()
        assert caught.value is stop
        del caught
        assert len(lost) == 4, f"{len(lost)} publication attempts"
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        assert sup._slot("slot-1").runtime is installed and self._retired_events(sup) == []
        assert not hasattr(stop, "lifecycle_outcome")
        assert stop.__notes__[0] == "selected note"
        assert stop.__notes__[1].startswith(supervisor_module.RETIREMENT_NOT_STORED + ": "), stop.__notes__[1]
        assert not [note for note in stop.__notes__ if note.startswith("retained outcome")]
        assert (stop.__cause__, stop.__suppress_context__, stop.__context__) == (cause, True, context)
        assert isinstance(sup.shutdown(), list) and len(reads_made) == 5      # the next shutdown publishes it
        outcome, retired = self._retired(sup)
        assert (retired["by"], retired["delivery"]) == ("shutdown", "none")
        assert retired["retirement"]["recorded_by_earlier_attempt"] is True
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        gc.collect()
        assert [ref() for ref in lost] == [None] * 4
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize("failures", [1])
    @pytest.mark.parametrize("consumer", ["shutdown", "drain"])
    def test_a_pending_obligations_first_stop_delivers_its_interruption_despite_a_failed_resolution(
        self, consumer, failures, monkeypatch,
    ):
        """Pending-owner resolution: a payload still counted on the exact runtime when a reusing claim's issue-time
        deadline was refused left a pending obligation and no stop record. Its first stop - by shutdown, or by the
        payload's own count-out (drain) - selected an interruption, and then building the resolution failed (one
        allocation failure copying the record's notes). The resolution is republished under the obligation's owner -
        never a second stop - and that same interruption is raised after it, never a failure. (The republication
        failing as well: the next test.)"""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected stop receipt getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        held, release = threading.Event(), threading.Event()
        armed: List[bool] = []
        getter = self._selected_getter(stop, "clean", reads_made)

        class Held(FakeRuntime):
            def __init__(self, spec: WorkerSpec) -> None:
                super().__init__(spec)
                runtimes.append(self)

            def run(self, argv, *, timeout, extra_env=None):
                ran = super().run(argv, timeout=timeout, extra_env=extra_env)
                held.set()                             # its command returned; it is not counted out yet
                assert release.wait(5.0), "the payload was never released"
                return ran

            def stop(self, **kw):
                receipt = super().stop(**kw)
                return getter(receipt) if armed else receipt

        clock = FakeClock()
        sup = Supervisor([_spec()], pool=_pool(), clock=clock, runtime_factory=Held, evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup, ttl=30.0)
        box: Dict[str, Any] = {}

        def payload() -> None:
            try:
                box["returned"] = sup.run_payload(lease, ["true"], timeout=5.0)
            except BaseException as raised:  # noqa: BLE001 - the payload caller's delivery is observed
                box["raised"] = raised

        runner = threading.Thread(target=payload, daemon=True)
        runner.start()
        try:
            assert held.wait(5.0) and sup.release(lease)
            admission = "a2" * 16
            clock.now = float("nan")                   # this claim's issue-time sample is refused
            with pytest.raises(supervisor_module.AdmissionDeadlineRefused):
                sup.claim("slot-1", ttl=30.0, admission_id=admission)
            clock.now = 0.0
            obligation = sup.outcome_load("slot-1")["obligations"][admission]
            assert obligation["state"] == "pending" and sup._stop_record(runtimes[0]) is None
            armed.append(True)
            monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_without_room(lost, failures))
            if consumer == "shutdown":
                with pytest.raises(type(stop)) as caught:
                    sup.shutdown()
                assert caught.value is stop
                del caught
        finally:
            release.set()
            runner.join(5.0)
        monkeypatch.undo()
        if consumer == "drain":
            assert box.pop("raised") is stop                         # the draining payload raised it
        else:
            assert "raised" not in box                               # the payload itself returned
        assert len(lost) == failures
        assert reads_made == ["clean", "surviving_pids", "leftover_socket", "errors", "to_dict"]
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        [resolution] = [event for event in sup.admission_outcome("slot-1", admission)["events"]
                        if event["event"] == "resolution"]
        assert (resolution["by"], resolution["cleanup"]) == (consumer, "uncertain")
        assert resolution["retirement"]["recorded_by_earlier_attempt"] is True         # republished from the record
        assert "GetterStop" in resolution["retirement"]["interruption"]["type"]
        assert sup.outcome_load("slot-1")["obligations"][admission]["state"] == "uncertain"
        assert stop.cleanup_outcome == admission                 # raised after the resolution was published
        assert stop.__notes__ == [
            "selected note", f"retained outcome: cleanup_outcome={admission}, admission_slot_id=slot-1"]
        assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        assert isinstance(sup.shutdown(), list) and len(reads_made) == 5      # later: nothing stopped or raised
        gc.collect()
        assert [ref() for ref in lost] == [None] * failures
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    @pytest.mark.parametrize("consumer", ["shutdown", "drain"])
    def test_a_pending_obligations_resolution_that_cannot_be_stored_raises_its_interruption_unstored(
        self, consumer, monkeypatch,
    ):
        """Republication bound: as above,
        but building the resolution keeps failing - the first attempt, its republication and every attempt after.
        Earlier ``_republish_resolution`` republished without a yield, under the slot's lock and mark, for as long
        as the failure lasted (capped here at 1,000 attempts); on the main thread only a second ``SIGINT`` ended it.
        Now the resolution is republished once: after those two attempts the same interruption is raised, unstored
        - noted ``RESOLUTION_NOT_STORED``, under no outcome, neither failure its context or kept - and the obligation
        stays pending with its stop's record. The next settler publishes it without a second stop or read and
        raises nothing: the payload's own drain after shutdown raised, or the next shutdown after the drain did."""
        import gc
        secondaries: List[Any] = []
        ids: List[int] = []
        stop = self._witness(secondaries, ids)("selected stop receipt getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        armed: List[bool] = [False]
        held, release = threading.Event(), threading.Event()
        getter = self._selected_getter(stop, "clean", reads_made)

        class Held(FakeRuntime):
            def __init__(self, spec: WorkerSpec) -> None:
                super().__init__(spec)
                runtimes.append(self)

            def run(self, argv, *, timeout, extra_env=None):
                ran = super().run(argv, timeout=timeout, extra_env=extra_env)
                held.set()                             # its command returned; it is not counted out yet
                assert release.wait(5.0), "the payload was never released"
                return ran

            def stop(self, **kw):
                receipt = super().stop(**kw)
                return getter(receipt) if armed[0] else receipt

        clock = FakeClock()
        sup = Supervisor([_spec()], pool=_pool(), clock=clock, runtime_factory=Held, evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup, ttl=30.0)
        box: Dict[str, Any] = {}

        def payload() -> None:
            try:
                box["returned"] = sup.run_payload(lease, ["true"], timeout=5.0)
            except BaseException as raised:  # noqa: BLE001 - the payload caller's delivery is observed
                box["raised"] = raised

        runner = threading.Thread(target=payload, daemon=True)
        runner.start()
        admission = "a3" * 16
        try:
            assert held.wait(5.0) and sup.release(lease)
            clock.now = float("nan")                   # this claim's issue-time sample is refused
            with pytest.raises(supervisor_module.AdmissionDeadlineRefused):
                sup.claim("slot-1", ttl=30.0, admission_id=admission)
            clock.now = 0.0
            assert sup.outcome_load("slot-1")["obligations"][admission]["state"] == "pending"
            armed[0] = True
            monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_without_room_while(lost, armed))
            if consumer == "shutdown":
                with pytest.raises(type(stop)) as caught:
                    sup.shutdown()
                assert caught.value is stop
                del caught
                attempts = len(lost)
                armed[0] = False                       # the failure is gone before the payload's drain
        finally:
            release.set()
            runner.join(5.0)
        if consumer == "drain":
            attempts = len(lost)
            armed[0] = False
            assert box.pop("raised") is stop                         # the draining payload raised it
        else:
            assert "raised" not in box                               # the payload itself returned
        monkeypatch.undo()
        assert attempts == 2, f"{attempts} publication attempts"     # the resolution and its one republication
        assert reads_made == ["clean", "surviving_pids", "leftover_socket", "errors", "to_dict"]
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        assert not hasattr(stop, "cleanup_outcome")                  # raised with nothing stored under the obligation
        assert stop.__notes__[0] == "selected note"
        assert stop.__notes__[1].startswith(supervisor_module.RESOLUTION_NOT_STORED + ": "), stop.__notes__[1]
        assert not [note for note in stop.__notes__ if note.startswith("retained outcome")]
        assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        notes = list(stop.__notes__)
        if consumer == "drain":
            assert sup.outcome_load("slot-1")["obligations"][admission]["state"] == "pending"   # owed, with its record
            assert isinstance(sup.shutdown(), list)                  # the next shutdown publishes it, raising nothing
        [resolution] = [event for event in sup.admission_outcome("slot-1", admission)["events"]
                        if event["event"] == "resolution"]
        assert (resolution["by"], resolution["cleanup"]) == ("shutdown" if consumer == "drain" else "drain", "uncertain")
        assert resolution["retirement"]["recorded_by_earlier_attempt"] is True         # republished from the record
        assert "GetterStop" in resolution["retirement"]["interruption"]["type"]       # evidence, not a second delivery
        assert sup.outcome_load("slot-1")["obligations"][admission]["state"] == "uncertain"
        assert isinstance(sup.shutdown(), list) and len(reads_made) == 5      # later: nothing stopped or raised
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        assert list(stop.__notes__) == notes
        gc.collect()
        assert [ref() for ref in lost] == [None] * attempts
        assert [ref() for ref in secondaries] == [None] * len(secondaries)

    # ── Selected delivery beyond the stored publication ──

    @staticmethod
    def _held_stop(*, interruption: type = KeyboardInterrupt) -> Any:
        """A selected interruption with the exception state the instruments compare: a note, a cause, a context."""
        stop = interruption("the selected getter interruption")
        stop.add_note("selected note")
        cause, context = ValueError("original cause"), LookupError("original context")
        stop.__cause__, stop.__context__ = cause, context
        return stop, cause, context

    @staticmethod
    def _hostile_supervisor(stop: BaseException, reads_made: List[str], runtimes: List[Any], runtime_class: Any = None) -> Supervisor:
        getter = TestRecordingLifetimes._selected_getter(stop, "clean", reads_made)
        base = runtime_class or FakeRuntime

        class Hostile(base):
            def stop(self, **kw):
                runtimes.append(self)
                return getter(super().stop(**kw))

        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Hostile,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        return sup

    @pytest.mark.parametrize("route", ["run_payload:confinement", "run_payload:not_live", "bounded:confinement"])
    def test_a_refusal_handler_is_left_before_the_reap_delivers_its_interruption(self, route, tmp_path):
        """A payload the envelope refuses (a confinement refusal, or - in ``run_payload`` - an envelope that is not
        live) reaps its slot. That reap used to run inside the refusal's ``except`` handler, so CPython's implicit
        chaining replaced the ``__context__`` the stop receipt getter's interruption was raised with by the refusal
        (and kept the refusal alive with it). The handler is left first: the interruption is delivered with the
        state it had when selected and the refusal is not kept."""
        import gc
        import weakref
        stop, cause, context = self._held_stop()
        reads_made: List[str] = []
        runtimes: List[Any] = []
        refusals: List[Any] = []
        dispatch, _, which = route.partition(":")

        class WatchedRefusal(supervisor_module.ConfinementRefused):
            pass

        class WatchedNotLive(supervisor_module.EnvelopeNotLive):
            pass

        class Refusing(FakeRuntime):
            def run(self, argv, *, timeout, extra_env=None):
                refused = WatchedRefusal("the slot moved after its proof") if which == "confinement" \
                    else WatchedNotLive("the envelope's Xvfb exited")
                refusals.append(weakref.ref(refused))
                raise refused

            def payload_command(self, argv, launch_class="M5"):
                refused = WatchedRefusal("the slot moved after its proof")
                refusals.append(weakref.ref(refused))
                raise refused

        sup = self._hostile_supervisor(stop, reads_made, runtimes, Refusing)
        lease = _claimed(sup)
        with pytest.raises(type(stop)) as caught:
            if dispatch == "bounded":
                sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                        log_path=tmp_path / "evidence" / "payload.log")
            else:
                sup.run_payload(lease, ["true"], timeout=5.0)
        assert caught.value is stop and len(refusals) == 1
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        outcome, retired = self._retired(sup)
        assert retired["by"] == ("confinement" if which == "confinement" else "liveness")
        assert retired["delivery"] == "raised"
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        correlation = f"retained outcome: lifecycle_outcome={outcome}, admission_slot_id=slot-1"
        assert stop.__notes__[:2] == ["selected note", correlation]
        assert [note for note in stop.__notes__ if note.startswith("retained outcome")] == [correlation]
        gc.collect()
        assert [ref() for ref in refusals] == [None]           # not kept as the interruption's context, while it is held
        assert isinstance(sup.shutdown(), list) and len(reads_made) == 5      # later: nothing stopped or raised

    @staticmethod
    def _obligations_without_room(lost: List[Any]) -> Any:
        """``SlotState.publish`` whose first publication that retains an obligation leaves a mapping whose ``values()``
        cannot be listed once (``list(slot.outcomes.obligations.values())``: one finite allocation failure, a fresh
        ``MemoryError`` subclass watched by weak reference in ``lost``)."""
        import dataclasses
        import weakref
        from collections.abc import Mapping
        real = supervisor_module.SlotState.publish

        class NoRoomForValues(MemoryError):
            pass

        class Values:
            def __init__(self, values: Any) -> None:
                self.values = values

            def __iter__(self):
                if not lost:
                    failure = NoRoomForValues("injected allocation failure")
                    lost.append(weakref.ref(failure))
                    raise failure
                return iter(self.values)

        class Obligations(Mapping):
            def __init__(self, real_mapping: Any) -> None:
                self.real_mapping = real_mapping

            def __getitem__(self, key: Any) -> Any:
                return self.real_mapping[key]

            def __iter__(self):
                return iter(self.real_mapping)

            def __len__(self) -> int:
                return len(self.real_mapping)

            def values(self) -> Any:
                return Values(self.real_mapping.values())

        armed = [True]

        def publish(slot: Any, **changes: Any) -> None:
            real(slot, **changes)
            book = slot.core.outcomes
            if armed and "outcomes" in changes and len(book.obligations):
                armed.clear()
                slot.core = dataclasses.replace(
                    slot.core, outcomes=dataclasses.replace(book, obligations=Obligations(book.obligations)),
                )

        return publish

    @pytest.mark.parametrize("failures", [0, 2], ids=["first_publication", "after_a_failed_publication"])
    def test_the_rest_of_a_settling_never_replaces_the_interruption_its_reset_delivers(self, failures, monkeypatch):
        """Once the owned publication of the selected interruption is stored, reset's settling still has the other
        obligations to look at. Listing them failed once (an allocation failure): that is the next settling's work
        (it finds the same state), never a failure raised over the interruption - whether the reset's own retirement
        stored it (the settling runs under it) or the settling's republication did (after two failed attempts)."""
        import gc
        stop, cause, context = self._held_stop()
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        notes_lost: List[Any] = []
        sup = self._hostile_supervisor(stop, reads_made, runtimes)
        assert sup.release(_claimed(sup))
        if failures:
            monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_without_room(notes_lost, failures))
        monkeypatch.setattr(supervisor_module.SlotState, "publish", self._obligations_without_room(lost))
        with pytest.raises(type(stop)) as caught:
            sup.reset("slot-1")
        monkeypatch.undo()
        assert caught.value is stop and len(lost) == 1 and len(notes_lost) == failures
        del caught
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        outcome, retired = self._retired(sup)                                      # one publication
        assert (retired["delivery"], sup.outcome_load("slot-1")["obligations"][outcome]["state"]) == ("raised", "uncertain")
        assert stop.lifecycle_outcome == outcome
        assert stop.__notes__ == ["selected note", f"retained outcome: lifecycle_outcome={outcome}, admission_slot_id=slot-1"]
        assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        assert isinstance(sup.shutdown(), list) and len(reads_made) == 5
        gc.collect()
        assert [ref() for ref in lost + notes_lost] == [None] * (1 + failures)

    def test_an_ordinary_failure_of_a_settling_with_no_interruption_in_play_still_propagates(self, monkeypatch):
        """The settling's failure is dropped only for an interruption owed or in flight: a claim's settling (nothing
        owed) that cannot list the obligations still fails the claim, as before."""
        lost: List[Any] = []
        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(),
                         runtime_factory=lambda spec: FakeRuntime(spec, unclean_reap=True), evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        assert sup.release(_claimed(sup))
        assert isinstance(sup.reset("slot-1"), WorkerRefusal)                  # unclean: the runtime stays owed
        assert sup.outcome_load("slot-1")["obligations"]
        monkeypatch.setattr(supervisor_module.SlotState, "publish", self._obligations_without_room(lost))
        slot = sup._slot("slot-1")
        slot.publish(outcomes=slot.outcomes)                    # arm: the book's obligations cannot be listed once
        monkeypatch.undo()
        with pytest.raises(MemoryError):
            sup.claim("slot-1", ttl=30.0)
        assert len(lost) == 1

    def test_a_selected_interruption_is_raised_before_its_shutdown_receipt_view_is_built(self, monkeypatch):
        """``shutdown`` returns receipts only when it returns: a retirement that carries a selected interruption is
        raised, so its view would never be returned - and building it could fail (an allocation failure), which
        must not replace the interruption whose publication is stored."""
        stop, cause, context = self._held_stop()
        reads_made: List[str] = []
        runtimes: List[Any] = []
        built: List[bool] = []

        class NoRoomForView(MemoryError):
            pass

        def view(slot_id: str, outcome_id: Any, retirement: Any) -> Any:
            built.append(retirement.interruption is not None)
            raise NoRoomForView("injected allocation failure")

        sup = self._hostile_supervisor(stop, reads_made, runtimes)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module, "_reap_observation", view)
        with pytest.raises(type(stop)) as caught:
            sup.shutdown()
        monkeypatch.undo()
        assert caught.value is stop and built == []
        outcome, retired = self._retired(sup)
        assert (retired["delivery"], stop.lifecycle_outcome) == ("raised_after_publication", outcome)
        assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)

    @staticmethod
    def _owner_without_room(lost: List[Any]) -> Any:
        """``_Owner.__init__`` that cannot make a delivery's correlation owner once (an allocation failure: a fresh
        ``MemoryError`` subclass watched by weak reference in ``lost``): only a construction naming an outcome,
        made by a function that delivers an interruption."""
        import weakref
        owner_init = supervisor_module._Owner.__init__
        delivering = {"reset", "shutdown", "_quota_reap", "_operation_reap", "_drain", "_raise_after"}

        class NoRoomForOwner(MemoryError):
            pass

        def init(owner: Any, outcome_id: Any, kind: str, *args: Any, **kw: Any) -> None:
            if (not lost and outcome_id is not None and kind in (supervisor_module.LIFECYCLE, supervisor_module.ADMISSION)
                    and sys._getframe(1).f_code.co_name in delivering):
                failure = NoRoomForOwner("injected allocation failure")
                lost.append(weakref.ref(failure))
                raise failure
            owner_init(owner, outcome_id, kind, *args, **kw)

        return init

    @pytest.mark.parametrize("operation", ["reset", "shutdown", "quota"])
    def test_a_delivery_whose_correlation_owner_cannot_be_built_still_raises_the_interruption(
        self, operation, tmp_path, monkeypatch,
    ):
        """The correlation owner of a delivery is made after the publication was stored. Making it failed once (an
        allocation failure): the annotation it serves is a hint, so the failure is recorded under the
        operation, never raised, and the same interruption is raised unannotated - reset after its settling
        republished the record (two failed attempts), shutdown, and a quota reap."""
        import gc
        stop, cause, context = self._held_stop()
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        notes_lost: List[Any] = []
        sup = self._hostile_supervisor(stop, reads_made, runtimes)
        lease = _claimed(sup, wall_limit=0) if operation == "quota" else _claimed(sup)
        if operation != "quota":
            assert sup.release(lease)
        monkeypatch.setattr(supervisor_module._Owner, "__init__", self._owner_without_room(lost))
        if operation == "reset":
            monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_without_room(notes_lost, 2))
        with pytest.raises(type(stop)) as caught:
            if operation == "reset":
                sup.reset("slot-1")
            elif operation == "shutdown":
                sup.shutdown()
            else:
                sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                        log_path=tmp_path / "evidence" / "payload.log")
        monkeypatch.undo()
        assert caught.value is stop and len(lost) == 1
        del caught
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        outcome, retired = self._retired(sup)                                      # the one publication stands
        assert retired["delivery"] in ("raised", "raised_after_publication")
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert not hasattr(stop, "lifecycle_outcome")                     # unannotated: the hint could not be made
        assert stop.__notes__[0] == "selected note" and not [n for n in stop.__notes__ if n.startswith("retained outcome")]
        assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        sites = [record["site"] for entry in _journal_entries(sup) for record in entry["records"]]
        assert "delivery_annotation" in sites                                  # contained and recorded, never raised
        assert isinstance(sup.shutdown(), list) and len(reads_made) == 5
        gc.collect()
        assert [ref() for ref in lost + notes_lost] == [None] * len(lost + notes_lost)

    def test_a_note_that_cannot_be_built_never_replaces_the_exception_it_would_annotate(self):
        """``_attach`` names the retained outcome on the exception it annotates. Spelling that note failed (an
        allocation failure): the failure is recorded under the calling operation and the hint is dropped - the
        annotated exception is untouched and nothing is raised."""
        sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=FakeRuntime,
                         evidence_root=_pool().parent)
        _OWNED_SUPERVISORS.append(sup)
        recorder = sup._recorder("reset", "slot-1")

        class NoRoomToSpell(str):
            def __format__(self, spec: str) -> str:
                raise MemoryError("injected allocation failure")

        exc = KeyboardInterrupt("annotated")
        supervisor_module._attach(exc, recorder, lifecycle_outcome=NoRoomToSpell("a" * 32), admission_slot_id="slot-1")
        assert not getattr(exc, "__notes__", None) and recorder.absorbed
        recorder.complete()

    @pytest.mark.parametrize("operation", ["reset", "shutdown"])
    def test_an_interruption_arriving_during_recovery_is_not_swallowed_by_the_operations_own_settling(
        self, operation, monkeypatch,
    ):
        """An interruption arrives while the retirement is being built (the first copy of the record's notes) and the
        evidence fallback made for it then fails ordinarily. The interruption that arrived keeps its precedence over
        the interruption this operation owed: it propagates - the settling the operation keeps up for what it owes
        never swallows it to deliver the older one instead. The older one's record is evidence for the next settling
        (never raised again), exactly as when the fallback succeeds."""
        import gc
        stop, cause, context = self._held_stop()

        class Arrived(KeyboardInterrupt):
            pass

        arrived = Arrived("an interruption arriving during the retirement")
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        sup = self._hostile_supervisor(stop, reads_made, runtimes)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module._StopRecord, "__init__", self._notes_scheduled(lost, [arrived, None]))
        with pytest.raises(BaseException) as caught:       # (an older interruption escaping would otherwise abort the run)
            sup.reset("slot-1") if operation == "reset" else sup.shutdown()
        monkeypatch.undo()
        assert caught.value is arrived and len(lost) == 1
        del caught
        assert not hasattr(stop, "lifecycle_outcome") and stop.__notes__ == ["selected note"]    # never delivered
        assert isinstance(sup.shutdown(), list)                               # later: publishes the evidence only
        outcome, retired = self._retired(sup)
        assert retired["delivery"] == "none" and retired["retirement"]["recorded_by_earlier_attempt"] is True
        assert retired["retirement"]["interruption"]["type"].endswith("KeyboardInterrupt")      # evidence, not delivery
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert [(runtime.stop_count, runtime.revoke_count) for runtime in runtimes] == [(1, 0)]
        assert len(reads_made) == 5 and not hasattr(stop, "lifecycle_outcome")
        gc.collect()
        assert [ref() for ref in lost] == [None]

    def test_a_reset_that_raises_its_interruption_activates_nothing(self, monkeypatch):
        """A reset adopts its retirement's lifecycle outcome and holds it active until it concludes. A retirement that
        carries a selected interruption is raised at once: its outcome is retained by its uncertain obligation and
        there is nothing to conclude, so the activation (one more step between the stored publication and the raise,
        which could fail) is not made, and nothing is left active."""
        stop, cause, context = self._held_stop()
        reads_made: List[str] = []
        runtimes: List[Any] = []
        activated: List[str] = []

        class NoRoomToActivate(MemoryError):
            pass

        def activate(book: Any, outcome_id: str) -> Any:
            activated.append(outcome_id)
            raise NoRoomToActivate("injected allocation failure")

        sup = self._hostile_supervisor(stop, reads_made, runtimes)
        assert sup.release(_claimed(sup))
        monkeypatch.setattr(supervisor_module.OutcomeBook, "activated", activate)
        with pytest.raises(type(stop)) as caught:
            sup.reset("slot-1")
        monkeypatch.undo()
        assert caught.value is stop and activated == []
        outcome, retired = self._retired(sup)
        assert retired["delivery"] == "raised" and stop.lifecycle_outcome == outcome
        assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert sup.admission_outcome("slot-1", outcome)["active"] is False

    @pytest.mark.parametrize("scenario", ["interruption", "selected", "ordinary", "returned", "returned_while_handling"])
    def test_a_count_out_failure_never_replaces_an_interruption_in_flight(self, scenario, monkeypatch):
        """``run_payload`` counts its operation out whatever happens. An ordinary failure of that count-out while an
        interruption propagates out of the dispatch - the payload's own, or a selected one a reap delivered after its
        publication was stored - used to replace it. It is now recorded under the operation and the interruption
        propagates. With nothing in flight, or an ordinary exception, the failure is raised as before - including
        when the *caller* is handling an interruption (that one is not in flight). The accounting itself makes
        nothing, so what can still fail is the drain (failed here) or the authority release: the operation is
        counted out of the slot and its runtime before either, and the release is attempted after a failed drain."""
        import gc
        import weakref
        stop, cause, context = self._held_stop()
        payload_interruption = KeyboardInterrupt("the payload was interrupted")
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []
        order: List[str] = []

        class CountOutFailure(MemoryError):
            pass

        class Running(FakeRuntime):
            def run(self, argv, *, timeout, extra_env=None):
                if scenario == "interruption":
                    raise payload_interruption
                if scenario == "selected":
                    raise supervisor_module.ConfinementRefused("the slot moved after its proof")
                if scenario == "ordinary":
                    raise ValueError("the payload failed")
                return super().run(argv, timeout=timeout, extra_env=extra_env)

        if scenario == "selected":
            sup = self._hostile_supervisor(stop, reads_made, runtimes, Running)      # the reap's stop receipt selects it
        else:
            # No reap: the supervisor's teardown stops the runtime, which must not select (and raise) anything.
            sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Running,
                             evidence_root=_pool().parent)
            _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup)
        release = supervisor_module.Supervisor._release_authority

        def drain(self_: Any, slot: Any, runtime: Any, recorder: Any) -> None:
            order.append("drain")
            failure = CountOutFailure("injected allocation failure in the count-out's drain")
            lost.append(weakref.ref(failure))
            raise failure

        def released(self_: Any, slot: Any) -> None:
            order.append("release")
            release(self_, slot)

        monkeypatch.setattr(supervisor_module.Supervisor, "_drain", drain)
        monkeypatch.setattr(supervisor_module.Supervisor, "_release_authority", released)
        if scenario == "returned_while_handling":
            try:
                raise KeyboardInterrupt("the caller is handling this one")
            except KeyboardInterrupt:
                with pytest.raises(CountOutFailure) as caught:
                    sup.run_payload(lease, ["true"], timeout=5.0)
        elif scenario in ("interruption", "selected"):
            with pytest.raises(KeyboardInterrupt) as caught:
                sup.run_payload(lease, ["true"], timeout=5.0)
            assert caught.value is (payload_interruption if scenario == "interruption" else stop)
        else:
            with pytest.raises(CountOutFailure) as caught:
                sup.run_payload(lease, ["true"], timeout=5.0)
            assert isinstance(caught.value.__context__, ValueError) == (scenario == "ordinary")
        monkeypatch.undo()
        assert len(lost) == 1 and order == ["drain", "release"]
        assert sup._slot("slot-1").operations == 0    # counted out before the drain
        del caught
        sites = [record["site"] for entry in _journal_entries(sup, "run_payload") for record in entry["records"]]
        assert sites == (["dispatch_finalization"] if scenario in ("interruption", "selected") else [])
        if scenario == "selected":
            outcome, retired = self._retired(sup)
            assert retired["delivery"] == "raised" and stop.lifecycle_outcome == outcome
            assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        gc.collect()
        assert [ref() for ref in lost] == [None]      # recorded as a summary (or raised and released), never kept

    @pytest.mark.parametrize("scenario", ["selected", "refused", "interruption", "ordinary", "returned"])
    def test_the_operation_is_counted_out_under_whatever_outcome_it_reached(self, scenario, monkeypatch):
        """The count-out once made a key and a set to discard the operation's token, and one allocation failure
        there left the token on its runtime for good; later, a count-out waiting for the slot lock
        could be interrupted out of it.  It is now the token's discard from the slot's set, which
        makes nothing and takes no lock, made before the drain and the authority decision - which follow under
        the outcome the operation reached: a selected interruption, a refusal, the payload's own interruption or
        failure, or its result."""
        stop, cause, context = self._held_stop()
        payload_interruption = KeyboardInterrupt("the payload was interrupted")
        reads_made: List[str] = []
        runtimes: List[Any] = []
        order: List[str] = []

        class Running(FakeRuntime):
            def run(self, argv, *, timeout, extra_env=None):
                if scenario in ("selected", "refused"):
                    raise supervisor_module.ConfinementRefused("the slot moved after its proof")
                if scenario == "interruption":
                    raise payload_interruption
                if scenario == "ordinary":
                    raise ValueError("the payload failed")
                return super().run(argv, timeout=timeout, extra_env=extra_env)

        if scenario == "selected":
            sup = self._hostile_supervisor(stop, reads_made, runtimes, Running)      # the reap's stop receipt selects it
        else:
            sup = Supervisor([_spec()], pool=_pool(), clock=FakeClock(), runtime_factory=Running,
                             evidence_root=_pool().parent)
            _OWNED_SUPERVISORS.append(sup)
        lease = _claimed(sup)
        drain, release = supervisor_module.Supervisor._drain, supervisor_module.Supervisor._release_authority

        def drained(self_: Any, *args: Any) -> None:
            order.append("drain")
            drain(self_, *args)

        def released(self_: Any, *args: Any) -> None:
            order.append("release")
            release(self_, *args)

        monkeypatch.setattr(supervisor_module.Supervisor, "_drain", drained)
        monkeypatch.setattr(supervisor_module.Supervisor, "_release_authority", released)
        if scenario in ("selected", "interruption"):
            with pytest.raises(KeyboardInterrupt) as caught:
                sup.run_payload(lease, ["true"], timeout=5.0)
            assert caught.value is (stop if scenario == "selected" else payload_interruption)
            del caught
        elif scenario == "ordinary":
            with pytest.raises(ValueError, match="the payload failed"):
                sup.run_payload(lease, ["true"], timeout=5.0)
        elif scenario == "refused":
            refused = sup.run_payload(lease, ["true"], timeout=5.0)
            assert isinstance(refused, WorkerRefusal) and refused.reason == "isolation_unproven"
        else:
            assert sup.run_payload(lease, ["true"], timeout=5.0).returncode == 0
        monkeypatch.undo()
        assert order == ["drain", "release"]
        assert sup._slot("slot-1").operations == 0
        assert [record["site"] for entry in _journal_entries(sup, "run_payload") for record in entry["records"]] == []
        if scenario == "selected":
            outcome, retired = self._retired(sup)
            assert retired["delivery"] == "raised" and stop.lifecycle_outcome == outcome
            assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
            assert sup.outcome_load("slot-1")["obligations"][outcome]["state"] == "uncertain"
        assert isinstance(sup.shutdown(), list) and sup._slot("slot-1").operations == 0
        assert [runtime.stop_count for runtime in runtimes] == ([1] if scenario == "selected" else [])

    def test_a_reaping_bounded_dispatch_builds_no_interruption_list_before_it_raises_its_stop(self, tmp_path, monkeypatch):
        """A bounded dispatch's call ends in ``_finished_outcome``, which listed the interruptions it held
        (``[...] + dispatched.interrupted``) even when there were none. Building that list after a reap's publication
        was stored failed once and the failure replaced the selected interruption (as the interruption held while
        waiting, with the selected one only its context). Nothing is built when nothing was interrupted."""
        import gc
        import weakref
        stop, cause, context = self._held_stop()
        reads_made: List[str] = []
        runtimes: List[Any] = []
        lost: List[Any] = []

        class ListFailure(MemoryError):
            pass

        class Interrupted(list):
            def __radd__(self, other: Any) -> Any:           # ``[...] + dispatched.interrupted``: no room, once
                if not lost:
                    failure = ListFailure("injected allocation failure")
                    lost.append(weakref.ref(failure))
                    raise failure
                return NotImplemented

        real = supervisor_module._Dispatched

        class Watched(real):                                  # type: ignore[valid-type, misc]
            def __init__(self, *args: Any, **kw: Any) -> None:
                super().__init__(*args, **kw)
                self.interrupted = Interrupted()

        class Refusing(FakeRuntime):
            def payload_command(self, argv, launch_class="M5"):
                raise supervisor_module.ConfinementRefused("the slot moved after its proof")

        sup = self._hostile_supervisor(stop, reads_made, runtimes, Refusing)
        lease = _claimed(sup)
        monkeypatch.setattr(supervisor_module, "_Dispatched", Watched)
        with pytest.raises(type(stop)) as caught:
            sup.run_payload_bounded(lease, _writer_argv(tmp_path / "ran"), timeout=30.0,
                                    log_path=tmp_path / "evidence" / "payload.log")
        monkeypatch.undo()
        assert caught.value is stop and lost == []            # never evaluated: nothing was interrupted
        outcome, retired = self._retired(sup)
        assert retired["delivery"] == "raised" and stop.lifecycle_outcome == outcome
        assert (stop.__cause__, stop.__context__, stop.__suppress_context__) == (cause, context, True)
        assert isinstance(sup.shutdown(), list) and len(reads_made) == 5
