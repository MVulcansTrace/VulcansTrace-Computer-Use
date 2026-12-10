"""Constructed-command ownership before admission, and retained diagnostics.

Every test here uses the REAL ``PayloadCommand`` carrying a REAL duplicate of the
slot authority's sandbox-lifetime lock (``SlotOwnership.dup_sync_fd``), paired
exactly as the production runtime pairs them, over a fake envelope and a real
authority.  The structural contract under repair: the completion owner owns a
command from its construction, closes any constructed command independent of
admission, counts out only admitted operations, and a retained diagnostic record
never pins a descriptor past ``shutdown()`` — a lock that outlives the authority
refuses every later authority on the slot with a false "live sandbox of a former
authority" attribution.

Witnesses are independent, never inferred: close-exactly-once is counted on the
command object, descriptor state is read back through ``os.fstat`` (an identity
mismatch after a close is an fd-reuse sentinel, not a surviving original), and
the sandbox-lifetime flock is probed by an out-of-process witness whose ``open``
is a different open file description.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from src.workers.contracts import (
    REQUIRED_XDG_ROOTS,
    WorkerLease,
    WorkerRefusal,
    WorkerRefusalReason,
    WorkerSpec,
)
from src.workers import descriptor_custody as descriptor_custody_module
from src.workers.descriptor_custody import CustodyRoot
from src.workers import runtime as runtime_module
from src.workers.runtime import (
    RUNTIME_IDENTITY,
    EnvelopeReceipt,
    PayloadCommand,
    ReapReceipt,
    WorkerRuntime,
)
from src.workers.slot_identity import (
    IDENTITY_REFUSED,
    META_DIRNAME,
    SlotIdentityRefused,
    SlotOwnership,
)
from src.workers.supervisor import (
    BoundedPayloadResult,
    Supervisor,
    WorkerObservation,
)
from tests.workers.test_slot_identity import _owned, needs_bwrap

#: Beyond-float limits stay valid; arithmetic must not leak or narrow them.
_HUGE_INT = 10 ** 400
#: The largest int that still converts to float: executes normally.
_HUGE_IN_RANGE = int(sys.float_info.max)

_POOL: Optional[Path] = None

_PAYLOAD = b"bounded evidence under a declared root\n"


@pytest.fixture(autouse=True)
def owned_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Give this test a pool of its own, created inside ``tmp_path``."""
    pool = tmp_path / "pool"
    pool.mkdir()
    monkeypatch.setattr(sys.modules[__name__], "_POOL", pool)
    return pool


def _pool() -> Path:
    if _POOL is None:
        raise RuntimeError("a pool path was used outside the owned_pool fixture")
    return _POOL


_OWNED_SUPERVISORS: List["Supervisor"] = []
_BUILT_COMMANDS: List[PayloadCommand] = []
_RAW_DESCRIPTOR_CLEANUP: List[Tuple[int, Tuple[int, int]]] = []


@pytest.fixture(autouse=True)
def owned_supervisors() -> None:
    """Shut down, by handle, the supervisors this test created."""
    try:
        yield
    finally:
        for fd, identity in _RAW_DESCRIPTOR_CLEANUP:
            if _fd_identity(fd) == identity:
                os.close(fd)
        _RAW_DESCRIPTOR_CLEANUP.clear()
        for command in _BUILT_COMMANDS:
            if not command._closed:
                PayloadCommand.close(command)
        _BUILT_COMMANDS.clear()
        owned, _OWNED_SUPERVISORS[:] = list(_OWNED_SUPERVISORS), []
        for sup in owned:
            try:
                sup.shutdown()
            except Exception:  # noqa: BLE001 - teardown never masks the test's own result
                pass


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _declared_spec(slot: str, display: str, slot_root: Path) -> WorkerSpec:
    return WorkerSpec(
        slot_id=slot,
        runtime=RUNTIME_IDENTITY,
        display=display,
        bus_address=f"unix:path={slot_root}/bus-socket",
        xdg_roots={key: str(slot_root / key) for key in REQUIRED_XDG_ROOTS},
        app_identity="app",
        fixture_set="",
        clipboard="x11-display",
        artifact_root=str(slot_root / "artifacts"),
        policy_context="policy-default",
    )


def _make_slot(spec: WorkerSpec) -> WorkerSpec:
    for path in spec.xdg_roots.values():
        Path(path).mkdir(parents=True, exist_ok=True)
    Path(spec.artifact_root).mkdir(parents=True, exist_ok=True)
    return spec


def _spec(slot: str = "slot-1", display: str = ":187") -> WorkerSpec:
    return _make_slot(_declared_spec(slot, display, _pool() / slot))


class _FragileCommand(PayloadCommand):
    """A real payload command whose ``pass_fds`` accessor raises once, then defers.

    The supervisor's admission window catches only ``SlotIdentityRefused``
    there; any other Exception — or BaseException — from the same accessor is
    exactly the pre-admission stop this module exists to pin.
    """

    def __init__(
        self,
        argv: List[str],
        *,
        custody: CustodyRoot,
        pass_fds: Tuple[int, ...] = (),
        expected: Optional[Dict[int, Tuple[int, int]]] = None,
        raise_once: Optional[type] = None,
    ) -> None:
        super().__init__(argv, custody=custody, pass_fds=pass_fds, expected=expected)
        self.closes = 0
        self._raise_once = raise_once

    @property
    def pass_fds(self) -> Tuple[int, ...]:
        if self._raise_once is not None:
            boom, self._raise_once = self._raise_once, None
            raise boom("pass_fds seam")
        return super().pass_fds

    def close(self) -> None:
        self.closes += 1
        self._raise_once = None
        super().close()


class _AuthorityRuntime:
    """The known fake envelope whose payload commands are real.

    ``payload_command`` pairs a real ``SlotOwnership.dup_sync_fd`` duplicate
    with a real ``PayloadCommand`` — the production pairing.  ``tamper_identity``
    pairs the descriptor with a wrong expected inode so the real ``pass_fds``
    verification raises a real typed refusal.  ``fragile_pass_fds`` makes the
    same real accessor raise an injected non-identity exception once.
    """

    def __init__(
        self,
        spec: WorkerSpec,
        *,
        tamper_identity: bool = False,
        fragile_pass_fds: Optional[type] = None,
        on_command: Optional[Callable[[PayloadCommand], None]] = None,
    ) -> None:
        self.spec = spec
        self._ownership: Any = None
        self.commands: List[PayloadCommand] = []
        #: Descriptor numbers and identities, captured at construction — the only
        #: moment a real command still hands them out.
        self.built: List[Dict[str, Any]] = []
        self.stop_count = 0
        self.revoke_count = 0
        self.tamper_identity = tamper_identity
        self.fragile_pass_fds = fragile_pass_fds
        self._on_command = on_command

    def bind_ownership(self, ownership: Any) -> None:
        self._ownership = ownership

    def start(self, *, readiness_timeout: float = 10.0) -> EnvelopeReceipt:
        return EnvelopeReceipt(
            runtime=RUNTIME_IDENTITY, display=self.spec.display, readiness_ms=1.0, ready=True, detail="ok",
            bus_address=f"unix:path={Path(self.spec.artifact_root).parent / 'bus'}",
            isolation_backend="bwrap", isolation_proven=True,
        )

    def payload_env(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        return dict(extra or {})

    def payload_command(self, argv: List[str], launch_class: str = "M5") -> PayloadCommand:
        assert self._ownership is not None, "the supervisor never bound the slot authority"
        custody = CustodyRoot("fake runtime command")
        sync_fd, identity = self._ownership.dup_sync_fd(custody)
        expected = {sync_fd: identity}
        if self.tamper_identity:
            expected = {sync_fd: (identity[0], identity[1] + 1)}
        command: PayloadCommand
        if self.fragile_pass_fds is not None:
            command = _FragileCommand(
                list(argv), custody=custody, pass_fds=(sync_fd,), expected=expected,
                raise_once=self.fragile_pass_fds,
            )
        else:
            command = PayloadCommand(list(argv), custody=custody, pass_fds=(sync_fd,), expected=expected)
            command.closes = 0
            real_close = command.close

            def counted_close(command=command, real_close=real_close) -> None:
                command.closes += 1
                real_close()

            command.close = counted_close  # type: ignore[method-assign]
        self.commands.append(command)
        _BUILT_COMMANDS.append(command)
        self.built.append({"command": command, "fd": sync_fd, "identity": identity})
        if self._on_command is not None:
            self._on_command(command)
        return command

    def confinement_refusal(self) -> None:
        return None

    def liveness_refusal(self) -> None:
        return None

    def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
        self.stop_count += 1
        receipt = ReapReceipt(display=self.spec.display, xvfb_killed=True, bus_killed=True)
        if getattr(receipt, "errors", None) is None:
            receipt.errors = []
        return receipt

    def revoke(self, *, timeout: float = 5.0) -> ReapReceipt:
        self.revoke_count += 1
        return self.stop()


def _supervisor(
    *,
    tamper_identity: bool = False,
    fragile_pass_fds: Optional[type] = None,
    on_command: Optional[Callable[[PayloadCommand], None]] = None,
) -> Tuple[Supervisor, _Clock, List[_AuthorityRuntime]]:
    clock = _Clock()
    runtimes: List[_AuthorityRuntime] = []

    def factory(spec: WorkerSpec) -> _AuthorityRuntime:
        fake = _AuthorityRuntime(
            spec, tamper_identity=tamper_identity, fragile_pass_fds=fragile_pass_fds, on_command=on_command,
        )
        runtimes.append(fake)
        return fake

    sup = Supervisor(
        [_spec()], pool=_pool(), clock=clock, runtime_factory=factory,
        wiper=lambda roots: None, evidence_root=_pool().parent,
    )
    _OWNED_SUPERVISORS.append(sup)
    return sup, clock, runtimes


def _claimed(sup: Supervisor, **kw: Any) -> WorkerLease:
    result = sup.claim("slot-1", **kw)
    assert isinstance(result, WorkerLease), f"claim refused: {result}"
    return result


def _writer_argv(sentinel: Path) -> List[str]:
    return [
        sys.executable, "-c",
        f"import pathlib, sys\npathlib.Path({str(sentinel)!r}).write_text('ran')\n"
        f"sys.stdout.buffer.write({_PAYLOAD!r})",
    ]


def _lock_file(pool: Path) -> Optional[Path]:
    meta = pool / META_DIRNAME
    found = sorted(meta.glob("inode-*.lock")) if meta.exists() else []
    return found[0] if found else None


_WITNESS = (
    "import fcntl, os, sys, errno\n"
    "fd = os.open(sys.argv[1], os.O_RDWR)\n"
    "try:\n"
    "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
    "    print(\"free\")\n"
    "except OSError as exc:\n"
    "    print(\"held\" if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES)"
    " else f\"error:{exc.errno}\")\n"
)


def _witness(lock_file: Path) -> str:
    """Out-of-process: is the lifetime lock free or held?"""
    done = subprocess.run(
        [sys.executable, "-c", _WITNESS, str(lock_file)], capture_output=True, text=True, timeout=60,
    )
    return done.stdout.strip() or f"no-output rc={done.returncode}"


def _fd_identity(fd: int) -> Optional[Tuple[int, int]]:
    try:
        st = os.fstat(fd)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _fd_state(fd: int, before: Optional[Tuple[int, int]]) -> str:
    """Read a descriptor's state back; a changed identity is reuse, not survival."""
    identity = _fd_identity(fd)
    if identity is None:
        return "closed"
    if before is not None and identity != tuple(before):
        return "reused"
    return "open"


def _drained(finalizations: int, sup: Supervisor) -> List[Any]:
    """The retained diagnostic records, exactly as retention left them."""
    records = list(sup._finalizations.values())
    assert len(records) == finalizations, [record.describe() for record in records]
    return records


def _first_command(runtime: _AuthorityRuntime) -> Tuple[PayloadCommand, int, Optional[Tuple[int, int]]]:
    """The first constructed command with its descriptor number and the identity
    that number named at construction time."""
    built = runtime.built[0]
    return built["command"], built["fd"], built["identity"]


class TestPreAdmissionCommandOwnership:
    """A stop between command construction and admission leaves no descriptor behind,
    fabricates no operation or reap, and its retained record never pins the lock."""

    def test_keyboardinterrupt_at_the_clock_closes_command_once_and_frees_the_slot(self, tmp_path: Path):
        sentinel = tmp_path / "ran"
        log = tmp_path / "evidence" / "payload.log"

        def arm_after_construction(command: PayloadCommand) -> None:
            # The first _clock call after the command exists is the admission
            # arithmetic; the earlier gate check must pass untouched.
            def clock_seam() -> float:
                raise KeyboardInterrupt("clock seam")

            sup._clock = clock_seam  # type: ignore[method-assign]

        sup, clock, runtimes = _supervisor(on_command=arm_after_construction)
        lease = _claimed(sup)
        with pytest.raises(KeyboardInterrupt, match="clock seam") as raised:
            sup.run_payload_bounded(lease, _writer_argv(sentinel), timeout=30.0, log_path=log)
        command, fd, fd_identity = _first_command(runtimes[0])
        assert command.closes == 1
        assert _fd_state(fd, fd_identity) in ("closed", "reused")
        assert not sentinel.exists()
        slot = sup._slot("slot-1")
        assert slot.operations == 0
        assert slot.reaps == 0 and slot.generation == 0
        assert runtimes[0].stop_count == 0
        [record] = _drained(1, sup)
        assert record.stop is raised.value
        assert record.command_attempted and record.command_close_complete
        lock = _lock_file(_pool())
        assert lock is not None
        sup.release(lease)
        sup.shutdown()
        assert _witness(lock) == "free"
        sup2, _, _ = _supervisor()
        assert isinstance(sup2.claim("slot-1"), WorkerLease)
        sup2.shutdown()

    def test_a_log_sink_stop_closes_command_once_and_frees_the_slot(self, tmp_path: Path, monkeypatch):
        sup, clock, runtimes = _supervisor()
        lease = _claimed(sup)
        ownership = sup._slot("slot-1").ownership
        assert ownership is not None

        def sink_seam(custody: Any = None) -> int:
            raise RuntimeError("sink seam")

        monkeypatch.setattr(ownership, "dup_meta_fd", sink_seam)
        sentinel = tmp_path / "ran"
        log = tmp_path / "evidence" / "payload.log"
        with pytest.raises(RuntimeError, match="sink seam") as raised:
            sup.run_payload_bounded(lease, _writer_argv(sentinel), timeout=30.0, log_path=log)
        command, fd, fd_identity = _first_command(runtimes[0])
        assert command.closes == 1
        assert _fd_state(fd, fd_identity) in ("closed", "reused")
        assert not sentinel.exists()
        slot = sup._slot("slot-1")
        assert slot.operations == 0
        assert slot.reaps == 0 and slot.generation == 0
        assert runtimes[0].stop_count == 0
        [record] = _drained(1, sup)
        assert record.stop is raised.value
        assert record.command_attempted and record.command_close_complete
        lock = _lock_file(_pool())
        assert lock is not None
        sup.release(lease)
        sup.shutdown()
        assert _witness(lock) == "free"
        sup2, _, _ = _supervisor()
        assert isinstance(sup2.claim("slot-1"), WorkerLease)
        sup2.shutdown()

    @pytest.mark.parametrize("seam_exc", [RuntimeError, KeyboardInterrupt], ids=["exception", "baseexception"])
    def test_a_non_identity_pass_fds_stop_closes_the_constructed_command(
        self, tmp_path: Path, seam_exc: type,
    ):
        sup, clock, runtimes = _supervisor(fragile_pass_fds=seam_exc)
        lease = _claimed(sup)
        sentinel = tmp_path / "ran"
        log = tmp_path / "evidence" / "payload.log"
        with pytest.raises(seam_exc, match="pass_fds seam") as raised:
            sup.run_payload_bounded(lease, _writer_argv(sentinel), timeout=30.0, log_path=log)
        command, fd, fd_identity = _first_command(runtimes[0])
        assert isinstance(command, _FragileCommand)
        assert command.closes == 1
        assert _fd_state(fd, fd_identity) in ("closed", "reused")
        assert not sentinel.exists()
        slot = sup._slot("slot-1")
        assert slot.operations == 0
        assert slot.reaps == 0 and slot.generation == 0
        assert runtimes[0].stop_count == 0
        [record] = _drained(1, sup)
        assert record.stop is raised.value
        lock = _lock_file(_pool())
        assert lock is not None
        sup.release(lease)
        sup.shutdown()
        assert _witness(lock) == "free"


class TestTypedRefusalAndQuotaControls:
    """The refusal and quota paths already closed their commands before the repair;
    the single-owner repair must not regress them, and a wall exhaustion is one
    real reap — never a fabricated operation."""

    def test_a_typed_identity_refusal_closes_command_once(self, tmp_path: Path):
        sup, clock, runtimes = _supervisor(tamper_identity=True)
        lease = _claimed(sup)
        sentinel = tmp_path / "ran"
        log = tmp_path / "evidence" / "payload.log"
        result = sup.run_payload_bounded(lease, _writer_argv(sentinel), timeout=30.0, log_path=log)
        assert isinstance(result, WorkerRefusal), result
        assert result.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        command, fd, fd_identity = _first_command(runtimes[0])
        assert command.closes == 1
        assert _fd_state(fd, fd_identity) in ("closed", "reused")
        assert not sentinel.exists()
        slot = sup._slot("slot-1")
        assert slot.operations == 0
        assert slot.reaps == 0 and slot.generation == 0
        assert runtimes[0].stop_count == 0
        _drained(1, sup)
        lock = _lock_file(_pool())
        assert lock is not None
        sup.release(lease)
        sup.shutdown()
        assert _witness(lock) == "free"

    def test_wall_exhaustion_before_dispatch_closes_command_once_and_reaps_once(self, tmp_path: Path):
        sup, clock, runtimes = _supervisor()
        lease = _claimed(sup, wall_limit=0.25)
        clock.advance(1.0)
        sentinel = tmp_path / "ran"
        log = tmp_path / "evidence" / "payload.log"
        result = sup.run_payload_bounded(lease, _writer_argv(sentinel), timeout=30.0, log_path=log)
        assert isinstance(result, WorkerObservation) and result.kind == "quota", result
        quota = result.quota()
        assert quota["kind"] == "wall_time"
        assert quota["limit"] == 0.25 and quota["generation_after"] == 1
        assert result.control()["reaped"] is True, "a wall exhaustion is one real reap"
        assert result.typed_receipt().reap_receipt is not None, "with its receipt"
        command, fd, fd_identity = _first_command(runtimes[0])
        assert command.closes == 1
        assert _fd_state(fd, fd_identity) in ("closed", "reused")
        assert not sentinel.exists()
        slot = sup._slot("slot-1")
        assert slot.operations == 0, "a pre-dispatch exhaustion fabricated no operation"
        assert slot.reaps == 1 and slot.generation == 1 and slot.last_reap_reason == "quota:wall_time"
        assert runtimes[0].stop_count == 1 and runtimes[0].revoke_count == 0
        _drained(1, sup)
        assert sup.release(lease) is False, "the reap killed the lease"
        sup.shutdown()
        lock = _lock_file(_pool())
        assert lock is not None
        assert _witness(lock) == "free"

    def test_a_launch_failure_closes_command_once_and_counts_out_once(self, tmp_path: Path):
        sup, clock, runtimes = _supervisor()
        lease = _claimed(sup)
        log = tmp_path / "evidence" / "payload.log"
        with pytest.raises(FileNotFoundError):
            sup.run_payload_bounded(
                lease, ["/nonexistent-vtcu-rsc1f1/payload"], timeout=30.0, log_path=log,
            )
        command, fd, fd_identity = _first_command(runtimes[0])
        assert command.closes == 1
        assert _fd_state(fd, fd_identity) in ("closed", "reused")
        assert not log.exists(), "nothing was published for a payload that never started"
        slot = sup._slot("slot-1")
        assert slot.operations == 0
        assert slot.reaps == 0 and slot.generation == 0
        assert runtimes[0].stop_count == 0
        [record] = _drained(1, sup)
        assert record.opened, "the held route is retained even though nothing was published"
        lock = _lock_file(_pool())
        assert lock is not None
        sup.release(lease)
        sup.shutdown()
        assert _witness(lock) == "free"


class TestExecutionLifetime:
    """Every accepted magnitude executes; a child keeps its own lifetime lock."""

    @pytest.mark.parametrize(
        "wall_limit", [10.0, _HUGE_IN_RANGE, 2**1024 - 2**970, _HUGE_INT],
        ids=["normal-float", "float-boundary-int", "first-overflow-int", "enormous-int"],
    )
    def test_within_budget_dispatch_executes_and_publishes(self, tmp_path: Path, wall_limit: float):
        sup, clock, runtimes = _supervisor()
        lease = _claimed(sup, wall_limit=wall_limit)
        sentinel = tmp_path / "ran"
        log = tmp_path / "evidence" / "payload.log"
        result = sup.run_payload_bounded(lease, _writer_argv(sentinel), timeout=30.0, log_path=log)
        assert isinstance(result, BoundedPayloadResult), result
        assert result.returncode == 0 and result.timed_out is False
        assert sentinel.read_text() == "ran"
        assert Path(result.log_path).read_bytes() == _PAYLOAD
        assert result.log_identity and result.verified_at_utc
        command = runtimes[0].commands[0]
        assert command.closes == 1
        slot = sup._slot("slot-1")
        assert slot.operations == 0
        assert slot.reaps == 0 and slot.generation == 0
        assert sup.release(lease) is True
        sup.shutdown()
        lock = _lock_file(_pool())
        assert lock is not None
        assert _witness(lock) == "free"

    def test_an_inherited_lifetime_lock_lasts_until_the_child_exits(self):
        owner = SlotOwnership.acquire(_spec("slot-child", ":188"), pool=_pool(), create=True, custody=CustodyRoot("test caller"))
        lock = _lock_file(_pool())
        assert lock is not None
        child: Optional[subprocess.Popen] = None
        owner_closed = False
        try:
            owner.establish(create=True)
            custody = CustodyRoot("inherited lifetime lock")
            sync_fd, expected = owner.dup_sync_fd(custody)
            before = _fd_identity(sync_fd)
            child = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"], pass_fds=(sync_fd,),
            )
            command = PayloadCommand(["true"], custody=custody, pass_fds=(sync_fd,), expected={sync_fd: expected})
            command.close()
            assert _fd_state(sync_fd, before) in ("closed", "reused")
            owner.close()
            owner_closed = True
            assert _witness(lock) == "held", "only the live child can hold the lock now"
        finally:
            if child is not None:
                child.kill()
                child.wait()
            if not owner_closed:
                owner.close()
        assert _witness(lock) == "free"


class TestShutdownConcurrency:
    """A shutdown concurrent with a blocked pre-admission close fabricates no
    refusal, counts nothing, and leaves no false "live sandbox" behind."""

    def test_shutdown_during_a_blocked_close_leaves_the_real_outcome_and_a_free_slot(
        self, tmp_path: Path,
    ):
        close_started = threading.Event()
        close_done = threading.Event()
        release_close = threading.Event()

        def on_command(command: PayloadCommand) -> None:
            real_close = command.close

            def blocked_close() -> None:
                close_started.set()
                assert release_close.wait(20.0), "the blocked close was abandoned by its owner"
                real_close()
                close_done.set()

            command.close = blocked_close  # type: ignore[method-assign]

        sup, clock, runtimes = _supervisor(tamper_identity=True, on_command=on_command)
        lease = _claimed(sup)
        sentinel = tmp_path / "ran"
        log = tmp_path / "evidence" / "payload.log"
        box: Dict[str, Any] = {}

        def call() -> None:
            try:
                box["outcome"] = sup.run_payload_bounded(
                    lease, _writer_argv(sentinel), timeout=30.0, log_path=log,
                )
            except BaseException as exc:  # noqa: BLE001 - the challenge is the outcome, not the raise
                box["outcome"] = exc

        runner = threading.Thread(target=call, daemon=True)
        runner.start()
        try:
            assert close_started.wait(10.0), "the owner never attempted the constructed command's close"
            receipts: List[Any] = []
            shutdown_done = threading.Event()

            def shutdown_call() -> None:
                try:
                    receipts.extend(sup.shutdown())
                finally:
                    shutdown_done.set()

            shutdowner = threading.Thread(target=shutdown_call, daemon=True)
            shutdowner.start()
            assert shutdown_done.wait(20.0), "shutdown deadlocked behind the blocked close"
            release_close.set()
        finally:
            release_close.set()
            runner.join(30.0)
        assert not runner.is_alive(), "the dispatch never returned from its blocked close"
        outcome = box.get("outcome")
        assert isinstance(outcome, WorkerRefusal), outcome
        assert outcome.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert runtimes[0].commands[0].closes == 1
        slot = sup._slot("slot-1")
        assert slot.operations == 0
        assert slot.ownership is None
        lock = _lock_file(_pool())
        assert lock is not None
        assert _witness(lock) == "free"
        sup2, _, _ = _supervisor()
        lease2 = sup2.claim("slot-1")
        assert isinstance(lease2, WorkerLease), f"a false sandbox refusal survived completion: {lease2}"
        sup2.shutdown()


class TestCommandAssemblyFailure:
    """``WorkerRuntime._command_for``: a stop after the descriptors are held —
    assembly, identity, BaseException alike — retains nothing and releases the
    sandbox-lifetime lock for every later authority.  The exception is kept
    referenced across the assertions, so a traceback-pinned leak cannot hide."""

    @needs_bwrap
    @pytest.mark.parametrize("seam,seam_exc", [
        ("bwrap_argv", RuntimeError),
        ("bwrap_argv", KeyboardInterrupt),
        ("descriptor_identity", RuntimeError),
    ], ids=["assembly-runtime-error", "assembly-keyboardinterrupt", "slot-identity-seam"])
    def test_assembly_stop_closes_every_constructed_descriptor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seam: str, seam_exc: type,
    ):
        retained: List[BaseException] = []
        states: Dict[int, str] = {}
        with _owned(tmp_path) as (owner, identity, pool, slot, spec):
            runtime = WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner)
            warm = runtime.payload_command(["true"])
            warm.close()
            lock = _lock_file(pool)
            assert lock is not None
            if seam == "bwrap_argv":

                def refuse(*args: Any, **kwargs: Any) -> None:
                    raise seam_exc("assembly seam")

                monkeypatch.setattr(runtime, "_bwrap_argv", refuse)
            else:
                real_identity = runtime_module.descriptor_identity

                def refuse_identity(fd: int) -> Tuple[int, int]:
                    if sys._getframe(1).f_code.co_name == "_command_for":
                        raise seam_exc("identity seam")
                    return real_identity(fd)

                monkeypatch.setattr(runtime_module, "descriptor_identity", refuse_identity)
            try:
                runtime.payload_command(["true"])
            except BaseException as stop:  # noqa: BLE001 - the BaseException is the challenge
                retained.append(stop)
            assert retained and type(retained[0]) is seam_exc, (
                "a non-identity construction stop is never converted into a confinement refusal"
            )
            # Read the construction window's descriptor ledger from the retained
            # traceback — never from a count that a concurrent close could race.
            fds: List[int] = []
            expected: Dict[int, Tuple[int, int]] = {}
            registered: set[int] = set()
            stray: List[int] = []
            tb = retained[0].__traceback__
            while tb is not None:
                if tb.tb_frame.f_code.co_name == "_command_for":
                    frame = tb.tb_frame.f_locals
                    fds = list(frame.get("fds", ()))
                    expected = dict(frame.get("expected", {}))
                    registered = set(fds)
                    for name in ("slot_fd", "x11_fd", "sync_fd"):
                        value = frame.get(name)
                        if isinstance(value, int) and value not in registered:
                            stray.append(value)
                    break
                tb = tb.tb_next
            assert fds or stray, "the construction window held no descriptor to protect"
            states = {fd: _fd_state(fd, expected.get(fd)) for fd in [*fds, *stray]}
            for fd, state in states.items():
                if state == "open":
                    found = _fd_identity(fd)
                    assert found is not None
                    _RAW_DESCRIPTOR_CLEANUP.append((fd, found))
            assert set(states.values()) <= {"closed", "reused"}, states
            owner.close()
            assert _witness(lock) == "free", "a retained exception still pinned a lifetime descriptor"
            try:
                runtime.stop()
            except (RuntimeError, SlotIdentityRefused):
                pass


class TestInterruptedDescriptorCleanup:
    @needs_bwrap
    @pytest.mark.parametrize("mode", ["command", "assembly"])
    def test_one_interrupted_close_does_not_abandon_the_lifetime_descriptor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
    ):
        with _owned(tmp_path) as (owner, identity, pool, slot, spec):
            runtime = WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner)
            command = runtime.payload_command(["true"])
            fds = list(command.pass_fds)
            identities = {fd: _fd_identity(fd) for fd in fds}
            if mode == "assembly":
                command.close()
                fds.clear()
                identities.clear()

                def fail_assembly(*args: Any, **kwargs: Any) -> None:
                    frame = sys._getframe(1)
                    fds.extend(frame.f_locals["fds"])
                    identities.update({fd: _fd_identity(fd) for fd in fds})
                    raise RuntimeError("assembly failed")

                monkeypatch.setattr(runtime, "_bwrap_argv", fail_assembly)
            attempts: List[int] = []
            # Modeled inside the close composite (a Python stand-in for
            # ``close(2)``): the right is already taken when it fires.
            real_close = descriptor_custody_module._close

            def interrupted_close(fd: int) -> None:
                if fd in fds:
                    attempts.append(fd)
                real_close(fd)
                if fds and fd == fds[0]:
                    raise KeyboardInterrupt("first descriptor close interrupted")

            with monkeypatch.context() as patch:
                patch.setattr(descriptor_custody_module, "_close", interrupted_close)
                with pytest.raises(KeyboardInterrupt) as retained:
                    if mode == "command":
                        command.close()
                    else:
                        runtime.payload_command(["true"])
            # Register exact still-open descriptors for failed-parent teardown.
            for fd, expected in identities.items():
                if expected is not None and _fd_identity(fd) == expected:
                    _RAW_DESCRIPTOR_CLEANUP.append((fd, expected))
            assert all(_fd_state(fd, identities[fd]) in ("closed", "reused") for fd in fds)
            assert attempts == fds, "every descriptor is attempted once, none replayed"
            if mode == "assembly":
                # The cleanup's interruption outranks the ordinary assembly failure, which is its context as the
                # interpreter chained it - neither exception's chain rewritten, no ``from``.
                failure = retained.value.__context__
                assert type(failure) is RuntimeError and str(failure) == "assembly failed", retained.value
                assert retained.value.__cause__ is None and not retained.value.__suppress_context__
                assert failure.__cause__ is None and failure.__context__ is None
            command.close()
            owner.close()
            lock = _lock_file(pool)
            assert lock is not None
            assert _witness(lock) == "free", "retained cleanup diagnostics pinned the slot"
            runtime.stop()
