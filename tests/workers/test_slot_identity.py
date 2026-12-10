"""C1 — slot identity, exclusive ownership and descriptor-backed mounts.

Behavioral regressions for the two findings that path-only confinement
could not answer:

* a supervisor reaps an envelope and silently adopts whatever directory now
  occupies the slot (A replaced by a symlink to B, or B renamed onto A), and
* a payload command planned against A mounts B when the host pathname changes
  between planning and execution (including a cross-pool symlink redirect).

The identity is a pinned ``(st_dev, st_ino)`` set, not a pathname: replacement
is refused, a competitor process cannot take the slot, and the mount source is
the verified descriptor itself.  Wipes and cleanup operate through the pinned
descriptors and never follow a symlink, so a replaced cleanup path cannot
delete or chmod a victim.

Real bubblewrap is required only for the mount-identity/lifetime regressions:
those assertions are about a real sandbox's mounted inode, the descriptors an
inner payload can see, and the lifetime of an inherited lock descriptor.
Nothing here is mocked as mount proof; the ownership-only cases need no
sandbox at all.

Mount descriptors belong to the ``PayloadCommand`` that names them: closing a
command releases this process's copies (bounded descriptor use) while a
sandbox already launched with them keeps the sandbox-lifetime lock — a
regular pool-local file keyed by the slot inode, never a directory
descriptor — through its inherited ``--sync-fd`` copy.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from dataclasses import replace
from typing import Iterator
from pathlib import Path

import pytest

from src.workers.contracts import (
    REQUIRED_XDG_ROOTS,
    WorkerLease,
    WorkerRefusal,
    WorkerRefusalReason,
    WorkerSpec,
)
from src.workers.runtime import (
    RUNTIME_IDENTITY,
    ConfinementRefused,
    EnvelopeReceipt,
    ReapReceipt,
    WorkerRuntime,
)
import src.workers.descriptor_custody as descriptor_custody_module
from src.workers.descriptor_custody import CustodyRoot
import src.workers.slot_identity as slot_identity_module
from src.workers.slot_identity import (
    IDENTITY_REFUSED,
    META_DIRNAME,
    OWNERSHIP_REFUSED,
    SLOT_PIN,
    SlotIdentityRefused,
    SlotOwnership,
    freeze_declaration,
    pool_declaration,
    refuse_symlinked_pool,
)
from src.workers.sandbox_birth import GatedPopen, run_gated
from src.workers.supervisor import Supervisor, WorkerObservation

_REPO_ROOT = Path(__file__).resolve().parents[2]

#: Every runtime this module built, reaped by handle at teardown: a runtime
#: that planned an envelope owns a read-only import layer, and ``stop()`` (or
#: the runtime's own finalizer, which a tracked reference prevents) is the only
#: cleanup that may release it.
_OWNED_RUNTIMES: list["WorkerRuntime"] = []


def _own(runtime: "WorkerRuntime") -> "WorkerRuntime":
    _OWNED_RUNTIMES.append(runtime)
    return runtime


@pytest.fixture(autouse=True)
def owned_runtimes() -> Iterator[None]:
    """Stop, by handle, every envelope this module created and left running."""
    try:
        yield
    finally:
        owned, _OWNED_RUNTIMES[:] = list(_OWNED_RUNTIMES), []
        for runtime in owned:
            try:
                runtime.stop()
            except (RuntimeError, SlotIdentityRefused):
                pass

_INTERPRETER = os.path.realpath(sys.executable)
_BWRAP = shutil.which("bwrap", path="/usr/bin:/bin")

needs_bwrap = pytest.mark.skipif(
    _BWRAP is None,
    reason="the mount-identity and descriptor-lifetime regressions need real bubblewrap",
)


# ── Helpers ───────────────────────────────────────────────────────────────


def _layout(
    tmp_path: Path,
    *,
    pool_name: str = "pool",
    slot_id: str = "slot-1",
    display: str = ":187",
) -> tuple[Path, Path, WorkerSpec]:
    """A declared pool (created) and slot (not created) with every root named."""
    pool = tmp_path / pool_name
    pool.mkdir(parents=True, exist_ok=True)
    slot = pool / slot_id
    spec = WorkerSpec(
        slot_id=slot_id,
        runtime=RUNTIME_IDENTITY,
        display=display,
        bus_address=f"unix:path={slot / 'runtime_dir' / 'session-bus'}",
        xdg_roots={name: str(slot / name) for name in REQUIRED_XDG_ROOTS},
        app_identity="python3 -I -S",
        fixture_set="",
        clipboard="x11-display",
        artifact_root=str(slot / "artifacts"),
        policy_context="policy-under-test",
    )
    return pool, slot, spec


@contextlib.contextmanager
def _owned(
    tmp_path: Path,
    *,
    pool_name: str = "pool",
    slot_id: str = "slot-1",
):
    """One exclusive authority over a fresh, fully pinned slot."""
    pool, slot, spec = _layout(tmp_path, pool_name=pool_name, slot_id=slot_id)
    owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
    identity = owner.establish(create=True)
    try:
        yield owner, identity, pool, slot, spec
    finally:
        owner.close()


def _pins(identity) -> dict[str, tuple[str, int, int]]:
    return {item.name: (item.path, item.st_dev, item.st_ino) for item in identity.paths}


def _spec_for(slot: Path) -> WorkerSpec:
    """One declaration usable at arbitrary real locations."""
    return WorkerSpec(
        slot_id="slot-1", runtime=RUNTIME_IDENTITY, display=":187",
        bus_address=f"unix:path={slot / 'runtime_dir' / 'session-bus'}",
        xdg_roots={name: str(slot / name) for name in REQUIRED_XDG_ROOTS},
        app_identity="python3 -I -S", fixture_set="", clipboard="x11-display",
        artifact_root=str(slot / "artifacts"), policy_context="policy-under-test",
    )


def _rename_exchange(first: Path, second: Path) -> None:
    """Real atomic exchange; unexpected filesystem failures fail the regression."""
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        pytest.skip("libc does not expose renameat2")
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    if renameat2(-100, os.fsencode(first), -100, os.fsencode(second), 2) != 0:
        error = ctypes.get_errno()
        if error in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL):
            pytest.skip(f"renameat2(RENAME_EXCHANGE) unsupported: {os.strerror(error)}")
        raise OSError(error, os.strerror(error))


def _directory_locked(path: Path) -> bool:
    """Probe with an independent open description, never a duplicate of the owner."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EACCES):
                raise
            return True
        return False
    finally:
        os.close(fd)


def _refused(exc: pytest.ExceptionInfo[SlotIdentityRefused], prefix: str) -> str:
    message = str(exc.value)
    assert message.startswith(prefix), message
    return message


def _tree(root: Path) -> dict[str, tuple]:
    """Every entry below ``root`` without following symlinks: type, mode, bytes."""
    snapshot: dict[str, tuple] = {}
    for current, _dirs, files in os.walk(root, followlinks=False):
        base = Path(current)
        st = os.lstat(base)
        snapshot[str(base.relative_to(root)) or "."] = ("dir", stat.S_IMODE(st.st_mode))
        for name in files:
            path = base / name
            st = os.lstat(path)
            data = None
            if stat.S_ISREG(st.st_mode):
                data = path.read_bytes()
            snapshot[str(path.relative_to(root))] = (
                stat.S_IFMT(st.st_mode),
                stat.S_IMODE(st.st_mode),
                data,
            )
    return snapshot


class _FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeRuntime:
    """A supervisor-seam runtime: no sandbox, real slot authority assertions."""

    def __init__(
        self,
        spec: WorkerSpec,
        *,
        entered: threading.Event | None = None,
        release: threading.Event | None = None,
    ) -> None:
        self.spec = spec
        self.entered = entered
        self.release = release
        self.bound: list[SlotOwnership] = []
        self.starts = 0
        self.stops = 0
        self.revokes = 0
        self.runs = 0
        self.stopped = False

    def bind_ownership(self, ownership: SlotOwnership) -> None:
        if self.starts or self.stopped:
            raise RuntimeError("runtime already began")
        self.bound.append(ownership)

    def start(self, *, readiness_timeout: float = 10.0) -> EnvelopeReceipt:
        self.starts += 1
        return EnvelopeReceipt(
            runtime=RUNTIME_IDENTITY,
            display=self.spec.display,
            readiness_ms=1.0,
            ready=True,
            detail="ok",
            isolation_backend="bwrap",
            isolation_proven=True,
            identity=self.bound[-1].evidence() if self.bound else {},
        )

    def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
        if self.stopped:
            raise RuntimeError("envelope already stopped")
        self.stopped = True
        self.stops += 1
        return ReapReceipt(display=self.spec.display, xvfb_killed=True, bus_killed=True)

    def revoke(self, *, timeout: float = 5.0) -> ReapReceipt:
        self.revokes += 1
        return ReapReceipt(display=self.spec.display, xvfb_killed=True, bus_killed=True)

    def liveness_refusal(self) -> str | None:
        return None

    def confinement_refusal(self) -> str | None:
        return None

    def payload_env(self, extra=None) -> dict[str, str]:
        return dict(extra or {})

    def payload_command(self, argv, launch_class="M5") -> list[str]:
        return list(argv)

    def run(self, argv, *, timeout, extra_env=None) -> subprocess.CompletedProcess:
        self.runs += 1
        if self.entered is not None:
            self.entered.set()
        if self.release is not None:
            assert self.release.wait(timeout + 5.0)
        return subprocess.CompletedProcess(list(argv), 0, stdout="ok", stderr="")


def _supervisor(
    pool: Path,
    spec: WorkerSpec,
    *,
    entered: threading.Event | None = None,
    release: threading.Event | None = None,
    wiper=None,
):
    created: list[_FakeRuntime] = []

    def factory(worker_spec: WorkerSpec) -> _FakeRuntime:
        runtime = _FakeRuntime(worker_spec, entered=entered, release=release)
        created.append(runtime)
        return runtime

    supervisor = Supervisor(
        [spec],
        pool=pool,
        clock=_FakeClock(),
        runtime_factory=factory,
        wiper=wiper,
    )
    return supervisor, created


def _state(supervisor: Supervisor) -> dict:
    rows = supervisor.slot_states()
    assert len(rows) == 1
    return rows[0]


_COMPETITOR_SCRIPT = r"""
import json, sys
from src.workers.contracts import WorkerSpec
from src.workers.descriptor_custody import CustodyRoot
from src.workers.slot_identity import SlotIdentityRefused, SlotOwnership

spec = WorkerSpec.from_dict(json.loads(sys.argv[1]))
try:
    owner = SlotOwnership.acquire(spec, pool=sys.argv[2], custody=CustodyRoot("competitor"))
except SlotIdentityRefused as exc:
    print(json.dumps({"refused": str(exc)}))
    raise SystemExit(0)
identity = owner.verify()
print(json.dumps({
    "slot_root": identity.slot_root,
    "paths": [[p.name, p.path, p.st_dev, p.st_ino] for p in identity.paths],
}))
owner.close()
"""


def _run_competitor(spec: WorkerSpec, pool: Path | str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", "-c", _COMPETITOR_SCRIPT, json.dumps(spec.to_dict()), str(pool)],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )


# ── Identity replacement ──────────────────────────────────────────────────


class TestSlotReplacementRefused:
    def test_replaced_slot_refuses_verify_establish_fds_and_wipe(self, tmp_path):
        with _owned(tmp_path) as (owner, identity, _pool, slot, spec):
            original_pin = identity.pinned(SLOT_PIN)
            assert original_pin is not None
            original = slot.with_name(slot.name + "-A")
            slot.rename(original)
            slot.mkdir()
            replacement_marker = slot / "marker"
            replacement_marker.write_text("replacement-B\n")
            replacement_marker.chmod(0o751)

            with pytest.raises(SlotIdentityRefused) as caught:
                owner.verify()
            _refused(caught, IDENTITY_REFUSED)

            # Idempotent establishment must not adopt the replacement either.
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.establish(create=True)
            _refused(caught, IDENTITY_REFUSED)
            assert not (slot / "home_dir").exists()

            for operation in (lambda: owner.dir_fd(SLOT_PIN), owner.wipe_roots):
                with pytest.raises(SlotIdentityRefused) as caught:
                    operation()
                _refused(caught, IDENTITY_REFUSED)

            assert replacement_marker.read_text() == "replacement-B\n"
            assert stat.S_IMODE(replacement_marker.stat().st_mode) == 0o751
            assert (original / "marker").exists() is False
            owner.close()

            # A later authority (a new claim after release) reads the record
            # and must keep refusing the replacement, not adopt it.
            with pytest.raises(SlotIdentityRefused) as caught:
                SlotOwnership.acquire(spec, pool=_pool, custody=CustodyRoot("test caller"))
            _refused(caught, IDENTITY_REFUSED)
            assert replacement_marker.read_text() == "replacement-B\n"

    def test_cross_pool_symlink_redirection_refuses_and_spares_victim(self, tmp_path):
        with _owned(tmp_path, pool_name="pool-a") as (
            owner,
            identity,
            pool,
            slot,
            spec,
        ):
            original_pin = identity.pinned(SLOT_PIN)
            (slot / "marker").write_text("authorized-A\n")

            victim_pool = tmp_path / "pool-b"
            victim_slot = victim_pool / "slot-1"
            victim_slot.mkdir(parents=True)
            (victim_slot / "marker").write_text("victim-B\n")
            (victim_slot / "keep").write_text("keep-me\n")
            (victim_slot / "keep").chmod(0o640)
            victim_before = _tree(victim_slot)

            original = slot.with_name(slot.name + "-A")
            slot.rename(original)
            slot.symlink_to(victim_slot, target_is_directory=True)

            with pytest.raises(SlotIdentityRefused) as caught:
                owner.verify()
            _refused(caught, IDENTITY_REFUSED)
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.root_fd("home_dir")
            _refused(caught, IDENTITY_REFUSED)
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.wipe_roots()
            _refused(caught, IDENTITY_REFUSED)

            assert _tree(victim_slot) == victim_before
            assert (victim_slot / "witness").exists() is False
            assert (original / "marker").read_text() == "authorized-A\n"
            assert (original_pin.st_dev, original_pin.st_ino) == (
                os.stat(original).st_dev,
                os.stat(original).st_ino,
            )
            owner.close()

            with pytest.raises(SlotIdentityRefused) as caught:
                SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
            _refused(caught, IDENTITY_REFUSED)
            assert _tree(victim_slot) == victim_before


class TestSymlinkedDeclarationRefused:
    def test_a_slot_declared_through_a_symlink_is_refused(self, tmp_path):
        pool = tmp_path / "pool"
        real = pool / "slot-real"
        for name in REQUIRED_XDG_ROOTS:
            (real / name).mkdir(parents=True, exist_ok=True)
        (real / "artifacts").mkdir()
        link = pool / "slot-1"
        link.symlink_to(real, target_is_directory=True)
        spec = WorkerSpec(
            slot_id="slot-1", runtime=RUNTIME_IDENTITY, display=":187",
            bus_address=f"unix:path={link / 'runtime_dir' / 'session-bus'}",
            xdg_roots={name: str(link / name) for name in REQUIRED_XDG_ROOTS},
            app_identity="python3 -I -S", fixture_set="", clipboard="x11-display",
            artifact_root=str(link / "artifacts"), policy_context="policy-under-test",
        )
        with pytest.raises(SlotIdentityRefused) as caught:
            SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        _refused(caught, IDENTITY_REFUSED)
        # Canonicalizing the link would have frozen the target as if declared.
        assert not (pool / META_DIRNAME).exists()

    def test_a_root_declared_through_a_symlink_is_refused(self, tmp_path):
        pool = tmp_path / "pool"
        slot = pool / "slot-1"
        for name in REQUIRED_XDG_ROOTS:
            (slot / name).mkdir(parents=True, exist_ok=True)
        (slot / "artifacts").mkdir()
        real = tmp_path / "elsewhere-data"
        real.mkdir()
        (slot / "data_dir").rmdir()
        (slot / "data_dir").symlink_to(real, target_is_directory=True)
        spec = WorkerSpec(
            slot_id="slot-1", runtime=RUNTIME_IDENTITY, display=":187",
            bus_address=f"unix:path={slot / 'runtime_dir' / 'session-bus'}",
            xdg_roots={name: str(slot / name) for name in REQUIRED_XDG_ROOTS},
            app_identity="python3 -I -S", fixture_set="", clipboard="x11-display",
            artifact_root=str(slot / "artifacts"), policy_context="policy-under-test",
        )
        with pytest.raises(SlotIdentityRefused) as caught:
            SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        _refused(caught, IDENTITY_REFUSED)
        assert not (pool / META_DIRNAME).exists()
        assert list(real.iterdir()) == []


class TestInitialIdentityContinuity:
    @pytest.mark.parametrize("target", ["pool", "slot", "runtime_dir"])
    @pytest.mark.parametrize("exchange", [False, True], ids=["no-exchange", "real-exchange"])
    def test_shape_to_metadata_keeps_initial_identity(self, tmp_path, monkeypatch, target, exchange):
        """The sealed seam: exchange after shape validation, before any slot lock."""
        pool, slot, spec = _layout(tmp_path)
        for name in (*REQUIRED_XDG_ROOTS, "artifacts"):
            (slot / name).mkdir(parents=True)
        victim = tmp_path / "victim"
        victim_slot = victim / slot.name if target == "pool" else victim
        if target in ("pool", "slot"):
            for name in (*REQUIRED_XDG_ROOTS, "artifacts"):
                (victim_slot / name).mkdir(parents=True)
        else:
            victim.mkdir()
        (victim / "marker").write_text("untouched victim\n")
        victim_before = _tree(victim)
        changed = pool if target == "pool" else slot if target == "slot" else slot / target
        initial = os.stat(slot)
        initial_identity = (initial.st_dev, initial.st_ino)
        original_meta = SlotOwnership._open_meta
        original_flock = SlotOwnership._flock_slot_fd
        locked = []
        seam = []

        def scheduled_meta(pool_fd, *, create, custody):
            if exchange:
                _rename_exchange(changed, victim)
            seam.append(True)
            return original_meta(pool_fd, create=create, custody=custody)

        def observed_flock(entry, declaration, holder):
            st = os.fstat(entry.fd)
            locked.append((st.st_dev, st.st_ino))
            return original_flock(entry, declaration, holder)

        monkeypatch.setattr(SlotOwnership, "_open_meta", staticmethod(scheduled_meta))
        monkeypatch.setattr(SlotOwnership, "_flock_slot_fd", staticmethod(observed_flock))
        owner = None
        live_fds = _fd_count()
        try:
            if exchange:
                with pytest.raises(SlotIdentityRefused) as caught:
                    owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
                    owner.establish(create=True)
                _refused(caught, IDENTITY_REFUSED)
                original_pool = victim if target == "pool" else pool
                assert not list((original_pool / META_DIRNAME).glob("slot-*.json"))
                victim_now = changed
                wrong_slot = changed / slot.name if target == "pool" else changed
                assert not _directory_locked(wrong_slot)
            else:
                owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
                identity = owner.establish(create=True)
                pin = identity.pinned(SLOT_PIN)
                assert (pin.st_dev, pin.st_ino) == initial_identity
                assert locked == [initial_identity]
                assert _directory_locked(slot)
                record = json.loads(Path(owner.evidence()["record"]).read_text())
                assert record["version"] == 2
                recorded = next(item for item in record["paths"] if item["name"] == SLOT_PIN)
                assert (recorded["st_dev"], recorded["st_ino"]) == initial_identity
                assert (pool / META_DIRNAME / f"inode-{initial.st_dev}-{initial.st_ino}.lock").is_file()
                (slot / "home_dir" / "owned").write_text("legitimate mutation\n")
                assert owner.wipe_roots(names=["home_dir"]) == []
                assert not (slot / "home_dir" / "owned").exists()
                victim_now = victim
            assert seam == [True]
            assert all(item == initial_identity for item in locked)
            assert _tree(victim_now) == victim_before
            assert not _directory_locked(victim_now)
        finally:
            if owner is not None:
                owner.close()
            if exchange and seam:
                _rename_exchange(changed, victim)
        # "No leak" is no growth: a foreign object's finalizer may close a descriptor meanwhile.
        assert _fd_count() <= live_fds

    def test_exchange_at_flock_locks_only_initial_inode_and_never_records_victim(
        self, tmp_path, monkeypatch,
    ):
        pool, slot, spec = _layout(tmp_path)
        slot.mkdir()
        victim = tmp_path / "victim"
        victim.mkdir()
        (victim / "marker").write_text("not owned\n")
        before = _tree(victim)
        initial, foreign = os.stat(slot), os.stat(victim)
        original = SlotOwnership._flock_slot_fd
        seam = []

        def exchange_then_lock(entry, declaration, holder):
            _rename_exchange(slot, victim)
            seam.append(True)
            st = os.fstat(entry.fd)
            assert (st.st_dev, st.st_ino) == (initial.st_dev, initial.st_ino)
            original(entry, declaration, holder)
            assert _directory_locked(victim)  # initial inode moved here
            assert not _directory_locked(slot)  # victim now at the declared name

        monkeypatch.setattr(SlotOwnership, "_flock_slot_fd", staticmethod(exchange_then_lock))
        owner = None
        try:
            owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.establish(create=True)
            _refused(caught, IDENTITY_REFUSED)
            assert seam == [True]
            assert owner.evidence()["identity"] is None
            assert not list((pool / META_DIRNAME).glob("slot-*.json"))
            assert (pool / META_DIRNAME / f"inode-{initial.st_dev}-{initial.st_ino}.lock").is_file()
            assert not (pool / META_DIRNAME / f"inode-{foreign.st_dev}-{foreign.st_ino}.lock").exists()
            assert _tree(slot) == before
            assert not _directory_locked(slot)
            assert _directory_locked(victim)
            with pytest.raises(SlotIdentityRefused):
                owner.wipe_roots()
        finally:
            if owner is not None:
                owner.close()
            if seam:
                _rename_exchange(slot, victim)
        assert not _directory_locked(slot)
        assert _tree(victim) == before

    def test_an_existing_slot_without_roots_keeps_its_initial_identity_across_the_metadata_seam(
        self, tmp_path, monkeypatch,
    ):
        """With no held root to disagree, only the held slot descriptor can refuse the exchange."""
        pool, slot, spec = _layout(tmp_path)
        slot.mkdir()
        victim = tmp_path / "victim"
        victim.mkdir()
        (victim / "marker").write_text("untouched victim\n")
        before = _tree(victim)
        initial = os.stat(slot)
        original_meta = SlotOwnership._open_meta
        original_flock = SlotOwnership._flock_slot_fd
        locked = []
        seam = []

        def scheduled_meta(pool_fd, *, create, custody):
            _rename_exchange(slot, victim)
            seam.append(True)
            return original_meta(pool_fd, create=create, custody=custody)

        def observed_flock(entry, declaration, holder):
            st = os.fstat(entry.fd)
            locked.append((st.st_dev, st.st_ino))
            return original_flock(entry, declaration, holder)

        monkeypatch.setattr(SlotOwnership, "_open_meta", staticmethod(scheduled_meta))
        monkeypatch.setattr(SlotOwnership, "_flock_slot_fd", staticmethod(observed_flock))
        owner = None
        try:
            with pytest.raises(SlotIdentityRefused) as caught:
                owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
                owner.establish(create=True)
            _refused(caught, IDENTITY_REFUSED)
            assert seam == [True]
            # Whatever was locked, it was never the directory now at the declared name.
            assert all(item == (initial.st_dev, initial.st_ino) for item in locked)
            assert not list((pool / META_DIRNAME).glob("slot-*.json"))
            assert _tree(slot) == before
            assert not _directory_locked(slot)
        finally:
            if owner is not None:
                owner.close()
            if seam:
                _rename_exchange(slot, victim)
        assert _tree(victim) == before

    def test_missing_slot_cannot_adopt_a_directory_appearing_after_validation(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            slot.mkdir()
            (slot / "marker").write_text("late directory\n")
            before = _tree(slot)
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.establish(create=True)
            _refused(caught, IDENTITY_REFUSED)
            assert _tree(slot) == before
            assert not _directory_locked(slot)
            assert not list((pool / META_DIRNAME).glob("slot-*.json"))
        finally:
            owner.close()


class TestAtomicCreation:
    """A directory this authority creates is held before it is named, or judged after it is opened."""

    @staticmethod
    def _stage_names(pool: Path) -> list[str]:
        return sorted(
            item.name for item in (pool / META_DIRNAME).iterdir() if item.name.startswith("stage-")
        )

    def test_slot_is_published_from_the_staged_inode_already_held_and_locked(
        self, tmp_path, monkeypatch,
    ):
        pool, slot, spec = _layout(tmp_path)
        observed: dict = {}
        real = slot_identity_module.rename_noreplace

        def observing(old_dir_fd, old, new_dir_fd, new):
            staged = pool / META_DIRNAME / old
            st = staged.stat()
            observed["inode"] = (st.st_dev, st.st_ino)
            observed["name_was_free"] = not os.path.lexists(slot)
            observed["locked_before_it_had_a_name"] = _directory_locked(staged)
            observed["layout"] = sorted(item.name for item in staged.iterdir())
            real(old_dir_fd, old, new_dir_fd, new)

        monkeypatch.setattr(slot_identity_module, "rename_noreplace", observing)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            identity = owner.establish(create=True)
            pin = identity.pinned(SLOT_PIN)
            published = slot.stat()
            assert (pin.st_dev, pin.st_ino) == observed["inode"] == (published.st_dev, published.st_ino)
            assert observed["name_was_free"] and observed["locked_before_it_had_a_name"]
            assert observed["layout"] == sorted([*REQUIRED_XDG_ROOTS, "artifacts"])
            assert _directory_locked(slot)
            assert (slot / "runtime_dir" / "x11").is_dir()
            assert self._stage_names(pool) == []
            recorded = json.loads(Path(owner.evidence()["record"]).read_text())
            assert next(
                item for item in recorded["paths"] if item["name"] == SLOT_PIN
            )["st_ino"] == published.st_ino
        finally:
            owner.close()

    @pytest.mark.parametrize("appearing", ["empty-dir", "populated-dir", "symlink", "file"])
    def test_a_slot_name_appearing_before_publication_is_refused_never_adopted(
        self, tmp_path, monkeypatch, appearing,
    ):
        pool, slot, spec = _layout(tmp_path)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "marker").write_text("not this authority's\n")
        elsewhere_before = _tree(elsewhere)
        real = slot_identity_module.rename_noreplace

        def with_late_name(old_dir_fd, old, new_dir_fd, new):
            if appearing == "empty-dir":
                slot.mkdir()
            elif appearing == "populated-dir":
                slot.mkdir()
                (slot / "marker").write_text("late directory\n")
            elif appearing == "symlink":
                slot.symlink_to(elsewhere, target_is_directory=True)
            else:
                slot.write_text("late file\n")
            real(old_dir_fd, old, new_dir_fd, new)

        monkeypatch.setattr(slot_identity_module, "rename_noreplace", with_late_name)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.establish(create=True)
            _refused(caught, IDENTITY_REFUSED)
            assert os.path.lexists(slot)
            if appearing == "symlink":
                assert os.readlink(slot) == str(elsewhere)
            elif appearing == "file":
                assert slot.read_text() == "late file\n"
            else:
                assert not _directory_locked(slot)
                assert sorted(item.name for item in slot.iterdir()) == (
                    ["marker"] if appearing == "populated-dir" else []
                )
            assert _tree(elsewhere) == elsewhere_before
            assert not list((pool / META_DIRNAME).glob("slot-*.json"))
            assert self._stage_names(pool) == []
        finally:
            owner.close()

    @staticmethod
    def _without_rename_noreplace(monkeypatch, at_call=None):
        """A renameat2 that answers EINVAL to RENAME_NOREPLACE, as a WSL drive mount does."""

        class Unsupported:
            def __call__(self, *args):
                if at_call is not None:
                    at_call()
                ctypes.set_errno(errno.EINVAL)
                return -1

        monkeypatch.setattr(slot_identity_module, "_renameat2_function", lambda: Unsupported())

    def test_missing_no_replace_refuses_an_absent_slot_without_publication(
        self, tmp_path, monkeypatch,
    ):
        pool, slot, spec = _layout(tmp_path)
        self._without_rename_noreplace(monkeypatch)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            with pytest.raises(SlotIdentityRefused, match=IDENTITY_REFUSED) as failure:
                owner.establish(create=True)
            assert isinstance(failure.value.__cause__, OSError)
            assert failure.value.__cause__.errno == errno.EINVAL
            assert not os.path.lexists(slot)
            assert not list((pool / META_DIRNAME).glob("slot-*.json"))
            assert self._stage_names(pool) == []
        finally:
            owner.close()

    @pytest.mark.parametrize("appearing", ["empty-dir", "populated-dir", "symlink", "file"])
    def test_without_rename_noreplace_a_name_present_at_publication_is_refused(
        self, tmp_path, monkeypatch, appearing,
    ):
        pool, slot, spec = _layout(tmp_path)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "marker").write_text("not this authority's\n")
        elsewhere_before = _tree(elsewhere)

        def late_name():
            if appearing == "empty-dir":
                slot.mkdir()
            elif appearing == "populated-dir":
                slot.mkdir()
                (slot / "marker").write_text("late directory\n")
            elif appearing == "symlink":
                slot.symlink_to(elsewhere, target_is_directory=True)
            else:
                slot.write_text("late file\n")

        self._without_rename_noreplace(monkeypatch, late_name)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.establish(create=True)
            _refused(caught, IDENTITY_REFUSED)
            assert os.path.lexists(slot)
            if appearing == "symlink":
                assert os.readlink(slot) == str(elsewhere)
            elif appearing == "file":
                assert slot.read_text() == "late file\n"
            else:
                assert sorted(item.name for item in slot.iterdir()) == (
                    ["marker"] if appearing == "populated-dir" else []
                )
                assert not _directory_locked(slot)
            assert _tree(elsewhere) == elsewhere_before
            assert not list((pool / META_DIRNAME).glob("slot-*.json"))
            assert self._stage_names(pool) == []
        finally:
            owner.close()

    def test_a_pool_component_exchanged_for_a_populated_directory_is_not_adopted(
        self, tmp_path, monkeypatch,
    ):
        outer = tmp_path / "missing"
        pool = outer / "deeper" / "pool"
        victim = tmp_path / "victim"
        victim.mkdir()
        (victim / "marker").write_text("someone else's directory\n")
        before = _tree(victim)
        spec = _spec_for(pool / "slot-1")
        # Custody opens through its own C binding; the schedule runs before it.
        real_open = descriptor_custody_module._open
        opens_of_the_component = []
        fired = []

        def exchange_when_the_new_component_is_opened(path, flags, mode=0o777, *, dir_fd=None):
            if path == "deeper" and dir_fd is not None:
                opens_of_the_component.append(True)
                # The first open finds nothing (the directory is then made);
                # the second is the open of what was just created.
                if len(opens_of_the_component) == 2:
                    fired.append(True)
                    _rename_exchange(outer / "deeper", victim)
            return real_open(path, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(descriptor_custody_module, "_open", exchange_when_the_new_component_is_opened)
        with pytest.raises(SlotIdentityRefused) as caught:
            SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        monkeypatch.undo()
        assert fired == [True], "the exchange schedule did not execute"
        assert "not empty" in _refused(caught, IDENTITY_REFUSED)
        # The exchanged-in populated directory now sits at the new component's
        # name; nothing may have been created inside it.
        assert _tree(outer / "deeper") == before

    def test_pool_components_are_created_private_and_adopted_when_nothing_is_exchanged(self, tmp_path):
        pool = tmp_path / "missing" / "deeper" / "pool"
        owner = SlotOwnership.acquire(_spec_for(pool / "slot-1"), pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            owner.establish(create=True)
            for part in (tmp_path / "missing", tmp_path / "missing" / "deeper", pool):
                assert stat.S_IMODE(part.stat().st_mode) == 0o700
        finally:
            owner.close()

    def test_a_metadata_directory_that_is_not_empty_when_created_is_not_adopted(
        self, tmp_path, monkeypatch,
    ):
        pool, slot, spec = _layout(tmp_path)
        real = slot_identity_module.mkdir_at

        def created_already_populated(dir_fd, name, mode=0o700):
            created = real(dir_fd, name, mode)
            if name == META_DIRNAME and created:
                (pool / META_DIRNAME / "slot-forged.json").write_text("{}")
            return created

        monkeypatch.setattr(slot_identity_module, "mkdir_at", created_already_populated)
        with pytest.raises(SlotIdentityRefused) as caught:
            SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        assert "not empty" in _refused(caught, IDENTITY_REFUSED)
        assert not slot.exists()

    def test_a_root_missing_from_an_existing_slot_is_created_empty_and_pinned(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        for name in ("home_dir", "config_dir"):
            (slot / name).mkdir(parents=True)
        (slot / "home_dir" / "kept").write_text("pre-existing root content\n")
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            identity = owner.establish(create=True)
            assert (slot / "home_dir" / "kept").read_text() == "pre-existing root content\n"
            for name in ("data_dir", "cache_dir", "runtime_dir", "artifacts"):
                assert (slot / name).is_dir()
                assert identity.pinned(name if name != "artifacts" else "artifact_root").st_ino == (
                    slot / name
                ).stat().st_ino
        finally:
            owner.close()

    def test_a_crashed_creation_of_this_slot_leaves_nothing_after_the_next_acquisition(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        first = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        key = Path(first.evidence()["record"]).stem[len("slot-"):]
        first.close()
        mine = pool / META_DIRNAME / f"stage-{key}-{'a' * 32}"
        (mine / "home_dir").mkdir(parents=True)
        another_slots = pool / META_DIRNAME / f"stage-{'b' * 32}-{'c' * 32}"
        another_slots.mkdir()
        second = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            assert not mine.exists()
            assert another_slots.is_dir()
        finally:
            second.close()

    def test_a_declaration_with_a_nul_byte_is_a_typed_refusal(self, tmp_path):
        with pytest.raises(SlotIdentityRefused) as caught:
            pool_declaration(str(tmp_path / "pool") + "\0")
        assert "NUL" in _refused(caught, IDENTITY_REFUSED)

    def test_a_directory_holding_foreign_content_at_the_metadata_name_is_not_adopted(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        planted = pool / META_DIRNAME
        (planted / "home_dir").mkdir(parents=True)
        (planted / "owner-marker").write_text("a victim's directory, not a record store\n")
        planted.chmod(0o700)
        before = _tree(planted)
        with pytest.raises(SlotIdentityRefused) as caught:
            SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        assert "not identity records" in _refused(caught, IDENTITY_REFUSED)
        assert _tree(planted) == before
        assert not slot.exists()

    def test_a_metadata_name_exchanged_after_adoption_refuses_and_leaves_the_replacement_alone(
        self, tmp_path,
    ):
        pool, slot, spec = _layout(tmp_path)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            owner.establish(create=True)
            replacement = tmp_path / "replacement"
            replacement.mkdir()
            (replacement / "slot-forged.json").write_text("{}")
            replacement.chmod(0o700)
            before = _tree(replacement)
            _rename_exchange(pool / META_DIRNAME, replacement)
            try:
                with pytest.raises(SlotIdentityRefused) as caught:
                    owner.verify()
                assert "slot identity directory" in _refused(caught, IDENTITY_REFUSED)
                assert _tree(pool / META_DIRNAME) == before
            finally:
                _rename_exchange(pool / META_DIRNAME, replacement)
        finally:
            owner.close()

    @pytest.mark.parametrize("victim_content", ["populated", "empty"])
    def test_a_staging_directory_exchanged_before_publication_is_not_published_or_removed(
        self, tmp_path, monkeypatch, victim_content,
    ):
        pool, slot, spec = _layout(tmp_path)
        victim = tmp_path / "victim"
        victim.mkdir()
        if victim_content == "populated":
            (victim / "marker").write_text("not this authority's staging directory\n")
        victim.chmod(0o700)
        before = _tree(victim)
        original = SlotOwnership._flock_slot_fd
        fired = []

        def lock_then_exchange(entry, declaration, holder):
            original(entry, declaration, holder)
            staged = next((pool / META_DIRNAME).glob("stage-*"))
            fired.append(staged)
            _rename_exchange(staged, victim)

        monkeypatch.setattr(SlotOwnership, "_flock_slot_fd", staticmethod(lock_then_exchange))
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.establish(create=True)
            _refused(caught, IDENTITY_REFUSED)
            assert len(fired) == 1, "the exchange schedule did not execute"
            assert not os.path.lexists(slot)
            # The victim now stands at the staging name, untouched and not removed.
            assert _tree(fired[0]) == before
            # The directory this authority created stands where the victim was,
            # outside the metadata root. Removal is confined to that root, so
            # the roots it made there stay as it made them - directories only,
            # no file in any of them - and nothing else is added or removed.
            assert sorted(item.name for item in victim.iterdir()) == sorted([*REQUIRED_XDG_ROOTS, "artifacts"])
            for current, directories, files in os.walk(victim):
                assert files == [], (current, files)
                assert not any(os.path.islink(os.path.join(current, name)) for name in directories)
        finally:
            owner.close()

    def test_a_record_write_that_fails_leaves_no_temporary_name(self, tmp_path, monkeypatch):
        pool, slot, spec = _layout(tmp_path)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            def failing_fsync(fd):
                raise OSError(errno.EIO, "injected write failure")

            with monkeypatch.context() as patch:
                patch.setattr(os, "fsync", failing_fsync)
                with pytest.raises(OSError):
                    owner.establish(create=True)
            assert [item.name for item in (pool / META_DIRNAME).iterdir() if ".tmp-" in item.name] == []
        finally:
            owner.close()


class TestInterruptedAuthorityClose:
    @pytest.mark.parametrize("after_syscall", [False, True], ids=["before-close", "after-close-fd-reused"])
    def test_remaining_descriptors_close_without_retrying_an_uncertain_number(
        self, tmp_path, monkeypatch, after_syscall,
    ):
        pool, _slot, spec = _layout(tmp_path)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        owner.establish(create=True)
        victim = owner._slot_lock_fd
        assert victim is not None
        owned = [
            *owner._lock_fds, victim,
            *(() if owner._lifetime_lock_fd is None else (owner._lifetime_lock_fd,)),
            *owner._dir_fds.values(), owner._meta_fd, owner._pool_fd,
        ]
        original_identity = os.fstat(victim)
        sentinel_path = tmp_path / "sentinel"
        sentinel_path.write_bytes(b"not authority")
        sentinel = os.open(sentinel_path, os.O_RDONLY)
        sentinel_identity = os.fstat(sentinel)
        # The modeled interruption lands inside the close composite itself (a
        # Python stand-in for ``close(2)``), where production code has no
        # check point: the right is already taken when it fires.
        real_close = descriptor_custody_module._close
        attempts = []

        def interrupted_close(fd):
            attempts.append(fd)
            if fd == victim:
                if after_syscall:
                    real_close(fd)
                    os.dup2(sentinel, victim)
                raise KeyboardInterrupt("authority close interrupted")
            real_close(fd)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(descriptor_custody_module, "_close", interrupted_close)
                with pytest.raises(KeyboardInterrupt):
                    owner.close()
            assert sorted(attempts) == sorted(owned)
            assert len(attempts) == len(set(attempts))
            for fd in owned:
                if fd != victim:
                    with pytest.raises(OSError):
                        os.fstat(fd)
            with pytest.raises(SlotIdentityRefused, match="authority release incomplete"):
                owner.close()
            with pytest.raises(SlotIdentityRefused):
                owner.dup_sync_fd(CustodyRoot("refused duplicate"))
            expected = sentinel_identity if after_syscall else original_identity
            remaining = os.fstat(victim)
            assert (remaining.st_dev, remaining.st_ino) == (expected.st_dev, expected.st_ino)
            if after_syscall:
                assert os.read(victim, 13) == b"not authority"
        finally:
            # The instrument knows whether it stopped before or after the
            # syscall; production cannot make that assumption about an fd.
            expected = sentinel_identity if after_syscall else original_identity
            remaining = os.fstat(victim)
            assert (remaining.st_dev, remaining.st_ino) == (expected.st_dev, expected.st_ino)
            os.close(victim)
            os.close(sentinel)


class TestPinnedDirectoryLocks:
    """An owner's every pinned directory carries its directory lock, not only the slot directory."""

    @staticmethod
    def _pinned_directories(slot: Path) -> list[Path]:
        return [slot / name for name in (*REQUIRED_XDG_ROOTS, "artifacts")] + [slot / "runtime_dir" / "x11"]

    def test_a_created_slot_locks_every_root_and_the_x11_directory_until_close(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            owner.establish(create=True)
            assert _directory_locked(slot)
            assert all(_directory_locked(path) for path in self._pinned_directories(slot))
        finally:
            owner.close()
        assert not any(_directory_locked(path) for path in [slot, *self._pinned_directories(slot)])

    def test_an_acquisition_of_an_existing_slot_locks_the_roots_it_held_from_validation(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        first = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        first.establish(create=True)
        first.close()
        second = SlotOwnership.acquire(spec, pool=pool, create=False, custody=CustodyRoot("test caller"))
        try:
            assert all(_directory_locked(path) for path in self._pinned_directories(slot))
        finally:
            second.close()
        assert not any(_directory_locked(path) for path in self._pinned_directories(slot))

    def test_a_root_added_to_an_existing_slot_is_locked_when_it_is_created(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        for name in ("home_dir", "config_dir", "data_dir", "runtime_dir", "artifacts"):
            (slot / name).mkdir(parents=True)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            owner.establish(create=True)
            assert _directory_locked(slot / "cache_dir")
            assert _directory_locked(slot / "runtime_dir" / "x11")
        finally:
            owner.close()

    def test_a_root_held_by_a_foreign_process_refuses_the_acquisition_it_would_corrupt(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        first = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        first.establish(create=True)
        first.close()
        squatter = os.open(slot / "cache_dir", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        fcntl.flock(squatter, fcntl.LOCK_EX)
        try:
            with pytest.raises(SlotIdentityRefused) as caught:
                SlotOwnership.acquire(spec, pool=pool, create=False, custody=CustodyRoot("test caller"))
            assert "cache_dir" in _refused(caught, OWNERSHIP_REFUSED)
            assert not _directory_locked(slot)
        finally:
            os.close(squatter)


class TestPoolAliasRefused:
    @pytest.mark.parametrize("ancestor", [False, True], ids=["pool-alias", "ancestor-alias"])
    def test_first_and_fresh_retargeted_alias_refuse_without_state(self, tmp_path, ancestor):
        real = tmp_path / "real"
        victim = tmp_path / "victim"
        real.mkdir()
        victim.mkdir()
        real_pool = real / "nested" if ancestor else real
        victim_pool = victim / "nested" if ancestor else victim
        real_pool.mkdir(exist_ok=True)
        (victim_pool / "slot-1").mkdir(parents=True)
        (victim_pool / "slot-1" / "marker").write_text("victim\n")
        before_real, before_victim = _tree(real), _tree(victim)
        alias = tmp_path / "alias"
        alias.symlink_to(real, target_is_directory=True)
        declared = alias / "nested" if ancestor else alias
        spec = _spec_for(declared / "slot-1")
        live_fds = _fd_count()
        for destination in (real, victim):
            alias.unlink()
            alias.symlink_to(destination, target_is_directory=True)
            preflight = CustodyRoot("pool preflight")
            with pytest.raises(SlotIdentityRefused) as caught:
                refuse_symlinked_pool(declared, custody=preflight)
            assert "symlink" in _refused(caught, IDENTITY_REFUSED)
            assert not preflight.unsettled(), "the refused preflight released what it opened"
            with pytest.raises(SlotIdentityRefused) as caught:
                SlotOwnership.acquire(spec, pool=declared, create=True, custody=CustodyRoot("test caller"))
            assert "symlink" in _refused(caught, IDENTITY_REFUSED)
            assert _tree(real) == before_real
            assert _tree(victim) == before_victim
            assert not (real_pool / META_DIRNAME).exists()
            assert not (victim_pool / META_DIRNAME).exists()
            assert not _directory_locked(victim_pool / "slot-1")
            assert _fd_count() <= live_fds


class TestPoolCreation:
    @staticmethod
    def _undeclared_pool_spec(pool: Path) -> WorkerSpec:
        slot = pool / "slot-1"
        return WorkerSpec(
            slot_id="slot-1", runtime=RUNTIME_IDENTITY, display=":187",
            bus_address=f"unix:path={slot / 'runtime_dir' / 'session-bus'}",
            xdg_roots={name: str(slot / name) for name in REQUIRED_XDG_ROOTS},
            app_identity="python3 -I -S", fixture_set="", clipboard="x11-display",
            artifact_root=str(slot / "artifacts"), policy_context="policy-under-test",
        )

    def test_a_first_authority_may_create_the_declared_pool(self, tmp_path):
        # The base bore the pool with the first envelope's roots; a first
        # authority keeps that behaviour and pins the directory it created.
        pool = tmp_path / "missing-pool"
        spec = self._undeclared_pool_spec(pool)
        assert not pool.exists()
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            identity = owner.establish(create=True)
            pool_pin = identity.pinned("@pool")
            assert pool_pin is not None
            assert os.stat(pool).st_ino == pool_pin.st_ino
            assert stat.S_IMODE(pool.stat().st_mode) == 0o700
        finally:
            owner.close()

    def test_an_authority_without_create_refuses_a_missing_pool(self, tmp_path):
        pool = tmp_path / "absent-pool"
        spec = self._undeclared_pool_spec(pool)
        with pytest.raises(SlotIdentityRefused) as caught:
            SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
        _refused(caught, IDENTITY_REFUSED)
        assert not pool.exists()

    def test_arbitrary_real_location_and_missing_suffix_are_accepted(self, tmp_path):
        pool = tmp_path / "unrelated" / "arbitrary" / "location"
        slot = pool / "slot-1"
        preflight = CustodyRoot("pool preflight")
        refuse_symlinked_pool(pool, custody=preflight)
        assert not preflight.unsettled()
        assert not pool.exists()
        owner = SlotOwnership.acquire(_spec_for(slot), pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            identity = owner.establish(create=True)
            assert identity.pool_root == str(pool)
            assert identity.pinned(SLOT_PIN).st_ino == slot.stat().st_ino
            assert _directory_locked(slot)
            assert (slot / "artifacts").is_dir()
            (slot / "home_dir" / "legitimate").write_text("owned\n")
            assert owner.wipe_roots(names=["home_dir"]) == []
            assert not (slot / "home_dir" / "legitimate").exists()
        finally:
            owner.close()

    @pytest.mark.skipif(os.geteuid() == 0, reason="search-only permission witness needs an unprivileged uid")
    def test_search_only_ancestor_does_not_require_read_permission(self, tmp_path):
        ancestor = tmp_path / "search-only"
        writable = ancestor / "writable"
        writable.mkdir(parents=True)
        pool = writable / "pool"
        ancestor.chmod(0o111)
        owner = None
        try:
            with pytest.raises(PermissionError):
                os.listdir(ancestor)
            refuse_symlinked_pool(pool, custody=CustodyRoot("pool preflight"))
            owner = SlotOwnership.acquire(_spec_for(pool / "slot-1"), pool=pool, create=True, custody=CustodyRoot("test caller"))
            identity = owner.establish(create=True)
            assert identity.pinned(SLOT_PIN).st_ino == (pool / "slot-1").stat().st_ino
            assert _directory_locked(pool / "slot-1")
            assert owner.verify() == identity
        finally:
            if owner is not None:
                owner.close()
            ancestor.chmod(0o700)

    def test_double_leading_slash_uses_the_existing_version_two_record_and_lock(self, tmp_path):
        with _owned(tmp_path) as (owner, identity, pool, slot, spec):
            doubled_pool = "/" + str(pool)
            doubled_slot = Path("/" + str(slot))
            doubled_spec = _spec_for(doubled_slot)
            assert pool_declaration(doubled_pool) == pool
            assert freeze_declaration(doubled_spec, pool=doubled_pool) == owner.declaration
            record = Path(owner.evidence()["record"])
            original_record = record.read_bytes()
            assert json.loads(original_record)["version"] == 2
            with pytest.raises(SlotIdentityRefused) as caught:
                SlotOwnership.acquire(doubled_spec, pool=doubled_pool, custody=CustodyRoot("test caller"))
            _refused(caught, OWNERSHIP_REFUSED)
            owner.close()
            successor = SlotOwnership.acquire(doubled_spec, pool=doubled_pool, custody=CustodyRoot("test caller"))
            try:
                assert successor.evidence()["record"] == str(record)
                assert successor.verify() == identity
                assert record.read_bytes() == original_record
                assert len(list((pool / META_DIRNAME).glob("slot-*.json"))) == 1
                assert len(list((pool / META_DIRNAME).glob("slot-*.lock"))) == 1
                assert _directory_locked(slot)
            finally:
                successor.close()


# ── Exclusive ownership ───────────────────────────────────────────────────


class TestExclusiveOwnership:
    def test_symlinked_pool_alias_refuses_even_after_the_real_owner_closes(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, pool, slot, _spec):
            alias = tmp_path / "pool-alias"
            alias.symlink_to(pool, target_is_directory=True)
            spec = _spec_for(alias / slot.name)
            before = _tree(pool)
            for close_owner in (False, True):
                if close_owner:
                    owner.close()
                with pytest.raises(SlotIdentityRefused) as caught:
                    SlotOwnership.acquire(spec, pool=alias, custody=CustodyRoot("test caller"))
                assert "symlink" in _refused(caught, IDENTITY_REFUSED)
                assert _tree(pool) == before

    def test_replacing_metadata_lock_names_cannot_admit_a_second_owner(self, tmp_path):
        with _owned(tmp_path) as (owner, identity, pool, slot, spec):
            meta = pool / META_DIRNAME
            for lock_name in meta.glob("slot-*.lock"):
                lock_name.unlink()
            # A fresh metadata directory with fresh lock names must not
            # matter: exclusion is the flock on the opened slot inode.
            shutil.rmtree(meta)
            meta.mkdir(mode=0o700)

            refused = _run_competitor(spec, pool)
            assert refused.returncode == 0, refused.stderr
            verdict = json.loads(refused.stdout)
            assert set(verdict) == {"refused"}
            assert verdict["refused"].startswith(OWNERSHIP_REFUSED)
            assert slot.is_dir()

            owner.close()
            admitted = _run_competitor(spec, pool)
            assert admitted.returncode == 0, admitted.stderr
            verdict = json.loads(admitted.stdout)
            assert verdict["slot_root"] == identity.slot_root
            assert {tuple(item) for item in verdict["paths"]} == {
                (name, *pin) for name, pin in _pins(identity).items()
            }

    def test_ownership_survives_runtime_retirement_and_empty_reset(self, tmp_path):
        with _owned(tmp_path) as (owner, identity, pool, slot, spec):
            for root in owner.roots().values():
                (root / "residue").write_text("stale\n")
            x11 = slot / "runtime_dir" / "x11"
            (x11 / "X0-lock").write_text("stale\n")
            artifacts = slot / "artifacts"
            (artifacts / "campaign").mkdir()
            (artifacts / "campaign" / "report.txt").write_text("phase-1\n")

            # The default wipe clears the worker's XDG state — the pinned x11
            # interface directory's inode included, its contents not spared —
            # and leaves the artifact root exactly as the worker left it.
            assert owner.wipe_roots() == []
            assert (artifacts / "campaign" / "report.txt").read_text() == "phase-1\n"
            assert sorted(p.name for p in (slot / "runtime_dir").iterdir()) == ["x11"]
            assert list(x11.iterdir()) == []
            for name, root in owner.roots().items():
                if name not in ("artifact_root", "runtime_dir"):
                    assert list(root.iterdir()) == [], name
            assert _pins(owner.verify()) == _pins(identity)

            # An explicit selection is honoured, and an unknown name refuses
            # before anything is removed.
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.wipe_roots(names=("artifact_root", "not-a-root"))
            _refused(caught, IDENTITY_REFUSED)
            assert (artifacts / "campaign" / "report.txt").exists()
            assert owner.wipe_roots(names=("artifact_root",)) == []
            assert list(artifacts.iterdir()) == []

            meta = pool / META_DIRNAME
            assert meta.is_dir()
            # One stable path-control lock and one identity record per slot;
            # the ownership locks themselves are on the slot directory inode
            # and on the regular sandbox-lifetime file keyed by it.
            assert len(list(meta.glob("slot-*.lock"))) == 1
            assert len(list(meta.glob("slot-*.json"))) == 1
            owner.close()

            successor = SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
            try:
                assert successor.refusal() is None
                assert _pins(successor.verify()) == _pins(identity)
            finally:
                successor.close()

    def test_independent_process_cannot_take_a_held_slot(self, tmp_path):
        with _owned(tmp_path) as (owner, identity, pool, _slot, spec):
            def run_competitor() -> subprocess.CompletedProcess:
                return _run_competitor(spec, pool)

            refused = run_competitor()
            assert refused.returncode == 0, refused.stderr
            verdict = json.loads(refused.stdout)
            assert set(verdict) == {"refused"}
            assert verdict["refused"].startswith(OWNERSHIP_REFUSED)

            owner.close()
            admitted = run_competitor()
            assert admitted.returncode == 0, admitted.stderr
            verdict = json.loads(admitted.stdout)
            assert verdict["slot_root"] == identity.slot_root
            assert {tuple(item) for item in verdict["paths"]} == {
                (name, *pin) for name, pin in _pins(identity).items()
            }


# ── The sandbox-lifetime descriptor ───────────────────────────────────────


class TestSandboxLifetimeDescriptor:
    def test_dup_sync_fd_is_a_regular_file_distinct_from_the_slot(self, tmp_path):
        with _owned(tmp_path) as (owner, identity, _pool, _slot, _spec):
            pin = identity.pinned(SLOT_PIN)
            assert pin is not None
            root = CustodyRoot("duplicate")
            sync_fd, expected = owner.dup_sync_fd(root)
            try:
                assert sync_fd >= 3
                assert not os.get_inheritable(sync_fd)
                st = os.fstat(sync_fd)
                assert stat.S_ISREG(st.st_mode)
                assert (st.st_dev, st.st_ino) == expected
                # A different inode from the slot directory: what a sandbox
                # inherits is never the authority's own directory lock.
                assert (st.st_dev, st.st_ino) != (pin.st_dev, pin.st_ino)
            finally:
                assert root.drain() == [] and not root.unsettled()

    def test_sync_fd_traversal_through_proc_is_a_dead_end(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, pool, _slot, _spec):
            root = CustodyRoot("duplicate")
            sync_fd, _expected = owner.dup_sync_fd(root)
            try:
                through = f"/proc/self/fd/{sync_fd}"
                with pytest.raises(NotADirectoryError):
                    os.open(through, os.O_RDONLY | os.O_DIRECTORY)
                # ``<fd>/..`` must not traverse anywhere: the descriptor is a
                # regular file, so there is no parent directory to reach.
                with pytest.raises(NotADirectoryError):
                    os.open(through + "/..", os.O_RDONLY)
                with pytest.raises(NotADirectoryError):
                    os.listdir(through)
                target = os.readlink(through)
                assert META_DIRNAME in target
                assert target.startswith(str(pool) + os.sep)
                with pytest.raises(NotADirectoryError):
                    os.open(target + "/..", os.O_RDONLY)
            finally:
                assert root.drain() == [] and not root.unsettled()

    def test_dup_sync_fd_refuses_before_establish_and_after_close(self, tmp_path):
        pool, _slot, spec = _layout(tmp_path)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        try:
            # No slot exists yet, so no sandbox-lifetime lock is held and
            # there is nothing a sandbox could inherit.
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.dup_sync_fd(CustodyRoot("refused duplicate"))
            _refused(caught, IDENTITY_REFUSED)
            owner.establish(create=True)
            root = CustodyRoot("duplicate")
            owner.dup_sync_fd(root)
            assert root.drain() == [] and not root.unsettled()
        finally:
            owner.close()
        with pytest.raises(SlotIdentityRefused) as caught:
            owner.dup_sync_fd(CustodyRoot("refused duplicate"))
        _refused(caught, IDENTITY_REFUSED)

    def test_dup_dir_fd_hands_out_verified_directories(self, tmp_path):
        with _owned(tmp_path) as (owner, identity, _pool, _slot, _spec):
            pin = identity.pinned(SLOT_PIN)
            assert pin is not None
            root = CustodyRoot("duplicate")
            fd = owner.dup_dir_fd(SLOT_PIN, root)
            try:
                assert fd >= 3
                assert not os.get_inheritable(fd)
                st = os.fstat(fd)
                assert stat.S_ISDIR(st.st_mode)
                assert (st.st_dev, st.st_ino) == (pin.st_dev, pin.st_ino)
            finally:
                assert root.drain() == [] and not root.unsettled()
            # The caller's copy is independent; the authority keeps its own.
            assert os.fstat(owner.dir_fd(SLOT_PIN)).st_ino == pin.st_ino
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.dup_dir_fd("not-a-pin", CustodyRoot("refused duplicate"))
            _refused(caught, IDENTITY_REFUSED)


# ── Durable identity ──────────────────────────────────────────────────────


class TestDurableIdentity:
    def _record(self, pool: Path) -> tuple[Path, dict]:
        records = list((pool / META_DIRNAME).glob("slot-*.json"))
        assert len(records) == 1
        return records[0], json.loads(records[0].read_text())

    def _slot_entry(self, record: dict) -> dict:
        return next(entry for entry in record["paths"] if entry["name"] == SLOT_PIN)

    def test_records_pin_the_durable_identity(self, tmp_path):
        with _owned(tmp_path) as (_owner, _identity, pool, _slot, _spec):
            _path, record = self._record(pool)
            assert record["version"] == 2
            fsids = set()
            for entry in record["paths"]:
                assert entry["fsid"]
                fsids.add(entry["fsid"])
                assert entry["generation"] is None or isinstance(entry["generation"], int)
            # One pool-local filesystem: every pin shares its stable id.
            assert len(fsids) == 1

    @pytest.mark.parametrize("mounted", ["slot", "runtime_dir"])
    def test_submount_pins_its_own_filesystem_and_keeps_real_inode_lock(self, tmp_path, mounted):
        unshare = shutil.which("unshare", path="/usr/bin:/bin")
        if unshare is None:
            pytest.skip("cross-filesystem identity needs a private mount namespace")
        pool, slot, spec = _layout(tmp_path)
        slot.mkdir()
        mountpoint = slot if mounted == "slot" else slot / "runtime_dir"
        mountpoint.mkdir(exist_ok=True)
        script = r"""
import ctypes, errno, fcntl, json, os, sys
from pathlib import Path
from src.workers.contracts import WorkerSpec
from src.workers.descriptor_custody import CustodyRoot
from src.workers.slot_identity import (
    IDENTITY_REFUSED, SLOT_PIN, SlotIdentityRefused, SlotOwnership, _fsid_of_fd,
)
spec = WorkerSpec.from_dict(json.loads(sys.argv[1]))
pool, mountpoint = Path(sys.argv[2]), Path(sys.argv[3])
mounted = sys.argv[4]
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                       ctypes.c_ulong, ctypes.c_char_p]
libc.mount.restype = ctypes.c_int
if libc.mount(b"tmpfs", os.fsencode(mountpoint), b"tmpfs", 0, b"mode=0700") != 0:
    error = ctypes.get_errno()
    if error in (errno.EPERM, errno.EACCES, errno.ENODEV):
        print("mount prerequisite: " + os.strerror(error))
        raise SystemExit(77)
    raise OSError(error, os.strerror(error))
owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("mounted owner"))
try:
    identity = owner.establish(create=True)
    pin = identity.pinned(SLOT_PIN if mounted == "slot" else "runtime_dir")
    pool_pin = identity.pinned("@pool")
    probe = os.open(mountpoint, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert pin.fsid == _fsid_of_fd(probe)
        assert pin.st_ino == os.fstat(probe).st_ino
        assert pin.fsid != pool_pin.fsid
    finally:
        os.close(probe)
    contender = os.open(identity.slot_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            assert exc.errno in (errno.EAGAIN, errno.EACCES)
        else:
            raise AssertionError("actual slot directory inode was not exclusively locked")
    finally:
        os.close(contender)
    marker = mountpoint / "preserve"
    marker.write_bytes(b"submount belongs to the pinned filesystem\n")
    record_path = Path(owner.evidence()["record"])
    record_bytes = record_path.read_bytes()
    record = json.loads(record_bytes)
    assert record["version"] == 2
    entry = next(item for item in record["paths"] if item["name"] == pin.name)
    assert entry["fsid"] == pin.fsid
finally:
    owner.close()
successor = SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("successor"))
try:
    assert successor.verify() == identity
    assert record_path.read_bytes() == record_bytes
finally:
    successor.close()
entry["fsid"] = pool_pin.fsid
record_path.write_text(json.dumps(record))
before = marker.read_bytes()
try:
    invalid = SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("invalid record"))
except SlotIdentityRefused as exc:
    assert str(exc).startswith(IDENTITY_REFUSED)
else:
    invalid.close()
    raise AssertionError("the pool filesystem id wrongly matched a submount")
assert marker.read_bytes() == before
probe = os.open(identity.slot_root, os.O_RDONLY | os.O_DIRECTORY)
try:
    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
finally:
    os.close(probe)
print(json.dumps({"mounted": mounted, "pin_fsid": pin.fsid, "pool_fsid": pool_pin.fsid}))
"""
        result = subprocess.run(
            [
                unshare, "--user", "--map-root-user", "--mount", "--propagation", "private",
                _INTERPRETER, "-B", "-c", script, json.dumps(spec.to_dict()),
                str(pool), str(mountpoint), mounted,
            ],
            cwd=_REPO_ROOT, capture_output=True, text=True, timeout=60,
        )
        if result.returncode == 77 or (
            result.returncode != 0 and "unshare failed: Operation not permitted" in result.stderr
        ):
            pytest.skip((result.stdout + result.stderr).strip())
        assert result.returncode == 0, result.stdout + result.stderr
        evidence = json.loads(result.stdout)
        assert evidence["mounted"] == mounted
        assert evidence["pin_fsid"] != evidence["pool_fsid"]

    def test_a_new_raw_device_is_admitted_but_a_new_filesystem_is_refused(self, tmp_path):
        with _owned(tmp_path) as (owner, identity, pool, _slot, spec):
            record_path, record = self._record(pool)
            original = json.dumps(record, sort_keys=True)
            owner.close()

            # A reboot that renumbers the raw device must not latch a
            # refusal: verification compares the durable identity.
            tampered = json.loads(original)
            self._slot_entry(tampered)["st_dev"] += 4096
            record_path.write_text(json.dumps(tampered, sort_keys=True))
            successor = SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
            try:
                assert successor.refusal() is None
                durable = {
                    pin.name: (pin.fsid, pin.st_ino) for pin in successor.verify().paths
                }
                assert durable == {
                    pin.name: (pin.fsid, pin.st_ino) for pin in identity.paths
                }
            finally:
                successor.close()

            # The durable identity is what binds: a record naming another
            # filesystem for the slot is refused permanently.
            tampered = json.loads(original)
            self._slot_entry(tampered)["fsid"] = "dead:beef"
            record_path.write_text(json.dumps(tampered, sort_keys=True))
            with pytest.raises(SlotIdentityRefused) as caught:
                SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
            _refused(caught, IDENTITY_REFUSED)

            # Where the filesystem publishes a generation, a recreated inode
            # with a reused number is refused on the generation alone.
            if self._slot_entry(record)["generation"] is not None:
                tampered = json.loads(original)
                self._slot_entry(tampered)["generation"] += 1
                record_path.write_text(json.dumps(tampered, sort_keys=True))
                with pytest.raises(SlotIdentityRefused) as caught:
                    SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
                _refused(caught, IDENTITY_REFUSED)


# ── Cleanup through pinned descriptors ────────────────────────────────────


class TestCleanupCannotFollowReplacement:
    def test_replaced_root_is_refused_and_victim_keeps_mode_and_content(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, _pool, slot, _spec):
            home = Path(owner.roots()["home_dir"])
            retired = home.with_name(home.name + "-retired")
            home.rename(retired)
            (retired / "old").write_text("old-root\n")

            home.mkdir()
            victim = home / "victim"
            victim.write_text("victim-content\n")
            victim.chmod(0o640)
            before = _tree(home)

            with pytest.raises(SlotIdentityRefused) as caught:
                owner.wipe_roots()
            _refused(caught, IDENTITY_REFUSED)

            assert _tree(home) == before
            assert victim.read_text() == "victim-content\n"
            assert stat.S_IMODE(victim.stat().st_mode) == 0o640
            assert (retired / "old").read_text() == "old-root\n"
            assert (slot / "home_dir").is_dir()

    def test_root_replaced_by_symlink_cannot_delete_the_target(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, _pool, _slot, _spec):
            home = Path(owner.roots()["home_dir"])
            home.rename(home.with_name(home.name + "-retired"))

            victim = tmp_path / "victim-tree"
            victim.mkdir()
            (victim / "keep").write_text("keep-me\n")
            (victim / "keep").chmod(0o600)
            before = _tree(victim)
            home.symlink_to(victim, target_is_directory=True)

            with pytest.raises(SlotIdentityRefused) as caught:
                owner.wipe_roots()
            _refused(caught, IDENTITY_REFUSED)
            assert _tree(victim) == before
            assert home.is_symlink()

    def test_symlink_inside_a_root_is_unlinked_not_traversed(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, _pool, _slot, _spec):
            home = Path(owner.roots()["home_dir"])
            victim = tmp_path / "victim-tree"
            victim.mkdir()
            (victim / "keep").write_text("keep-me\n")
            (victim / "keep").chmod(0o600)
            before = _tree(victim)
            escape = home / "escape"
            escape.symlink_to(victim, target_is_directory=True)

            assert owner.wipe_roots() == []
            assert not os.path.lexists(escape)
            assert _tree(victim) == before
            assert (victim / "keep").read_text() == "keep-me\n"


# ── Pool replacement and declaration guards ───────────────────────────────


class TestPoolReplacementRefused:
    def test_a_replaced_pool_is_refused_while_the_authority_holds_it(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, pool, slot, _spec):
            (slot / "marker").write_text("authorized-A\n")
            retired = pool.with_name(pool.name + "-retired")
            pool.rename(retired)
            fresh = tmp_path / pool.name
            fresh.mkdir()
            (fresh / slot.name).mkdir()
            (fresh / slot.name / "marker").write_text("replacement-B\n")

            # The held pool descriptor can never fail, so the declared path
            # itself is judged: a pool replaced or renamed away under a live
            # authority is refused before any root is judged or wiped.
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.verify()
            _refused(caught, IDENTITY_REFUSED)
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.wipe_roots()
            _refused(caught, IDENTITY_REFUSED)
            assert (fresh / slot.name / "marker").read_text() == "replacement-B\n"
            assert (retired / slot.name / "marker").read_text() == "authorized-A\n"
            owner.close()


class TestReservedMetadataName:
    def test_the_metadata_directory_cannot_be_declared_as_slot_or_root(self, tmp_path):
        pool, _slot, spec = _layout(tmp_path)
        reserved = pool / META_DIRNAME

        def spec_under(base: Path) -> WorkerSpec:
            return replace(
                spec,
                bus_address=f"unix:path={base / 'runtime_dir' / 'session-bus'}",
                xdg_roots={name: str(base / name) for name in REQUIRED_XDG_ROOTS},
                artifact_root=str(base / "artifacts"),
            )

        for victim in (reserved, reserved / "inner"):
            with pytest.raises(SlotIdentityRefused) as caught:
                freeze_declaration(spec_under(victim), pool=pool)
            _refused(caught, IDENTITY_REFUSED)
            with pytest.raises(SlotIdentityRefused) as caught:
                SlotOwnership.acquire(spec_under(victim), pool=pool, create=True, custody=CustodyRoot("test caller"))
            _refused(caught, IDENTITY_REFUSED)


class TestDeclarationGuards:
    def test_verify_declaration_honours_the_latch_and_the_closed_state(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, _pool, slot, spec):
            assert owner.verify_declaration(spec) is owner.declaration

            drifted = replace(
                spec,
                xdg_roots={
                    **{key: value for key, value in spec.xdg_roots.items() if key != "home_dir"},
                    "home_dir": str(slot / "home_dir-renamed"),
                },
            )
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.verify_declaration(drifted)
            _refused(caught, IDENTITY_REFUSED)
            # The drift latches: every later use of this authority refuses.
            assert owner.refusal() is not None
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.verify()
            _refused(caught, IDENTITY_REFUSED)

            owner.close()
            with pytest.raises(SlotIdentityRefused) as caught:
                owner.verify_declaration(spec)
            _refused(caught, IDENTITY_REFUSED)

    def test_relative_declarations_stay_refused(self):
        class _RelativeSpec:
            slot_id = "relative"
            xdg_roots = {"home_dir": "relative/home_dir"}
            artifact_root = "relative/artifacts"

        with pytest.raises(SlotIdentityRefused) as caught:
            freeze_declaration(_RelativeSpec(), pool="relative-pool")
        message = _refused(caught, IDENTITY_REFUSED)
        assert "relative" in message


# ── Real mounted identity ─────────────────────────────────────────────────


def _fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def _run_payload(
    runtime: WorkerRuntime,
    argv: list[str],
    *,
    timeout: float = 60.0,
) -> tuple[subprocess.CompletedProcess, list[int]]:
    command = runtime.payload_command(argv)
    try:
        pass_fds = list(command.pass_fds)
        assert pass_fds, "a descriptor-backed payload command must inherit its mount sources"
        assert tuple(pass_fds) == tuple(runtime.payload_pass_fds(command))
        assert len(set(pass_fds)) == len(pass_fds)
        completed = run_gated(command, env=runtime.payload_env(), pass_fds=pass_fds, timeout=timeout)
    finally:
        command.close()
    return completed, pass_fds


@needs_bwrap
class TestCommandOwnedDescriptors:
    def test_standalone_command_refuses_a_replaced_slot(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, pool, slot, spec):
            runtime = _own(WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner))
            original = slot.with_name(slot.name + "-A")
            slot.rename(original)
            slot.mkdir()
            marker = slot / "marker"
            marker.write_text("replacement-B\n")

            with pytest.raises(ConfinementRefused) as caught:
                runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", "pass"])
            message = str(caught.value)
            assert message.startswith(IDENTITY_REFUSED), message
            assert marker.read_text() == "replacement-B\n"

    def test_repeated_commands_close_without_descriptor_growth(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, pool, _slot, spec):
            runtime = _own(WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner))
            warmup = runtime.payload_command(["true"])
            assert warmup.pass_fds
            warmup.close()
            baseline = _fd_count()

            for _ in range(20):
                command = runtime.payload_command(["true"])
                assert command.pass_fds
                command.close()
                # The invariant is "no growth"; a count that drops is another
                # object's descriptor reaching its finalizer, not a leak here.
                assert _fd_count() <= baseline

            stale = runtime.payload_command(["true"])
            assert stale.pass_fds
            fresh = runtime.payload_command(["true"])
            assert fresh.pass_fds
            stale.close()
            # The stale command's descriptor numbers are gone (or now name
            # another command's inodes), so reusing them must refuse.
            with pytest.raises(SlotIdentityRefused) as caught:
                stale.pass_fds
            _refused(caught, IDENTITY_REFUSED)
            with pytest.raises(SlotIdentityRefused) as caught:
                runtime.payload_pass_fds(stale)
            _refused(caught, IDENTITY_REFUSED)
            fresh.close()
            stale.close()  # idempotent
            # No growth: the count may drop when another object's finalizer runs meanwhile.
            assert _fd_count() <= baseline

    def test_inner_payload_cannot_see_host_descriptors(self, tmp_path):
        with _owned(tmp_path) as (owner, _identity, pool, _slot, spec):
            runtime = _own(WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner))
            script = (
                "import json, os, stat\n"
                "visible = {}\n"
                "for name in os.listdir('/proc/self/fd'):\n"
                "    try:\n"
                "        target = os.readlink('/proc/self/fd/' + name)\n"
                "    except OSError:\n"
                "        continue\n"
                "    if not target.startswith('/proc/'):\n"
                "        visible[name] = target\n"
                "lifetime = {}\n"
                f"meta = {META_DIRNAME!r}\n"
                "for name in os.listdir('/proc/1/fd'):\n"
                "    link = '/proc/1/fd/' + name\n"
                "    try:\n"
                "        target = os.readlink(link)\n"
                "    except OSError:\n"
                "        continue\n"
                "    if meta not in target:\n"
                "        continue\n"
                # Judge the init's descriptor through its own /proc link: the
                # resolved host path does not exist inside this mount
                # namespace, so walking it by pathname would prove nothing.
                "    verdict = 'listed'\n"
                "    try:\n"
                "        opened = os.open(link, os.O_RDONLY)\n"
                "    except OSError:\n"
                "        verdict = 'unopenable'\n"
                "    else:\n"
                "        try:\n"
                "            is_dir = stat.S_ISDIR(os.fstat(opened).st_mode)\n"
                "        finally:\n"
                "            os.close(opened)\n"
                "        if is_dir:\n"
                "            verdict = 'datadir-open'\n"
                "        else:\n"
                "            try:\n"
                "                os.open(link + '/..', os.O_RDONLY)\n"
                "                verdict = 'walked-out'\n"
                "            except NotADirectoryError:\n"
                "                verdict = 'regular'\n"
                "    lifetime[name] = [target, verdict]\n"
                "print(json.dumps({'self': visible, 'pid1': lifetime}))\n"
            )
            completed, pass_fds = _run_payload(
                runtime, [_INTERPRETER, "-I", "-S", "-c", script]
            )
            assert completed.returncode == 0, completed.stderr
            report = json.loads(completed.stdout.strip().splitlines()[-1])
            visible = {int(name): target for name, target in report["self"].items()}
            assert set(visible) <= {0, 1, 2}
            assert not (set(visible) & set(pass_fds))
            for target in visible.values():
                assert "vtcu-slot-identity" not in target
                assert str(pool) not in target
            # The sandbox init carries the regular sandbox-lifetime lock: it
            # is the one descriptor naming the pool metadata, it is not a
            # directory, and it offers no walk-out to the host tree.
            lifetime = {int(name): tuple(kept) for name, kept in report["pid1"].items()}
            assert lifetime, "the sandbox must carry the sandbox-lifetime lock descriptor"
            for target, verdict in lifetime.values():
                assert verdict == "regular", (target, verdict)


@needs_bwrap
class TestRealMountedIdentity:
    def test_mounted_slot_is_the_authorized_inode(self, tmp_path):
        with _owned(tmp_path) as (owner, identity, pool, slot, spec):
            (slot / "marker").write_text("authorized-A\n")
            runtime = _own(WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner))
            script = (
                "import json, os, pathlib\n"
                f"root = pathlib.Path({str(slot)!r})\n"
                "st = os.stat(root)\n"
                "print(json.dumps({\n"
                "    'dev': st.st_dev,\n"
                "    'ino': st.st_ino,\n"
                "    'marker': (root / 'marker').read_text(),\n"
                "}))\n"
            )
            completed, _pass_fds = _run_payload(
                runtime, [_INTERPRETER, "-I", "-S", "-c", script]
            )
            assert completed.returncode == 0, completed.stderr
            verdict = json.loads(completed.stdout.strip().splitlines()[-1])
            pin = identity.pinned(SLOT_PIN)
            assert pin is not None
            assert (verdict["dev"], verdict["ino"]) == (pin.st_dev, pin.st_ino)
            assert verdict["marker"] == "authorized-A\n"

    def test_replacement_after_command_construction_cannot_write_victim(self, tmp_path):
        with _owned(tmp_path, pool_name="pool-a") as (owner, identity, pool, slot, spec):
            (slot / "marker").write_text("authorized-A\n")
            runtime = _own(WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner))
            script = (
                "import json, os, pathlib\n"
                f"root = pathlib.Path({str(slot)!r})\n"
                "(root / 'witness').write_text((root / 'marker').read_text())\n"
                "st = os.stat(root)\n"
                "print(json.dumps({'dev': st.st_dev, 'ino': st.st_ino}))\n"
            )
            # The command (and its descriptor set) is fixed before the host
            # path is replaced: what is mounted must be the planned inode.
            command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", script])
            pass_fds = command.pass_fds
            assert command.pass_fds == pass_fds

            victim_pool = tmp_path / "pool-b"
            victim_slot = victim_pool / "slot-1"
            victim_slot.mkdir(parents=True)
            (victim_slot / "marker").write_text("victim-B\n")
            victim_before = _tree(victim_slot)

            original = slot.with_name(slot.name + "-A")
            slot.rename(original)
            slot.symlink_to(victim_slot, target_is_directory=True)
            redirected = os.stat(slot)
            pin = identity.pinned(SLOT_PIN)
            assert pin is not None
            assert (redirected.st_dev, redirected.st_ino) != (pin.st_dev, pin.st_ino)

            try:
                completed = run_gated(command, env=runtime.payload_env(), pass_fds=pass_fds, timeout=60)
            finally:
                command.close()
            assert completed.returncode == 0, completed.stderr
            verdict = json.loads(completed.stdout.strip().splitlines()[-1])
            assert (verdict["dev"], verdict["ino"]) == (pin.st_dev, pin.st_ino)
            assert (original / "witness").read_text() == "authorized-A\n"
            assert _tree(victim_slot) == victim_before
            assert (victim_slot / "witness").exists() is False

    def test_inherited_sync_fd_holds_the_lock_until_the_sandbox_exits(self, tmp_path):
        pool, _slot, spec = _layout(tmp_path)
        owner = SlotOwnership.acquire(spec, pool=pool, create=True, custody=CustodyRoot("test caller"))
        owner.establish(create=True)
        runtime = _own(WorkerRuntime(spec, pool=pool, siblings=(), ownership=owner))
        process: subprocess.Popen[str] | None = None
        try:
            # The payload exits only when the host writes ``stop`` into the
            # slot it is running in; no timeout decides the lock's life.
            command = runtime.payload_command(
                [
                    "sh",
                    "-c",
                    f"printf 'ready\\n'; while [ ! -e {str(_slot)!r}/stop ]; do sleep 0.05; done",
                ]
            )
            pass_fds = command.pass_fds
            process = GatedPopen(
                command,
                env=runtime.payload_env(),
                pass_fds=pass_fds,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert process.stdout is not None
            assert process.stdout.readline().strip() == "ready"

            # The command owns the descriptors it planned from.  Closing it
            # drops this process's copies, and stopping the runtime releases
            # its own; only the sandbox's inherited duplicate keeps the slot
            # directory lock until the sandbox exits.
            command.close()
            receipt = runtime.stop()
            assert receipt.display == spec.display
            owner.close()

            with pytest.raises(SlotIdentityRefused) as caught:
                SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
            _refused(caught, OWNERSHIP_REFUSED)

            (_slot / "stop").write_text("exit\n")
            assert process.wait(timeout=20) == 0
            process = None

            # The kernel closes the sandbox's inherited descriptor as its
            # processes are torn down, which can trail the reportable exit by
            # a few scheduler slots.  A bounded poll observes the release; it
            # never weakens the refusal above, which is asserted while the
            # sandbox is still alive.
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    successor = SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
                    break
                except SlotIdentityRefused:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            try:
                assert successor.refusal() is None
                assert successor.verify().slot_root == str(_slot)
            finally:
                successor.close()
        finally:
            if process is not None:
                process.kill()
                process.wait(timeout=15)
            owner.close()


# ── Supervisor release / claim / reset ────────────────────────────────────


def _refusal(result, reason: WorkerRefusalReason) -> WorkerRefusal:
    assert isinstance(result, WorkerRefusal), result
    assert result.reason == reason.value, result
    return result


def _state_paths(state: dict) -> list[list]:
    return state["identity"]["identity"]["paths"]


class TestSupervisorSlotIdentity:
    def test_replaced_slot_refuses_claim_and_reset_after_release(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        wipes: list = []
        supervisor, created = _supervisor(
            pool, spec, wiper=lambda roots: wipes.append(dict(roots))
        )
        try:
            lease = supervisor.claim("slot-1")
            assert isinstance(lease, WorkerLease)
            assert len(created) == 1
            assert created[0].bound and created[0].bound[0] is not None
            before = _state(supervisor)

            original = slot.with_name(slot.name + "-A")
            slot.rename(original)
            slot.mkdir()
            marker = slot / "marker"
            marker.write_text("replacement-B\n")

            # A live lease is not enough: dispatch re-checks the pinned
            # identity and launches nothing against the replacement.
            dispatch = _refusal(
                supervisor.run_payload(lease, ["true"], timeout=5),
                WorkerRefusalReason.ISOLATION_UNPROVEN,
            )
            assert dispatch.detail.startswith(IDENTITY_REFUSED)
            assert created[0].runs == 0
            assert _state(supervisor)["generation"] == before["generation"]

            assert supervisor.release(lease) is True

            claim = _refusal(
                supervisor.claim("slot-1"), WorkerRefusalReason.ISOLATION_UNPROVEN
            )
            assert claim.detail.startswith(IDENTITY_REFUSED)
            assert len(created) == 1, "a replaced slot must not start an envelope"

            reset = _refusal(
                supervisor.reset("slot-1"), WorkerRefusalReason.ISOLATION_UNPROVEN
            )
            assert reset.detail.startswith(IDENTITY_REFUSED)
            assert len(created) == 1, "reset must refuse before reaping or wiping"

            after = _state(supervisor)
            assert after["generation"] == before["generation"]
            assert _state_paths(after) == _state_paths(before)
            assert marker.read_text() == "replacement-B\n"
            assert wipes == []
        finally:
            supervisor.shutdown()

    def test_cross_pool_symlink_refuses_claim_and_reset_without_touching_victim(
        self, tmp_path
    ):
        pool, slot, spec = _layout(tmp_path, pool_name="pool-a")
        wipes: list = []
        supervisor, created = _supervisor(
            pool, spec, wiper=lambda roots: wipes.append(dict(roots))
        )
        try:
            lease = supervisor.claim("slot-1")
            assert isinstance(lease, WorkerLease)
            before = _state(supervisor)
            assert supervisor.release(lease) is True

            victim_pool = tmp_path / "pool-b"
            victim = victim_pool / "slot-1"
            victim.mkdir(parents=True)
            (victim / "marker").write_text("victim-B\n")
            victim_before = _tree(victim)
            original = slot.with_name(slot.name + "-A")
            slot.rename(original)
            slot.symlink_to(victim, target_is_directory=True)

            claim = _refusal(
                supervisor.claim("slot-1"), WorkerRefusalReason.ISOLATION_UNPROVEN
            )
            # The declaration layer or the pinned identity may refuse first;
            # both are fail-closed and neither may start a runtime.
            assert claim.detail.startswith(
                (IDENTITY_REFUSED, "filesystem confinement refused: ")
            )
            assert len(created) == 1

            reset = _refusal(
                supervisor.reset("slot-1"), WorkerRefusalReason.ISOLATION_UNPROVEN
            )
            assert reset.detail.startswith(
                (IDENTITY_REFUSED, "filesystem confinement refused: ")
            )
            assert len(created) == 1

            assert _tree(victim) == victim_before
            assert slot.is_symlink()
            assert (original / "marker").exists() is False
            assert _state(supervisor)["generation"] == before["generation"]
            assert wipes == []
        finally:
            supervisor.shutdown()

    def test_replaced_root_refuses_reset_before_any_wipe(self, tmp_path):
        pool, slot, spec = _layout(tmp_path)
        wipes: list = []
        supervisor, created = _supervisor(
            pool, spec, wiper=lambda roots: wipes.append(dict(roots))
        )
        try:
            lease = supervisor.claim("slot-1")
            assert isinstance(lease, WorkerLease)
            before = _state(supervisor)
            assert supervisor.release(lease) is True

            home = Path(spec.xdg_roots["home_dir"])
            home.rename(home.with_name(home.name + "-retired"))
            home.mkdir()
            victim = home / "victim"
            victim.write_text("victim-content\n")
            victim.chmod(0o640)
            before_victim = _tree(home)

            reset = _refusal(
                supervisor.reset("slot-1"), WorkerRefusalReason.ISOLATION_UNPROVEN
            )
            assert reset.detail.startswith(IDENTITY_REFUSED)
            assert len(created) == 1, "reset must not rebuild on a replaced root"
            assert _tree(home) == before_victim
            assert victim.read_text() == "victim-content\n"
            assert stat.S_IMODE(victim.stat().st_mode) == 0o640
            assert _state(supervisor)["generation"] == before["generation"]
            assert wipes == []
        finally:
            supervisor.shutdown()

    def test_ownership_and_pins_persist_across_reset(self, tmp_path):
        pool, _slot, spec = _layout(tmp_path)
        supervisor, created = _supervisor(pool, spec)
        try:
            lease = supervisor.claim("slot-1")
            assert isinstance(lease, WorkerLease)
            before = _state(supervisor)
            assert supervisor.release(lease) is True
            residue = Path(spec.xdg_roots["home_dir"]) / "residue"
            residue.write_text("stale\n")

            receipt = supervisor.reset("slot-1")
            assert isinstance(receipt, WorkerObservation), receipt
            assert receipt.ready and receipt.control()["isolation_proven"] is True
            assert receipt.typed_receipt().isolation_proven is True
            after = _state(supervisor)
            assert after["generation"] == before["generation"] + 1
            assert _state_paths(after) == _state_paths(before)
            assert residue.exists() is False
            assert (Path(spec.xdg_roots["runtime_dir"]) / "x11").is_dir()
            assert after["operations"] == 0
            assert len(created) == 2, "reset retires the old envelope and starts one"
            assert created[0].bound[0] is created[1].bound[0]
        finally:
            supervisor.shutdown()


class TestSupervisorOperationsInFlight:
    def test_reset_refuses_while_a_payload_is_in_flight(self, tmp_path):
        pool, _slot, spec = _layout(tmp_path)
        entered = threading.Event()
        release = threading.Event()
        supervisor, _created = _supervisor(
            pool, spec, entered=entered, release=release, wiper=lambda roots: None
        )
        worker: threading.Thread | None = None
        try:
            lease = supervisor.claim("slot-1")
            assert isinstance(lease, WorkerLease)
            generation = _state(supervisor)["generation"]

            results: list = []

            def dispatch() -> None:
                results.append(supervisor.run_payload(lease, ["hold"], timeout=5))

            worker = threading.Thread(target=dispatch)
            worker.start()
            assert entered.wait(10), "payload never entered the runtime"
            assert _state(supervisor)["operations"] == 1
            # The lease is returned while the payload is still running, so
            # the only thing reset can refuse on is the live operation.
            assert supervisor.release(lease) is True

            reset = _refusal(
                supervisor.reset("slot-1"), WorkerRefusalReason.WORKER_REPLACED
            )
            assert reset.detail.startswith("slot operation in progress: ")
            assert _state(supervisor)["generation"] == generation
            assert _state(supervisor)["operations"] == 1

            release.set()
            worker.join(10)
            assert not worker.is_alive()
            worker = None
            assert len(results) == 1
            assert results[0].returncode == 0
            assert _state(supervisor)["operations"] == 0
        finally:
            release.set()
            if worker is not None:
                worker.join(10)
            supervisor.shutdown()


class TestIndependentSupervisors:
    def test_two_supervisors_and_a_standalone_authority_cannot_share_a_slot(self, tmp_path):
        pool, _slot, spec = _layout(tmp_path)
        first, first_created = _supervisor(pool, spec, wiper=lambda roots: None)
        second, second_created = _supervisor(pool, spec, wiper=lambda roots: None)
        try:
            lease = first.claim("slot-1")
            assert isinstance(lease, WorkerLease)
            assert len(first_created) == 1
            before_paths = _state_paths(_state(first))

            denied = _refusal(
                second.claim("slot-1"), WorkerRefusalReason.ISOLATION_UNPROVEN
            )
            assert denied.detail.startswith(OWNERSHIP_REFUSED)
            assert second_created == [], "a competing owner must not start an envelope"

            with pytest.raises(SlotIdentityRefused) as caught:
                SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
            _refused(caught, OWNERSHIP_REFUSED)

            first.shutdown()
            standalone = SlotOwnership.acquire(spec, pool=pool, custody=CustodyRoot("test caller"))
            try:
                denied_by_standalone = _refusal(
                    second.claim("slot-1"), WorkerRefusalReason.ISOLATION_UNPROVEN
                )
                assert denied_by_standalone.detail.startswith(OWNERSHIP_REFUSED)
                assert second_created == []
            finally:
                standalone.close()

            acquired = second.claim("slot-1")
            assert isinstance(acquired, WorkerLease), acquired
            assert len(second_created) == 1
            assert _state_paths(_state(second)) == before_paths
        finally:
            first.shutdown()
            second.shutdown()
