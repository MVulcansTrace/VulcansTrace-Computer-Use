"""Discriminators on real envelopes: the identities a start attests, and what a teardown may credit.

Real bubblewrap, real keepers, real Xvfb and dbus-daemon where an envelope is started.  Every fault is a real
process event the product cannot see coming - a SIGKILL or SIGSTOP of a pinned process - and every observation is
what the receipts say about it, checked against identities observed from outside through ``/proc``.

* An envelope daemon's own process is pinned by its owner while it waits at its hold, before it can run; a
  daemon that dies at once, or before any readiness checkpoint, is named by that identity; a held command the
  owner cannot pin is never released.
* A start declares its whole identity contract, establishes every member of it - the bus included - before
  any phase is credited, and every phase is judged against the complete set.
* A keeper's cleanup is credited only from its own report; a keeper killed from outside while it could not
  run reports nothing and is recorded as unconfirmed, with the kernel's containment witness kept apart.
* Once the display runs, a bus daemon's owner key or its keeper's report pipe whose
  construction fails at a raw end's close (*modeled* custody ``_close``) leaves no descriptor of that pipe in any
  process beyond what the fault model itself kept, never touches a descriptor that took a freed number, and the
  real stop (or revoke) that follows names the unsettled end instead of reading clean.
* A ``start()`` cut short at the display keeper's report (*modeled* ``_Seam``) and retried while the
  interruption - and the traceback that keeps the first report alive - is kept closes that report before its role
  names another: the stop is clean and no process holds its pipe.  Cut after the keeper was created (``handoff``),
  the first launch had a process and no pinned init, so its end is unwitnessed: the retry builds
  nothing, the stop is unclean and keeps the authority, and still no process holds the first report's pipe.
"""

from __future__ import annotations

import contextlib
import errno
import os
import signal
import time
from pathlib import Path

import pytest

import src.workers.descriptor_custody as custody_module
from src.workers.runtime import WorkerRuntime
from src.workers.sandbox_birth import SandboxGate
from tests.workers.test_construction_custody import _Cut, _Seam, _Tap
from tests.workers.test_descriptor_custody_repair import _Signals
from tests.workers.test_sandbox_birth import (
    _INTERPRETER,
    _alive,
    _spec,
    _starttime,
    needs_envelope,
    needs_gate,
    pool,  # noqa: F401 - shared short-path fixture
)


def _launch_held(runtime: WorkerRuntime, program: str):
    command = runtime._sandbox_command([_INTERPRETER, "-I", "-S", "-c", program], daemon=True, launch_class="M7")
    try:
        keeper = runtime._spawn_keeper("xvfb", command, runtime._envelope_env(), pass_fds=command.pass_fds)
    finally:
        command.close()
    assert keeper is not None
    return keeper, runtime._births["xvfb"]


def _state(pid: int) -> str:
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    return raw[raw.rindex(b")") + 2:].split()[0].decode()


@needs_gate
def test_a_held_daemon_is_pinned_by_its_owner_before_it_can_run(pool):
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
    runtime._require_ownership(create=True)
    try:
        keeper, gate = _launch_held(runtime, "import time; time.sleep(60)")
        pinned = gate.command
        assert pinned is not None and gate.command_admitted is True, gate.evidence()
        # Pinned while it still waited at its hold: the hold (or bubblewrap's child before its exec), never the
        # daemon itself - yet the very incarnation the daemon runs as afterwards.
        assert gate.command_comm_at_pin in ("sh", "bwrap"), gate.command_comm_at_pin
        deadline = time.monotonic() + 10.0
        while not gate.command_exec_observed:
            assert time.monotonic() < deadline and gate.command_running(), gate.evidence()
            time.sleep(0.01)
        assert gate.command_start == _starttime(pinned.pid)
        evidence = gate.evidence()
        assert evidence["owner_key"]["admitted"] is True
        assert [entry["role"] for entry in evidence["chain"]] == ["launcher", "namespace init"]
    finally:
        runtime.stop(kill_timeout=5.0)


@needs_gate
def test_a_daemon_that_dies_at_once_is_named_by_the_identity_pinned_before_its_release(pool):
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
    runtime._require_ownership(create=True)
    try:
        keeper, gate = _launch_held(runtime, "import os; os._exit(3)")
        pinned = gate.command
        assert pinned is not None and gate.command_admitted is True
        assert keeper.wait(timeout=10.0) == 3
        detail = runtime._daemon_end_detail("xvfb", "Xvfb", keeper)
        assert f"(pid {pinned.pid}" in detail and "exited with code 3" in detail, detail
    finally:
        runtime.stop(kill_timeout=5.0)


@needs_gate
def test_a_held_command_its_owner_cannot_pin_is_never_released(pool, monkeypatch):
    spec = _spec(pool)
    marker = Path(spec.artifact_root) / "daemon-ran"
    monkeypatch.setattr(SandboxGate, "_pin_child", lambda self, init, pid: (None, "injected: the command does not verify"))
    runtime = WorkerRuntime(spec, pool=pool, siblings=())
    runtime._require_ownership(create=True)
    try:
        keeper, gate = _launch_held(runtime, f"open({str(marker)!r}, 'w').write('ran')")
        assert "injected" in runtime._birth_failures.get("xvfb", ""), runtime._birth_failures
        assert gate.command_admitted is False and gate.closed, gate.evidence()
        keeper.wait(timeout=10.0)
        assert not marker.exists(), "the daemon ran without its owner's key"
    finally:
        runtime.stop(kill_timeout=5.0)


def _kill_pinned(gate: SandboxGate) -> tuple:
    """SIGKILL the gate's pinned command through a pidfd of our own; ``(pid, starttime)`` it had."""
    pinned = gate.command
    assert pinned is not None
    started = _starttime(pinned.pid)
    fd = os.pidfd_open(pinned.pid)
    try:
        signal.pidfd_send_signal(fd, signal.SIGKILL)
    finally:
        os.close(fd)
    deadline = time.monotonic() + 5.0
    while _alive(pinned.pid, started):
        assert time.monotonic() < deadline, "the pinned daemon did not die"
        time.sleep(0.005)
    return pinned.pid, started


@needs_envelope
def test_a_display_daemon_killed_before_its_first_checkpoint_is_named(pool, monkeypatch):
    killed: list = []
    original = WorkerRuntime._await_display_socket

    def kill_first(self, timeout):
        if not killed:
            killed.append(_kill_pinned(self._births["xvfb"]))
        return original(self, timeout)

    monkeypatch.setattr(WorkerRuntime, "_await_display_socket", kill_first)
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    try:
        receipt = runtime.start(readiness_timeout=10.0)
        (pid, started), = killed
        assert receipt.ready is False
        assert receipt.detail.startswith("readiness phase establishment (display): "), receipt.detail
        assert f"(pid {pid}" in receipt.detail and "signal 9" in receipt.detail, receipt.detail
        command = receipt.identity["sandbox_birth"]["daemons"]["xvfb"]["command"]
        assert (command["pid"], command["start_ticks"]) == (pid, started)
        assert receipt.identity["readiness"]["refusal"]["pending"] == ["display", "bus"]
    finally:
        runtime.stop(kill_timeout=5.0)


@needs_envelope
def test_a_bus_daemon_killed_before_its_address_is_named(pool, monkeypatch):
    killed: list = []
    original = WorkerRuntime._start_bus_daemon

    def launch_then_kill(self):
        launched = original(self)
        if launched:
            killed.append(_kill_pinned(self._births["bus"]))
        return launched

    monkeypatch.setattr(WorkerRuntime, "_start_bus_daemon", launch_then_kill)
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    try:
        receipt = runtime.start(readiness_timeout=10.0)
        (pid, started), = killed
        assert receipt.ready is False
        assert f"(pid {pid}" in receipt.detail and "signal 9" in receipt.detail, receipt.detail
        assert "printed no address" not in receipt.detail
        command = receipt.identity["sandbox_birth"]["daemons"]["bus"]["command"]
        assert (command["pid"], command["start_ticks"]) == (pid, started)
    finally:
        runtime.stop(kill_timeout=5.0)


@needs_envelope
def test_every_phase_is_judged_against_the_complete_contract(pool):
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    try:
        receipt = runtime.start(readiness_timeout=10.0)
        assert receipt.ready is True, receipt.detail
        readiness = receipt.identity["readiness"]
        roles = ["bus", "display", "domain", "owner"]
        assert readiness["complete"] is True and readiness["attested"] is True
        assert sorted(readiness["required"]) == roles
        first_phase = readiness["phases"][0]["t_mono"]
        assert readiness["t_complete_mono"] <= first_phase, "a phase ran before the contract was complete"
        for phase in readiness["phases"]:
            assert phase["required_roles"] == roles and phase["equal"] is True, phase["phase"]
            assert sorted(phase["observed"]) == roles, phase["phase"]
        checkpoints = [entry["checkpoint"] for entry in readiness["establishment"]]
        assert checkpoints == ["owner", "domain", "display", "bus", "complete"]
        assert readiness["establishment"][2]["pending"] == ["bus"]  # pending is named, never silently omitted
    finally:
        runtime.stop(kill_timeout=5.0)


@needs_envelope
def test_a_healthy_stop_credits_each_keeper_from_its_own_report(pool):
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    assert runtime.start(readiness_timeout=10.0).ready is True
    receipt = runtime.stop(kill_timeout=5.0)
    assert receipt.clean, receipt.errors
    for role in ("bus", "xvfb"):
        record = receipt.identity["teardown"][role]
        assert record["keeper_cleanup"]["state"] == "confirmed", record
        assert record["keeper_report"]["sweep"] == "complete"
        assert record["containment"]["witnessed"] is True
    cleanup = receipt.identity["cleanup"]
    assert cleanup["requested_unconfirmed"] == [] and cleanup["unresolved"] == []


@needs_envelope
@pytest.mark.parametrize("role", ["xvfb", "bus"])
def test_a_stopped_keeper_killed_from_outside_is_never_credited_with_a_sweep(pool, role):
    """SIGSTOP the keeper, let stop() deliver SIGTERM, SIGKILL the keeper before the fallback."""
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    assert runtime.start(readiness_timeout=10.0).ready is True
    handle = runtime._busd if role == "bus" else runtime._xvfb
    started = _starttime(handle.pid)
    fd = os.pidfd_open(handle.pid)
    try:
        signal.pidfd_send_signal(fd, signal.SIGSTOP)
        deadline = time.monotonic() + 5.0
        while _state(handle.pid) != "T":
            assert time.monotonic() < deadline
            time.sleep(0.001)
        terminate = handle.terminate

        def request_then_external_kill():
            terminate()
            assert _alive(handle.pid, started) and _state(handle.pid) == "T"
            signal.pidfd_send_signal(fd, signal.SIGKILL)

        handle.terminate = request_then_external_kill
        receipt = runtime.stop(kill_timeout=5.0)
    finally:
        os.close(fd)
    record = receipt.identity["teardown"][role]
    assert handle.returncode == -signal.SIGKILL
    assert record["keeper_cleanup"]["state"] == "unconfirmed", record
    assert record["keeper_report"] is None and not record["keeper_sweep"].startswith(("ran", "confirmed"))
    assert record["containment"]["witnessed"] is True, record["containment"]
    cleanup = receipt.identity["cleanup"]
    assert any(entry.startswith(f"{role} keeper") for entry in cleanup["requested_unconfirmed"]), cleanup
    assert cleanup["unresolved"] == []
    # Nothing else is owed: the kernel's witness covered the whole launch, so the receipt is not an obligation.
    assert receipt.clean, receipt.errors


@needs_envelope
def test_a_forced_fallback_keeps_its_receipt_unclean_and_says_no_sweep_was_reported(pool):
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
    assert runtime.start(readiness_timeout=10.0).ready is True
    handle = runtime._xvfb
    os.kill(handle.pid, signal.SIGSTOP)
    receipt = runtime.stop(kill_timeout=0.5)
    record = receipt.identity["teardown"]["xvfb"]
    assert record["fallback_by"] == "stop" and record["keeper_cleanup"]["state"] == "unconfirmed"
    assert receipt.clean is False
    assert any("forced fallback" in error and "no completed sweep was reported" in error for error in receipt.errors)
    assert "xvfb" in receipt.identity["cleanup"]["owner_cleanup"]["keeper_fallback"]


def _holders(identity: tuple) -> list:
    """Every process's descriptors that name ``identity`` (``(pid, fd)``), from an independent ``/proc`` scan."""
    found = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            names = os.listdir(proc / "fd")
        except OSError:
            continue
        for name in names:
            try:
                st = os.stat(proc / "fd" / name)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) == tuple(identity):
                found.append((int(proc.name), int(name)))
    return sorted(found)


#: The bus daemon's two constructions the display is already running beside: its gate's owner key and its
#: keeper's report pipe, by the role prefix of their raw ends.
_BUS_PIPES = {"key": "dbus-daemon (slot-a) daemon owner key", "report": "bus keeper report"}


@needs_envelope
@pytest.mark.parametrize("fault", ["read-before", "read-consumed", "read-recycled-sigint", "write-before"])
@pytest.mark.parametrize("target", ["key", "report"])
def test_a_bus_construction_whose_raw_close_fails_beside_a_running_display_never_stops_clean(
    pool, monkeypatch, target, fault,
):
    """The independent witness's cells on the real envelope, then the real stop."""
    end = 0 if fault.startswith("read") else 1
    mode = fault.split("-")[1]
    signals = _Signals(KeyboardInterrupt("a real SIGINT after the consumed close")) if "sigint" in fault else None
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    tap = _Tap(monkeypatch, _BUS_PIPES[target], end=end, mode=mode, signals=signals)
    failure = None
    started = None
    try:
        with signals if signals is not None else contextlib.nullcontext():
            try:
                started = runtime.start(readiness_timeout=10.0)
            except BaseException as exc:  # noqa: BLE001 - which one, and whether it is the injected object, is asserted
                failure = exc
        assert runtime._xvfb is not None and tap.pair is not None, "the bus construction never ran through custody"
        assert tap.fired == tap.pair[end], "the modeled close never landed"
    finally:
        receipt = runtime.stop(kill_timeout=5.0)
    raw = f"{_BUS_PIPES[target]} (raw {('read', 'write')[end]} end)"
    if mode == "recycled":
        assert failure is signals.delivered[0], failure  # the interruption itself, never a cleanup's
    elif target == "key":
        assert failure is None and started is not None and started.ready is False
        assert "the sandbox's birth gate cannot be built ([Errno 5]" in started.detail, started.detail
    else:
        assert isinstance(failure, OSError) and failure.errno == errno.EIO and raw in str(failure), repr(failure)
    owed = f"descriptor custody incomplete: the close outcome is uncertain for {raw} fd {tap.fired}"
    assert not receipt.clean and any(error.startswith(owed) for error in receipt.errors), receipt.errors
    assert any(entry.startswith(owed) for entry in receipt.identity["cleanup"]["unresolved"])
    # The display that ran beside the failed construction is down, its end witnessed by the kernel; nothing survives.
    assert receipt.surviving_pids == [] and runtime._xvfb.poll() is not None
    assert receipt.identity["cleanup"]["kernel_containment"]["xvfb"]["witnessed"] is True
    # Physically: no process holds the pipe but the end the modeled close itself kept open, in this process.
    kept = [(os.getpid(), tap.fired)] if mode == "before" else []
    assert _holders(tap.identity) == kept
    assert tap.later == 0
    if mode == "recycled":
        assert tap.decoy_intact(), "an unrelated descriptor that took the freed number was touched"
    tap.discard_left()


@needs_envelope
def test_a_bus_key_construction_interrupted_before_any_raw_close_settles_everything_and_stops_clean(pool, monkeypatch):
    """The other side of the same rule: an interruption at the owner key's last re-open (*modeled*, before anything
    opens) fails the construction, whose cleanup closes every descriptor it acquired - so the stop is clean, and no
    process holds the key's pipe."""
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    tap = _Tap(monkeypatch, _BUS_PIPES["key"], mode="observe")
    interruption = KeyboardInterrupt("at the owner key's namespace-init re-open")
    real_open = custody_module._open

    def interrupted_open(path, flags, mode=0o777, **kwargs):
        if tap.pair is not None and path == f"/proc/self/fd/{tap.pair[0]}":
            raise interruption
        return real_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(custody_module, "_open", interrupted_open)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            runtime.start(readiness_timeout=10.0)
    finally:
        receipt = runtime.stop(kill_timeout=5.0)
    assert raised.value is interruption and tap.pair is not None
    assert receipt.clean, receipt.errors
    assert receipt.identity["cleanup"]["unresolved"] == []
    assert _holders(tap.identity) == []


@needs_envelope
def test_a_revocation_after_a_failed_owner_key_construction_names_the_unsettled_end(pool, monkeypatch):
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    tap = _Tap(monkeypatch, _BUS_PIPES["key"], end=0, mode="consumed")
    try:
        started = runtime.start(readiness_timeout=10.0)
        assert started.ready is False and tap.fired is not None, started.detail
        revoked = runtime.revoke(timeout=5.0)
    finally:
        stopped = runtime.stop(kill_timeout=5.0)
    owed = f"descriptor custody incomplete: the close outcome is uncertain for {_BUS_PIPES['key']} (raw read end)"
    for receipt in (revoked, stopped):
        assert not receipt.clean and any(error.startswith(owed) for error in receipt.errors), receipt.errors
    assert revoked.surviving_pids == [] and _holders(tap.identity) == []


@needs_envelope
def test_a_retried_start_closes_the_report_its_interrupted_attempt_left_and_stops_clean(pool, monkeypatch):
    """The independent witness's public sequence on the real envelope.

    The first ``start()`` is cut short at the display keeper's report (*modeled*: ``_Seam``, a raise at a function
    boundary - the report's admission, after its pipe was built and before any keeper exists).  The interruption is
    kept, and its traceback keeps the frame that built the report; ``start()`` is retried, then stopped.  The retry
    closes the first report before its role names another, so the stop is clean and no process holds that pipe.
    """
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    seam = _Seam(monkeypatch, "admission")
    try:
        with pytest.raises(_Cut) as raised:
            runtime.start(readiness_timeout=10.0)
        kept = raised.value
        assert kept is seam.cut and runtime._xvfb is None and runtime._started is False
        first = runtime._keeper_reports["xvfb"]
        assert first.handed is False and len(first.held()) == 2
        identity = first._read.identity
        del raised, first
        assert runtime.start(readiness_timeout=10.0).ready is True
        assert [fd for pid, fd in _holders(identity) if pid == os.getpid()] == []
    finally:
        receipt = runtime.stop(kill_timeout=5.0)
    assert receipt.clean, receipt.errors
    assert receipt.identity["cleanup"]["unresolved"] == []
    deadline = time.monotonic() + 5.0
    while _holders(identity) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert _holders(identity) == []
    assert kept.__traceback__ is not None


@needs_envelope
def test_a_start_cut_short_after_its_keeper_was_created_leaves_that_launch_unwitnessed(pool, monkeypatch):
    """The ``handoff`` cut: this owner's release of the keeper's end raises after the real
    keeper was launched and before it was installed.  The lifetime spawner still ends that keeper and the gate still
    contains its launch, but the keeper was handed the display sandbox's descriptors and no init of that launch was
    pinned, so nothing witnessed its end: the retried start builds no sandbox, the stop is unclean and keeps the slot
    authority - and the first report is still closed, no process holding its pipe.
    """
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), bus_owner="supervisor")
    seam = _Seam(monkeypatch, "handoff")
    try:
        with pytest.raises(_Cut) as raised:
            runtime.start(readiness_timeout=10.0)
        kept = raised.value
        assert kept is seam.cut and runtime._xvfb is None and runtime._started is False
        first = runtime._keeper_reports["xvfb"]
        assert first.handed is True and len(first.held()) == 2
        identity = first._read.identity
        del raised, first
        retried = runtime.start(readiness_timeout=10.0)
        assert retried.ready is False and "could not be witnessed" in retried.detail, retried.detail
    finally:
        receipt = runtime.stop(kill_timeout=5.0)
    assert runtime._stopped and not receipt.clean, receipt.errors
    deadline = time.monotonic() + 5.0
    while _holders(identity) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert _holders(identity) == []
    assert kept.__traceback__ is not None
    runtime.ownership.close()  # test hygiene: the authority the unclean stop retained
