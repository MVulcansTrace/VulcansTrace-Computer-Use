"""An explicit continuation releases only this owner's witnessed-ended sandbox authority."""
from __future__ import annotations

import subprocess

import pytest

from src.workers.runtime import WorkerRuntime
from src.workers.sandbox_birth import GatedPopen, PinnedInit
from tests.workers.test_sandbox_birth import (
    _held_elsewhere,
    _INTERPRETER,
    _lock_file,
    _spec,
    needs_gate,
    pool,  # noqa: F401 - shared short-path fixture
)


@needs_gate
def test_explicit_stop_releases_retained_authority_only_after_a_witnessed_end(pool, monkeypatch):
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
    command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", "import time; time.sleep(60)"])
    process = None
    gate = command.birth
    assert gate is not None
    try:
        process = GatedPopen(
            command, env=runtime.payload_env(), pass_fds=command.pass_fds,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        command.close()
        init = gate.init
        assert init is not None
        kill, exited = PinnedInit.kill, PinnedInit.exited
        with monkeypatch.context() as patch:
            # Modeled cleanup/observation failure, not a claim that SIGKILL failed.
            patch.setattr(PinnedInit, "kill", lambda pinned: None if pinned is init else kill(pinned))
            patch.setattr(PinnedInit, "exited", lambda pinned, timeout=0.0:
                          False if pinned is init else exited(pinned, timeout))
            assert not gate.contain(timeout=0.001)
            first = runtime.stop(kill_timeout=0.001)
        lock = _lock_file(pool)
        assert not first.clean
        assert init.pid in first.surviving_pids
        assert _held_elsewhere(lock), "unwitnessed termination released the lifetime lock"

        assert gate.contain(timeout=5.0), "the restored pidfd path did not witness namespace termination"
        process.wait(timeout=5.0)
        assert _held_elsewhere(lock), "containment alone must not release the owner's authority"
        runtime.stop(kill_timeout=0.001)
        assert not first.clean, "continuation concealed the earlier failed teardown"
        assert not _held_elsewhere(lock), "explicit continuation retained an ended sandbox's authority"
        with pytest.raises(RuntimeError, match="already stopped"):
            runtime.stop()
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5.0)
        command.close()
        # The predecessor fails at the second stop; release only after the real
        # pidfd witnessed the end, so the failing-before regression leaks no lock.
        if gate.closed and runtime.ownership is not None:
            runtime.ownership.close()
