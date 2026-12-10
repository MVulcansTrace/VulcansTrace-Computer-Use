"""An envelope daemon's own termination reaches its owner - a signal death as that signal, an exit as its code.

bubblewrap's sandbox init renders a signalled command as the ordinary exit ``128 + N``; a daemon launch (the
launcher's ``daemon`` mode) pins the daemon before it runs and reports the daemon's own wait status instead, so the
keeper's re-raise carries it.  Each case launches a real held command through the real keeper, launcher and
bubblewrap chain, in the Xvfb daemon's slot.
"""
from __future__ import annotations

import os
import signal
import time

from src.workers.runtime import WorkerRuntime
from tests.workers.test_sandbox_birth import (
    _INTERPRETER,
    _spec,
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
    gate = runtime._births["xvfb"]
    # The held command was pinned by this owner before its release, while the keeper was launched.
    assert gate.command is not None and gate.command_admitted is True, gate.evidence()
    deadline = time.monotonic() + 10.0
    comm = os.path.basename(_INTERPRETER)[:15]
    while not gate.command_exec_observed:
        # The pinned process is the hold until it is released; then it execs the command in place, and the gate
        # sees the command's own name on the very process it pinned.
        assert time.monotonic() < deadline, "the held command never ran"
        assert gate.command_running(), f"the held command ended before it ran ({gate.command_end()})"
        time.sleep(0.01)
    assert open(f"/proc/{gate.command.pid}/comm", encoding="utf-8").read().strip() == comm
    return keeper, gate


@needs_gate
def test_a_daemon_killed_by_a_signal_reaches_its_owner_as_that_signal(pool):
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
    runtime._require_ownership(create=True)
    try:
        keeper, gate = _launch_held(runtime, "import time; time.sleep(60)")
        os.kill(gate.command.pid, signal.SIGKILL)
        assert keeper.wait(timeout=10.0) == -signal.SIGKILL
        assert gate.command_end() == signal.SIGKILL  # the daemon's own raw wait status
        detail = runtime._daemon_end_detail("xvfb", "Xvfb", keeper)
        assert f"(pid {gate.command.pid}) was killed by signal 9 (SIGKILL)" in detail
    finally:
        runtime.stop(kill_timeout=5.0)


@needs_gate
def test_a_daemon_that_exits_137_reaches_its_owner_as_exit_137(pool):
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
    runtime._require_ownership(create=True)
    try:
        keeper, gate = _launch_held(runtime, "import os, time; time.sleep(0.5); os._exit(137)")
        assert keeper.wait(timeout=10.0) == 137
        assert gate.command_end() == 137 << 8
        detail = runtime._daemon_end_detail("xvfb", "Xvfb", keeper)
        assert f"(pid {gate.command.pid}) exited with code 137" in detail
    finally:
        runtime.stop(kill_timeout=5.0)
