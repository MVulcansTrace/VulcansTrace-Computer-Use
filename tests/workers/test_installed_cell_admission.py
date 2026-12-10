"""Run in a neutral directory as the unprivileged cell client, outside an owner.

The admission regressions use APIs present on the defective predecessor.
An ordinary distro has no such launch contract; it is not a passing cell row.
"""
from pathlib import Path
import os
import signal
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not Path("/etc/vtcu/a11y-bus.conf").is_file() or os.getuid() == 0,
    reason="requires the deployed secure cell and an unprivileged cold caller",
)


def test_unprotected_client_cannot_start_even_its_first_worker():
    from src.platform.a11y_client import A11yClient
    from src.platform.contracts import WorkerError

    client = A11yClient()
    try:
        with pytest.raises(WorkerError, match="owner-bound"):
            client.start()
        assert client.generation == 0
    finally:
        client.stop()


def test_unprotected_supervisor_takes_no_evidence_or_slot_authority(tmp_path):
    from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
    from src.workers.runtime import RUNTIME_IDENTITY
    from src.workers.slot_identity import SlotIdentityRefused
    from src.workers.supervisor import Supervisor

    pool = tmp_path / "pool"
    slot = pool / "slot"
    spec = WorkerSpec(slot_id="slot", runtime=RUNTIME_IDENTITY, display=":187", bus_address="supervisor-held",
                      xdg_roots={k: str(slot / k) for k in REQUIRED_XDG_ROOTS}, app_identity="cell-admission",
                      fixture_set="", clipboard="x11-display", artifact_root=str(slot / "artifacts"),
                      policy_context="cell-admission")
    with pytest.raises(SlotIdentityRefused, match="admitted L6 PID-1 owner"):
        supervisor = Supervisor([spec], pool=pool)
        supervisor.shutdown()
    assert not pool.exists()


@pytest.mark.parametrize("catch", [True, False], ids=["caught", "uncaught"])
def test_l6_preserves_keyboard_interrupt_and_wait_status(catch):
    # Deploy this test file under root custody like every supported L6 driver.
    # Use the real entry point and wait status, not a synthesized receipt.
    run = subprocess.run(
        [sys.executable, "-I", "-m", "src.workers.cell_l6", __file__, "catch" if catch else "propagate"],
        capture_output=True, text=True, timeout=15, cwd="/",
    )
    assert run.returncode == (47 if catch else -signal.SIGINT), run.stderr
    assert ("driver handled interruption" in run.stdout) is catch


if __name__ == "__main__":
    try:
        signal.raise_signal(signal.SIGINT)
    except KeyboardInterrupt:
        if sys.argv[-1] != "catch":
            raise
        print("driver handled interruption")
        sys.exit(47)
