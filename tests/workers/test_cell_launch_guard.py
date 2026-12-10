"""The L6 secure-cell launch condition: where it is asked and what it refuses.

These are the discriminating unit tests for the L6 product integration: an
unprotected cell process cannot create an envelope, build an M1-M8 command,
launch through a gated primitive, take a slot authority, or run through an
injected stand-in; the supported driver entry judges the driver before the
user map and hands control to the owner-bound API before any authority; and an
ordinary host is unchanged.  No display or process is created here.
"""

from __future__ import annotations

import fcntl
import os
import sys
from pathlib import Path
from typing import Any, List, Optional

import pytest

import src
import src.workers.cell_l6 as cell_l6
import src.workers.cell_owner as cell_owner
import src.workers.runtime as runtime_module
import src.workers.supervisor as supervisor_module
from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
from src.workers.runtime import RUNTIME_IDENTITY, ConfinementRefused, WorkerRuntime
from src.workers.slot_identity import SlotIdentityRefused
from src.workers.supervisor import Supervisor


class _Contract:
    """A stand-in src.cell_a2 recording what the worker code asks it."""

    def __init__(self, *, required: bool, refusal: Optional[str] = None):
        self.required = required
        self.refusal = refusal
        self.owner_calls: List[bool] = []
        self.owned_calls: List[tuple] = []
        self.owned_status = 0

    def cell_required(self) -> bool:
        return self.required

    def owner_refusal(self, *, namespace_init: bool = False) -> Optional[str]:
        self.owner_calls.append(namespace_init)
        return self.refusal

    def run_owned(self, kind, argv, *, namespace_init: bool = False, source_fd=None) -> int:
        self.owned_calls.append((kind, list(argv), namespace_init, source_fd))
        return self.owned_status


def _install(monkeypatch, contract: Any) -> Any:
    """Install ``contract`` as the shared ``src.cell_a2`` import, restored by monkeypatch."""
    monkeypatch.setitem(sys.modules, "src.cell_a2", contract)
    monkeypatch.setattr(src, "cell_a2", contract, raising=False)
    return contract


# ── cell_owner: standard script semantics and custody ──────────────────────


def _driver(tmp_path: Path, body: str, name: str = "driver.py") -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    path.chmod(0o644)
    return path


def test_script_argv_main_module_and_exit_status(monkeypatch, tmp_path, capsys):
    _install(monkeypatch, _Contract(required=False))
    path = _driver(
        tmp_path,
        "import sys, __main__\n"
        "assert __main__.__file__ == sys.argv[0]\n"
        "if __name__ == '__main__':\n"
        "    print(repr(sys.argv[1:]))\n"
        "    sys.exit(7)\n",
    )

    with pytest.raises(SystemExit) as stopped:
        cell_owner.run_owned_driver(str(path), ["a b", "c"])

    assert stopped.value.code == 7
    assert capsys.readouterr().out == "['a b', 'c']\n"


@pytest.mark.parametrize("relative", ["driver.py", "sub/driver.py", ""])
def test_a_relative_or_empty_driver_is_refused(relative):
    assert cell_owner.driver_refusal(relative, require_root=False) is not None


def test_a_symlinked_driver_is_refused(tmp_path):
    target = _driver(tmp_path, "pass\n", "real.py")
    link = tmp_path / "link.py"
    link.symlink_to(target)

    reason = cell_owner.driver_refusal(str(link), require_root=False)

    assert reason is not None and "symbolic link" in reason


@pytest.mark.parametrize("mode", [0o664, 0o646, 0o666, 0o4755, 0o2755])
def test_a_driver_another_account_can_change_or_privilege_is_refused(tmp_path, mode):
    path = _driver(tmp_path, "pass\n")
    path.chmod(mode)

    reason = cell_owner.driver_refusal(str(path), require_root=False)

    assert reason is not None and ("setuid" in reason or "writable" in reason)


def test_cell_custody_requires_root_ownership(tmp_path):
    import os

    if os.geteuid() == 0:
        pytest.skip("the cell's rule is only discriminating for a non-root caller")
    path = _driver(tmp_path, "pass\n")

    reason = cell_owner.driver_refusal(str(path), require_root=True)

    assert reason is not None and "not root" in reason


def test_a_non_regular_driver_is_refused(tmp_path):
    directory = tmp_path / "not-a-file.py"
    directory.mkdir()

    assert "not a regular file" in (cell_owner.driver_refusal(str(directory), require_root=False) or "")


# ── the owner-bound API: judge before the user map, then hand over ─────────


def test_already_bound_owner_cannot_select_an_unjudged_driver(monkeypatch, tmp_path):
    _install(monkeypatch, _Contract(required=True))
    path = _driver(tmp_path, "raise AssertionError('unjudged code ran')\n")
    assert cell_owner.run_owned_driver(str(path)) == cell_owner.EXIT_REFUSED


def test_the_api_runs_directly_on_an_ordinary_host(monkeypatch, tmp_path):
    contract = _install(monkeypatch, _Contract(required=False, refusal=None))
    path = _driver(tmp_path, "import sys\nsys.exit(4)\n")
    monkeypatch.setattr(cell_owner, "driver_refusal", lambda driver, *, require_root: None)

    with pytest.raises(SystemExit) as stopped:
        cell_owner.run_owned_driver(str(path))

    assert stopped.value.code == 4
    assert contract.owned_calls == []


def test_the_owner_receives_the_captured_bytes_in_a_sealed_memfd(monkeypatch, tmp_path):
    """A replacement between the host judgment and the exec'd owner cannot be what executes."""
    captured = b"print('captured')\n"

    class SealingContract(_Contract):
        def run_owned(self, kind, argv, *, namespace_init=False, source_fd=None):
            assert kind == "driver"
            # F_GET_SEALS: the handoff descriptor is sealed, so it cannot be rewritten or grown.
            assert fcntl.fcntl(source_fd, 1034) & 0x1
            carried = os.pread(source_fd, len(captured) + 1, 0)
            path.write_text("raise AssertionError('the replacement ran')\n", encoding="utf-8")
            assert carried == captured
            return 0

    _install(monkeypatch, SealingContract(required=True, refusal="not the admitted PID1 owner"))
    path = _driver(tmp_path, "print('captured')\n")
    monkeypatch.setattr(cell_owner, "driver_refusal", lambda driver, *, require_root: None)
    monkeypatch.setattr(cell_owner, "_read_pinned", lambda path, *, require_root: (captured, None))

    assert cell_owner.run_owned_driver(str(path)) == 0


# ── cell_l6: a thin supported entry over the API ───────────────────────────


def test_the_entry_requires_an_absolute_driver(monkeypatch, capsys):
    calls: List[tuple] = []
    monkeypatch.setattr(cell_l6, "run_owned_driver", lambda driver, args: calls.append((driver, args)) or 0)

    assert cell_l6.main(["relative.py"]) == cell_l6.EXIT_REFUSED
    assert "absolute path" in capsys.readouterr().err
    assert calls == []


def test_the_entry_hands_the_exact_driver_and_arguments_to_the_api(monkeypatch):
    calls: List[tuple] = []
    monkeypatch.setattr(
        cell_l6, "run_owned_driver", lambda driver, args: calls.append((driver, list(args))) or 3
    )

    assert cell_l6.main(["/opt/vtcu-l6/driver.py", "x", "y"]) == 3
    assert calls == [("/opt/vtcu-l6/driver.py", ["x", "y"])]


# ── WorkerRuntime: no envelope or command without the admitted owner ───────


def _spec(pool: Path, slot: str = "slot-1", display: str = ":187") -> WorkerSpec:
    slot_root = pool / slot
    return WorkerSpec(
        slot_id=slot,
        runtime=RUNTIME_IDENTITY,
        display=display,
        bus_address=f"unix:path={slot_root}/bus-socket",
        xdg_roots={key: str(slot_root / key) for key in REQUIRED_XDG_ROOTS},
        app_identity="benign-l6-probe",
        fixture_set="",
        clipboard="x11-display",
        artifact_root=str(slot_root / "artifacts"),
        policy_context="canonical",
    )


def _refusing(namespace_init: bool = False) -> str:
    return "not the admitted PID1 owner"


def test_start_refuses_an_unprotected_cell_process_before_any_effect(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime_module, "_cell_owner_refusal", _refusing)
    pool = tmp_path / "pool"
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())

    receipt = runtime.start()

    assert receipt.ready is False
    assert "cell protection refused" in receipt.detail
    assert "not the admitted PID1 owner" in receipt.detail
    assert runtime.ownership is None, "no slot authority was taken"
    assert not pool.exists(), "no directory, warm, display or bus was created"


def test_start_refuses_an_injected_launch_seam_in_a_cell(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime_module, "_cell_owner_refusal", lambda namespace_init=False: None)
    monkeypatch.setattr(runtime_module, "_cell_required", lambda: True)
    pool = tmp_path / "pool"
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), birth_gate=False)

    receipt = runtime.start()

    assert receipt.ready is False
    assert "injected launch seam" in receipt.detail
    assert not pool.exists()


def test_payload_command_refuses_an_unprotected_cell_before_binding(monkeypatch, tmp_path):
    monkeypatch.setattr(runtime_module, "_cell_owner_refusal", _refusing)
    pool = tmp_path / "pool"
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())

    with pytest.raises(ConfinementRefused, match="cell protection refused"):
        runtime.payload_command(["/bin/true"])

    assert runtime.ownership is None
    assert not pool.exists(), "the command builder must not bind the slot first"


def test_gated_launch_primitives_refuse_an_unprotected_cell(monkeypatch):
    import src.workers.sandbox_birth as sandbox_birth

    monkeypatch.setattr(sandbox_birth, "_cell_owner_refusal", _refusing)

    with pytest.raises(sandbox_birth.SandboxUnattested, match="cell protection refused"):
        sandbox_birth.GatedPopen(["/bin/true"])


# ── Supervisor: authority is refused before locks, leases or evidence ──────


def test_supervisor_refuses_an_unprotected_cell_before_any_effect(monkeypatch, tmp_path):
    monkeypatch.setattr(supervisor_module, "_cell_owner_refusal", _refusing)
    pool = tmp_path / "pool"

    with pytest.raises(SlotIdentityRefused, match="cell protection refused"):
        Supervisor([_spec(pool)], pool=pool)

    assert not pool.exists(), "no lock, lease, slot or evidence directory was created"


def test_supervisor_refuses_an_injected_runtime_factory_in_a_cell(monkeypatch, tmp_path):
    monkeypatch.setattr(supervisor_module, "_cell_owner_refusal", lambda namespace_init=False: None)
    monkeypatch.setattr(supervisor_module, "_cell_required", lambda: True)
    pool = tmp_path / "pool"

    with pytest.raises(SlotIdentityRefused, match="injected runtime factory"):
        Supervisor([_spec(pool)], pool=pool, runtime_factory=lambda spec: None)

    assert not pool.exists()


def test_supervisor_constructs_for_the_admitted_owner_with_real_defaults(monkeypatch, tmp_path):
    monkeypatch.setattr(supervisor_module, "_cell_owner_refusal", lambda namespace_init=False: None)
    monkeypatch.setattr(supervisor_module, "_cell_required", lambda: True)
    pool = tmp_path / "pool"

    supervisor = Supervisor([_spec(pool)], pool=pool)

    assert supervisor.slot_states()[0]["slot_id"] == "slot-1"
    assert not pool.exists(), "construction alone takes no authority"


def test_membership_publishes_cell_first_edge_only_in_a_cell():
    from src.workers.membership import CELL_FIRST_EDGE, membership

    rows = membership(domain=None, owner={}, bus_owner="supervisor", launches={}, counts={}, cell=True)
    assert rows["cell"]["namespace_bound_at_creation"] is True
    assert all(row["first_edge"] == CELL_FIRST_EDGE for row in rows["classes"])

    ordinary = membership(domain=None, owner={}, bus_owner="payload", launches={}, counts={})
    assert "cell" not in ordinary
    assert all("D2 creation-held binding: not met" in row["first_edge"] for row in ordinary["classes"])
