"""Host and interpreter prerequisites of a kernel execution domain.

Every worker runtime - gating or not, with the default launchers or its own -
refuses, naming the facility and before any sandbox process exists, on a host
without ``PIDFD_INFO_EXIT``, without the shell that runs a held daemon's
hold, with a setuid bubblewrap, or under an interpreter other than CPython
with the global interpreter lock. The first candidate refused only in a
gating runtime: ``WorkerRuntime(birth_gate=False)`` built and ran a sandbox
in each of these cases.

The absent facilities are modelled at the one function that reports each of
them; the setuid bubblewrap is a real file with real mode bits on the
runtime's tool path. The refusals are observed where a sandbox would be
built: ``payload_command`` and ``start``. The facilities that are verified by
exercising them, and the real restrictions they are challenged with, are in
``test_host_admission``.
"""

from __future__ import annotations

import os
import shutil
import sys
import sysconfig
import tempfile
from pathlib import Path
from typing import Iterator

import pytest

from src.platform import helper_domain
from src.workers import runtime as runtime_module
from src.workers import sandbox_birth
from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
from src.workers.runtime import RUNTIME_IDENTITY, ConfinementRefused, WorkerRuntime
from src.workers.sandbox_birth import run_gated

_BWRAP = shutil.which("bwrap", path="/usr/bin:/bin")
_INTERPRETER = os.path.realpath(sys.executable)
_WRITE_MARKER = "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text('ran')"

needs_gate = pytest.mark.skipif(
    _BWRAP is None or sandbox_birth.unsupported() is not None,
    reason="needs bwrap and every sandbox-birth facility",
)


@pytest.fixture
def pool() -> Iterator[Path]:
    root = Path(tempfile.mkdtemp(prefix="vt-h-", dir="/var/tmp"))
    try:
        yield root / "p"
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _spec(pool: Path, display: str = ":192") -> WorkerSpec:
    root = pool / "slot-a"
    roots = {key: str(root / key) for key in REQUIRED_XDG_ROOTS}
    for path in roots.values():
        Path(path).mkdir(parents=True, exist_ok=True)
    (root / "artifacts").mkdir(parents=True, exist_ok=True)
    return WorkerSpec(
        slot_id="slot-a", runtime=RUNTIME_IDENTITY, display=display, bus_address="supervisor-held",
        xdg_roots=roots, app_identity="host-prerequisites", fixture_set="", clipboard="x11-display",
        artifact_root=str(root / "artifacts"), policy_context="policy-default",
    )


def _absent_info_exit(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(sandbox_birth, "exit_status_observable", lambda: False)
    return "PIDFD_INFO_EXIT"


def _absent_hold_shell(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(sandbox_birth, "_HOLD_SHELL", "/nonexistent-vtcu/sh")
    return "/nonexistent-vtcu/sh"


def _free_threaded_build(monkeypatch: pytest.MonkeyPatch) -> str:
    real = sysconfig.get_config_var
    monkeypatch.setattr(sysconfig, "get_config_var",
                        lambda name: 1 if name == "Py_GIL_DISABLED" else real(name))
    return "free-threaded"


def _gil_disabled(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(sys, "_is_gil_enabled", lambda: False, raising=False)
    return "global interpreter lock is disabled"


def _other_interpreter(monkeypatch: pytest.MonkeyPatch) -> str:
    class _Implementation:
        name = "pypy"

    monkeypatch.setattr(sys, "implementation", _Implementation())
    return "pypy"


_ABSENCES = [_absent_info_exit, _absent_hold_shell, _free_threaded_build, _gil_disabled, _other_interpreter]


def _launcher_that_must_not_run(*_args, **_kwargs):
    raise AssertionError("a refused runtime handed a command to its launcher")


#: The constructor configurations a sandbox command can be asked for under.
_CONFIGURATIONS = {
    "default": {},
    "birth_gate_false": {"birth_gate": False},
    "birth_gate_true": {"birth_gate": True},
    "injected_runner": {"runner": _launcher_that_must_not_run},
}


def test_this_interpreter_and_host_pass_every_prerequisite() -> None:
    assert sandbox_birth.interpreter_refusal() is None
    assert helper_domain._interpreter_refusal() is None
    if _BWRAP is not None and hasattr(os, "pidfd_open"):
        assert sandbox_birth._hold_shell_missing() is None
        assert runtime_module._bwrap_refusal() is None
        assert sandbox_birth.unsupported() is None
        assert helper_domain._host_refusal() is None


@pytest.mark.parametrize("absence", _ABSENCES, ids=lambda fn: fn.__name__.lstrip("_"))
def test_an_absent_prerequisite_is_named(monkeypatch: pytest.MonkeyPatch, absence) -> None:
    named = absence(monkeypatch)
    detail = sandbox_birth.unsupported()
    assert detail is not None and named in detail


def test_a_hold_shell_that_is_not_executable_is_absent(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    shell = tmp_path / "sh"
    shell.write_text("#!/bin/true\n")
    shell.chmod(0o644)
    monkeypatch.setattr(sandbox_birth, "_HOLD_SHELL", str(shell))
    assert str(shell) in (sandbox_birth._hold_shell_missing() or "")
    shell.chmod(0o755)
    assert sandbox_birth._hold_shell_missing() is None


@pytest.mark.skipif(_BWRAP is None, reason="needs bwrap")
@pytest.mark.parametrize("bits", [0o4755, 0o2755], ids=["setuid", "setgid"])
def test_a_setuid_or_setgid_bubblewrap_is_refused_by_its_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
                                                               bits: int) -> None:
    copy = tmp_path / "bwrap"
    shutil.copy2(_BWRAP, copy)
    copy.chmod(bits)
    monkeypatch.setattr(runtime_module, "_SYSTEM_TOOL_PATH", f"{tmp_path}:/usr/bin:/bin")
    detail = runtime_module._bwrap_refusal()
    assert detail is not None and str(copy) in detail and "setuid or setgid" in detail
    copy.chmod(0o755)
    assert runtime_module._bwrap_refusal() is None


@needs_gate
@pytest.mark.parametrize("configuration", sorted(_CONFIGURATIONS))
@pytest.mark.parametrize("absence", _ABSENCES, ids=lambda fn: fn.__name__.lstrip("_"))
def test_no_sandbox_is_built_without_a_prerequisite(pool: Path, monkeypatch: pytest.MonkeyPatch, absence,
                                                    configuration: str) -> None:
    """Admission is the sandbox's, not the configuration's: a runtime that does not gate, or was given its own
    launcher, is refused exactly as the default one is (``birth_gate=False`` built and ran one before)."""
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), **_CONFIGURATIONS[configuration])
    marker = pool / "slot-a" / "artifacts" / "ran"
    named = absence(monkeypatch)
    with pytest.raises(ConfinementRefused) as refused:
        runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
    assert named in str(refused.value) and "no sandbox is built" in str(refused.value)
    assert not runtime._gates and not marker.exists()
    monkeypatch.undo()
    assert runtime.stop().clean


@needs_gate
@pytest.mark.parametrize("configuration", sorted(_CONFIGURATIONS))
def test_no_sandbox_is_built_with_a_setuid_bubblewrap(pool: Path, monkeypatch: pytest.MonkeyPatch,
                                                      tmp_path: Path, configuration: str) -> None:
    assert _BWRAP is not None
    copy = tmp_path / "bwrap"
    shutil.copy2(_BWRAP, copy)
    copy.chmod(0o4755)
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=(), **_CONFIGURATIONS[configuration])
    marker = pool / "slot-a" / "artifacts" / "ran"
    monkeypatch.setattr(runtime_module, "_SYSTEM_TOOL_PATH", f"{tmp_path}:/usr/bin:/bin")
    with pytest.raises(ConfinementRefused) as refused:
        runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
    assert str(copy) in str(refused.value) and "setuid or setgid" in str(refused.value)
    assert not runtime._gates and not marker.exists()
    monkeypatch.undo()
    # The same runtime builds and runs the payload once the tool path is the host's again.
    command = runtime.payload_command([_INTERPRETER, "-I", "-S", "-c", _WRITE_MARKER, str(marker)])
    result = run_gated(command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=60.0)
    assert result.returncode == 0 and marker.read_text() == "ran"
    assert runtime.stop().clean


@needs_gate
@pytest.mark.parametrize("absence", [_absent_info_exit, _absent_hold_shell],
                         ids=lambda fn: fn.__name__.lstrip("_"))
def test_an_envelope_start_refuses_before_any_daemon_is_launched(pool: Path, monkeypatch: pytest.MonkeyPatch,
                                                                  absence) -> None:
    if shutil.which("Xvfb") is None or shutil.which("dbus-daemon") is None:
        pytest.skip("needs Xvfb and dbus-daemon")
    runtime = WorkerRuntime(_spec(pool), pool=pool, siblings=())
    named = absence(monkeypatch)
    receipt = runtime.start()
    assert not receipt.ready and named in receipt.detail and "no sandbox is built" in receipt.detail
    assert not runtime._gates
    monkeypatch.undo()
    assert runtime.stop().clean


@pytest.mark.parametrize("absence", [_free_threaded_build, _gil_disabled, _other_interpreter],
                         ids=lambda fn: fn.__name__.lstrip("_"))
def test_helper_domains_state_the_same_interpreter_rule(monkeypatch: pytest.MonkeyPatch, absence) -> None:
    named = absence(monkeypatch)
    assert named in (helper_domain._interpreter_refusal() or "")
    assert named in (sandbox_birth.interpreter_refusal() or "")


def test_the_worker_package_imports_only_itself_and_the_cell_profile() -> None:
    """A relocated copy of ``src/workers`` stays importable with one file
    beside it: ``src/cell_a2.py``, the cell admission profile, which imports
    nothing from the package (the layout tests copy both)."""
    package = Path(sandbox_birth.__file__).resolve().parent
    offenders = [f"{path.name}:{number}" for path in sorted(package.glob("*.py"))
                 for number, line in enumerate(path.read_text().splitlines(), 1)
                 if line.startswith(("from ..", "from src", "import src"))
                 and not line.startswith("from ..cell_a2 import ")]
    profile = package.parent / "cell_a2.py"
    offenders += [f"cell_a2.py:{number}" for number, line in enumerate(profile.read_text().splitlines(), 1)
                  if line.startswith(("from .", "from src", "import src"))]
    assert offenders == []
