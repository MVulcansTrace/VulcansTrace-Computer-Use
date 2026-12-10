"""A process that restricts itself with a real seccomp filter and then asks for kernel execution domains.

Run by ``test_host_admission`` as its own process (a seccomp filter cannot be removed), with the repository on
``PYTHONPATH``:

    host_restriction_child.py <restriction> <pool-directory>

It asks once before the restriction (the host passes), installs the filter - which denies one system call, or
one use of it, for this process and everything it creates afterwards - and then asks every worker configuration
for a payload command and the helper-domain factory for a domain.  Its own audit hook records every process the
interpreter creates; the report (one JSON document on stdout) lists the ones that belong to a domain.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SPAWNS: List[List[str]] = []


def _audit(event: str, args: Tuple[Any, ...]) -> None:
    if event == "subprocess.Popen":
        argv = [str(part) for part in args[1]]
        SPAWNS.append(argv[:8] + (["<canary>"] if any("vtcu-canary-" in part for part in argv) else []))


sys.addaudithook(_audit)

_NR = {"unshare": 272, "clone": 56, "pidfd_open": 434, "pidfd_send_signal": 424, "mount": 165, "pivot_root": 155}
_EPERM, _ENOSYS = 1, 38
_CLONE_NEWUSER, _CLONE_NEWNET = 0x10000000, 0x40000000

#: restriction -> (rules, what the worker refusal must name, what the helper refusal must name or None when a
#: helper domain does not need the denied operation).  A rule is (syscall, argument index, bits, errno).
RESTRICTIONS: Dict[str, Tuple[Sequence[Tuple[str, Optional[int], int, int]], str, Optional[str]]] = {
    "unshare-user": ([("unshare", 0, _CLONE_NEWUSER, _EPERM)], "create a user namespace", "create a user namespace"),
    "clone-network": ([("clone", 0, _CLONE_NEWNET, _EPERM)], "network namespace", None),
    "pidfd-send-signal": ([("pidfd_send_signal", None, 0, _ENOSYS)], "pidfd_send_signal", "pidfd_send_signal"),
    "pidfd-open": ([("pidfd_open", None, 0, _ENOSYS)], "pidfd_open", "pidfd_open"),
    "mount": ([("mount", None, 0, _EPERM)], "mount", "mount"),
    # An operation only bubblewrap performs: found by asking bubblewrap to build its canary sandbox.
    "pivot-root": ([("pivot_root", None, 0, _EPERM)], "its canary sandbox ended with status", None),
}


class _Filter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]


class _Program(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_Filter))]


def restrict(rules: Sequence[Tuple[str, Optional[int], int, int]]) -> None:
    load, equal, any_bit, ret = 0x20, 0x15, 0x45, 0x06
    program: List[_Filter] = []
    for name, index, bits, number in rules:
        program.append(_Filter(load, 0, 0, 0))
        if index is None:
            program.append(_Filter(equal, 0, 1, _NR[name]))
        else:
            program.append(_Filter(equal, 0, 3, _NR[name]))
            program.append(_Filter(load, 0, 0, 16 + 8 * index))
            program.append(_Filter(any_bit, 0, 1, bits))
        program.append(_Filter(ret, 0, 0, 0x00050000 | number))
    program.append(_Filter(ret, 0, 0, 0x7FFF0000))
    array = (_Filter * len(program))(*program)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.syscall(317, 1, 0, ctypes.byref(_Program(len(program), array))) != 0:
        raise OSError(ctypes.get_errno(), "the seccomp filter could not be installed")


def _domain_spawns() -> List[List[str]]:
    """Launchers, helper-domain launchers and bubblewrap sandboxes - not the admission's own canary sandbox."""
    return [argv for argv in SPAWNS
            if any("_sandbox_launcher.py" in part or "_helper_domain_init.py" in part for part in argv)
            or (os.path.basename(argv[0]) == "bwrap" and "--help" not in argv and "<canary>" not in argv)]


def _launcher_that_must_not_run(*_args: Any, **_kwargs: Any) -> None:
    raise AssertionError("a refused runtime handed a command to its launcher")


def _worker(pool: Path, name: str, **configuration: Any) -> Dict[str, Any]:
    from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
    from src.workers.runtime import RUNTIME_IDENTITY, ConfinementRefused, WorkerRuntime
    root = pool / name / "slot-a"
    roots = {key: str(root / key) for key in REQUIRED_XDG_ROOTS}
    for path in roots.values():
        Path(path).mkdir(parents=True, exist_ok=True)
    (root / "artifacts").mkdir(parents=True, exist_ok=True)
    spec = WorkerSpec(
        slot_id="slot-a", runtime=RUNTIME_IDENTITY, display=":194", bus_address="supervisor-held", xdg_roots=roots,
        app_identity="host-restriction", fixture_set="", clipboard="x11-display",
        artifact_root=str(root / "artifacts"), policy_context="policy-default")
    runtime = WorkerRuntime(spec, pool=pool / name, siblings=(), **configuration)
    out: Dict[str, Any] = {}
    try:
        command = runtime.payload_command(["/bin/true"])
    except ConfinementRefused as exc:
        out["refused"] = str(exc)
    else:
        out["built"] = True
        command.close()
    out["gates"] = len(runtime._gates)
    out["stop_clean"] = runtime.stop().clean
    return out


def _helper() -> Dict[str, Any]:
    from src.platform import helper_domain
    from src.platform.contracts import AuthorityRefusedError
    try:
        domain = helper_domain._materialize_kernel_domain(uuid.uuid4().hex, helper_domain._Spawner(), [])
    except AuthorityRefusedError as exc:
        return {"refused": str(exc), "code": exc.code}
    evidence = domain.dispose()
    domain.launcher.wait(timeout=10)
    return {"materialized": True, "init_exit_observed": evidence["init_exit_observed"]}


def main() -> int:
    name, pool = sys.argv[1], Path(sys.argv[2])
    rules, _worker_names, _helper_names = RESTRICTIONS[name]
    from src.platform import helper_domain
    from src.workers import runtime, sandbox_birth
    report: Dict[str, Any] = {"before": {"worker": sandbox_birth.unsupported() or runtime._bwrap_refusal(),
                                         "helper": helper_domain._host_refusal()}}
    restrict(rules)
    del SPAWNS[:]
    # The two questions a sandbox command asks, in its order: the host, then bubblewrap on it.
    report["after"] = {"worker": sandbox_birth.unsupported() or runtime._bwrap_refusal()}
    report["default"] = _worker(pool, "d")
    report["birth_gate_false"] = _worker(pool, "f", birth_gate=False)
    report["injected_runner"] = _worker(pool, "r", runner=_launcher_that_must_not_run)
    report["helper"] = _helper()
    report["domain_spawns"] = _domain_spawns()
    report["probe_spawns"] = sum(1 for argv in SPAWNS if any("_host_probe.py" in part for part in argv))
    report["children_left"] = sorted(
        int(part) for task in Path("/proc/self/task").iterdir()
        for part in (task / "children").read_text().split())
    report["threads"] = threading.active_count()
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
