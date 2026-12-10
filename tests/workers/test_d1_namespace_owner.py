"""Namespace-owner separation and the M1/M2 credential-probe repairs.

The kernel facts these tests hold the product to:

* a top-level cell user namespace must be owned by ``vtcu-nsown``, not by the caller's own
  uid - a namespace owned by uid 1000 is one any same-uid host process holds every
  capability in (setns, /proc/<pid>/mem, setgid to a slot group);
* a late slot's init is the minter's child, never the owner's, so liveness must come from a
  pidfd poll, not ``waitid`` (which reports a live non-child as ended);
* a continuation cannot cross ``execve`` as a callable, so a small validated spec does;
* the credential probe must not leave a fixed marker in slot content.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]


def test_liveness_reads_a_pidfd_of_a_process_that_is_not_its_child():
    """M2: a late slot's init is the minter's child; ``waitid`` on its pidfd raises ECHILD."""
    from src.workers.credential_minter import RemoteWorkerRuntime

    read_fd, write_fd = os.pipe()
    carrier = os.fork()
    if carrier == 0:  # pragma: no cover - the child's branches run in a fork
        try:
            os.close(read_fd)
            grandchild = os.fork()
            if grandchild == 0:
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                while True:
                    signal.pause()
            os.write(write_fd, f"{grandchild}\n".encode("ascii"))
            os.waitpid(grandchild, 0)
        finally:
            os._exit(0)
    os.close(write_fd)
    pidfd = None
    grandchild_pid = None
    reaped = False
    try:
        reported = b""
        while not reported.endswith(b"\n"):
            chunk = os.read(read_fd, 32)
            assert chunk, "the carrier did not report its grandchild"
            reported += chunk
        grandchild_pid = int(reported)
        pidfd = os.pidfd_open(grandchild_pid)
        runtime = RemoteWorkerRuntime.__new__(RemoteWorkerRuntime)
        runtime._s_pidfd = pidfd
        assert runtime._alive() is True
        os.kill(grandchild_pid, signal.SIGTERM)
        os.waitpid(carrier, 0)
        carrier = 0
        reaped = True
        assert runtime._alive() is False
    finally:
        os.close(read_fd)
        if grandchild_pid is not None and not reaped:
            # The failing path never sent the signal: the carrier must still be reapable.
            try:
                os.kill(grandchild_pid, signal.SIGKILL)
            except OSError:
                pass
        if carrier:
            os.waitpid(carrier, 0)
        if pidfd is not None:
            os.close(pidfd)


_UNAME_OWNED_SCRIPT = r"""
import os, sys
sys.path.insert(0, sys.argv[1])
uid = os.getuid()
try:
    os.unshare(os.CLONE_NEWUSER)
except OSError as exc:
    print(f"UNSHARE_UNAVAILABLE {exc}", file=sys.stderr)
    raise SystemExit(3)
with open("/proc/self/setgroups", "w", encoding="ascii") as handle:
    handle.write("deny")
with open("/proc/self/uid_map", "w", encoding="ascii") as handle:
    handle.write(f"{uid} {uid} 1")
from src.workers import _sandbox_launcher
print("DETAIL:" + _sandbox_launcher.owner_maps_detail())
"""


def test_a_namespace_owned_by_the_callers_own_uid_is_refused():
    """A self-mapped namespace reports the caller's uid as its owner, so T3 owns it."""
    completed = subprocess.run(
        [sys.executable, "-c", _UNAME_OWNED_SCRIPT, str(_ROOT)],
        capture_output=True, text=True, cwd=str(_ROOT), timeout=60,
    )
    if completed.returncode == 3:
        pytest.skip(f"unprivileged user namespaces are unavailable here: {completed.stderr.strip()}")
    assert completed.returncode == 0, completed.stderr
    details = [line[len("DETAIL:"):] for line in completed.stdout.splitlines() if line.startswith("DETAIL:")]
    assert details, completed.stdout
    assert "owned by the owner's own uid" in details[-1]


def test_a_continuation_spec_round_trips_for_every_kind():
    from src.workers import _owner_resume as resume

    creator = {"pid": 4242, "tid": 4242, "start": 987654}
    cases = [
        (resume.KIND_CLI, False, None),
        (resume.KIND_SLOT_INIT, True, None),
        (resume.KIND_DRIVER, True, 7),
    ]
    for kind, namespace_init, source_fd in cases:
        spec = resume.make_spec(
            kind, ["--flag", "value"], namespace_init=namespace_init,
            creator=creator, source_fd=source_fd,
        )
        encoded = resume.encode(spec)
        assert json.loads(encoded) == spec
        assert resume.parse(encoded) == spec


@pytest.mark.parametrize(
    "spec",
    [
        pytest.param(
            {"kind": "bogus", "argv": [], "namespace_init": False,
             "creator": {"pid": 1, "tid": 1, "start": 0}},
            id="unknown-kind",
        ),
        pytest.param(
            {"kind": "cli", "argv": [], "namespace_init": False}, id="missing-creator"
        ),
        pytest.param(
            {"kind": "cli", "argv": [], "namespace_init": False,
             "creator": {"pid": 1, "tid": 1}}, id="incomplete-creator"
        ),
        pytest.param(
            {"kind": "cli", "argv": [1], "namespace_init": False,
             "creator": {"pid": 1, "tid": 1, "start": 0}}, id="argv-not-strings"
        ),
        pytest.param(
            {"kind": "driver", "argv": [], "namespace_init": True,
             "creator": {"pid": 1, "tid": 1, "start": 0}}, id="driver-without-source"
        ),
        pytest.param(
            {"kind": "cli", "argv": [], "namespace_init": False,
             "creator": {"pid": 1, "tid": 1, "start": 0}, "source_fd": 4},
            id="cli-with-source",
        ),
    ],
)
def test_a_continuation_spec_that_is_not_one_is_refused(spec):
    from src.workers import _owner_resume as resume

    with pytest.raises(resume.ContinuationRefused):
        resume.parse(json.dumps(spec))


def test_the_credential_probe_leaves_no_marker_behind(tmp_path, monkeypatch):
    """M1: no fixed ``l6_marker`` and no probe file survive the own-slot write."""
    from src.workers import credential_minter

    home = tmp_path / "home"
    home.mkdir()
    foreign = tmp_path / "foreign"
    foreign.mkdir()

    class OwnedHome:
        def held_dir_fd(self, name: str) -> int:
            assert name == "home_dir"
            return os.open(home, os.O_RDONLY | os.O_DIRECTORY)

    monkeypatch.setattr(credential_minter, "_slot_credential_gid", lambda maps: None)
    before = sorted(os.listdir(home))
    previous_umask = os.umask(0o007)  # the owner's mask: sandbox content stays group-accessible
    try:
        result = credential_minter._cred_probe(
            OwnedHome(), {"foreign_home": str(foreign), "foreign_gid": 0}
        )
    finally:
        os.umask(previous_umask)

    assert result["effects"]["own_slot_write"] == "ok", result
    assert result["effects"]["foreign_read"].startswith("errno "), result
    assert sorted(os.listdir(home)) == before
    assert not list(tmp_path.rglob("l6_marker"))
    assert not list(tmp_path.rglob(".vtcu-credprobe-*"))


# The birth helper raises the inheritable and ambient sets so the owner's continuation keeps its
# in-namespace capabilities across the helper's execve; this probe does exactly that inside an
# unprivileged user namespace, optionally drops them, then execs a program that reports its sets.
_CAPS_PROBE = r'''
import ctypes, os, sys
from src.workers import _sandbox_launcher as L
uid, gid = os.getuid(), os.getgid()
os.unshare(os.CLONE_NEWUSER)
open("/proc/self/setgroups", "w").write("deny")
open("/proc/self/uid_map", "w").write(f"{uid} {uid} 1")
open("/proc/self/gid_map", "w").write(f"{gid} {gid} 1")
header = (ctypes.c_uint32 * 2)(0x20080522, 0)
data = (ctypes.c_uint32 * 6)()
assert L._libc.capget(header, data) == 0
data[2], data[5] = data[1], data[4]
assert L._libc.capset(header, data) == 0
for cap in (6, 21):  # CAP_SETGID, CAP_SYS_ADMIN
    assert L._libc.prctl(47, 2, cap, 0, 0) == 0
if sys.argv[1] == "drop":
    L.drop_exec_capabilities()
print("Own:" + [line.split()[1] for line in open("/proc/self/status") if line.startswith("CapEff")][0], flush=True)
os.execv("/bin/grep", ["grep", "-E", "^Cap(Inh|Eff|Amb):", "/proc/self/status"])
'''


@pytest.mark.parametrize("arm", ["helper_sets_only", "after_drop"])
def test_the_owner_passes_no_capability_to_what_it_executes(arm):
    """An owner that kept the helper's ambient set would hand every owner-namespace
    capability to bubblewrap (which then refuses to run) and to each payload it starts."""
    probe = subprocess.run([sys.executable, "-c", _CAPS_PROBE, "drop" if arm == "after_drop" else "keep"],
                           cwd=_ROOT, env={**os.environ, "PYTHONPATH": str(_ROOT)},
                           capture_output=True, text=True, timeout=30)
    assert probe.returncode == 0, probe.stderr
    sets = {name.strip(): int(value.strip(), 16) for name, value in
            (line.split(":", 1) for line in probe.stdout.splitlines() if ":" in line)}
    assert sets["Own"] != 0  # the owner itself keeps its capabilities either way
    if arm == "helper_sets_only":
        assert sets["CapAmb"] != 0 and sets["CapEff"] != 0  # the leak the drop must close
    else:
        assert sets["CapAmb"] == sets["CapEff"] == sets["CapInh"] == 0
