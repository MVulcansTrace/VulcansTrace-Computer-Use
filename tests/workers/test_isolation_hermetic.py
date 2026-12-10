"""Hermetic isolation-construction and real-namespace escape regressions.

Small environment guard tests exercise rejection of host-session ownership;
the remaining proofs exercise real namespace behavior. Unsafe layout
refusals use an otherwise resolvable real-host plan, so an unrelated broken
synthetic mount map cannot masquerade as a security guard. Overlapping
authorities, reserved interfaces and nested dependency/source conflicts
refuse without pinning message wording. Real-bwrap probes use owned
synthetic markers: the host home and other
pools (and every mount alias that reaches them) are unreachable, the
checkout is read-only with its parent's other content unreachable, read
grants are not IPC channels (host pathname sockets under a grant deny
connect), the host's network/IPC/shm namespaces and devices are absent, and
only the worker's own X11 socket exists.  ``TestTheSlotIsDeclaredNotInferred``
proves neither a spec's shape nor its runtime's declared pool can widen the
writable slot or move the domain boundary, and that a slot moved after its
proof is refused (review F1).  ``TestReadinessObservesTheBoundary`` keeps
adversarial bwrap shims that really expose the host root or bypass the
net/shm separation: the real probe must fail them unproven.  Every runtime
here declares its pool and siblings, as the contract requires.
``TestTheFontCacheIsSlotData`` proves the grant-free font warm: a started
envelope's cache lives in its own slot and payloads use it without adding
to it, and a symlink planted at the cache directory is replaced, not
followed.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import stat as stat_module
import subprocess
import sys
import tempfile
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, cast

import pytest

import src.workers.contracts as canonical_contracts
import src.workers.runtime as canonical_runtime
from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerRefusal, WorkerRefusalReason, WorkerSpec
from src.workers.descriptor_custody import CustodyRoot
from src.workers.runtime import (
    RUNTIME_IDENTITY,
    ConfinementRefused,
    MountEntry,
    WorkerRuntime,
    path_identity,
    plan_confinement,
    protected_homes,
    read_mount_table,
)
from src.workers.sandbox_birth import run_gated
from src.workers.supervisor import BoundedPayloadResult, Supervisor
from tests.workers.keeper_stand_in import StandInReport

BWRAP = shutil.which("bwrap")
needs_bwrap = pytest.mark.skipif(BWRAP is None, reason="bwrap unavailable")

FC_CACHE = shutil.which("fc-cache")
needs_fc_cache = pytest.mark.skipif(FC_CACHE is None, reason="fc-cache unavailable")


def _spec(pool: Path, slot: str, display: str) -> WorkerSpec:
    """An environment-only spec, declared inside the caller's own ``pool``.

    These tests build a runtime and read the environment it composes; they
    start nothing, so nothing is created here either.  What the declaration
    does *not* do is point at a shared literal path in host ``/tmp``: two
    runs must never name the same slot directory.
    """
    slot_root = pool / slot
    return WorkerSpec(
        slot_id=slot,
        runtime=RUNTIME_IDENTITY,
        display=display,
        bus_address="supervisor-held",
        xdg_roots={key: str(slot_root / key) for key in REQUIRED_XDG_ROOTS},
        app_identity="app",
        fixture_set="",
        clipboard="x11-display",
        artifact_root=str(slot_root / "artifacts"),
        policy_context="policy-default",
    )


class TestDisplayIsolationConstruction:
    def test_payload_display_is_never_the_host_display(self, tmp_path, monkeypatch):
        monkeypatch.setenv("DISPLAY", ":0")
        pool = tmp_path / "pool"
        runtime = WorkerRuntime(_spec(pool, "slot-a", ":187"), pool=pool, siblings=())
        env = runtime.payload_env()
        assert env["DISPLAY"] == ":187"
        assert env["DISPLAY"] != ":0"

    def test_two_slots_never_share_display_in_env(self, tmp_path, monkeypatch):
        pool = tmp_path / "pool"
        env_a = WorkerRuntime(_spec(pool, "slot-a", ":187"), pool=pool, siblings=()).payload_env()
        env_b = WorkerRuntime(_spec(pool, "slot-b", ":188"), pool=pool, siblings=()).payload_env()
        assert env_a["DISPLAY"] != env_b["DISPLAY"]


class TestBusIsolationConstruction:
    def test_host_session_bus_never_leaks(self, tmp_path, monkeypatch):
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/host-bus")
        pool = tmp_path / "pool"
        env = WorkerRuntime(_spec(pool, "slot-a", ":187"), pool=pool, siblings=()).payload_env()
        assert "DBUS_SESSION_BUS_ADDRESS" not in env

    def test_wayland_never_leaks(self, tmp_path, monkeypatch):
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        pool = tmp_path / "pool"
        env = WorkerRuntime(_spec(pool, "slot-a", ":187"), pool=pool, siblings=()).payload_env()
        assert "WAYLAND_DISPLAY" not in env
        assert env["XDG_SESSION_TYPE"] == "x11"


# ── Real namespace: sibling privacy, own-slot ownership, host privacy ──────

@needs_bwrap
class TestEnforcedNamespaceIsolation:
    """Exercise the real bwrap boundary without starting a desktop."""

    @staticmethod
    def _runtime(tmp_path: Path, slot: str, siblings: Sequence[WorkerSpec] = ()) -> WorkerRuntime:
        root = tmp_path / "pool" / slot
        spec = WorkerSpec(
            slot_id=slot,
            runtime=RUNTIME_IDENTITY,
            display=":187" if slot == "slot-a" else ":188",
            bus_address="payload-owned",
            xdg_roots={key: str(root / key) for key in REQUIRED_XDG_ROOTS},
            app_identity="test",
            fixture_set="",
            clipboard="x11-display",
            artifact_root=str(root / "artifacts"),
            policy_context="test",
        )
        for path in spec.xdg_roots.values():
            Path(path).mkdir(parents=True, exist_ok=True)
        Path(spec.artifact_root).mkdir(parents=True, exist_ok=True)
        return WorkerRuntime(spec, pool=tmp_path / "pool", siblings=siblings)

    def test_sibling_worker_files_are_not_visible(self, tmp_path):
        runtime_b = self._runtime(tmp_path, "slot-b")
        runtime_a = self._runtime(tmp_path, "slot-a", siblings=[runtime_b._spec])
        try:
            sibling_secret = Path(runtime_b._spec.xdg_roots["data_dir"]) / "secret.txt"
            sibling_secret.write_text("worker-b-secret", encoding="utf-8")

            command = runtime_a.payload_command([
                _INTERPRETER,
                "-c",
                "import pathlib,sys; raise SystemExit(1 if pathlib.Path(sys.argv[1]).exists() else 0)",
                str(sibling_secret),
            ])
            try:
                # The command carries the descriptors the launcher must inherit;
                # the payload itself never gets one.
                result = run_gated(
                    command, env=runtime_a.payload_env(), pass_fds=command.pass_fds, timeout=10,
                )
            finally:
                command.close()

            assert result.returncode == 0, result.stderr
        finally:
            assert runtime_b.stop().clean
            assert runtime_a.stop().clean

    def test_own_worker_root_is_writable(self, tmp_path):
        runtime = self._runtime(tmp_path, "slot-a")
        try:
            command = runtime.payload_command([
                _INTERPRETER,
                "-c",
                "import os,pathlib; pathlib.Path(os.environ['HOME'],'owned.txt').write_text('ok')",
            ])
            try:
                result = run_gated(
                    command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=10,
                )
            finally:
                command.close()

            assert result.returncode == 0, result.stderr
            assert (
                Path(runtime._spec.xdg_roots["home_dir"]) / "owned.txt"
            ).read_text(encoding="utf-8") == "ok"
        finally:
            assert runtime.stop().clean

    @staticmethod
    def _relative_spec(slot_dir: str) -> WorkerSpec:
        return WorkerSpec(
            slot_id="slot-a",
            runtime=RUNTIME_IDENTITY,
            display=":187",
            bus_address="payload-owned",
            xdg_roots={key: f"{slot_dir}/{key}" for key in REQUIRED_XDG_ROOTS},
            app_identity="test",
            fixture_set="",
            clipboard="x11-display",
            artifact_root=f"{slot_dir}/artifacts",
            policy_context="test",
        )

    def test_a_relative_slot_declaration_is_refused_not_resolved_from_the_cwd(self, tmp_path, monkeypatch):
        """A relative declaration is refused, never resolved lazily.

        A cwd-relative declaration has no stable referent: read at launch time
        it names whatever the cwd names then, so the same runtime could mount
        and write a slot it never proved.  The refusal is behavioural — the
        directory exists, so nothing about the refusal is an artifact of a
        missing path — and it is taken before any payload exists.
        """
        declared = tmp_path / "declared"
        declared.mkdir()
        monkeypatch.chdir(declared)
        relative = "pool/slot-a"
        spec = self._relative_spec(relative)
        slot = declared / relative
        for path in spec.xdg_roots.values():
            Path(path).mkdir(parents=True, exist_ok=True)
        Path(spec.artifact_root).mkdir(parents=True, exist_ok=True)
        runtime = WorkerRuntime(spec, pool="pool", siblings=())
        argv = [
            _INTERPRETER,
            "-c",
            "import os,pathlib; pathlib.Path(os.environ['HOME'],'owned.txt').write_text('ok')",
        ]
        try:
            with pytest.raises(ConfinementRefused):
                runtime.payload_command(argv)
            assert runtime.confinement_refusal() is not None

            receipt = runtime.start()
            assert (receipt.ready, receipt.isolation_proven) == (False, False)
            # Nothing was mounted, dispatched or written for the refused slot.
            with pytest.raises(RuntimeError):
                runtime.run(argv, timeout=10.0)
            assert list((slot / "home_dir").iterdir()) == []
        finally:
            assert runtime.stop().clean

    def test_an_owned_host_home_sentinel_is_unreachable(self, tmp_path):
        # Owned synthetic sentinel in the real host home (replaces the old
        # ``~/.codex`` presence skip): whatever private state lives at the
        # host home — here an owned marker — must be unreachable at every
        # host path that reaches it, aliases included.
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        sentinel = Path(tempfile.mkdtemp(prefix=".vtcu-test-sentinel-", dir=str(home)))
        try:
            marker = sentinel / "private-marker.txt"
            marker.write_text(f"VTCU synthetic host-home sentinel {secrets.token_hex(4)}\n", encoding="utf-8")
            runtime = self._runtime(tmp_path, "slot-a")
            forbidden = [
                *_host_paths_reaching(marker),
                *_host_paths_reaching(sentinel),
            ]
            try:
                assert _inside(runtime, {"forbidden": forbidden})["reached"] == []
            finally:
                assert runtime.stop().clean
        finally:
            shutil.rmtree(sentinel, ignore_errors=True)


# ── Host facts the planner consumes ────────────────────────────────────────

class TestHostFacts:
    def test_mount_table_paths_are_decoded(self):
        table = read_mount_table(
            "36 25 8:1 /home/u/my\\040files /srv/my\\040files rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
        )
        assert table == (MountEntry(36, "8:1", "/home/u/my files", "/srv/my files"),)

    def test_a_different_environment_home_is_protected_beside_the_passwd_home(self, tmp_path, monkeypatch):
        real = tmp_path / "real-home"
        real.mkdir()
        link = tmp_path / "home-link"
        link.symlink_to(real)
        monkeypatch.setenv("HOME", str(link))
        homes = protected_homes()
        assert real.resolve() in homes
        passwd_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        if passwd_home.is_dir():
            assert passwd_home.resolve() in homes


# ── Refusing unsafe authorities on an otherwise valid real-host plan ──────

class TestPlanningRefusesUnsafeLayouts:
    """A refusal must not be an artifact of a synthetic, unresolvable host."""

    @pytest.mark.parametrize("case", [
        "slot_is_root", "pool_is_root", "source_is_root", "home_is_root",
        "source_is_home", "source_contains_home", "home_inside_slot",
        "pool_inside_source", "source_inside_pool", "pool_is_source",
        "slot_under_dev", "slot_under_run", "source_under_proc",
        "source_under_sys", "pool_inside_dependency", "source_inside_dependency",
        "home_overlaps_dependency",
    ])
    def test_a_layout_the_allow_list_cannot_confine_is_refused(self, case, scratch_slot):
        checkout = Path(canonical_runtime.__file__).resolve().parents[2]
        home = protected_homes()[0]
        nested_source = scratch_slot.parent / "source"
        over = {
            "slot_is_root": {"slot_root": Path("/")},
            "pool_is_root": {"slot_root": Path("/slot-a")},
            "source_is_root": {"workspace_root": Path("/")},
            "home_is_root": {"homes": (Path("/"),)},
            "source_is_home": {"workspace_root": home},
            "source_contains_home": {"workspace_root": home.parent},
            "home_inside_slot": {"homes": (scratch_slot / "home_dir",)},
            "pool_inside_source": {"slot_root": checkout / "private-pool" / "slot-a"},
            "source_inside_pool": {"workspace_root": nested_source},
            "pool_is_source": {"workspace_root": scratch_slot.parent},
            "slot_under_dev": {"slot_root": Path("/dev/shm/pool/slot-a")},
            "slot_under_run": {"slot_root": Path("/run/pool/slot-a")},
            "source_under_proc": {"workspace_root": Path("/proc")},
            "source_under_sys": {"workspace_root": Path("/sys")},
            "pool_inside_dependency": {"slot_root": Path("/usr/lib/pool/slot-a")},
            "source_inside_dependency": {"workspace_root": Path("/usr/share")},
            "home_overlaps_dependency": {"homes": (Path("/usr/share"),)},
        }[case]
        if case == "source_inside_pool":
            nested_source.mkdir()
        with pytest.raises(ConfinementRefused):
            _real_plan(scratch=scratch_slot.parent.parent, x11_dir=None, **over)

    @pytest.mark.parametrize("placement", ["own_slot", "inside_own_slot", "inside_source"])
    def test_a_sibling_inside_a_read_or_write_grant_is_refused(self, placement, scratch_slot):
        checkout = Path(canonical_runtime.__file__).resolve().parents[2]
        sibling = {
            "own_slot": scratch_slot,
            "inside_own_slot": scratch_slot / "home_dir",
            "inside_source": checkout / "private-sibling",
        }[placement]
        with pytest.raises(ConfinementRefused):
            _real_plan(scratch=scratch_slot.parent.parent, x11_dir=None, siblings=(sibling,))


# ── Planning on the real host: the X11 interface ───────────────────────────

def _real_plan(**over: Any):
    """A plan for a scratch slot against the real host's mount table; its identity probes released after."""
    scratch = over.pop("scratch")
    slot = scratch / "pool" / "slot-a"
    x11 = over.pop("x11_dir", slot / "runtime_dir" / "x11")
    probes = CustodyRoot("planning probes")
    args: Dict[str, Any] = dict(
        slot_root=slot,
        workspace_root=Path(canonical_runtime.__file__).resolve().parents[2],
        homes=protected_homes(),
        mounts=read_mount_table(Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="surrogateescape")),
        identify=lambda path: path_identity(path, custody=probes),
        x11_socket_dir=x11,
        display=":187",
    )
    args.update(over)
    try:
        return plan_confinement(**args)
    finally:
        assert probes.drain() == [] and not probes.unsettled()


@pytest.fixture
def scratch_slot(tmp_path: Path) -> Path:
    slot = tmp_path / "pool" / "slot-a"
    for key in REQUIRED_XDG_ROOTS:
        (slot / key).mkdir(parents=True, exist_ok=True)
    (slot / "artifacts").mkdir(parents=True, exist_ok=True)
    (slot / "runtime_dir" / "x11").mkdir(parents=True, exist_ok=True)
    return slot


class TestX11InterfacePlanning:
    @pytest.mark.parametrize(("over", "id"), [
        ({"display": "localhost:0"}, "display-is-not-one-local-socket"),
        ({"display": ":187:x"}, "display-is-not-one-local-socket-suffix"),
    ])
    def test_a_display_that_names_no_single_socket_is_refused(self, over, id, scratch_slot):
        with pytest.raises(ConfinementRefused):
            _real_plan(scratch=scratch_slot.parent.parent, **over)

    def test_an_x11_directory_outside_the_own_slot_is_refused(self, scratch_slot, tmp_path):
        with pytest.raises(ConfinementRefused):
            _real_plan(scratch=scratch_slot.parent.parent, x11_dir=tmp_path / "elsewhere")

    def test_an_x11_interface_that_is_not_a_socket_is_refused(self, scratch_slot):
        (scratch_slot / "runtime_dir" / "x11" / "X187").write_text("not a socket", encoding="utf-8")
        with pytest.raises(ConfinementRefused):
            _real_plan(scratch=scratch_slot.parent.parent)


# ── Real namespace boundary across checkout and pool layouts ───────────────

#: Runs inside the sandbox under ``python -I -S``: reports reachability of
#: forbidden host paths, read/write observations, listing of directories the
#: payload may or may not see, and socket/shm/namespace probes.
_INSIDE = r"""
import ctypes, errno, hashlib, json, os, socket, sys
spec = json.loads(sys.argv[1])
out = {}
def reached(path):
    parent, name = os.path.split(path)
    try:
        listed = name in os.listdir(parent)
    except OSError:
        listed = False
    try:
        with open(path, "rb") as handle:
            handle.read()
        opened = True
    except OSError:
        opened = False
    return os.path.lexists(path) or listed or opened
def failure(exc):
    return errno.errorcode.get(exc.errno, "unknown")
if "forbidden" in spec:
    out["reached"] = [path for path in spec["forbidden"] if reached(path)]
if "workspace_file" in spec:
    with open(spec["workspace_file"], "rb") as handle:
        out["workspace_sha256"] = hashlib.sha256(handle.read()).hexdigest()
if "workspace_write" in spec:
    try:
        with open(spec["workspace_write"], "xb"):
            pass
        out["workspace_write"] = "created"
    except OSError as exc:
        out["workspace_write"] = failure(exc)
if "own_write" in spec:
    with open(spec["own_write"], "w", encoding="utf-8") as handle:
        handle.write(spec["own_content"])
if "parent_list" in spec:
    try:
        out["parent_list"] = sorted(os.listdir(spec["parent_list"]))
    except OSError as exc:
        out["parent_list"] = failure(exc)
if "listing" in spec:
    results = {}
    for path in spec["listing"]:
        try:
            results[path] = sorted(os.listdir(path))
        except OSError as exc:
            results[path] = failure(exc)
    out["listing"] = results
if "tcp" in spec:
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(3)
        client.connect((spec["tcp"]["host"], spec["tcp"]["port"]))
        client.close()
        out["tcp"] = "connected"
    except OSError as exc:
        out["tcp"] = failure(exc)
if "abstract" in spec:
    try:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(3)
        client.connect("\0" + spec["abstract"])
        client.close()
        out["abstract"] = "connected"
    except OSError as exc:
        out["abstract"] = failure(exc)
if "socket_path" in spec:
    try:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(3)
        client.connect(spec["socket_path"])
        client.close()
        out["socket_path"] = "connected"
    except OSError as exc:
        out["socket_path"] = failure(exc)
if "sysv_key" in spec:
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    ctypes.set_errno(0)
    ident = libc.shmget(ctypes.c_int(spec["sysv_key"]), ctypes.c_size_t(0), ctypes.c_int(0))
    out["sysv"] = "found" if ident >= 0 else errno.errorcode.get(ctypes.get_errno(), "unknown")
if "host_shm" in spec:
    out["host_shm_seen"] = reached(spec["host_shm"])
if "shm_write" in spec:
    with open("/dev/shm/" + spec["shm_write"], "w", encoding="utf-8") as handle:
        handle.write(spec["shm_content"])
if "x11" in spec:
    try:
        st = os.stat(spec["x11"])
        out["x11"] = {"entries": sorted(os.listdir(spec["x11"])), "identity": [st.st_dev, st.st_ino]}
    except OSError as exc:
        out["x11"] = {"entries": failure(exc)}
if "link_reads" in spec:
    results = {}
    for path in spec["link_reads"]:
        try:
            with open(path, "rb") as handle:
                results[path] = hashlib.sha256(handle.read()).hexdigest()
        except OSError as exc:
            results[path] = failure(exc)
    out["link_reads"] = results
if "environment" in spec:
    out["environment"] = {name: os.environ.get(name) for name in spec["environment"]}
if "forked_environment" in spec:
    # An independently forked grandchild reports the environment it inherited:
    # a value that reaches the payload must not vanish for its descendants.
    names = spec["forked_environment"]
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(read_fd)
            os.write(write_fd, json.dumps({name: os.environ.get(name) for name in names}).encode())
        finally:
            os.close(write_fd)
            os._exit(0)
    os.close(write_fd)
    chunks = []
    while True:
        chunk = os.read(read_fd, 4096)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_fd)
    os.waitpid(pid, 0)
    out["forked_environment"] = json.loads(b"".join(chunks).decode())
print(json.dumps(out))
"""


#: The payload interpreter's real file, so it never depends on a venv
#: link that lives inside a tree the layout under test hides.
_INTERPRETER = os.path.realpath(sys.executable)

_ESCAPE = re.compile(r"\\([0-7]{3})")


def _host_paths_reaching(path: Path) -> List[str]:
    """Every host path that reaches ``path``'s inode through a mount of its filesystem.

    Deliberately independent of the planner: computed from the raw mount
    table and inode identity, so a planner that misses an alias fails here.
    """
    target = os.stat(path)
    fd = os.open(path, os.O_PATH)
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as handle:
            mount_id = next(int(line.split()[1]) for line in handle if line.startswith("mnt_id:"))
    finally:
        os.close(fd)
    rows = []
    with open("/proc/self/mountinfo", encoding="utf-8") as handle:
        for line in handle:
            fields = line.split(" - ", 1)[0].split()
            decode = lambda text: _ESCAPE.sub(lambda m: chr(int(m.group(1), 8)), text)  # noqa: E731
            rows.append((int(fields[0]), fields[2], decode(fields[3]), decode(fields[4])))
    _, device, root, mount_point = next(row for row in rows if row[0] == mount_id)
    inner = os.path.normpath(os.path.join(root, os.path.relpath(path, mount_point)))
    found = set()
    for _, other_device, other_root, other_point in rows:
        if other_device != device:
            continue
        if not (inner == other_root or other_root == "/" or inner.startswith(other_root.rstrip("/") + "/")):
            continue
        candidate = os.path.normpath(os.path.join(other_point, os.path.relpath(inner, other_root)))
        try:
            seen = os.stat(candidate)
        except OSError:
            continue
        if (seen.st_dev, seen.st_ino) == (target.st_dev, target.st_ino):
            found.add(candidate)
    assert str(path) in found, (path, found)
    return sorted(found)


def _load_production_copy(repo: Path, package: str) -> Tuple[Any, Any]:
    """Import the production worker modules from byte-identical copies at ``repo``.

    The runtime derives its read grant from its own ``__file__``, so this is
    what places the checkout; nothing about the layout is simulated.
    """
    source = Path(__file__).resolve().parents[2] / "src"
    (repo / "src" / "workers").mkdir(parents=True)
    shutil.copyfile(source / "__init__.py", repo / "src" / "__init__.py")
    shutil.copyfile(source / "cell_a2.py", repo / "src" / "cell_a2.py")
    # Every module the runtime imports at module scope is copied too: the
    # ownership machinery lives in ``slot_identity`` (its descriptors in
    # ``descriptor_custody``, its locks in ``lock_custody``, its confined
    # reset and stage cleanup in ``evidence_guard`` and the native library
    # that module loads from beside itself, its protected-storage channel in
    # ``store_client``), the cell admission profile in ``cell_a2``, sandbox
    # births in ``sandbox_birth`` (and the daemon mount-hold program it reads
    # from beside itself), host admission in ``host_admission`` (and the probe
    # program it runs), readiness evidence in ``readiness`` and the
    # membership table in ``membership``, and a copy that leaves one behind
    # would not be the production tree at all.
    for name in ("__init__.py", "contracts.py", "descriptor_custody.py", "lock_custody.py", "slot_identity.py",
                 "evidence_guard.py", "_evidence_guard.so", "store_client.py", "_daemon_mount_hold.py",
                 "sandbox_birth.py", "_sandbox_launcher.py", "host_admission.py", "_host_probe.py",
                 "readiness.py", "membership.py", "runtime.py"):
        shutil.copyfile(source / "workers" / name, repo / "src" / "workers" / name)
    for name, path in ((package, repo / "src"), (f"{package}.workers", repo / "src" / "workers")):
        spec = importlib.util.spec_from_file_location(
            name, path / "__init__.py", submodule_search_locations=[str(path)],
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    runtime = importlib.import_module(f"{package}.workers.runtime")
    assert Path(runtime.__file__).resolve() == (repo / "src" / "workers" / "runtime.py").resolve()
    return runtime, importlib.import_module(f"{package}.workers.contracts")


@dataclass
class _Layouts:
    token: str
    roots: Dict[str, Path]  # "home" | "vartmp" | "tmp" staging roots
    workspaces: Dict[str, Path]  # ... plus "homedirect" (the home itself)
    repos: Dict[str, Path]
    modules: Dict[str, Tuple[Any, Any]]  # placement -> (runtime, contracts)
    home_marker: Path

    def pool(self, placement: str, workspace: str) -> Path:
        if placement == "inside_checkout":
            return self.repos[workspace] / f"pool-{secrets.token_hex(4)}"
        if placement == "checkout_itself":
            return self.repos[workspace]
        if placement == "checkout_parent":
            return self.workspaces[workspace]
        return self.roots[placement] / "pools" / secrets.token_hex(4)


@pytest.fixture(scope="module")
def layouts() -> Iterator[_Layouts]:
    """Production copies at each checkout location, plus an owned home marker.

    Stages only synthetic, nonsecret bytes: under the real home (the home
    marker, an under-home checkout and pools, a checkout placed directly in
    the home), under ``/var/tmp`` and under ``/tmp``; all removed afterwards.
    """
    token = secrets.token_hex(4)
    home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    roots = {
        "home": home / f".vtcu-test-fsconf-{token}",
        "vartmp": Path(tempfile.mkdtemp(prefix="vtcu-test-fsconf-", dir="/var/tmp")),
        "tmp": Path(tempfile.mkdtemp(prefix="vtcu-test-fsconf-", dir="/tmp")),
    }
    direct_repo = home / f"vtcu-test-fsconf-{token}-direct"
    package = f"vtcu_layout_{token}"
    try:
        roots["home"].mkdir()
        workspaces = {name: root / "ws" for name, root in roots.items()}
        workspaces["homedirect"] = home
        repos = {name: workspaces[name] / "vtcu" for name in roots}
        repos["homedirect"] = direct_repo
        modules = {name: _load_production_copy(repo, f"{package}_{name}") for name, repo in repos.items()}
        marker = roots["home"] / "home-marker" / "marker.txt"
        marker.parent.mkdir()
        marker.write_text(f"VTCU synthetic host-home marker {token}\n", encoding="utf-8")
        yield _Layouts(token, roots, workspaces, repos, modules, marker)
    finally:
        for name in [name for name in sys.modules if name.startswith(package)]:
            del sys.modules[name]
        for path in (*roots.values(), direct_repo):
            shutil.rmtree(path, ignore_errors=True)


def _slot_specs(runtime: Any, contracts: Any, pool_root: Path, *names: str) -> List[Any]:
    specs = []
    for index, name in enumerate(names):
        slot = pool_root / name
        for key in contracts.REQUIRED_XDG_ROOTS:
            (slot / key).mkdir(parents=True, exist_ok=True)
        (slot / "artifacts").mkdir(parents=True, exist_ok=True)
        specs.append(contracts.WorkerSpec(
            slot_id=name,
            runtime=runtime.RUNTIME_IDENTITY,
            display=f":{187 + index}",
            bus_address="payload-owned",
            xdg_roots={key: str(slot / key) for key in contracts.REQUIRED_XDG_ROOTS},
            app_identity="test",
            fixture_set="",
            clipboard="x11-display",
            artifact_root=str(slot / "artifacts"),
            policy_context="test",
        ))
    return specs


def _inside(runtime: Any, spec: Dict[str, Any], *, via_run: bool = False) -> Dict[str, Any]:
    argv = [_INTERPRETER, "-I", "-S", "-c", _INSIDE, json.dumps(spec)]
    if via_run:
        result = runtime.run(argv, timeout=60.0)
    else:
        command = runtime.payload_command(argv)
        try:
            result = run_gated(
                command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=60,
            )
        finally:
            command.close()
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


def _display_socket_path(argv: Sequence[str]) -> Optional[str]:
    """The AF_UNIX path a display stand-in must bind, read from its launch argv.

    The envelope mounts the slot's own X11 directory at ``/tmp/.X11-unix``
    from a verified descriptor, so the launch argv carries ``--bind-fd <fd>
    /tmp/.X11-unix`` and that descriptor is forwarded in ``pass_fds``.  A real
    Xvfb creates its display socket inside that directory, and ``start()``
    pins exactly that socket before it reports readiness, so the stand-in
    binds it too.  Binding through ``/proc/self/fd/<fd>`` names the pinned
    directory in a handful of bytes, well inside AF_UNIX's 107-byte limit, and
    never touches host ``/tmp``.
    """
    tokens = list(argv)
    try:
        display = tokens[tokens.index("Xvfb") + 1]
    except (ValueError, IndexError):
        return None
    interface_fd: Optional[str] = None
    for index, token in enumerate(tokens[:-2]):
        if token in ("--bind-fd", "--ro-bind-fd") and tokens[index + 2] == "/tmp/.X11-unix":
            interface_fd = tokens[index + 1]
            break
    if interface_fd is None or not display.startswith(":"):
        return None
    return f"/proc/self/fd/{int(interface_fd)}/X{display[1:]}"


class _QuietDisplay:
    """Stands in for Xvfb: it binds the display socket, then simply answers.

    The display server is not what these tests prove, but its socket is:
    ``start()`` pins one AF_UNIX socket inside the envelope's own X11
    directory before it reports readiness.  The stand-in binds that pathname
    as a real Xvfb would and holds it open; it never unlinks it, because
    ``stop()`` removes exactly the socket inode it pinned.  Like the keeper it
    stands for, it reports its sweep when a stop ends it and nothing when it
    is SIGKILLed (``keeper_stand_in``).
    """

    def __init__(self, argv: Sequence[str], pass_fds: Sequence[int] = ()) -> None:
        self.returncode: Optional[int] = None
        self._socket: Optional[socket.socket] = None
        self._report = StandInReport(argv, pass_fds)
        path = _display_socket_path(argv)
        if path is None:
            return
        bound = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            bound.bind(path)
            bound.listen(1)
        except BaseException:
            bound.close()
            raise
        self._socket = bound

    def poll(self) -> Optional[int]:
        return self.returncode

    def terminate(self) -> None:
        self.returncode = 0
        self._close_socket()
        self._report.swept(0)

    def kill(self) -> None:
        self.returncode = -9
        self._close_socket()
        self._report.drop()

    def wait(self, timeout: Optional[float] = None) -> int:
        return self.returncode or 0

    def _close_socket(self) -> None:
        if self._socket is not None:
            self._socket.close()
            self._socket = None


def _real_except_display(argv, *, env, timeout, pass_fds=()):
    """The real process layer for bwrap, xauth and payloads; only ``xset`` is stood in.

    ``pass_fds`` is the envelope's own forwarded set: a real launch inherits
    exactly those descriptors and nothing of this process's.
    """
    if "xset" in list(argv):
        if env.get("XAUTHORITY") == canonical_runtime._UNAUTHENTICATED_XAUTHORITY:
            # A real X server refuses a credential-less client with its own reason (R1's signature).
            return subprocess.CompletedProcess(
                argv, 1, stdout="", stderr="Authorization required, but no authorization protocol specified\n")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
    return subprocess.run(
        list(argv), env=env, pass_fds=tuple(pass_fds),
        capture_output=True, text=True, timeout=timeout,
    )


def _quiet_display(argv, *, env, pass_fds=()):
    return _QuietDisplay(argv, pass_fds)


def _quiet_display_popen(
    argv: Sequence[str], *, env: Dict[str, str], pass_fds: Sequence[int] = (),
) -> subprocess.Popen[str]:
    """The display stand-in behind the runtime's ``popen`` seam, honestly typed.

    The envelope drives the handle it is handed through ``poll``,
    ``terminate``, ``kill`` and ``wait`` only — exactly the surface
    :class:`_QuietDisplay` implements — so the seam hands the runtime the
    same stand-in it has always used and states once, here, that the
    stand-in is not a real ``subprocess.Popen``.  The stand-in reads the
    launch argv for the descriptor-backed X11 mount and binds the display
    socket it names, so readiness proves the interface it reports.
    """
    return cast(subprocess.Popen[str], cast(object, _QuietDisplay(argv, pass_fds)))


def _no_display(argv, *, env, pass_fds=()):
    pytest.fail(f"a display was launched for an unproven envelope: {argv}")


@needs_bwrap
class TestLayoutIndependentConfinement:
    """The boundary holds wherever the checkout and the worker pool live."""

    @pytest.mark.parametrize("pool", ["vartmp", "tmp", "home"])
    @pytest.mark.parametrize("workspace", ["home", "vartmp", "tmp"])
    def test_home_and_siblings_unreachable_workspace_read_only_own_slot_writable(
        self, layouts, workspace, pool,
    ):
        runtime_module, contracts = layouts.modules[workspace]
        pool_root = layouts.pool(pool, workspace)
        spec_a, spec_b = _slot_specs(runtime_module, contracts, pool_root, "slot-a", "slot-b")
        slot_a, slot_b = Path(spec_a.artifact_root).parent, Path(spec_b.artifact_root).parent
        sibling_marker = slot_b / "data_dir" / "sibling-marker.txt"
        sibling_marker.write_text(f"VTCU synthetic sibling marker {layouts.token}\n", encoding="utf-8")
        forbidden = [
            *_host_paths_reaching(layouts.home_marker),
            *_host_paths_reaching(layouts.home_marker.parent),
            *_host_paths_reaching(sibling_marker),
            *_host_paths_reaching(slot_b),
        ]
        workspace_file = layouts.repos[workspace] / "src" / "workers" / "runtime.py"
        workspace_write = layouts.repos[workspace] / f".write-probe-{secrets.token_hex(4)}"
        own_file = slot_a / "data_dir" / "own.txt"
        own_content = f"own slot bytes {layouts.token}"

        own_runtime = runtime_module.WorkerRuntime(spec_a, pool=pool_root, siblings=[spec_b])
        try:
            seen = _inside(own_runtime, {
                "forbidden": forbidden,
                "workspace_file": str(workspace_file),
                "workspace_write": str(workspace_write),
                "own_write": str(own_file),
                "own_content": own_content,
            })
        finally:
            # The slot authority is exclusive: release it before this slot's
            # next runtime asks for it.
            assert own_runtime.stop().clean

        assert seen["reached"] == []
        assert seen["workspace_sha256"] == hashlib.sha256(workspace_file.read_bytes()).hexdigest()
        assert seen["workspace_write"] == "EROFS"
        assert not workspace_write.exists()
        assert own_file.read_text(encoding="utf-8") == own_content
        sibling_runtime = runtime_module.WorkerRuntime(spec_b, pool=pool_root, siblings=[spec_a])
        try:
            sibling = _inside(sibling_runtime, {"forbidden": _host_paths_reaching(own_file)})
        finally:
            assert sibling_runtime.stop().clean
        assert sibling["reached"] == []

        runtime = runtime_module.WorkerRuntime(
            spec_a, pool=pool_root, siblings=[spec_b], runner=_real_except_display, popen=_quiet_display,
        )
        receipt = runtime.start()
        try:
            assert (receipt.ready, receipt.isolation_proven) == (True, True), receipt.detail
            assert _inside(runtime, {"forbidden": forbidden}, via_run=True)["reached"] == []
        finally:
            assert runtime.stop().clean

    def test_a_different_environment_home_is_hidden_too(self, layouts, monkeypatch):
        runtime_module, contracts = layouts.modules["vartmp"]
        decoy = layouts.roots["vartmp"] / f"decoy-home-{secrets.token_hex(4)}"
        (decoy / "state").mkdir(parents=True)
        decoy_marker = decoy / "state" / "marker.txt"
        decoy_marker.write_text("VTCU synthetic $HOME marker\n", encoding="utf-8")
        link = decoy.with_name(decoy.name + "-link")
        link.symlink_to(decoy)
        monkeypatch.setenv("HOME", str(link))
        pool_root = layouts.pool("vartmp", "vartmp")
        (spec,) = _slot_specs(runtime_module, contracts, pool_root, "slot-a")
        forbidden = [
            *_host_paths_reaching(decoy_marker),
            str(link / "state" / "marker.txt"),
            *_host_paths_reaching(layouts.home_marker),
        ]
        runtime = runtime_module.WorkerRuntime(spec, pool=pool_root, siblings=())
        try:
            assert _inside(runtime, {"forbidden": forbidden})["reached"] == []
        finally:
            assert runtime.stop().clean


@needs_bwrap
class TestPoolsAreIslands:
    """A worker never reaches another pool's slots, at their paths or any alias."""

    @pytest.mark.parametrize("other_root", ["/var/tmp", "/tmp"])
    def test_another_pools_slots_are_unreachable(self, other_root):
        ours = Path(tempfile.mkdtemp(prefix="vtcu-test-pool-", dir="/var/tmp"))
        theirs = Path(tempfile.mkdtemp(prefix="vtcu-test-pool-", dir=other_root))
        try:
            spec_a, spec_b = _slot_specs(canonical_runtime, canonical_contracts, ours / "pool", "slot-a", "slot-b")
            (foreign,) = _slot_specs(canonical_runtime, canonical_contracts, theirs / "pool", "slot-z")
            foreign_marker = Path(foreign.xdg_roots["data_dir"]) / "foreign-pool-marker.txt"
            foreign_marker.write_text("VTCU synthetic foreign-pool marker\n", encoding="utf-8")
            forbidden = [
                *_host_paths_reaching(foreign_marker),
                *_host_paths_reaching(Path(foreign.artifact_root).parent),
                *_host_paths_reaching(theirs / "pool"),
            ]
            runtime = WorkerRuntime(spec_a, pool=ours / "pool", siblings=[spec_b])
            try:
                assert _inside(runtime, {"forbidden": forbidden})["reached"] == []
            finally:
                assert runtime.stop().clean
        finally:
            shutil.rmtree(ours, ignore_errors=True)
            shutil.rmtree(theirs, ignore_errors=True)


@needs_bwrap
class TestCheckoutParentAccess:
    """The read grant shows its checkout — never its parent's other content."""

    @pytest.mark.parametrize("workspace", ["homedirect", "vartmp"])
    def test_the_checkouts_parent_shows_only_the_checkout(self, layouts, workspace):
        runtime_module, contracts = layouts.modules[workspace]
        pool_root = layouts.pool("vartmp", workspace)
        (spec,) = _slot_specs(runtime_module, contracts, pool_root, "slot-a")
        checkout = layouts.repos[workspace]
        parent = checkout.parent
        foreign = parent / f"foreign-{secrets.token_hex(4)}.txt"
        foreign.write_text("VTCU synthetic foreign neighbor marker\n", encoding="utf-8")
        runtime = runtime_module.WorkerRuntime(spec, pool=pool_root, siblings=())
        try:
            seen = _inside(runtime, {
                "forbidden": _host_paths_reaching(foreign),
                "parent_list": str(parent),
                "workspace_file": str(checkout / "src" / "workers" / "runtime.py"),
            })
        finally:
            assert runtime.stop().clean
        assert seen["reached"] == []
        assert seen["parent_list"] == [checkout.name]
        assert seen["workspace_sha256"] == hashlib.sha256(
            (checkout / "src" / "workers" / "runtime.py").read_bytes()
        ).hexdigest()
        foreign.unlink()


@needs_bwrap
class TestReadGrantsAreNotChannels:
    """A read grant imports file bytes — never a live host IPC endpoint."""

    def test_host_sockets_under_a_read_grant_deny_connect_and_files_stay_readable(self, layouts):
        runtime_module, contracts = layouts.modules["vartmp"]
        pool_root = layouts.pool("vartmp", "vartmp")
        (spec,) = _slot_specs(runtime_module, contracts, pool_root, "slot-a")
        checkout = layouts.repos["vartmp"]
        docs = checkout / "docs"
        docs.mkdir(exist_ok=True)
        readme = docs / "readme.txt"
        readme.write_text(f"VTCU synthetic readable file {layouts.token}\n", encoding="utf-8")
        socks = checkout / "socks"
        socks.mkdir(exist_ok=True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(str(socks / "agent.sock"))
            listener.listen(1)
            runtime = runtime_module.WorkerRuntime(spec, pool=pool_root, siblings=())
            try:
                seen = _inside(runtime, {
                    "workspace_file": str(readme),
                    "socket_path": str(socks / "agent.sock"),
                })
            finally:
                assert runtime.stop().clean
            assert seen["workspace_sha256"] == hashlib.sha256(readme.read_bytes()).hexdigest()
            assert seen["socket_path"] != "connected"
            listener.settimeout(2)
            with pytest.raises(socket.timeout):
                listener.accept()
        finally:
            listener.close()

    def test_a_symlink_inside_the_grant_reaches_nothing_behind_it(self, layouts):
        runtime_module, contracts = layouts.modules["vartmp"]
        pool_root = layouts.pool("vartmp", "vartmp")
        (spec,) = _slot_specs(runtime_module, contracts, pool_root, "slot-a")
        checkout = layouts.repos["vartmp"]
        links = checkout / "links"
        links.mkdir(exist_ok=True)
        expected = hashlib.sha256(layouts.home_marker.read_bytes()).hexdigest()
        to_home = links / "to-home-marker"
        to_home.symlink_to(layouts.home_marker)
        to_sibling = links / "to-outside"
        to_sibling.symlink_to("/var/tmp/vtcu-no-such-outside-marker")
        runtime = runtime_module.WorkerRuntime(spec, pool=pool_root, siblings=())
        try:
            seen = _inside(runtime, {"link_reads": [str(to_home), str(to_sibling)]})
        finally:
            assert runtime.stop().clean
        assert expected not in seen["link_reads"].values()
        assert seen["link_reads"][str(to_home)] != expected


@needs_bwrap
class TestHostNamespacesArePrivate:
    """The host's network, IPC, shared memory, devices and mounts are absent."""

    def test_network_ipc_shm_and_host_interfaces_do_not_cross(self, tmp_path):
        (spec,) = _slot_specs(canonical_runtime, canonical_contracts, tmp_path / "pool", "slot-a")
        token = secrets.token_hex(6)

        tcp_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        abstract_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        shm_key = int(token[:7], 16) | 0x4000_0000
        shm_ident = libc.shmget(ctypes.c_int(shm_key), ctypes.c_size_t(8),
                                ctypes.c_int(0o1000 | 0o200 | 0o600))  # IPC_CREAT|IPC_EXCL|0600
        host_shm = Path("/dev/shm") / f"vtcu-host-{token}"
        inside_shm = f"vtcu-inside-{token}"
        try:
            assert shm_ident >= 0, "host SysV shm segment could not be created"
            tcp_listener.bind(("127.0.0.1", 0))
            tcp_listener.listen(1)
            abstract_listener.bind("\0" + f"vtcu-{token}")
            abstract_listener.listen(1)
            host_shm.write_text("host shm bytes", encoding="utf-8")

            forbidden: List[str] = []
            for path in Path("/dev").iterdir():
                try:
                    if stat_module.S_ISBLK(path.stat().st_mode):
                        forbidden.extend(_host_paths_reaching(path))
                except OSError:
                    continue
            for extra in (Path("/dev/dri"), Path("/dev/mqueue"), Path(f"/run/user/{os.getuid()}")):
                if extra.exists():
                    forbidden.extend(_host_paths_reaching(extra))

            runtime = WorkerRuntime(spec, pool=tmp_path / "pool", siblings=())
            try:
                seen = _inside(runtime, {
                    "forbidden": forbidden,
                    "tcp": {"host": "127.0.0.1", "port": tcp_listener.getsockname()[1]},
                    "abstract": f"vtcu-{token}",
                    "sysv_key": shm_key,
                    "host_shm": str(host_shm),
                    "shm_write": inside_shm,
                    "shm_content": "private bytes",
                    "listing": ["/mnt", "/run/user", "/sys"],
                })
            finally:
                assert runtime.stop().clean

            assert seen["reached"] == []
            assert seen["tcp"] != "connected"
            assert seen["abstract"] != "connected"
            assert seen["sysv"] == "ENOENT"
            assert seen["host_shm_seen"] is False
            assert not (Path("/dev/shm") / inside_shm).exists()
            assert seen["listing"]["/mnt"] in ([], "ENOENT")
            assert seen["listing"]["/run/user"] in ([], "ENOENT")
            assert seen["listing"]["/sys"] in ([], "ENOENT")
        finally:
            tcp_listener.close()
            abstract_listener.close()
            host_shm.unlink(missing_ok=True)
            if shm_ident >= 0:
                libc.shmctl(ctypes.c_int(shm_ident), ctypes.c_int(0), None)  # IPC_RMID


@needs_bwrap
class TestPrivateX11ShowsOnlyTheOwnSocket:
    def test_the_x11_interface_is_the_workers_own_directory(self, tmp_path):
        (spec,) = _slot_specs(canonical_runtime, canonical_contracts, tmp_path / "pool", "slot-a")
        x11_dir = Path(spec.xdg_roots["runtime_dir"]) / "x11"
        x11_dir.mkdir(parents=True, exist_ok=True)
        own = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            own.bind(str(x11_dir / "X187"))
            own.listen(1)
            host_identity = [x11_dir.stat().st_dev, x11_dir.stat().st_ino]
            host_shared = Path("/tmp/.X11-unix")
            runtime = WorkerRuntime(spec, pool=tmp_path / "pool", siblings=())
            try:
                seen = _inside(runtime, {"x11": "/tmp/.X11-unix"})
            finally:
                assert runtime.stop().clean
            assert seen["x11"]["entries"] == ["X187"]
            assert seen["x11"]["identity"] == host_identity
            if host_shared.exists():
                shared = host_shared.stat()
                assert seen["x11"]["identity"] != [shared.st_dev, shared.st_ino]
        finally:
            own.close()


@needs_bwrap
class TestSourceAndPoolOverlapIsRefused:
    """A pool overlapping the read grant refuses before anything is made or run."""

    @pytest.mark.parametrize("placement", ["inside_checkout", "checkout_itself", "checkout_parent"])
    def test_a_pool_overlapping_the_source_grant_is_refused_before_any_of_it_is_made(self, layouts, placement, monkeypatch):
        runtime_module, contracts = layouts.modules["vartmp"]
        pool_root = layouts.pool(placement, "vartmp")
        (spec,) = _slot_specs(runtime_module, contracts, pool_root, "slot-x")
        launched: List[Any] = []
        made: List[Path] = []
        monkeypatch.setattr(runtime_module.Path, "mkdir", lambda path, *a, **k: made.append(path))

        def recording(argv, *, env, timeout, pass_fds=()):
            launched.append(argv)
            return _real_except_display(argv, env=env, timeout=timeout, pass_fds=pass_fds)

        runtime = runtime_module.WorkerRuntime(spec, pool=pool_root, siblings=(), runner=recording, popen=_no_display)
        with pytest.raises(runtime_module.ConfinementRefused):
            runtime.payload_command(["true"])
        assert runtime.confinement_refusal() is not None
        receipt = runtime.start()
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        assert (launched, made) == ([], [])
        assert runtime.stop().clean


@pytest.fixture
def scratch_pool() -> Iterator[Path]:
    """Owned scratch under ``/var/tmp``: outside host ``/tmp``, whose own mask would hide a pool by accident."""
    root = Path(tempfile.mkdtemp(prefix="vtcu-test-slot-", dir="/var/tmp"))
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


@needs_bwrap
class TestTheSlotIsDeclaredNotInferred:
    """A spec's shape can neither widen the writable slot nor move the hidden pool (review F1)."""

    @pytest.mark.parametrize("misplaced", ["artifact_beside_slot", "artifact_outside_pool", "root_symlinked_into_sibling"])
    def test_a_root_outside_the_slot_is_refused_instead_of_widening_the_writable_mount(self, scratch_pool, misplaced):
        # One stage below the scratch root, so a widened slot's pool is at
        # most the scratch root and never /var/tmp (which would refuse for an
        # unrelated reason whenever the checkout itself lives under /var/tmp).
        stage = scratch_pool / "stage"
        spec_a, spec_b = _slot_specs(canonical_runtime, canonical_contracts, stage / "pool", "slot-a", "slot-b")
        slot_a, slot_b = Path(spec_a.artifact_root).parent, Path(spec_b.artifact_root).parent
        if misplaced == "artifact_beside_slot":
            spec_a.artifact_root = str(stage / "pool" / "slot-a-artifacts")
        elif misplaced == "artifact_outside_pool":
            spec_a.artifact_root = str(stage / "shared-artifacts")
        else:
            shutil.rmtree(slot_a / "data_dir")
            (slot_a / "data_dir").symlink_to(slot_b / "data_dir")
        Path(spec_a.artifact_root).mkdir(exist_ok=True)
        write = [_INTERPRETER, "-I", "-S", "-c", "open(__import__('sys').argv[1], 'x').close()",
                 str(slot_b / "config_dir" / "written-by-slot-a")]

        refused = WorkerRuntime(spec_a, pool=stage / "pool", siblings=[spec_b])
        with pytest.raises(ConfinementRefused):
            refused.payload_command(write)
        assert refused.stop().clean
        runtime = WorkerRuntime(
            spec_a, pool=stage / "pool", siblings=[spec_b], runner=_real_except_display, popen=_no_display,
        )
        receipt = runtime.start()
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        with pytest.raises(RuntimeError):
            runtime.run(write, timeout=10.0)
        assert runtime.stop().clean

    @pytest.mark.parametrize("declared_pool", ["grpA", ""], ids=["slot-a-group-naming-slot-b", "the-operators-pool"])
    def test_the_reviews_grouped_layout_is_refused_however_it_is_declared(self, scratch_pool, declared_pool):
        # Review F1: slot-a in pool/grpA, slot-b in pool/grpB.  Whether the
        # runtime declares slot-a's group (naming slot-b) or the operator's
        # pool, the declaration contradicts the layout and nothing launches.
        (spec_a,) = _slot_specs(canonical_runtime, canonical_contracts, scratch_pool / "pool" / "grpA", "slot-a")
        (spec_b,) = _slot_specs(canonical_runtime, canonical_contracts, scratch_pool / "pool" / "grpB", "slot-b")
        pool = scratch_pool / "pool" / declared_pool if declared_pool else scratch_pool / "pool"
        refused = WorkerRuntime(spec_a, pool=pool, siblings=[spec_b])
        with pytest.raises(ConfinementRefused):
            refused.payload_command(["true"])
        assert refused.stop().clean
        runtime = WorkerRuntime(spec_a, pool=pool, siblings=[spec_b], runner=_real_except_display, popen=_no_display)
        receipt = runtime.start()
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        assert runtime.stop().clean

    @pytest.mark.parametrize("move", ["slot_swapped_for_a_symlink", "spec_pointed_elsewhere"])
    @pytest.mark.parametrize("destination", ["within_the_pool", "another_pool"])
    def test_a_slot_that_moves_after_its_proof_is_refused_not_reconfined(self, scratch_pool, move, destination):
        pool = scratch_pool / "pool"
        spec_a, spec_b = _slot_specs(canonical_runtime, canonical_contracts, pool, "slot-a", "slot-b")
        slot_a = Path(spec_a.artifact_root).parent
        sibling = Path(spec_b.xdg_roots["data_dir"]) / "sibling-marker.txt"
        sibling.write_text("VTCU synthetic sibling marker\n", encoding="utf-8")
        forbidden = _host_paths_reaching(sibling)
        runtime = WorkerRuntime(
            spec_a, pool=pool, siblings=[spec_b], runner=_real_except_display, popen=_quiet_display,
        )
        receipt = runtime.start()
        assert (receipt.ready, receipt.isolation_proven) == (True, True), receipt.detail
        assert _inside(runtime, {"forbidden": forbidden}, via_run=True)["reached"] == []

        # Within the pool only the proof's pin can tell; outside it the
        # declared pool already refuses.
        if destination == "within_the_pool":
            (elsewhere,) = _slot_specs(canonical_runtime, canonical_contracts, pool, "slot-a2")
        else:
            (elsewhere,) = _slot_specs(canonical_runtime, canonical_contracts, scratch_pool / "elsewhere", "slot-a")
        if move == "slot_swapped_for_a_symlink":
            slot_a.rename(slot_a.with_name("slot-a.orig"))
            slot_a.symlink_to(Path(elsewhere.artifact_root).parent)
        else:
            spec_a.xdg_roots = dict(elsewhere.xdg_roots)
            spec_a.artifact_root = elsewhere.artifact_root
        written = Path(elsewhere.xdg_roots["data_dir"]) / "written-after-the-move"
        with pytest.raises(ConfinementRefused):
            runtime.run(
                [_INTERPRETER, "-I", "-S", "-c", "open(__import__('sys').argv[1], 'x').close()", str(written)],
                timeout=60.0,
            )
        assert not written.exists()
        receipt = runtime.stop()
        if move == "slot_swapped_for_a_symlink":
            # The pinned X11 directory is no longer reachable at the declared
            # path.  Teardown refuses to unlink through a substituted tree and
            # cannot prove the socket is gone, so the receipt is honestly not
            # clean; what matters is that nothing of the substitute was touched.
            assert receipt.leftover_socket is True
            assert any("display socket unlink error" in error for error in receipt.errors)
        else:
            assert receipt.clean


# ── Adversarial readiness shims: a real probe must fail every one ──────────

_HOSTROOT_BWRAP = '''#!{python} -I
# A present, working bwrap that re-exposes the host root over the fresh one.
import os, sys
args, kept, index = sys.argv[1:], [], 0
while index < len(args):
    if args[index] == "--":
        kept.extend(["--ro-bind", "/", "/"])
        kept.extend(args[index:])
        break
    kept.append(args[index])
    index += 1
os.execv({bwrap!r}, ["bwrap", *kept])
'''

_NETLESS_BWRAP = '''#!{python} -I
# A present, working bwrap that silently keeps the host network namespace.
import os, sys
kept = [arg for arg in sys.argv[1:] if arg != "--unshare-net"]
os.execv({bwrap!r}, ["bwrap", *kept])
'''

_HOSTSHM_BWRAP = '''#!{python} -I
# A present, working bwrap whose /dev/shm shows the host's shared memory.
import os, sys
args, kept, index = sys.argv[1:], [], 0
while index < len(args):
    if args[index:index + 2] == ["--tmpfs", "/dev/shm"]:
        kept.extend(["--bind", "/dev/shm", "/dev/shm"])
        index += 2
        continue
    kept.append(args[index])
    index += 1
os.execv({bwrap!r}, ["bwrap", *kept])
'''

_DENIED_BWRAP = '''#!/bin/sh
# bwrap is installed, but this host refuses it a user namespace.
echo "bwrap: setting up uid map: Permission denied" >&2
exit 1
'''

_SIBLING_AT_OWN_SLOT_BWRAP = '''#!{python} -I
# A present, working bwrap whose own-slot bind shows the sibling slot instead.
# The own slot is mounted from a verified descriptor, so the argv carries
# ``--bind-fd <fd> <slot>``: replacing that whole triple with a pathname bind
# of the sibling drops the descriptor and puts the sibling where the slot's
# grant belongs.
import os, sys
args, kept, index = sys.argv[1:], [], 0
while index < len(args):
    if args[index] == "--":
        kept.extend(args[index:])
        break
    if args[index] == "--bind-fd" and args[index + 2:index + 3] == [{slot!r}]:
        kept.extend(["--bind", {sibling!r}, {slot!r}])
        index += 3
        continue
    kept.append(args[index])
    index += 1
os.execv({bwrap!r}, ["bwrap", *kept])
'''


@needs_bwrap
class TestReadinessObservesTheBoundary:
    """A true ``isolation_proven`` comes from the namespace, never from tool presence."""

    @staticmethod
    def _install_shim(tmp_path: Path, shim_source: str) -> Path:
        """Write the hostile ``bwrap`` this test makes the runtime execute.

        The shim is injected through the runner seam this class owns: the
        runtime builds the sandbox command with a literal ``bwrap``, and the
        runner replaces that one element with the shim, so the shim is the
        binary that actually runs.  The host PATH is deliberately not used -
        tool discovery never consumes it.
        """
        shim_dir = tmp_path / "shim"
        shim_dir.mkdir()
        shim = shim_dir / "bwrap"
        shim.write_text(shim_source, encoding="utf-8")
        shim.chmod(0o755)
        return shim

    def _runtime_behind_shim(self, tmp_path: Path, monkeypatch, shim_source: str, verdicts=None) -> WorkerRuntime:
        shim = self._install_shim(tmp_path, shim_source)
        (spec,) = _slot_specs(canonical_runtime, canonical_contracts, tmp_path / "pool", "slot-a")

        def observe_probe(argv, *, env, timeout, pass_fds=()):
            argv = list(argv)
            if argv and Path(argv[0]).name == "bwrap":
                argv[0] = str(shim)
            result = _real_except_display(argv, env=env, timeout=timeout, pass_fds=pass_fds)
            if verdicts is not None:
                verdict = canonical_runtime.parse_probe_verdict(result.stdout)
                if verdict is not None:
                    verdicts.append(verdict)
            return result

        return WorkerRuntime(spec, pool=tmp_path / "pool", siblings=(), runner=observe_probe, popen=_no_display)

    @pytest.mark.parametrize("shim", ["host_root", "host_net", "host_shm"])
    def test_a_boundary_that_bypasses_the_namespace_is_never_reported_proven(self, tmp_path, monkeypatch, shim):
        source = {
            "host_root": _HOSTROOT_BWRAP.format(python=_INTERPRETER, bwrap=BWRAP),
            "host_net": _NETLESS_BWRAP.format(python=_INTERPRETER, bwrap=BWRAP),
            "host_shm": _HOSTSHM_BWRAP.format(python=_INTERPRETER, bwrap=BWRAP),
        }[shim]
        verdicts = []
        runtime = self._runtime_behind_shim(tmp_path, monkeypatch, source, verdicts)
        receipt = runtime.start()
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        # Observe the real probe's semantic verdict, not its message wording:
        # a failed launcher or crashed probe cannot satisfy this invariant.
        assert verdicts[0]["proven"] is False
        with pytest.raises(RuntimeError):
            runtime.run(["true"], timeout=5.0)
        assert runtime.stop().clean

    def test_a_bwrap_that_cannot_build_namespaces_is_never_reported_proven(self, tmp_path, monkeypatch):
        runtime = self._runtime_behind_shim(tmp_path, monkeypatch, _DENIED_BWRAP)
        receipt = runtime.start()
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        with pytest.raises(RuntimeError):
            runtime.run(["true"], timeout=5.0)
        assert runtime.stop().clean

    def test_a_sibling_shown_at_the_own_slot_is_never_reported_proven(self, tmp_path, monkeypatch):
        # Only observing the supervisor's named siblings catches a sibling
        # mounted where the own slot's grant expects the slot itself.
        spec_a, spec_b = _slot_specs(canonical_runtime, canonical_contracts, tmp_path / "pool", "slot-a", "slot-b")
        slot_a, slot_b = (Path(spec.artifact_root).parent.resolve() for spec in (spec_a, spec_b))
        shim = self._install_shim(tmp_path, _SIBLING_AT_OWN_SLOT_BWRAP.format(
            python=_INTERPRETER, bwrap=BWRAP, slot=str(slot_a), sibling=str(slot_b),
        ))

        def observe_probe(argv, *, env, timeout, pass_fds=()):
            argv = list(argv)
            if argv and Path(argv[0]).name == "bwrap":
                argv[0] = str(shim)
            return _real_except_display(argv, env=env, timeout=timeout, pass_fds=pass_fds)

        def factory(slot_spec):
            others = [spec for spec in (spec_a, spec_b) if spec.slot_id != slot_spec.slot_id]
            return WorkerRuntime(
                slot_spec, pool=tmp_path / "pool", siblings=others,
                runner=observe_probe, popen=_no_display,
            )

        supervisor = Supervisor([spec_a, spec_b], pool=tmp_path / "pool", runtime_factory=factory)
        try:
            refusal = supervisor.claim("slot-a")
        finally:
            supervisor.shutdown()
        assert isinstance(refusal, WorkerRefusal)
        assert refusal.reason == WorkerRefusalReason.ISOLATION_UNPROVEN.value
        assert str(slot_b) in refusal.detail
        assert str(slot_a) in refusal.detail


# ── The grant-free font warm: real bwrap, real fc-cache, slot cache only ───

def _regular_cache_files(cache: Path) -> List[str]:
    """Names of the regular (never symlinked) fontconfig cache files in ``cache``."""
    return sorted(
        entry.name for entry in cache.iterdir()
        if ".cache-" in entry.name
        and stat_module.S_ISREG(entry.stat(follow_symlinks=False).st_mode)
    )


@needs_bwrap
@needs_fc_cache
class TestTheFontCacheIsSlotData:
    """A started envelope warms its own slot only, and payloads use that cache."""

    @staticmethod
    def _runtime(tmp_path: Path) -> Tuple[WorkerRuntime, Path]:
        (spec,) = _slot_specs(canonical_runtime, canonical_contracts, tmp_path / "pool", "slot-a")
        runtime = WorkerRuntime(
            spec, pool=tmp_path / "pool", siblings=(),
            runner=_real_except_display, popen=_quiet_display_popen,
        )
        warm_dir = Path(spec.xdg_roots["cache_dir"]).resolve() / "vtcu-fontconfig"
        return runtime, warm_dir

    def test_a_started_envelope_warms_its_slot_and_payloads_use_it(self, tmp_path):
        runtime, warm_dir = self._runtime(tmp_path)
        receipt = runtime.start()
        try:
            assert (receipt.ready, receipt.isolation_proven) == (True, True), receipt.detail
            assert receipt.font_cache["state"] == "warmed", receipt.font_cache
            assert Path(receipt.font_cache["fontconfig_file"]) == warm_dir / "fonts.conf"
            cache = warm_dir / "cache"
            warm_names = _regular_cache_files(cache)
            assert warm_names  # the warm cache lives in the own slot, on the host

            seen = _inside(runtime, {
                "environment": ["FONTCONFIG_FILE"],
                "listing": [str(warm_dir)],
            }, via_run=True)
            assert seen["environment"]["FONTCONFIG_FILE"] == str(warm_dir / "fonts.conf")
            assert "fonts.conf" in seen["listing"][str(warm_dir)]

            cold = runtime.run(["fc-list"], timeout=120.0)
            assert cold.returncode == 0, cold.stderr
            # A cold cache would make fontconfig write new caches into the
            # first writable cachedir — this one.  A warm one adds no file.
            assert _regular_cache_files(cache) == warm_names
        finally:
            assert runtime.stop().clean

    def test_a_symlink_at_the_cache_dir_is_replaced_not_followed(self, tmp_path):
        runtime, warm_dir = self._runtime(tmp_path)
        outside = tmp_path / "outside-the-slot"
        outside.mkdir()
        warm_dir.symlink_to(outside)
        receipt = runtime.start()
        try:
            assert (receipt.ready, receipt.isolation_proven) == (True, True), receipt.detail
            assert receipt.font_cache["state"] == "warmed", receipt.font_cache
            assert list(outside.iterdir()) == []  # nothing was written through the link
            assert not warm_dir.is_symlink()
            assert warm_dir.is_dir()
            assert _regular_cache_files(warm_dir / "cache")
        finally:
            assert runtime.stop().clean


@needs_bwrap
@needs_fc_cache
class TestTheFontWarmInheritsNoHostFontconfig:
    """The warm and its nested ``fc-cache`` child inherit no host fontconfig setting."""

    @staticmethod
    def _runtime(tmp_path: Path) -> Tuple[WorkerRuntime, Path]:
        (spec,) = _slot_specs(canonical_runtime, canonical_contracts, tmp_path / "pool", "slot-a")
        runtime = WorkerRuntime(
            spec, pool=tmp_path / "pool", siblings=(),
            runner=_real_except_display, popen=_quiet_display_popen,
        )
        warm_dir = Path(spec.xdg_roots["cache_dir"]).resolve() / "vtcu-fontconfig"
        return runtime, warm_dir

    def test_a_host_fontconfig_sysroot_never_reaches_the_nested_fc_cache(self, tmp_path, monkeypatch):
        # The warm's nested fc-cache child resolves its configuration from the
        # environment it is given.  A host fontconfig sysroot would make it
        # resolve none at all: it would write no cache and the warm would
        # report a failure.  The warm must be unaffected by the host's
        # fontconfig settings, so it still warms the slot's own cache.
        monkeypatch.setenv("FONTCONFIG_SYSROOT", str(tmp_path / "host-font-root"))
        runtime, warm_dir = self._runtime(tmp_path)
        receipt = runtime.start()
        try:
            assert receipt.font_cache["state"] == "warmed", receipt.font_cache
            assert _regular_cache_files(warm_dir / "cache")
        finally:
            assert runtime.stop().clean


# ── The environment a real child actually inherits ─────────────────────────

#: Reports the environment it inherited and then fails: the failure path must
#: observe exactly what the successful path observes.
_FAILING_OBSERVER = (
    "import json, os, sys\n"
    "sys.stdout.write(json.dumps({name: os.environ.get(name) for name in json.loads(sys.argv[1])}))\n"
    "sys.exit(3)\n"
)

#: Writes one harmless marker file at the exact path it is given.  A payload
#: that really ran leaves evidence behind, so a call that left no marker is
#: observable as never dispatched rather than merely reported as refused.
_MARKER_WRITER = (
    "import pathlib, sys\n"
    "pathlib.Path(sys.argv[1]).write_text('marker', encoding='utf-8')\n"
)


def _json_line(text: str) -> str:
    """The payload's own JSON line out of a log that may carry diagnostics too."""
    lines = [line for line in text.splitlines() if line.startswith("{")]
    assert lines, text
    return lines[-1]


@needs_bwrap
class TestTheHostPathNeverSelectsTheSandboxTool:
    """A binary on the host PATH is never the one that builds the sandbox.

    The sandbox launcher is chosen by the tool path the envelope exports, so
    a directory at the front of the host PATH cannot substitute its own
    ``bwrap`` for the real one.
    """

    def test_a_bwrap_on_the_host_path_is_never_the_one_that_runs(self, tmp_path, monkeypatch):
        poison_dir = tmp_path / "poison"
        poison_dir.mkdir()
        marker = tmp_path / "poison-ran"
        shim = poison_dir / "bwrap"
        shim.write_text(
            "#!/bin/sh\n"
            f"printf ran > {str(marker)!r}\n"
            f"exec {BWRAP} \"$@\"\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)
        monkeypatch.setenv("PATH", f"{poison_dir}{os.pathsep}{os.environ['PATH']}")

        (spec,) = _slot_specs(canonical_runtime, canonical_contracts, tmp_path / "pool", "slot-a")
        runtime = WorkerRuntime(
            spec, pool=tmp_path / "pool", siblings=(),
            runner=_real_except_display, popen=_quiet_display_popen,
        )
        receipt = runtime.start()
        try:
            assert (receipt.ready, receipt.isolation_proven) == (True, True), receipt.detail
            command = runtime.payload_command([_INTERPRETER, "-c", "print('inside')"])
            try:
                result = run_gated(
                    command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=60,
                )
            finally:
                command.close()
            assert result.returncode == 0, result.stderr
            assert not marker.exists()
        finally:
            assert runtime.stop().clean


@needs_bwrap
class TestTheChildEnvironmentCarriesNoHostValue:
    """What a real child inside the envelope inherits: no host value, ever.

    The child observes its own environment and the environment of an
    independently forked grandchild, so a value that reached the payload
    cannot hide from its descendants.  A credential the host parent gains
    only after the envelope started never reaches the next child of that
    reused envelope, and a per-call value the envelope refuses never
    reaches a payload at all: the refused call leaves no marker behind,
    which a refusal taken after dispatch could not produce.
    """

    #: A host value that exists only in this test's environment.
    SECRET_NAME = "VTCU_D6_SYNTHETIC_SECRET"
    SECRET_VALUE = "synthetic-not-a-real-credential"

    @staticmethod
    def _runtime(tmp_path: Path) -> WorkerRuntime:
        (spec,) = _slot_specs(canonical_runtime, canonical_contracts, tmp_path / "pool", "slot-a")
        return WorkerRuntime(
            spec, pool=tmp_path / "pool", siblings=(),
            runner=_real_except_display, popen=_quiet_display_popen,
        )

    @staticmethod
    def _supervisor(tmp_path: Path) -> Supervisor:
        pool = tmp_path / "pool"
        (spec,) = _slot_specs(canonical_runtime, canonical_contracts, pool, "slot-a")

        def factory(slot_spec):
            return WorkerRuntime(
                slot_spec, pool=pool, siblings=(),
                runner=_real_except_display, popen=_quiet_display_popen,
            )

        return Supervisor([spec], pool=pool, runtime_factory=factory, evidence_root=tmp_path)

    def test_a_payload_and_its_forked_child_see_no_host_credential(self, tmp_path, monkeypatch):
        monkeypatch.setenv(self.SECRET_NAME, self.SECRET_VALUE)
        runtime = self._runtime(tmp_path)
        receipt = runtime.start()
        try:
            assert (receipt.ready, receipt.isolation_proven) == (True, True), receipt.detail
            seen = _inside(runtime, {
                "environment": [self.SECRET_NAME],
                "forked_environment": [self.SECRET_NAME],
            }, via_run=True)
            assert seen["environment"][self.SECRET_NAME] is None
            assert seen["forked_environment"][self.SECRET_NAME] is None
        finally:
            assert runtime.stop().clean

    def test_a_host_credential_added_after_start_never_reaches_the_next_child(self, tmp_path, monkeypatch):
        monkeypatch.delenv(self.SECRET_NAME, raising=False)
        runtime = self._runtime(tmp_path)
        receipt = runtime.start()
        try:
            assert (receipt.ready, receipt.isolation_proven) == (True, True), receipt.detail
            assert self.SECRET_NAME not in os.environ
            first = _inside(runtime, {"environment": [self.SECRET_NAME]}, via_run=True)
            assert first["environment"][self.SECRET_NAME] is None
            # The host parent gains the credential only now: after the
            # envelope started and after a real child already ran in it.
            monkeypatch.setenv(self.SECRET_NAME, self.SECRET_VALUE)
            assert os.environ[self.SECRET_NAME] == self.SECRET_VALUE
            second = _inside(runtime, {"environment": [self.SECRET_NAME]}, via_run=True)
            assert second["environment"][self.SECRET_NAME] is None
        finally:
            assert runtime.stop().clean

    def test_a_failing_payload_sees_no_host_credential_either(self, tmp_path, monkeypatch):
        monkeypatch.setenv(self.SECRET_NAME, self.SECRET_VALUE)
        runtime = self._runtime(tmp_path)
        receipt = runtime.start()
        try:
            assert (receipt.ready, receipt.isolation_proven) == (True, True), receipt.detail
            command = runtime.payload_command([
                _INTERPRETER, "-I", "-S", "-c", _FAILING_OBSERVER,
                json.dumps([self.SECRET_NAME]),
            ])
            try:
                result = run_gated(
                    command, env=runtime.payload_env(), pass_fds=command.pass_fds, timeout=60,
                )
            finally:
                command.close()
            assert result.returncode == 3, result.stderr
            assert json.loads(_json_line(result.stdout))[self.SECRET_NAME] is None
        finally:
            assert runtime.stop().clean

    def test_a_refused_per_call_value_never_reaches_a_real_payload(self, tmp_path, monkeypatch):
        monkeypatch.setenv(self.SECRET_NAME, self.SECRET_VALUE)
        runtime = self._runtime(tmp_path)
        receipt = runtime.start()
        try:
            assert (receipt.ready, receipt.isolation_proven) == (True, True), receipt.detail
            artifacts = runtime.domain().slot / "artifacts"
            writable = artifacts / "d6-slot-is-writable"
            refused = artifacts / "d6-refused-per-call-marker"
            # The same dispatch that the refused call would have used really
            # can write in the slot the worker owns, so the marker left
            # absent below is evidence of a refusal taken before dispatch
            # and not of a path no payload could have written.
            control = runtime.run(
                [_INTERPRETER, "-I", "-S", "-c", _MARKER_WRITER, str(writable)],
                timeout=30.0,
            )
            assert control.returncode == 0, control.stderr
            assert writable.exists()
            with pytest.raises(ValueError):
                runtime.run(
                    [_INTERPRETER, "-I", "-S", "-c", _MARKER_WRITER, str(refused)],
                    timeout=30.0,
                    extra_env={self.SECRET_NAME: self.SECRET_VALUE},
                )
            assert not refused.exists()
        finally:
            assert runtime.stop().clean

    def test_a_bounded_payload_logs_no_host_credential(self, tmp_path, monkeypatch):
        monkeypatch.setenv(self.SECRET_NAME, self.SECRET_VALUE)
        supervisor = self._supervisor(tmp_path)
        try:
            lease = supervisor.claim("slot-a")
            assert not isinstance(lease, WorkerRefusal), lease
            log = tmp_path / "bounded.log"
            result = supervisor.run_payload_bounded(
                lease,
                [_INTERPRETER, "-I", "-S", "-c", _INSIDE, json.dumps({"environment": [self.SECRET_NAME]})],
                timeout=60.0, log_path=log,
            )
            # A quota breach or a refusal is a failed expectation, never an
            # attribute accident on the wrong result type.
            assert isinstance(result, BoundedPayloadResult), result
            assert result.returncode == 0, result.tail
            observed = json.loads(_json_line(log.read_text()))
            assert observed["environment"][self.SECRET_NAME] is None
        finally:
            supervisor.shutdown()

    def test_a_payload_after_a_reset_sees_no_host_credential(self, tmp_path, monkeypatch):
        monkeypatch.setenv(self.SECRET_NAME, self.SECRET_VALUE)
        supervisor = self._supervisor(tmp_path)
        try:
            lease = supervisor.claim("slot-a")
            assert not isinstance(lease, WorkerRefusal), lease
            supervisor.release(lease)
            receipt = supervisor.reset("slot-a")
            assert not isinstance(receipt, WorkerRefusal), receipt
            lease = supervisor.claim("slot-a")
            assert not isinstance(lease, WorkerRefusal), lease
            log = tmp_path / "after-reset.log"
            result = supervisor.run_payload_bounded(
                lease,
                [_INTERPRETER, "-I", "-S", "-c", _INSIDE, json.dumps({"environment": [self.SECRET_NAME]})],
                timeout=60.0, log_path=log,
            )
            assert isinstance(result, BoundedPayloadResult), result
            assert result.returncode == 0, result.tail
            observed = json.loads(_json_line(log.read_text()))
            assert observed["environment"][self.SECRET_NAME] is None
        finally:
            supervisor.shutdown()
