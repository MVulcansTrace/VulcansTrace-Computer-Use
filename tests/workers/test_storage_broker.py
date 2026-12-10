"""Protected-storage broker: protocol semantics, authority binding, recovery.

These exercise the real broker over a real SEQPACKET socket with real flocks,
real ``/proc/locks`` binding, real ``O_TMPFILE`` publication and real memfd
seals, under the test principal (the root-ownership geometry predicate is
substituted; the deployment invariant itself is tested negatively here and
proven with real credentials in the cell campaign).  The product-integration
test drives the actual ``SlotOwnership``/``Supervisor`` cell-mode paths.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.workers import storage_broker, store_client
from src.workers.store_client import StoreClient, StoreClientError

ROOTS = (
    [{"name": n, "dirname": n} for n in ("home_dir", "config_dir", "data_dir", "cache_dir", "runtime_dir")]
    + [{"name": "artifact_root", "dirname": "artifacts"}]
)


def _build_geometry(root: Path) -> None:
    root.mkdir(mode=0o700)
    (root / "pool").mkdir(mode=0o751)  # other-searchable, not listable (bwrap realpath traversal)
    (root / "pool" / ".vtcu-slot-identity").mkdir(mode=0o750)
    (root / "evidence").mkdir(mode=0o750)
    (root / ".broker").mkdir(mode=0o700)
    os.chown(root / ".broker", os.geteuid(), os.geteuid())


def _decl(root: Path, slot_id: str) -> dict:
    return {
        "pool_root": f"{root}/pool",
        "slot_root": f"{root}/pool/{slot_id}",
        "slot_id": slot_id,
        "roots": ROOTS,
    }


def _key(root: Path, slot_id: str) -> str:
    return "slot-" + hashlib.sha256(f"{root}/pool/{slot_id}".encode()).hexdigest()[:32]


def _control_fd(root: Path, slot_id: str, *, lock: bool = True) -> int:
    path = root / "pool" / ".vtcu-slot-identity" / (_key(root, slot_id) + ".lock")
    fd = os.open(str(path), os.O_RDONLY)
    if lock:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd


def _record(root: Path, slot_id: str) -> dict:
    from src.workers.slot_identity import (
        POOL_PIN, SLOT_PIN, X11_PIN, PinnedPath, SlotIdentity, _fsid_of_fd, _inode_generation,
    )
    pool = root / "pool"
    slot = pool / slot_id
    paths = []

    def pin(name: str, path: Path) -> None:
        fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
        try:
            st = os.fstat(fd)
            paths.append(PinnedPath(
                name=name, path=str(path), kind="dir", st_dev=st.st_dev, st_ino=st.st_ino,
                fsid=_fsid_of_fd(fd), generation=_inode_generation(fd),
            ))
        finally:
            os.close(fd)

    pin(POOL_PIN, pool)
    pin(SLOT_PIN, slot)
    for root_entry in ROOTS:
        pin(root_entry["name"], slot / root_entry["dirname"])
    pin(X11_PIN, slot / "runtime_dir" / "x11")
    return SlotIdentity(slot_id=slot_id, pool_root=str(pool), slot_root=str(slot),
                        paths=tuple(paths)).to_record()


def _sealed(data: bytes) -> int:
    fd = os.memfd_create("vtcu-test-log", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    os.write(fd, data)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, storage_broker._SEAL_ALL)
    return fd


def _establish(env, slot_id: str):
    control, _token = _establish_without_register(env, slot_id)
    registered = env.client.register_slot(slot_id, _decl(env.root, slot_id), control)
    return control, registered["slot_token"]


def _establish_without_register(env, slot_id: str):
    env.client.ensure_control(slot_id)
    control = _control_fd(env.root, slot_id)
    established = env.client.establish_slot(slot_id, _decl(env.root, slot_id), create=True)
    assert established["staged"] is True
    env.client.publish_slot(slot_id, established["stage_name"], established["staging_identity"])
    env.client.write_record(slot_id, _record(env.root, slot_id))
    return control, established


GENEROUS_QUOTA = {"bytes_limit": 1 << 40, "bytes_used": 0, "inodes_limit": 1 << 30, "inodes_used": 0}


def _bounded_store(monkeypatch) -> dict:
    """The unit lane's stand-in for the cell's bounded store and its kernel quota accounting.

    A tmp directory is no XFS filesystem of its own with quotas enforced, so ``_store_capacity``
    is substituted exactly like the root-ownership predicate; the real predicate is tested
    negatively below and proven with the kernel in the cell campaign. Returns the per-id usage
    every quota read answers from (``GENEROUS_QUOTA`` for an id a test did not set). Set with
    ``raising=False`` so these files still run against a tree that predates the bounded store."""
    quotas: dict = {}
    monkeypatch.setattr(storage_broker, "_store_capacity", lambda fd, parent_dev, root: {
        "device": "unit", "fstype": "unit", "bytes": 1 << 40, "quota_state": 0xF}, raising=False)
    monkeypatch.setattr(storage_broker, "_quota_usage",
                        lambda fd, qtype, qid: dict(quotas.get(qid, GENEROUS_QUOTA)), raising=False)
    return quotas


@pytest.fixture
def env(tmp_path, monkeypatch):
    uid, gid = os.geteuid(), os.getegid()
    quota = _bounded_store(monkeypatch)
    monkeypatch.setattr(
        storage_broker, "_private_root_directory",
        lambda st: stat.S_ISDIR(st.st_mode),
    )
    # The broker resolves a per-slot content group vtcu-<slot_id>. The unit
    # lane runs unprivileged, so map any vtcu- group to the test user's own gid
    # (chown to own uid/gid needs no privilege); the live cell provisions real
    # per-slot groups and the broker joins them.
    real_getgrnam = storage_broker.grp.getgrnam
    def _slot_group_lookup(name):
        if name.startswith("vtcu-"):
            return SimpleNamespace(gr_name=name, gr_gid=gid)
        return real_getgrnam(name)
    monkeypatch.setattr(storage_broker.grp, "getgrnam", _slot_group_lookup)
    # Per-incarnation generation gids (and the quarantine gid) come from the subordinate range
    # the broker re-gowns to with CAP_CHOWN; the unprivileged lane cannot take a foreign gid,
    # so the real chown syscalls here carry the test user's own gid instead. Every other
    # argument (owner, no-follow, the inode chosen) is the broker's own; the live cell proves
    # the real per-incarnation gids and their DAC effect.
    real_chown, real_fchown = os.chown, os.fchown

    def _own_gid(g):
        return gid if isinstance(g, int) and g >= storage_broker.INCARNATION_BASE else g

    monkeypatch.setattr(storage_broker.os, "chown",
                        lambda path, u, g, **kw: real_chown(path, u, _own_gid(g), **kw))
    monkeypatch.setattr(storage_broker.os, "fchown", lambda fd, u, g: real_fchown(fd, u, _own_gid(g)))
    root = tmp_path / "store"
    _build_geometry(root)
    run = tmp_path / "run"
    run.mkdir(mode=0o755)
    socket_path = str(run / "store.sock")
    store = storage_broker.Store(str(root), store_uid=uid, owner_uid=uid, owner_gid=gid)
    broker = storage_broker.Broker(store, socket_path)
    broker.listen()
    thread = threading.Thread(target=broker.serve_forever, daemon=True)
    thread.start()
    client = StoreClient(socket_path)
    yield SimpleNamespace(root=root, store=store, broker=broker, client=client,
                          socket_path=socket_path, uid=uid, gid=gid, thread=thread, quota=quota)
    client.close()
    broker._running = False
    thread.join(timeout=5)
    broker.close()


def _restart(env) -> None:
    env.client.close()
    env.broker._running = False
    env.thread.join(timeout=5)
    env.broker.close()
    store = storage_broker.Store(str(env.root), store_uid=env.uid, owner_uid=env.uid, owner_gid=env.gid)
    store.recover()
    broker = storage_broker.Broker(store, env.socket_path)
    broker.listen()
    thread = threading.Thread(target=broker.serve_forever, daemon=True)
    thread.start()
    env.store, env.broker, env.thread = store, broker, thread
    env.client = StoreClient(env.socket_path)


# ── geometry invariant ──────────────────────────────────────────────


def test_geometry_refuses_non_root_ancestry(tmp_path):
    root = tmp_path / "store"
    _build_geometry(root)
    with pytest.raises(storage_broker.StoreError) as caught:
        storage_broker.Store(str(root), store_uid=os.geteuid(),
                             owner_uid=os.geteuid(), owner_gid=os.getegid())
    assert caught.value.code == storage_broker.E_GEOMETRY


def test_geometry_refuses_root_principal(tmp_path):
    root = tmp_path / "store"
    _build_geometry(root)
    with pytest.raises(storage_broker.StoreError) as caught:
        storage_broker.Store(str(root), store_uid=0, owner_uid=os.geteuid(), owner_gid=os.getegid())
    assert caught.value.code == storage_broker.E_GEOMETRY


def test_geometry_refuses_a_store_that_is_not_its_own_filesystem(tmp_path, monkeypatch):
    """A store that is a directory of its parent's filesystem has no kernel bound: a retained
    descriptor grows it until that filesystem is full, and a name outside it can link into it.
    The broker refuses to serve it (the real capacity predicate; ownership substituted)."""
    monkeypatch.setattr(storage_broker, "_private_root_directory", lambda st: stat.S_ISDIR(st.st_mode))
    root = tmp_path / "store"
    _build_geometry(root)
    with pytest.raises(storage_broker.StoreError) as caught:
        storage_broker.Store(str(root), store_uid=os.geteuid(), owner_uid=os.geteuid(), owner_gid=os.getegid())
    assert caught.value.code == storage_broker.E_GEOMETRY and "filesystem of its own" in caught.value.detail


def _kernel_readers(monkeypatch, *, magic=None, mounts=(), flags=0xF, caps=(1 << 0) | (1 << 3)) -> None:
    monkeypatch.setattr(storage_broker, "_fs_magic",
                        lambda fd: storage_broker.XFS_SUPER_MAGIC if magic is None else magic)
    monkeypatch.setattr(storage_broker, "_mounts_of_device", lambda dev, mountinfo="": list(mounts))
    monkeypatch.setattr(storage_broker, "_quota_flags", lambda fd: flags)
    monkeypatch.setattr(storage_broker, "_effective_capabilities", lambda: caps)


@pytest.mark.parametrize("change, refusal", [
    ({}, None),
    ({"magic": 0xEF53}, "not the qualified XFS store"),
    ({"also": ("/elsewhere", "/")}, "not mounted only at the store root"),
    ({"also": ("STORE", "/pool")}, "not mounted only at the store root"),
    ({"unmounted": True}, "not mounted only at the store root"),
    ({"flags": 0x1 | 0x2 | 0x4}, "not both accounted and enforced"),
    ({"caps": 1 << 0}, "CAP_FOWNER"),
    ({"caps": 1 << 3}, "CAP_CHOWN"),
], ids=["bounded", "not-xfs", "mounted-elsewhere", "subtree-bind", "no-mount", "group-unenforced",
        "no-fowner", "no-chown"])
def test_the_capacity_predicate_refuses_each_missing_guarantee(tmp_path, monkeypatch, change, refusal):
    store = tmp_path / "store"
    store.mkdir()
    mounts = [] if change.get("unmounted") else [(str(store), "/")]
    if "also" in change:
        point, root = change["also"]
        mounts.append((str(store) if point == "STORE" else point, root))
    _kernel_readers(monkeypatch, magic=change.get("magic"), mounts=mounts, flags=change.get("flags", 0xF),
                    caps=change.get("caps", (1 << 0) | (1 << 3)))
    fd = os.open(store, os.O_RDONLY | os.O_DIRECTORY)
    try:
        own_filesystem = os.fstat(fd).st_dev + 1  # stands for a parent on another filesystem
        if refusal is None:
            assert storage_broker._store_capacity(fd, own_filesystem, str(store))["fstype"] == "xfs"
            with pytest.raises(storage_broker.StoreError):  # and the real parent is refused
                storage_broker._store_capacity(fd, os.fstat(fd).st_dev, str(store))
        else:
            with pytest.raises(storage_broker.StoreError) as caught:
                storage_broker._store_capacity(fd, own_filesystem, str(store))
            assert caught.value.code == storage_broker.E_GEOMETRY and refusal in caught.value.detail
    finally:
        os.close(fd)


_OWNER = {"bytes_limit": 512 << 20, "bytes_used": 0, "inodes_limit": 100_000, "inodes_used": 0}
_GROUP = {"bytes_limit": 768 << 20, "bytes_used": 0, "inodes_limit": 150_000, "inodes_used": 0}


@pytest.mark.parametrize("change, problem", [
    ({}, None),
    ({"owner": {**_OWNER, "bytes_limit": 0}}, "no block and inode hard limit"),
    ({"members": ["vtcu"]}, "lists members"),
    ({"gid": 100_500}, "subordinate gid range"),
    ({"gid": 1000}, "primary group"),
    ({"group": {**_GROUP, "inodes_limit": 0}}, "vtcu-q-slot-a has no block and inode hard limit"),
    ({"group": {**_GROUP, "bytes_limit": 1 << 60}}, "overcommitted"),
    ({"no_groups": True}, "no quarantine group"),
], ids=["sound", "owner-unlimited", "group-member", "group-in-subgid", "group-is-primary",
        "group-unlimited", "overcommitted", "no-group"])
def test_the_root_capacity_gate(tmp_path, monkeypatch, change, problem):
    store = tmp_path / "store"
    store.mkdir()
    if os.geteuid() != 0:
        refused = storage_broker.verify_capacity(str(store), owner_uid=1000, owner_gid=1000, min_free_bytes=1 << 20)
        assert refused["problems"] == ["the capacity gate must run as root: it reads the owner principal's user quota"]
    monkeypatch.setattr(storage_broker.os, "geteuid", lambda: 0)
    _kernel_readers(monkeypatch, mounts=[(str(store), "/")])
    gid = change.get("gid", 991)
    usage = {(0, 1000): change.get("owner", _OWNER), (1, gid): change.get("group", _GROUP)}
    monkeypatch.setattr(storage_broker, "_quota_usage", lambda fd, qtype, qid: dict(usage[(qtype, qid)]))
    groups = [] if change.get("no_groups") else [
        SimpleNamespace(gr_name="vtcu-q-slot-a", gr_gid=gid, gr_mem=change.get("members", []))]
    monkeypatch.setattr(storage_broker.grp, "getgrall", lambda: groups)
    monkeypatch.setattr(storage_broker.pwd, "getpwall", lambda: [SimpleNamespace(pw_name="vtcu", pw_gid=1000)])
    monkeypatch.setattr(storage_broker, "_subordinate_gid_ranges", lambda path="": [(100_000, 65536)])
    report = storage_broker.verify_capacity(str(store), owner_uid=1000, owner_gid=1000, min_free_bytes=1 << 20)
    # A tmp directory is never a filesystem of its own: the gate always names that here.
    assert any("not a filesystem of its own" in found for found in report["problems"])
    others = [found for found in report["problems"] if "not a filesystem of its own" not in found]
    if problem is None:
        assert others == [] and report["worst_case_bytes"] == (
            2 * _OWNER["bytes_limit"] + _GROUP["bytes_limit"] + (1 << 20)
            + (_OWNER["inodes_limit"] + _GROUP["inodes_limit"]) * storage_broker.STORE_INODE_BYTES)
    else:
        assert any(problem in found for found in others), others


@pytest.mark.parametrize("err", [errno.ENOENT, errno.ESRCH, errno.EPERM])
def test_only_a_missing_quota_record_reads_as_no_limit(monkeypatch, err):
    """XFS keeps no quota record for an id never limited or charged (ENOENT): that is no limit,
    which every caller refuses. Quota switched off (ESRCH) or a denied read stays an error."""
    def kernel(fd, cmd, qtype, qid, buf):
        raise OSError(err, os.strerror(err))
    monkeypatch.setattr(storage_broker, "_quotactl_fd", kernel)
    if err == errno.ENOENT:
        assert storage_broker._quota_usage(3, storage_broker._GRPQUOTA, 993) == {
            "bytes_limit": 0, "bytes_used": 0, "inodes_limit": 0, "inodes_used": 0}
    else:
        with pytest.raises(OSError) as caught:
            storage_broker._quota_usage(3, storage_broker._GRPQUOTA, 993)
        assert caught.value.errno == err


# ── enrollment ──────────────────────────────────────────────────────


def test_enroll_and_status(env):
    status = env.client.status()
    assert status["pool"]["spelling"] == f"{env.root}/pool"
    assert status["evidence"]["spelling"] == f"{env.root}/evidence"
    assert status["broker_uid"] == env.uid
    assert env.client.protocol == storage_broker.PROTOCOL_VERSION


def test_enroll_refuses_foreign_uid(env):
    env.store.owner_uid = env.uid + 1
    try:
        with pytest.raises(StoreClientError) as caught:
            StoreClient(env.socket_path)
        assert caught.value.code == storage_broker.E_PEER_UID
    finally:
        env.store.owner_uid = env.uid


# ── establishment & registration binding ────────────────────────────


def test_establish_publish_register_lifecycle(env):
    control, token = _establish(env, "slot-a")
    try:
        slot = env.root / "pool" / "slot-a"
        assert slot.is_dir()
        assert stat.S_IMODE(slot.stat().st_mode) == 0o755
        for entry in ROOTS:
            root_dir = slot / entry["dirname"]
            want = 0o750 if entry["name"] == "runtime_dir" else 0o770
            assert stat.S_IMODE(root_dir.stat().st_mode) == want
        assert (slot / "runtime_dir" / "x11").is_dir()
        assert (slot / "runtime_dir" / "run").is_dir()
        meta = env.root / "pool" / ".vtcu-slot-identity"
        assert (meta / (_key(env.root, "slot-a") + ".json")).is_file()
        assert token
        # idempotent re-establishment returns the existing slot, no mutation
        again = env.client.establish_slot("slot-a", _decl(env.root, "slot-a"), create=True)
        assert again["created"] is False and again["staged"] is False
    finally:
        os.close(control)


def test_register_requires_the_peers_own_flock(env):
    control, _established = _establish_without_register(env, "slot-a")
    os.close(control)  # release the flock; the name and record stay
    unlocked = _control_fd(env.root, "slot-a", lock=False)
    try:
        with pytest.raises(StoreClientError) as caught:
            env.client.register_slot("slot-a", _decl(env.root, "slot-a"), unlocked)
        assert caught.value.code == storage_broker.E_SLOT_AUTH
    finally:
        os.close(unlocked)


def test_register_refuses_another_processs_lock(env):
    control, _established = _establish_without_register(env, "slot-a")
    os.close(control)  # let the foreign process take the flock
    path = str(env.root / "pool" / ".vtcu-slot-identity" / (_key(env.root, "slot-a") + ".lock"))
    child = subprocess.Popen(
        [sys.executable, "-c",
         "import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDONLY); "
         "fcntl.flock(fd, fcntl.LOCK_EX); print('locked', flush=True); time.sleep(30)", path],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert child.stdout is not None
        assert child.stdout.readline().strip() == "locked"
        foreign = _control_fd(env.root, "slot-a", lock=False)
        try:
            with pytest.raises(StoreClientError) as caught:
                env.client.register_slot("slot-a", _decl(env.root, "slot-a"), foreign)
            assert caught.value.code == storage_broker.E_SLOT_AUTH
        finally:
            os.close(foreign)
    finally:
        child.terminate()
        child.wait(timeout=10)

def test_foreign_slot_directory_is_not_adopted(env):
    foreign = env.root / "pool" / "slot-x"
    foreign.mkdir()
    (foreign / "someone-elses-file").write_text("foreign")
    env.client.ensure_control("slot-x")
    control = _control_fd(env.root, "slot-x")
    try:
        with pytest.raises(StoreClientError) as caught:
            env.client.establish_slot("slot-x", _decl(env.root, "slot-x"), create=True)
        assert caught.value.code == storage_broker.E_SLOT_CONFLICT
        assert (foreign / "someone-elses-file").read_text() == "foreign"
    finally:
        os.close(control)


# ── publication ─────────────────────────────────────────────────────


def test_publish_replace_and_conflicts(env):
    control, token = _establish(env, "slot-a")
    try:
        route = env.client.ensure_route("slot-a", token, ["reports"])
        leaf = env.root / "evidence" / "reports" / "run.log"
        first = env.client.publish(route["route_id"], token, "run.log", None, _sealed(b"first bytes"))
        assert leaf.read_bytes() == b"first bytes"
        assert leaf.stat().st_nlink == 1
        assert stat.S_IMODE(leaf.stat().st_mode) == 0o640
        assert list(first["published"]) == [leaf.stat().st_dev, leaf.stat().st_ino]
        # create-only onto an occupied name: refused, occupant untouched
        with pytest.raises(StoreClientError) as caught:
            env.client.publish(route["route_id"], token, "run.log", None, _sealed(b"late occupant"))
        assert caught.value.code == storage_broker.E_OCCUPIED
        assert leaf.read_bytes() == b"first bytes"
        # replacement with a stale expected identity: refused, no effect
        with pytest.raises(StoreClientError) as caught:
            env.client.publish(route["route_id"], token, "run.log", [0, 0], _sealed(b"wrong identity"))
        assert caught.value.code == storage_broker.E_IDENTITY
        assert leaf.read_bytes() == b"first bytes"
        # authorized replacement lands on the intended object
        expected = [leaf.stat().st_dev, leaf.stat().st_ino]
        second = env.client.publish(route["route_id"], token, "run.log", expected, _sealed(b"second bytes"))
        assert leaf.read_bytes() == b"second bytes"
        assert list(second["published"]) == [leaf.stat().st_dev, leaf.stat().st_ino]
        assert second["published"] != first["published"]
        # no staging residue
        assert not [n for n in os.listdir(leaf.parent) if n.startswith(".vtcu-log-")]
    finally:
        os.close(control)


def test_publish_refuses_unsealed_inode(env):
    control, token = _establish(env, "slot-a")
    try:
        route = env.client.ensure_route("slot-a", token, [])
        fd = os.memfd_create("vtcu-test-unsealed", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        os.write(fd, b"unsealed")
        try:
            with pytest.raises(StoreClientError) as caught:
                env.client.publish(route["route_id"], token, "u.log", None, fd)
            assert caught.value.code == storage_broker.E_SEAL
        finally:
            os.close(fd)
        assert not (env.root / "evidence" / "u.log").exists()
    finally:
        os.close(control)


def test_concurrent_create_only_serializes(env):
    control, token = _establish(env, "slot-a")
    try:
        route = env.client.ensure_route("slot-a", token, [])
        results = []

        def publish(data: bytes) -> None:
            try:
                results.append(("ok", env.client.publish(route["route_id"], token, "race.log", None, _sealed(data))))
            except StoreClientError as exc:
                results.append(("refused", exc.code))

        threads = [threading.Thread(target=publish, args=(f"writer-{i}".encode(),)) for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        ok = [r for r in results if r[0] == "ok"]
        refused = [r for r in results if r[0] == "refused"]
        assert len(ok) == 1
        assert len(refused) == 3 and all(r[1] == storage_broker.E_OCCUPIED for r in refused)
        leaf = env.root / "evidence" / "race.log"
        assert leaf.read_bytes() in {f"writer-{i}".encode() for i in range(4)}
    finally:
        os.close(control)


def test_stale_token_after_deregister(env):
    control, token = _establish(env, "slot-a")
    try:
        route = env.client.ensure_route("slot-a", token, [])
        env.client.deregister_slot("slot-a", token)
        with pytest.raises(StoreClientError) as caught:
            env.client.publish(route["route_id"], token, "s.log", None, _sealed(b"stale"))
        assert caught.value.code in (storage_broker.E_TOKEN, storage_broker.E_ROUTE)
        assert not (env.root / "evidence" / "s.log").exists()
    finally:
        os.close(control)


# ── reset ───────────────────────────────────────────────────────────


def test_wipe_roots_preserves_identities_and_spares_foreign_targets(env):
    control, token = _establish(env, "slot-a")
    try:
        slot = env.root / "pool" / "slot-a"
        home = slot / "home_dir"
        (home / "marker").write_text("payload state")
        (home / "nested").mkdir()
        (home / "nested" / "deep").write_text("deep")
        outside = env.root / "outside"
        outside.mkdir()
        (outside / "victim").write_text("must survive")
        os.symlink(str(outside / "victim"), str(home / "link"))
        x11 = slot / "runtime_dir" / "x11"
        (x11 / "X187").write_text("socket stand-in")
        home_ino, x11_ino = home.stat().st_ino, x11.stat().st_ino
        wiped = env.client.wipe_roots("slot-a", token, ["home_dir", "runtime_dir"], preserve_x11=True)
        assert wiped["errors"] == []
        assert list(home.iterdir()) == []
        assert home.stat().st_ino == home_ino
        assert x11.stat().st_ino == x11_ino
        assert list(x11.iterdir()) == []
        assert (outside / "victim").read_text() == "must survive"
    finally:
        os.close(control)


def test_establish_refuses_an_unprovisioned_slot_group(env, monkeypatch):
    # Fail-closed: no per-slot content group → no slot, never a shared-group fallback.
    def _missing(name):
        raise KeyError(name)
    monkeypatch.setattr(storage_broker.grp, "getgrnam", _missing)
    env.client.ensure_control("slot-a")
    control = _control_fd(env.root, "slot-a")
    try:
        with pytest.raises(StoreClientError) as caught:
            env.client.establish_slot("slot-a", _decl(env.root, "slot-a"), create=True)
        assert caught.value.code == storage_broker.E_GEOMETRY
        assert not (env.root / "pool" / "slot-a").exists()
    finally:
        os.close(control)


def test_establish_refuses_a_slot_without_a_quarantine_group(env, monkeypatch):
    # Fail-closed: a slot that could retire nothing into a bounded group is never made.
    present = storage_broker.grp.getgrnam

    def without_quarantine_group(name):
        if name.startswith("vtcu-q-"):
            raise KeyError(name)
        return present(name)

    monkeypatch.setattr(storage_broker.grp, "getgrnam", without_quarantine_group)
    env.client.ensure_control("slot-a")
    control = _control_fd(env.root, "slot-a")
    try:
        with pytest.raises(StoreClientError) as caught:
            env.client.establish_slot("slot-a", _decl(env.root, "slot-a"), create=True)
        assert caught.value.code == storage_broker.E_GEOMETRY and "vtcu-q-slot-a" in str(caught.value)
        assert not (env.root / "pool" / "slot-a").exists()
    finally:
        os.close(control)


def test_content_roots_carry_the_slot_group_and_f1_children(env):
    control, _token = _establish(env, "slot-a")
    try:
        slot = env.root / "pool" / "slot-a"
        # The slot dir is world-searchable (0755): a worker whose primary gid is
        # its per-slot content group traverses via `other` (subgid path).
        assert stat.S_IMODE(slot.stat().st_mode) == 0o755
        assert slot.stat().st_gid == env.gid
        runtime = slot / "runtime_dir"
        # Protected parent (no group write) with writable run/x11 children.
        assert stat.S_IMODE(runtime.stat().st_mode) == 0o750
        for child in ("run", "x11"):
            st = (runtime / child).stat()
            assert stat.S_IMODE(st.st_mode) == 0o770
            assert st.st_gid == env.gid  # the per-slot content group (mocked to own gid)
        for entry in ROOTS:
            st = (slot / entry["dirname"]).stat()
            assert st.st_gid == env.gid
            assert st.st_uid == env.uid
    finally:
        os.close(control)


def test_wipe_preserves_the_run_child_inode(env):
    control, token = _establish(env, "slot-a")
    try:
        runtime = env.root / "pool" / "slot-a" / "runtime_dir"
        run = runtime / "run"
        (run / "Xauthority").write_text("cookie")
        (run / "session-bus").write_text("socket stand-in")
        run_ino = run.stat().st_ino
        wiped = env.client.wipe_roots("slot-a", token, ["runtime_dir"], preserve_x11=True)
        assert wiped["errors"] == []
        assert run.stat().st_ino == run_ino
        assert list(run.iterdir()) == []
        assert (runtime / "x11").is_dir()
    finally:
        os.close(control)


# ── interruption & restart ──────────────────────────────────────────


def test_interrupted_publication_recovery(env, monkeypatch):
    control, token = _establish(env, "slot-a")
    os.close(control)
    route = env.client.ensure_route("slot-a", token, [])
    evidence_fd = os.open(str(env.root / "evidence"), os.O_RDONLY | os.O_DIRECTORY)

    def crash(old_fd, old, new_fd, new, flags):
        raise KeyboardInterrupt("simulated death between link and rename")

    original_rename = storage_broker._renameat2
    monkeypatch.setattr(storage_broker, "_renameat2", crash)
    with pytest.raises(KeyboardInterrupt):
        env.store.publish(evidence_fd, f"{env.root}/evidence", "interrupted.log", None,
                          _sealed(b"interrupted bytes"), peer_pid=os.getpid())
    os.close(evidence_fd)
    staging = [n for n in os.listdir(env.root / "evidence") if n.startswith(".vtcu-log-")]
    assert len(staging) == 1  # the name exists; the final does not
    assert not (env.root / "evidence" / "interrupted.log").exists()
    monkeypatch.setattr(storage_broker, "_renameat2", original_rename)
    _restart(env)
    assert not [n for n in os.listdir(env.root / "evidence") if n.startswith(".vtcu-log-")]
    assert not (env.root / "evidence" / "interrupted.log").exists()
    recovery = env.store.status()["recovery"]
    assert recovery["ran"] is True
    assert any(item.get("reason") == "interrupted_publication" and item.get("removed")
               for item in recovery["cleaned"])
    # the slot's authority is re-proven, never adopted: the old token is stale
    control = _control_fd(env.root, "slot-a")
    try:
        with pytest.raises(StoreClientError) as caught:
            env.client.publish(route["route_id"], token, "again.log", None, _sealed(b"again"))
        assert caught.value.code in (storage_broker.E_TOKEN, storage_broker.E_ROUTE)
        registered = env.client.register_slot("slot-a", _decl(env.root, "slot-a"), control)
        fresh = env.client.ensure_route("slot-a", registered["slot_token"], [])
        env.client.publish(fresh["route_id"], registered["slot_token"], "again.log", None, _sealed(b"again"))
        assert (env.root / "evidence" / "again.log").read_bytes() == b"again"
    finally:
        os.close(control)


def test_restart_revokes_enrollment_and_registrations(env):
    control, token = _establish(env, "slot-a")
    try:
        route = env.client.ensure_route("slot-a", token, [])
        _restart(env)
        # the client re-enrolls transparently, but no registration survives
        with pytest.raises(StoreClientError) as caught:
            env.client.publish(route["route_id"], token, "revoked.log", None, _sealed(b"revoked"))
        assert caught.value.code in (storage_broker.E_TOKEN, storage_broker.E_ROUTE)
        assert not (env.root / "evidence" / "revoked.log").exists()
    finally:
        os.close(control)


def test_surviving_client_reproves_after_broker_restart(env):
    """The client outlives the broker: the lost operation is never retried,
    the next one re-enrolls, and revoked registrations stay revoked until the
    still-held control lock re-proves them."""
    control, token = _establish(env, "slot-a")
    try:
        route = env.client.ensure_route("slot-a", token, [])
        # restart the broker WITHOUT closing the client
        env.broker._running = False
        env.thread.join(timeout=5)
        env.broker.close()
        store = storage_broker.Store(str(env.root), store_uid=env.uid, owner_uid=env.uid, owner_gid=env.gid)
        store.recover()
        broker = storage_broker.Broker(store, env.socket_path)
        broker.listen()
        thread = threading.Thread(target=broker.serve_forever, daemon=True)
        thread.start()
        env.store, env.broker, env.thread = store, broker, thread
        with pytest.raises(StoreClientError) as lost:
            env.client.publish(route["route_id"], token, "lost.log", None, _sealed(b"lost"))
        assert lost.value.code in ("broker_lost", "enrollment_stale",
                                   storage_broker.E_TOKEN, storage_broker.E_ROUTE)
        assert not (env.root / "evidence" / "lost.log").exists()
        # the next operation re-enrolls; the old registration is not adopted
        registered = env.client.register_slot("slot-a", _decl(env.root, "slot-a"), control)
        assert registered["slot_token"] != token
        fresh = env.client.ensure_route("slot-a", registered["slot_token"], [])
        env.client.publish(fresh["route_id"], registered["slot_token"], "reproved.log", None, _sealed(b"reproved"))
        assert (env.root / "evidence" / "reproved.log").read_bytes() == b"reproved"
    finally:
        os.close(control)


# ── bounded credential issuer ────────────────────────────


def _register(env, slot_id: str):
    control, _established = _establish_without_register(env, slot_id)
    registered = env.client.register_slot(slot_id, _decl(env.root, slot_id), control)
    return control, registered


def _attest(env, cred_token: str):
    return env.client.request("ATTEST_CREDENTIAL_TOKEN", token=cred_token)


def test_register_issues_a_single_use_credential_token(env, monkeypatch):
    monkeypatch.setattr(storage_broker, "INCARNATION_BASE", env.gid)
    control, registered = _register(env, "slot-a")
    try:
        cred_token = registered["credential_token"]
        assert cred_token and cred_token != registered["slot_token"]
        answer = _attest(env, cred_token)
        assert answer["slot_id"] == "slot-a"
        assert answer["gid"] == env.gid  # first incarnation, re-gowned to the test gid
        # single-use: a replay of the consumed token refuses
        with pytest.raises(StoreClientError) as caught:
            _attest(env, cred_token)
        assert caught.value.code == storage_broker.E_CRED_TOKEN
    finally:
        os.close(control)


def test_credential_token_attestation_rotates_and_regowns(env, monkeypatch):
    monkeypatch.setattr(storage_broker, "INCARNATION_BASE", env.gid)
    control, registered = _register(env, "slot-a")
    try:
        answer = _attest(env, registered["credential_token"])
        gid = answer["gid"]
        slot = env.root / "pool" / "slot-a"
        assert slot.stat().st_gid == gid
        assert (slot / "home_dir").stat().st_gid == gid
        state = __import__("json").loads((env.root / ".broker" / "incarnations.json").read_text())
        assert state["counter"] == 1 and state["slots"]["slot-a"]["gid"] == gid
    finally:
        os.close(control)


def test_credential_token_refuses_unknown(env):
    with pytest.raises(StoreClientError) as caught:
        _attest(env, "0" * 32)
    assert caught.value.code == storage_broker.E_CRED_TOKEN


def test_credential_token_dies_on_flock_release(env, monkeypatch):
    monkeypatch.setattr(storage_broker, "INCARNATION_BASE", env.gid)
    control, registered = _register(env, "slot-a")
    os.close(control)  # release the control flock; the holder no longer holds it
    with pytest.raises(StoreClientError) as caught:
        _attest(env, registered["credential_token"])
    assert caught.value.code == storage_broker.E_CRED_TOKEN


def test_credential_token_dies_on_holder_death(env, monkeypatch):
    monkeypatch.setattr(storage_broker, "INCARNATION_BASE", env.gid)
    # A child holder enrolls, flocks, registers, prints its token, then dies: its
    # enrollment (pidfd) and the flock both end, so the token must retire.
    code = (
        "import fcntl, os, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from src.workers.store_client import StoreClient\n"
        "from tests.workers.test_storage_broker import _decl, _establish_without_register, _key\n"
        "from pathlib import Path\n"
        "from types import SimpleNamespace\n"
        "root = Path(sys.argv[2])\n"
        "client = StoreClient(sys.argv[3])\n"
        "env = SimpleNamespace(root=root, client=client)\n"
        "control, _e = _establish_without_register(env, 'slot-a')\n"
        "reg = client.register_slot('slot-a', _decl(root, 'slot-a'), control)\n"
        "print(reg['credential_token'], flush=True)\n"
        "os.close(control)\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", code, str(Path.cwd()), str(env.root), env.socket_path],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert child.stdout is not None
        cred_token = child.stdout.readline().strip()
        assert cred_token
        child.wait(timeout=10)  # holder dies; enrollment revoked by pidfd exit
        deadline = time.monotonic() + 5
        while True:
            with pytest.raises(StoreClientError) as caught:
                _attest(env, cred_token)
            if caught.value.code == storage_broker.E_CRED_TOKEN or time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        assert caught.value.code == storage_broker.E_CRED_TOKEN
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=10)


def test_credential_token_dies_on_reregistration(env, monkeypatch):
    monkeypatch.setattr(storage_broker, "INCARNATION_BASE", env.gid)
    control, first = _register(env, "slot-a")
    try:
        again = env.client.register_slot("slot-a", _decl(env.root, "slot-a"), control)
        assert again["credential_token"] != first["credential_token"]
        with pytest.raises(StoreClientError) as caught:
            _attest(env, first["credential_token"])
        assert caught.value.code == storage_broker.E_CRED_TOKEN
        assert _attest(env, again["credential_token"])["slot_id"] == "slot-a"
    finally:
        os.close(control)


def test_credential_token_dies_on_broker_restart(env, monkeypatch):
    monkeypatch.setattr(storage_broker, "INCARNATION_BASE", env.gid)
    control, registered = _register(env, "slot-a")
    try:
        _restart(env)
        with pytest.raises(StoreClientError) as caught:
            _attest(env, registered["credential_token"])
        assert caught.value.code == storage_broker.E_CRED_TOKEN
    finally:
        os.close(control)


def test_credential_token_dies_on_deregister(env, monkeypatch):
    monkeypatch.setattr(storage_broker, "INCARNATION_BASE", env.gid)
    control, registered = _register(env, "slot-a")
    try:
        env.client.deregister_slot("slot-a", registered["slot_token"])
        with pytest.raises(StoreClientError) as caught:
            _attest(env, registered["credential_token"])
        assert caught.value.code == storage_broker.E_CRED_TOKEN
    finally:
        os.close(control)


# ── product integration (actual cell-mode code paths) ───────────────


def test_product_slot_and_evidence_paths_through_broker(env, monkeypatch):
    from src.workers import slot_identity, supervisor
    from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
    from src.workers.descriptor_custody import CustodyRoot
    from src.workers.runtime import RUNTIME_IDENTITY

    monkeypatch.setattr(slot_identity, "_cell_required", lambda: True)
    monkeypatch.setattr(supervisor, "_cell_required", lambda: True)
    monkeypatch.setattr(supervisor, "_cell_owner_refusal", lambda **kwargs: None)
    monkeypatch.setattr(store_client, "cell_required", lambda: True)
    monkeypatch.setattr(store_client, "STORE_ROOT", str(env.root))
    monkeypatch.setattr(store_client, "POOL_SPELLING", f"{env.root}/pool")
    monkeypatch.setattr(store_client, "EVIDENCE_SPELLING", f"{env.root}/evidence")
    monkeypatch.setattr(store_client, "SOCKET_PATH", env.socket_path)
    # The deployment DAC invariant is substituted in the unit lane (the test
    # store lives under world-writable /tmp); the cell campaign proves it
    # with real credentials and the real root-owned ancestry.
    monkeypatch.setattr(store_client, "verify_store_ancestry", lambda spelling, broker_uid, **kwargs: None)
    store_client.reset_owner_client()

    pool = env.root / "pool"
    evidence = env.root / "evidence"
    slot_root = pool / "slot-a"
    spec = WorkerSpec(
        slot_id="slot-a", runtime=RUNTIME_IDENTITY, display=":187", bus_address="supervisor-held",
        xdg_roots={key: str(slot_root / key) for key in REQUIRED_XDG_ROOTS},
        app_identity="broker-integration", fixture_set="", clipboard="x11-display",
        artifact_root=str(slot_root / "artifacts"), policy_context="canonical",
    )
    sup = supervisor.Supervisor([spec], pool=pool, evidence_root=evidence)
    custody = CustodyRoot("integration test")
    ownership = slot_identity.SlotOwnership.acquire(
        spec, pool=pool, create=True, holder="integration", custody=custody,
    )
    try:
        assert ownership._store is not None and ownership._store_token
        identity = ownership.identity()
        assert identity.pinned(slot_identity.SLOT_PIN).st_ino == slot_root.stat().st_ino
        # a second authority over the same slot is refused non-blocking
        with pytest.raises(slot_identity.SlotIdentityRefused):
            slot_identity.SlotOwnership.acquire(
                spec, pool=pool, create=True, holder="contender", custody=CustodyRoot("contender"),
            )
        slot = sup._slots["slot-a"]
        slot.ownership = ownership
        dispatch_custody = CustodyRoot("dispatch")
        sink = sup._log_sink(slot, dispatch_custody)
        recorder = sup._recorder("integration", "slot-a")
        log_path = evidence / "integration.log"
        log = sup._open_log(sink, log_path, recorder)
        with log as stream:
            stream.write(b"product bytes through the broker")
            log.launched()
        assert log.published is not None
        published_identity, _verified_at = log.published
        assert log_path.read_bytes() == b"product bytes through the broker"
        assert published_identity == (log_path.stat().st_dev, log_path.stat().st_ino)
        # replacement through the same product path (a fresh dispatch sink:
        # the first route's close released its duplicates through its custody)
        sink2 = sup._log_sink(slot, CustodyRoot("dispatch-2"))
        log2 = sup._open_log(sink2, log_path, recorder)
        with log2 as stream:
            stream.write(b"replaced product bytes")
            log2.launched()
        assert log_path.read_bytes() == b"replaced product bytes"
        assert log2.published[0] != log.published[0]
        # reset through the product path wipes contents, preserves the slot
        (slot_root / "home_dir" / "marker").write_text("state")
        errors = ownership.wipe_roots(names=("home_dir",))
        assert errors == []
        assert not (slot_root / "home_dir" / "marker").exists()
        assert ownership.verify().pinned(slot_identity.SLOT_PIN).st_ino == slot_root.stat().st_ino
    finally:
        ownership.close()
        sup.shutdown()
        store_client.reset_owner_client()


def test_cell_without_broker_refuses_before_effects(env, monkeypatch, tmp_path):
    from src.workers import slot_identity
    from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
    from src.workers.descriptor_custody import CustodyRoot
    from src.workers.runtime import RUNTIME_IDENTITY

    monkeypatch.setattr(slot_identity, "_cell_required", lambda: True)
    monkeypatch.setattr(store_client, "cell_required", lambda: True)
    monkeypatch.setattr(store_client, "SOCKET_PATH", str(tmp_path / "absent.sock"))
    store_client.reset_owner_client()
    pool = env.root / "pool"
    slot_root = pool / "slot-b"
    spec = WorkerSpec(
        slot_id="slot-b", runtime=RUNTIME_IDENTITY, display=":188", bus_address="supervisor-held",
        xdg_roots={key: str(slot_root / key) for key in REQUIRED_XDG_ROOTS},
        app_identity="broker-absent", fixture_set="", clipboard="x11-display",
        artifact_root=str(slot_root / "artifacts"), policy_context="canonical",
    )
    try:
        with pytest.raises(slot_identity.SlotIdentityRefused) as caught:
            slot_identity.SlotOwnership.acquire(
                spec, pool=pool, create=True, holder="absent", custody=CustodyRoot("absent"),
            )
        assert "storage_broker_unavailable" in str(caught.value)
        assert not slot_root.exists()
    finally:
        store_client.reset_owner_client()


def test_ancestry_component_binds_attested_identity(tmp_path):
    from src.workers.store_client import _store_component_problem
    d = tmp_path / "evidence"
    d.mkdir(mode=0o750)
    st = os.stat(d)
    attested = {"evidence": {"spelling": "/store/evidence", "identity": [st.st_dev, st.st_ino]}}
    assert _store_component_problem("evidence", st, "/store/evidence", attested) is None
    # an ancestor is judged by mode only, never against the leaf's attestation
    assert _store_component_problem("var", st, "/var", attested) is None
    other = tmp_path / "other"
    other.mkdir(mode=0o750)
    st2 = os.stat(other)
    assert "not the broker-attested object" in _store_component_problem("evidence", st2, "/store/evidence", attested)
    os.chmod(d, 0o770)
    st3 = os.stat(d)
    assert "writable by group or other" in _store_component_problem("evidence", st3, "/store/evidence", attested)


def test_ancestry_walk_checks_each_component_at_its_own_path(tmp_path, monkeypatch):
    seen = []
    real = store_client._store_component_problem

    def spy(name, st, current, attested):
        seen.append((name, current))
        if name == "tmp":  # the unit lane's world-writable ancestor
            return None
        return real(name, st, current, attested)

    monkeypatch.setattr(store_client, "_store_component_problem", spy)
    root = tmp_path / "store"
    root.mkdir(mode=0o700)
    ev = root / "evidence"
    ev.mkdir(mode=0o750)
    st = os.stat(ev)
    attested = {"evidence": {"spelling": str(ev), "identity": [st.st_dev, st.st_ino]}}
    assert store_client.verify_store_ancestry(str(ev), os.geteuid(), attested=attested) is None
    assert seen[-1] == ("evidence", str(ev))
    bad = {"evidence": {"spelling": str(ev), "identity": [0, 0]}}
    problem = store_client.verify_store_ancestry(str(ev), os.geteuid(), attested=bad)
    assert problem is not None and "not the broker-attested object" in problem
