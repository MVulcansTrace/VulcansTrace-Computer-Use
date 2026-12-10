"""Transactional slot generations: fresh-generation isolation, revocation truth, fail-closed builds.

Every new ownership incarnation gets a FRESH live content
generation; the former incarnation's content is preserved in a broker-controlled, explicitly
untrusted quarantine and is never promoted into a successor's live generation. The reason:
an earlier broker COPIED former content into the next
generation, and a descriptor, writable mapping or directory handle the former owner kept could
change a file after the revocation and before its copy, so the change entered the successor's
admitted generation. Linux revokes no descriptor, so nothing that reads former-owner
inodes can close that window; nothing here reads them.

Pinned here:

* the successor's live generation holds nothing of its predecessor, whatever handle the
  former owner kept and whenever it uses it (the padded-slot window witness included); the
  history is quarantined intact, on the same inodes, sealed and budgeted, never deleted.
* a release reply says ``revoked`` only when the revocation was enforced before the reply;
  the client never reports a release complete on an unacknowledged revocation.
* a failed or interrupted transition admits nobody and resumes without losing a name;
  hostile content steers nothing and wedges nothing; the broker keeps serving meanwhile.

These tests drive the real broker over its socket and judge wire replies and filesystem
observables (``.broker/incarnations.json``, inode identity, modes, quarantine manifests). The
isolation witnesses use nothing else, so the same file runs against a predecessor tree
(``--import-mode=importlib`` with the predecessor tree first on ``PYTHONPATH``), where they fail
on the contamination itself. The unprivileged lane cannot chown to an incarnation gid: the
fixture maps those gids onto the test user's own gid for the real syscall, and the broker and
the owner are one uid here, so DAC denials are proven by the cell campaign, not by this file.
"""
from __future__ import annotations

import errno
import fcntl
import json
import mmap
import os
import socket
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
from tests.workers.test_storage_broker import (
    _bounded_store, _control_fd, _decl, _establish_without_register,
)

BUILD_TIMEOUT = 20.0
CONTENT_ROOTS = ("home_dir", "config_dir", "data_dir", "cache_dir", "artifacts",
                 "runtime_dir/x11", "runtime_dir/run")


def _geometry(root: Path, pool_mode: int) -> None:
    root.mkdir(mode=0o700)
    (root / "pool").mkdir(mode=pool_mode)
    os.chmod(root / "pool", pool_mode)
    (root / "pool" / ".vtcu-slot-identity").mkdir(mode=0o750)
    (root / "evidence").mkdir(mode=0o750)
    (root / ".broker").mkdir(mode=0o700)


@pytest.fixture
def fenv(tmp_path, monkeypatch):
    uid, gid = os.geteuid(), os.getegid()
    quotas = _bounded_store(monkeypatch)
    monkeypatch.setattr(storage_broker, "_private_root_directory", lambda st: stat.S_ISDIR(st.st_mode))
    real_getgrnam = storage_broker.grp.getgrnam
    qgroups: dict = {}

    def getgrnam(name):
        if name.startswith("vtcu-q-"):
            # Each slot's quarantine group gets a distinct gid above the incarnation base (so the
            # chown wrappers below carry the test user's own gid for the real syscall, and the
            # quota stand-in can answer per slot); the cell provisions real system groups.
            return SimpleNamespace(gr_name=name, gr_gid=qgroups.setdefault(
                name, storage_broker.INCARNATION_BASE + 70000 + len(qgroups)))
        if name.startswith("vtcu-"):
            return SimpleNamespace(gr_name=name, gr_gid=gid)
        return real_getgrnam(name)

    monkeypatch.setattr(storage_broker.grp, "getgrnam", getgrnam)
    real_chown, real_fchown = os.chown, os.fchown
    targets = []
    requests = []

    def _own(g):
        return gid if isinstance(g, int) and g >= storage_broker.INCARNATION_BASE else g

    def chown(path, u, g, **kw):
        try:
            st = os.stat(path, dir_fd=kw.get("dir_fd"), follow_symlinks=kw.get("follow_symlinks", True))
            targets.append((st.st_dev, st.st_ino))
            requests.append((st.st_dev, st.st_ino, u, g))
        except OSError:
            pass
        return real_chown(path, u, _own(g), **kw)

    def fchown(fd, u, g):
        st = os.fstat(fd)
        targets.append((st.st_dev, st.st_ino))
        requests.append((st.st_dev, st.st_ino, u, g))
        return real_fchown(fd, u, _own(g))

    monkeypatch.setattr(storage_broker.os, "chown", chown)
    monkeypatch.setattr(storage_broker.os, "fchown", fchown)
    root = tmp_path / "store"
    _geometry(root, 0o751)
    run = tmp_path / "run"
    run.mkdir(mode=0o755)
    env = SimpleNamespace(root=root, uid=uid, gid=gid, socket_path=str(run / "store.sock"),
                          chown_targets=targets, chown_requests=requests, tmp=tmp_path, running=False,
                          quotas=quotas, quarantine_groups=qgroups)
    _start(env)
    yield env
    if env.running:
        _stop(env)


def _start(env, **store_kw) -> None:
    env.store = storage_broker.Store(str(env.root), store_uid=env.uid, owner_uid=env.uid, owner_gid=env.gid,
                                     **store_kw)
    env.store.recover()
    env.broker = storage_broker.Broker(env.store, env.socket_path)
    env.broker.listen()
    env.store.start_pending()
    env.thread = threading.Thread(target=env.broker.serve_forever, daemon=True)
    env.thread.start()
    env.client = StoreClient(env.socket_path)
    env.running = True


def _stop(env) -> None:
    env.client.close()
    env.broker._running = False
    env.thread.join(timeout=5)
    env.broker.close()
    env.running = False


def _state(env) -> dict:
    return json.loads((env.root / ".broker" / "incarnations.json").read_text())


def _slot(env, slot_id: str) -> dict:
    return _state(env)["slots"].get(slot_id, {})


def _wait(env, slot_id: str, predicate, timeout: float = BUILD_TIMEOUT) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        try:
            rec = _slot(env, slot_id)
        except (OSError, ValueError):
            rec = {}
        if predicate(rec):
            return rec
        if time.monotonic() >= deadline:
            raise AssertionError(f"slot {slot_id} never reached the expected state; last {rec}")
        time.sleep(0.02)


def _holder(env, slot_id: str):
    """Take the slot's control flock and register it: establish on first use, else re-acquire."""
    if (env.root / "pool" / slot_id).exists():
        env.client.ensure_control(slot_id)
        control = _control_fd(env.root, slot_id)
    else:
        control, _established = _establish_without_register(env, slot_id)
    registered = env.client.register_slot(slot_id, _decl(env.root, slot_id), control)
    return control, registered


def _attest(env, token: str, *, through_quarantine: bool = False):
    """Attest a credential token, waiting out a generation build (the helper's retry contract);
    ``through_quarantine`` also waits out the rebuild an attestation of a quarantined slot starts."""
    retry = {"slot_transition_pending"} | ({"slot_quarantined"} if through_quarantine else set())
    deadline = time.monotonic() + BUILD_TIMEOUT
    while True:
        try:
            return env.client.request("ATTEST_CREDENTIAL_TOKEN", token=token)
        except StoreClientError as exc:
            if exc.code not in retry or time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _bound(env, slot_id: str):
    """Hold, register and attest ``slot_id`` as the test process; returns (control, registered, gid)."""
    control, registered = _holder(env, slot_id)
    gid = _attest(env, registered["credential_token"])["gid"]
    return control, registered, gid


def _release(env, slot_id: str, control: int, registered: dict) -> dict:
    reply = env.client.deregister_slot(slot_id, registered["slot_token"])
    os.close(control)
    return reply


def _rebuilt(env, slot_id: str, old_gid: int) -> dict:
    return _wait(env, slot_id, lambda r: r.get("gid") not in (None, old_gid) and r.get("gen_complete") == r.get("gid"))


def _root(env, slot_id: str, root: str = "home_dir") -> Path:
    return env.root / "pool" / slot_id / root


def _home(env, slot_id: str) -> Path:
    return _root(env, slot_id)


def _live_names(env, slot_id: str) -> dict:
    """Every name below the slot's structural directories (the successor's whole live content)."""
    live = {}
    for root in CONTENT_ROOTS:
        names = sorted(os.listdir(_root(env, slot_id, root)))
        if names:
            live[root] = names
    live_runtime = sorted(set(os.listdir(_root(env, slot_id, "runtime_dir"))) - {"x11", "run"})
    if live_runtime:
        live["runtime_dir"] = live_runtime
    return live


def _quarantine_root(env) -> Path:
    return env.root / ".broker" / "quarantine"


def _origins(where: Path) -> dict:
    """A retired generation's origins record: quarantine-relative path -> every line recorded for it."""
    found: dict = {}
    for line in (where / "ORIGINS.jsonl").read_text().splitlines():
        record = json.loads(line)
        found.setdefault(record["path"], []).append(record)
    return found


def _retired(env, slot_id: str) -> list:
    """The slot's sealed retired generations as (directory, manifest), oldest first."""
    found = []
    qroot = _quarantine_root(env)
    if qroot.exists():
        for entry in qroot.iterdir():
            manifest = entry / "MANIFEST.json"
            if manifest.exists():
                record = json.loads(manifest.read_text())
                if record.get("slot_id") == slot_id:
                    found.append((entry, record))
    return sorted(found, key=lambda item: item[1]["gid"])


def _retired_dirs(env, slot_id: str) -> list:
    """Every quarantine directory of the slot, sealed or not."""
    qroot = _quarantine_root(env)
    return sorted(p for p in qroot.iterdir() if p.name.startswith(f"{slot_id}-g")) if qroot.exists() else []


# ── the successor's live generation is fresh; history is quarantined, never promoted ──


def test_successor_generation_is_fresh_and_history_is_quarantined(fenv):
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    (home / "doc").write_bytes(b"A-CONTENT")
    (home / "sub").mkdir()
    (home / "sub" / "deep").write_bytes(b"deep")
    os.link(home / "doc", home / "doc-link")
    (home / "sym").symlink_to("sub/deep")
    os.mkfifo(home / "fifo", 0o600)
    (_root(fenv, "slot-a", "runtime_dir/run") / "Xauthority").write_bytes(b"cookie")
    inode = (home / "doc").stat().st_ino
    structural = {root: _root(fenv, "slot-a", root).stat().st_ino for root in CONTENT_ROOTS + ("runtime_dir",)}
    _release(fenv, "slot-a", control, registered)
    rec = _rebuilt(fenv, "slot-a", gid)
    assert _live_names(fenv, "slot-a") == {}, "former-owner content was promoted into the successor's live generation"
    assert {root: _root(fenv, "slot-a", root).stat().st_ino for root in structural} == structural, \
        "a structural directory lost its inode"
    [(where, manifest)] = _retired(fenv, "slot-a")
    assert manifest["schema"] == "vtcu.quarantine/1" and manifest["trust"].startswith("untrusted")
    assert (manifest["from_gid"], manifest["gid"]) == (gid, rec["gid"])
    kept = where / "content" / "home_dir"
    assert (kept / "doc").stat().st_ino == inode, "history was copied, not preserved on its own inode"
    assert (kept / "doc").read_bytes() == b"A-CONTENT"
    assert (kept / "doc-link").stat().st_ino == inode
    assert os.readlink(kept / "sym") == "sub/deep" and (kept / "sub" / "deep").read_bytes() == b"deep"
    assert stat.S_ISFIFO((kept / "fifo").stat().st_mode)
    assert (where / "content" / "runtime_dir@run" / "Xauthority").read_bytes() == b"cookie"
    assert manifest["totals"]["entries"] == 7 and manifest["totals"]["unfrozen"] == 0


def test_writes_in_the_transition_window_never_reach_the_successor(fenv):
    """The padded-slot window witness. The former owner writes through a kept descriptor and a
    kept writable mapping, without pause, from before its release until the next generation is
    complete. The padding (sorted ahead of the victims) keeps any broker that reads former
    content busy long enough for marks written AFTER the release reply to be read. None may be
    visible to the next holder. (A kept directory handle is exercised in the next test and, with
    real credentials, in the cell: this lane's broker and owner are one uid.)"""
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    for number in range(3000):
        (home / f"aa-pad-{number:05d}").write_bytes(b"P" * 4096)
    (home / "zz-victim").write_bytes(b"BASE".ljust(64, b"."))
    (home / "zz-mapped").write_bytes(b"BASE".ljust(4096, b"."))
    held = os.open(home / "zz-victim", os.O_RDWR)
    mfd = os.open(home / "zz-mapped", os.O_RDWR)
    mapping = mmap.mmap(mfd, 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
    os.close(mfd)
    stop = threading.Event()
    written = {"n": 0}

    def former_owner() -> None:
        number = 0
        while not stop.is_set():
            number += 1
            mark = f"MARK-{number:08d}".encode()
            os.pwrite(held, mark, 0)
            mapping[0:13] = mark
            written["n"] = number

    thread = threading.Thread(target=former_owner, daemon=True)
    thread.start()
    try:
        while written["n"] < 10:
            time.sleep(0.001)
        _release(fenv, "slot-a", control, registered)
        at_reply = written["n"] + 1  # the mark in flight when the reply arrived may predate it
        _rebuilt(fenv, "slot-a", gid)
        control, registered, _gid = _bound(fenv, "slot-a")  # the next holder, bound to the new generation
        time.sleep(0.05)
    finally:
        stop.set()
        thread.join(timeout=10)
    try:
        assert written["n"] > at_reply, "the former owner wrote nothing after the release reply"
        late = []
        for name in ("zz-victim", "zz-mapped"):
            if (home / name).exists():
                seen = (home / name).read_bytes()[:13]
                if seen.startswith(b"MARK-") and int(seen[5:13]) > at_reply:
                    late.append((name, seen.decode()))
        assert not late, ("writes made after the revocation reply reached the successor's live generation: "
                          f"{late[:5]} ({len(late)} in all)")
        assert _live_names(fenv, "slot-a") == {}, "former-owner content was promoted into the successor's live generation"
    finally:
        os.close(held)
        mapping.close()
        os.close(control)


_SCM_HOLDER = (
    "import os, socket, sys\n"
    "sock = socket.socket(fileno=int(sys.argv[1]))\n"
    "_msg, fds, _flags, _addr = socket.recv_fds(sock, 1, 1)\n"
    "print('received', flush=True)\n"
    "for line in sys.stdin:\n"
    "    os.pwrite(fds[0], line.strip().encode(), 0)\n"
    "    print('written', flush=True)\n"
)


def test_retained_handles_reach_only_the_quarantine(fenv):
    """A descriptor, a writable mapping, a directory handle, an external hard link and a
    descriptor passed to another process (SCM_RIGHTS), all used once the successor is live."""
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    names = ("held", "mapped", "aliased", "passed")
    for name in names:
        (home / name).write_bytes(b"FORMER".ljust(4096, b"."))
    (home / "kept-dir").mkdir()
    held = os.open(home / "held", os.O_RDWR)
    mfd = os.open(home / "mapped", os.O_RDWR)
    mapping = mmap.mmap(mfd, 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
    os.close(mfd)
    dirfd = os.open(home / "kept-dir", os.O_RDONLY | os.O_DIRECTORY)
    alias = fenv.tmp / "alias-outside-the-slot"
    os.link(home / "aliased", alias)
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    colluder = subprocess.Popen([sys.executable, "-c", _SCM_HOLDER, str(theirs.fileno())],
                                pass_fds=(theirs.fileno(),), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    theirs.close()
    passed = os.open(home / "passed", os.O_RDWR)
    socket.send_fds(ours, [b"F"], [passed])
    os.close(passed)
    control2 = None
    try:
        assert colluder.stdout.readline().strip() == "received"
        _release(fenv, "slot-a", control, registered)
        _rebuilt(fenv, "slot-a", gid)
        control2, _registered2, _gid2 = _bound(fenv, "slot-a")
        for name in names:
            (home / name).write_bytes(b"SUCCESSOR-" + name.encode())
        (home / "kept-dir").mkdir()
        os.pwrite(held, b"STALE-FD", 0)
        mapping[0:10] = b"STALE-MMAP"
        mapping.flush()
        with open(alias, "r+b") as handle:
            handle.write(b"STALE-ALIAS")
        try:
            os.close(os.open("injected", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dirfd))
        except PermissionError:
            pass  # the cell denies it (the frozen directory is the broker's); one uid here
        colluder.stdin.write("STALE-SCM\n")
        colluder.stdin.flush()
        assert colluder.stdout.readline().strip() == "written"
        for name in names:
            assert (home / name).read_bytes() == b"SUCCESSOR-" + name.encode(), \
                f"a retained handle changed the successor's {name}"
        assert sorted(os.listdir(home)) == sorted(names + ("kept-dir",))
        assert os.listdir(home / "kept-dir") == [], "a retained directory handle added a name to live content"
        [(where, _manifest)] = _retired(fenv, "slot-a")
        kept = where / "content" / "home_dir"
        assert (kept / "held").stat().st_ino == os.fstat(held).st_ino
        assert (kept / "held").read_bytes().startswith(b"STALE-FD")
        assert (kept / "mapped").read_bytes().startswith(b"STALE-MMAP")
        assert (kept / "aliased").read_bytes().startswith(b"STALE-ALIAS")
        assert (kept / "passed").read_bytes().startswith(b"STALE-SCM")
        assert (kept / "kept-dir").stat().st_ino == os.fstat(dirfd).st_ino
    finally:
        colluder.kill()
        colluder.wait(timeout=10)
        ours.close()
        os.close(held)
        mapping.close()
        os.close(dirfd)
        if control2 is not None:
            os.close(control2)


def test_structural_attributes_do_not_cross_generations(fenv):
    """A structural directory keeps its inode across generations; an attribute a holder wrote
    on it must not, and is kept with the history instead of being discarded."""
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    os.setxattr(home, "user.planted", b"former-owner")
    _release(fenv, "slot-a", control, registered)
    _rebuilt(fenv, "slot-a", gid)
    assert "user.planted" not in os.listxattr(home), "a former holder's attribute reached the successor"
    [(where, manifest)] = _retired(fenv, "slot-a")
    assert manifest["structural_attributes"] is True
    kept = json.loads((where / "STRUCTURAL_XATTRS.json").read_text())
    assert bytes.fromhex(kept["home_dir"]["user.planted"]) == b"former-owner"


def test_quarantine_is_sealed_and_records_each_origin_once(fenv):
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    (home / "open").mkdir()
    os.chmod(home / "open", 0o777)
    (home / "open" / "inner").mkdir()
    os.chmod(home / "open" / "inner", 0o2775)
    (home / "open" / "inner" / "leaf").write_bytes(b"leaf")
    os.chmod(home / "open" / "inner" / "leaf", 0o640)
    # Nothing a former owner leaves ON its content can pose as the broker's record.
    os.setxattr(home / "open", "user.vtcu.quarantine.origin", b"0:0:4755")
    (home / "ORIGINS.jsonl").write_text('{"path": "home_dir/open", "ino": 1, "uid": 0, "gid": 0, "mode": "0o4755"}\n')
    planted = (home / "ORIGINS.jsonl").stat()
    _release(fenv, "slot-a", control, registered)
    _rebuilt(fenv, "slot-a", gid)
    [(where, manifest)] = _retired(fenv, "slot-a")
    kept = where / "content" / "home_dir"
    origins = _origins(where)
    assert sorted(origins) == ["home_dir/ORIGINS.jsonl", "home_dir/open", "home_dir/open/inner",
                               "home_dir/open/inner/leaf"], "an origin is recorded once, by the broker"
    for path, mode in (("home_dir/open", 0o777), ("home_dir/open/inner", 0o2775)):
        directory = where / "content" / path
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700, "a quarantined directory was left open"
        assert origins[path] == [{"path": path, "ino": directory.stat().st_ino, "uid": fenv.uid, "gid": fenv.gid,
                                  "mode": oct(mode)}]
    leaf = kept / "open" / "inner" / "leaf"
    for path, st in (("home_dir/open/inner/leaf", leaf.stat()), ("home_dir/ORIGINS.jsonl", planted)):
        assert origins[path] == [{"path": path, "ino": st.st_ino, "uid": fenv.uid, "gid": fenv.gid,
                                  "mode": oct(stat.S_IMODE(st.st_mode)), "type": stat.S_IFREG, "nlink": 1,
                                  "size": st.st_size, "blocks": st.st_blocks}], "a re-owned file's origin was not recorded"
    assert os.getxattr(kept / "open", "user.vtcu.quarantine.origin") == b"0:0:4755"  # kept as content, never read
    assert stat.S_IMODE(leaf.stat().st_mode) == 0o640 and leaf.read_bytes() == b"leaf", "a quarantined file was altered"
    assert stat.S_IMODE(where.stat().st_mode) == 0o700 and stat.S_IMODE(_quarantine_root(fenv).stat().st_mode) == 0o700
    top = {entry["path"]: entry for entry in manifest["top_level"]}
    assert sorted(top) == ["home_dir/ORIGINS.jsonl", "home_dir/open"]
    assert top["home_dir/open"]["origin"] == origins["home_dir/open"][0] and manifest["origins"] == "ORIGINS.jsonl"
    assert top["home_dir/ORIGINS.jsonl"]["origin"] == origins["home_dir/ORIGINS.jsonl"][0]
    assert manifest["totals"] == {"entries": 4, "directories": 2, "unfrozen": 0, "reowned": 2, "foreign": 0,
                                  "regular_bytes": (leaf.stat().st_blocks
                                                    + (kept / "ORIGINS.jsonl").stat().st_blocks) * 512}


def test_an_empty_generation_keeps_no_quarantine_directory(fenv):
    control, registered, gid = _bound(fenv, "slot-a")
    _release(fenv, "slot-a", control, registered)
    rec = _rebuilt(fenv, "slot-a", gid)
    assert _retired_dirs(fenv, "slot-a") == []
    control, registered, gid = _bound(fenv, "slot-a")
    assert gid == rec["gid"]
    os.close(control)


def test_a_bound_generation_survives_a_restart(fenv):
    """A restart is not a reassignment: the holder that still holds its flock keeps its content."""
    control, _registered, gid = _bound(fenv, "slot-a")
    data = _home(fenv, "slot-a") / "data"
    data.write_bytes(b"payload")
    inode = data.stat().st_ino
    _stop(fenv)
    _start(fenv)
    time.sleep(0.6)  # more than one release scan
    assert _slot(fenv, "slot-a")["gid"] == gid and _slot(fenv, "slot-a")["state"] == "assigned"
    assert data.stat().st_ino == inode and data.read_bytes() == b"payload"
    assert _retired_dirs(fenv, "slot-a") == []
    os.close(control)


def test_legacy_generation_staging_is_quarantined_not_reaped(fenv):
    """An older broker copied content into ``rot-`` staging; what it left is former-owner content."""
    _stop(fenv)
    for parent in (fenv.root / ".broker" / "generations", fenv.root / "pool" / ".vtcu-slot-identity"):
        parent.mkdir(mode=0o700, exist_ok=True)
        stage = parent / f"rot-slot-{parent.name[:4].strip('.')}-0123456789abcdef"
        (stage / "0" / "sub").mkdir(parents=True)
        (stage / "0" / "sub" / "old").write_bytes(b"left by an interrupted build")
    _start(fenv)
    assert not [n for n in os.listdir(fenv.root / ".broker" / "generations") if n.startswith("rot-")]
    assert not [n for n in os.listdir(fenv.root / "pool" / ".vtcu-slot-identity") if n.startswith("rot-")]
    moved = sorted(p for p in _quarantine_root(fenv).iterdir() if p.name.startswith("legacy-staging-rot-"))
    assert len(moved) == 2
    for tree in moved:
        assert (tree / "0" / "sub" / "old").read_bytes() == b"left by an interrupted build"


# ── revocation at release and at holder death; the reply never overstates ──


def test_release_revokes_before_its_reply_without_a_next_holder(fenv):
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    (home / "secret").write_bytes(b"A-CONTENT")
    fenv.chown_targets.clear()
    reply = fenv.client.deregister_slot("slot-a", registered["slot_token"])
    at_reply = _slot(fenv, "slot-a")
    regowned = list(fenv.chown_targets)
    os.close(control)
    assert reply["revoked"] is True and reply["pending"] is None and reply["state"] == "revoking"
    assert at_reply["gid"] != gid and at_reply["holder_pid"] is None, "the reply preceded the durable revocation"
    for root in CONTENT_ROOTS + ("runtime_dir",):
        st = _root(fenv, "slot-a", root).stat()
        assert (st.st_dev, st.st_ino) in regowned, f"{root} was not re-gowned before the release reply"
    rec = _rebuilt(fenv, "slot-a", gid)  # nobody acquires the slot again
    assert rec.get("holder_pid") is None
    assert not (home / "secret").exists(), "the former owner's content is still live"
    [(where, _manifest)] = _retired(fenv, "slot-a")
    assert (where / "content" / "home_dir" / "secret").read_bytes() == b"A-CONTENT", "release lost content"


def test_release_of_an_unbound_slot_reports_nothing_pending(fenv):
    control, registered = _holder(fenv, "slot-a")  # registered, never attested: no credential bound
    reply = _release(fenv, "slot-a", control, registered)
    assert reply["revoked"] is False and reply["pending"] is None and reply["state"] == "free"


def test_release_after_a_broker_restart_is_revoked_before_its_reply(fenv):
    """No registration survives a restart; the holder that still holds its control flock gives
    its slot back all the same, and the revocation is enforced before the reply."""
    control, registered, gid = _bound(fenv, "slot-a")
    (_home(fenv, "slot-a") / "data").write_bytes(b"x")
    _stop(fenv)
    _start(fenv)
    assert _slot(fenv, "slot-a")["state"] == "assigned"
    reply = fenv.client.deregister_slot("slot-a", registered["slot_token"])
    assert reply["revoked"] is True and reply["pending"] is None
    assert _slot(fenv, "slot-a")["gid"] != gid
    os.close(control)
    _rebuilt(fenv, "slot-a", gid)
    assert _live_names(fenv, "slot-a") == {}


def test_only_the_flock_holder_can_give_an_unregistered_slot_back(fenv):
    control, _registered, gid = _bound(fenv, "slot-a")
    _stop(fenv)
    _start(fenv)  # the registration is gone; the test process still holds the flock
    code = (
        "import sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from src.workers.store_client import StoreClient, StoreClientError\n"
        "try:\n"
        "    StoreClient(sys.argv[2]).request('DEREGISTER_SLOT', slot_id='slot-a', slot_token='stale')\n"
        "    print('accepted')\n"
        "except StoreClientError as exc:\n"
        "    print(exc.code)\n"
    )
    out = subprocess.run([sys.executable, "-c", code, str(Path.cwd()), fenv.socket_path],
                         capture_output=True, text=True, timeout=30)
    assert out.stdout.strip() == "slot_authority_unproven", out.stdout + out.stderr
    assert _slot(fenv, "slot-a")["gid"] == gid and _slot(fenv, "slot-a")["state"] == "assigned"
    os.close(control)


def test_release_reply_admits_a_regown_it_could_not_do(fenv, monkeypatch):
    control, registered, gid = _bound(fenv, "slot-a")
    real = storage_broker.Store._regown_structure
    calls = {"n": 0}

    def flaky(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError(errno.EIO, "injected re-gown failure")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(storage_broker.Store, "_regown_structure", flaky)
    reply = _release(fenv, "slot-a", control, registered)
    assert reply["revoked"] is False and reply["pending"] == "structural_regown_deferred_to_build"
    assert reply["state"] == "revoking"
    _rebuilt(fenv, "slot-a", gid)  # the build repeats the re-gown; nobody was admitted before it
    assert calls["n"] >= 2


def test_holder_death_revokes_at_once(fenv):
    code = (
        "import os, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from pathlib import Path\n"
        "from types import SimpleNamespace\n"
        "from src.workers.store_client import StoreClient\n"
        "from tests.workers.test_storage_broker import _decl, _establish_without_register\n"
        "root = Path(sys.argv[2]); client = StoreClient(sys.argv[3])\n"
        "env = SimpleNamespace(root=root, client=client)\n"
        "control, _e = _establish_without_register(env, 'slot-a')\n"
        "reg = client.register_slot('slot-a', _decl(root, 'slot-a'), control)\n"
        "print(client.request('ATTEST_CREDENTIAL_TOKEN', token=reg['credential_token'])['gid'], flush=True)\n"
        "sys.stdin.readline()\n"
    )
    child = subprocess.Popen([sys.executable, "-c", code, str(Path.cwd()), str(fenv.root), fenv.socket_path],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        gid = int(child.stdout.readline())
        (_home(fenv, "slot-a") / "d").write_bytes(b"x")
        child.kill()  # owner death: no deregistration, no next holder
        child.wait(timeout=10)
        _rebuilt(fenv, "slot-a", gid)
        assert _live_names(fenv, "slot-a") == {}
        [(where, manifest)] = _retired(fenv, "slot-a")
        assert manifest["cause"] in ("holder_death", "flock_released")
        assert (where / "content" / "home_dir" / "d").read_bytes() == b"x"
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)


# ── Client side: a release is never reported complete on an unacknowledged revocation ──


@pytest.fixture
def product(fenv, monkeypatch):
    """The product's cell-mode paths over the test broker (as ``test_storage_broker`` wires them)."""
    from src.workers import slot_identity, supervisor
    from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
    from src.workers.runtime import RUNTIME_IDENTITY

    monkeypatch.setattr(slot_identity, "_cell_required", lambda: True)
    monkeypatch.setattr(supervisor, "_cell_required", lambda: True)
    monkeypatch.setattr(supervisor, "_cell_owner_refusal", lambda **kwargs: None)
    monkeypatch.setattr(store_client, "cell_required", lambda: True)
    monkeypatch.setattr(store_client, "STORE_ROOT", str(fenv.root))
    monkeypatch.setattr(store_client, "POOL_SPELLING", f"{fenv.root}/pool")
    monkeypatch.setattr(store_client, "EVIDENCE_SPELLING", f"{fenv.root}/evidence")
    monkeypatch.setattr(store_client, "SOCKET_PATH", fenv.socket_path)
    monkeypatch.setattr(store_client, "verify_store_ancestry", lambda spelling, broker_uid, **kwargs: None)
    store_client.reset_owner_client()
    pool = fenv.root / "pool"
    slot_root = pool / "slot-a"
    spec = WorkerSpec(
        slot_id="slot-a", runtime=RUNTIME_IDENTITY, display=":187", bus_address="supervisor-held",
        xdg_roots={key: str(slot_root / key) for key in REQUIRED_XDG_ROOTS},
        app_identity="release-truth", fixture_set="", clipboard="x11-display",
        artifact_root=str(slot_root / "artifacts"), policy_context="canonical",
    )
    yield SimpleNamespace(slot_identity=slot_identity, supervisor=supervisor, spec=spec, pool=pool,
                          evidence=fenv.root / "evidence")
    store_client.reset_owner_client()


def _owned(fenv, product, holder: str):
    """A real ``SlotOwnership`` of slot-a with its credential bound, as a first-birth owner has it."""
    from src.workers.descriptor_custody import CustodyRoot
    ownership = product.slot_identity.SlotOwnership.acquire(
        product.spec, pool=product.pool, create=True, holder=holder, custody=CustodyRoot(holder))
    gid = _attest(fenv, ownership._credential_token)["gid"]
    return ownership, gid


def _flock_is_free(fenv, slot_id: str) -> bool:
    fd = _control_fd(fenv.root, slot_id, lock=False)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


def test_close_keeps_the_brokers_acknowledgement(fenv, product):
    ownership, gid = _owned(fenv, product, "acknowledged")
    assert ownership.revocation() is None
    ownership.close()
    assert ownership.revocation()["state"] == "acknowledged"
    assert _slot(fenv, "slot-a")["gid"] != gid, "close() returned before the revocation was durable"
    _rebuilt(fenv, "slot-a", gid)


def test_close_of_an_unbound_authority_has_nothing_to_revoke(fenv, product):
    from src.workers.descriptor_custody import CustodyRoot
    ownership = product.slot_identity.SlotOwnership.acquire(
        product.spec, pool=product.pool, create=True, holder="unbound", custody=CustodyRoot("unbound"))
    ownership.close()
    assert ownership.revocation()["state"] == "nothing_bound"


def test_close_refuses_to_report_an_unacknowledged_revocation(fenv, product):
    ownership, gid = _owned(fenv, product, "lost")
    _stop(fenv)  # the broker is gone when the owner gives its slot back
    try:
        with pytest.raises(product.slot_identity.SlotIdentityRefused) as caught:
            ownership.close()
        assert "did not acknowledge" in str(caught.value)
        assert ownership.revocation()["state"] == "unacknowledged"
        assert _flock_is_free(fenv, "slot-a"), "the unacknowledged release kept the control flock"
        with pytest.raises(product.slot_identity.SlotIdentityRefused):
            ownership.close()  # and it stays refused: never reported complete later either
    finally:
        _start(fenv)
    _rebuilt(fenv, "slot-a", gid)  # the restarted broker revokes the holder that is gone


def test_close_reads_an_older_brokers_reply_as_unacknowledged(fenv, product, monkeypatch):
    """``{"revoked": false}`` with no ``pending`` is what a predecessor broker answers; it is
    never read as "nothing was bound"."""
    ownership, gid = _owned(fenv, product, "older")
    monkeypatch.setattr(storage_broker.Store, "revoke_holder",
                        lambda self, slot_id, holder_pid, *, cause: {"revoked": False})
    with pytest.raises(product.slot_identity.SlotIdentityRefused):
        ownership.close()
    assert ownership.revocation()["state"] == "unacknowledged"
    _rebuilt(fenv, "slot-a", gid)  # the released flock is observed by the broker's scan


def test_shutdown_states_where_each_slot_authority_stands(fenv, product):
    sup = product.supervisor.Supervisor([product.spec], pool=product.pool, evidence_root=product.evidence)
    assert sup.release_status() == {"slot-a": {"authority": "never_held", "revocation": None}}
    ownership, gid = _owned(fenv, product, "supervised")
    sup._slots["slot-a"].ownership = ownership
    assert sup.release_status()["slot-a"]["authority"] == "held"
    sup.shutdown()
    status = sup.release_status()["slot-a"]
    assert status["authority"] == "released" and status["revocation"]["state"] == "acknowledged"
    _rebuilt(fenv, "slot-a", gid)


def test_shutdown_raises_for_an_unacknowledged_revocation(fenv, product):
    sup = product.supervisor.Supervisor([product.spec], pool=product.pool, evidence_root=product.evidence)
    ownership, gid = _owned(fenv, product, "supervised-lost")
    sup._slots["slot-a"].ownership = ownership
    _stop(fenv)
    try:
        with pytest.raises(product.slot_identity.SlotIdentityRefused):
            sup.shutdown()
        status = sup.release_status()["slot-a"]
        assert status["authority"] == "release_incomplete" and status["revocation"]["state"] == "unacknowledged"
    finally:
        _start(fenv)
    _rebuilt(fenv, "slot-a", gid)


# ── R1: a failed or interrupted transition admits nobody and loses no name ──


def _fail_retirement_of(monkeypatch, name: str):
    """Make the retirement of every live name ``name`` fail; returns a switch that turns it off."""
    real = storage_broker._renameat2
    state = {"on": True}

    def renameat2(old_fd, old, new_fd, new, flags):
        if state["on"] and old == name:
            raise OSError(errno.EIO, "injected retirement failure", old)
        return real(old_fd, old, new_fd, new, flags)

    monkeypatch.setattr(storage_broker, "_renameat2", renameat2)
    return state


def test_failed_transition_admits_nobody_and_spares_other_slots(fenv, monkeypatch):
    control_a, registered_a, gid_a = _bound(fenv, "slot-a")
    control_b, _registered_b, gid_b = _bound(fenv, "slot-b")
    (_home(fenv, "slot-a") / "poison").write_bytes(b"x")
    switch = _fail_retirement_of(monkeypatch, "poison")
    _release(fenv, "slot-a", control_a, registered_a)
    _wait(fenv, "slot-a", lambda r: r.get("state") == "quarantined")
    # Every holder - a fresh registration by the same process included - is refused, twice.
    control_a, registered_a = _holder(fenv, "slot-a")
    for _attempt in range(2):
        with pytest.raises(StoreClientError) as caught:
            fenv.client.request("ATTEST_CREDENTIAL_TOKEN", token=registered_a["credential_token"])
        assert caught.value.code in ("slot_transition_pending", "slot_quarantined")
    assert fenv.client.request("STATUS")["protocol"] == storage_broker.PROTOCOL_VERSION
    assert _slot(fenv, "slot-b")["gid"] == gid_b  # the other slot is untouched and bound
    # Once the cause is gone the next attestation finishes the transition and admits.
    switch["on"] = False
    gid = _attest(fenv, registered_a["credential_token"], through_quarantine=True)["gid"]
    assert gid not in (gid_a, gid_b)
    assert _live_names(fenv, "slot-a") == {}
    for fd in (control_a, control_b):
        os.close(fd)


def test_interrupted_retirement_resumes_into_one_quarantine_and_loses_nothing(fenv, monkeypatch):
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    inodes = {}
    for name in ("a", "b", "poison", "z"):
        (home / name).write_bytes(name.encode())
        inodes[name] = (home / name).stat().st_ino
    (_root(fenv, "slot-a", "config_dir") / "conf").write_bytes(b"conf")
    switch = _fail_retirement_of(monkeypatch, "poison")
    _release(fenv, "slot-a", control, registered)
    _wait(fenv, "slot-a", lambda r: r.get("state") == "quarantined")
    # Half retired: nothing is admitted on it, and what moved is where the record says.
    assert sorted(os.listdir(home)) == ["poison", "z"]
    [partial] = _retired_dirs(fenv, "slot-a")
    assert sorted(os.listdir(partial / "content" / "home_dir")) == ["a", "b"]
    assert not (partial / "MANIFEST.json").exists()
    _stop(fenv)  # the broker dies with the transition unfinished
    switch["on"] = False
    _start(fenv)
    rec = _rebuilt(fenv, "slot-a", gid)
    assert _live_names(fenv, "slot-a") == {}
    [(where, manifest)] = _retired(fenv, "slot-a")
    assert where == partial, "the resumed transition did not continue in its own quarantine"
    assert _retired_dirs(fenv, "slot-a") == [partial]
    kept = where / "content" / "home_dir"
    assert {name: (kept / name).stat().st_ino for name in inodes} == inodes
    assert (where / "content" / "config_dir" / "conf").read_bytes() == b"conf"
    assert manifest["gid"] == rec["gid"] and manifest["totals"]["entries"] == 5
    control, registered = _holder(fenv, "slot-a")
    assert _attest(fenv, registered["credential_token"])["gid"] == rec["gid"]
    os.close(control)


def test_restart_over_a_poisoned_slot_keeps_serving(fenv, monkeypatch):
    control_a, _registered_a, _gid_a = _bound(fenv, "slot-a")
    control_b, _registered_b, gid_b = _bound(fenv, "slot-b")
    (_home(fenv, "slot-a") / "poison").write_bytes(b"x")
    _stop(fenv)
    state = _state(fenv)
    state["slots"]["slot-a"]["gen_complete"] = None  # an interrupted generation
    (fenv.root / ".broker" / "incarnations.json").write_text(json.dumps(state))
    _fail_retirement_of(monkeypatch, "poison")
    _start(fenv)
    assert fenv.client.request("STATUS")["protocol"] == storage_broker.PROTOCOL_VERSION
    _wait(fenv, "slot-a", lambda r: r.get("state") == "quarantined")
    assert _slot(fenv, "slot-b")["gid"] == gid_b
    os.close(control_a)
    os.close(control_b)


def _gate_seal(monkeypatch):
    """Hold every generation build at its seal; returns (entered, gate)."""
    gate = threading.Event()
    entered = threading.Event()
    real = storage_broker.Store._seal_quarantine

    def held(self, *args, **kwargs):
        entered.set()
        gate.wait(30)
        return real(self, *args, **kwargs)

    monkeypatch.setattr(storage_broker.Store, "_seal_quarantine", held)
    return entered, gate


def test_attestation_never_returns_an_incomplete_generation(fenv, monkeypatch):
    control, registered, gid = _bound(fenv, "slot-a")
    (_home(fenv, "slot-a") / "data").write_bytes(b"x")
    entered, gate = _gate_seal(monkeypatch)
    try:
        _release(fenv, "slot-a", control, registered)
        assert entered.wait(10)
        control, registered = _holder(fenv, "slot-a")
        with pytest.raises(StoreClientError) as caught:
            fenv.client.request("ATTEST_CREDENTIAL_TOKEN", token=registered["credential_token"])
        assert caught.value.code == "slot_transition_pending"
        with pytest.raises(StoreClientError) as wiped:  # nor may the pending holder change the slot
            fenv.client.wipe_roots("slot-a", registered["slot_token"], ["home_dir"])
        assert wiped.value.code == "slot_transition_pending"
    finally:
        gate.set()
    new_gid = _attest(fenv, registered["credential_token"])["gid"]  # the token was not consumed
    assert new_gid != gid and _slot(fenv, "slot-a")["gen_complete"] == new_gid
    os.close(control)


# ── hostile content steers nothing and wedges nothing ──────────────


def test_an_inode_also_linked_elsewhere_is_moved_never_opened_or_read(fenv):
    """On the bounded store. An inode the former owner also linked somewhere else is
    moved by name and never opened or read: mode, access time and bytes are unchanged.

    Whether its ownership may move is decided by the store's topology, not by this walk: the
    qualified store is a filesystem of its own, so no name outside it can exist (``EXDEV``,
    proven in the cell), and the broker refuses to serve any other store
    (``test_geometry_refuses_a_store_that_is_not_its_own_filesystem``). Every other name such an
    inode can have is a name of the store, and re-owning moves its future growth into the
    slot's quarantine group. An inode the owner principal does not own is never re-owned; this
    one-uid lane cannot create one, the cell campaign does (a root-owned inode in a slot)."""
    control, registered, gid = _bound(fenv, "slot-a")
    elsewhere = fenv.tmp / "elsewhere"
    elsewhere.write_bytes(b"NOT-SLOT-CONTENT")
    os.chmod(elsewhere, 0o644)
    linked = (elsewhere.stat().st_dev, elsewhere.stat().st_ino)
    atime = elsewhere.stat().st_atime_ns
    os.link(elsewhere, _home(fenv, "slot-a") / "planted")
    _release(fenv, "slot-a", control, registered)
    _rebuilt(fenv, "slot-a", gid)
    assert stat.S_IMODE(elsewhere.stat().st_mode) == 0o644 and elsewhere.stat().st_atime_ns == atime
    assert elsewhere.read_bytes() == b"NOT-SLOT-CONTENT"
    assert not (_home(fenv, "slot-a") / "planted").exists()
    [(where, _manifest)] = _retired(fenv, "slot-a")
    planted = where / "content" / "home_dir" / "planted"
    assert (planted.stat().st_dev, planted.stat().st_ino) == linked  # the name moved; the bytes are untouched


def test_hostile_modes_never_wedge_a_generation(fenv):
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    (home / "f0000").write_bytes(b"zero-mode")
    os.chmod(home / "f0000", 0o000)
    (home / "d0000").mkdir()
    (home / "d0000" / "inner").write_bytes(b"inner")
    os.chmod(home / "d0000", 0o000)
    (home / "d0300").mkdir()
    (home / "d0300" / "deeper").mkdir()
    os.chmod(home / "d0300" / "deeper", 0o000)
    os.chmod(home / "d0300", 0o300)
    (home / "dsticky").mkdir()
    os.chmod(home / "dsticky", 0o3777)
    os.mkfifo(home / "fifo", 0o660)
    (home / "dangling").symlink_to("/nonexistent/target")
    _release(fenv, "slot-a", control, registered)
    rec = _rebuilt(fenv, "slot-a", gid)
    assert _live_names(fenv, "slot-a") == {}
    [(where, manifest)] = _retired(fenv, "slot-a")
    kept = where / "content" / "home_dir"
    assert stat.S_IMODE((kept / "f0000").stat().st_mode) == 0o000  # a file is never touched
    assert (kept / "d0000" / "inner").read_bytes() == b"inner"
    origins = _origins(where)
    assert origins["home_dir/d0000"][0]["mode"] == "0o0" and origins["home_dir/d0300/deeper"][0]["mode"] == "0o0"
    assert origins["home_dir/d0300"][0]["mode"] == "0o300" and origins["home_dir/dsticky"][0]["mode"] == "0o3777"
    assert all(len(lines) == 1 for lines in origins.values())
    assert manifest["totals"]["unfrozen"] == 0
    # And the slot is not wedged: the next generation builds too.
    control, registered = _holder(fenv, "slot-a")
    _attest(fenv, registered["credential_token"])
    _release(fenv, "slot-a", control, registered)
    _rebuilt(fenv, "slot-a", rec["gid"])


def test_a_planted_lease_never_blocks_a_generation(fenv):
    control, registered, gid = _bound(fenv, "slot-a")
    trap = _home(fenv, "slot-a") / "leased"
    trap.write_bytes(b"LEASED")
    inode = trap.stat().st_ino
    code = (
        "import fcntl, os, signal, sys, time\n"
        "signal.signal(signal.SIGIO, signal.SIG_IGN)\n"
        "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK)\n"
        "fcntl.fcntl(fd, 1024, fcntl.F_WRLCK)\n"
        "print('leased', flush=True)\n"
        "time.sleep(120)\n"
    )
    child = subprocess.Popen([sys.executable, "-c", code, str(trap)], stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "leased"
        started = time.monotonic()
        _release(fenv, "slot-a", control, registered)
        _rebuilt(fenv, "slot-a", gid)
        # The kernel's lease-break wait is 45 s on the cell: a build that waited would time out here.
        assert time.monotonic() - started < BUILD_TIMEOUT
        [(where, _manifest)] = _retired(fenv, "slot-a")
        assert (where / "content" / "home_dir" / "leased").stat().st_ino == inode
    finally:
        child.kill()
        child.wait(timeout=10)


# ── Resources: nothing is copied; the quarantine is budgeted, never trimmed ──


def test_sparse_content_is_moved_never_materialized(fenv):
    control, registered, gid = _bound(fenv, "slot-a")
    sparse = _home(fenv, "slot-a") / "sparse"
    with open(sparse, "wb") as handle:
        handle.write(b"head")
        handle.seek(256 << 20)
        handle.write(b"tail")
    before = sparse.stat()
    _release(fenv, "slot-a", control, registered)
    _rebuilt(fenv, "slot-a", gid)
    [(where, manifest)] = _retired(fenv, "slot-a")
    after = (where / "content" / "home_dir" / "sparse").stat()
    assert (after.st_ino, after.st_size, after.st_blocks) == (before.st_ino, before.st_size, before.st_blocks)
    assert manifest["totals"]["regular_bytes"] == before.st_blocks * 512  # charged by allocation, not by size


def test_over_budget_quarantine_refuses_and_keeps_content(fenv):
    control, registered, _gid = _bound(fenv, "slot-a")
    control_b, _registered_b, gid_b = _bound(fenv, "slot-b")
    big = _home(fenv, "slot-a") / "dense"
    digest = os.urandom(1 << 20)
    big.write_bytes(digest)
    _stop(fenv)
    _start(fenv, max_quarantine_bytes=64 << 10)
    # A restart revokes registrations; the still-live holder gives its slot back by its flock.
    _release(fenv, "slot-a", control, registered)
    rec = _wait(fenv, "slot-a", lambda r: r.get("state") == "quarantined")
    assert "over budget" in rec.get("reason", "")
    assert _live_names(fenv, "slot-a") == {}  # retired all the same: nobody will be admitted onto it
    [(where, _manifest)] = _retired(fenv, "slot-a")
    assert (where / "content" / "home_dir" / "dense").read_bytes() == digest, "an over-budget quarantine lost content"
    control, registered = _holder(fenv, "slot-a")
    with pytest.raises(StoreClientError) as caught:
        _attest(fenv, registered["credential_token"])
    assert caught.value.code == "slot_quarantined"
    assert _slot(fenv, "slot-b")["gid"] == gid_b  # only that slot refuses
    os.close(control)
    os.close(control_b)


def test_quarantine_budget_is_charged_across_generations(fenv):
    _stop(fenv)
    _start(fenv, max_quarantine_entries=5)
    control, registered, gid = _bound(fenv, "slot-a")
    for name in ("a", "b", "c"):
        (_home(fenv, "slot-a") / name).write_bytes(b"1")
    _release(fenv, "slot-a", control, registered)
    rec = _rebuilt(fenv, "slot-a", gid)  # 3 of 5
    control, registered, gid = _bound(fenv, "slot-a")
    assert gid == rec["gid"]
    for name in ("d", "e", "f"):
        (_home(fenv, "slot-a") / name).write_bytes(b"2")
    _release(fenv, "slot-a", control, registered)
    rec = _wait(fenv, "slot-a", lambda r: r.get("state") == "quarantined")  # 6 of 5
    assert "entry budget" in rec["reason"] or "over budget" in rec["reason"]
    kept = sorted(name for directory in _retired_dirs(fenv, "slot-a")
                  for name in os.listdir(directory / "content" / "home_dir"))
    assert kept == ["a", "b", "c", "d", "e", "f"], "a budget refusal dropped retired content"
    # A restart reads the same charge back from the manifests: the slot stays refused.
    _stop(fenv)
    _start(fenv, max_quarantine_entries=5)
    control, registered = _holder(fenv, "slot-a")
    with pytest.raises(StoreClientError) as caught:
        _attest(fenv, registered["credential_token"], through_quarantine=False)
    assert caught.value.code in ("slot_transition_pending", "slot_quarantined")
    _wait(fenv, "slot-a", lambda r: r.get("state") == "quarantined")
    os.close(control)


def test_store_reserve_refuses_to_complete_a_generation(fenv):
    control, registered, gid = _bound(fenv, "slot-a")
    (_home(fenv, "slot-a") / "data").write_bytes(b"x")
    _stop(fenv)
    _start(fenv, min_free_bytes=1 << 62)
    _release(fenv, "slot-a", control, registered)
    rec = _wait(fenv, "slot-a", lambda r: r.get("state") == "quarantined")
    assert "reserve" in rec["reason"]
    _stop(fenv)
    _start(fenv)  # the store has room again: the same transition completes, nothing was removed
    _rebuilt(fenv, "slot-a", gid)
    [(where, _manifest)] = _retired(fenv, "slot-a")
    assert (where / "content" / "home_dir" / "data").read_bytes() == b"x"


def test_broker_serves_other_clients_while_a_generation_builds(fenv, monkeypatch):
    control, registered, gid = _bound(fenv, "slot-a")
    (_home(fenv, "slot-a") / "data").write_bytes(b"x" * 4096)
    entered, gate = _gate_seal(monkeypatch)
    try:
        _release(fenv, "slot-a", control, registered)
        assert entered.wait(10)
        started = time.monotonic()
        assert fenv.client.request("STATUS")["protocol"] == storage_broker.PROTOCOL_VERSION
        assert time.monotonic() - started < 2.0, "a generation build stalled the broker"
    finally:
        gate.set()
    _rebuilt(fenv, "slot-a", gid)


def test_clients_can_adopt_the_slot_metadata_during_and_after_a_build(fenv, monkeypatch):
    """A client refuses a metadata directory holding anything but identity records, locks and
    its own staging; a build or its quarantine there would refuse every slot's acquisition."""
    from src.workers.slot_identity import _require_metadata_content
    control, registered, gid = _bound(fenv, "slot-a")
    (_home(fenv, "slot-a") / "data").write_bytes(b"x" * 4096)
    entered, gate = _gate_seal(monkeypatch)
    meta = os.open(fenv.root / "pool" / ".vtcu-slot-identity", os.O_RDONLY | os.O_DIRECTORY)
    try:
        _release(fenv, "slot-a", control, registered)
        assert entered.wait(10)
        _require_metadata_content(meta)  # mid-build
        gate.set()
        _rebuilt(fenv, "slot-a", gid)
        assert len(_retired(fenv, "slot-a")) == 1
        _require_metadata_content(meta)  # after a build that quarantined
    finally:
        gate.set()
        os.close(meta)


# ── the quarantine is bounded by the kernel, not by seal-time bookkeeping ──
#
# The unit lane cannot mount the bounded XFS store: these tests prove what the BROKER does with
# it - whose inodes it re-owns to which group, what it records first, when it admits - against
# the quota stand-in. That the kernel then refuses a kept handle at the group's limit (EDQUOT,
# SIGBUS), that no name links out of the store (EXDEV), and that a root-owned inode is never
# re-owned are proven with real credentials in the cell campaign.


def _quarantine_gid(slot_id: str) -> int:
    return storage_broker.grp.getgrnam("vtcu-q-" + slot_id).gr_gid


def test_every_retired_inode_is_reowned_once_to_the_slots_quarantine_group(fenv):
    """What a former incarnation owned moves at the seal to the broker and the slot's quarantine
    group, so the kernel charges every later write through a kept handle to that group: each
    inode exactly once whatever its number of names, symlinks and FIFOs included (by name,
    no-follow), each origin recorded before."""
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    run = _root(fenv, "slot-a", "runtime_dir/run")
    (home / "doc").write_bytes(b"A-CONTENT")
    os.link(home / "doc", home / "doc-link")
    (home / "sub").mkdir()
    (home / "sub" / "deep").write_bytes(b"deep")
    (home / "sym").symlink_to("sub/deep")
    os.mkfifo(home / "fifo", 0o600)
    (run / "Xauthority").write_bytes(b"cookie")
    inodes = {path: os.stat(path, follow_symlinks=False).st_ino
              for path in (home / "doc", home / "sub" / "deep", home / "sym", home / "fifo", run / "Xauthority")}
    fenv.chown_requests.clear()
    _release(fenv, "slot-a", control, registered)
    _rebuilt(fenv, "slot-a", gid)
    qgid = _quarantine_gid("slot-a")
    to_group: dict = {}
    for _dev, ino, uid, group in fenv.chown_requests:
        if group == qgid:
            to_group.setdefault(ino, []).append(uid)
    for path, ino in inodes.items():
        assert to_group.get(ino) == [fenv.uid], f"{path.name} was not re-owned exactly once to the quarantine group"
    assert to_group.get(os.stat(fenv.root / "pool" / "slot-a" / "home_dir").st_ino) is None, \
        "a structural directory was given to the quarantine group"
    [(where, manifest)] = _retired(fenv, "slot-a")
    origins = _origins(where)
    assert [record["path"] for record in origins["home_dir/doc"]] == ["home_dir/doc"]
    assert "home_dir/doc-link" not in origins and origins["home_dir/doc"][0]["nlink"] == 2
    assert origins["home_dir/sym"][0]["type"] == stat.S_IFLNK and origins["home_dir/fifo"][0]["type"] == stat.S_IFIFO
    assert manifest["totals"]["reowned"] == 5 and manifest["totals"]["foreign"] == 0
    assert manifest["quarantine_group"]["gid"] == qgid and manifest["quarantine_group"]["bytes_limit"] > 0
    assert (where / "content" / "home_dir" / "doc").read_bytes() == b"A-CONTENT"


def test_reowning_clears_set_id_bits_and_records_them(fenv):
    """The kernel clears set-user-ID and set-group-ID bits when a file's owner changes: nothing
    in the quarantine is left executable with its former owner's identity, and the record keeps
    the mode the former owner set."""
    control, registered, gid = _bound(fenv, "slot-a")
    home = _home(fenv, "slot-a")
    for name, mode in (("setuid", 0o4755), ("setgid", 0o2755)):
        (home / name).write_bytes(b"#!/bin/sh\nexit 0\n")
        os.chmod(home / name, mode)
    _release(fenv, "slot-a", control, registered)
    _rebuilt(fenv, "slot-a", gid)
    [(where, _manifest)] = _retired(fenv, "slot-a")
    origins = _origins(where)
    for name, mode in (("setuid", 0o4755), ("setgid", 0o2755)):
        assert stat.S_IMODE((where / "content" / "home_dir" / name).stat().st_mode) == 0o755
        assert origins[f"home_dir/{name}"][0]["mode"] == oct(mode)


@pytest.mark.parametrize("exhausted", ["bytes", "inodes"])
def test_a_slot_whose_quarantine_group_is_at_its_limit_admits_nobody_and_spares_the_others(fenv, exhausted):
    control, registered, gid = _bound(fenv, "slot-a")
    (_home(fenv, "slot-a") / "kept").write_bytes(b"KEPT")
    _release(fenv, "slot-a", control, registered)
    rec = _rebuilt(fenv, "slot-a", gid)
    qgid = _quarantine_gid("slot-a")
    fenv.quotas[qgid] = {"bytes_limit": 64 << 20, "bytes_used": (64 << 20) if exhausted == "bytes" else 4096,
                         "inodes_limit": 4096, "inodes_used": 4096 if exhausted == "inodes" else 3}
    control, registered = _holder(fenv, "slot-a")
    for attempt in range(3):  # the credential helper repeats a refused attestation ...
        if exhausted == "bytes":  # ... and a former holder moves the usage it reports
            fenv.quotas[qgid] = {**fenv.quotas[qgid], "bytes_used": (64 << 20) - attempt * 4096}
        with pytest.raises(StoreClientError) as caught:
            fenv.client.request("ATTEST_CREDENTIAL_TOKEN", token=registered["credential_token"])
    assert caught.value.code == "slot_quarantined" and "kernel limit" in str(caught.value)
    assert _slot(fenv, "slot-a")["state"] == "free" and _slot(fenv, "slot-a")["gid"] == rec["gid"]
    refused = [record for record in map(json.loads, (fenv.root / ".broker" / "journal.jsonl").read_text().splitlines())
               if record.get("op") == "bind_generation" and record.get("result") == "refused"]
    assert len(refused) == 1 and refused[0]["slot_id"] == "slot-a" and refused[0]["capacity"]["admits"] is False
    assert refused[0]["cause"] == "quarantine_headroom"
    [(where, _manifest)] = _retired(fenv, "slot-a")
    assert (where / "content" / "home_dir" / "kept").read_bytes() == b"KEPT", "a refusal deleted retired content"
    control_b, _registered_b, _gid_b = _bound(fenv, "slot-b")  # a slot with capacity is admitted meanwhile
    del fenv.quotas[qgid]  # capacity restored (in the cell: a raised limit or a disposition, never by the broker)
    assert _attest(fenv, registered["credential_token"])["gid"] == rec["gid"]  # the token was not consumed
    os.close(control)
    os.close(control_b)


def test_admission_headroom_is_a_share_of_the_limit(fenv):
    """A holder is admitted while 1/32 of the group's limits (at least 1 MiB and 64 inodes) is
    still free, and refused one byte short of it."""
    control, registered, gid = _bound(fenv, "slot-a")
    _release(fenv, "slot-a", control, registered)
    rec = _rebuilt(fenv, "slot-a", gid)
    qgid = _quarantine_gid("slot-a")
    limit = 64 << 20  # headroom: 2 MiB
    fenv.quotas[qgid] = {"bytes_limit": limit, "bytes_used": limit - (2 << 20) + 1,
                         "inodes_limit": 1 << 20, "inodes_used": 0}
    control, registered = _holder(fenv, "slot-a")
    with pytest.raises(StoreClientError) as caught:
        fenv.client.request("ATTEST_CREDENTIAL_TOKEN", token=registered["credential_token"])
    assert caught.value.code == "slot_quarantined"
    fenv.quotas[qgid] = {**fenv.quotas[qgid], "bytes_used": limit - (2 << 20)}
    assert _attest(fenv, registered["credential_token"])["gid"] == rec["gid"]
    os.close(control)


def test_a_store_below_its_reserve_admits_nobody(fenv):
    control, registered, gid = _bound(fenv, "slot-a")
    _release(fenv, "slot-a", control, registered)
    rec = _rebuilt(fenv, "slot-a", gid)
    _stop(fenv)
    _start(fenv, min_free_bytes=1 << 62)  # the complete generation stays complete; binding is refused
    control, registered = _holder(fenv, "slot-a")
    with pytest.raises(StoreClientError) as caught:
        fenv.client.request("ATTEST_CREDENTIAL_TOKEN", token=registered["credential_token"])
    assert caught.value.code == "slot_quarantined" and "reserve" in str(caught.value)
    assert _slot(fenv, "slot-a")["gid"] == rec["gid"]
    os.close(control)


def test_an_unprovisioned_quarantine_group_retires_nothing_and_admits_nobody(fenv, monkeypatch):
    """A slot whose quarantine group is absent keeps its revocation (the structure is re-gowned
    at once) but its build fails: nothing is retired into an unbounded place, nobody is
    admitted, nothing is deleted."""
    control, registered, gid = _bound(fenv, "slot-a")
    (_home(fenv, "slot-a") / "stays").write_bytes(b"S")
    present = storage_broker.grp.getgrnam

    def without_quarantine_group(name):
        if name == "vtcu-q-slot-a":
            raise KeyError(name)
        return present(name)

    monkeypatch.setattr(storage_broker.grp, "getgrnam", without_quarantine_group)
    _release(fenv, "slot-a", control, registered)
    rec = _wait(fenv, "slot-a", lambda r: r.get("state") == "quarantined")
    assert "quarantine group vtcu-q-slot-a is not provisioned" in rec["reason"]
    assert (_home(fenv, "slot-a") / "stays").read_bytes() == b"S" and _retired_dirs(fenv, "slot-a") == []
    monkeypatch.setattr(storage_broker.grp, "getgrnam", present)
    control, registered = _holder(fenv, "slot-a")
    _attest(fenv, registered["credential_token"], through_quarantine=True)  # provisioned again: it completes
    [(where, _manifest)] = _retired(fenv, "slot-a")
    assert (where / "content" / "home_dir" / "stays").read_bytes() == b"S"
    os.close(control)


def test_status_reports_the_kernel_capacity(fenv):
    control, _registered, _gid = _bound(fenv, "slot-a")
    capacity = fenv.client.request("STATUS")["capacity"]
    assert capacity["store"]["fstype"] == "unit"  # the stand-in; the cell reports xfs
    slot = capacity["quarantine"]["slot-a"]
    assert slot["gid"] == _quarantine_gid("slot-a") and slot["admits"] is True
    assert slot["headroom_bytes"] == max(1 << 20, slot["bytes_limit"] // 32)
    os.close(control)
