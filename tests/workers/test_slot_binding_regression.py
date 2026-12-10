"""Durable slot authority and the operation-time boundaries of reset."""

import errno
import json
import os
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path

import pytest

from src.workers.descriptor_custody import CustodyRoot
from src.workers.evidence_guard import open_reset_directory, remove_slot_entry, require_same_mount
from src.workers.slot_identity import IDENTITY_REFUSED, META_DIRNAME, SlotIdentityRefused, SlotOwnership
from tests.workers.test_slot_identity import _layout, _owned


@pytest.mark.parametrize("damage", ["missing-root", "missing-generation", "coerced-inode"])
def test_malformed_record_cannot_authorize_an_unchanged_slot(tmp_path, damage):
    with _owned(tmp_path) as (owner, identity, pool, slot, spec):
        record = Path(owner.evidence()["record"])
    marker = slot / "data_dir" / "keep"
    marker.write_bytes(b"unchanged slot\n")
    stored = identity.to_record()
    pins = stored["paths"]
    data = next(pin for pin in pins if pin["name"] == "data_dir")
    if damage == "missing-root":
        pins.remove(data)
    elif damage == "missing-generation":
        del data["generation"]
    else:
        data["st_ino"] = str(data["st_ino"])
    damaged = json.dumps(stored).encode()
    record.write_bytes(damaged)
    with pytest.raises(SlotIdentityRefused, match=IDENTITY_REFUSED):
        # Release even a predecessor that accepts what it should have refused.
        SlotOwnership.acquire(spec, pool=pool, create=False, custody=CustodyRoot("reader")).close()
    assert record.read_bytes() == damaged
    assert marker.read_bytes() == b"unchanged slot\n"


def test_complete_record_authorizes_reset_and_preserves_artifacts(tmp_path):
    with _owned(tmp_path) as (owner, identity, pool, slot, spec):
        record = Path(owner.evidence()["record"])
    before = record.read_bytes()
    artifact = slot / "artifacts" / "keep"
    state = slot / "data_dir" / "discard"
    artifact.write_bytes(b"retained\n")
    state.write_bytes(b"state\n")
    restarted = SlotOwnership.acquire(spec, pool=pool, create=False, custody=CustodyRoot("reader"))
    try:
        assert restarted.verify() == identity
        assert restarted.wipe_roots() == []
        assert artifact.read_bytes() == b"retained\n" and not state.exists()
        assert restarted.verify() == identity and record.read_bytes() == before
    finally:
        restarted.close()


def test_artifacts_cannot_alias_a_root_that_reset_wipes(tmp_path):
    pool, slot, spec = _layout(tmp_path)
    aliased = replace(spec, artifact_root=spec.xdg_roots["data_dir"])
    with pytest.raises(SlotIdentityRefused, match=IDENTITY_REFUSED):
        SlotOwnership.acquire(aliased, pool=pool, create=True, custody=CustodyRoot("alias")).close()
    assert not slot.exists() and not (pool / META_DIRNAME).exists()


def test_reset_entry_removal_cannot_use_a_separate_writable_parent(tmp_path):
    allowed, peer = tmp_path / "state", tmp_path / "peer"
    allowed.mkdir()
    peer.mkdir()
    for root in (allowed, peer):
        (root / "record").write_bytes(b"private record")
        (root / "empty-directory").mkdir()
    marker = peer / "record"
    with ExitStack() as close:
        own = os.open(allowed, os.O_DIRECTORY)
        close.callback(os.close, own)
        other = os.open(peer, os.O_DIRECTORY)
        close.callback(os.close, other)
        for name in ("record", "empty-directory"):
            before = (peer / name).stat()
            with pytest.raises(PermissionError) as denied:
                remove_slot_entry(own, other, name, before)
            assert denied.value.errno == errno.EACCES
            after = (peer / name).stat()
            assert (before.st_dev, before.st_ino, before.st_nlink, before.st_mode) == (
                after.st_dev, after.st_ino, after.st_nlink, after.st_mode)
            remove_slot_entry(own, own, name, (allowed / name).stat())
    assert marker.read_bytes() == b"private record"
    assert sorted(os.listdir(peer)) == ["empty-directory", "record"] and os.listdir(allowed) == []


def test_reset_directory_lookup_refuses_a_mount_crossing():
    # A read-only lookup control. Never list or mutate either filesystem.
    root = os.open("/", os.O_DIRECTORY)
    try:
        with pytest.raises(OSError) as denied:
            fd = open_reset_directory(root, "proc")
            os.close(fd)
        assert denied.value.errno == errno.EXDEV
        proc = os.open("/proc", os.O_PATH | os.O_DIRECTORY)
        try:
            with pytest.raises(OSError) as held:
                require_same_mount(root, proc)
            assert held.value.errno == errno.EXDEV
        finally:
            os.close(proc)
    finally:
        os.close(root)
