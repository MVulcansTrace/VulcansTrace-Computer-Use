"""Hermetic transactional file and clipboard delivery contracts."""

from __future__ import annotations

import hashlib

import pytest

from src.sdk.transactional_transfer import (
    ClipboardSnapshot,
    TransferError,
    deliver_clipboard,
    inspect_transferred_file,
    restore_clipboard,
    transfer_file,
)


class _Clipboard:
    def __init__(self, snapshots=None):
        self.values = {
            "wslg": ClipboardSnapshot(format="text/plain", text="linux-before"),
            "windows": ClipboardSnapshot(format="text/plain", text="windows-before"),
        }
        self.values.update(snapshots or {})
        self.fail_verify = False
        self.fail_rollback = False
        self.clear_as_empty_text = False
        self._return_wrong = False
        self.write_calls = 0

    def read(self, platform):
        if self._return_wrong:
            self._return_wrong = False
            return ClipboardSnapshot(format="text/plain", text="wrong")
        return self.values[platform]

    def write(self, platform, text):
        self.write_calls += 1
        if self.fail_rollback and self.write_calls > 1:
            raise OSError("rollback failed")
        self.values[platform] = ClipboardSnapshot(format="text/plain", text=text)
        if self.fail_verify:
            self.fail_verify = False
            self._return_wrong = True

    def clear(self, platform):
        self.values[platform] = (
            ClipboardSnapshot(format="text/plain", text="")
            if self.clear_as_empty_text
            else ClipboardSnapshot(format="empty")
        )


def _paths(tmp_path):
    source = tmp_path / "private" / "evidence.json"
    source.parent.mkdir()
    source.write_bytes(b'{"type":"bundle"}')
    shared_root = tmp_path / "mnt"
    destination = shared_root / "c" / "Users" / "Ada" / "evidence.json"
    destination.parent.mkdir(parents=True)
    return source, shared_root, destination


def test_transfer_file_atomically_publishes_same_bytes_and_windows_path(tmp_path):
    source, shared_root, destination = _paths(tmp_path)

    receipt = transfer_file(
        str(source), str(destination), shared_root=shared_root
    )

    expected = hashlib.sha256(source.read_bytes()).hexdigest()
    assert destination.read_bytes() == source.read_bytes()
    assert receipt == {
        "status": "delivered",
        "source_path": str(source),
        "destination_path": str(destination),
        "windows_path": r"C:\Users\Ada\evidence.json",
        "bytes": source.stat().st_size,
        "sha256": expected,
        "destination_mtime_ns": destination.stat().st_mtime_ns,
        "destination_identity": {
            "device": destination.stat().st_dev,
            "inode": destination.stat().st_ino,
        },
        "same_content": True,
        "atomic": True,
        "overwrote": False,
    }
    assert inspect_transferred_file(receipt)["unchanged"] is True
    assert list(destination.parent.glob("*.tmp")) == []


def test_transfer_file_never_overwrites_and_refuses_unshared_or_symlink_paths(tmp_path):
    source, shared_root, destination = _paths(tmp_path)
    destination.write_text("keep", encoding="utf-8")
    with pytest.raises(TransferError) as exists:
        transfer_file(str(source), str(destination), shared_root=shared_root)
    assert exists.value.code == "destination_exists"
    assert destination.read_text(encoding="utf-8") == "keep"

    outside = tmp_path / "outside.json"
    outside.parent.mkdir(exist_ok=True)
    with pytest.raises(TransferError) as unshared:
        transfer_file(str(source), str(outside), shared_root=shared_root)
    assert unshared.value.code == "unshared_destination"

    alias = source.parent / "alias.json"
    alias.symlink_to(source)
    destination.unlink()
    with pytest.raises(TransferError) as symlink:
        transfer_file(str(alias), str(destination), shared_root=shared_root)
    assert symlink.value.code == "symlink_refused"


def test_transfer_file_refuses_large_source_and_atomic_publish_failure(
    tmp_path, monkeypatch
):
    source, shared_root, destination = _paths(tmp_path)
    with pytest.raises(TransferError) as large:
        transfer_file(
            str(source), str(destination), shared_root=shared_root, max_bytes=1
        )
    assert large.value.code == "file_too_large"
    assert destination.exists() is False

    def refuse_link(*args, **kwargs):
        raise OSError("unsupported")

    monkeypatch.setattr("os.link", refuse_link)
    with pytest.raises(TransferError) as atomic:
        transfer_file(str(source), str(destination), shared_root=shared_root)
    assert atomic.value.code == "atomic_publish_failed"
    assert destination.exists() is False
    assert list(destination.parent.glob("*.tmp")) == []


def test_transfer_status_detects_destination_drift(tmp_path):
    source, shared_root, destination = _paths(tmp_path)
    receipt = transfer_file(str(source), str(destination), shared_root=shared_root)
    destination.write_text("changed", encoding="utf-8")

    status = inspect_transferred_file(receipt)

    assert status["status"] == "changed"
    assert status["unchanged"] is False
    assert status["sha256"] != receipt["sha256"]


def test_transfer_status_detects_same_byte_file_replacement(tmp_path):
    source, shared_root, destination = _paths(tmp_path)
    receipt = transfer_file(str(source), str(destination), shared_root=shared_root)
    replacement = destination.with_name("replacement.json")
    replacement.write_bytes(source.read_bytes())
    replacement.replace(destination)

    status = inspect_transferred_file(receipt)

    assert status["sha256"] == receipt["sha256"]
    assert status["status"] == "changed"
    assert status["destination_identity"] != receipt["destination_identity"]


def test_clipboard_delivery_returns_hash_only_and_restores_prior_text():
    bridge = _Clipboard()

    receipt, previous = deliver_clipboard(
        bridge, "windows", "cross-OS secret"
    )

    assert receipt["verified"] is True
    assert receipt["raw_content_persisted"] is False
    assert receipt["content"]["sha256"] == hashlib.sha256(
        b"cross-OS secret"
    ).hexdigest()
    assert "cross-OS secret" not in repr(receipt)
    restored = restore_clipboard(
        bridge, "windows", previous, receipt["content"]["sha256"]
    )
    assert restored["restored"] is True
    assert bridge.values["windows"].text == "windows-before"


def test_clipboard_delivery_refuses_non_text_and_rolls_back_failed_verification():
    bridge = _Clipboard(
        {"windows": ClipboardSnapshot(format="non-text", formats=("image/png",))}
    )
    with pytest.raises(TransferError) as non_text:
        deliver_clipboard(bridge, "windows", "payload")
    assert non_text.value.code == "clipboard_not_restorable"

    bridge = _Clipboard()
    bridge.fail_verify = True
    with pytest.raises(TransferError) as failed:
        deliver_clipboard(bridge, "windows", "payload")
    assert failed.value.code == "clipboard_postcondition_failed"
    assert bridge.values["windows"].text == "windows-before"


def test_clipboard_restore_refuses_to_overwrite_a_newer_value():
    bridge = _Clipboard()
    receipt, previous = deliver_clipboard(bridge, "windows", "payload")
    bridge.write("windows", "user changed this")

    with pytest.raises(TransferError) as changed:
        restore_clipboard(
            bridge, "windows", previous, receipt["content"]["sha256"]
        )

    assert changed.value.code == "clipboard_changed"
    assert bridge.values["windows"].text == "user changed this"


def test_clipboard_empty_snapshot_accepts_semantically_empty_restore():
    bridge = _Clipboard({"windows": ClipboardSnapshot(format="empty")})
    bridge.clear_as_empty_text = True
    receipt, previous = deliver_clipboard(bridge, "windows", "payload")

    restored = restore_clipboard(
        bridge, "windows", previous, receipt["content"]["sha256"]
    )

    assert restored["restored"] is True
    assert restored["current"]["length"] == 0


def test_clipboard_delivery_reports_rollback_failure_truthfully():
    bridge = _Clipboard()
    bridge.fail_verify = True
    bridge.fail_rollback = True

    with pytest.raises(TransferError) as failed:
        deliver_clipboard(bridge, "windows", "payload")

    assert failed.value.code == "clipboard_rollback_failed"
