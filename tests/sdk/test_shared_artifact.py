"""Hermetic checks for WSL-drive artifact identity receipts."""

from __future__ import annotations

import hashlib
import json

import pytest

from src.sdk.shared_artifact import SharedArtifactError, inspect_shared_artifact


def _shared_file(tmp_path, data=None):
    root = tmp_path / "mnt"
    target = root / "c" / "Users" / "Ada" / "evidence.stix.json"
    target.parent.mkdir(parents=True)
    target.write_text(
        json.dumps(data or {"type": "bundle", "objects": [{"type": "note"}]}),
        encoding="utf-8",
    )
    return root, target


def test_inspect_shared_artifact_binds_paths_hash_and_registered_content(tmp_path):
    root, target = _shared_file(tmp_path)
    stat = target.stat()

    receipt = inspect_shared_artifact(
        str(target),
        shared_root=root,
        expected_signature=(stat.st_size, stat.st_mtime_ns),
        format_name="stix",
        fields=["type", "objects.length"],
        values={"type": "bundle"},
        verification_token="bundle",
    )

    data = target.read_bytes()
    assert receipt["wsl_path"] == str(target)
    assert receipt["windows_path"] == r"C:\Users\Ada\evidence.stix.json"
    assert receipt["sha256"] == hashlib.sha256(data).hexdigest()
    assert receipt["content"] == {
        "format": "stix",
        "valid": True,
        "fields": {"type": "bundle", "objects.length": 1},
        "verification_token": "bundle",
    }


def test_inspect_shared_artifact_accepts_drive_relative_and_refuses_escape(tmp_path):
    root, target = _shared_file(tmp_path)

    relative = inspect_shared_artifact(
        "c/Users/Ada/evidence.stix.json",
        shared_root=root,
        format_name="stix",
        verification_token="bundle",
    )
    assert relative["wsl_path"] == str(target)
    assert relative["windows_path"] == r"C:\Users\Ada\evidence.stix.json"

    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    with pytest.raises(SharedArtifactError) as escaped:
        inspect_shared_artifact("../outside.json", shared_root=root)
    assert escaped.value.code == "unshared_path"

    with pytest.raises(SharedArtifactError, match="single-letter") as non_drive:
        inspect_shared_artifact("outside.json", shared_root=root)
    assert non_drive.value.code == "unshared_path"


def test_inspect_shared_artifact_refuses_symlink_identity(tmp_path):
    root, target = _shared_file(tmp_path)
    alias = target.parent / "alias.json"
    alias.symlink_to(target)

    with pytest.raises(SharedArtifactError, match="symlinks") as refused:
        inspect_shared_artifact(str(alias), shared_root=root)
    assert refused.value.code == "symlink_refused"


def test_inspect_shared_artifact_refuses_signature_or_hash_drift(tmp_path):
    root, target = _shared_file(tmp_path)
    stat = target.stat()
    original_hash = hashlib.sha256(target.read_bytes()).hexdigest()
    target.write_text('{"type":"bundle","objects":[]}', encoding="utf-8")

    with pytest.raises(SharedArtifactError) as signature:
        inspect_shared_artifact(
            str(target),
            shared_root=root,
            expected_signature=(stat.st_size, stat.st_mtime_ns),
        )
    assert signature.value.code == "signature_changed"

    current = target.stat()
    with pytest.raises(SharedArtifactError) as digest:
        inspect_shared_artifact(
            str(target),
            shared_root=root,
            expected_signature=(current.st_size, current.st_mtime_ns),
            expected_sha256=original_hash,
        )
    assert digest.value.code == "hash_changed"


@pytest.mark.parametrize(
    "kwargs,reason",
    [
        ({"format_name": "stix", "values": {"type": "report"}}, "content_mismatch"),
        ({"format_name": "json", "fields": ["missing.value"]}, "missing_field"),
        ({"format_name": "json", "verification_token": "absent"}, "content_mismatch"),
        ({"format_name": "zip"}, "unsupported_format"),
        ({"max_bytes": 1}, "file_too_large"),
    ],
)
def test_inspect_shared_artifact_refuses_unproved_content(tmp_path, kwargs, reason):
    root, target = _shared_file(tmp_path)

    with pytest.raises(SharedArtifactError) as refused:
        inspect_shared_artifact(str(target), shared_root=root, **kwargs)

    assert refused.value.code == reason
