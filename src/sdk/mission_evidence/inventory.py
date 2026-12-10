"""Byte inventory, safe paths, and filesystem primitives for mission evidence."""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Tuple
import zlib


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


_PNG_ALLOWED_CHUNKS = {b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND"}


class MissionEvidenceError(ValueError):
    """A fail-closed proof creation or independent validation refusal."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.details = details

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "message": str(self), **copy.deepcopy(self.details)}


@dataclass(frozen=True)
class _RawProof:
    root: Path
    manifest: Dict[str, Any]
    manifest_sha256: str
    run_id: str
    mission_id: str
    latest: Dict[str, Any]
    checkpoints: Tuple[Dict[str, Any], ...]
    checkpoint_members: Tuple[str, ...]
    receipts: Tuple[Dict[str, Any], ...]
    receipt_members: Tuple[str, ...]
    members: Dict[str, bytes]

    @property
    def state(self) -> Dict[str, Any]:
        return copy.deepcopy(dict(self.checkpoints[-1]["state"]))

    @property
    def runtime(self) -> Dict[str, Any]:
        return copy.deepcopy(dict(self.checkpoints[-1]["runtime"]))


@dataclass(frozen=True)
class _VisualClass:
    class_id: str
    kind: str
    max_bytes: int
    max_width: int
    max_height: int


def _prepare_visual_members(manifest: Mapping[str, Any], visuals: Mapping[str, str | Path]) -> Dict[str, bytes]:
    classes = _visual_classes(manifest)
    mode = str(manifest.get("evidence", {}).get("mode", "structured"))
    if visuals and mode != "redacted_visual":
        raise MissionEvidenceError("visual_not_permitted", f"evidence mode {mode!r} cannot retain visual bytes")
    output: Dict[str, bytes] = {}
    for class_id, source_value in sorted(visuals.items()):
        if class_id not in classes:
            raise MissionEvidenceError("visual_class_unregistered", f"visual class {class_id!r} is not registered")
        source = Path(source_value).expanduser().resolve(strict=False)
        data = _read_regular_bytes(source, source.parent)
        errors = _inspect_png(data, classes[class_id])
        if errors:
            raise MissionEvidenceError(
                "visual_privacy_refused",
                f"visual class {class_id!r} failed byte validation",
                violations=errors,
            )
        output[f"visual/{class_id}.png"] = data
    return output


def _visual_classes(manifest: Mapping[str, Any]) -> Dict[str, _VisualClass]:
    evidence = manifest.get("evidence")
    evidence = evidence if isinstance(evidence, Mapping) else {}
    rows = evidence.get("visual_classes")
    if rows is None:
        return {}
    if not isinstance(rows, list):
        raise MissionEvidenceError("manifest_invalid", "visual_classes must be an array")
    output: Dict[str, _VisualClass] = {}
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise MissionEvidenceError("manifest_invalid", f"visual_classes[{index}] is invalid")
        _require_exact_keys(
            f"visual_classes[{index}]",
            row,
            {"class_id", "kind", "max_bytes", "max_width", "max_height"},
        )
        class_id = _require_id(f"visual_classes[{index}].class_id", row.get("class_id"))
        if class_id in output:
            raise MissionEvidenceError("manifest_invalid", "duplicate visual class")
        kind = row.get("kind")
        if kind not in {"crop", "screenshot"}:
            raise MissionEvidenceError("manifest_invalid", "visual kind must be crop or screenshot")
        limits = []
        for key in ("max_bytes", "max_width", "max_height"):
            value = row.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise MissionEvidenceError("manifest_invalid", f"visual {key} must be positive")
            limits.append(value)
        if limits[0] > 16 * 1024 * 1024 or limits[1] > 8192 or limits[2] > 8192:
            raise MissionEvidenceError("manifest_invalid", "visual class limits exceed safety caps")
        output[class_id] = _VisualClass(class_id, str(kind), *limits)
    return output


def _inspect_png(data: bytes, registration: _VisualClass) -> list[str]:
    errors: list[str] = []
    if len(data) > registration.max_bytes:
        errors.append("visual_too_large")
    if not data.startswith(_PNG_SIGNATURE):
        return errors + ["visual_not_png"]
    offset = len(_PNG_SIGNATURE)
    chunks: list[bytes] = []
    width = height = 0
    saw_iend = False
    while offset < len(data):
        if offset + 12 > len(data):
            errors.append("png_truncated")
            break
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        kind = data[offset + 4 : offset + 8]
        end = offset + 12 + length
        if end > len(data):
            errors.append("png_truncated")
            break
        payload = data[offset + 8 : offset + 8 + length]
        expected_crc = struct.unpack(">I", data[offset + 8 + length : end])[0]
        actual_crc = zlib.crc32(kind + payload) & 0xFFFFFFFF
        if expected_crc != actual_crc:
            errors.append("png_crc_drift")
        if kind not in _PNG_ALLOWED_CHUNKS:
            errors.append("png_metadata_chunk")
        chunks.append(kind)
        if kind == b"IHDR":
            if len(payload) != 13 or len(chunks) != 1:
                errors.append("png_ihdr_invalid")
            else:
                width, height = struct.unpack(">II", payload[:8])
        if kind == b"IEND":
            saw_iend = True
            if end != len(data):
                errors.append("png_trailing_bytes")
            break
        offset = end
    if not saw_iend:
        errors.append("png_iend_missing")
    if not chunks or chunks[0] != b"IHDR" or b"IDAT" not in chunks:
        errors.append("png_structure_invalid")
    if width <= 0 or height <= 0:
        errors.append("png_dimensions_invalid")
    elif width > registration.max_width or height > registration.max_height:
        errors.append("png_dimensions_exceeded")
    return sorted(set(errors))


def _validate_exact_inventory(root: Path, indexed: Mapping[str, Mapping[str, Any]]) -> None:
    expected_files = set(indexed) | {"bundle.json", "bundle.json.sha256"}
    expected_directories = {Path(relative).parts[0] for relative in indexed if len(Path(relative).parts) == 2}
    actual_files: set[str] = set()
    actual_directories: set[str] = set()
    for child in root.iterdir():
        if child.is_symlink():
            raise MissionEvidenceError("unsafe_bundle_member", "bundle contains a symlink")
        if child.is_dir():
            if child.name not in {"checkpoints", "steps", "visual"}:
                raise MissionEvidenceError("extra_bundle_member", f"unexpected directory {child.name}")
            actual_directories.add(child.name)
            for nested in child.iterdir():
                if nested.is_symlink() or not nested.is_file():
                    raise MissionEvidenceError("unsafe_bundle_member", f"unsafe member {child.name}/{nested.name}")
                actual_files.add(f"{child.name}/{nested.name}")
        elif child.is_file():
            actual_files.add(child.name)
        else:
            raise MissionEvidenceError("unsafe_bundle_member", f"unsafe member {child.name}")
    if actual_directories != expected_directories:
        raise MissionEvidenceError(
            "bundle_inventory_drift",
            "bundle contains missing or extra directories",
            missing=sorted(expected_directories - actual_directories),
            extra=sorted(actual_directories - expected_directories),
        )
    if actual_files != expected_files:
        raise MissionEvidenceError(
            "bundle_inventory_drift",
            "bundle contains missing or extra files",
            missing=sorted(expected_files - actual_files),
            extra=sorted(actual_files - expected_files),
        )


def _validate_member_path(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise MissionEvidenceError("unsafe_member_path", "bundle member path is invalid")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts or "." in path.parts:
        raise MissionEvidenceError("unsafe_member_path", "bundle member path escapes the root")
    if len(path.parts) > 2:
        raise MissionEvidenceError("unsafe_member_path", "bundle member path is too deep")
    return value


def _canonical_json_bytes(value: Any) -> bytes:
    try:
        return (
            json.dumps(
                value,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise MissionEvidenceError("non_json_value", "proof value is not canonical JSON") from exc


def _decode_canonical_json(raw: bytes, label: str) -> Dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MissionEvidenceError("invalid_json", f"invalid JSON member {label}") from exc
    if not isinstance(value, dict):
        raise MissionEvidenceError("invalid_json", f"JSON member must be an object: {label}")
    if _canonical_json_bytes(value) != raw:
        raise MissionEvidenceError("noncanonical_json", f"JSON member is not canonical: {label}")
    return value


def _read_regular_bytes(path: Path, root: Path) -> bytes:
    try:
        root_resolved = root.resolve(strict=True)
        if path.is_symlink():
            raise MissionEvidenceError("unsafe_bundle_member", f"symlink refused: {path.name}")
        resolved = path.resolve(strict=True)
        resolved.relative_to(root_resolved)
        info = resolved.stat()
        if not stat.S_ISREG(info.st_mode):
            raise MissionEvidenceError("unsafe_bundle_member", f"not a regular file: {path.name}")
        return resolved.read_bytes()
    except MissionEvidenceError:
        raise
    except (OSError, ValueError) as exc:
        raise MissionEvidenceError(
            "missing_bundle_member", f"cannot read proof member {path.name}: {type(exc).__name__}"
        ) from exc


def _write_private_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(descriptor)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _atomic_replace_file(path: Path, data: bytes, *, mode: int) -> None:
    temporary = path.parent / f".{path.name}.tmp-{secrets.token_hex(8)}"
    _write_private_file(temporary, data)
    try:
        try:
            temporary.chmod(mode)
        except OSError:
            pass
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _make_private_directory(path: Path) -> None:
    path.mkdir(mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise MissionEvidenceError("unsafe_bundle_path", "proof directory is not a real directory")
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _require_real_directory(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_dir():
        raise MissionEvidenceError("unsafe_bundle_path", f"{label} must be a real directory")


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def _fsync_directory_tree(root: Path) -> None:
    for directory in sorted(
        (item for item in root.rglob("*") if item.is_dir()),
        key=lambda item: len(item.parts),
        reverse=True,
    ):
        _fsync_directory(directory)
    _fsync_directory(root)


def _remove_staging_tree(path: Path) -> None:
    if not path.exists() or path.is_symlink():
        return
    for child in sorted(path.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        try:
            if child.is_dir() and not child.is_symlink():
                child.rmdir()
            else:
                child.unlink()
        except OSError:
            pass
    try:
        path.rmdir()
    except OSError:
        pass


def _require_exact_keys(label: str, value: Mapping[str, Any], expected: set[str]) -> None:
    actual = set(value)
    if actual != expected:
        raise MissionEvidenceError(
            "field_set_drift",
            f"{label} fields differ from the schema",
            missing=sorted(expected - actual),
            extra=sorted(actual - expected),
        )


def _require_id(label: str, value: Any) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise MissionEvidenceError("invalid_identity", f"{label} has an invalid shape")
    return value


def _require_sha256(label: str, value: Any) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise MissionEvidenceError("invalid_sha256", f"{label} is not a lowercase SHA-256")
    return value


def _require_sequence(label: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MissionEvidenceError("invalid_sequence", f"{label} is invalid")
    return value


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_json(value: Any) -> str:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise MissionEvidenceError("non_json_value", "proof value is not canonical JSON") from exc
    return _sha256_bytes(encoded)
