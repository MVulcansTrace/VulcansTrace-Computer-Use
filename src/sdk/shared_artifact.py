"""Fail-closed identity checks for files shared between WSL and Windows.

This module does not copy, launch, or open files.  It turns one regular file
below a WSL drive mount (``/mnt/<drive>/...``) into a tamper-evident receipt
and the corresponding Windows path.  The federated router composes that
receipt with the existing WSLg ``export_completed`` and Windows semantic
observation receipts.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat as stat_module
from pathlib import Path, PureWindowsPath
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple


class SharedArtifactError(ValueError):
    """A stable, machine-readable shared-artifact refusal."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


def inspect_shared_artifact(
    path: str,
    *,
    shared_root: str | Path = "/mnt",
    expected_signature: Optional[Tuple[int, int]] = None,
    expected_identity: Optional[Tuple[int, int]] = None,
    expected_sha256: Optional[str] = None,
    format_name: Optional[str] = None,
    fields: Optional[Sequence[str]] = None,
    values: Optional[Mapping[str, Any]] = None,
    verification_token: Optional[str] = None,
    max_bytes: int = 16 * 1024 * 1024,
) -> Dict[str, Any]:
    """Inspect one shared file without following ambiguous identities.

    ``path`` may be absolute or shared-root-relative.  Relative paths are
    resolved beneath ``shared_root`` before component and containment checks;
    this keeps durable mission manifests free of private absolute paths.
    ``expected_signature`` is ``(size, mtime_ns)`` from the WSLg
    ``export_completed`` receipt.  The file is read only when that signature
    still matches, and a second stat after hashing must remain identical.
    """

    if not isinstance(path, str) or not path.strip():
        raise SharedArtifactError(
            "invalid_path", "shared artifact path must be a non-empty string"
        )
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise SharedArtifactError(
            "invalid_limit", "max_bytes must be a positive integer"
        )

    root = Path(shared_root).expanduser().resolve(strict=True)
    requested = Path(path).expanduser()
    if not requested.is_absolute():
        parts = requested.parts
        if (
            not parts
            or len(parts[0]) != 1
            or not parts[0].isascii()
            or not parts[0].isalpha()
        ):
            raise SharedArtifactError(
                "unshared_path",
                "relative artifact must begin with one single-letter drive directory",
                path=path,
                shared_root=str(root),
            )
    candidate = requested if requested.is_absolute() else root / requested
    _refuse_symlink_components(candidate)
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise SharedArtifactError(
            "missing_file", "shared artifact does not exist", path=str(candidate)
        ) from exc
    try:
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise SharedArtifactError(
            "unshared_path",
            "artifact must be below a /mnt/<drive> shared filesystem",
            path=str(resolved),
            shared_root=str(root),
        ) from exc
    parts = relative.parts
    if not parts or len(parts[0]) != 1 or not parts[0].isascii() or not parts[0].isalpha():
        raise SharedArtifactError(
            "unshared_path",
            "artifact must be below a single-letter /mnt/<drive> mount",
            path=str(resolved),
            shared_root=str(root),
        )

    before = _regular_file_stat(resolved)
    signature = (int(before.st_size), int(before.st_mtime_ns))
    identity = (int(before.st_dev), int(before.st_ino))
    if expected_identity is not None and identity != tuple(expected_identity):
        raise SharedArtifactError(
            "identity_changed",
            "artifact file identity changed after completion was observed",
            expected={
                "device": int(expected_identity[0]),
                "inode": int(expected_identity[1]),
            },
            actual={"device": identity[0], "inode": identity[1]},
        )
    if expected_signature is not None and signature != tuple(expected_signature):
        raise SharedArtifactError(
            "signature_changed",
            "artifact changed after export completion was observed",
            expected={
                "size": int(expected_signature[0]),
                "mtime_ns": int(expected_signature[1]),
            },
            actual={"size": signature[0], "mtime_ns": signature[1]},
        )
    if signature[0] > max_bytes:
        raise SharedArtifactError(
            "file_too_large",
            "artifact exceeds the registered read limit",
            size=signature[0],
            max_bytes=max_bytes,
        )

    try:
        data = resolved.read_bytes()
    except OSError as exc:
        raise SharedArtifactError(
            "read_failed", "shared artifact could not be read", path=str(resolved)
        ) from exc
    after = _regular_file_stat(resolved)
    after_signature = (int(after.st_size), int(after.st_mtime_ns))
    after_identity = (int(after.st_dev), int(after.st_ino))
    if (
        after_signature != signature
        or after_identity != identity
        or int(after.st_ctime_ns) != int(before.st_ctime_ns)
        or len(data) != signature[0]
    ):
        raise SharedArtifactError(
            "signature_changed",
            "artifact changed while its identity was being computed",
            before={"size": signature[0], "mtime_ns": signature[1]},
            after={
                "size": after_signature[0],
                "mtime_ns": after_signature[1],
                "device": after_identity[0],
                "inode": after_identity[1],
            },
        )

    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None and digest != str(expected_sha256).casefold():
        raise SharedArtifactError(
            "hash_changed",
            "artifact bytes no longer match the registered SHA-256",
            expected_sha256=str(expected_sha256),
            actual_sha256=digest,
        )

    content = _inspect_content(
        data,
        resolved,
        format_name=format_name,
        fields=fields,
        values=values,
        verification_token=verification_token,
    )
    drive = parts[0].upper()
    windows_path = str(PureWindowsPath(f"{drive}:\\", *parts[1:]))
    return {
        "wsl_path": str(resolved),
        "windows_path": windows_path,
        "mount": f"/mnt/{parts[0].casefold()}",
        "size": signature[0],
        "mtime_ns": signature[1],
        "sha256": digest,
        "format": content["format"],
        "content": content,
    }


def _refuse_symlink_components(path: Path) -> None:
    current = path
    while True:
        try:
            if current.is_symlink():
                raise SharedArtifactError(
                    "symlink_refused",
                    "shared artifact paths may not contain symlinks",
                    component=str(current),
                )
        except OSError as exc:
            raise SharedArtifactError(
                "stat_failed", "shared artifact path could not be inspected"
            ) from exc
        if current.parent == current:
            break
        current = current.parent


def _regular_file_stat(path: Path) -> os.stat_result:
    try:
        value = path.stat()
    except OSError as exc:
        raise SharedArtifactError(
            "stat_failed", "shared artifact could not be inspected", path=str(path)
        ) from exc
    if not stat_module.S_ISREG(value.st_mode):
        raise SharedArtifactError(
            "not_regular_file", "shared artifact must be a regular file", path=str(path)
        )
    return value


def _inspect_content(
    data: bytes,
    path: Path,
    *,
    format_name: Optional[str],
    fields: Optional[Sequence[str]],
    values: Optional[Mapping[str, Any]],
    verification_token: Optional[str],
) -> Dict[str, Any]:
    fmt = str(format_name or path.suffix.lstrip(".") or "text").casefold()
    if fmt not in {"json", "stix", "misp", "text", "txt"}:
        raise SharedArtifactError(
            "unsupported_format", f"unsupported shared artifact format {fmt!r}"
        )
    if fields is not None and (
        not isinstance(fields, (list, tuple))
        or any(not isinstance(item, str) or not item for item in fields)
    ):
        raise SharedArtifactError(
            "invalid_content_spec", "fields must contain non-empty dotted paths"
        )
    if values is not None and not isinstance(values, Mapping):
        raise SharedArtifactError(
            "invalid_content_spec", "values must map dotted paths to literals"
        )
    if verification_token is not None and (
        not isinstance(verification_token, str) or not verification_token
    ):
        raise SharedArtifactError(
            "invalid_content_spec", "verification_token must be a non-empty string"
        )

    text: Optional[str] = None
    document: Any = None
    observed: Dict[str, Any] = {}
    if fmt in {"json", "stix", "misp"}:
        try:
            text = data.decode("utf-8")
            document = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SharedArtifactError(
                "invalid_content", f"artifact is not valid {fmt} JSON"
            ) from exc
        if fmt == "stix" and not (
            isinstance(document, dict)
            and document.get("type") == "bundle"
            and isinstance(document.get("objects"), list)
        ):
            raise SharedArtifactError(
                "invalid_content", "artifact is not a STIX bundle"
            )
        if fmt == "misp" and not (
            isinstance(document, dict)
            and isinstance(document.get("Event", document), dict)
        ):
            raise SharedArtifactError(
                "invalid_content", "artifact is not a MISP document"
            )
        for dotted in fields or ():
            observed[str(dotted)] = _json_path(document, str(dotted))
        for dotted, expected in (values or {}).items():
            actual = _json_path(document, str(dotted))
            observed[str(dotted)] = actual
            if actual != expected:
                raise SharedArtifactError(
                    "content_mismatch",
                    f"artifact field {dotted!r} did not match",
                    field=str(dotted),
                    expected=expected,
                    actual=actual,
                )
    elif not data.strip():
        raise SharedArtifactError("invalid_content", "text artifact is empty")

    if verification_token is not None:
        if text is None:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SharedArtifactError(
                    "invalid_content", "verification token requires UTF-8 content"
                ) from exc
        if verification_token not in text:
            raise SharedArtifactError(
                "content_mismatch",
                "verification token is not present in the artifact",
                verification_token=verification_token,
            )

    return {
        "format": "text" if fmt == "txt" else fmt,
        "valid": True,
        "fields": observed,
        **(
            {"verification_token": verification_token}
            if verification_token is not None
            else {}
        ),
    }


def _json_path(document: object, dotted: str) -> object:
    if not dotted:
        raise SharedArtifactError(
            "invalid_content_spec", "JSON field paths must not be empty"
        )
    value: object = document
    try:
        for segment in dotted.split("."):
            if segment == "length":
                if not isinstance(value, (Mapping, list, tuple, str)):
                    raise TypeError("value has no length")
                value = len(value)
            elif isinstance(value, list):
                value = value[int(segment)]
            elif isinstance(value, Mapping):
                value = value[segment]
            else:
                raise TypeError("value is not indexable")
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise SharedArtifactError(
            "missing_field", f"artifact field {dotted!r} is missing", field=dotted
        ) from exc
    return value


__all__ = ["SharedArtifactError", "inspect_shared_artifact"]
