"""Build and verify a deterministic per-user Windows companion package."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Tuple


PACKAGE_SCHEMA_VERSION = 1
PACKAGE_ROOT = "vtcu-windows-companion"
_FIXED_ZIP_TIME = (2020, 1, 1, 0, 0, 0)
_ASSET_NAMES = (
    "install.ps1",
    "uninstall.ps1",
    "README.md",
)
_MAX_FILES = 512
_MAX_FILE_BYTES = 32 * 1024 * 1024
_MAX_TOTAL_BYTES = 256 * 1024 * 1024
_WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}


class WindowsPackageError(ValueError):
    """A package build or verification refusal."""


@dataclass(frozen=True)
class WindowsPackageConfig:
    repo: Path
    output: Path
    version: str
    protocol: int = 11


def build_windows_companion_package(
    config: WindowsPackageConfig,
) -> Dict[str, Any]:
    """Create a deterministic archive containing the native companion app."""

    repo = config.repo.expanduser().resolve(strict=True)
    requested_output = config.output.expanduser()
    if requested_output.is_symlink():
        raise WindowsPackageError("package output must not be a symbolic link")
    output = requested_output.resolve(strict=False)
    if not config.version or any(char.isspace() for char in config.version):
        raise WindowsPackageError("version must be non-empty and contain no spaces")
    if config.protocol < 1:
        raise WindowsPackageError("protocol must be positive")
    sources = list(_package_sources(repo))
    if not sources:
        raise WindowsPackageError("package source set is empty")
    files: List[Dict[str, Any]] = []
    payloads: Dict[str, bytes] = {}
    for source, archive_path in sources:
        data = source.read_bytes()
        payloads[archive_path] = data
        files.append(
            {
                "path": archive_path,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    files.sort(key=lambda item: item["path"])
    manifest = {
        "schema_version": PACKAGE_SCHEMA_VERSION,
        "package": "vulcanstrace-windows-companion",
        "version": config.version,
        "protocol": int(config.protocol),
        "entrypoint": "app/src/__main__.py",
        "requirements": "app/requirements-windows-companion.txt",
        "install_scope": "per-user",
        "service_installed": False,
        "files": files,
    }
    manifest_bytes = (
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    manifest_path = f"{PACKAGE_ROOT}/manifest.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    temp_fd, temp_name = tempfile.mkstemp(
        prefix=f".{output.name}.", suffix=".tmp", dir=output.parent
    )
    os.close(temp_fd)
    temp = Path(temp_name)
    try:
        with zipfile.ZipFile(
            temp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as archive:
            _write_zip_member(archive, manifest_path, manifest_bytes)
            for archive_path in sorted(payloads):
                _write_zip_member(
                    archive,
                    f"{PACKAGE_ROOT}/{archive_path}",
                    payloads[archive_path],
                )
        temp.replace(output)
    finally:
        if temp.exists():
            temp.unlink()
    receipt = verify_windows_companion_package(output)
    return {
        "status": "built",
        "path": str(output),
        "bytes": output.stat().st_size,
        "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "version": config.version,
        "protocol": config.protocol,
        "file_count": len(files),
        "verified": receipt["verified"],
    }


def verify_windows_companion_package(path: str | Path) -> Dict[str, Any]:
    """Verify archive structure, manifest closure, sizes, and every digest."""

    archive_path = Path(path).expanduser().resolve(strict=True)
    try:
        with zipfile.ZipFile(archive_path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > _MAX_FILES + 1:
                raise WindowsPackageError("archive contains too many members")
            if sum(info.file_size for info in infos) > _MAX_TOTAL_BYTES:
                raise WindowsPackageError("archive expands beyond the size limit")
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                raise WindowsPackageError("archive contains duplicate member names")
            for info in infos:
                _validate_member(info)
            manifest_name = f"{PACKAGE_ROOT}/manifest.json"
            if manifest_name not in names:
                raise WindowsPackageError("archive is missing manifest.json")
            manifest_bytes = archive.read(manifest_name)
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            _validate_manifest(manifest)
            expected_names = {manifest_name} | {
                f"{PACKAGE_ROOT}/{item['path']}" for item in manifest["files"]
            }
            if set(names) != expected_names:
                missing = sorted(expected_names - set(names))
                extra = sorted(set(names) - expected_names)
                raise WindowsPackageError(
                    f"archive/manifest closure mismatch missing={missing} extra={extra}"
                )
            for item in manifest["files"]:
                name = f"{PACKAGE_ROOT}/{item['path']}"
                data = archive.read(name)
                if len(data) != item["bytes"]:
                    raise WindowsPackageError(f"size mismatch for {item['path']}")
                if hashlib.sha256(data).hexdigest() != item["sha256"]:
                    raise WindowsPackageError(f"digest mismatch for {item['path']}")
    except (OSError, zipfile.BadZipFile, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WindowsPackageError(f"invalid Windows companion package: {exc}") from exc
    return {
        "status": "verified",
        "verified": True,
        "path": str(archive_path),
        "bytes": archive_path.stat().st_size,
        "sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest(),
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "version": manifest["version"],
        "protocol": manifest["protocol"],
        "file_count": len(manifest["files"]),
        "install_scope": manifest["install_scope"],
        "service_installed": manifest["service_installed"],
    }


def _package_sources(repo: Path) -> Iterable[Tuple[Path, str]]:
    src_root = repo / "src"
    if not src_root.is_dir():
        raise WindowsPackageError("repository is missing src/")
    for source in sorted(src_root.rglob("*.py")):
        if "__pycache__" in source.parts:
            continue
        if source.is_symlink():
            raise WindowsPackageError(f"package source is a symlink: {source}")
        relative = source.relative_to(repo).as_posix()
        yield source, f"app/{relative}"
    requirements = repo / "requirements-windows-companion.txt"
    if not requirements.is_file() or requirements.is_symlink():
        raise WindowsPackageError("repository is missing companion requirements")
    yield requirements, "app/requirements-windows-companion.txt"
    asset_root = repo / "packaging" / "windows-companion"
    for name in _ASSET_NAMES:
        source = asset_root / name
        if not source.is_file() or source.is_symlink():
            raise WindowsPackageError(f"package asset is missing: {source}")
        yield source, name


def _write_zip_member(archive: zipfile.ZipFile, name: str, data: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=_FIXED_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = (0o100644 & 0xFFFF) << 16
    archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def _validate_member(info: zipfile.ZipInfo) -> None:
    value = PurePosixPath(info.filename)
    if value.is_absolute() or ".." in value.parts:
        raise WindowsPackageError(f"unsafe archive member: {info.filename}")
    if not value.parts or value.parts[0] != PACKAGE_ROOT:
        raise WindowsPackageError(f"member escapes package root: {info.filename}")
    if info.is_dir() or info.file_size > _MAX_FILE_BYTES:
        raise WindowsPackageError(f"invalid archive member size: {info.filename}")
    mode = info.external_attr >> 16
    if mode and stat.S_ISLNK(mode):
        raise WindowsPackageError(f"symlink archive member refused: {info.filename}")


def _validate_manifest(value: Any) -> None:
    if not isinstance(value, dict):
        raise WindowsPackageError("manifest must be an object")
    if value.get("schema_version") != PACKAGE_SCHEMA_VERSION:
        raise WindowsPackageError("unsupported package manifest schema")
    if value.get("package") != "vulcanstrace-windows-companion":
        raise WindowsPackageError("unexpected package identity")
    if not isinstance(value.get("version"), str) or not value["version"]:
        raise WindowsPackageError("manifest version is missing")
    if not isinstance(value.get("protocol"), int) or value["protocol"] < 1:
        raise WindowsPackageError("manifest protocol is invalid")
    if value.get("entrypoint") != "app/src/__main__.py":
        raise WindowsPackageError("manifest entrypoint is invalid")
    if value.get("install_scope") != "per-user" or value.get("service_installed") is not False:
        raise WindowsPackageError("package widens its registered installation scope")
    files = value.get("files")
    if not isinstance(files, list) or not files or len(files) > _MAX_FILES:
        raise WindowsPackageError("manifest file list is invalid")
    paths = []
    total_bytes = 0
    for item in files:
        if not isinstance(item, dict):
            raise WindowsPackageError("manifest file entry must be an object")
        path = item.get("path")
        if not isinstance(path, str) or not path:
            raise WindowsPackageError("manifest file path is invalid")
        pure = PurePosixPath(path)
        if pure.is_absolute() or ".." in pure.parts:
            raise WindowsPackageError(f"unsafe manifest path: {path}")
        _validate_windows_relative_path(pure)
        if (
            not isinstance(item.get("bytes"), int)
            or item["bytes"] < 0
            or item["bytes"] > _MAX_FILE_BYTES
        ):
            raise WindowsPackageError(f"invalid size for {path}")
        total_bytes += item["bytes"]
        digest = item.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            raise WindowsPackageError(f"invalid digest for {path}")
        paths.append(path)
    if total_bytes > _MAX_TOTAL_BYTES:
        raise WindowsPackageError("manifest payload exceeds the size limit")
    if len(paths) != len({path.casefold() for path in paths}):
        raise WindowsPackageError("manifest contains duplicate paths")
    required = {
        "app/src/__main__.py",
        "app/requirements-windows-companion.txt",
        "install.ps1",
        "uninstall.ps1",
        "README.md",
    }
    if not required.issubset(paths):
        raise WindowsPackageError(
            f"manifest is missing required files: {sorted(required - set(paths))}"
        )


def _validate_windows_relative_path(path: PurePosixPath) -> None:
    invalid = re.compile(r'[<>:"\\|?*]')
    for component in path.parts:
        if (
            not component
            or any(ord(char) < 32 for char in component)
            or component.endswith((" ", "."))
            or invalid.search(component)
            or component.split(".", 1)[0].upper() in _WINDOWS_RESERVED
        ):
            raise WindowsPackageError(
                f"manifest path is unsafe on Windows: {path.as_posix()}"
            )


__all__ = [
    "PACKAGE_SCHEMA_VERSION",
    "WindowsPackageConfig",
    "WindowsPackageError",
    "build_windows_companion_package",
    "verify_windows_companion_package",
]
