"""Fail-closed file and clipboard delivery across the WSLg/Windows boundary.

File delivery publishes through a same-directory hard link, so a consumer
never observes a partially copied final path and an existing destination is
never overwritten.  Clipboard delivery retains the previous text only in
process memory, verifies the delivered bytes, and can restore the prior value
only while the delivered value is still current.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import stat as stat_module
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, Dict, Optional, Protocol, Tuple

from ..platform import authority


class TransferError(ValueError):
    """A stable, machine-readable transfer refusal."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


@dataclass(frozen=True)
class ClipboardSnapshot:
    """One in-memory clipboard snapshot; raw text is never serialized."""

    format: str
    text: Optional[str] = None
    formats: Tuple[str, ...] = ()

    def metadata(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "format": self.format,
            "restorable": self.format in {"empty", "text/plain"},
        }
        if self.formats:
            result["formats"] = list(self.formats[:8])
        if self.format == "text/plain" and self.text is not None:
            encoded = self.text.encode("utf-8")
            result.update(
                length=len(self.text),
                bytes=len(encoded),
                sha256=hashlib.sha256(encoded).hexdigest(),
            )
        return result


class ClipboardBridge(Protocol):
    def read(self, platform: str) -> ClipboardSnapshot: ...
    def write(self, platform: str, text: str) -> None: ...
    def clear(self, platform: str) -> None: ...


class SystemClipboardBridge:
    """Native X11 and Windows clipboard adapter reached from WSL."""

    _TEXT_TARGETS = {
        "UTF8_STRING",
        "STRING",
        "TEXT",
        "COMPOUND_TEXT",
        "text/plain",
    }

    def __init__(self, *, timeout: float = 5.0) -> None:
        self.timeout = float(timeout)

    def read(self, platform: str) -> ClipboardSnapshot:
        if platform == "wslg":
            return self._read_wslg()
        if platform == "windows":
            return self._read_windows()
        raise TransferError("invalid_platform", f"unknown clipboard platform {platform!r}")

    def write(self, platform: str, text: str) -> None:
        # Writing the shared clipboard is an effect and acquires a resource:
        # it runs only inside an admitted operation that lists
        # clipboard.write, records the value as material, and takes
        # ownership of ``clipboard:clipboard`` so a later cleanup can prove
        # it. Outside an admitted operation this refuses before any
        # subprocess runs.
        if platform not in ("wslg", "windows"):
            raise TransferError("invalid_platform", f"unknown clipboard platform {platform!r}")
        with authority.effect(authority.CLIPBOARD_WRITE,
                              detail=f"clipboard bridge {platform}",
                              material={"text": text}) as permit:
            if platform == "wslg":
                self._write_wslg(text)
            else:
                self._write_windows(text)
            permit.acquired("clipboard", "clipboard", state=text)

    def clear(self, platform: str) -> None:
        # Clearing is a cleanup of the value THIS operation wrote earlier
        # (its bridge.write took ownership of clipboard:clipboard): it is
        # admitted only while that ownership is intact and the clipboard
        # still holds what we left in it (or nothing). The sink reads the
        # current state when it can - a value another actor wrote withholds
        # the cleanup - and the release is recorded only once the clear
        # actually ran.
        if platform not in ("wslg", "windows"):
            raise TransferError("invalid_platform", f"unknown clipboard platform {platform!r}")
        with authority.effect(authority.CLIPBOARD_RESTORE, role=authority.CLEANUP,
                              cleanup_of="clipboard",
                              current_state=self._current_state(platform)) as permit:
            if platform == "windows":
                script = (
                    "$ErrorActionPreference='Stop';"
                    "Add-Type -AssemblyName System.Windows.Forms;"
                    "[System.Windows.Forms.Clipboard]::Clear()"
                )
                self._powershell(script)
            else:
                self.write(platform, "")
            permit.released()

    def _current_state(self, platform: str) -> Any:
        """The clipboard's present state as the cleanup guard compares it.
        The read is worth a subprocess only when this execution actually
        owns a clipboard value; otherwise the guard withholds the cleanup
        regardless. A read that fails, or a WSLg "empty" that the X server
        does not confirm as unowned, is presented as
        :func:`authority.ownership_unknown` - the guard then withholds:
        inability to prove ownership is not proof of ownership."""
        if not authority.owned_resources("clipboard"):
            return authority.ownership_unknown("this execution owns no clipboard value")
        try:
            snapshot = self.read(platform)
        except (TransferError, OSError, subprocess.SubprocessError) as exc:
            return authority.ownership_unknown(f"clipboard read failed: {type(exc).__name__}")
        if snapshot.format == "empty":
            if platform == "windows":
                # The PowerShell receipt reports an empty data object
                # positively (``$null -eq GetDataObject()``).
                return authority.resource_unowned()
            from ..backends.linux._helpers import _x11_clipboard_has_owner

            if _x11_clipboard_has_owner() is False:
                return authority.resource_unowned()
            return authority.ownership_unknown("xclip reported no targets and the selection owner is unknown")
        if snapshot.format == "text/plain":
            return snapshot.text
        # A non-text clipboard is by definition not the text we wrote.
        return {"format": snapshot.format, "formats": list(snapshot.formats)}

    def _read_wslg(self) -> ClipboardSnapshot:
        executable = shutil.which("xclip")
        if executable is None:
            raise TransferError("clipboard_unavailable", "xclip is not installed")
        targets = subprocess.run(
            [executable, "-selection", "clipboard", "-t", "TARGETS", "-o"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=self.timeout,
        )
        if targets.returncode != 0:
            return ClipboardSnapshot(format="empty")
        offered = tuple(
            line.strip() for line in targets.stdout.splitlines() if line.strip()
        )
        if not any(
            item in self._TEXT_TARGETS or item.startswith("text/")
            for item in offered
        ):
            return ClipboardSnapshot(format="non-text", formats=offered)
        content = subprocess.run(
            [executable, "-selection", "clipboard", "-o"],
            capture_output=True,
            text=True,
            errors="strict",
            timeout=self.timeout,
        )
        if content.returncode != 0:
            raise TransferError(
                "clipboard_unavailable", "WSLg clipboard text could not be read"
            )
        return ClipboardSnapshot(format="text/plain", text=content.stdout, formats=offered)

    def _write_wslg(self, text: str) -> None:
        executable = shutil.which("xclip")
        if executable is None:
            raise TransferError("clipboard_unavailable", "xclip is not installed")
        try:
            proc = subprocess.Popen(
                [executable, "-selection", "clipboard"],
                stdin=subprocess.PIPE,
                text=True,
            )
            if proc.stdin is None:
                raise OSError("xclip stdin is unavailable")
            proc.stdin.write(text)
            proc.stdin.close()
        except OSError as exc:
            raise TransferError(
                "clipboard_write_failed", "WSLg clipboard could not be written"
            ) from exc

    def _read_windows(self) -> ClipboardSnapshot:
        script = (
            "$ErrorActionPreference='Stop';"
            "Add-Type -AssemblyName System.Windows.Forms;"
            "$o=[System.Windows.Forms.Clipboard]::GetDataObject();"
            "if($null -eq $o){$r=@{format='empty';formats=@()}}else{"
            "$f=@($o.GetFormats());"
            "if([System.Windows.Forms.Clipboard]::ContainsText()){"
            "$t=[System.Windows.Forms.Clipboard]::GetText();"
            "$b=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t));"
            "$r=@{format='text/plain';formats=$f;text_b64=$b}"
            "}elseif($f.Count -eq 0){$r=@{format='empty';formats=@()}}else{"
            "$r=@{format='non-text';formats=$f}}};"
            "$r|ConvertTo-Json -Compress"
        )
        output = self._powershell(script)
        try:
            value = json.loads(output)
            fmt = str(value["format"])
            formats = tuple(str(item) for item in value.get("formats") or ())
            text = None
            if fmt == "text/plain":
                text = base64.b64decode(
                    value["text_b64"], validate=True
                ).decode("utf-8")
            return ClipboardSnapshot(format=fmt, text=text, formats=formats)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise TransferError(
                "clipboard_unavailable", "Windows clipboard returned an invalid receipt"
            ) from exc

    def _write_windows(self, text: str) -> None:
        script = (
            "$ErrorActionPreference='Stop';"
            "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);"
            "Add-Type -AssemblyName System.Windows.Forms;"
            "$t=[Console]::In.ReadToEnd();"
            "[System.Windows.Forms.Clipboard]::SetText($t)"
        )
        self._powershell(script, input_bytes=text.encode("utf-8"))

    def _powershell(self, script: str, *, input_bytes: Optional[bytes] = None) -> str:
        executable = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
        if executable is None:
            raise TransferError(
                "clipboard_unavailable", "Windows PowerShell is not reachable from WSL"
            )
        try:
            result = subprocess.run(
                [executable, "-NoProfile", "-NonInteractive", "-STA", "-Command", script],
                input=input_bytes,
                capture_output=True,
                timeout=self.timeout,
                check=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise TransferError(
                "clipboard_unavailable", "Windows clipboard operation failed"
            ) from exc
        return result.stdout.decode("utf-8-sig", errors="strict").strip()


def transfer_file(
    source_path: str,
    destination_path: str,
    *,
    shared_root: str | Path = "/mnt",
    max_bytes: int = 64 * 1024 * 1024,
) -> Dict[str, Any]:
    """Atomically publish one Linux file below ``/mnt/<drive>``.

    The destination parent must already exist.  Existing destinations are
    refused; callers use unique paths rather than relying on destructive
    replacement semantics.
    """

    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise TransferError("invalid_limit", "max_bytes must be a positive integer")
    source = _resolve_source(source_path)
    destination, windows_path = _resolve_destination(destination_path, shared_root)
    if destination.exists() or destination.is_symlink():
        raise TransferError(
            "destination_exists",
            "transactional transfer never overwrites an existing destination",
            destination=str(destination),
        )

    source_fd = -1
    temp_fd = -1
    temp_path = destination.parent / (
        f".{destination.name}.vtcu-{secrets.token_hex(8)}.tmp"
    )
    published = False
    digest = hashlib.sha256()
    try:
        source_fd = _open_no_follow(source, os.O_RDONLY)
        before = os.fstat(source_fd)
        if not stat_module.S_ISREG(before.st_mode):
            raise TransferError("not_regular_file", "transfer source must be a regular file")
        if before.st_size > max_bytes:
            raise TransferError(
                "file_too_large",
                "transfer source exceeds the configured limit",
                size=int(before.st_size),
                max_bytes=max_bytes,
            )
        temp_fd = _open_no_follow(
            temp_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            mode=0o600,
        )
        copied = 0
        while True:
            chunk = os.read(source_fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            copied += len(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(temp_fd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
        os.fsync(temp_fd)
        after = os.fstat(source_fd)
        if _file_identity(before) != _file_identity(after) or copied != before.st_size:
            raise TransferError(
                "source_changed", "transfer source changed while it was being copied"
            )
        os.close(temp_fd)
        temp_fd = -1
        try:
            os.link(temp_path, destination, follow_symlinks=False)
        except FileExistsError as exc:
            raise TransferError(
                "destination_exists",
                "destination appeared before atomic publication",
                destination=str(destination),
            ) from exc
        except OSError as exc:
            raise TransferError(
                "atomic_publish_failed",
                "destination filesystem cannot publish the transfer atomically",
                destination=str(destination),
            ) from exc
        published = True
        os.unlink(temp_path)
        _fsync_directory(destination.parent)

        expected_hash = digest.hexdigest()
        delivered_hash, delivered_stat = _hash_regular_file(destination, max_bytes)
        if delivered_hash != expected_hash or delivered_stat.st_size != copied:
            try:
                destination.unlink()
            except OSError:
                pass
            raise TransferError(
                "postcondition_failed",
                "published destination did not match the source bytes",
            )
        return {
            "status": "delivered",
            "source_path": str(source),
            "destination_path": str(destination),
            "windows_path": windows_path,
            "bytes": copied,
            "sha256": expected_hash,
            "destination_mtime_ns": int(delivered_stat.st_mtime_ns),
            "destination_identity": {
                "device": int(delivered_stat.st_dev),
                "inode": int(delivered_stat.st_ino),
            },
            "same_content": True,
            "atomic": True,
            "overwrote": False,
        }
    except TransferError:
        raise
    except OSError as exc:
        raise TransferError("copy_failed", "transactional file transfer failed") from exc
    finally:
        if source_fd >= 0:
            os.close(source_fd)
        if temp_fd >= 0:
            os.close(temp_fd)
        if temp_path.exists() or temp_path.is_symlink():
            try:
                temp_path.unlink()
            except OSError:
                pass
        if published and destination.exists():
            # A successfully verified destination remains.  Failed
            # postconditions remove it above before this branch is reached.
            pass


def inspect_transferred_file(
    receipt: Dict[str, Any], *, max_bytes: int = 64 * 1024 * 1024
) -> Dict[str, Any]:
    """Re-verify a delivered destination without trusting cached metadata."""

    path = Path(str(receipt.get("destination_path") or ""))
    digest, value = _hash_regular_file(path, max_bytes)
    expected_hash = str(receipt.get("sha256") or "")
    expected_size = int(receipt.get("bytes", -1))
    expected_identity = receipt.get("destination_identity") or {}
    current_identity = {
        "device": int(value.st_dev),
        "inode": int(value.st_ino),
    }
    unchanged = (
        digest == expected_hash
        and value.st_size == expected_size
        and current_identity == expected_identity
    )
    return {
        "status": "unchanged" if unchanged else "changed",
        "unchanged": unchanged,
        "destination_path": str(path),
        "bytes": int(value.st_size),
        "sha256": digest,
        "expected_bytes": expected_size,
        "expected_sha256": expected_hash,
        "destination_identity": current_identity,
        "expected_destination_identity": expected_identity,
    }


def clipboard_digest(text: str) -> Dict[str, Any]:
    encoded = text.encode("utf-8")
    return {
        "length": len(text),
        "bytes": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }


def deliver_clipboard(
    bridge: ClipboardBridge,
    platform: str,
    text: str,
    *,
    max_bytes: int = 1024 * 1024,
) -> Tuple[Dict[str, Any], ClipboardSnapshot]:
    """Write and verify text while retaining a rollback snapshot in memory."""

    if platform not in {"wslg", "windows"}:
        raise TransferError("invalid_platform", "clipboard platform must be wslg or windows")
    if not isinstance(text, str):
        raise TransferError("invalid_content", "clipboard_content must be text")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise TransferError("invalid_limit", "max_bytes must be a positive integer")
    content = clipboard_digest(text)
    if content["bytes"] > max_bytes:
        raise TransferError(
            "clipboard_too_large",
            "clipboard payload exceeds the configured limit",
            bytes=content["bytes"],
            max_bytes=max_bytes,
        )
    previous = bridge.read(platform)
    if previous.format not in {"empty", "text/plain"}:
        raise TransferError(
            "clipboard_not_restorable",
            "destination clipboard is non-text and cannot be restored safely",
            previous=previous.metadata(),
        )
    try:
        bridge.write(platform, text)
        observed = bridge.read(platform)
        if observed.format != "text/plain" or observed.text != text:
            raise TransferError(
                "clipboard_postcondition_failed",
                "destination clipboard did not retain the delivered text",
                observed=observed.metadata(),
            )
    except Exception as exc:
        rollback_error: Optional[Exception] = None
        try:
            _restore_snapshot(bridge, platform, previous)
            restored = bridge.read(platform)
            if not _snapshot_matches(previous, restored):
                raise TransferError(
                    "clipboard_rollback_failed",
                    "previous clipboard state could not be verified",
                )
        except Exception as rollback_exc:
            rollback_error = rollback_exc
        if rollback_error is not None:
            raise TransferError(
                "clipboard_rollback_failed",
                "clipboard delivery failed and the previous value could not be restored",
                delivery_error=type(exc).__name__,
                rollback_error=type(rollback_error).__name__,
            ) from exc
        if isinstance(exc, TransferError):
            raise
        raise TransferError(
            "clipboard_write_failed",
            "clipboard delivery failed; the previous value was restored",
        ) from exc
    return (
        {
            "status": "delivered",
            "platform": platform,
            "content": content,
            "previous": previous.metadata(),
            "verified": True,
            "raw_content_persisted": False,
        },
        previous,
    )


def restore_clipboard(
    bridge: ClipboardBridge,
    platform: str,
    previous: ClipboardSnapshot,
    delivered_sha256: str,
) -> Dict[str, Any]:
    """Restore only if no user/application replaced the delivered value."""

    current = bridge.read(platform)
    current_hash = (
        clipboard_digest(current.text)["sha256"]
        if current.format == "text/plain" and current.text is not None
        else None
    )
    if current_hash != delivered_sha256:
        raise TransferError(
            "clipboard_changed",
            "clipboard changed after delivery; refusing to overwrite the newer value",
            current=current.metadata(),
        )
    _restore_snapshot(bridge, platform, previous)
    observed = bridge.read(platform)
    if not _snapshot_matches(previous, observed):
        raise TransferError(
            "clipboard_restore_failed", "clipboard restoration could not be verified"
        )
    return {
        "status": "restored",
        "platform": platform,
        "restored": True,
        "current": observed.metadata(),
        "raw_content_persisted": False,
    }


def _restore_snapshot(
    bridge: ClipboardBridge, platform: str, snapshot: ClipboardSnapshot
) -> None:
    if snapshot.format == "empty":
        bridge.clear(platform)
    elif snapshot.format == "text/plain" and snapshot.text is not None:
        bridge.write(platform, snapshot.text)
    else:
        raise TransferError(
            "clipboard_not_restorable", "clipboard snapshot cannot be restored"
        )


def _snapshot_matches(
    expected: ClipboardSnapshot, observed: ClipboardSnapshot
) -> bool:
    if expected.format == "empty":
        return observed.format == "empty" or (
            observed.format == "text/plain" and observed.text == ""
        )
    return (
        expected.format == "text/plain"
        and observed.format == "text/plain"
        and observed.text == expected.text
    )


def _resolve_source(value: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise TransferError("invalid_path", "source_path must be a non-empty string")
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise TransferError("invalid_path", "source_path must be absolute")
    _refuse_symlinks(path)
    try:
        return path.resolve(strict=True)
    except OSError as exc:
        raise TransferError("source_missing", "transfer source does not exist") from exc


def _resolve_destination(value: str, shared_root: str | Path) -> Tuple[Path, str]:
    if not isinstance(value, str) or not value.strip():
        raise TransferError("invalid_path", "destination_path must be a non-empty string")
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise TransferError("invalid_path", "destination_path must be absolute")
    _refuse_symlinks(path)
    if not path.parent.exists():
        raise TransferError(
            "destination_parent_missing",
            "destination parent must already exist",
            parent=str(path.parent),
        )
    root = Path(shared_root).expanduser().resolve(strict=True)
    parent = path.parent.resolve(strict=True)
    candidate = parent / path.name
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise TransferError(
            "unshared_destination",
            "destination must be below a /mnt/<drive> shared filesystem",
        ) from exc
    parts = relative.parts
    if not parts or len(parts[0]) != 1 or not parts[0].isascii() or not parts[0].isalpha():
        raise TransferError(
            "unshared_destination",
            "destination must be below a single-letter /mnt/<drive> mount",
        )
    windows_path = str(PureWindowsPath(f"{parts[0].upper()}:\\", *parts[1:]))
    return candidate, windows_path


def _refuse_symlinks(path: Path) -> None:
    current = path
    while True:
        try:
            if current.is_symlink():
                raise TransferError(
                    "symlink_refused",
                    "transfer paths may not contain symlinks",
                    component=str(current),
                )
        except OSError as exc:
            raise TransferError("stat_failed", "transfer path could not be inspected") from exc
        if current.parent == current:
            return
        current = current.parent


def _open_no_follow(path: Path, flags: int, *, mode: int = 0o600) -> int:
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags | no_follow, mode)


def _file_identity(value: os.stat_result) -> Tuple[int, int, int, int, int]:
    return (
        int(value.st_dev),
        int(value.st_ino),
        int(value.st_size),
        int(value.st_mtime_ns),
        int(value.st_ctime_ns),
    )


def _hash_regular_file(path: Path, max_bytes: int) -> Tuple[str, os.stat_result]:
    fd = -1
    digest = hashlib.sha256()
    try:
        fd = _open_no_follow(path, os.O_RDONLY)
        before = os.fstat(fd)
        if not stat_module.S_ISREG(before.st_mode):
            raise TransferError("not_regular_file", "destination is not a regular file")
        if before.st_size > max_bytes:
            raise TransferError("file_too_large", "destination exceeds verification limit")
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(fd)
        if _file_identity(before) != _file_identity(after):
            raise TransferError("destination_changed", "destination changed while hashing")
        return digest.hexdigest(), after
    except TransferError:
        raise
    except OSError as exc:
        raise TransferError("destination_unreadable", "destination could not be verified") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _fsync_directory(path: Path) -> None:
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY)
        os.fsync(fd)
    except OSError:
        # DrvFS may not expose directory fsync. Atomic same-directory publish
        # is still required and already completed; report no false durability.
        return
    finally:
        if fd >= 0:
            os.close(fd)


__all__ = [
    "ClipboardBridge",
    "ClipboardSnapshot",
    "SystemClipboardBridge",
    "TransferError",
    "clipboard_digest",
    "deliver_clipboard",
    "inspect_transferred_file",
    "restore_clipboard",
    "transfer_file",
]
