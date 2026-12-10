"""Fail-closed Windows Shell and AppModel activation provider (protocol 11).

The provider keeps activation provenance separate from lifecycle authority.  It
accepts only exact inventory/association replay, binds native API results to
fresh process creation and window identities, and never upgrades an ambiguous
activation into cleanup authority.
"""

from __future__ import annotations

import copy
import ctypes
import hashlib
import json
import os
import ntpath
import stat
import subprocess
import time
import uuid
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from ...platform import authority
from ...platform.contracts import AuthorityRefusedError
from ...platform.dispatch_scope import (
    AUXILIARY,
    YES,
    ExecutionEvidence,
    current_evidence,
    current_scope,
    mark,
    publish_execution,
    record_unresolved,
)
from . import _helpers

SAFE_SHELL_EXTENSIONS: tuple[str, ...] = (
    ".txt",
    ".md",
    ".log",
    ".ini",
    ".rtf",
    ".htm",
    ".html",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".csv",
    ".json",
    ".xml",
)
APPLICATION_LIMIT = 400

CLSID_AAM_STRING = "{45ba127d-10a8-46ea-8ab7-56ea9078943c}"
IID_AAM_STRING = "{2e941141-7f97-4756-ba1d-9decde894a3d}"
AO_NONE = 0x00000000
SEE_MASK_NOCLOSEPROCESS = 0x00000040
SEE_MASK_FLAG_NO_UI = 0x00000400
SEE_MASK_NOASYNC = 0x00000100
SW_SHOWNORMAL = 1
WM_CLOSE = 0x0010
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ASSOCSTR_COMMAND = 1
ASSOCSTR_EXECUTABLE = 2


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def _as_int(value: Any) -> int:
    return int(value or 0)



def _json_digest(value: Any) -> str:
    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _redaction_roots() -> list[tuple[str, str]]:
    roots: list[tuple[str, str]] = []
    for env_name, token in (
        ("USERPROFILE", "%USERPROFILE%"),
        ("LOCALAPPDATA", "%LOCALAPPDATA%"),
        ("APPDATA", "%APPDATA%"),
        ("TEMP", "%TEMP%"),
    ):
        value = os.environ.get(env_name)
        if value:
            roots.append((value, token))
    roots.sort(key=lambda item: len(item[0]), reverse=True)
    return roots


def _redact_string(text: str, roots: Sequence[tuple[str, str]]) -> str:
    for source, token in roots:
        text = text.replace(source, token)
    return text


def _redact(value: Any, roots: Sequence[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        return _redact_string(value, roots)
    if isinstance(value, list):
        return [_redact(item, roots) for item in value]
    if isinstance(value, tuple):
        return [_redact(item, roots) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item, roots) for key, item in value.items()}
    return value


def _filetime_to_100ns(value: wintypes.FILETIME) -> int:
    return (int(value.dwHighDateTime) << 32) + int(value.dwLowDateTime)


if os.name == "nt":

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", wintypes.BYTE * 8),
        ]

    class _SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    _ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    _shlwapi = ctypes.WinDLL("shlwapi", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_SHELLEXECUTEINFOW)]
    _shell32.ShellExecuteExW.restype = wintypes.BOOL


def _native_foreground_window() -> int:
    if os.name != "nt":
        return 0
    return int(_user32.GetForegroundWindow() or 0)


def _process_identity(pid: int) -> dict[str, Any] | None:
    if os.name != "nt" or pid <= 0:
        return None
    handle = _kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, False, wintypes.DWORD(pid)
    )
    if not handle:
        return None
    try:
        creation = wintypes.FILETIME()
        exit_time = wintypes.FILETIME()
        kernel_time = wintypes.FILETIME()
        user_time = wintypes.FILETIME()
        creation_time: int | None = None
        if _kernel32.GetProcessTimes(
            ctypes.c_void_p(handle),
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        ):
            creation_time = _filetime_to_100ns(creation)

        capacity = wintypes.DWORD(32768)
        image_buffer = ctypes.create_unicode_buffer(capacity.value)
        image_path: str | None = None
        if _kernel32.QueryFullProcessImageNameW(
            ctypes.c_void_p(handle), 0, image_buffer, ctypes.byref(capacity)
        ):
            image_path = image_buffer.value or None

        aumid_size = wintypes.DWORD(0)
        _kernel32.GetApplicationUserModelId(
            ctypes.c_void_p(handle), ctypes.byref(aumid_size), None
        )
        aumid: str | None = None
        if aumid_size.value:
            aumid_buffer = ctypes.create_unicode_buffer(aumid_size.value)
            if (
                _kernel32.GetApplicationUserModelId(
                    ctypes.c_void_p(handle),
                    ctypes.byref(aumid_size),
                    aumid_buffer,
                )
                == 0
            ):
                aumid = aumid_buffer.value or None
        return {
            "pid": pid,
            "creation_time_100ns": creation_time,
            "image_path": image_path,
            "image_basename": (
                ntpath.basename(image_path).lower() if image_path else None
            ),
            "app_user_model_id": aumid,
        }
    finally:
        _kernel32.CloseHandle(ctypes.c_void_p(handle))


def _list_process_identities() -> dict[int, dict[str, Any]]:
    """Return every accessible PID with creation, image, and AUMID identity."""
    if os.name != "nt":
        return {}
    capacity = 4096
    while True:
        buffer = (wintypes.DWORD * capacity)()
        needed = wintypes.DWORD()
        byte_capacity = capacity * ctypes.sizeof(wintypes.DWORD)
        if not _kernel32.K32EnumProcesses(
            buffer, byte_capacity, ctypes.byref(needed)
        ):
            raise RuntimeError(
                f"K32EnumProcesses failed with Win32 error {ctypes.get_last_error()}"
            )
        if needed.value < byte_capacity:
            count = needed.value // ctypes.sizeof(wintypes.DWORD)
            pids = [int(buffer[index]) for index in range(count) if buffer[index]]
            break
        capacity *= 2
    identities: dict[int, dict[str, Any]] = {}
    for pid in pids:
        identity = _process_identity(pid)
        if identity is not None:
            identities[pid] = identity
    if not identities:
        raise RuntimeError("native process inventory returned no accessible identities")
    return identities


def _normalize_process_inventory(value: Mapping[int, Any]) -> dict[int, dict[str, Any]]:
    """Accept legacy integer creation-time fixtures while retaining exact records."""
    result: dict[int, dict[str, Any]] = {}
    for raw_pid, raw_identity in value.items():
        pid = int(raw_pid)
        if isinstance(raw_identity, Mapping):
            identity = dict(raw_identity)
            identity.setdefault("pid", pid)
        else:
            identity = {
                "pid": pid,
                "creation_time_100ns": raw_identity,
                "image_path": None,
                "image_basename": None,
                "app_user_model_id": None,
            }
        result[pid] = identity
    return result


def _same_process(
    before: Mapping[str, Any] | None, after: Mapping[str, Any] | None
) -> bool:
    if before is None or after is None:
        return False
    return (
        before.get("pid") == after.get("pid")
        and before.get("creation_time_100ns") is not None
        and before.get("creation_time_100ns")
        == after.get("creation_time_100ns")
    )


def _window_effective_pids(hwnd: int, direct_pid: int) -> set[int]:
    pids = {direct_pid} if direct_pid else set()
    if os.name == "nt" and hwnd:
        try:
            callback_type = ctypes.WINFUNCTYPE(
                wintypes.BOOL, wintypes.HWND, wintypes.LPARAM
            )

            def visit(child_hwnd: int, _parameter: int) -> bool:
                child_pid = wintypes.DWORD()
                _user32.GetWindowThreadProcessId(
                    ctypes.c_void_p(child_hwnd), ctypes.byref(child_pid)
                )
                if child_pid.value:
                    pids.add(int(child_pid.value))
                return len(pids) < 256

            callback = callback_type(visit)
            _user32.EnumChildWindows(ctypes.c_void_p(hwnd), callback, 0)
        except Exception:
            pass
    return pids


def _activate_aumid(
    aumid: str, arguments: str | None = None
) -> tuple[int, authority.EffectPermit | None]:
    """Activate ``aumid`` and return its PID with the permit the activation
    primitive was admitted under (``activate`` records on it the focus the
    activation took)."""
    if os.name != "nt":
        raise RuntimeError("AUMID activation requires Windows native runtime")
    clsid = _GUID()
    iid = _GUID()
    if _ole32.CLSIDFromString(CLSID_AAM_STRING, ctypes.byref(clsid)) != 0:
        raise RuntimeError("cannot resolve CLSID_ApplicationActivationManager")
    if _ole32.IIDFromString(IID_AAM_STRING, ctypes.byref(iid)) != 0:
        raise RuntimeError("cannot resolve IID_IApplicationActivationManager")

    coinit_result = int(_ole32.CoInitializeEx(None, 0))
    should_uninitialize = coinit_result in (0, 1)
    rpc_e_changed_mode = -2147417850
    if coinit_result not in (0, 1, rpc_e_changed_mode):
        raise RuntimeError(
            f"CoInitializeEx failed: 0x{coinit_result & 0xFFFFFFFF:08X}"
        )
    interface = ctypes.c_void_p()
    clsctx_local_server = 0x4
    try:
        result = int(
            _ole32.CoCreateInstance(
                ctypes.byref(clsid),
                None,
                clsctx_local_server,
                ctypes.byref(iid),
                ctypes.byref(interface),
            )
        )
        if result != 0 or not interface.value:
            raise RuntimeError(
                "CoCreateInstance(ApplicationActivationManager) failed: "
                f"0x{result & 0xFFFFFFFF:08X}"
            )
        vtable = ctypes.cast(
            interface, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))
        ).contents
        activate_type = ctypes.WINFUNCTYPE(
            ctypes.c_long,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        )
        activate = activate_type(vtable[3])
        pid_out = wintypes.DWORD(0)
        # THE activation primitive. Everything above - CLSIDFromString,
        # IIDFromString, CoInitializeEx, CoCreateInstance, the vtable cast -
        # is setup, and completing setup is not dispatch: a failure there
        # leaves the request at a known NO. Marked at invocation and never
        # conditioned on the HRESULT: an ActivateApplication that returns a
        # failure code has still crossed the boundary, and whatever it
        # started is the caller's problem to reconcile, not a reason to
        # report that nothing happened.
        permit = _helpers._dispatch_leg(
            YES,
            "uia.IApplicationActivationManager.ActivateApplication",
            detail="aumid activation",
        )
        # Admitted: dispatched from here, never ahead of the guard.
        mark()
        activate_result = int(
            activate(
                interface,
                aumid,
                arguments,
                AO_NONE,
                ctypes.byref(pid_out),
            )
        )
        if activate_result != 0:
            raise RuntimeError(
                "IApplicationActivationManager::ActivateApplication failed: "
                f"0x{activate_result & 0xFFFFFFFF:08X}"
            )
        if not pid_out.value:
            raise RuntimeError("ActivateApplication returned no process ID")
        return int(pid_out.value), permit
    finally:
        if interface.value:
            release_type = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)
            vtable = ctypes.cast(
                interface, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))
            ).contents
            release_type(vtable[2])(interface)
        if should_uninitialize:
            _ole32.CoUninitialize()


def _activate_shell_file(
    file_path: Path,
) -> tuple[int | None, authority.EffectPermit | None]:
    if os.name != "nt":
        raise RuntimeError("shell_file activation requires Windows native runtime")
    coinit_result = int(_ole32.CoInitializeEx(None, 2))
    should_uninitialize = coinit_result in (0, 1)
    rpc_e_changed_mode = -2147417850
    if coinit_result not in (0, 1, rpc_e_changed_mode):
        raise RuntimeError(
            f"CoInitializeEx failed: 0x{coinit_result & 0xFFFFFFFF:08X}"
        )
    try:
        info = _SHELLEXECUTEINFOW()
        info.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
        info.fMask = (
            SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC
        )
        info.hwnd = 0
        info.lpVerb = "open"
        info.lpFile = str(file_path)
        info.lpParameters = None
        info.lpDirectory = None
        info.nShow = SW_SHOWNORMAL
        # THE activation primitive; the SHELLEXECUTEINFOW setup above is not.
        permit = _helpers._dispatch_leg(
            YES, "win32.ShellExecuteExW", detail="shell_file activation"
        )
        # Admitted: dispatched from here, never ahead of the guard.
        mark()
        if not _shell32.ShellExecuteExW(ctypes.byref(info)):
            raise RuntimeError(
                "ShellExecuteExW failed with Win32 error "
                f"{ctypes.get_last_error()}"
            )
        if not info.hProcess:
            return None, permit
        try:
            pid = int(
                _kernel32.GetProcessId(ctypes.c_void_p(info.hProcess)) or 0
            )
            return (pid or None), permit
        finally:
            _kernel32.CloseHandle(ctypes.c_void_p(info.hProcess))
    finally:
        if should_uninitialize:
            _ole32.CoUninitialize()


def _assoc_string(extension: str, assoc_kind: int) -> str | None:
    if os.name != "nt":
        return None
    size = wintypes.DWORD(0)
    result = int(
        _shlwapi.AssocQueryStringW(
            0, assoc_kind, extension, "open", None, ctypes.byref(size)
        )
    )
    if result not in (0, 1) or not size.value:
        return None
    buffer = ctypes.create_unicode_buffer(size.value)
    result = int(
        _shlwapi.AssocQueryStringW(
            0,
            assoc_kind,
            extension,
            "open",
            buffer,
            ctypes.byref(size),
        )
    )
    if result != 0:
        return None
    return buffer.value or None


def _association_snapshot(extension: str) -> dict[str, Any]:
    if extension not in SAFE_SHELL_EXTENSIONS:
        raise ValueError(f"shell_file extension {extension!r} is not allowlisted")
    executable = _assoc_string(extension, ASSOCSTR_EXECUTABLE)
    command = _assoc_string(extension, ASSOCSTR_COMMAND)
    if os.name == "nt":
        if not executable or not Path(executable).is_file():
            raise RuntimeError(
                f"registered open association for {extension!r} has no executable"
            )
        if not command:
            raise RuntimeError(
                f"registered open association for {extension!r} has no command"
            )
    authority = {
        "extension": extension,
        "verb": "open",
        "executable": executable,
        "command_sha256": (
            hashlib.sha256(command.encode("utf-8")).hexdigest()
            if command
            else None
        ),
    }
    return {
        **authority,
        "executable_basename": (
            ntpath.basename(executable).lower() if executable else None
        ),
        "association_fingerprint": _json_digest(authority),
    }


def collect_shell_associations() -> list[dict[str, Any]]:
    if os.name != "nt":
        return []
    associations: list[dict[str, Any]] = []
    for extension in SAFE_SHELL_EXTENSIONS:
        try:
            associations.append(
                {**_association_snapshot(extension), "available": True}
            )
        except (RuntimeError, ValueError) as exc:
            associations.append(
                {
                    "extension": extension,
                    "verb": "open",
                    "available": False,
                    "association_fingerprint": None,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    return associations


def _file_identity(path: Path) -> dict[str, Any]:
    file_stat = path.stat()
    return {
        "size": file_stat.st_size,
        "mtime_ns": file_stat.st_mtime_ns,
        "sha256": _sha256_file(path),
    }


def _is_within(path: Path, roots: Sequence[Path]) -> bool:
    for root in roots:
        try:
            path.relative_to(root.resolve(strict=True))
            return True
        except (OSError, ValueError):
            continue
    return False


def _path_has_reparse_component(path: Path) -> bool:
    candidate = path
    while True:
        try:
            candidate_stat = os.lstat(candidate)
        except OSError:
            return False
        attributes = int(
            getattr(candidate_stat, "st_file_attributes", 0) or 0
        )
        if (
            stat.S_ISLNK(candidate_stat.st_mode)
            or attributes & FILE_ATTRIBUTE_REPARSE_POINT
        ):
            return True
        parent = candidate.parent
        if parent == candidate:
            return False
        candidate = parent


def validate_shell_file_target(
    path_str: str,
    verb: str,
    *,
    allowed_roots: Sequence[Path] = (),
) -> Path:
    """Return one canonical regular, non-reparse, allowlisted document path."""
    if verb != "open":
        raise ValueError(f"unsupported shell verb {verb!r}; only 'open' is permitted")
    if not isinstance(path_str, str) or not path_str.strip():
        raise ValueError("path must be a non-empty string")
    requested = Path(os.path.expandvars(path_str)).expanduser()
    if not requested.is_absolute():
        raise ValueError("shell_file target must be an absolute path")
    try:
        file_stat = os.lstat(requested)
    except OSError as exc:
        raise ValueError(f"shell_file target is not a regular file: {path_str}") from exc
    if _path_has_reparse_component(requested):
        raise ValueError("shell_file target must not be reparse-backed")
    if not stat.S_ISREG(file_stat.st_mode):
        raise ValueError(f"shell_file target is not a regular file: {path_str}")
    path = requested.resolve(strict=True)
    if path.suffix.lower() not in SAFE_SHELL_EXTENSIONS:
        raise ValueError(
            f"shell_file target extension {path.suffix.lower()!r} is not allowlisted"
        )
    if allowed_roots and not _is_within(path, allowed_roots):
        raise ValueError("shell_file target is outside the session-owned output root")
    return path


def collect_applications_inventory(limit: int = APPLICATION_LIMIT) -> dict[str, Any]:
    """Collect a bounded, deterministic current-user package/AUMID inventory."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= APPLICATION_LIMIT:
        raise ValueError(f"applications limit must be within 1..{APPLICATION_LIMIT}")
    if os.name != "nt":
        return {
            "status": "unsupported",
            "applications": [],
            "shell_associations": [],
            "count": 0,
            "truncated": False,
            "replayable": False,
            "collected_utc": _utc_now(),
            "inventory_fingerprint": _json_digest([]),
        }
    script = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        "$ErrorActionPreference='Stop'; "
        "$results=@(); Get-AppxPackage -PackageTypeFilter Main | ForEach-Object { "
        "$p=$_; $manifest=Join-Path $p.InstallLocation 'AppxManifest.xml'; "
        "if(Test-Path -LiteralPath $manifest){ [xml]$x=Get-Content -LiteralPath $manifest -Raw; "
        "@($x.Package.Applications.Application) | ForEach-Object { $a=$_; if($a.Id){ "
        "$display=$null; if($a.VisualElements){$display=$a.VisualElements.DisplayName}; "
        "$results += [pscustomobject]@{package_family_name=$p.PackageFamilyName; "
        "package_full_name=$p.PackageFullName; version=[string]$p.Version; "
        "application_id=[string]$a.Id; aumid=\"$($p.PackageFamilyName)!$($a.Id)\"; "
        "executable=[string]$a.Executable; display_name=[string]$display} } } } }; "
        "$results | ConvertTo-Json -Compress"
    )
    completed = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(f"package inventory failed: {detail}")
    raw = completed.stdout.strip()
    decoded = json.loads(raw) if raw else []
    if isinstance(decoded, dict):
        decoded = [decoded]
    if not isinstance(decoded, list):
        raise RuntimeError("package inventory did not return a list")

    local = os.environ.get("LOCALAPPDATA", "")
    alias_map: dict[str, str] = {}
    if local:
        alias_root = Path(local) / "Microsoft" / "WindowsApps"
        if alias_root.is_dir():
            for alias in alias_root.glob("*.exe"):
                alias_map[alias.name.lower()] = str(alias)

    applications: list[dict[str, Any]] = []
    seen_aumids: set[str] = set()
    roots = _redaction_roots()
    for item in decoded:
        if not isinstance(item, Mapping):
            raise RuntimeError("package inventory contains a malformed entry")
        family = str(item.get("package_family_name") or "")
        full_name = str(item.get("package_full_name") or "")
        app_id = str(item.get("application_id") or "")
        aumid = str(item.get("aumid") or "")
        executable = str(item.get("executable") or "")
        if not family or not full_name or not app_id or aumid != f"{family}!{app_id}":
            raise RuntimeError(f"malformed package application identity: {aumid!r}")
        folded = aumid.casefold()
        if folded in seen_aumids:
            raise RuntimeError(f"duplicate AUMID in package inventory: {aumid}")
        seen_aumids.add(folded)
        identity = {
            "package_family_name": family,
            "package_full_name": full_name,
            "app_user_model_id": aumid,
            "application_id": app_id,
            "executable": executable or None,
        }
        alias_path = (
            alias_map.get(ntpath.basename(executable).lower())
            if executable
            else None
        )
        applications.append(
            {
                "kind": "aumid",
                **identity,
                "display_name": str(item.get("display_name") or "") or None,
                "package_identity_fingerprint": _json_digest(identity),
                "alias_path": (
                    _redact_string(alias_path, roots) if alias_path else None
                ),
                "supported_surfaces": ["aumid"]
                + (["app_execution_alias"] if alias_path else []),
            }
        )
    applications.sort(key=lambda item: str(item["app_user_model_id"]).casefold())
    truncated = len(applications) > limit
    returned = applications[:limit]
    associations = collect_shell_associations()
    authority = {
        "applications": returned,
        "shell_associations": associations,
        "truncated": truncated,
    }
    return {
        "status": "ok" if not truncated else "refused_truncated",
        **authority,
        "count": len(returned),
        "truncated": truncated,
        "replayable": not truncated,
        "collected_utc": _utc_now(),
        "inventory_fingerprint": _json_digest(authority),
    }


def _capture_windows(windows_backend: Any) -> list[dict[str, Any]]:
    if windows_backend is None:
        raise RuntimeError("activation requires a Windows desktop inventory provider")
    value = windows_backend.list_desktop_windows()
    if not isinstance(value, list):
        raise RuntimeError("native window inventory did not return a list")
    return [dict(item) for item in value if isinstance(item, Mapping)]


def _window_binding(
    window: Mapping[str, Any],
    processes: Mapping[int, Mapping[str, Any]],
    *,
    created: bool,
) -> dict[str, Any]:
    hwnd = int(window.get("window_id") or 0)
    direct_pid = int(window.get("pid") or 0)
    effective_pids = sorted(_window_effective_pids(hwnd, direct_pid))
    process_bindings = [
        {
            "pid": pid,
            "creation_time_100ns": processes.get(pid, {}).get(
                "creation_time_100ns"
            ),
        }
        for pid in effective_pids
        if pid in processes
    ]
    return {
        "window_id": hwnd,
        "direct_pid": direct_pid,
        "direct_creation_time_100ns": processes.get(direct_pid, {}).get(
            "creation_time_100ns"
        ),
        "effective_processes": process_bindings,
        "created_by_activation": created,
    }


def _binding_contains_pid(binding: Mapping[str, Any], pid: int) -> bool:
    return any(
        _as_int(item.get("pid")) == pid
        for item in binding.get("effective_processes") or []
        if isinstance(item, Mapping)
    )


def _window_pid(hwnd: int, windows: Sequence[Mapping[str, Any]]) -> int | None:
    """The PID the desktop inventory attributes to ``hwnd``, if listed."""
    for window in windows:
        if _as_int(window.get("window_id")) == hwnd:
            return _as_int(window.get("pid")) or None
    return None


#: How many times the foreground restoration dispatches
#: ``SetForegroundWindow`` while Windows keeps the foreground lock closed.
#: Each dispatch is admitted on its own (see ``_foreground_receipt``).
_FOREGROUND_RESTORE_ATTEMPTS = 4


def _foreground_receipt(
    before: int, transitions: list[int]
) -> dict[str, Any]:
    """Put the foreground back on ``before`` if the activation moved it,
    and report what happened either way.

    Restoring the foreground is a cleanup effect: it is
    admitted only when this operation owns the state it would overwrite -
    the activation primitive took the focus from ``before`` (its permit
    acquired ``focus:<before>``, with the foreground it settled on as the
    state it left) and the foreground still reads that way now. No grant,
    an activation that never proved it moved the focus, or another actor's
    window in front since: the guard withholds it and the receipt names the
    refusal. Nothing is ever restored without that authority.

    Windows may refuse a request (foreground lock), so the restoration
    retries - but authority is decided per dispatch, never once per loop.
    Every request is its own admission of the same cleanup, against a
    reading of the foreground taken right before it: another actor's window
    in front since the last request, a cleanup already consumed, or a grant
    that has ended withholds the next dispatch, and the receipt names that
    refusal beside the attempts already made.
    """
    after_dispatch = transitions[-1] if transitions else _native_foreground_window()
    attempts = 0
    successes = 0
    final = after_dispatch
    withheld: dict[str, Any] | None = None
    if os.name == "nt" and before and final != before:
        for attempt in range(_FOREGROUND_RESTORE_ATTEMPTS):
            try:
                with _helpers._guarded_leg(
                    "win32.SetForegroundWindow",
                    detail="activation foreground restoration",
                    ownership=AUXILIARY,
                    role=authority.CLEANUP,
                    cleanup_of=authority.resource_key("focus", before),
                    current_state={"foreground": _native_foreground_window()},
                ) as permit:
                    attempts += 1
                    if _user32.SetForegroundWindow(ctypes.c_void_p(before)):
                        time.sleep(0.05)
                    final = _native_foreground_window()
                    if final == before:
                        successes += 1
                    if final == before or attempt == _FOREGROUND_RESTORE_ATTEMPTS - 1:
                        # The cleanup is consumed once it has run to its end:
                        # the reading agrees, or the attempts are spent.
                        permit.released()
            except AuthorityRefusedError as exc:
                withheld = {"code": exc.code, "detail": str(exc)}
                break
            if final == before:
                break
    receipt: dict[str, Any] = {
        "before": before,
        "transitions": transitions,
        "after_dispatch": after_dispatch,
        "restoration_attempts": attempts,
        "restoration_successes": successes,
        "final": final,
        "restored": final == before,
    }
    if withheld is not None:
        receipt["restoration_withheld"] = withheld
    return receipt


def _settle_and_track_foreground(wait: float, before: int) -> list[int]:
    transitions: list[int] = []
    last = before
    deadline = time.monotonic() + min(max(wait, 0.0), 15.0)
    while time.monotonic() < deadline:
        current = _native_foreground_window()
        if current != last:
            transitions.append(current)
            last = current
        time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
    current = _native_foreground_window()
    if current != last:
        transitions.append(current)
    return transitions


class WindowsActivationManager:
    """Manage exact inventory replay, activation identity, and safe cleanup."""

    def __init__(self) -> None:
        self._inventory_generation = 0
        self._inventory_cache: dict[str, Any] | None = None
        self._active_activation: dict[str, Any] | None = None
        self._last_cleanup: dict[str, Any] | None = None

    def active_activation(self) -> dict[str, Any] | None:
        return copy.deepcopy(self._active_activation)

    def last_cleanup(self) -> dict[str, Any] | None:
        return copy.deepcopy(self._last_cleanup)

    def applications(self, limit: int = APPLICATION_LIMIT) -> dict[str, Any]:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= APPLICATION_LIMIT
        ):
            raise ValueError(
                f"applications limit must be within 1..{APPLICATION_LIMIT}"
            )
        inventory = collect_applications_inventory(limit=limit)
        if inventory.get("status") == "unsupported":
            return inventory
        self._inventory_generation += 1
        inventory["inventory_generation"] = self._inventory_generation
        applications = inventory.get("applications")
        if isinstance(applications, list):
            for item in applications:
                if not isinstance(item, dict) or item.get("kind") != "aumid":
                    continue
                target = {
                    "kind": "aumid",
                    "app_user_model_id": item["app_user_model_id"],
                    "package_identity_fingerprint": item[
                        "package_identity_fingerprint"
                    ],
                    "inventory_generation": self._inventory_generation,
                }
                item["target"] = target
                item["activate"] = {"target": copy.deepcopy(target)}
        self._inventory_cache = copy.deepcopy(inventory)
        return copy.deepcopy(inventory)

    def _inventory(self) -> dict[str, Any]:
        if self._inventory_cache is None:
            raise RuntimeError("call applications and replay one returned target unchanged")
        if not self._inventory_cache.get("replayable", True):
            raise RuntimeError("application inventory is truncated and cannot authorize replay")
        return self._inventory_cache

    def normalize_target(
        self,
        target: Any,
        *,
        allowed_roots: Sequence[Path] = (),
    ) -> dict[str, Any]:
        if not isinstance(target, Mapping):
            raise ValueError("activate requires a target dictionary")
        kind = target.get("kind")
        inventory = self._inventory()
        if kind == "aumid":
            allowed = {
                "kind",
                "app_user_model_id",
                "package_identity_fingerprint",
                "inventory_generation",
            }
            extra = set(target) - allowed
            if extra:
                raise ValueError(f"unknown fields in aumid target: {sorted(extra)}")
            aumid = target.get("app_user_model_id")
            fingerprint = target.get("package_identity_fingerprint")
            generation = target.get("inventory_generation")
            if not isinstance(aumid, str) or not aumid:
                raise ValueError("aumid target requires app_user_model_id string")
            if not isinstance(fingerprint, str) or len(fingerprint) != 64:
                raise ValueError("aumid target requires a SHA-256 package_identity_fingerprint")
            if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
                raise ValueError("aumid target requires positive integer inventory_generation")
            if generation != self._inventory_generation:
                raise RuntimeError(
                    f"stale inventory_generation: target has {generation}, session is at "
                    f"{self._inventory_generation}; re-query applications"
                )
            matches = [
                item
                for item in inventory.get("applications") or []
                if isinstance(item, Mapping)
                and item.get("app_user_model_id") == aumid
                and item.get("package_identity_fingerprint") == fingerprint
            ]
            if len(matches) != 1:
                raise RuntimeError("AUMID target is not one exact object returned by applications")
            return {
                "kind": "aumid",
                "app_user_model_id": aumid,
                "package_identity_fingerprint": fingerprint,
                "inventory_generation": generation,
            }
        if kind == "shell_file":
            allowed = {
                "kind",
                "path",
                "verb",
                "association_fingerprint",
                "file_identity",
                "association_executable",
                "association_command_sha256",
            }
            extra = set(target) - allowed
            if extra:
                raise ValueError(f"unknown fields in shell_file target: {sorted(extra)}")
            verb = target.get("verb")
            if not isinstance(verb, str):
                raise ValueError("shell_file target requires verb='open'")
            path = validate_shell_file_target(
                str(target.get("path") or ""),
                verb,
                allowed_roots=allowed_roots,
            )
            association_fingerprint = target.get("association_fingerprint")
            if not isinstance(association_fingerprint, str) or len(association_fingerprint) != 64:
                raise ValueError("shell_file target requires association_fingerprint from applications")
            matches = [
                item
                for item in inventory.get("shell_associations") or []
                if isinstance(item, Mapping)
                and item.get("extension") == path.suffix.lower()
                and item.get("association_fingerprint") == association_fingerprint
            ]
            if len(matches) != 1:
                raise RuntimeError("shell association is not one exact object returned by applications")
            association = matches[0]
            return {
                "kind": "shell_file",
                "path": str(path),
                "verb": "open",
                "association_fingerprint": association_fingerprint,
                "association_executable": association.get("executable"),
                "association_command_sha256": association.get("command_sha256"),
                "file_identity": _file_identity(path),
            }
        raise ValueError(f"unsupported activation target kind: {kind!r}")

    def _validate_live_target(self, target: Mapping[str, Any]) -> None:
        if target.get("kind") == "aumid":
            live = collect_applications_inventory(limit=APPLICATION_LIMIT)
            matches = [
                item
                for item in live.get("applications") or []
                if isinstance(item, Mapping)
                and item.get("app_user_model_id") == target.get("app_user_model_id")
                and item.get("package_identity_fingerprint")
                == target.get("package_identity_fingerprint")
            ]
            if len(matches) != 1:
                raise RuntimeError("package/AUMID identity drifted before dispatch")
            return
        path = Path(str(target.get("path") or ""))
        if _file_identity(path) != target.get("file_identity"):
            raise RuntimeError("shell_file identity drifted before dispatch")
        association = _association_snapshot(path.suffix.lower())
        if (
            association.get("association_fingerprint")
            != target.get("association_fingerprint")
        ):
            raise RuntimeError("shell association drifted before dispatch")

    def _is_repeat(self, target: Mapping[str, Any]) -> bool:
        active = self._active_activation
        if not active or target.get("kind") != "aumid":
            return False
        active_target = active.get("requested") or {}
        return (
            active_target.get("kind") == "aumid"
            and active_target.get("app_user_model_id")
            == target.get("app_user_model_id")
            and active_target.get("package_identity_fingerprint")
            == target.get("package_identity_fingerprint")
        )

    def activate(
        self,
        target: Any,
        *,
        wait: float = 5.0,
        windows_backend: Any,
        allowed_roots: Sequence[Path] = (),
        target_is_normalized: bool = False,
    ) -> dict[str, Any]:
        normalized: dict[str, Any]
        if target_is_normalized and isinstance(target, Mapping):
            normalized = {str(key): value for key, value in target.items()}
        else:
            normalized = self.normalize_target(target, allowed_roots=allowed_roots)
        is_repeat = self._is_repeat(normalized)
        if self._active_activation is not None and not is_repeat:
            raise RuntimeError("an activation is already active in this session")
        if getattr(windows_backend, "_window", None) is not None and not is_repeat:
            raise RuntimeError("detach the current window before starting a new activation")
        self._validate_live_target(normalized)

        foreground_before = _native_foreground_window()
        processes_before = _normalize_process_inventory(_list_process_identities())
        windows_before = _capture_windows(windows_backend)
        before_hwnds = {
            int(window.get("window_id") or 0) for window in windows_before
        }
        api_name = (
            "IApplicationActivationManager::ActivateApplication"
            if normalized["kind"] == "aumid"
            else "ShellExecuteExW"
        )
        api_pid: int | None = None
        # Slice the request scope from here so this receipt reports the
        # activation's own evidence and never an earlier command's.
        scope = current_scope()
        baseline = len(scope) if scope is not None else 0
        activation_permit: authority.EffectPermit | None = None
        try:
            if normalized["kind"] == "aumid":
                api_pid, activation_permit = _activate_aumid(
                    str(normalized["app_user_model_id"])
                )
            else:
                api_pid, activation_permit = _activate_shell_file(
                    Path(str(normalized["path"]))
                )
        except Exception as exc:
            # The primitive may have crossed and raised a window, but with
            # no process binding nothing proves this activation owns the
            # focus it would restore: the receipt reports the foreground as
            # found and the restoration is withheld by the guard.
            foreground = _foreground_receipt(
                foreground_before, [_native_foreground_window()]
            )
            # Measured, never asserted. This said `dispatched: True`
            # unconditionally, so a CLSID resolution failure, a
            # CoCreateInstance refusal or a bad argument - all of them
            # strictly before the activation primitive - reported that an
            # application had been launched. The scope knows whether the
            # primitive was reached; a known invocation stays known even
            # though its effect is now uncertain.
            evidence = current_evidence(since=baseline)
            receipt = {
                "schema": "vtcu.windows_activation/1",
                "status": "failed",
                "activated": False,
                "requested": _redact(normalized, _redaction_roots()),
                "api_result": {
                    "api": api_name,
                    "success": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "pid": None,
                },
                "identity_binding": {"status": "unresolved"},
                "lifecycle": "unresolved",
                "foreground": foreground,
                "semantic_verification": {"status": "not_attempted"},
                "cleanup": {"authorized": False, "method": None},
            }
            if evidence.primary is YES:
                # The primitive crossed and then something failed after it:
                # the launch may exist and its effect is unresolved.
                record_unresolved("activation_primitive_outcome")
                evidence = evidence.merged(
                    ExecutionEvidence(unresolved_effects=True)
                )
            return publish_execution(receipt, evidence, force=True)

        transitions = _settle_and_track_foreground(wait, foreground_before)
        processes_after = _normalize_process_inventory(_list_process_identities())
        windows_after = _capture_windows(windows_backend)

        authority_pid: int | None = None
        window_process_pids: set[int] = set()
        process_binding_status = "unresolved"
        if normalized["kind"] == "aumid" and api_pid is not None:
            identity = processes_after.get(api_pid)
            target_aumid = normalized.get("app_user_model_id")
            if identity and identity.get("app_user_model_id") == target_aumid:
                expected_executable = None
                inventory = self._inventory()
                for item in inventory.get("applications") or []:
                    if (
                        isinstance(item, Mapping)
                        and item.get("app_user_model_id") == target_aumid
                    ):
                        expected_executable = item.get("executable")
                        break
                if (
                    not expected_executable
                    or not identity.get("image_basename")
                    or ntpath.basename(str(expected_executable)).lower()
                    == identity.get("image_basename")
                ):
                    authority_pid = api_pid
                    process_binding_status = "verified"
                    window_process_pids = {
                        pid
                        for pid, candidate in processes_after.items()
                        if candidate.get("app_user_model_id") == target_aumid
                    }
        elif normalized["kind"] == "shell_file":
            expected_basename = ntpath.basename(
                str(normalized.get("association_executable") or "")
            ).lower()
            if api_pid is not None:
                identity = processes_after.get(api_pid)
                if identity and identity.get("image_basename") == expected_basename:
                    authority_pid = api_pid
                    process_binding_status = "verified"
                    process_aumid = identity.get("app_user_model_id")
                    window_process_pids = {
                        pid
                        for pid, candidate in processes_after.items()
                        if (
                            process_aumid
                            and candidate.get("app_user_model_id") == process_aumid
                        )
                        or candidate.get("image_basename") == expected_basename
                    }
            else:
                candidates = [
                    pid
                    for pid, identity in processes_after.items()
                    if identity.get("image_basename") == expected_basename
                ]
                if len(candidates) == 1:
                    authority_pid = candidates[0]
                    process_binding_status = "verified"
                    window_process_pids = set(candidates)

        # The activation owns the focus it took from `foreground_before` only
        # when the window that settled in front is one it can be shown to have
        # caused: a window of the process its API addressed (`authority_pid`),
        # or a window that did not exist before the activation and belongs to
        # a process of the activated application's family. Family membership
        # alone is not causality - a sibling instance's (or the user's own)
        # window that was already open and in front proves nothing about this
        # activation - so nothing is acquired, the guard withholds, and the
        # receipt reports it. The recorded acquisition is what admits the
        # restoration below as this operation's cleanup.
        settled = transitions[-1] if transitions else foreground_before
        if activation_permit is not None and settled != foreground_before:
            settled_pid = _window_pid(settled, windows_after)
            if settled_pid is not None and (
                settled_pid == authority_pid
                or (
                    settled not in before_hwnds
                    and settled_pid in window_process_pids
                )
            ):
                activation_permit.acquired(
                    "focus", foreground_before, state={"foreground": settled}
                )
        foreground = _foreground_receipt(foreground_before, transitions)

        lifecycle = "unresolved"
        bound_process: dict[str, Any] | None = None
        bound_windows: list[dict[str, Any]] = []
        created_windows: list[dict[str, Any]] = []
        if process_binding_status == "verified" and authority_pid is not None:
            bound_process = copy.deepcopy(processes_after[authority_pid])
            existed_before = _same_process(
                processes_before.get(authority_pid),
                processes_after.get(authority_pid),
            )
            candidate_bindings: list[dict[str, Any]] = []
            for window in windows_after:
                binding = _window_binding(
                    window,
                    processes_after,
                    created=int(window.get("window_id") or 0) not in before_hwnds,
                )
                if any(
                    _binding_contains_pid(binding, pid)
                    for pid in window_process_pids
                ):
                    candidate_bindings.append(binding)
            new_bindings = [
                binding
                for binding in candidate_bindings
                if binding["created_by_activation"]
            ]
            if not existed_before and len(new_bindings) == 1:
                lifecycle = "brokered_new_process"
                bound_windows = new_bindings
                created_windows = new_bindings
            elif existed_before:
                if len(new_bindings) == 1:
                    lifecycle = "reused_existing_instance"
                    bound_windows = new_bindings
                elif not new_bindings and len(candidate_bindings) == 1:
                    lifecycle = "reused_existing_instance"
                    bound_windows = candidate_bindings

        activation_id = (
            str(self._active_activation.get("activation_id"))
            if is_repeat and self._active_activation
            else f"win-act:{uuid.uuid4().hex}"
        )
        identity_binding = {
            "status": (
                "verified"
                if lifecycle != "unresolved" and len(bound_windows) == 1
                else "unresolved"
            ),
            "api_pid": api_pid,
            "process": bound_process,
            "correlated_window_processes": [
                copy.deepcopy(processes_after[pid])
                for pid in sorted(window_process_pids)
                if pid in processes_after
            ],
            "windows": bound_windows,
            "candidate_count": len(bound_windows),
        }
        cleanup = {
            "authorized": lifecycle == "brokered_new_process",
            "method": (
                "WM_CLOSE exact activation-created top-level HWNDs"
                if lifecycle == "brokered_new_process"
                else None
            ),
        }
        receipt: dict[str, Any] = {
            "schema": "vtcu.windows_activation/1",
            "status": "activated",
            "activated": True,
            "activation_id": activation_id,
            "repeat": is_repeat,
            "requested": normalized,
            # Measured, not asserted: the activation primitive marked the
            # scope at its own invocation, and `publish_execution` below
            # writes the joined fact. Hardcoding it here would have made
            # the receipt agree with itself even when no primitive ran.
            "api_result": {
                "api": api_name,
                "success": True,
                "pid": api_pid,
            },
            "identity_binding": identity_binding,
            "lifecycle": lifecycle,
            "foreground": foreground,
            "semantic_verification": {"status": "pending"},
            "cleanup": cleanup,
            "created_at_utc": _utc_now(),
        }
        publish_execution(receipt, current_evidence(since=baseline), force=True)
        if is_repeat and self._active_activation is not None:
            self._active_activation.setdefault("repeat_receipts", []).append(
                copy.deepcopy(receipt)
            )
            if lifecycle == "brokered_new_process":
                existing_raw = self._active_activation.setdefault(
                    "created_windows", []
                )
                existing = (
                    existing_raw if isinstance(existing_raw, list) else []
                )
                existing_ids = {
                    _as_int(item.get("window_id"))
                    for item in existing
                    if isinstance(item, Mapping)
                }
                existing.extend(
                    item
                    for item in created_windows
                    if _as_int(item.get("window_id")) not in existing_ids
                )
            return _redact(self._public_receipt(receipt), _redaction_roots())

        record: dict[str, Any] = copy.deepcopy(receipt)
        record["created_windows"] = created_windows
        record["bound_windows"] = bound_windows
        self._active_activation = record
        return _redact(self._public_receipt(receipt), _redaction_roots())

    @staticmethod
    def _public_receipt(receipt: Mapping[str, Any]) -> dict[str, Any]:
        identity_raw = receipt.get("identity_binding")
        identity = dict(identity_raw) if isinstance(identity_raw, Mapping) else {}
        foreground_raw = receipt.get("foreground")
        foreground = (
            dict(foreground_raw) if isinstance(foreground_raw, Mapping) else {}
        )
        identity_windows_raw = identity.get("windows")
        identity_windows = [
            item
            for item in (
                identity_windows_raw
                if isinstance(identity_windows_raw, list)
                else []
            )
            if isinstance(item, Mapping)
        ]
        created_hwnds = [
            _as_int(item.get("window_id"))
            for item in identity_windows
            if item.get("created_by_activation")
        ]
        return {
            **dict(receipt),
            "target": receipt.get("requested"),
            "pid": (receipt.get("api_result") or {}).get("pid"),
            "created_hwnds": created_hwnds,
            "bound_hwnds": [
                _as_int(item.get("window_id")) for item in identity_windows
            ],
            "foreground_before": foreground.get("before"),
            "foreground_now": foreground.get("final"),
            "foreground_restored": foreground.get("restored"),
            "next": {"command": "windows"},
        }

    def _revalidate_cleanup_windows(
        self, windows_backend: Any
    ) -> tuple[list[dict[str, Any]], list[str]]:
        active = self._active_activation or {}
        processes = _normalize_process_inventory(_list_process_identities())
        current_windows = {
            int(item.get("window_id") or 0): item
            for item in _capture_windows(windows_backend)
        }
        exact: list[dict[str, Any]] = []
        errors: list[str] = []
        for original in active.get("created_windows") or []:
            hwnd = int(original.get("window_id") or 0)
            current = current_windows.get(hwnd)
            if current is None:
                continue
            rebound = _window_binding(current, processes, created=True)
            if rebound.get("direct_pid") != original.get("direct_pid"):
                errors.append(f"HWND {hwnd} direct PID drifted")
                continue
            if (
                original.get("direct_creation_time_100ns") is not None
                and rebound.get("direct_creation_time_100ns")
                != original.get("direct_creation_time_100ns")
            ):
                errors.append(f"HWND {hwnd} direct process creation time drifted")
                continue
            original_processes = {
                (
                    _as_int(item.get("pid")),
                    item.get("creation_time_100ns"),
                )
                for item in original.get("effective_processes") or []
                if isinstance(item, Mapping)
            }
            rebound_processes = {
                (
                    _as_int(item.get("pid")),
                    item.get("creation_time_100ns"),
                )
                for item in rebound.get("effective_processes") or []
                if isinstance(item, Mapping)
            }
            if not original_processes.intersection(rebound_processes):
                errors.append(f"HWND {hwnd} effective process identity drifted")
                continue
            exact.append(rebound)
        return exact, errors

    def close_activation(
        self,
        activation_id: str,
        *,
        timeout: float = 5.0,
        windows_backend: Any,
    ) -> dict[str, Any]:
        cleanup_scope = current_scope()
        cleanup_baseline = len(cleanup_scope) if cleanup_scope is not None else 0
        active = self._active_activation
        if active is None:
            return {
                "schema": "vtcu.windows_activation_cleanup/1",
                "status": "not_applied",
                "dispatched": False,
                "error": "no active activation record exists in this session",
            }
        expected = str(active.get("activation_id") or "")
        if not activation_id or activation_id != expected:
            return {
                "schema": "vtcu.windows_activation_cleanup/1",
                "status": "not_applied",
                "dispatched": False,
                "error": "activation_id mismatch",
            }
        lifecycle = str(active.get("lifecycle") or "unresolved")
        if lifecycle == "reused_existing_instance":
            self._active_activation = None
            receipt = {
                "schema": "vtcu.windows_activation_cleanup/1",
                "status": "not_owned",
                "activation_id": activation_id,
                "lifecycle": lifecycle,
                "dispatched": False,
                "closed_hwnds": [],
                "remaining_hwnds": [],
            }
            self._last_cleanup = receipt
            return receipt
        if lifecycle != "brokered_new_process":
            self._active_activation = None
            receipt = {
                "schema": "vtcu.windows_activation_cleanup/1",
                "status": "not_applied",
                "activation_id": activation_id,
                "lifecycle": lifecycle,
                "dispatched": False,
                "closed_hwnds": [],
                "remaining_hwnds": [],
            }
            self._last_cleanup = receipt
            return receipt

        exact, errors = self._revalidate_cleanup_windows(windows_backend)
        expected_live = {
            int(item.get("window_id") or 0)
            for item in active.get("created_windows") or []
        }
        exact_ids = {int(item.get("window_id") or 0) for item in exact}
        if errors or exact_ids != expected_live:
            receipt = {
                "schema": "vtcu.windows_activation_cleanup/1",
                "status": "not_applied",
                "activation_id": activation_id,
                "lifecycle": lifecycle,
                "dispatched": False,
                "identity_errors": errors
                + ["activation-created window set changed before cleanup"],
                "closed_hwnds": [],
                "remaining_hwnds": sorted(expected_live),
            }
            self._last_cleanup = receipt
            return receipt

        if exact_ids:
            # Admitted first - a restricting operation refuses
            # WM_CLOSE here, with nothing marked and the activation record
            # left as it was - and then marked at invocation: the close
            # request was dispatched to every exact window; whether each
            # window answers is the postcondition tracked in remaining_hwnds,
            # never the dispatch fact.
            _helpers._dispatch_leg(YES, "win32.PostMessageW", detail="WM_CLOSE activation cleanup")
            mark()
        closed: list[int] = []
        if os.name == "nt":
            for hwnd in sorted(exact_ids):
                if _user32.PostMessageW(ctypes.c_void_p(hwnd), WM_CLOSE, 0, 0):
                    closed.append(hwnd)
        else:
            closed = sorted(exact_ids)
        deadline = time.monotonic() + max(0.0, timeout)
        remaining = [] if os.name != "nt" else sorted(exact_ids)
        while remaining and time.monotonic() < deadline:
            live_ids = {
                _as_int(item.get("window_id"))
                for item in _capture_windows(windows_backend)
            }
            remaining = [hwnd for hwnd in remaining if hwnd in live_ids]
            if remaining:
                time.sleep(0.2)

        status = "closed" if not remaining else "still_running"
        receipt = {
            "schema": "vtcu.windows_activation_cleanup/1",
            "status": status,
            "activation_id": activation_id,
            "lifecycle": lifecycle,
            # The dispatch fact is whether the WM_CLOSE posts were invoked,
            # not whether the windows obeyed; bool(closed) conflated the two
            # and published a false NO when a window ignored the request.
            "dispatched": bool(exact_ids),
            "method": "WM_CLOSE",
            "forced": False,
            "process_termination": False,
            "closed_hwnds": closed,
            "remaining_hwnds": remaining,
        }
        publish_execution(
            receipt, current_evidence(since=cleanup_baseline), force=True
        )
        self._last_cleanup = receipt
        if not remaining:
            if hasattr(windows_backend, "_clear_window_binding"):
                current = getattr(windows_backend, "_window", None)
                current_hwnd = int(
                    getattr(current, "NativeWindowHandle", 0) or 0
                )
                if current_hwnd in exact_ids:
                    windows_backend._clear_window_binding()
                    windows_backend._pid = None
            self._active_activation = None
        else:
            if self._active_activation is not None:
                self._active_activation["last_cleanup"] = copy.deepcopy(receipt)
        return receipt

    def cleanup_on_shutdown(
        self, *, windows_backend: Any, timeout: float = 5.0
    ) -> dict[str, Any] | None:
        active = self._active_activation
        if active is None:
            return None
        return self.close_activation(
            str(active.get("activation_id") or ""),
            timeout=timeout,
            windows_backend=windows_backend,
        )


class ActivationMixin:
    """Mixin adding protocol-11 activation authority to ``WinBackend``."""

    _activation_manager: WindowsActivationManager | None = None

    def _get_activation_manager(self) -> WindowsActivationManager:
        manager = getattr(self, "_activation_manager", None)
        if manager is None:
            manager = WindowsActivationManager()
            self._activation_manager = manager
        return manager

    def applications(self, limit: int = APPLICATION_LIMIT) -> dict[str, Any]:
        return self._get_activation_manager().applications(limit=limit)

    def normalize_activation_target(
        self, target: Any, *, allowed_roots: Sequence[Path] = ()
    ) -> dict[str, Any]:
        return self._get_activation_manager().normalize_target(
            target, allowed_roots=allowed_roots
        )

    def activate_target(
        self,
        target: Any,
        wait: float = 5.0,
        *,
        allowed_roots: Sequence[Path] = (),
    ) -> dict[str, Any]:
        return self._get_activation_manager().activate(
            target,
            wait=wait,
            windows_backend=self,
            allowed_roots=allowed_roots,
            target_is_normalized=True,
        )

    def close_activation(
        self, activation_id: str, timeout: float = 5.0
    ) -> dict[str, Any]:
        return self._get_activation_manager().close_activation(
            activation_id, timeout=timeout, windows_backend=self
        )

    def cleanup_active_activation(self, timeout: float = 5.0) -> dict[str, Any] | None:
        manager = getattr(self, "_activation_manager", None)
        if manager is None:
            return None
        return manager.cleanup_on_shutdown(windows_backend=self, timeout=timeout)

    def active_activation_status(self) -> dict[str, Any] | None:
        manager = getattr(self, "_activation_manager", None)
        return manager.active_activation() if manager is not None else None
