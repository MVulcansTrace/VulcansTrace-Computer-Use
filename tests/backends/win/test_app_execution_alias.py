"""Linux-safe contracts and parser tests for Windows AppExecutionAlias (IO_REPARSE_TAG_APPEXECLINK)."""
from __future__ import annotations

import ctypes
import os
import struct
from pathlib import Path

import pytest
from src.backends.win.owned_process import (
    IO_REPARSE_TAG_APPEXECLINK,
    AppExecutionAliasInfo,
    _configure_reparse_api,
    parse_app_exec_link_buffer,
    resolve_app_execution_alias,
)


def _build_synthetic_app_exec_link_buffer(
    *,
    package_family_name: str = "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
    aumid: str = "Microsoft.WindowsTerminal_8wekyb3d8bbwe!App",
    target_path: str = r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.24.11911.0_x64__8wekyb3d8bbwe\wt.exe",
    app_type: str = "0",
    version: int = 3,
    tag: int = IO_REPARSE_TAG_APPEXECLINK,
) -> bytes:
    strings = [package_family_name, aumid, target_path, app_type]
    str_bytes = b"".join(s.encode("utf-16le") + b"\x00\x00" for s in strings)
    data = struct.pack("<I", version) + str_bytes
    header = struct.pack("<IHH", tag, len(data), 0)
    return header + data


def test_parse_valid_app_exec_link_buffer() -> None:
    raw = _build_synthetic_app_exec_link_buffer()
    alias_path = Path(r"C:\Users\tester\AppData\Local\Microsoft\WindowsApps\wt.exe")
    info = parse_app_exec_link_buffer(raw, alias_path=alias_path)
    assert info is not None
    assert isinstance(info, AppExecutionAliasInfo)
    assert info.package_family_name == "Microsoft.WindowsTerminal_8wekyb3d8bbwe"
    assert info.aumid == "Microsoft.WindowsTerminal_8wekyb3d8bbwe!App"
    assert str(info.target_path) == r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.24.11911.0_x64__8wekyb3d8bbwe\wt.exe"
    assert info.alias_path == alias_path
    assert info.app_type == "0"
    assert info.version == 3
    assert info.raw_tag == IO_REPARSE_TAG_APPEXECLINK


def test_parse_default_alias_name_uses_windows_path_rules() -> None:
    info = parse_app_exec_link_buffer(_build_synthetic_app_exec_link_buffer())
    assert info is not None
    assert info.alias_path == Path("wt.exe")


def test_to_dict_serialization() -> None:
    raw = _build_synthetic_app_exec_link_buffer()
    alias_path = Path(r"C:\Users\tester\AppData\Local\Microsoft\WindowsApps\wt.exe")
    info = parse_app_exec_link_buffer(raw, alias_path=alias_path)
    assert info is not None
    data = info.to_dict()
    assert data["is_alias"] is True
    assert data["alias_path"] == str(alias_path)
    assert data["target_path"] == r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.24.11911.0_x64__8wekyb3d8bbwe\wt.exe"
    assert data["package_family_name"] == "Microsoft.WindowsTerminal_8wekyb3d8bbwe"
    assert data["aumid"] == "Microsoft.WindowsTerminal_8wekyb3d8bbwe!App"
    assert data["app_type"] == "0"
    assert data["version"] == 3
    assert data["raw_tag"] == "0x8000001B"


def test_parse_too_short_buffer_returns_none() -> None:
    assert parse_app_exec_link_buffer(b"") is None
    assert parse_app_exec_link_buffer(b"\x00" * 11) is None


def test_parse_wrong_reparse_tag_returns_none() -> None:
    raw = _build_synthetic_app_exec_link_buffer(tag=0x80000000)
    assert parse_app_exec_link_buffer(raw) is None


def test_parse_truncated_data_length_returns_none() -> None:
    raw = _build_synthetic_app_exec_link_buffer()
    truncated = raw[: len(raw) - 10]
    assert parse_app_exec_link_buffer(truncated) is None


def test_parse_unsupported_version_returns_none() -> None:
    raw = _build_synthetic_app_exec_link_buffer(version=4)
    assert parse_app_exec_link_buffer(raw) is None


def test_parse_odd_utf16_payload_returns_none() -> None:
    raw = bytearray(_build_synthetic_app_exec_link_buffer())
    raw.append(0x41)
    struct.pack_into("<H", raw, 4, len(raw) - 8)
    assert parse_app_exec_link_buffer(bytes(raw)) is None


def test_parse_malformed_utf16_returns_none() -> None:
    malformed = (
        struct.pack("<I", 3)
        + b"\x00\xd8\x00\x00"
        + "aumid".encode("utf-16le")
        + b"\x00\x00"
        + r"C:\target.exe".encode("utf-16le")
        + b"\x00\x00"
    )
    raw = (
        struct.pack("<IHH", IO_REPARSE_TAG_APPEXECLINK, len(malformed), 0)
        + malformed
    )
    assert parse_app_exec_link_buffer(raw) is None


def test_parse_empty_required_string_returns_none() -> None:
    raw = _build_synthetic_app_exec_link_buffer(target_path="")
    assert parse_app_exec_link_buffer(raw) is None


def test_parse_insufficient_strings_returns_none() -> None:
    # Only 2 strings instead of required 3
    strings = ["Microsoft.WindowsTerminal_8wekyb3d8bbwe", "Microsoft.WindowsTerminal_8wekyb3d8bbwe!App"]
    str_bytes = b"".join(s.encode("utf-16le") + b"\x00\x00" for s in strings)
    data = struct.pack("<I", 3) + str_bytes
    header = struct.pack("<IHH", IO_REPARSE_TAG_APPEXECLINK, len(data), 0)
    raw = header + data
    assert parse_app_exec_link_buffer(raw) is None


def test_reparse_api_uses_pointer_sized_handle_contract() -> None:
    class Function:
        argtypes = None
        restype = None

    class Kernel32:
        CreateFileW = Function()
        DeviceIoControl = Function()
        CloseHandle = Function()

    kernel32 = Kernel32()
    _configure_reparse_api(kernel32)
    assert kernel32.CreateFileW.restype is ctypes.c_void_p
    assert kernel32.CreateFileW.argtypes[0] is ctypes.c_wchar_p
    assert kernel32.DeviceIoControl.restype is ctypes.c_int
    assert kernel32.CloseHandle.argtypes == [ctypes.c_void_p]


def test_resolve_on_linux_returns_none() -> None:
    assert resolve_app_execution_alias(Path("/bin/bash")) is None
    assert resolve_app_execution_alias("non_existent_file.exe") is None


@pytest.mark.skipif(os.name != "nt", reason="native NTFS reparse-point contract")
def test_resolve_real_installed_app_execution_alias() -> None:
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        pytest.skip("LOCALAPPDATA is unavailable")
    alias_root = Path(local) / "Microsoft" / "WindowsApps"
    candidates = sorted(alias_root.glob("*.exe")) if alias_root.is_dir() else []
    for candidate in candidates:
        info = resolve_app_execution_alias(candidate)
        if info is not None:
            assert info.alias_path == candidate
            assert info.version == 3
            assert info.package_family_name
            assert info.aumid
            assert str(info.target_path)
            return
    pytest.skip("no installed AppExecutionAlias reparse point was available")
