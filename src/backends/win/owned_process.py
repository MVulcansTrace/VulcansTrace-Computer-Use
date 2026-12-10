"""Win32 no-activation launch and exact owned-process-tree lifecycle.

The launcher creates the child suspended, assigns it to a private Job Object,
and only then resumes its primary thread.  The job retains the authoritative
process set and kills any remaining descendants if the owning session exits.
"""
from __future__ import annotations

from dataclasses import dataclass
import ctypes
import errno
import os
import shutil
import struct
import subprocess
import threading
import time
import uuid
from pathlib import Path, PureWindowsPath
from typing import Any, Mapping, Sequence

from ...platform.authority import FOREGROUND_LOCK_KEY
from ...platform.dispatch_scope import AUXILIARY, YES, mark, record_effect
from . import _helpers

_CREATE_SUSPENDED = 0x00000004
_CREATE_NEW_CONSOLE = 0x00000010
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_STARTF_USESHOWWINDOW = 0x00000001
_SW_SHOWNOACTIVATE = 4
_JOB_OBJECT_BASIC_PROCESS_ID_LIST = 3
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_STILL_ACTIVE = 259
_WAIT_TIMEOUT_SECONDS = 0.05
_NEW_WINDOW_REENUMERATION_DELAY_SECONDS = 0.5
_WM_CLOSE = 0x0010
_VK_NONAME = 0xFC
_KEYEVENTF_KEYUP = 0x0002
_FOCUS_GUARD_SECONDS = 10.0
_IO_REPARSE_TAG_APPEXECLINK = 0x8000001B
IO_REPARSE_TAG_APPEXECLINK = _IO_REPARSE_TAG_APPEXECLINK
_APPEXECLINK_VERSION = 3
_FSCTL_GET_REPARSE_POINT = 0x000900A8
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_MAXIMUM_REPARSE_DATA_BUFFER_SIZE = 16 * 1024


@dataclass(frozen=True)
class AppExecutionAliasInfo:
    """Resolved metadata for an NTFS AppExecutionAlias (IO_REPARSE_TAG_APPEXECLINK)."""

    alias_path: Path
    target_path: Path
    package_family_name: str
    aumid: str
    app_type: str = ""
    version: int = 3
    raw_tag: int = _IO_REPARSE_TAG_APPEXECLINK

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_alias": True,
            "alias_path": str(self.alias_path),
            "target_path": str(self.target_path),
            "package_family_name": self.package_family_name,
            "aumid": self.aumid,
            "app_type": self.app_type,
            "version": self.version,
            "raw_tag": f"0x{self.raw_tag:08X}",
        }


def parse_app_exec_link_buffer(
    raw: bytes,
    alias_path: Path | str | None = None,
) -> AppExecutionAliasInfo | None:
    """Parse a raw reparse point buffer into AppExecutionAliasInfo.

    Platform-independent and safe to call on captured buffers during tests.
    """
    if len(raw) < 12:
        return None
    tag, data_len, _reserved = struct.unpack_from("<IHH", raw, 0)
    if (
        tag != _IO_REPARSE_TAG_APPEXECLINK
        or data_len < 4
        or data_len > _MAXIMUM_REPARSE_DATA_BUFFER_SIZE - 8
        or len(raw) < 8 + data_len
    ):
        return None
    data = raw[8 : 8 + data_len]
    version = struct.unpack_from("<I", data, 0)[0]
    str_data = data[4:]
    if version != _APPEXECLINK_VERSION or len(str_data) % 2:
        return None

    strings: list[str] = []
    pos = 0
    while pos < len(str_data):
        null_idx = -1
        for index in range(pos, len(str_data) - 1, 2):
            if str_data[index : index + 2] == b"\x00\x00":
                null_idx = index
                break
        if null_idx < 0:
            return None
        try:
            value = str_data[pos:null_idx].decode("utf-16le", errors="strict")
        except UnicodeDecodeError:
            return None
        strings.append(value)
        pos = null_idx + 2

    if len(strings) < 3 or not all(strings[:3]):
        return None
    package_family, aumid, target = strings[:3]
    app_type = strings[3] if len(strings) > 3 else ""
    alias = (
        Path(alias_path)
        if alias_path is not None
        else Path(PureWindowsPath(target).name)
    )
    return AppExecutionAliasInfo(
        alias_path=alias,
        target_path=Path(target),
        package_family_name=package_family,
        aumid=aumid,
        app_type=app_type,
        version=version,
        raw_tag=tag,
    )


def _configure_reparse_api(kernel32: Any) -> None:
    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.DeviceIoControl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.c_void_p,
    ]
    kernel32.DeviceIoControl.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int


def resolve_app_execution_alias(
    executable_path: str | Path,
) -> AppExecutionAliasInfo | None:
    """Inspect an AppExecutionAlias reparse point without dereferencing it."""
    if os.name != "nt":
        return None
    path = Path(executable_path).expanduser()
    if not path.is_absolute():
        path = path.absolute()
    if not path.is_file():
        return None

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _configure_reparse_api(kernel32)
    handle_value = int(
        kernel32.CreateFileW(
            str(path),
            0,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        or 0
    )
    if handle_value in (0, ctypes.c_void_p(-1).value):
        return None

    try:
        buffer = (ctypes.c_ubyte * _MAXIMUM_REPARSE_DATA_BUFFER_SIZE)()
        bytes_returned = ctypes.c_ulong(0)
        ok = kernel32.DeviceIoControl(
            ctypes.c_void_p(handle_value),
            _FSCTL_GET_REPARSE_POINT,
            None,
            0,
            buffer,
            len(buffer),
            ctypes.byref(bytes_returned),
            None,
        )
        if (
            not ok
            or bytes_returned.value < 8
            or bytes_returned.value > len(buffer)
        ):
            return None
        raw_bytes = bytes(buffer[: bytes_returned.value])
        return parse_app_exec_link_buffer(raw_bytes, alias_path=path)
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle_value))

class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", ctypes.c_ulong),
        ("dwY", ctypes.c_ulong),
        ("dwXSize", ctypes.c_ulong),
        ("dwYSize", ctypes.c_ulong),
        ("dwXCountChars", ctypes.c_ulong),
        ("dwYCountChars", ctypes.c_ulong),
        ("dwFillAttribute", ctypes.c_ulong),
        ("dwFlags", ctypes.c_ulong),
        ("wShowWindow", ctypes.c_ushort),
        ("cbReserved2", ctypes.c_ushort),
        ("lpReserved2", ctypes.POINTER(ctypes.c_ubyte)),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_ulong),
        ("dwThreadId", ctypes.c_ulong),
    ]


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", ctypes.c_ulong),
        ("dwHighDateTime", ctypes.c_ulong),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", ctypes.c_ulong),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_ulong),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_ulong),
        ("SchedulingClass", ctypes.c_ulong),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _win32_error(operation: str) -> OSError:
    code = ctypes.get_last_error()
    return OSError(code, f"{operation} failed: {ctypes.FormatError(code)}")


def _environment_block(overrides: Mapping[str, str] | None) -> Any:
    if overrides is None:
        return None
    environment = {**os.environ, **{str(key): str(value) for key, value in overrides.items()}}
    entries = [f"{key}={value}" for key, value in environment.items()]
    entries.sort(key=str.casefold)
    return ctypes.create_unicode_buffer("\0".join(entries) + "\0\0")


def _filetime_value(value: _FILETIME) -> int:
    return (int(value.dwHighDateTime) << 32) | int(value.dwLowDateTime)


def _revoke_foreground_eligibility(user32: Any) -> None:
    """Send the reserved ``VK_NONAME`` down/up that revokes the suspended
    child's inherited foreground eligibility before its first instruction.

    It updates Windows' last-input ownership without producing a character,
    so it is real global input injection: dispatch, AUXILIARY (the caller
    asked to launch an application, not to press a key), and bound to the
    one key the window-selecting grant admits as its ``foreground_key`` -
    the sink presents that key as material, so a grant that binds another
    key, or none, refuses before the first ``keybd_event``.
    """
    mark(ownership=AUXILIARY)
    _helpers._dispatch_leg(
        YES,
        "win32.keybd_event",
        detail="VK_NONAME foreground-eligibility revocation",
        ownership=AUXILIARY,
        material={"key": FOREGROUND_LOCK_KEY},
    )
    user32.keybd_event(_VK_NONAME, 0, 0, 0)
    user32.keybd_event(_VK_NONAME, 0, _KEYEVENTF_KEYUP, 0)



class WindowsOwnedProcessTree:
    """One exact CreateProcess root and its non-breakaway Job Object tree."""

    def __init__(
        self,
        *,
        kernel32: Any,
        user32: Any,
        job_handle: int,
        process_handle: int,
        root_pid: int,
        root_creation_time_100ns: int,
        executable: Path,
        arguments: tuple[str, ...],
        foreground_before: int,
        alias_info: AppExecutionAliasInfo | None = None,
    ) -> None:
        self.alias_info = alias_info
        self._kernel32 = kernel32
        self._user32 = user32
        self._job_handle = job_handle
        self._process_handle = process_handle
        self.root_pid = root_pid
        self.root_creation_time_100ns = root_creation_time_100ns
        self.executable = executable
        self.arguments = arguments
        self.foreground_before = foreground_before
        self.launch_id = f"win-launch:{uuid.uuid4().hex}"
        self.created_at_ns = time.time_ns()
        self._closed = False
        self._focus_guard_stop = threading.Event()
        self._activation_allowed = False
        self._foreground_theft_observed = False
        self._foreground_theft_hwnd = 0
        self._focus_guard_thread = threading.Thread(
            target=self._guard_foreground,
            name=f"vtcu-focus-guard-{root_pid}",
            daemon=True,
        )
        self._focus_guard_thread.start()

    @classmethod
    def launch(
        cls,
        executable: str | Path,
        *,
        arguments: Sequence[str] = (),
        environment: Mapping[str, str] | None = None,
    ) -> "WindowsOwnedProcessTree":
        if os.name != "nt":
            raise RuntimeError("managed Windows launch requires native Windows")
        path = Path(executable).expanduser()
        if not path.is_absolute():
            # A bare command name is PATH-resolvable, and the session layer
            # already promises exactly that ("no executable X on PATH ...",
            # src/session.py). Resolving against the cwd instead made that
            # promise unkeepable and named a path the caller never supplied:
            # under the federation companion the cwd is a WSL UNC share, so
            # `exe: "notepad.exe"` was refused as
            # "not a file: \\wsl.localhost\...\<lane dir>\notepad.exe" while
            # the program sat on PATH (reproduced model-free).
            resolved = shutil.which(str(executable))
            if resolved is None and path.parent == Path("."):
                raise FileNotFoundError(errno.ENOENT, "not on PATH", str(executable))
            path = Path(resolved) if resolved else path.absolute()
        if not path.is_file():
            # FileNotFoundError, never ValueError: the session turns this into
            # a refusal that names PATH and the attach-object alternative.
            raise FileNotFoundError(errno.ENOENT, "not a file", str(path))
        alias_info = resolve_app_execution_alias(path)
        args = tuple(str(value) for value in arguments)
        if any("\0" in value for value in (str(path), *args)):
            raise ValueError("launch executable and arguments must not contain NUL")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        cls._configure_api(kernel32, user32)
        job_handle = int(kernel32.CreateJobObjectW(None, None) or 0)
        if not job_handle:
            raise _win32_error("CreateJobObjectW")

        limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(
            ctypes.c_void_p(job_handle),
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits),
            ctypes.sizeof(limits),
        ):
            kernel32.CloseHandle(ctypes.c_void_p(job_handle))
            raise _win32_error("SetInformationJobObject")

        startup = _STARTUPINFOW()
        startup.cb = ctypes.sizeof(startup)
        startup.dwFlags = _STARTF_USESHOWWINDOW
        startup.wShowWindow = _SW_SHOWNOACTIVATE
        process = _PROCESS_INFORMATION()
        command_line = ctypes.create_unicode_buffer(
            subprocess.list2cmdline([str(path), *args])
        )
        environment_block = _environment_block(environment)
        # CREATE_NEW_CONSOLE: a console child gets a console of its own (a GUI
        # child ignores the flag) instead of the companion's, whose standard
        # input is the session's JSONL request pipe. Live: an
        # owned powershell.exe read the next request line off that pipe as
        # pipeline input, the companion never received it, and the Windows
        # lane closed.
        flags = (
            _CREATE_SUSPENDED
            | _CREATE_NEW_CONSOLE
            | _CREATE_NEW_PROCESS_GROUP
            | _CREATE_UNICODE_ENVIRONMENT
        )
        foreground_before = int(user32.GetForegroundWindow() or 0)
        # Process creation is the requested mutation of a `launch` request
        # and it changes the host, so it is marked at invocation: a launch
        # that creates a suspended child and then fails its job-object
        # setup has still created a process, and a receipt that says
        # otherwise invites a duplicate launch.
        mark()
        _helpers._dispatch_leg(YES, "win32.CreateProcessW", detail="owned launch")
        created = kernel32.CreateProcessW(
            str(path),
            command_line,
            None,
            None,
            False,
            flags,
            environment_block,
            str(path.parent),
            ctypes.byref(startup),
            ctypes.byref(process),
        )
        if not created:
            # Invocation and effect are separate facts, which is exactly
            # what this model exists to express. The primitive WAS invoked
            # (YES, above), and Win32 reported that no process was created,
            # so the effect is a KNOWN zero rather than an unknown. That
            # pair - YES plus `not_applied` - keeps a retry safe here
            # without ever claiming the call never happened.
            record_effect("not_applied")
            kernel32.CloseHandle(ctypes.c_void_p(job_handle))
            raise _win32_error("CreateProcessW")

        process_handle = int(process.hProcess or 0)
        thread_handle = int(process.hThread or 0)
        try:
            if not kernel32.AssignProcessToJobObject(
                ctypes.c_void_p(job_handle), ctypes.c_void_p(process_handle)
            ):
                # Rollback after a created process: real termination, so it
                # is recorded. AUXILIARY - undoing our own failed setup is
                # not the requested mutation.
                mark(ownership=AUXILIARY)
                _helpers._dispatch_leg(
                    YES, "win32.TerminateProcess", detail="launch rollback",
                    ownership=AUXILIARY,
                )
                kernel32.TerminateProcess(ctypes.c_void_p(process_handle), 1)
                raise _win32_error("AssignProcessToJobObject")
            creation = _FILETIME()
            exit_time = _FILETIME()
            kernel_time = _FILETIME()
            user_time = _FILETIME()
            if not kernel32.GetProcessTimes(
                ctypes.c_void_p(process_handle),
                ctypes.byref(creation),
                ctypes.byref(exit_time),
                ctypes.byref(kernel_time),
                ctypes.byref(user_time),
            ):
                mark(ownership=AUXILIARY)
                _helpers._dispatch_leg(
                    YES, "win32.TerminateJobObject", detail="launch rollback",
                    ownership=AUXILIARY,
                )
                kernel32.TerminateJobObject(ctypes.c_void_p(job_handle), 1)
                raise _win32_error("GetProcessTimes")
            _revoke_foreground_eligibility(user32)
            resumed = int(kernel32.ResumeThread(ctypes.c_void_p(thread_handle)))
            if resumed == 0xFFFFFFFF:
                mark(ownership=AUXILIARY)
                _helpers._dispatch_leg(
                    YES, "win32.TerminateJobObject", detail="launch rollback",
                    ownership=AUXILIARY,
                )
                kernel32.TerminateJobObject(ctypes.c_void_p(job_handle), 1)
                raise _win32_error("ResumeThread")
            return cls(
                kernel32=kernel32,
                user32=user32,
                job_handle=job_handle,
                process_handle=process_handle,
                root_pid=int(process.dwProcessId),
                root_creation_time_100ns=_filetime_value(creation),
                executable=path,
                arguments=args,
                foreground_before=foreground_before,
                alias_info=alias_info,
            )
        except Exception:
            kernel32.CloseHandle(ctypes.c_void_p(process_handle))
            kernel32.CloseHandle(ctypes.c_void_p(job_handle))
            raise
        finally:
            if thread_handle:
                kernel32.CloseHandle(ctypes.c_void_p(thread_handle))

    @staticmethod
    def _configure_api(kernel32: Any, user32: Any) -> None:
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        kernel32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_ulong,
        ]
        kernel32.SetInformationJobObject.restype = ctypes.c_int
        kernel32.CreateProcessW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(_STARTUPINFOW),
            ctypes.POINTER(_PROCESS_INFORMATION),
        ]
        kernel32.CreateProcessW.restype = ctypes.c_int
        kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.AssignProcessToJobObject.restype = ctypes.c_int
        kernel32.QueryInformationJobObject.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
        ]
        kernel32.QueryInformationJobObject.restype = ctypes.c_int
        kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        kernel32.TerminateJobObject.restype = ctypes.c_int
        kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        kernel32.TerminateProcess.restype = ctypes.c_int
        kernel32.ResumeThread.argtypes = [ctypes.c_void_p]
        kernel32.ResumeThread.restype = ctypes.c_ulong
        kernel32.GetProcessTimes.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        kernel32.GetProcessTimes.restype = ctypes.c_int
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = ctypes.c_void_p
        user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        user32.GetWindowThreadProcessId.restype = ctypes.c_ulong
        user32.keybd_event.argtypes = [
            ctypes.c_ubyte,
            ctypes.c_ubyte,
            ctypes.c_ulong,
            ctypes.c_size_t,
        ]
        user32.keybd_event.restype = None
        user32.PostMessageW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_size_t,
            ctypes.c_ssize_t,
        ]
        user32.PostMessageW.restype = ctypes.c_int

    def _guard_foreground(self) -> None:
        """Watch for the launched tree taking the foreground during the
        launch-time focus-denial window, and report it.

        This thread restores nothing. Putting the foreground back is a
        cleanup effect and the thread outlives the ``launch``
        operation, whose grant is consumed when that operation ends - so no
        grant is, or can be, in force here. The denial itself is the
        admitted ``VK_NONAME`` preparation effect at launch; whatever that
        did not prevent is observed, published on the receipt, and left for
        an explicitly admitted operation to act on.
        """
        deadline = time.monotonic() + _FOCUS_GUARD_SECONDS
        while not self._focus_guard_stop.wait(_WAIT_TIMEOUT_SECONDS):
            if time.monotonic() >= deadline:
                return
            try:
                owned_pids = set(self.process_ids())
            except Exception:
                return
            if not owned_pids:
                return
            foreground = int(self._user32.GetForegroundWindow() or 0)
            if foreground <= 0:
                continue
            foreground_pid = ctypes.c_ulong()
            self._user32.GetWindowThreadProcessId(
                ctypes.c_void_p(foreground),
                ctypes.byref(foreground_pid),
            )
            if int(foreground_pid.value) in owned_pids:
                self._foreground_theft_observed = True
                self._foreground_theft_hwnd = foreground

    def _focus_guard_receipt(self) -> dict[str, Any]:
        return {
            "active": self._focus_guard_thread.is_alive(),
            "activation_allowed": self._activation_allowed,
            "foreground_theft_observed": self._foreground_theft_observed,
            "foreground_theft_hwnd": self._foreground_theft_hwnd,
            "restoration": "withheld",
            "restoration_withheld_reason": "no_operation_grant",
        }

    def allow_activation(self) -> None:
        """Stop launch-time focus denial before an explicit exact-HWND attach."""
        self._activation_allowed = True
        self._focus_guard_stop.set()
        self._focus_guard_thread.join(timeout=0.5)

    def process_ids(self) -> list[int]:
        if self._closed:
            return []
        for size in (4096, 16384, 65536):
            buffer = ctypes.create_string_buffer(size)
            returned = ctypes.c_ulong()
            if self._kernel32.QueryInformationJobObject(
                ctypes.c_void_p(self._job_handle),
                _JOB_OBJECT_BASIC_PROCESS_ID_LIST,
                buffer,
                size,
                ctypes.byref(returned),
            ):
                count = int(ctypes.c_ulong.from_buffer(buffer, 4).value)
                offset = 8
                pointer_size = ctypes.sizeof(ctypes.c_size_t)
                if offset + count * pointer_size > size:
                    continue
                return sorted(
                    int(ctypes.c_size_t.from_buffer(buffer, offset + index * pointer_size).value)
                    for index in range(count)
                )
            if ctypes.get_last_error() != 234:  # ERROR_MORE_DATA
                raise _win32_error("QueryInformationJobObject")
        raise RuntimeError("owned process tree exceeds the bounded PID receipt")

    def status(self) -> dict[str, Any]:
        process_ids = self.process_ids()
        alias_record = self.alias_info.to_dict() if self.alias_info else {"is_alias": False}
        exit_code = ctypes.c_ulong()
        root_exit_code: int | None = None
        if not self._closed and self._kernel32.GetExitCodeProcess(
            ctypes.c_void_p(self._process_handle), ctypes.byref(exit_code)
        ):
            root_exit_code = int(exit_code.value)
        foreground_now = int(self._user32.GetForegroundWindow() or 0)
        return {
            "schema": "vtcu.windows_owned_launch/1",
            "launch_id": self.launch_id,
            "root_pid": self.root_pid,
            "root_creation_time_100ns": self.root_creation_time_100ns,
            "root_running": root_exit_code == _STILL_ACTIVE,
            "root_exit_code": None if root_exit_code == _STILL_ACTIVE else root_exit_code,
            "executable": str(self.executable),
            "arguments": list(self.arguments),
            "created_at_ns": self.created_at_ns,
            "creation": {
                "api": "CreateProcessW",
                "application_name_exact": True,
                "created_suspended": True,
                "assigned_to_job_before_resume": True,
                "new_process_group": True,
                "startup_show_mode": "SW_SHOWNOACTIVATE",
                "app_execution_alias_activation": (
                    "preserved" if self.alias_info is not None else "not_applicable"
                ),
                "foreground_denial_input": "keybd_event(VK_NONAME down/up)",
            },
            "alias": alias_record,
            "job": {
                "kill_on_job_close": True,
                "breakaway_allowed": False,
                "process_ids": process_ids,
                "active_process_count": len(process_ids),
            },
            "focus_guard": self._focus_guard_receipt(),
            "foreground_before": self.foreground_before,
            "foreground_now": foreground_now,
            "foreground_unchanged": foreground_now == self.foreground_before,
            "closed": self._closed,
        }

    def _post_close_to_owned_windows(
        self,
        process_ids: set[int],
        *,
        exclude_hwnds: set[int] | None = None,
    ) -> list[int]:
        if not process_ids:
            return []
        windows: list[int] = []
        callback_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_ssize_t)

        @callback_type
        def collect(hwnd: int, _lparam: int) -> int:
            pid = ctypes.c_ulong()
            self._user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            native = int(hwnd or 0)
            if (
                int(pid.value) in process_ids
                and native
                and (exclude_hwnds is None or native not in exclude_hwnds)
                and self._user32.PostMessageW(
                    ctypes.c_void_p(native), _WM_CLOSE, 0, 0
                )
            ):
                windows.append(native)
            return 1

        self._user32.EnumWindows.argtypes = [callback_type, ctypes.c_ssize_t]
        self._user32.EnumWindows.restype = ctypes.c_int
        if not self._user32.EnumWindows(collect, 0):
            raise _win32_error("EnumWindows")
        return sorted(set(windows))

    def close(self, *, timeout: float = 5.0, force: bool = False) -> dict[str, Any]:
        if self._closed:
            return {
                "status": "closed",
                "launch_id": self.launch_id,
                "already_closed": True,
                "remaining_process_ids": [],
                "close_hwnds": [],
                "initial_close_hwnds": [],
                "new_close_hwnds": [],
                "close_reenumerated": False,
                "forced": False,
            }
        before = self.process_ids()
        if before:
            # WM_CLOSE runs the owned windows' own close handlers,
            # and this cleanup has no gate that could present an effect
            # boundary for them, so a restricting operation refuses here -
            # before the focus guard is stopped or anything is marked: the
            # tree, its handles, its guard and its ownership stay as they were.
            _helpers._refuse_ungated("win32.PostMessageW")
        self._focus_guard_stop.set()
        self._focus_guard_thread.join(timeout=0.5)
        if before:
            _helpers._dispatch_leg(YES, "win32.PostMessageW", detail="WM_CLOSE to owned windows")
            # Admitted, and marked at invocation: a WM_CLOSE the window never
            # answers is still a dispatch; whether it closed is the
            # postcondition. Never ahead of the guard.
            mark()
        initial_close_hwnds = self._post_close_to_owned_windows(set(before))
        timeout_seconds = max(0.0, float(timeout))
        started = time.monotonic()
        deadline = started + timeout_seconds
        reenumeration_delay = (
            min(_NEW_WINDOW_REENUMERATION_DELAY_SECONDS, timeout_seconds / 2.0)
            if timeout_seconds > 0
            else None
        )
        reenumeration_at = (
            started + reenumeration_delay
            if reenumeration_delay is not None
            else None
        )
        close_reenumerated = False
        new_close_hwnds: list[int] = []
        remaining = self.process_ids()
        while remaining and time.monotonic() < deadline:
            now = time.monotonic()
            wake_at = deadline
            if reenumeration_at is not None and not close_reenumerated:
                wake_at = min(wake_at, reenumeration_at)
            wait = min(_WAIT_TIMEOUT_SECONDS, max(0.0, wake_at - now))
            if wait > 0:
                time.sleep(wait)
            remaining = self.process_ids()
            if (
                remaining
                and reenumeration_at is not None
                and not close_reenumerated
                and time.monotonic() >= reenumeration_at
            ):
                _helpers._dispatch_leg(
                    YES, "win32.PostMessageW", detail="WM_CLOSE reenumeration"
                )
                # Admitted: dispatched from here, never ahead of the guard.
                mark()
                new_close_hwnds = self._post_close_to_owned_windows(
                    set(remaining),
                    exclude_hwnds=set(initial_close_hwnds),
                )
                close_reenumerated = True
        close_hwnds = sorted({*initial_close_hwnds, *new_close_hwnds})
        forced = bool(remaining and force)
        forced_process_ids = list(remaining) if forced else []
        if forced:
            _helpers._dispatch_leg(YES, "win32.TerminateJobObject", detail="force close owned tree")
            # Admitted: dispatched from here, never ahead of the guard.
            mark()
            if not self._kernel32.TerminateJobObject(
                ctypes.c_void_p(self._job_handle), 1
            ):
                raise _win32_error("TerminateJobObject")
            force_deadline = time.monotonic() + 5.0
            while remaining and time.monotonic() < force_deadline:
                time.sleep(_WAIT_TIMEOUT_SECONDS)
                remaining = self.process_ids()
        receipt = {
            "launch_id": self.launch_id,
            "already_closed": False,
            "process_ids_before": before,
            "close_hwnds": close_hwnds,
            "initial_close_hwnds": initial_close_hwnds,
            "new_close_hwnds": new_close_hwnds,
            "close_reenumerated": close_reenumerated,
            "close_reenumeration_delay_seconds": reenumeration_delay,
            "remaining_process_ids": remaining,
            "forced": forced,
            "forced_process_ids": forced_process_ids,
        }
        if remaining:
            return {"status": "still_running", **receipt}
        self._kernel32.CloseHandle(ctypes.c_void_p(self._process_handle))
        self._kernel32.CloseHandle(ctypes.c_void_p(self._job_handle))
        self._process_handle = 0
        self._job_handle = 0
        self._closed = True
        return {"status": "closed", **receipt}
