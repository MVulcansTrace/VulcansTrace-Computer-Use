"""Native Windows display-topology and DPI-awareness truth.

The provider reads active CCD paths, correlates them with HMONITOR and MSS
geometry, redacts durable hardware paths, and projects the result into the
provider-neutral :mod:`src.platform.display_contracts` model.  It never changes
display settings.  On any ambiguity it returns an unresolved model rather than
allowing the MSS virtual desktop to impersonate one physical monitor.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import platform
import sys
import threading
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence

from .display_contracts import DisplayMode, DisplayModel, DisplayOutput


SNAPSHOT_SCHEMA = "vtcu.windows_topology_snapshot/1"
PROVIDER_SOURCE = "win32_displayconfig"

_QDC_ONLY_ACTIVE_PATHS = 0x00000002
_QDC_VIRTUAL_MODE_AWARE = 0x00000010
_DISPLAYCONFIG_PATH_ACTIVE = 0x00000001
_DISPLAYCONFIG_PATH_SUPPORT_VIRTUAL_MODE = 0x00000008
_DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE = 1
_DISPLAYCONFIG_PATH_MODE_IDX_INVALID = 0xFFFFFFFF
_DISPLAYCONFIG_PATH_SOURCE_MODE_IDX_INVALID = 0xFFFF
_DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME = 1
_DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME = 2
_ERROR_SUCCESS = 0
_ERROR_ACCESS_DENIED = 5
_ERROR_INSUFFICIENT_BUFFER = 122
_MONITORINFOF_PRIMARY = 0x00000001
_MDT_EFFECTIVE_DPI = 0
_MONITOR_DEFAULTTONEAREST = 0x00000002

_ROTATION_DEGREES = {1: 0, 2: 90, 3: 180, 4: 270}
_DPI_CONTEXT_NAMES = (
    ("per_monitor_v2", -4),
    ("per_monitor", -3),
    ("system", -2),
    ("unaware", -1),
    ("unaware_gdi_scaled", -5),
)

_UINT16 = ctypes.c_uint16
_UINT32 = ctypes.c_uint32
_INT32 = ctypes.c_int32
_UINT64 = ctypes.c_uint64
_BOOL = ctypes.c_int32
_LONG = ctypes.c_int32


class WindowsTopologyError(RuntimeError):
    """Typed native topology failure with its Win32 stage and error code."""

    def __init__(self, stage: str, code: int, detail: str = "") -> None:
        self.stage = stage
        self.code = int(code)
        self.detail = detail
        message = f"{stage} failed with Windows error {self.code}"
        if detail:
            message += f": {detail}"
        super().__init__(message)


class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", _UINT32), ("HighPart", _INT32)]


class _POINTL(ctypes.Structure):
    _fields_ = [("x", _INT32), ("y", _INT32)]


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", _INT32),
        ("top", _INT32),
        ("right", _INT32),
        ("bottom", _INT32),
    ]


class _RATIONAL(ctypes.Structure):
    _fields_ = [("Numerator", _UINT32), ("Denominator", _UINT32)]


class _REGION(ctypes.Structure):
    _fields_ = [("cx", _UINT32), ("cy", _UINT32)]


class _SOURCE_MODE(ctypes.Structure):
    _fields_ = [
        ("width", _UINT32),
        ("height", _UINT32),
        ("pixelFormat", _UINT32),
        ("position", _POINTL),
    ]


class _VIDEO_SIGNAL_INFO(ctypes.Structure):
    _fields_ = [
        ("pixelRate", _UINT64),
        ("hSyncFreq", _RATIONAL),
        ("vSyncFreq", _RATIONAL),
        ("activeSize", _REGION),
        ("totalSize", _REGION),
        ("additionalSignalInfo", _UINT32),
        ("scanLineOrdering", _UINT32),
    ]


class _TARGET_MODE(ctypes.Structure):
    _fields_ = [("targetVideoSignalInfo", _VIDEO_SIGNAL_INFO)]


class _DESKTOP_IMAGE_INFO(ctypes.Structure):
    _fields_ = [
        ("pathSourceSize", _POINTL),
        ("desktopImageRegion", _RECT),
        ("desktopImageClip", _RECT),
    ]


class _MODE_UNION(ctypes.Union):
    _fields_ = [
        ("targetMode", _TARGET_MODE),
        ("sourceMode", _SOURCE_MODE),
        ("desktopImageInfo", _DESKTOP_IMAGE_INFO),
    ]


class _MODE_INFO(ctypes.Structure):
    _anonymous_ = ("mode",)
    _fields_ = [
        ("infoType", _UINT32),
        ("id", _UINT32),
        ("adapterId", _LUID),
        ("mode", _MODE_UNION),
    ]


class _SOURCE_MODE_BITS(ctypes.LittleEndianStructure):
    _fields_ = [("cloneGroupId", _UINT32, 16), ("sourceModeInfoIdx", _UINT32, 16)]


class _SOURCE_MODE_INDEX(ctypes.Union):
    _anonymous_ = ("virtual",)
    _fields_ = [("modeInfoIdx", _UINT32), ("virtual", _SOURCE_MODE_BITS)]


class _PATH_SOURCE_INFO(ctypes.Structure):
    _anonymous_ = ("mode",)
    _fields_ = [
        ("adapterId", _LUID),
        ("id", _UINT32),
        ("mode", _SOURCE_MODE_INDEX),
        ("statusFlags", _UINT32),
    ]


class _TARGET_MODE_BITS(ctypes.LittleEndianStructure):
    _fields_ = [("desktopModeInfoIdx", _UINT32, 16), ("targetModeInfoIdx", _UINT32, 16)]


class _TARGET_MODE_INDEX(ctypes.Union):
    _anonymous_ = ("virtual",)
    _fields_ = [("modeInfoIdx", _UINT32), ("virtual", _TARGET_MODE_BITS)]


class _PATH_TARGET_INFO(ctypes.Structure):
    _anonymous_ = ("mode",)
    _fields_ = [
        ("adapterId", _LUID),
        ("id", _UINT32),
        ("mode", _TARGET_MODE_INDEX),
        ("outputTechnology", _UINT32),
        ("rotation", _UINT32),
        ("scaling", _UINT32),
        ("refreshRate", _RATIONAL),
        ("scanLineOrdering", _UINT32),
        ("targetAvailable", _BOOL),
        ("statusFlags", _UINT32),
    ]


class _PATH_INFO(ctypes.Structure):
    _fields_ = [
        ("sourceInfo", _PATH_SOURCE_INFO),
        ("targetInfo", _PATH_TARGET_INFO),
        ("flags", _UINT32),
    ]


class _DEVICE_INFO_HEADER(ctypes.Structure):
    _fields_ = [
        ("type", _UINT32),
        ("size", _UINT32),
        ("adapterId", _LUID),
        ("id", _UINT32),
    ]


class _SOURCE_DEVICE_NAME(ctypes.Structure):
    _fields_ = [
        ("header", _DEVICE_INFO_HEADER),
        ("viewGdiDeviceName", _UINT16 * 32),
    ]


class _TARGET_DEVICE_NAME(ctypes.Structure):
    _fields_ = [
        ("header", _DEVICE_INFO_HEADER),
        ("flags", _UINT32),
        ("outputTechnology", _UINT32),
        ("edidManufactureId", _UINT16),
        ("edidProductCodeId", _UINT16),
        ("connectorInstance", _UINT32),
        ("monitorFriendlyDeviceName", _UINT16 * 64),
        ("monitorDevicePath", _UINT16 * 128),
    ]


class _MONITORINFOEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", _UINT32),
        ("rcMonitor", _RECT),
        ("rcWork", _RECT),
        ("dwFlags", _UINT32),
        ("szDevice", _UINT16 * 32),
    ]


@dataclass(frozen=True)
class DpiAwarenessReceipt:
    """One process DPI-awareness bootstrap result."""

    status: str
    requested: str = "per_monitor_v2"
    observed_before: str = "unknown"
    observed_after: str = "unknown"
    set_result: str = "not_attempted"
    error_code: int = 0
    detail: str = ""

    @property
    def resolved(self) -> bool:
        return self.status == "resolved" and self.observed_after == self.requested

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["resolved"] = self.resolved
        return value


@dataclass(frozen=True)
class NativeDisplayPath:
    """Plain-Python active CCD path after native structure decoding."""

    adapter_low: int
    adapter_high: int
    source_id: int
    target_id: int
    gdi_device_name: str
    friendly_name: str
    target_identity: str
    x: int
    y: int
    width: int
    height: int
    rotation: int
    refresh_hz: float
    output_technology: int
    target_available: bool = True

    @property
    def source_key(self) -> tuple[int, int, int]:
        return (self.adapter_high, self.adapter_low, self.source_id)


@dataclass(frozen=True)
class NativeMonitor:
    """Plain-Python HMONITOR geometry and effective DPI."""

    handle: int
    gdi_device_name: str
    left: int
    top: int
    right: int
    bottom: int
    work_left: int
    work_top: int
    work_right: int
    work_bottom: int
    primary: bool
    dpi_x: int
    dpi_y: int

    @property
    def width(self) -> int:
        return self.right - self.left

    @property
    def height(self) -> int:
        return self.bottom - self.top

    @property
    def bounds(self) -> dict[str, int]:
        return {
            "left": self.left,
            "top": self.top,
            "width": self.width,
            "height": self.height,
        }

    @property
    def work_area(self) -> dict[str, int]:
        return {
            "left": self.work_left,
            "top": self.work_top,
            "width": self.work_right - self.work_left,
            "height": self.work_bottom - self.work_top,
        }


@dataclass(frozen=True)
class WindowsTopologyProbe:
    """Provider-neutral model plus persisted native diagnostic receipt."""

    model: DisplayModel
    receipt: dict[str, Any]

@dataclass(frozen=True)
class WindowsWindowContext:
    """Fresh HWND geometry/output/DPI binding for coordinate dispatch."""

    status: str
    window_id: str
    window_generation: int
    window_rect: dict[str, int]
    output_id: str
    output_bounds: dict[str, int]
    output_dpi_x: int
    output_dpi_y: int
    window_dpi: int
    window_awareness: str
    tool_awareness: str
    topology_fingerprint: str
    topology_generation: int
    global_bounds: dict[str, int]
    errors: tuple[str, ...] = ()

    @property
    def resolved(self) -> bool:
        return self.status == "resolved" and not self.errors

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["resolved"] = self.resolved
        return value


class _CtypesDpiApi:
    def __init__(self) -> None:
        loader = getattr(ctypes, "WinDLL", None)
        if os.name != "nt" or loader is None:
            raise OSError("Windows DPI APIs are unavailable on this host")
        self.user32 = loader("user32", use_last_error=True)
        self.set_process = self.user32.SetProcessDpiAwarenessContext
        self.set_process.argtypes = [ctypes.c_void_p]
        self.set_process.restype = _BOOL
        self.get_thread = self.user32.GetThreadDpiAwarenessContext
        self.get_thread.argtypes = []
        self.get_thread.restype = ctypes.c_void_p
        self.contexts_equal = self.user32.AreDpiAwarenessContextsEqual
        self.contexts_equal.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.contexts_equal.restype = _BOOL

    @staticmethod
    def _context(value: int) -> ctypes.c_void_p:
        return ctypes.c_void_p(value)

    def context_name(self) -> str:
        current = self.get_thread()
        if not current:
            return "unknown"
        for name, value in _DPI_CONTEXT_NAMES:
            if self.contexts_equal(current, self._context(value)):
                return name
        return "unknown"

    def set_per_monitor_v2(self) -> tuple[bool, int]:
        ctypes.set_last_error(0)
        ok = bool(self.set_process(self._context(-4)))
        return ok, int(ctypes.get_last_error()) if not ok else 0


class _CtypesWindowsDisplayApi:
    """Small read-only ctypes adapter over CCD, HMONITOR, and DPI APIs."""

    def __init__(self) -> None:
        loader = getattr(ctypes, "WinDLL", None)
        if os.name != "nt" or loader is None:
            raise OSError("native Windows display APIs are unavailable on this host")
        self.user32 = loader("user32", use_last_error=True)
        self.shcore = loader("shcore", use_last_error=True)

        self.get_sizes = self.user32.GetDisplayConfigBufferSizes
        self.get_sizes.argtypes = [_UINT32, ctypes.POINTER(_UINT32), ctypes.POINTER(_UINT32)]
        self.get_sizes.restype = _LONG

        self.query = self.user32.QueryDisplayConfig
        self.query.argtypes = [
            _UINT32,
            ctypes.POINTER(_UINT32),
            ctypes.POINTER(_PATH_INFO),
            ctypes.POINTER(_UINT32),
            ctypes.POINTER(_MODE_INFO),
            ctypes.c_void_p,
        ]
        self.query.restype = _LONG

        self.get_device_info = self.user32.DisplayConfigGetDeviceInfo
        self.get_device_info.argtypes = [ctypes.POINTER(_DEVICE_INFO_HEADER)]
        self.get_device_info.restype = _LONG

        self.enum_display_monitors = self.user32.EnumDisplayMonitors
        self.get_monitor_info = self.user32.GetMonitorInfoW
        self.get_monitor_info.argtypes = [ctypes.c_void_p, ctypes.POINTER(_MONITORINFOEXW)]
        self.get_monitor_info.restype = _BOOL

        self.get_dpi_for_monitor = self.shcore.GetDpiForMonitor
        self.get_dpi_for_monitor.argtypes = [
            ctypes.c_void_p,
            _UINT32,
            ctypes.POINTER(_UINT32),
            ctypes.POINTER(_UINT32),
        ]
        self.get_dpi_for_monitor.restype = _LONG

        self.get_window_rect = self.user32.GetWindowRect
        self.get_window_rect.argtypes = [ctypes.c_void_p, ctypes.POINTER(_RECT)]
        self.get_window_rect.restype = _BOOL
        self.monitor_from_window = self.user32.MonitorFromWindow
        self.monitor_from_window.argtypes = [ctypes.c_void_p, _UINT32]
        self.monitor_from_window.restype = ctypes.c_void_p
        self.get_dpi_for_window = self.user32.GetDpiForWindow
        self.get_dpi_for_window.argtypes = [ctypes.c_void_p]
        self.get_dpi_for_window.restype = _UINT32
        self.get_window_dpi_context = self.user32.GetWindowDpiAwarenessContext
        self.get_window_dpi_context.argtypes = [ctypes.c_void_p]
        self.get_window_dpi_context.restype = ctypes.c_void_p
        self.contexts_equal = self.user32.AreDpiAwarenessContextsEqual
        self.contexts_equal.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.contexts_equal.restype = _BOOL

    def _device_name(self, path: _PATH_INFO) -> tuple[str, str, str]:
        source = _SOURCE_DEVICE_NAME()
        source.header.type = _DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME
        source.header.size = ctypes.sizeof(source)
        source.header.adapterId = path.sourceInfo.adapterId
        source.header.id = path.sourceInfo.id
        status = int(
            self.get_device_info(
                ctypes.cast(ctypes.byref(source), ctypes.POINTER(_DEVICE_INFO_HEADER))
            )
        )
        if status != _ERROR_SUCCESS:
            raise WindowsTopologyError("DisplayConfigGetDeviceInfo(source)", status)

        target = _TARGET_DEVICE_NAME()
        target.header.type = _DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME
        target.header.size = ctypes.sizeof(target)
        target.header.adapterId = path.targetInfo.adapterId
        target.header.id = path.targetInfo.id
        status = int(
            self.get_device_info(
                ctypes.cast(ctypes.byref(target), ctypes.POINTER(_DEVICE_INFO_HEADER))
            )
        )
        if status != _ERROR_SUCCESS:
            raise WindowsTopologyError("DisplayConfigGetDeviceInfo(target)", status)
        return (
            _utf16_text(source.viewGdiDeviceName),
            _utf16_text(target.monitorFriendlyDeviceName),
            _utf16_text(target.monitorDevicePath),
        )

    def query_active_paths(self, *, max_attempts: int = 4) -> list[NativeDisplayPath]:
        flags = _QDC_ONLY_ACTIVE_PATHS | _QDC_VIRTUAL_MODE_AWARE
        for _attempt in range(max_attempts):
            path_count = _UINT32()
            mode_count = _UINT32()
            status = int(self.get_sizes(flags, ctypes.byref(path_count), ctypes.byref(mode_count)))
            if status != _ERROR_SUCCESS:
                raise WindowsTopologyError("GetDisplayConfigBufferSizes", status)
            if path_count.value <= 0 or mode_count.value <= 0:
                raise WindowsTopologyError(
                    "GetDisplayConfigBufferSizes", 0, "active path or mode count was zero"
                )
            paths = (_PATH_INFO * path_count.value)()
            modes = (_MODE_INFO * mode_count.value)()
            status = int(
                self.query(
                    flags,
                    ctypes.byref(path_count),
                    paths,
                    ctypes.byref(mode_count),
                    modes,
                    None,
                )
            )
            if status == _ERROR_INSUFFICIENT_BUFFER:
                continue
            if status != _ERROR_SUCCESS:
                detail = "interactive console access denied" if status == _ERROR_ACCESS_DENIED else ""
                raise WindowsTopologyError("QueryDisplayConfig", status, detail)
            return self._decode_paths(paths[: path_count.value], modes[: mode_count.value])
        raise WindowsTopologyError(
            "QueryDisplayConfig", _ERROR_INSUFFICIENT_BUFFER, "bounded retry exhausted"
        )

    def _decode_paths(
        self,
        paths: Sequence[_PATH_INFO],
        modes: Sequence[_MODE_INFO],
    ) -> list[NativeDisplayPath]:
        decoded: list[NativeDisplayPath] = []
        for path in paths:
            if not int(path.flags) & _DISPLAYCONFIG_PATH_ACTIVE:
                continue
            if not bool(path.targetInfo.targetAvailable):
                raise WindowsTopologyError(
                    "QueryDisplayConfig", 0, "active path target is transiently unavailable"
                )
            if int(path.flags) & _DISPLAYCONFIG_PATH_SUPPORT_VIRTUAL_MODE:
                mode_index = int(path.sourceInfo.sourceModeInfoIdx)
                invalid = _DISPLAYCONFIG_PATH_SOURCE_MODE_IDX_INVALID
            else:
                mode_index = int(path.sourceInfo.modeInfoIdx)
                invalid = _DISPLAYCONFIG_PATH_MODE_IDX_INVALID
            if mode_index == invalid or not 0 <= mode_index < len(modes):
                raise WindowsTopologyError(
                    "QueryDisplayConfig", 0, f"invalid source mode index {mode_index}"
                )
            mode = modes[mode_index]
            if int(mode.infoType) != _DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE:
                raise WindowsTopologyError(
                    "QueryDisplayConfig", 0, f"mode index {mode_index} is not a source mode"
                )
            if (
                int(mode.id) != int(path.sourceInfo.id)
                or _luid_key(mode.adapterId) != _luid_key(path.sourceInfo.adapterId)
            ):
                raise WindowsTopologyError(
                    "QueryDisplayConfig", 0, "source mode identity does not match its path"
                )
            gdi_name, friendly_name, target_path = self._device_name(path)
            if not gdi_name:
                raise WindowsTopologyError(
                    "DisplayConfigGetDeviceInfo(source)", 0, "empty GDI device name"
                )
            if not target_path:
                raise WindowsTopologyError(
                    "DisplayConfigGetDeviceInfo(target)", 0, "empty monitor device path"
                )
            source_mode = mode.sourceMode
            refresh = _rational_value(path.targetInfo.refreshRate)
            decoded.append(
                NativeDisplayPath(
                    adapter_low=int(path.sourceInfo.adapterId.LowPart),
                    adapter_high=int(path.sourceInfo.adapterId.HighPart),
                    source_id=int(path.sourceInfo.id),
                    target_id=int(path.targetInfo.id),
                    gdi_device_name=gdi_name,
                    friendly_name=friendly_name,
                    target_identity=hashlib.sha256(
                        target_path.encode("utf-8", errors="strict")
                    ).hexdigest(),
                    x=int(source_mode.position.x),
                    y=int(source_mode.position.y),
                    width=int(source_mode.width),
                    height=int(source_mode.height),
                    rotation=_ROTATION_DEGREES.get(int(path.targetInfo.rotation), -1),
                    refresh_hz=refresh,
                    output_technology=int(path.targetInfo.outputTechnology),
                    target_available=True,
                )
            )
        if not decoded:
            raise WindowsTopologyError("QueryDisplayConfig", 0, "no active desktop paths")
        return decoded

    def enum_monitors(self) -> list[NativeMonitor]:
        callback_factory = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
        callback_type = callback_factory(
            _BOOL,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(_RECT),
            ctypes.c_ssize_t,
        )
        monitors: list[NativeMonitor] = []
        callback_error: list[BaseException] = []

        @callback_type
        def callback(
            handle: Any,
            _hdc: Any,
            _rect: Any,
            _data: Any,
        ) -> int:
            try:
                info = _MONITORINFOEXW()
                info.cbSize = ctypes.sizeof(info)
                if not self.get_monitor_info(handle, ctypes.byref(info)):
                    raise WindowsTopologyError(
                        "GetMonitorInfoW", int(ctypes.get_last_error())
                    )
                dpi_x = _UINT32()
                dpi_y = _UINT32()
                status = int(
                    self.get_dpi_for_monitor(
                        handle,
                        _MDT_EFFECTIVE_DPI,
                        ctypes.byref(dpi_x),
                        ctypes.byref(dpi_y),
                    )
                )
                if status != _ERROR_SUCCESS:
                    raise WindowsTopologyError("GetDpiForMonitor", status)
                monitors.append(
                    NativeMonitor(
                        handle=int(handle or 0),
                        gdi_device_name=_utf16_text(info.szDevice),
                        left=int(info.rcMonitor.left),
                        top=int(info.rcMonitor.top),
                        right=int(info.rcMonitor.right),
                        bottom=int(info.rcMonitor.bottom),
                        work_left=int(info.rcWork.left),
                        work_top=int(info.rcWork.top),
                        work_right=int(info.rcWork.right),
                        work_bottom=int(info.rcWork.bottom),
                        primary=bool(int(info.dwFlags) & _MONITORINFOF_PRIMARY),
                        dpi_x=int(dpi_x.value),
                        dpi_y=int(dpi_y.value),
                    )
                )
                return 1
            except BaseException as exc:  # callback must not unwind through Win32
                callback_error.append(exc)
                return 0

        self.enum_display_monitors.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_RECT),
            callback_type,
            ctypes.c_ssize_t,
        ]
        self.enum_display_monitors.restype = _BOOL
        ctypes.set_last_error(0)
        ok = bool(self.enum_display_monitors(None, None, callback, 0))
        if callback_error:
            raise callback_error[0]
        if not ok:
            raise WindowsTopologyError("EnumDisplayMonitors", int(ctypes.get_last_error()))
        if not monitors:
            raise WindowsTopologyError("EnumDisplayMonitors", 0, "no desktop monitors")
        return monitors

    def window_metrics(self, hwnd: int) -> dict[str, Any]:
        """Read one HWND in the caller's Per-Monitor-V2 physical space."""
        if hwnd <= 0:
            raise WindowsTopologyError("window identity", 0, "HWND is not positive")
        handle = ctypes.c_void_p(hwnd)
        rect = _RECT()
        ctypes.set_last_error(0)
        if not self.get_window_rect(handle, ctypes.byref(rect)):
            raise WindowsTopologyError("GetWindowRect", int(ctypes.get_last_error()))
        monitor = self.monitor_from_window(handle, _MONITOR_DEFAULTTONEAREST)
        if not monitor:
            raise WindowsTopologyError("MonitorFromWindow", int(ctypes.get_last_error()))
        info = _MONITORINFOEXW()
        info.cbSize = ctypes.sizeof(info)
        if not self.get_monitor_info(monitor, ctypes.byref(info)):
            raise WindowsTopologyError("GetMonitorInfoW", int(ctypes.get_last_error()))
        window_dpi = int(self.get_dpi_for_window(handle))
        if window_dpi <= 0:
            raise WindowsTopologyError("GetDpiForWindow", int(ctypes.get_last_error()))
        context = self.get_window_dpi_context(handle)
        if not context:
            raise WindowsTopologyError(
                "GetWindowDpiAwarenessContext", int(ctypes.get_last_error())
            )
        awareness = "unknown"
        for name, value in _DPI_CONTEXT_NAMES:
            if self.contexts_equal(context, ctypes.c_void_p(value)):
                awareness = name
                break
        return {
            "window_rect": _rect_dict(rect),
            "monitor_bounds": _rect_dict(info.rcMonitor),
            "monitor_name": _utf16_text(info.szDevice),
            "window_dpi": window_dpi,
            "window_awareness": awareness,
        }


_dpi_lock = threading.Lock()
_dpi_receipt: Optional[DpiAwarenessReceipt] = None
_last_snapshot_lock = threading.Lock()
_last_snapshot: Optional[dict[str, Any]] = None


def _bootstrap_dpi_awareness(api: Any) -> DpiAwarenessReceipt:
    before = str(api.context_name())
    if before == "per_monitor_v2":
        return DpiAwarenessReceipt(
            status="resolved",
            observed_before=before,
            observed_after=before,
            set_result="already_correct",
        )
    try:
        changed, error = api.set_per_monitor_v2()
    except Exception as exc:
        return DpiAwarenessReceipt(
            status="error",
            observed_before=before,
            observed_after=str(api.context_name()),
            set_result="failed",
            detail=f"{type(exc).__name__}: {exc}",
        )
    after = str(api.context_name())
    if after == "per_monitor_v2":
        return DpiAwarenessReceipt(
            status="resolved",
            observed_before=before,
            observed_after=after,
            set_result="set" if changed else "already_set",
            error_code=int(error),
        )
    return DpiAwarenessReceipt(
        status="incompatible",
        observed_before=before,
        observed_after=after,
        set_result="failed" if not changed else "set_but_unobserved",
        error_code=int(error),
        detail="process DPI awareness is not Per-Monitor V2",
    )


def ensure_windows_dpi_awareness(api: Any = None) -> DpiAwarenessReceipt:
    """Establish Per-Monitor-V2 before Windows UIA/capture work.

    The production result is cached because process awareness is write-once.
    Injected adapters bypass the cache so Linux-safe contract tests can exercise
    every outcome.
    """

    global _dpi_receipt
    if api is not None:
        return _bootstrap_dpi_awareness(api)
    if os.name != "nt":
        return DpiAwarenessReceipt(
            status="not_applicable",
            observed_before="not_applicable",
            observed_after="not_applicable",
        )
    with _dpi_lock:
        if _dpi_receipt is None:
            try:
                _dpi_receipt = _bootstrap_dpi_awareness(_CtypesDpiApi())
            except Exception as exc:
                _dpi_receipt = DpiAwarenessReceipt(
                    status="error",
                    detail=f"{type(exc).__name__}: {exc}",
                )
        return _dpi_receipt


def probe_windows_topology(
    *,
    api: Any = None,
    mss_monitors: Optional[Sequence[Mapping[str, Any]]] = None,
    dpi_receipt: Optional[DpiAwarenessReceipt] = None,
) -> WindowsTopologyProbe:
    """Read one native Windows topology without mutating host state."""

    awareness = dpi_receipt or ensure_windows_dpi_awareness()
    if api is None and os.name != "nt":
        receipt = _unresolved_receipt(
            awareness,
            status="unavailable",
            errors=["native Windows display APIs are unavailable on this host"],
        )
        return WindowsTopologyProbe(
            _unresolved_model(awareness=awareness, status="unavailable"), receipt
        )
    try:
        native = api or _CtypesWindowsDisplayApi()
        paths = list(native.query_active_paths())
        monitors = list(native.enum_monitors())
        mss_values = (
            [dict(item) for item in mss_monitors]
            if mss_monitors is not None
            else _collect_mss_monitors()
        )
        return _build_windows_topology(paths, monitors, mss_values, awareness)
    except Exception as exc:
        error = str(exc)
        unavailable = isinstance(exc, OSError) or (
            isinstance(exc, WindowsTopologyError)
            and exc.code == _ERROR_ACCESS_DENIED
        )
        receipt = _unresolved_receipt(
            awareness,
            status="unavailable" if unavailable else "degraded",
            errors=[error],
        )
        return WindowsTopologyProbe(
            _unresolved_model(awareness=awareness, status=str(receipt["status"])), receipt
        )


def _build_windows_topology(
    paths: Sequence[NativeDisplayPath],
    monitors: Sequence[NativeMonitor],
    mss_monitors: Sequence[Mapping[str, Any]],
    awareness: DpiAwarenessReceipt,
) -> WindowsTopologyProbe:
    errors: list[str] = []
    if not awareness.resolved:
        errors.append(
            "DPI awareness is not resolved as Per-Monitor V2: "
            f"{awareness.status}/{awareness.observed_after}"
        )
    if not paths:
        errors.append("native path inventory is empty")
    if not monitors:
        errors.append("HMONITOR inventory is empty")

    monitor_by_name: dict[str, NativeMonitor] = {}
    for monitor in monitors:
        key = monitor.gdi_device_name.casefold()
        if not key:
            errors.append("HMONITOR has an empty GDI device name")
        elif key in monitor_by_name:
            errors.append(f"duplicate HMONITOR GDI device name: {monitor.gdi_device_name}")
        else:
            monitor_by_name[key] = monitor

    source_keys = [path.source_key for path in paths]
    clone_layout = len(source_keys) != len(set(source_keys))
    path_rects = [(path.x, path.y, path.width, path.height) for path in paths]
    if len(path_rects) != len(set(path_rects)):
        clone_layout = True
    layout = "single" if len(paths) == 1 else ("clone" if clone_layout else "extended")
    if clone_layout:
        errors.append("clone/mirror layout is not coordinate-qualified")

    if len(paths) != len(monitors) and not clone_layout:
        errors.append(
            f"active path/HMONITOR count mismatch: {len(paths)}/{len(monitors)}"
        )
    if sum(1 for monitor in monitors if monitor.primary) != 1:
        errors.append("HMONITOR inventory does not expose exactly one primary output")

    outputs: list[dict[str, Any]] = []
    display_outputs: list[DisplayOutput] = []
    for path in paths:
        monitor = monitor_by_name.get(path.gdi_device_name.casefold())
        if monitor is None:
            errors.append(
                f"active path has no HMONITOR mapping: {path.gdi_device_name}"
            )
            continue
        if path.rotation not in (0, 90, 180, 270):
            errors.append(
                f"active path has unknown rotation for {path.gdi_device_name}: {path.rotation}"
            )
        native_bounds = {
            "left": path.x,
            "top": path.y,
            "width": path.width,
            "height": path.height,
        }
        if native_bounds != monitor.bounds:
            errors.append(
                f"CCD/HMONITOR geometry mismatch for {path.gdi_device_name}: "
                f"{native_bounds!r} != {monitor.bounds!r}"
            )
        if monitor.dpi_x <= 0 or monitor.dpi_y <= 0:
            errors.append(f"invalid effective DPI for {path.gdi_device_name}")
        scale = monitor.dpi_x / 96.0 if monitor.dpi_x > 0 else 0.0
        provider_id = f"win32:{path.target_identity[:16]}"
        output_name = path.friendly_name or path.gdi_device_name
        mode = {
            "width": path.width,
            "height": path.height,
            "refresh_hz": path.refresh_hz,
            "bit_depth": 0,
        }
        output = {
            "provider_id": provider_id,
            "identity_sha256": path.target_identity,
            "name": output_name,
            "gdi_device_name": path.gdi_device_name,
            "physical_bounds": native_bounds,
            "work_area": monitor.work_area,
            "dpi_x": monitor.dpi_x,
            "dpi_y": monitor.dpi_y,
            "scale": scale,
            "rotation": path.rotation,
            "primary": monitor.primary,
            "mode": mode,
            "output_technology": path.output_technology,
        }
        outputs.append(output)
        logical_scale = scale if scale > 0 else 1.0
        display_outputs.append(
            DisplayOutput(
                provider_id=provider_id,
                name=output_name,
                logical_x=round(path.x / logical_scale),
                logical_y=round(path.y / logical_scale),
                logical_width=round(path.width / logical_scale),
                logical_height=round(path.height / logical_scale),
                physical_x=path.x,
                physical_y=path.y,
                physical_width=path.width,
                physical_height=path.height,
                scale=scale,
                rotation=path.rotation,
                primary=monitor.primary,
                enabled=True,
                mode=DisplayMode(
                    width=path.width,
                    height=path.height,
                    refresh_hz=path.refresh_hz,
                    bit_depth=0,
                ),
                source=PROVIDER_SOURCE,
                effective_dpi_x=monitor.dpi_x,
                effective_dpi_y=monitor.dpi_y,
                work_area=monitor.work_area,
            )
        )

    outputs.sort(key=_output_sort_key)
    display_outputs.sort(
        key=lambda item: (
            not item.primary,
            item.physical_x,
            item.physical_y,
            item.provider_id,
        )
    )
    global_bounds = _global_bounds(monitors)
    mss = _mss_parity(mss_monitors, monitors, global_bounds)
    if not mss["available"]:
        errors.append("MSS monitor inventory is unavailable")
    elif not mss["parity"]:
        errors.extend(str(item) for item in mss["errors"])

    fingerprint = _topology_fingerprint(outputs, global_bounds, layout) if outputs else ""
    status = "resolved" if not errors else "degraded"
    receipt = {
        "schema": SNAPSHOT_SCHEMA,
        "schema_version": 1,
        "generated_utc": _utc_now(),
        "status": status,
        "passed": status == "resolved",
        "provider": PROVIDER_SOURCE,
        "topology_fingerprint": fingerprint,
        "topology_generation": 0,
        "layout": layout,
        "dpi_awareness": awareness.to_dict(),
        "outputs": outputs,
        "global_bounds": global_bounds,
        "mss": mss,
        "host": _host_receipt(),
        "companion": _installed_companion_receipt(),
        "errors": errors,
    }
    if errors:
        return WindowsTopologyProbe(
            _unresolved_model(
                global_bounds,
                awareness=awareness,
                status=status,
            ),
            receipt,
        )
    model = DisplayModel(
        outputs=tuple(display_outputs),
        global_bounds=global_bounds,
        topology_generation=0,
        source=PROVIDER_SOURCE,
        topology_fingerprint=fingerprint,
        provider_status=status,
        layout=layout,
        dpi_awareness=awareness.to_dict(),
    )
    return WindowsTopologyProbe(model, receipt)


def publish_windows_topology_probe(
    probe: WindowsTopologyProbe,
    model: DisplayModel,
) -> dict[str, Any]:
    """Bind a provider receipt to the stamped process generation."""

    global _last_snapshot
    receipt = deepcopy(probe.receipt)
    receipt["topology_generation"] = int(model.topology_generation)
    for output in receipt.get("outputs", []):
        if isinstance(output, dict):
            output["generation"] = int(model.topology_generation)
    with _last_snapshot_lock:
        _last_snapshot = receipt
    return deepcopy(receipt)
def probe_windows_window_context(
    hwnd: int,
    model: DisplayModel,
    *,
    window_generation: int,
    api: Any = None,
) -> WindowsWindowContext:
    """Bind one live HWND to the exact resolved topology and output."""
    errors: list[str] = []
    if (
        model.provider_status != "resolved"
        or not model.outputs
        or model.topology_generation <= 0
        or not model.topology_fingerprint
    ):
        errors.append("coordinate topology is unresolved")
    metrics: Mapping[str, Any] = {}
    try:
        native = api or _CtypesWindowsDisplayApi()
        metrics = native.window_metrics(int(hwnd))
    except Exception as exc:
        errors.append(f"{type(exc).__name__}: {exc}")

    monitor_bounds = metrics.get("monitor_bounds")
    matches = [
        output
        for output in model.outputs
        if isinstance(monitor_bounds, Mapping)
        and output.physical_bounds
        == {
            "left": _safe_int(monitor_bounds.get("left")),
            "top": _safe_int(monitor_bounds.get("top")),
            "width": _safe_int(monitor_bounds.get("width")),
            "height": _safe_int(monitor_bounds.get("height")),
        }
    ]
    if len(matches) != 1:
        errors.append(
            "fresh HWND monitor does not map to exactly one active output"
        )
    output = matches[0] if len(matches) == 1 else None
    window_rect = metrics.get("window_rect")
    if not _valid_bounds(window_rect):
        errors.append("fresh HWND rectangle is invalid")
        window_rect = {}
    window_dpi = _safe_int(metrics.get("window_dpi"))
    if window_dpi <= 0:
        errors.append("fresh HWND DPI is invalid")
    window_awareness = str(metrics.get("window_awareness") or "unknown")
    if window_awareness == "unknown":
        errors.append("fresh HWND DPI awareness is unresolved")
    tool_awareness = str(model.dpi_awareness.get("observed_after") or "unknown")
    if tool_awareness != "per_monitor_v2":
        errors.append("tool DPI awareness is not Per-Monitor V2")

    return WindowsWindowContext(
        status="resolved" if not errors else "unresolved",
        window_id=str(int(hwnd)) if int(hwnd) > 0 else "",
        window_generation=int(window_generation),
        window_rect={
            key: _safe_int(window_rect.get(key))
            for key in ("left", "top", "width", "height")
        }
        if isinstance(window_rect, Mapping)
        else {},
        output_id=output.provider_id if output is not None else "",
        output_bounds=output.physical_bounds if output is not None else {},
        output_dpi_x=output.effective_dpi_x if output is not None else 0,
        output_dpi_y=output.effective_dpi_y if output is not None else 0,
        window_dpi=window_dpi,
        window_awareness=window_awareness,
        tool_awareness=tool_awareness,
        topology_fingerprint=model.topology_fingerprint,
        topology_generation=model.topology_generation,
        global_bounds=dict(model.global_bounds),
        errors=tuple(errors),
    )


def get_last_windows_topology_snapshot() -> Optional[dict[str, Any]]:
    """Return the last stamped native receipt without exposing mutable state."""

    with _last_snapshot_lock:
        return deepcopy(_last_snapshot)




def validate_windows_topology_snapshot(value: Mapping[str, Any]) -> dict[str, Any]:
    """Independently validate one persisted topology snapshot."""

    errors: list[str] = []
    if value.get("schema") != SNAPSHOT_SCHEMA or value.get("schema_version") != 1:
        errors.append("snapshot schema/version mismatch")
    if value.get("status") != "resolved" or value.get("passed") is not True:
        errors.append("snapshot is not resolved/passed")
    if value.get("provider") != PROVIDER_SOURCE:
        errors.append("snapshot provider mismatch")
    generation = value.get("topology_generation")
    if not isinstance(generation, int) or isinstance(generation, bool) or generation <= 0:
        errors.append("topology_generation must be a positive integer")
    layout = value.get("layout")
    if layout not in {"single", "extended"}:
        errors.append("snapshot layout is not a supported coordinate-authorizing layout")

    outputs = value.get("outputs")
    if not isinstance(outputs, list) or not outputs:
        errors.append("snapshot must contain at least one output")
        outputs = []
    if sum(1 for item in outputs if isinstance(item, Mapping) and item.get("primary") is True) != 1:
        errors.append("snapshot must contain exactly one primary output")
    identities: list[str] = []
    for index, item in enumerate(outputs):
        if not isinstance(item, Mapping):
            errors.append(f"output {index} is not an object")
            continue
        identity = item.get("identity_sha256")
        if not _is_sha256(identity):
            errors.append(f"output {index} identity is not SHA-256")
        else:
            identities.append(str(identity))
        if item.get("provider_id") != f"win32:{str(identity)[:16]}":
            errors.append(f"output {index} provider identity mismatch")
        bounds = item.get("physical_bounds")
        if not _valid_bounds(bounds):
            errors.append(f"output {index} physical bounds are invalid")
        dpi_x = item.get("dpi_x")
        dpi_y = item.get("dpi_y")
        if not isinstance(dpi_x, int) or dpi_x <= 0 or not isinstance(dpi_y, int) or dpi_y <= 0:
            errors.append(f"output {index} effective DPI is invalid")
        if item.get("generation") != generation:
            errors.append(f"output {index} generation mismatch")
    if len(identities) != len(set(identities)):
        errors.append("output identities are not unique")

    global_bounds = value.get("global_bounds")
    if not _valid_bounds(global_bounds):
        errors.append("global bounds are invalid")
    elif isinstance(global_bounds, Mapping) and outputs:
        expected_bounds = _global_bounds_from_output_dicts(outputs)
        if dict(global_bounds) != expected_bounds:
            errors.append("global bounds do not equal the output union")

    awareness = value.get("dpi_awareness")
    if not isinstance(awareness, Mapping) or (
        awareness.get("resolved") is not True
        or awareness.get("observed_after") != "per_monitor_v2"
    ):
        errors.append("Per-Monitor-V2 awareness is not resolved")
    mss = value.get("mss")
    if not isinstance(mss, Mapping) or mss.get("available") is not True or mss.get("parity") is not True:
        errors.append("MSS/native topology parity is not proven")
    if value.get("errors") != []:
        errors.append("snapshot contains provider errors")

    host = value.get("host")
    if not isinstance(host, Mapping) or host.get("platform") != "Windows":
        errors.append("snapshot is not native Windows evidence")
    companion = value.get("companion")
    if not isinstance(companion, Mapping):
        errors.append("snapshot is not bound to an installed companion receipt")
    else:
        if (
            companion.get("valid") is not True
            or companion.get("package") != "vulcanstrace-windows-companion"
            or companion.get("protocol") != 10
            or companion.get("service_installed") is not False
        ):
            errors.append("installed companion receipt contract is invalid")
        if not _is_sha256(companion.get("receipt_sha256")):
            errors.append("installed companion receipt digest is invalid")
        if not _is_sha256(companion.get("manifest_sha256")):
            errors.append("installed companion manifest digest is invalid")

    fingerprint = value.get("topology_fingerprint")
    if not _is_sha256(fingerprint):
        errors.append("topology fingerprint is not SHA-256")
    elif outputs and isinstance(global_bounds, Mapping) and layout in {"single", "extended"}:
        expected = _topology_fingerprint(
            [dict(item) for item in outputs if isinstance(item, Mapping)],
            {key: _safe_int(global_bounds.get(key)) for key in ("left", "top", "width", "height")},
            str(layout),
        )
        if fingerprint != expected:
            errors.append("topology fingerprint does not match persisted output facts")

    encoded = json.dumps(value, sort_keys=True).casefold()
    for forbidden in ("monitordevicepath", "adapterdevicepath", "edid_serial"):
        if forbidden in encoded:
            errors.append(f"snapshot leaks forbidden hardware field {forbidden}")

    return {
        "passed": not errors,
        "schema": SNAPSHOT_SCHEMA,
        "errors": errors,
    }


def _unresolved_receipt(
    awareness: DpiAwarenessReceipt,
    *,
    status: str,
    errors: Sequence[str],
) -> dict[str, Any]:
    return {
        "schema": SNAPSHOT_SCHEMA,
        "schema_version": 1,
        "generated_utc": _utc_now(),
        "status": status,
        "passed": False,
        "provider": PROVIDER_SOURCE,
        "topology_fingerprint": "",
        "topology_generation": 0,
        "layout": "unresolved",
        "dpi_awareness": awareness.to_dict(),
        "outputs": [],
        "global_bounds": {"left": 0, "top": 0, "width": 0, "height": 0},
        "mss": {"available": False, "parity": False, "virtual_bounds": None, "outputs": [], "errors": []},
        "host": _host_receipt(),
        "companion": _installed_companion_receipt(),
        "errors": list(errors),
    }


def _unresolved_model(
    global_bounds: Optional[dict[str, int]] = None,
    *,
    awareness: Optional[DpiAwarenessReceipt] = None,
    status: str = "unavailable",
) -> DisplayModel:
    dpi = awareness or ensure_windows_dpi_awareness()
    return DisplayModel(
        outputs=(),
        global_bounds=global_bounds or {"left": 0, "top": 0, "width": 0, "height": 0},
        topology_generation=0,
        source="windows_unresolved",
        provider_status=status,
        layout="unresolved",
        dpi_awareness=dpi.to_dict(),
    )


def _collect_mss_monitors() -> list[dict[str, int]]:
    try:
        import mss

        constructor = getattr(mss, "MSS", None) or mss.mss
        with constructor() as capture:
            return [
                {
                    "left": int(item.get("left", 0)),
                    "top": int(item.get("top", 0)),
                    "width": int(item.get("width", 0)),
                    "height": int(item.get("height", 0)),
                }
                for item in capture.monitors
            ]
    except Exception:
        return []


def _mss_parity(
    values: Sequence[Mapping[str, Any]],
    monitors: Sequence[NativeMonitor],
    global_bounds: Mapping[str, int],
) -> dict[str, Any]:
    normalized = [
        {
            "left": int(item.get("left", 0)),
            "top": int(item.get("top", 0)),
            "width": int(item.get("width", 0)),
            "height": int(item.get("height", 0)),
        }
        for item in values
        if int(item.get("width", 0)) > 0 and int(item.get("height", 0)) > 0
    ]
    if not normalized:
        return {
            "available": False,
            "parity": False,
            "virtual_bounds": None,
            "outputs": [],
            "errors": [],
        }
    errors: list[str] = []
    virtual = normalized[0]
    expected_global = dict(global_bounds)
    if virtual != expected_global:
        errors.append(f"MSS virtual bounds mismatch: {virtual!r} != {expected_global!r}")
    actual_outputs = sorted(normalized[1:], key=_bounds_sort_key)
    expected_outputs = sorted((monitor.bounds for monitor in monitors), key=_bounds_sort_key)
    if actual_outputs != expected_outputs:
        errors.append(
            f"MSS physical output bounds mismatch: {actual_outputs!r} != {expected_outputs!r}"
        )
    return {
        "available": True,
        "parity": not errors,
        "virtual_bounds": virtual,
        "outputs": actual_outputs,
        "errors": errors,
    }


def _global_bounds(monitors: Sequence[NativeMonitor]) -> dict[str, int]:
    if not monitors:
        return {"left": 0, "top": 0, "width": 0, "height": 0}
    left = min(item.left for item in monitors)
    top = min(item.top for item in monitors)
    right = max(item.right for item in monitors)
    bottom = max(item.bottom for item in monitors)
    return {"left": left, "top": top, "width": right - left, "height": bottom - top}


def _global_bounds_from_output_dicts(outputs: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    bounds = [item["physical_bounds"] for item in outputs if _valid_bounds(item.get("physical_bounds"))]
    left = min(int(item["left"]) for item in bounds)
    top = min(int(item["top"]) for item in bounds)
    right = max(int(item["left"]) + int(item["width"]) for item in bounds)
    bottom = max(int(item["top"]) + int(item["height"]) for item in bounds)
    return {"left": left, "top": top, "width": right - left, "height": bottom - top}


def _topology_fingerprint(
    outputs: Sequence[Mapping[str, Any]],
    global_bounds: Mapping[str, int],
    layout: str,
) -> str:
    stable_outputs = []
    for item in sorted(outputs, key=_output_sort_key):
        stable_outputs.append(
            {
                "identity_sha256": item.get("identity_sha256"),
                "physical_bounds": dict(item.get("physical_bounds") or {}),
                "work_area": dict(item.get("work_area") or {}),
                "dpi_x": item.get("dpi_x"),
                "dpi_y": item.get("dpi_y"),
                "rotation": item.get("rotation"),
                "primary": item.get("primary"),
                "mode": dict(item.get("mode") or {}),
                "output_technology": item.get("output_technology"),
            }
        )
    payload = {
        "layout": layout,
        "global_bounds": dict(global_bounds),
        "outputs": stable_outputs,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _installed_companion_receipt() -> Optional[dict[str, Any]]:
    try:
        candidate = Path(__file__).resolve().parents[3] / "install-receipt.json"
    except IndexError:
        return None
    if not candidate.is_file():
        return None
    try:
        value = json.loads(candidate.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {"receipt_path": str(candidate), "valid": False}
    if not isinstance(value, dict):
        return {"receipt_path": str(candidate), "valid": False}
    return {
        "receipt_path": str(candidate),
        "receipt_sha256": hashlib.sha256(candidate.read_bytes()).hexdigest(),
        "valid": (
            value.get("schema_version") == 1
            and value.get("package") == "vulcanstrace-windows-companion"
            and value.get("service_installed") is False
        ),
        "package": value.get("package"),
        "version": value.get("version"),
        "protocol": value.get("protocol"),
        "manifest_sha256": value.get("manifest_sha256"),
        "service_installed": value.get("service_installed"),
    }


def _host_receipt() -> dict[str, Any]:
    return {
        "platform": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "process_bits": 64 if sys.maxsize > 2**32 else 32,
    }


def _utf16_text(values: Iterable[int]) -> str:
    units: list[int] = []
    for value in values:
        number = int(value)
        if number == 0:
            break
        units.append(number)
    if not units:
        return ""
    raw = b"".join(number.to_bytes(2, "little") for number in units)
    return raw.decode("utf-16-le", errors="strict")


def _luid_key(value: _LUID) -> tuple[int, int]:
    return int(value.HighPart), int(value.LowPart)


def _rational_value(value: _RATIONAL) -> float:
    denominator = int(value.Denominator)
    return int(value.Numerator) / denominator if denominator else 0.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _is_sha256(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(character in "0123456789abcdef" for character in value)


def _valid_bounds(value: Any) -> bool:
    if not isinstance(value, Mapping):
        return False
    left = value.get("left")
    top = value.get("top")
    width = value.get("width")
    height = value.get("height")
    coordinates = (left, top, width, height)
    return (
        all(isinstance(item, int) and not isinstance(item, bool) for item in coordinates)
        and isinstance(width, int)
        and isinstance(height, int)
        and width > 0
        and height > 0
    )


def _safe_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return default

def _rect_dict(value: _RECT) -> dict[str, int]:
    return {
        "left": int(value.left),
        "top": int(value.top),
        "width": int(value.right) - int(value.left),
        "height": int(value.bottom) - int(value.top),
    }


def _output_sort_key(value: Mapping[str, Any]) -> tuple[Any, ...]:
    bounds = value.get("physical_bounds")
    if not isinstance(bounds, Mapping):
        bounds = {}
    return (
        not bool(value.get("primary")),
        _safe_int(bounds.get("left")),
        _safe_int(bounds.get("top")),
        str(value.get("provider_id", "")),
    )


def _bounds_sort_key(value: Mapping[str, Any]) -> tuple[int, int, int, int]:
    return (
        _safe_int(value.get("left")),
        _safe_int(value.get("top")),
        _safe_int(value.get("width")),
        _safe_int(value.get("height")),
    )


__all__ = [
    "DpiAwarenessReceipt",
    "NativeDisplayPath",
    "NativeMonitor",
    "PROVIDER_SOURCE",
    "SNAPSHOT_SCHEMA",
    "WindowsTopologyError",
    "WindowsTopologyProbe",
    "WindowsWindowContext",
    "ensure_windows_dpi_awareness",
    "get_last_windows_topology_snapshot",
    "probe_windows_window_context",
    "probe_windows_topology",
    "publish_windows_topology_probe",
    "validate_windows_topology_snapshot",
]
