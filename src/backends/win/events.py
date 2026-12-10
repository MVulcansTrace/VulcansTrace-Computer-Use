"""Bounded Windows UI Automation event subscription.

This establishes one-owner COM lifecycle, strict identity filtering,
wake-only normalization, public backend/session integration, and the
native-live controlled-WPF property subscription boundary.

Load-bearing rules implemented here:

* one dedicated MTA thread creates the raw ``IUIAutomation`` client;
* that same thread adds and removes every handler;
* ``start`` returns only after the complete required set is registered;
* partial registration rolls back in reverse order;
* COM callbacks enqueue plain Python records without calling the journal;
* delivery uses a bounded queue with an explicit overflow gap;
* handler objects remain strongly referenced through removal and late drain;
* teardown, callback loss, and failures remain visible through ``health``.

``comtypes`` is imported lazily inside the owner. Module import therefore stays
safe on Linux and never touches ``uiautomation._AutomationClient``.
"""

from __future__ import annotations

import copy
import ctypes
import importlib
import itertools
import queue
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Protocol, Sequence


_QUEUE_CAPACITY = 2048
_STARTUP_TIMEOUT = 5.0
_SHUTDOWN_TIMEOUT = 2.0
_LATE_DRAIN_SECONDS = 0.250
_DELIVERY_BATCH = 64
_GENERATIONS = itertools.count(1)
_COM_IMPORT_LOCK = threading.Lock()

# UIAutomationClient.h / UIAutomationCore.h identifiers. Keeping the fixed
# native values here makes normalization Linux-safe and independent of a
# generated ``comtypes`` module.
_UIA_PROPERTY_TYPES = {
    30001: "object:bounds-changed",
    30005: "object:property-change:accessible-name",
    30008: "object:state-changed:focused",
    30010: "object:state-changed:enabled",
    30022: "object:state-changed:showing",
    30045: "object:property-change:accessible-value",
    30047: "object:property-change:accessible-value",
    30070: "object:state-changed:expanded",
    30079: "object:state-changed:selected",
    30086: "object:state-changed:checked",
}
_UIA_AUTOMATION_EVENT_TYPES = {
    20009: "object:invoked",
    20010: "object:selection-changed:add",
    20011: "object:selection-changed:remove",
    20012: "object:selection-changed:select",
    20013: "object:selection-changed:invalidate",
    20015: "object:text-changed",
    20016: "window:create",
    20017: "window:destroy",
}
_UIA_STRUCTURE_CHANGE_TYPES = {
    0: "add",
    1: "remove",
    2: "invalidate",
    3: "bulk-add",
    4: "bulk-remove",
    5: "reorder",
}
_UIA_CONTROL_ROLES = {
    50000: "ButtonControl",
    50001: "CalendarControl",
    50002: "CheckBoxControl",
    50003: "ComboBoxControl",
    50004: "EditControl",
    50005: "HyperlinkControl",
    50006: "ImageControl",
    50007: "ListItemControl",
    50008: "ListControl",
    50009: "MenuControl",
    50010: "MenuBarControl",
    50011: "MenuItemControl",
    50012: "ProgressBarControl",
    50013: "RadioButtonControl",
    50014: "ScrollBarControl",
    50015: "SliderControl",
    50016: "SpinnerControl",
    50017: "StatusBarControl",
    50018: "TabControl",
    50019: "TabItemControl",
    50020: "TextControl",
    50021: "ToolBarControl",
    50022: "ToolTipControl",
    50023: "TreeControl",
    50024: "TreeItemControl",
    50025: "CustomControl",
    50026: "GroupControl",
    50027: "ThumbControl",
    50028: "DataGridControl",
    50029: "DataItemControl",
    50030: "DocumentControl",
    50031: "SplitButtonControl",
    50032: "WindowControl",
    50033: "PaneControl",
    50034: "HeaderControl",
    50035: "HeaderItemControl",
    50036: "TableControl",
    50037: "TitleBarControl",
    50038: "SeparatorControl",
    50039: "SemanticZoomControl",
    50040: "AppBarControl",
}


class WinUiaEventRegistrationError(RuntimeError):
    """The required native UIA handler set did not become ready."""


@dataclass(frozen=True)
class _RegistrationSpec:
    family: str
    label: str
    kind: str
    event_id: int | None = None


@dataclass(frozen=True)
class _RegistrationToken:
    family: str
    label: str
    kind: str
    handler: Any
    interface: Any
    event_id: int | None = None


class _EventAdapter(Protocol):
    def specifications(self) -> Sequence[_RegistrationSpec]: ...

    def add(self, specification: _RegistrationSpec) -> _RegistrationToken: ...

    def remove(self, registration: _RegistrationToken) -> None: ...

    def close(self) -> None: ...


_AdapterFactory = Callable[
    [int, int, int, Callable[[dict[str, Any]], None]], _EventAdapter
]


def _utc_timestamp(value: float | None = None) -> str:
    stamp = time.time() if value is None else float(value)
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def _plain_value(value: Any) -> Any:
    """Copy callback data into JSON-compatible values without retaining COM."""
    candidate = getattr(value, "value", value)
    if candidate is None or isinstance(candidate, (str, int, float, bool)):
        return candidate
    if isinstance(candidate, (bytes, bytearray)):
        return bytes(candidate).hex()
    if isinstance(candidate, dict):
        return {str(key): _plain_value(item) for key, item in candidate.items()}
    if isinstance(candidate, (list, tuple, set, frozenset)):
        return [_plain_value(item) for item in candidate]
    if all(
        hasattr(candidate, field)
        for field in ("left", "top", "right", "bottom")
    ):
        try:
            return {
                "left": int(candidate.left),
                "top": int(candidate.top),
                "right": int(candidate.right),
                "bottom": int(candidate.bottom),
            }
        except Exception:
            pass
    # SAFEARRAY callback values commonly expose iteration but are not ordinary
    # Python sequences. Try only bounded materialization; never retain the
    # native wrapper itself on failure.
    try:
        items = list(candidate)
    except Exception:
        items = []
    if items and len(items) <= 256:
        return [_plain_value(item) for item in items]
    return {"unavailable_type": type(candidate).__name__}


def _event_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _event_coordinate(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(round(float(value)))
    except (TypeError, ValueError, OverflowError):
        return None


def _event_bbox(value: Any) -> dict[str, int] | None:
    left: Any
    top: Any
    width: Any
    height: Any
    if isinstance(value, dict):
        left = value.get("left")
        top = value.get("top")
        if "width" in value and "height" in value:
            width = value.get("width")
            height = value.get("height")
        else:
            right = _event_coordinate(value.get("right"))
            bottom = _event_coordinate(value.get("bottom"))
            left_number = _event_coordinate(left)
            top_number = _event_coordinate(top)
            if (
                left_number is None
                or top_number is None
                or right is None
                or bottom is None
            ):
                return None
            left = left_number
            top = top_number
            width = right - left_number
            height = bottom - top_number
    elif isinstance(value, list) and len(value) == 4:
        # UIA_BoundingRectanglePropertyId exposes [x, y, width, height].
        left, top, width, height = value
    else:
        return None
    normalized_left = _event_coordinate(left)
    normalized_top = _event_coordinate(top)
    normalized_width = _event_coordinate(width)
    normalized_height = _event_coordinate(height)
    if (
        normalized_left is None
        or normalized_top is None
        or normalized_width is None
        or normalized_height is None
    ):
        return None
    if normalized_width <= 0 or normalized_height <= 0:
        return None
    return {
        "left": normalized_left,
        "top": normalized_top,
        "width": normalized_width,
        "height": normalized_height,
        "right": normalized_left + normalized_width,
        "bottom": normalized_top + normalized_height,
    }


def _event_target(sender: dict[str, Any]) -> dict[str, Any]:
    target: dict[str, Any] = {}
    automation_id = sender.get("automation_id")
    if isinstance(automation_id, str) and automation_id:
        target["automation_id"] = automation_id
    name = sender.get("name")
    if isinstance(name, str) and name:
        target["name"] = name
    control_type = _event_int(sender.get("control_type"))
    if control_type in _UIA_CONTROL_ROLES:
        target["role"] = _UIA_CONTROL_ROLES[control_type]
    bbox = _event_bbox(sender.get("bounding_rectangle"))
    if bbox is not None:
        target["bbox"] = bbox
    return target


def _normalize_uia_record(
    raw: dict[str, Any],
    *,
    bound_pid: int,
    bound_hwnd: int,
    generation: int,
) -> tuple[dict[str, Any] | None, str | None]:
    """Filter one raw callback and return a canonical wake-only record."""
    record_generation = _event_int(raw.get("generation"))
    if record_generation is None:
        return None, "unverifiable_generation"
    if record_generation != generation:
        return None, "stale_generation"

    sender = raw.get("sender")
    if not isinstance(sender, dict):
        return None, "unverifiable_sender"
    sender_pid = _event_int(sender.get("process_id"))
    if sender_pid is None:
        return None, "unverifiable_sender"
    if sender_pid != bound_pid:
        return None, "foreign_pid"

    family = str(raw.get("family") or "unknown").strip().casefold()
    sender_hwnd = _event_int(sender.get("native_window_handle"))
    control_type_id = _event_int(sender.get("control_type"))
    metadata: dict[str, Any] = {
        "family": family,
        "known_identifier": True,
        "sender_process_id": sender_pid,
        "bound_process_id": bound_pid,
        "bound_native_window_handle": bound_hwnd,
    }
    if sender_hwnd is not None:
        # Child UIA elements legitimately report HWND 0. Exact PID and
        # root-scoped registration, not a nonzero child handle, authorize it.
        metadata["sender_native_window_handle"] = sender_hwnd
    if control_type_id is not None:
        metadata["control_type_id"] = control_type_id

    payload: dict[str, Any] = {"uia": metadata}
    structural = False
    dirty_region: dict[str, int] | None = None

    if family == "property":
        property_id = _event_int(raw.get("property_id"))
        metadata["property_id"] = property_id
        if property_id is None:
            event_type = "uia:property:unknown"
        else:
            event_type = _UIA_PROPERTY_TYPES.get(
                property_id, f"uia:property:{property_id}"
            )
        metadata["known_identifier"] = (
            property_id is not None
            and property_id in _UIA_PROPERTY_TYPES
        )
        new_value = raw.get("new_value")
        if property_id == 30001:
            dirty_region = _event_bbox(new_value) or _event_bbox(
                sender.get("bounding_rectangle")
            )
            if dirty_region is not None:
                payload["bbox"] = dirty_region
            else:
                payload["raw_value"] = new_value
        elif property_id == 30022:
            payload["value"] = not bool(new_value)
            payload["raw_value"] = new_value
        elif property_id == 30086:
            state = _event_int(new_value)
            payload["value"] = state == 1
            payload["state"] = (
                "unknown"
                if state is None
                else {
                    0: "off",
                    1: "on",
                    2: "indeterminate",
                }.get(state, "unknown")
            )
            payload["raw_value"] = new_value
        elif property_id == 30070:
            state = _event_int(new_value)
            payload["value"] = state in {1, 2}
            payload["state"] = (
                "unknown"
                if state is None
                else {
                    0: "collapsed",
                    1: "expanded",
                    2: "partially_expanded",
                    3: "leaf",
                }.get(state, "unknown")
            )
            payload["raw_value"] = new_value
        elif property_id in {30008, 30010, 30079}:
            payload["value"] = bool(new_value)
            payload["raw_value"] = new_value
        else:
            payload["value"] = new_value
    elif family == "structure":
        change_type = _event_int(raw.get("change_type"))
        change_name = (
            "unknown"
            if change_type is None
            else _UIA_STRUCTURE_CHANGE_TYPES.get(change_type, "unknown")
        )
        metadata["change_type"] = change_type
        metadata["known_identifier"] = (
            change_type is not None
            and change_type in _UIA_STRUCTURE_CHANGE_TYPES
        )
        event_type = f"object:children-changed:{change_name}"
        payload["runtime_id"] = raw.get("runtime_id")
        structural = True
    elif family == "automation":
        event_id = _event_int(raw.get("event_id"))
        metadata["event_id"] = event_id
        if event_id is None:
            event_type = "uia:event:unknown"
        else:
            event_type = _UIA_AUTOMATION_EVENT_TYPES.get(
                event_id, f"uia:event:{event_id}"
            )
        metadata["known_identifier"] = (
            event_id is not None
            and event_id in _UIA_AUTOMATION_EVENT_TYPES
        )
        structural = event_id in {20016, 20017}
    elif family == "focus":
        event_type = "object:state-changed:focused"
        payload["value"] = True
    else:
        event_type = "uia:event:unknown-family"
        metadata["known_identifier"] = False

    return (
        {
            "type": event_type,
            "source": "uia",
            "target": _event_target(sender),
            "payload": payload,
            "structural": structural,
            "dirty_region": dirty_region,
            "generation": generation,
            "wake_only": True,
        },
        None,
    )


def _read_sender_property(
    sender: Any, cached_name: str, current_name: str
) -> Any:
    for attribute in (cached_name, current_name):
        try:
            value = getattr(sender, attribute)
        except Exception:
            continue
        if value is not None:
            return _plain_value(value)
    return None


def _snapshot_sender(sender: Any) -> dict[str, Any]:
    if sender is None:
        return {}
    values = {
        "process_id": _read_sender_property(
            sender, "CachedProcessId", "CurrentProcessId"
        ),
        "native_window_handle": _read_sender_property(
            sender, "CachedNativeWindowHandle", "CurrentNativeWindowHandle"
        ),
        "automation_id": _read_sender_property(
            sender, "CachedAutomationId", "CurrentAutomationId"
        ),
        "name": _read_sender_property(sender, "CachedName", "CurrentName"),
        "control_type": _read_sender_property(
            sender, "CachedControlType", "CurrentControlType"
        ),
        "bounding_rectangle": _read_sender_property(
            sender, "CachedBoundingRectangle", "CurrentBoundingRectangle"
        ),
    }
    return {key: value for key, value in values.items() if value is not None}


def _co_apartment() -> dict[str, Any]:
    """Read the current COM apartment without importing comtypes."""
    apartment_type = ctypes.c_int(-1)
    qualifier = ctypes.c_int(-1)
    ole32 = ctypes.WinDLL("ole32")
    function = ole32.CoGetApartmentType
    function.argtypes = [
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int),
    ]
    # WinDLL + c_long returns the failure HRESULT rather than raising.
    function.restype = ctypes.c_long
    hresult = int(function(ctypes.byref(apartment_type), ctypes.byref(qualifier)))
    names = {
        -1: "APTTYPE_CURRENT",
        0: "APTTYPE_STA",
        1: "APTTYPE_MTA",
        2: "APTTYPE_NA",
        3: "APTTYPE_MAINSTA",
    }
    return {
        "hresult": hresult,
        "type": apartment_type.value,
        "type_name": names.get(
            apartment_type.value, f"unknown:{apartment_type.value}"
        ),
        "qualifier": qualifier.value,
    }


def _initialize_owner_com() -> tuple[Any, bool, dict[str, Any]]:
    """Import comtypes and establish exactly one owned MTA initialization.

    ``comtypes`` initializes the thread that imports it for the first time. A
    later owner thread sees an already-imported module and must initialize COM
    itself. Reading the apartment before and after the import handles both
    cases without double-initializing the first owner.
    """
    before = _co_apartment()
    if before["hresult"] == 0 and before["type_name"] != "APTTYPE_MTA":
        raise RuntimeError(
            "UIA event owner already belongs to a non-MTA COM apartment: "
            f"{before['type_name']}"
        )
    with _COM_IMPORT_LOCK:
        setattr(sys, "coinit_flags", 0)
        comtypes = importlib.import_module("comtypes")
        importlib.import_module("comtypes.client")
    after_import = _co_apartment()
    owns_initialization = False
    if after_import["hresult"] != 0:
        comtypes.CoInitializeEx(comtypes.COINIT_MULTITHREADED)
        owns_initialization = True
    elif before["hresult"] != 0:
        # The first import initialized this exact thread using sys.coinit_flags.
        owns_initialization = True
    after = _co_apartment()
    if after["hresult"] != 0 or after["type_name"] != "APTTYPE_MTA":
        if owns_initialization:
            comtypes.CoUninitialize()
        raise RuntimeError(
            "UIA event owner could not establish an MTA apartment: "
            f"{after}"
        )
    return comtypes, owns_initialization, after


class _RawUiaEventAdapter:
    """Raw comtypes adapter created and used only on the MTA owner thread."""

    def __init__(
        self,
        hwnd: int,
        pid: int,
        generation: int,
        emit: Callable[[dict[str, Any]], None],
    ) -> None:
        self.hwnd = int(hwnd)
        self.pid = int(pid)
        self.generation = int(generation)
        self.emit = emit
        self.comtypes: Any = None
        self.core: Any = None
        self.automation: Any = None
        self.root: Any = None
        self.cache: Any = None
        self._owns_com = False
        self.apartment: dict[str, Any] = {}
        self._handlers: dict[str, tuple[Any, Any]] = {}
        try:
            self.comtypes, self._owns_com, self.apartment = _initialize_owner_com()
            client = importlib.import_module("comtypes.client")
            self.core = client.GetModule("UIAutomationCore.dll")
            self.automation = client.CreateObject(
                self.core.CUIAutomation,
                interface=self.core.IUIAutomation,
            )
            self.root = self.automation.ElementFromHandle(self.hwnd)
            if not self.root:
                raise RuntimeError(
                    f"UIA ElementFromHandle returned no root for HWND {self.hwnd}"
                )
            root_pid = int(self.root.CurrentProcessId)
            root_hwnd = int(self.root.CurrentNativeWindowHandle)
            if root_pid != self.pid or root_hwnd != self.hwnd:
                raise RuntimeError(
                    "UIA event root identity mismatch: "
                    f"expected pid/hwnd {self.pid}/{self.hwnd}, got "
                    f"{root_pid}/{root_hwnd}"
                )
            self.cache = self.automation.CreateCacheRequest()
            for property_id in self._cache_property_ids():
                self.cache.AddProperty(property_id)
            self._create_handlers()
        except Exception:
            self.close()
            raise

    def _cache_property_ids(self) -> tuple[int, ...]:
        core = self.core
        return tuple(
            int(getattr(core, name))
            for name in (
                "UIA_ProcessIdPropertyId",
                "UIA_NativeWindowHandlePropertyId",
                "UIA_AutomationIdPropertyId",
                "UIA_NamePropertyId",
                "UIA_ControlTypePropertyId",
                "UIA_BoundingRectanglePropertyId",
                "UIA_IsEnabledPropertyId",
                "UIA_HasKeyboardFocusPropertyId",
                "UIA_IsOffscreenPropertyId",
                "UIA_SelectionItemIsSelectedPropertyId",
                "UIA_ToggleToggleStatePropertyId",
                "UIA_ExpandCollapseExpandCollapseStatePropertyId",
                "UIA_ValueValuePropertyId",
                "UIA_RangeValueValuePropertyId",
            )
        )

    def _property_event_ids(self) -> tuple[int, ...]:
        core = self.core
        # BoundingRectangle is intentionally cache-only. Its VT_R8 | VT_ARRAY
        # by-value event VARIANT fatally corrupts comtypes 1.4.16 when WPF
        # realizes new peers. Other callbacks still carry cached geometry, and
        # fresh post-action reads remain authoritative.
        return tuple(
            int(getattr(core, name))
            for name in (
                "UIA_NamePropertyId",
                "UIA_IsEnabledPropertyId",
                "UIA_HasKeyboardFocusPropertyId",
                "UIA_IsOffscreenPropertyId",
                "UIA_SelectionItemIsSelectedPropertyId",
                "UIA_ToggleToggleStatePropertyId",
                "UIA_ExpandCollapseExpandCollapseStatePropertyId",
                "UIA_ValueValuePropertyId",
                "UIA_RangeValueValuePropertyId",
            )
        )

    def _automation_events(self) -> tuple[tuple[str, int], ...]:
        core = self.core
        names = (
            "UIA_Invoke_InvokedEventId",
            "UIA_SelectionItem_ElementAddedToSelectionEventId",
            "UIA_SelectionItem_ElementRemovedFromSelectionEventId",
            "UIA_SelectionItem_ElementSelectedEventId",
            "UIA_Selection_InvalidatedEventId",
            "UIA_Text_TextChangedEventId",
            "UIA_Window_WindowOpenedEventId",
            "UIA_Window_WindowClosedEventId",
        )
        return tuple((name, int(getattr(core, name))) for name in names)

    def _create_handlers(self) -> None:
        core = self.core
        comtypes = self.comtypes
        generation = self.generation
        emit = self.emit

        class PropertyHandler(comtypes.COMObject):
            _com_interfaces_: list[Any] = [
                core.IUIAutomationPropertyChangedEventHandler
            ]

            def HandlePropertyChangedEvent(
                self, sender: Any, property_id: int, new_value: Any
            ) -> int:
                try:
                    emit(
                        {
                            "family": "property",
                            "generation": generation,
                            "property_id": int(property_id),
                            "new_value": _plain_value(new_value),
                            "sender": _snapshot_sender(sender),
                        }
                    )
                except Exception:
                    pass
                return 0

        class StructureHandler(comtypes.COMObject):
            _com_interfaces_: list[Any] = [
                core.IUIAutomationStructureChangedEventHandler
            ]

            def HandleStructureChangedEvent(
                self, sender: Any, change_type: int, runtime_id: Any
            ) -> int:
                try:
                    emit(
                        {
                            "family": "structure",
                            "generation": generation,
                            "change_type": int(change_type),
                            "runtime_id": _plain_value(runtime_id),
                            "sender": _snapshot_sender(sender),
                        }
                    )
                except Exception:
                    pass
                return 0

        class AutomationHandler(comtypes.COMObject):
            _com_interfaces_: list[Any] = [core.IUIAutomationEventHandler]

            def HandleAutomationEvent(
                self, sender: Any, event_id: int
            ) -> int:
                try:
                    emit(
                        {
                            "family": "automation",
                            "generation": generation,
                            "event_id": int(event_id),
                            "sender": _snapshot_sender(sender),
                        }
                    )
                except Exception:
                    pass
                return 0

        class FocusHandler(comtypes.COMObject):
            _com_interfaces_: list[Any] = [
                core.IUIAutomationFocusChangedEventHandler
            ]

            def HandleFocusChangedEvent(self, sender: Any) -> int:
                try:
                    emit(
                        {
                            "family": "focus",
                            "generation": generation,
                            "sender": _snapshot_sender(sender),
                        }
                    )
                except Exception:
                    pass
                return 0

        for kind, implementation, interface in (
            (
                "property",
                PropertyHandler(),
                core.IUIAutomationPropertyChangedEventHandler,
            ),
            (
                "structure",
                StructureHandler(),
                core.IUIAutomationStructureChangedEventHandler,
            ),
            (
                "automation",
                AutomationHandler(),
                core.IUIAutomationEventHandler,
            ),
            (
                "focus",
                FocusHandler(),
                core.IUIAutomationFocusChangedEventHandler,
            ),
        ):
            self._handlers[kind] = (
                implementation,
                implementation.QueryInterface(interface),
            )

    def specifications(self) -> Sequence[_RegistrationSpec]:
        specs = [
            _RegistrationSpec("property", "property", "property"),
            _RegistrationSpec("structure", "structure", "structure"),
        ]
        specs.extend(
            _RegistrationSpec(
                "automation", f"automation:{name}", "automation", event_id
            )
            for name, event_id in self._automation_events()
        )
        specs.append(_RegistrationSpec("focus", "focus", "focus"))
        return tuple(specs)

    def add(self, specification: _RegistrationSpec) -> _RegistrationToken:
        implementation, interface = self._handlers[specification.kind]
        core = self.core
        if specification.kind == "property":
            property_ids = self._property_event_ids()
            native_array = (ctypes.c_int * len(property_ids))(*property_ids)
            self.automation.AddPropertyChangedEventHandlerNativeArray(
                self.root,
                core.TreeScope_Subtree,
                self.cache,
                interface,
                native_array,
                len(native_array),
            )
        elif specification.kind == "structure":
            self.automation.AddStructureChangedEventHandler(
                self.root,
                core.TreeScope_Subtree,
                self.cache,
                interface,
            )
        elif specification.kind == "automation":
            if specification.event_id is None:
                raise RuntimeError("automation registration omitted event ID")
            self.automation.AddAutomationEventHandler(
                specification.event_id,
                self.root,
                core.TreeScope_Subtree,
                self.cache,
                interface,
            )
        elif specification.kind == "focus":
            self.automation.AddFocusChangedEventHandler(self.cache, interface)
        else:
            raise RuntimeError(
                f"unknown UIA event registration kind {specification.kind!r}"
            )
        return _RegistrationToken(
            family=specification.family,
            label=specification.label,
            kind=specification.kind,
            handler=implementation,
            interface=interface,
            event_id=specification.event_id,
        )

    def remove(self, registration: _RegistrationToken) -> None:
        if registration.kind == "property":
            self.automation.RemovePropertyChangedEventHandler(
                self.root, registration.interface
            )
        elif registration.kind == "structure":
            self.automation.RemoveStructureChangedEventHandler(
                self.root, registration.interface
            )
        elif registration.kind == "automation":
            if registration.event_id is None:
                raise RuntimeError("automation removal omitted event ID")
            self.automation.RemoveAutomationEventHandler(
                registration.event_id, self.root, registration.interface
            )
        elif registration.kind == "focus":
            self.automation.RemoveFocusChangedEventHandler(
                registration.interface
            )
        else:
            raise RuntimeError(
                f"unknown UIA event removal kind {registration.kind!r}"
            )

    def close(self) -> None:
        # Release every remote/interface pointer on the owner thread before
        # balancing its COM initialization. The watcher retains only the
        # Python handler implementations for late-callback lifetime safety.
        self._handlers.clear()
        self.cache = None
        self.root = None
        self.automation = None
        self.core = None
        if self.comtypes is not None and self._owns_com:
            self.comtypes.CoUninitialize()
        self._owns_com = False
        self.comtypes = None


class WinUiaEventWatcher:
    """Own one exact-HWND native UIA subscription generation."""

    def __init__(
        self,
        hwnd: int,
        pid: int,
        callback: Callable[[dict[str, Any]], None],
        *,
        adapter_factory: _AdapterFactory | None = None,
        queue_capacity: int = _QUEUE_CAPACITY,
        startup_timeout: float = _STARTUP_TIMEOUT,
        shutdown_timeout: float = _SHUTDOWN_TIMEOUT,
        late_drain_seconds: float = _LATE_DRAIN_SECONDS,
    ) -> None:
        if int(hwnd) <= 0:
            raise ValueError("WinUiaEventWatcher requires a positive HWND")
        if int(pid) <= 0:
            raise ValueError("WinUiaEventWatcher requires a positive PID")
        if not callable(callback):
            raise TypeError("WinUiaEventWatcher callback must be callable")
        self.hwnd = int(hwnd)
        self.pid = int(pid)
        self.callback = callback
        self.generation = next(_GENERATIONS)
        self.thread: threading.Thread | None = None
        self.handlers: list[Any] = []
        self.registered: list[str] = []
        self.error: str | None = None
        self.active = False

        self._adapter_factory = adapter_factory or _RawUiaEventAdapter
        self._startup_timeout = max(0.01, float(startup_timeout))
        self._shutdown_timeout = max(0.01, float(shutdown_timeout))
        self._late_drain_seconds = max(0.0, float(late_drain_seconds))
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(
            maxsize=max(1, int(queue_capacity))
        )
        self._state = "stopped"
        self._started_once = False
        self._state_lock = threading.RLock()
        self._suspend_lock = threading.Lock()
        self._suspended = 0
        self._ready = threading.Event()
        self._stop_requested = threading.Event()
        self._delivery_wake = threading.Event()
        self._owner_exited = threading.Event()
        self._shutdown_timed_out = False
        self._queue_high_water = 0
        self._dropped = 0
        self._overflow_pending = 0
        self._overflow_gaps = 0
        self._delivered = 0
        self._delivery_errors = 0
        self._late_callbacks_ignored = 0
        self._filtered_callbacks = {
            "stale_generation": 0,
            "unverifiable_generation": 0,
            "foreign_pid": 0,
            "unverifiable_sender": 0,
        }
        self._normalized_callbacks = 0
        self._unknown_identifiers = 0
        self._last_callback_at: str | None = None
        self._last_delivery_error: str | None = None
        self._startup_receipt: dict[str, Any] = {}
        self._teardown_receipt: dict[str, Any] = {}

    @property
    def state(self) -> str:
        with self._state_lock:
            return self._state

    def start(self) -> "WinUiaEventWatcher":
        """Synchronously establish the complete required native handler set."""
        with self._state_lock:
            if self.active and self._state == "active":
                return self
            if self._started_once:
                raise WinUiaEventRegistrationError(
                    "a UIA watcher instance owns one generation and cannot restart"
                )
            self._started_once = True
            self._state = "starting"
            self.error = None
            self._startup_receipt = {
                "started_at": _utc_timestamp(),
                "complete": False,
                "registrations": [],
            }
            try:
                self.thread = threading.Thread(
                    target=self._owner_main,
                    name=f"vtcu-uia-events-{self.generation}",
                    daemon=True,
                )
                self.thread.start()
            except Exception as exc:
                self._state = "failed"
                self.error = f"UIA owner thread spawn failed: {exc}"
                self._startup_receipt.update(
                    {"failed_at": _utc_timestamp(), "error": self.error}
                )
                self._ready.set()
                raise WinUiaEventRegistrationError(self.error) from exc

        if not self._ready.wait(timeout=self._startup_timeout):
            with self._state_lock:
                self.error = (
                    "UIA event registration timed out after "
                    f"{self._startup_timeout:.3f}s"
                )
                self._state = "failed"
                self.active = False
            self._stop_requested.set()
            self._delivery_wake.set()
            thread = self.thread
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=self._shutdown_timeout)
            if thread is not None and thread.is_alive():
                with self._state_lock:
                    self._shutdown_timed_out = True
                    self.error += (
                        "; owner did not exit within "
                        f"{self._shutdown_timeout:.3f}s"
                    )
            raise WinUiaEventRegistrationError(self.error)

        with self._state_lock:
            if not self.active or self._state != "active":
                message = self.error or "UIA event registration failed"
                raise WinUiaEventRegistrationError(message)
        return self

    def stop(self) -> None:
        """Request owner-thread teardown and wait for its bounded exit."""
        with self._state_lock:
            if not self._started_once:
                self._state = "stopped"
                self.active = False
                return
            if self._owner_exited.is_set():
                return
            self._stop_requested.set()
            self._delivery_wake.set()
            thread = self.thread
        if thread is None or thread is threading.current_thread():
            return
        thread.join(timeout=self._shutdown_timeout)
        if thread.is_alive():
            with self._state_lock:
                self._shutdown_timed_out = True
                self.active = False
                self._state = "failed"
                timeout_error = (
                    "UIA event owner did not stop within "
                    f"{self._shutdown_timeout:.3f}s"
                )
                self.error = (
                    f"{self.error}; {timeout_error}" if self.error else timeout_error
                )

    def suspend(self) -> None:
        """Ignore provider callbacks caused by an intentional UIA read."""
        with self._suspend_lock:
            self._suspended += 1

    def resume(self) -> None:
        """Resume native callback acceptance after a UIA read."""
        with self._suspend_lock:
            self._suspended = max(0, self._suspended - 1)

    def health(self) -> dict[str, Any]:
        """Return a plain snapshot of lifecycle and bounded-queue truth."""
        with self._state_lock:
            families = list(dict.fromkeys(
                label.split(":", 1)[0] for label in self.registered
            ))
            return {
                "backend": "uia",
                "state": self._state,
                "active": self.active,
                "generation": self.generation,
                "bound_pid": self.pid,
                "bound_hwnd": str(self.hwnd),
                "registered_families": families,
                "registered_handlers": list(self.registered),
                "handlers_retained": len(self.handlers),
                "queue": {
                    "capacity": self._queue.maxsize,
                    "queued": self._queue.qsize(),
                    "high_water": self._queue_high_water,
                    "dropped": self._dropped,
                    "overflow_gaps": self._overflow_gaps,
                },
                "delivered": self._delivered,
                "delivery_errors": self._delivery_errors,
                "late_callbacks_ignored": self._late_callbacks_ignored,
                "filtered_callbacks": dict(self._filtered_callbacks),
                "normalized_callbacks": self._normalized_callbacks,
                "unknown_identifiers": self._unknown_identifiers,
                "last_callback_at": self._last_callback_at,
                "last_delivery_error": self._last_delivery_error,
                "last_error": self.error,
                "startup": copy.deepcopy(self._startup_receipt),
                "teardown": copy.deepcopy(self._teardown_receipt),
            }

    def _owner_main(self) -> None:
        adapter: _EventAdapter | None = None
        registrations: list[_RegistrationToken] = []
        startup_complete = False
        owner_error: str | None = None
        owner_native_id = threading.get_native_id()
        startup_monotonic = time.monotonic()
        try:
            adapter = self._adapter_factory(
                self.hwnd,
                self.pid,
                self.generation,
                lambda record: self._enqueue_native(self.generation, record),
            )
            specifications = tuple(adapter.specifications())
            if not specifications:
                raise RuntimeError("UIA adapter exposed no required registrations")
            for specification in specifications:
                if self._stop_requested.is_set():
                    raise RuntimeError("UIA registration cancelled by stop request")
                registration_started = time.monotonic()
                token = adapter.add(specification)
                registrations.append(token)
                with self._state_lock:
                    self.registered.append(token.label)
                    if not any(
                        token.handler is item for item in self.handlers
                    ):
                        self.handlers.append(token.handler)
                    self._startup_receipt["registrations"].append(
                        {
                            "family": token.family,
                            "label": token.label,
                            "owner_thread_native_id": owner_native_id,
                            "hresult": 0,
                            "elapsed_ms": round(
                                (time.monotonic() - registration_started)
                                * 1000.0,
                                3,
                            ),
                        }
                    )
            if self._stop_requested.is_set():
                raise RuntimeError("UIA registration cancelled by stop request")
            startup_complete = True
            with self._state_lock:
                self.active = True
                self._state = "active"
                self._startup_receipt.update(
                    {
                        "complete": True,
                        "ready_at": _utc_timestamp(),
                        "owner_thread_native_id": owner_native_id,
                        "elapsed_ms": round(
                            (time.monotonic() - startup_monotonic) * 1000.0,
                            3,
                        ),
                    }
                )
            self._ready.set()
            self._delivery_wake.set()
            self._active_loop()
        except Exception as exc:
            owner_error = f"{type(exc).__name__}: {exc}"
            with self._state_lock:
                self.active = False
                self._state = "failed"
                self.error = (
                    f"{self.error}; {owner_error}"
                    if self.error
                    else owner_error
                )
                if startup_complete:
                    self._startup_receipt.update(
                        {
                            "owner_failed_at": _utc_timestamp(),
                            "owner_error": owner_error,
                        }
                    )
                else:
                    self._startup_receipt.update(
                        {
                            "complete": False,
                            "failed_at": _utc_timestamp(),
                            "owner_thread_native_id": owner_native_id,
                            "error": owner_error,
                            "elapsed_ms": round(
                                (time.monotonic() - startup_monotonic) * 1000.0,
                                3,
                            ),
                        }
                    )
        finally:
            if not startup_complete:
                self._discard_queued()
            teardown_started = time.monotonic()
            with self._state_lock:
                self.active = False
                if self._state != "failed":
                    self._state = "retiring"
                self._teardown_receipt = {
                    "mode": "stop" if startup_complete else "rollback",
                    "started_at": _utc_timestamp(),
                    "owner_thread_native_id": owner_native_id,
                    "removals": [],
                    "late_drain_seconds": self._late_drain_seconds,
                }
            removal_errors: list[str] = []
            if adapter is not None:
                while registrations:
                    token = registrations.pop()
                    removal_started = time.monotonic()
                    try:
                        adapter.remove(token)
                        removal = {
                            "label": token.label,
                            "hresult": 0,
                            "owner_thread_native_id": owner_native_id,
                            "elapsed_ms": round(
                                (time.monotonic() - removal_started) * 1000.0,
                                3,
                            ),
                        }
                    except Exception as exc:
                        detail = (
                            f"{token.label}: {type(exc).__name__}: {exc}"
                        )
                        removal_errors.append(detail)
                        removal = {
                            "label": token.label,
                            "error": detail,
                            "owner_thread_native_id": owner_native_id,
                        }
                    with self._state_lock:
                        self._teardown_receipt["removals"].append(removal)
                # Drop the final token's raw interface pointer while the owner
                # apartment is still initialized.
                token = None
                if self._late_drain_seconds > 0:
                    time.sleep(self._late_drain_seconds)
                if startup_complete:
                    self._drain_deliveries()
                try:
                    adapter.close()
                    adapter_closed = True
                except Exception as exc:
                    adapter_closed = False
                    removal_errors.append(
                        f"adapter close: {type(exc).__name__}: {exc}"
                    )
            else:
                adapter_closed = True
            with self._state_lock:
                self._teardown_receipt.update(
                    {
                        "finished_at": _utc_timestamp(),
                        "adapter_closed": adapter_closed,
                        "errors": removal_errors,
                        "elapsed_ms": round(
                            (time.monotonic() - teardown_started) * 1000.0,
                            3,
                        ),
                    }
                )
                if removal_errors:
                    teardown_error = "; ".join(removal_errors)
                    self.error = (
                        f"{self.error}; {teardown_error}"
                        if self.error
                        else teardown_error
                    )
                if self._shutdown_timed_out or owner_error or removal_errors:
                    self._state = "failed"
                else:
                    self._state = "stopped"
            self._ready.set()
            self._owner_exited.set()

    def _active_loop(self) -> None:
        while not self._stop_requested.is_set():
            self._delivery_wake.wait()
            self._delivery_wake.clear()
            self._drain_deliveries()

    def _enqueue_native(
        self, generation: int, record: dict[str, Any]
    ) -> None:
        plain = _plain_value(record)
        if not isinstance(plain, dict):
            plain = {"payload": plain}
        with self._suspend_lock:
            suspended = self._suspended > 0
        with self._state_lock:
            if generation != self.generation or self._state not in {
                "starting",
                "active",
            }:
                self._late_callbacks_ignored += 1
                self._filtered_callbacks["stale_generation"] += 1
                return
            if suspended:
                return
            normalized, refusal = _normalize_uia_record(
                plain,
                bound_pid=self.pid,
                bound_hwnd=self.hwnd,
                generation=self.generation,
            )
            if refusal is not None:
                self._filtered_callbacks[refusal] = (
                    self._filtered_callbacks.get(refusal, 0) + 1
                )
                if refusal in {
                    "stale_generation",
                    "unverifiable_generation",
                }:
                    self._late_callbacks_ignored += 1
                return
            if normalized is None:
                return
            self._normalized_callbacks += 1
            if not normalized["payload"]["uia"]["known_identifier"]:
                self._unknown_identifiers += 1
            self._last_callback_at = _utc_timestamp()
            normalized["_callback_monotonic_ns"] = time.monotonic_ns()
        try:
            self._queue.put_nowait(normalized)
        except queue.Full:
            with self._state_lock:
                self._dropped += 1
                self._overflow_pending += 1
            self._delivery_wake.set()
            return
        with self._state_lock:
            self._queue_high_water = max(
                self._queue_high_water, self._queue.qsize()
            )
        self._delivery_wake.set()

    def _drain_deliveries(self) -> None:
        while True:
            with self._state_lock:
                overflow = self._overflow_pending
                self._overflow_pending = 0
                if overflow:
                    self._overflow_gaps += 1
            if overflow:
                self._deliver_record(
                    {
                        "type": "source:overflow",
                        "source": "uia",
                        "generation": self.generation,
                        "target": {},
                        "payload": {"dropped": overflow},
                        "structural": True,
                        "wake_only": True,
                    }
                )
            delivered_batch = 0
            while delivered_batch < _DELIVERY_BATCH:
                try:
                    record = self._queue.get_nowait()
                except queue.Empty:
                    break
                self._deliver_record(record)
                delivered_batch += 1
            if self._queue.empty():
                with self._state_lock:
                    if not self._overflow_pending:
                        return

    def _deliver_record(self, record: dict[str, Any]) -> None:
        callback_monotonic_ns = record.pop("_callback_monotonic_ns", None)
        if isinstance(callback_monotonic_ns, int):
            payload = record.setdefault("payload", {})
            if isinstance(payload, dict):
                payload["event_to_wake_ms"] = round(
                    max(0, time.monotonic_ns() - callback_monotonic_ns)
                    / 1_000_000,
                    3,
                )
        try:
            self.callback(record)
        except Exception as exc:
            with self._state_lock:
                self._delivery_errors += 1
                self._last_delivery_error = f"{type(exc).__name__}: {exc}"
            return
        with self._state_lock:
            self._delivered += 1
    def _discard_queued(self) -> None:
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
        with self._state_lock:
            self._overflow_pending = 0
