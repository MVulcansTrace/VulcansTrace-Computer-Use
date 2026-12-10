"""Read-only, exact-window PNG capture through the private GNOME 50 broker.

The broker captures its retained MetaWindow actor directly. No portal-selected
stream, monitor crop, PID/title matching, or caller-selected PipeWire endpoint
participates. PNG descriptors and receipts arrive in the same pinned D-Bus
reply. These window-buffer pixels confer no input or AT-SPI authority.
"""
from __future__ import annotations

import json
import math
import os
import re
import stat
import struct
import threading
import time
import uuid
from typing import Any

from ...platform.contracts import CaptureUnavailableError
from .mutter_broker import BROKER_DBUS_NAME, BROKER_INTERFACE, BROKER_OBJECT_PATH

_MAX_PNG_BYTES = 128 * 1024 * 1024
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_END = b"\x00\x00\x00\x00IEND\xaeB`\x82"


# The broker is reached from two surfaces and only one of them has a shell:
# an MCP agent cannot run `compositor-capture --list`, and its reachable
# equivalent is the `compositor_windows` tool, which returns the identical
# {compositor_instance, window_id} target. Naming only the CLI handed a
# dead route to every agent.
_TARGET_ROUTE = (
    "compositor_windows (MCP agents) or compositor-capture --list (CLI); "
    "both return the exact {compositor_instance, window_id} target"
)


def _fail(code: str, message: str) -> CaptureUnavailableError:
    return CaptureUnavailableError(message, code=code, route=_TARGET_ROUTE)


def _target(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"compositor_instance", "window_id"}:
        raise _fail(
            "invalid_target",
            "Use exactly the target returned by compositor_windows (MCP) or "
            "compositor-capture --list (CLI)",
        )
    instance, window_id = value["compositor_instance"], value["window_id"]
    try:
        valid_instance = isinstance(instance, str) and str(uuid.UUID(instance)) == instance
    except (ValueError, AttributeError):
        valid_instance = False
    if not valid_instance:
        raise _fail("invalid_target", "compositor_instance must be a canonical UUID")
    if (not isinstance(window_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", window_id)
            or int(window_id) > (1 << 64) - 1):
        raise _fail("invalid_target", "window_id must be an exact positive decimal uint64 string")
    return dict(value)


def _binding(receipt: Any, target: dict[str, str], binding_id: str | None = None) -> str:
    if not isinstance(receipt, dict) or receipt.get("target") != target:
        raise _fail("binding_lost", "Broker receipt does not identify the requested window")
    identifier = receipt.get("binding_id")
    if not isinstance(identifier, str) or not identifier or (binding_id and identifier != binding_id):
        raise _fail("binding_lost", "Broker receipt does not identify the retained binding")
    window = receipt.get("window", {})
    if not isinstance(window, dict) or window.get("target") != target or window.get("client_type") != "wayland":
        raise _fail("binding_lost", "Broker window metadata contradicts the native target")
    return identifier


class MutterWindowCapture:
    """Use as a context manager; capture returns (PNG bytes, capture receipt).

    The capture deadline excludes bounded release/connection teardown. A failed
    release or close never allows the CLI to publish a successful frame.
    """

    def __init__(self, *, bus_address: str | None = None) -> None:
        self._address = bus_address or os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
        self._connection: Any = None
        self._deadline: float | None = None

    def __enter__(self) -> MutterWindowCapture:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        try:
            self.close()
        except CaptureUnavailableError:
            if exc_type is None:
                raise
        return False

    def close(self) -> None:
        connection, self._connection = self._connection, None
        if connection is None:
            return
        from gi.repository import Gio

        cancel = Gio.Cancellable()
        timer = threading.Timer(3.0, cancel.cancel)
        timer.daemon = True
        timer.start()
        try:
            connection.close_sync(cancel)
        except Exception as exc:
            raise _fail("teardown_failed", f"Capture connection did not close: {exc}") from exc
        finally:
            timer.cancel()

    def _milliseconds(self) -> int:
        remaining = (self._deadline - time.monotonic()) if self._deadline else 8.0
        if remaining <= 0:
            raise _fail("capture_timeout", "The exact-window capture deadline expired")
        return max(1, int(remaining * 1000))

    def _connect(self) -> None:
        if self._connection is not None:
            return
        if not self._address.startswith("unix:path="):
            raise _fail("bus_unavailable", "A private cell session bus is required")
        try:
            from gi.repository import Gio
        except ImportError as exc:
            raise _fail("bus_unavailable", f"Gio D-Bus support is unavailable: {exc}") from exc
        cancel = Gio.Cancellable()
        timer = threading.Timer(self._milliseconds() / 1000, cancel.cancel)
        timer.daemon = True
        timer.start()
        try:
            self._connection = Gio.DBusConnection.new_for_address_sync(
                self._address,
                Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
                | Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT,
                None, cancel,
            )
        except Exception as exc:
            raise _fail("bus_unavailable", f"Private capture bus is unavailable: {exc}") from exc
        finally:
            timer.cancel()

    def _call(self, owner: str, path: str, interface: str, method: str,
              arguments: tuple[str, ...] = (), *, cleanup: bool = False) -> Any:
        from gi.repository import Gio, GLib

        params = GLib.Variant("(" + "s" * len(arguments) + ")", arguments)
        try:
            return self._connection.call_sync(
                owner, path, interface, method, params, None, Gio.DBusCallFlags.NONE,
                3000 if cleanup else self._milliseconds(), None,
            ).unpack()
        except GLib.Error as exc:
            name = Gio.DBusError.get_remote_error(exc) or ""
            reason = name.rsplit(".", 1)[-1] if name.startswith(BROKER_INTERFACE + ".Error.") else ""
            code = "broker_" + re.sub(r"(?<!^)(?=[A-Z])", "_", reason).lower() if reason else "capture_transport_error"
            raise _fail(code, f"{method} failed: {exc}") from exc

    def _pin(self) -> tuple[str, str, int]:
        def dbus(method: str, value: str) -> Any:
            return self._call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                              "org.freedesktop.DBus", method, (value,))[0]
        owner = dbus("GetNameOwner", BROKER_DBUS_NAME)
        shell_owner = dbus("GetNameOwner", "org.gnome.Shell")
        pid = dbus("GetConnectionUnixProcessID", owner)
        if pid != dbus("GetConnectionUnixProcessID", shell_owner):
            raise _fail("compositor_mismatch", "Capture broker is not owned by this GNOME Shell")
        return owner, shell_owner, pid

    def _json(self, owner: str, method: str, arguments: tuple[str, ...] = (), *, cleanup: bool = False) -> dict[str, Any]:
        result = self._call(owner, BROKER_OBJECT_PATH, BROKER_INTERFACE, method, arguments, cleanup=cleanup)
        if method == "Release":
            return {}
        try:
            result = json.loads(result[0])
        except (ValueError, IndexError, TypeError) as exc:
            raise _fail("broker_receipt_invalid", f"{method} returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise _fail("broker_receipt_invalid", f"{method} did not return an object")
        return result

    def list_windows(self) -> dict[str, Any]:
        self._deadline = time.monotonic() + 8.0
        try:
            self._connect()
            pin = self._pin()
            listing = self._json(pin[0], "ListWindows")
            if listing.get("version") != 1 or not isinstance(listing.get("windows"), list):
                raise _fail("broker_receipt_invalid", "Unsupported broker inventory contract")
            for window in listing["windows"]:
                target = _target(window.get("target"))
                if (target["compositor_instance"] != listing.get("compositor_instance")
                        or window.get("client_type") != "wayland"):
                    raise _fail("broker_receipt_invalid", "Inventory contains an unbound native window")
            if self._pin() != pin:
                raise _fail("owner_changed", "Compositor changed during enumeration")
            return listing
        finally:
            self._deadline = None

    def _png(self, owner: str, binding_id: str) -> tuple[bytes, dict[str, Any]]:
        from gi.repository import Gio, GLib

        descriptors = None
        fd = -1
        try:
            reply, descriptors = self._connection.call_with_unix_fd_list_sync(
                owner, BROKER_OBJECT_PATH, BROKER_INTERFACE, "Capture",
                GLib.Variant("(s)", (binding_id,)), GLib.VariantType("(hs)"),
                Gio.DBusCallFlags.NONE, self._milliseconds(), None, None,
            )
            index, raw = reply.unpack()
            if descriptors is None or descriptors.get_length() != 1 or index != 0:
                raise _fail("frame_invalid", "Capture must return exactly one PNG descriptor")
            fd = descriptors.get(index)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 33 <= info.st_size <= _MAX_PNG_BYTES:
                raise _fail("frame_invalid", "PNG descriptor is not a bounded regular file")
            os.lseek(fd, 0, os.SEEK_SET)
            with os.fdopen(fd, "rb") as image:
                fd = -1
                data = image.read(info.st_size + 1)
            if (len(data) != info.st_size or not data.startswith(_PNG_SIGNATURE + b"\x00\x00\x00\x0dIHDR")
                    or not data.endswith(_PNG_END)):
                raise _fail("frame_invalid", "Compositor returned an incomplete PNG")
            width, height = struct.unpack(">II", data[16:24])
            receipt = json.loads(raw)
            if receipt.get("frame") != {"width": width, "height": height, "format": "PNG"} or not width or not height:
                raise _fail("frame_invalid", "PNG dimensions contradict the capture receipt")
            return data, receipt
        except CaptureUnavailableError:
            raise
        except Exception as exc:
            raise _fail("capture_failed", f"Bound actor capture failed: {exc}") from exc
        finally:
            if fd >= 0:
                os.close(fd)
            if descriptors is not None:
                for descriptor in descriptors.steal_fds():
                    os.close(descriptor)

    def capture(self, target: dict[str, str], timeout: float = 8.0) -> tuple[bytes, dict[str, Any]]:
        return self._capture_window(target, timeout)

    def _capture_window(
        self, target: dict[str, str], timeout: float = 8.0, *, retain_binding: bool = False,
    ) -> tuple[bytes, dict[str, Any]]:
        target = _target(target)
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or not 0 < timeout <= 30):
            raise _fail("invalid_timeout", "Capture timeout must be finite and in (0, 30] seconds")
        self._deadline = time.monotonic() + timeout
        binding_id = None
        pin = None
        success = False
        try:
            self._connect()
            pin = self._pin()
            bound = self._json(pin[0], "Bind", (json.dumps(target),))
            binding_id = _binding(bound, target)
            data, receipt = self._png(pin[0], binding_id)
            _binding(receipt, target, binding_id)
            if (receipt.get("provider") != "mutter_window_actor"
                    or receipt.get("coordinate_space") != "window_buffer"
                    or receipt.get("atspi_binding") != "unproven"
                    or receipt.get("input_authority") is not False):
                raise _fail("broker_receipt_invalid", "Capture contains unsupported authority")
            _binding(self._json(pin[0], "Validate", (binding_id,)), target, binding_id)
            if self._pin() != pin:
                raise _fail("owner_changed", "Compositor changed during capture")
            self._milliseconds()
            receipt["compositor"] = {"broker_owner": pin[0], "shell_owner": pin[1], "pid": pin[2]}
            success = True
            return data, receipt
        finally:
            try:
                if binding_id is not None and pin is not None and (not retain_binding or not success):
                    try:
                        self._json(pin[0], "Release", (binding_id,), cleanup=True)
                    except Exception:
                        if success:
                            raise _fail("teardown_failed", "Capture binding could not be released") from None
            finally:
                self._deadline = None
