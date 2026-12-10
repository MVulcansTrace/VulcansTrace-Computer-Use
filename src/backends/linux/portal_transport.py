"""Real Gio transport for XDG desktop portal requests and Unix descriptors."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from ...platform import authority


PORTAL_BUS = "org.freedesktop.portal.Desktop"
PORTAL_PATH = "/org/freedesktop/portal/desktop"

_REMOTE_DESKTOP = "org.freedesktop.portal.RemoteDesktop"

#: The RemoteDesktop methods that move the seat's pointer, type on its
#: keyboard or touch its screen. These D-Bus sends ARE
#: the input effect: the authority guard runs here, at the unavoidable
#: transport boundary, before any bytes leave the process, and no consent
#: receipt or session state substitutes for it. Session lifecycle and
#: consent (CreateSession, SelectDevices, Start, Close, ConnectToEIS's
#: siblings on ScreenCast) are not input effects and stay unguarded.
REMOTE_DESKTOP_INPUT_METHODS = frozenset({
    "NotifyPointerMotion",
    "NotifyPointerMotionAbsolute",
    "NotifyPointerButton",
    "NotifyPointerAxis",
    "NotifyPointerAxisDiscrete",
    "NotifyKeyboardKeycode",
    "NotifyKeyboardKeysym",
    "NotifyTouchDown",
    "NotifyTouchMotion",
    "NotifyTouchUp",
})

#: evdev button codes (BTN_LEFT/BTN_RIGHT/BTN_MIDDLE) as the contract's
#: button names spell them (left=1, middle=2, right=3), so a grant that
#: binds ``button`` binds what the pointer will actually press.
_EVDEV_BUTTONS = {272: 1, 273: 3, 274: 2}


def _input_material(method: str, values: Tuple[Any, ...]) -> Dict[str, Any]:
    """The material one input send would act on, named in the contract's
    vocabulary so the guard compares it against the admitted request
    (names the request does not fix are only recorded). Derived from the
    parameter tuple of each method's own signature; anything the method
    does not fix is left out."""
    if method == "NotifyPointerMotionAbsolute" and len(values) >= 5:
        return {"coords": [values[3], values[4]]}
    if method == "NotifyPointerMotion" and len(values) >= 4:
        # Relative motion addresses no destination; presented as motion_to
        # it is recorded, never compared.
        return {"motion_to": [values[2], values[3]]}
    if method == "NotifyPointerButton" and len(values) >= 3:
        try:
            code = int(values[2])
        except (TypeError, ValueError):
            return {}
        return {"button": _EVDEV_BUTTONS.get(code, code)}
    if method == "NotifyPointerAxis" and len(values) >= 4:
        try:
            dx, dy = float(values[2]), float(values[3])
        except (TypeError, ValueError):
            return {}
        if dy != 0 and dx == 0:
            return {"direction": "down" if dy > 0 else "up", "amount": abs(dy)}
        if dx != 0 and dy == 0:
            return {"direction": "right" if dx > 0 else "left", "amount": abs(dx)}
        return {}
    if method in ("NotifyKeyboardKeysym", "NotifyKeyboardKeycode") and len(values) >= 3:
        try:
            return {"keysym": int(values[2])}
        except (TypeError, ValueError):
            return {}
    if method in ("NotifyTouchDown", "NotifyTouchMotion") and len(values) >= 5:
        return {"coords": [values[3], values[4]]}
    return {}


class PortalTransportError(RuntimeError):
    """A portal call failed before a trustworthy response was received."""


@dataclass(frozen=True)
class PortalResponse:
    """One org.freedesktop.portal.Request.Response signal."""

    code: int
    results: Dict[str, Any]
    request_path: str


def _unpack(value: Any) -> Any:
    """Recursively turn GLib.Variants into ordinary Python values."""
    if hasattr(value, "unpack"):
        return _unpack(value.unpack())
    if isinstance(value, dict):
        return {str(key): _unpack(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_unpack(item) for item in value)
    return value


class GioPortalTransport:
    """Synchronous facade over the asynchronous XDG portal request protocol.

    Portal methods return a request object immediately and deliver their real
    outcome later through ``org.freedesktop.portal.Request.Response``.  This
    transport waits for that signal and never treats the method-call receipt as
    consent.
    """

    def __init__(self, *, connection: Any = None) -> None:
        try:
            from gi.repository import Gio, GLib
        except Exception as exc:  # pragma: no cover - host dependency
            raise PortalTransportError(f"PyGObject Gio is unavailable: {exc}") from exc
        self._Gio = Gio
        self._GLib = GLib
        try:
            self._connection = connection or Gio.bus_get_sync(Gio.BusType.SESSION, None)
        except Exception as exc:
            raise PortalTransportError(f"session D-Bus is unavailable: {exc}") from exc

    @property
    def connection(self) -> Any:
        return self._connection

    def new_handle_token(self, prefix: str) -> str:
        return f"{prefix}_{uuid.uuid4().hex[:16]}"

    def _predicted_request_path(self, handle_token: str) -> str:
        sender = str(self._connection.get_unique_name() or "")
        sender = sender.lstrip(":").replace(".", "_")
        return f"/org/freedesktop/portal/desktop/request/{sender}/{handle_token}"

    def _parameters(self, signature: str, values: Tuple[Any, ...]) -> Any:
        """Build parameters, explicitly wrapping a{sv} option values."""
        GLib = self._GLib

        def option(value: Any) -> Any:
            if hasattr(value, "get_type_string"):
                return value
            if isinstance(value, bool):
                return GLib.Variant("b", value)
            if isinstance(value, int):
                return GLib.Variant("u", value)
            if isinstance(value, float):
                return GLib.Variant("d", value)
            if isinstance(value, str):
                return GLib.Variant("s", value)
            raise PortalTransportError(
                f"unsupported portal option value type: {type(value).__name__}"
            )

        converted = tuple(
            {str(key): option(item) for key, item in value.items()}
            if isinstance(value, dict)
            else value
            for value in values
        )
        return GLib.Variant(signature, converted)

    def request(
        self,
        interface: str,
        method: str,
        signature: str,
        values: Tuple[Any, ...],
        *,
        handle_token: str,
        timeout: float = 120.0,
    ) -> PortalResponse:
        """Call one request-style portal method and await its Response signal."""
        Gio = self._Gio
        GLib = self._GLib
        predicted = self._predicted_request_path(handle_token)
        completed = threading.Event()
        holder: Dict[str, Any] = {}
        loop = GLib.MainLoop()

        def on_response(
            connection: Any,
            sender_name: str,
            object_path: str,
            interface_name: str,
            signal_name: str,
            parameters: Any,
            user_data: Any,
        ) -> None:
            code, results = _unpack(parameters)
            holder["response"] = PortalResponse(
                code=int(code),
                results=dict(results or {}),
                request_path=str(object_path),
            )
            completed.set()
            loop.quit()

        subscription = self._connection.signal_subscribe(
            None,
            "org.freedesktop.portal.Request",
            "Response",
            predicted,
            None,
            Gio.DBusSignalFlags.NONE,
            on_response,
            None,
        )

        timeout_fired = threading.Event()

        def on_timeout() -> bool:
            timeout_fired.set()
            loop.quit()
            return False

        timeout_source = GLib.timeout_add(max(1, int(timeout * 1000)), on_timeout)
        try:
            reply = self._connection.call_sync(
                PORTAL_BUS,
                PORTAL_PATH,
                interface,
                method,
                self._parameters(signature, values),
                GLib.VariantType.new("(o)"),
                Gio.DBusCallFlags.NONE,
                max(1, int(timeout * 1000)),
                None,
            )
            request_path = str(_unpack(reply)[0])
            if request_path != predicted:
                self._connection.signal_unsubscribe(subscription)
                subscription = self._connection.signal_subscribe(
                    None,
                    "org.freedesktop.portal.Request",
                    "Response",
                    request_path,
                    None,
                    Gio.DBusSignalFlags.NONE,
                    on_response,
                    None,
                )
            if not completed.is_set():
                loop.run()
            response = holder.get("response")
            if response is None:
                raise PortalTransportError(
                    f"timed out waiting for {interface}.{method} response"
                )
            return response
        except PortalTransportError:
            raise
        except Exception as exc:
            raise PortalTransportError(f"{interface}.{method} failed: {exc}") from exc
        finally:
            if not timeout_fired.is_set():
                try:
                    GLib.source_remove(timeout_source)
                except Exception:
                    pass
            self._connection.signal_unsubscribe(subscription)

    def call(
        self,
        interface: str,
        method: str,
        signature: str,
        values: Tuple[Any, ...],
        *,
        reply_signature: Optional[str] = None,
        timeout: float = 10.0,
    ) -> Any:
        """Call one direct portal method.

        A RemoteDesktop input send is the unavoidable effect boundary:
        :func:`authority.require_effect` runs here, before the message is
        built or sent, so a refused effect never leaves the process and
        the send's own permit marks the effect applied (dispatch-only) or
        may_have_applied when the call fails after being admitted."""
        if interface == _REMOTE_DESKTOP and method in REMOTE_DESKTOP_INPUT_METHODS:
            permit = authority.require_effect(
                authority.PORTAL_INPUT,
                detail=f"portal {method}",
                material=_input_material(method, values),
            )
            with permit.guarding():
                return self._call(interface, method, signature, values,
                                  reply_signature=reply_signature, timeout=timeout)
        return self._call(interface, method, signature, values,
                          reply_signature=reply_signature, timeout=timeout)

    def _call(
        self,
        interface: str,
        method: str,
        signature: str,
        values: Tuple[Any, ...],
        *,
        reply_signature: Optional[str] = None,
        timeout: float = 10.0,
    ) -> Any:
        """The raw send (no authority of its own; ``call`` guards)."""
        Gio = self._Gio
        GLib = self._GLib
        try:
            reply = self._connection.call_sync(
                PORTAL_BUS,
                PORTAL_PATH,
                interface,
                method,
                self._parameters(signature, values),
                GLib.VariantType.new(reply_signature) if reply_signature else None,
                Gio.DBusCallFlags.NONE,
                max(1, int(timeout * 1000)),
                None,
            )
            return _unpack(reply)
        except Exception as exc:
            raise PortalTransportError(f"{interface}.{method} failed: {exc}") from exc

    def call_fd(
        self,
        interface: str,
        method: str,
        signature: str,
        values: Tuple[Any, ...],
        *,
        timeout: float = 10.0,
    ) -> int:
        """Call a direct portal method whose result contains one Unix FD handle.

        ``ConnectToEIS`` hands back a live, input-capable libei connection:
        acquiring it is admitted as a ``portal.input`` effect like any
        send, so an operation whose grant does not list portal.input never
        obtains one (preparation-capable, admitted before the fd exists)."""
        if interface == _REMOTE_DESKTOP and method == "ConnectToEIS":
            permit = authority.require_effect(authority.PORTAL_INPUT, detail="ConnectToEIS")
            with permit.guarding():
                return self._call_fd(interface, method, signature, values, timeout=timeout)
        return self._call_fd(interface, method, signature, values, timeout=timeout)

    def _call_fd(
        self,
        interface: str,
        method: str,
        signature: str,
        values: Tuple[Any, ...],
        *,
        timeout: float = 10.0,
    ) -> int:
        """The raw fd send (no authority of its own; ``call_fd`` guards)."""
        Gio = self._Gio
        GLib = self._GLib
        try:
            reply, fd_list = self._connection.call_with_unix_fd_list_sync(
                PORTAL_BUS,
                PORTAL_PATH,
                interface,
                method,
                self._parameters(signature, values),
                GLib.VariantType.new("(h)"),
                Gio.DBusCallFlags.NONE,
                max(1, int(timeout * 1000)),
                None,
                None,
            )
            handle_index = int(_unpack(reply)[0])
            return int(fd_list.get(handle_index))
        except Exception as exc:
            raise PortalTransportError(f"{interface}.{method} failed: {exc}") from exc

    def close_session(self, session_path: str) -> None:
        """Close a portal Session object; teardown remains best effort."""
        Gio = self._Gio
        try:
            self._connection.call_sync(
                PORTAL_BUS,
                session_path,
                "org.freedesktop.portal.Session",
                "Close",
                None,
                None,
                Gio.DBusCallFlags.NONE,
                2000,
                None,
            )
        except Exception:
            pass
