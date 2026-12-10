"""Truthful XDG ScreenCast and RemoteDesktop portal clients (L4.B/L4.C)."""

from __future__ import annotations

import os
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from ...platform import authority
from ...platform.contracts import InputResult
from ...platform.portal_contracts import (
    ConsentReceipt,
    ConsentState,
    PortalSessionReceipt,
    Refusal,
    RefusalReason,
)
from ...platform.wayland_probe import WaylandCapabilityProfile, probe_wayland_profile
from .portal_transport import GioPortalTransport, PortalResponse, PortalTransportError


_SCREENCAST = "org.freedesktop.portal.ScreenCast"
_REMOTE_DESKTOP = "org.freedesktop.portal.RemoteDesktop"

_SOURCE_TYPES = {"monitor": 1, "window": 2, "virtual": 4}
_CURSOR_MODES = {"hidden": 1, "embedded": 2, "metadata": 4}
_PERSIST_MODES = {"none": 0, "session": 1, "persist": 2, "persist_until_revoked": 2}
_BUTTON_CODES = {1: 272, 2: 274, 3: 273}


def _response_refusal(
    response: PortalResponse,
    *,
    interface: str,
    operation: str,
) -> Refusal:
    cancelled = response.code == 1
    return Refusal(
        reason=(
            RefusalReason.CONSENT_DENIED.value
            if response.code in (1, 2)
            else RefusalReason.COMPOSITOR_POLICY.value
        ),
        message=(
            f"{operation} was cancelled by the user"
            if cancelled
            else f"{operation} was refused by the portal (response={response.code})"
        ),
        receipt={
            "interface": interface,
            "request_path": response.request_path,
            "response_code": response.code,
        },
    )


def _transport_refusal(
    exc: Exception,
    *,
    interface: str,
    operation: str,
    receipt: Optional[Dict[str, Any]] = None,
) -> Refusal:
    data = dict(receipt or {})
    data.update({"interface": interface, "operation": operation})
    return Refusal(
        reason=RefusalReason.COMPOSITOR_POLICY.value,
        message=f"{operation} failed before portal approval: {exc}",
        receipt=data,
    )


class _PortalClientBase:
    def __init__(
        self,
        *,
        runner: Optional[Callable[[List[str], float], Optional[str]]],
        profile: Optional[WaylandCapabilityProfile],
        transport: Any,
    ) -> None:
        self._runner = runner
        self._profile = profile or probe_wayland_profile(runner=runner)
        self._transport = transport
        self._transport_error = ""
        if self._transport is None and runner is None:
            try:
                self._transport = GioPortalTransport()
            except Exception as exc:
                self._transport_error = str(exc)
        self._session_receipt: Optional[PortalSessionReceipt] = None
        self._consent_receipt: Optional[ConsentReceipt] = None

    @property
    def profile(self) -> WaylandCapabilityProfile:
        return self._profile

    @property
    def consent_receipt(self) -> Optional[ConsentReceipt]:
        return self._consent_receipt

    @property
    def transport_ready(self) -> bool:
        return self._transport is not None

    def _close_session(self, reason: str) -> Optional[PortalSessionReceipt]:
        if self._session_receipt is None:
            return None
        session = self._session_receipt
        if self._transport is not None and session.session_id:
            self._transport.close_session(session.session_id)
        session.state = "closed"
        session.teardown_reason = reason
        self._session_receipt = None
        return session


class PortalScreenCastClient(_PortalClientBase):
    """Own a real ScreenCast request lifecycle and PipeWire frame stream."""

    def __init__(
        self,
        *,
        runner: Optional[Callable[[List[str], float], Optional[str]]] = None,
        profile: Optional[WaylandCapabilityProfile] = None,
        transport: Any = None,
        frame_reader: Optional[Callable[[int, int, float], Any]] = None,
        request_timeout: float = 120.0,
    ) -> None:
        super().__init__(runner=runner, profile=profile, transport=transport)
        self._pipewire_fd: Optional[int] = None
        self._pipeline: Any = None
        self._frame_reader = frame_reader
        self._stream_properties: Dict[str, Any] = {}
        self._request_timeout = max(0.1, float(request_timeout))

    @property
    def request_timeout(self) -> float:
        """Total deadline for CreateSession -> SelectSources -> Start."""
        return self._request_timeout

    @request_timeout.setter
    def request_timeout(self, value: float) -> None:
        self._request_timeout = max(0.1, float(value))

    def is_available(self) -> bool:
        """Whether the ScreenCast interface exists (consent may still be needed)."""
        receipt = self._profile.receipt("screencast")
        return receipt is not None and receipt.state == "present"

    def is_operational(self) -> bool:
        return bool(
            self._session_receipt
            and self._session_receipt.state == "streaming"
            and self._consent_receipt
            and self._consent_receipt.is_usable()
        )

    @property
    def frame_origin(self) -> Dict[str, int]:
        position = self._stream_properties.get("position") or (0, 0)
        return {"x": int(position[0]), "y": int(position[1])}

    def request_session(
        self,
        *,
        source_type: str = "monitor",
        cursor_mode: str = "embedded",
        persist_mode: str = "session",
        restore_token: Optional[str] = None,
        timeout: float = 120.0,
    ) -> Tuple[Optional[PortalSessionReceipt], Optional[Refusal]]:
        if not self.is_available():
            receipt = self._profile.receipt("screencast")
            return None, Refusal(
                reason=RefusalReason.PORTAL_INTERFACE_ABSENT.value,
                message=f"{_SCREENCAST} interface is absent on the session bus",
                receipt=receipt.to_dict() if receipt is not None else {},
            )
        if self._transport is None:
            return None, _transport_refusal(
                PortalTransportError(self._transport_error or "no real portal transport"),
                interface=_SCREENCAST,
                operation="CreateSession",
            )

        transport = self._transport
        deadline = time.monotonic() + max(0.1, float(timeout))
        session_path = ""

        def remaining() -> float:
            budget = deadline - time.monotonic()
            if budget <= 0:
                raise PortalTransportError(
                    "ScreenCast lifecycle exceeded its total deadline"
                )
            return budget

        try:
            create_token = transport.new_handle_token("vtcu_sc_create")
            session_token = transport.new_handle_token("vtcu_sc_session")
            create = transport.request(
                _SCREENCAST,
                "CreateSession",
                "(a{sv})",
                ({
                    "handle_token": create_token,
                    "session_handle_token": session_token,
                },),
                handle_token=create_token,
                timeout=remaining(),
            )
            if create.code != 0:
                return None, _response_refusal(
                    create, interface=_SCREENCAST, operation="CreateSession"
                )
            session_path = str(create.results.get("session_handle") or "")
            if not session_path.startswith("/org/freedesktop/portal/desktop/session/"):
                raise PortalTransportError("CreateSession returned no valid session_handle")

            select_token = transport.new_handle_token("vtcu_sc_select")
            options: Dict[str, Any] = {
                "handle_token": select_token,
                "types": _SOURCE_TYPES.get(source_type, 1),
                "multiple": False,
                "cursor_mode": _CURSOR_MODES.get(cursor_mode, 2),
                "persist_mode": _PERSIST_MODES.get(persist_mode, 1),
            }
            if restore_token:
                options["restore_token"] = restore_token
            selected = transport.request(
                _SCREENCAST,
                "SelectSources",
                "(oa{sv})",
                (session_path, options),
                handle_token=select_token,
                timeout=remaining(),
            )
            if selected.code != 0:
                transport.close_session(session_path)
                return None, _response_refusal(
                    selected, interface=_SCREENCAST, operation="SelectSources"
                )

            start_token = transport.new_handle_token("vtcu_sc_start")
            started = transport.request(
                _SCREENCAST,
                "Start",
                "(osa{sv})",
                (session_path, "", {"handle_token": start_token}),
                handle_token=start_token,
                timeout=remaining(),
            )
            if started.code != 0:
                transport.close_session(session_path)
                return None, _response_refusal(
                    started, interface=_SCREENCAST, operation="Start"
                )
            streams = list(started.results.get("streams") or [])
            if not streams:
                transport.close_session(session_path)
                raise PortalTransportError("Start succeeded without a PipeWire stream")
            stream_node = int(streams[0][0])
            self._stream_properties = dict(streams[0][1] or {})
            returned_restore = bool(started.results.get("restore_token"))
            consent = ConsentReceipt(
                interface=_SCREENCAST,
                state=ConsentState.APPROVED.value,
                restore_token=returned_restore,
                restore_scope=persist_mode if returned_restore else "",
                source_description=f"{source_type}:portal-selected",
                dialog_outcome="portal_approved",
                detail="approval is derived from the Start response, not method dispatch",
            )
            session = PortalSessionReceipt(
                interface=_SCREENCAST,
                session_id=session_path,
                state="streaming",
                stream_node_id=stream_node,
                restore_token=returned_restore,
                consent=consent.to_dict(),
                detail=f"request={started.request_path}",
            )
            self._consent_receipt = consent
            self._session_receipt = session
            return session, None
        except Exception as exc:
            if session_path:
                try:
                    transport.close_session(session_path)
                except Exception:
                    pass
            return None, _transport_refusal(
                exc, interface=_SCREENCAST, operation="ScreenCast lifecycle"
            )

    def ensure_session(self) -> Tuple[Optional[PortalSessionReceipt], Optional[Refusal]]:
        if self.is_operational():
            return self._session_receipt, None
        return self.request_session(timeout=self._request_timeout)

    def open_pipewire_remote(self) -> Tuple[Optional[int], Optional[Refusal]]:
        session, refusal = self.ensure_session()
        if refusal is not None or session is None or self._transport is None:
            return None, refusal
        if self._pipewire_fd is not None:
            return self._pipewire_fd, None
        try:
            self._pipewire_fd = self._transport.call_fd(
                _SCREENCAST,
                "OpenPipeWireRemote",
                "(oa{sv})",
                (session.session_id, {}),
            )
            return self._pipewire_fd, None
        except Exception as exc:
            return None, _transport_refusal(
                exc,
                interface=_SCREENCAST,
                operation="OpenPipeWireRemote",
                receipt=session.to_dict(),
            )

    def capture_frame(self, timeout: float = 5.0) -> Any:
        """Read one BGR frame from the approved PipeWire stream."""
        session, refusal = self.ensure_session()
        if refusal is not None or session is None or session.stream_node_id is None:
            raise RuntimeError(refusal.message if refusal else "ScreenCast stream unavailable")
        fd, refusal = self.open_pipewire_remote()
        if refusal is not None or fd is None:
            raise RuntimeError(refusal.message if refusal else "PipeWire remote unavailable")
        if self._frame_reader is not None:
            return self._frame_reader(fd, session.stream_node_id, timeout)
        return self._capture_gstreamer(fd, session.stream_node_id, timeout)

    def _capture_gstreamer(self, fd: int, node_id: int, timeout: float) -> Any:
        try:
            import gi
            import numpy as np

            gi.require_version("Gst", "1.0")
            from gi.repository import Gst
        except Exception as exc:  # pragma: no cover - host dependency
            raise RuntimeError(f"GStreamer PipeWire ingestion unavailable: {exc}") from exc
        Gst.init(None)
        if self._pipeline is None:
            description = (
                f"pipewiresrc fd={fd} path={node_id} do-timestamp=true ! "
                "videoconvert ! video/x-raw,format=BGR ! "
                "appsink name=vtcu_sink sync=false max-buffers=1 drop=true"
            )
            self._pipeline = Gst.parse_launch(description)
            self._pipeline.set_state(Gst.State.PLAYING)
        sink = self._pipeline.get_by_name("vtcu_sink")
        sample = sink.emit("try-pull-sample", int(timeout * Gst.SECOND))
        if sample is None:
            raise RuntimeError("timed out waiting for a PipeWire video frame")
        caps = sample.get_caps().get_structure(0)
        width = int(caps.get_value("width"))
        height = int(caps.get_value("height"))
        buffer = sample.get_buffer()
        ok, mapped = buffer.map(Gst.MapFlags.READ)
        if not ok:
            raise RuntimeError("failed to map PipeWire video buffer")
        try:
            return np.frombuffer(mapped.data, dtype=np.uint8).reshape((height, width, 3)).copy()
        finally:
            buffer.unmap(mapped)

    def close(self, reason: str = "closed_by_caller") -> Optional[PortalSessionReceipt]:
        if self._pipeline is not None:
            try:
                from gi.repository import Gst

                self._pipeline.set_state(Gst.State.NULL)
            except Exception:
                pass
            self._pipeline = None
        if self._pipewire_fd is not None:
            try:
                os.close(self._pipewire_fd)
            except OSError:
                pass
            self._pipewire_fd = None
        return self._close_session(reason)


class _SendLedger:
    """Per-send provenance for one portal dispatch.

    The client's own view of the sends it handed to the transport, whose
    guard admits and records each ``portal.input`` effect. ``applied`` is
    the dispatch-only acknowledgement: the send returned, which proves
    invocation, not delivery. A send that was admitted and attempted but
    raised is ``may_have_applied``; once one send fails or is refused, the
    remaining sends are withheld (``not_sent``). A later failure never
    erases the sends that stood before it."""

    def __init__(self) -> None:
        self.sends: List[Dict[str, Any]] = []
        self.applied_prefix = 0
        self.dispatched = False
        self.failure = ""
        self.refused: Optional[Exception] = None

    def send(self, transport: Any, method: str, signature: str, values: Tuple[Any, ...]) -> bool:
        """One portal input send, recorded. True when the send returned."""
        if self.failure or self.refused is not None:
            self.sends.append({"method": method, "outcome": "not_sent"})
            return False
        try:
            transport.call(_REMOTE_DESKTOP, method, signature, values)
        except authority.AuthorityRefusedError as exc:
            # The transport's guard refused before the bus saw anything;
            # the refusal propagates and the earlier sends stand.
            self.refused = exc
            self.sends.append({"method": method, "outcome": "not_sent"})
            return False
        except Exception as exc:
            self.failure = f"{method}: {exc}"
            self.sends.append({"method": method, "outcome": "may_have_applied"})
            return False
        self.sends.append({"method": method, "outcome": "applied"})
        self.applied_prefix += 1
        self.dispatched = True
        return True

    def finish(
        self,
        action: str,
        requested: Dict[str, Any],
        resolved_screen: Optional[Dict[str, int]] = None,
    ) -> InputResult:
        """The truthful receipt: ``unknown`` when a send failed after an
        earlier one stood (the earlier sends are real effects whose
        outcome on the seat is unobservable), ``not_applied`` when the
        first send failed with nothing dispatched, ``applied`` when every
        send returned."""
        if self.refused is not None:
            raise self.refused
        common: Dict[str, Any] = dict(
            driver="portal_remote_desktop",
            action=action,
            method="portal_remote_desktop",
            requested=requested,
            resolved_screen=resolved_screen,
            sends=list(self.sends),
            applied_prefix=self.applied_prefix,
        )
        if self.failure and self.applied_prefix:
            return InputResult(
                outcome="unknown",
                dispatched=True,
                detail=f"{self.failure} after {self.applied_prefix} send(s) stood; "
                       "the earlier sends are not undone",
                **common,
            )
        if self.failure:
            return InputResult(outcome="not_applied", dispatched=False, detail=self.failure, **common)
        return InputResult(
            outcome="applied",
            dispatched=True,
            detail=f"dispatched {self.applied_prefix} portal send(s)",
            **common,
        )


class PortalRemoteDesktopClient(_PortalClientBase):
    """Own a consented RemoteDesktop session and truthful input dispatch."""

    def __init__(
        self,
        *,
        runner: Optional[Callable[[List[str], float], Optional[str]]] = None,
        profile: Optional[WaylandCapabilityProfile] = None,
        transport: Any = None,
    ) -> None:
        super().__init__(runner=runner, profile=profile, transport=transport)
        self._stream_properties: Dict[str, Any] = {}

    def is_available(self) -> bool:
        receipt = self._profile.receipt("remote_desktop")
        return receipt is not None and receipt.state == "present"

    def is_operational(self) -> bool:
        return bool(
            self._session_receipt
            and self._session_receipt.state == "opened"
            and self._consent_receipt
            and self._consent_receipt.is_usable()
        )

    def request_session(
        self,
        *,
        devices: int = 7,
        persist_mode: str = "session",
        restore_token: Optional[str] = None,
        timeout: float = 120.0,
    ) -> Tuple[Optional[PortalSessionReceipt], Optional[Refusal]]:
        if not self.is_available():
            receipt = self._profile.receipt("remote_desktop")
            return None, Refusal(
                reason=RefusalReason.PORTAL_INTERFACE_ABSENT.value,
                message=f"{_REMOTE_DESKTOP} interface is absent on the session bus",
                receipt=receipt.to_dict() if receipt is not None else {},
            )
        if self._transport is None:
            return None, _transport_refusal(
                PortalTransportError(self._transport_error or "no real portal transport"),
                interface=_REMOTE_DESKTOP,
                operation="CreateSession",
            )
        transport = self._transport
        try:
            create_token = transport.new_handle_token("vtcu_rd_create")
            session_token = transport.new_handle_token("vtcu_rd_session")
            created = transport.request(
                _REMOTE_DESKTOP,
                "CreateSession",
                "(a{sv})",
                ({
                    "handle_token": create_token,
                    "session_handle_token": session_token,
                },),
                handle_token=create_token,
                timeout=timeout,
            )
            if created.code != 0:
                return None, _response_refusal(
                    created, interface=_REMOTE_DESKTOP, operation="CreateSession"
                )
            session_path = str(created.results.get("session_handle") or "")
            if not session_path.startswith("/org/freedesktop/portal/desktop/session/"):
                raise PortalTransportError("CreateSession returned no valid session_handle")

            device_token = transport.new_handle_token("vtcu_rd_devices")
            device_options: Dict[str, Any] = {
                "handle_token": device_token,
                "types": int(devices),
                "persist_mode": _PERSIST_MODES.get(persist_mode, 1),
            }
            if restore_token:
                device_options["restore_token"] = restore_token
            selected = transport.request(
                _REMOTE_DESKTOP,
                "SelectDevices",
                "(oa{sv})",
                (session_path, device_options),
                handle_token=device_token,
                timeout=timeout,
            )
            if selected.code != 0:
                transport.close_session(session_path)
                return None, _response_refusal(
                    selected, interface=_REMOTE_DESKTOP, operation="SelectDevices"
                )

            # Absolute pointer input needs a stream coordinate space.  A
            # RemoteDesktop session may also select a ScreenCast source.
            source_selected = False
            if self._profile.receipt("screencast") and self._profile.receipt("screencast").state == "present":
                source_token = transport.new_handle_token("vtcu_rd_source")
                source = transport.request(
                    _SCREENCAST,
                    "SelectSources",
                    "(oa{sv})",
                    (session_path, {
                        "handle_token": source_token,
                        "types": 1,
                        "multiple": False,
                        "cursor_mode": 1,
                    }),
                    handle_token=source_token,
                    timeout=timeout,
                )
                if source.code != 0:
                    transport.close_session(session_path)
                    return None, _response_refusal(
                        source, interface=_SCREENCAST, operation="SelectSources"
                    )
                source_selected = True

            start_token = transport.new_handle_token("vtcu_rd_start")
            started = transport.request(
                _REMOTE_DESKTOP,
                "Start",
                "(osa{sv})",
                (session_path, "", {"handle_token": start_token}),
                handle_token=start_token,
                timeout=timeout,
            )
            if started.code != 0:
                transport.close_session(session_path)
                return None, _response_refusal(
                    started, interface=_REMOTE_DESKTOP, operation="Start"
                )
            streams = list(started.results.get("streams") or [])
            stream_node = int(streams[0][0]) if streams else None
            self._stream_properties = dict(streams[0][1] or {}) if streams else {}
            returned_restore = bool(started.results.get("restore_token"))
            consent = ConsentReceipt(
                interface=_REMOTE_DESKTOP,
                state=ConsentState.APPROVED.value,
                restore_token=returned_restore,
                restore_scope=persist_mode if returned_restore else "",
                source_description=f"devices:{devices};source_selected:{source_selected}",
                dialog_outcome="portal_approved",
                detail="approval is derived from the Start response, not method dispatch",
            )
            session = PortalSessionReceipt(
                interface=_REMOTE_DESKTOP,
                session_id=session_path,
                state="opened",
                stream_node_id=stream_node,
                restore_token=returned_restore,
                consent=consent.to_dict(),
                detail=f"request={started.request_path}",
            )
            self._consent_receipt = consent
            self._session_receipt = session
            return session, None
        except Exception as exc:
            return None, _transport_refusal(
                exc, interface=_REMOTE_DESKTOP, operation="RemoteDesktop lifecycle"
            )

    def ensure_session(self) -> Tuple[Optional[PortalSessionReceipt], Optional[Refusal]]:
        if self.is_operational():
            return self._session_receipt, None
        return self.request_session()

    def _not_applied(self, action: str, requested: Dict[str, Any], detail: str) -> InputResult:
        return InputResult(
            driver="portal_remote_desktop",
            action=action,
            outcome="not_applied",
            requested=requested,
            detail=detail,
        )

    def dispatch_click(self, x: int, y: int, button: int = 1) -> InputResult:
        requested = {"x": int(x), "y": int(y), "button": int(button)}
        # Admission before effects: the whole click is checked against the
        # grant before the motion, so a grant that would refuse the button
        # refuses before anything was sent. (The transport guard still
        # admits and records each individual send at the boundary.)
        authority.check_effect(
            authority.PORTAL_INPUT,
            material={"coords": [int(x), int(y)], "button": int(button)},
        )
        session, refusal = self.ensure_session()
        if refusal is not None or session is None or self._transport is None:
            return self._not_applied("click", requested, refusal.message if refusal else "session unavailable")
        if session.stream_node_id is None:
            return self._not_applied(
                "click", requested, "portal granted input but returned no stream coordinate space"
            )
        ledger = _SendLedger()
        position = self._stream_properties.get("position") or (0, 0)
        stream_x = float(int(x) - int(position[0]))
        stream_y = float(int(y) - int(position[1]))
        # Every send is attempted through the ledger, which withholds and
        # records ``not_sent`` for whatever follows a failed or refused
        # send - the receipt shows the whole click, not just its prefix.
        ledger.send(
            self._transport, "NotifyPointerMotionAbsolute", "(oa{sv}udd)",
            (session.session_id, {}, int(session.stream_node_id), stream_x, stream_y),
        )
        code = _BUTTON_CODES.get(int(button), int(button))
        ledger.send(
            self._transport, "NotifyPointerButton", "(oa{sv}iu)",
            (session.session_id, {}, code, 1),
        )
        ledger.send(
            self._transport, "NotifyPointerButton", "(oa{sv}iu)",
            (session.session_id, {}, code, 0),
        )
        return ledger.finish("click", requested, resolved_screen={"x": int(x), "y": int(y)})

    def dispatch_scroll(self, direction: str, amount: int = 3) -> InputResult:
        requested = {"direction": str(direction), "amount": int(amount)}
        authority.check_effect(authority.PORTAL_INPUT, material=dict(requested))
        session, refusal = self.ensure_session()
        if refusal is not None or session is None or self._transport is None:
            return self._not_applied("scroll", requested, refusal.message if refusal else "session unavailable")
        dx = float(amount if direction == "right" else -amount if direction == "left" else 0)
        dy = float(amount if direction == "down" else -amount if direction == "up" else 0)
        ledger = _SendLedger()
        ledger.send(
            self._transport, "NotifyPointerAxis", "(oa{sv}dd)",
            (session.session_id, {}, dx, dy),
        )
        return ledger.finish("scroll", requested)

    def dispatch_keysym(self, keysym: int, *, action: str = "key") -> InputResult:
        requested = {"keysym": int(keysym)}
        authority.check_effect(authority.PORTAL_INPUT, material={"keysym": int(keysym)})
        session, refusal = self.ensure_session()
        if refusal is not None or session is None or self._transport is None:
            return self._not_applied(action, requested, refusal.message if refusal else "session unavailable")
        ledger = _SendLedger()
        self._send_keysym_pair(keysym, session, ledger)
        return ledger.finish(action, requested)

    def _send_keysym_pair(self, keysym: int, session: Any, ledger: _SendLedger) -> None:
        """One keysym press+release as two recorded sends."""
        for state in (1, 0):
            ledger.send(
                self._transport, "NotifyKeyboardKeysym", "(oa{sv}iu)",
                (session.session_id, {}, int(keysym), state),
            )

    def dispatch_text(self, text: str) -> InputResult:
        requested = {"text": str(text)}
        # Portal keysym sends are per character: the guard binds the whole
        # text here at the pre-check, while each individual send presents
        # its own keysym (which the request does not fix, so the boundary
        # only records it).
        authority.check_effect(authority.PORTAL_INPUT, material={"text": str(text)})
        session, refusal = self.ensure_session()
        if refusal is not None or session is None or self._transport is None:
            return self._not_applied("type", requested, refusal.message if refusal else "session unavailable")
        ledger = _SendLedger()
        for char in str(text):
            codepoint = ord(char)
            keysym = codepoint if codepoint < 0x100 else 0x01000000 | codepoint
            self._send_keysym_pair(keysym, session, ledger)
        return ledger.finish("type", requested)

    def close(self, reason: str = "closed_by_caller") -> Optional[PortalSessionReceipt]:
        return self._close_session(reason)
