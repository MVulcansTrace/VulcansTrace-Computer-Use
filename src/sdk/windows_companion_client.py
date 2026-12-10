"""Typed platform adapter for a Windows session reached through WSL stdio."""

from __future__ import annotations
import os

from typing import Any, Dict, Optional, Tuple

from .contracts import (
    ErrorPayload,
    Request,
    Response,
    ServerCapabilities,
    Transport,
)
from ..platform.dispatch_scope import NO, merge_marks
from .stdio_process_client import StdioProcessClient
from .navigation_contract import NAVIGATION_BRIEF_SCHEMA


def _qualify_window(window: Dict[str, Any]) -> Dict[str, Any]:
    qualified = dict(window)
    raw_hwnd = window.get("hwnd")
    if raw_hwnd is None:
        raw_hwnd = window.get("window_id", window.get("handle"))
    qualified["platform"] = "windows"
    if raw_hwnd is not None:
        hwnd = str(raw_hwnd)
        qualified["hwnd"] = hwnd
        qualified["attach"] = {"platform": "windows", "hwnd": hwnd}
    return qualified
_QUALIFICATION_FAULT_ENV = "VTCU_QUALIFICATION_COMPANION_TRANSPORT_FAULT"
_QUALIFICATION_ARM_ENV = "VTCU_QUALIFICATION_COMPANION_TRANSPORT_FAULT_ARMED"


def _inject_qualification_transport_fault(command: str, phase: str) -> None:
    """Abruptly sever one armed outer↔companion request boundary."""

    if os.environ.get(_QUALIFICATION_ARM_ENV) != "1":
        return
    mode, separator, target = os.environ.get(_QUALIFICATION_FAULT_ENV, "").partition(
        ":"
    )
    if (
        separator
        and mode in {"before_dispatch", "after_response"}
        and mode == phase
        and target == command
    ):
        os._exit(86)


class WindowsCompanionClient:
    """Platform adapter over a Windows child session's stdio client."""

    typed_contract = True

    def __init__(self, transport: StdioProcessClient) -> None:
        self._transport = transport

    @property
    def protocol(self) -> int:
        return self._transport.protocol

    @property
    def commands(self) -> Tuple[str, ...]:
        return self._transport.commands

    @property
    def closed(self) -> bool:
        return self._transport.closed

    @property
    def initial_status(self) -> Dict[str, Any]:
        status = dict(self._transport.initial_status or {})
        status["platform"] = "windows"
        status["companion_transport"] = "wsl_interop_stdio"
        return status

    def start(self) -> Dict[str, Any]:
        ready = self._transport.start()
        qualified = dict(ready)
        result = dict(qualified.get("result") or {})
        result["status"] = self.initial_status
        result["platform"] = "windows"
        result["companion_transport"] = "wsl_interop_stdio"
        qualified["result"] = result
        return qualified

    def hello(self, client_protocol: Optional[int] = None) -> ServerCapabilities:
        return self._transport.hello(client_protocol)

    def forwarded_request(self, request: Request) -> Optional[Request]:
        """The request this adapter puts on the wire for ``request`` - the
        one its Windows child session receives and journals - or ``None``
        when the adapter refuses ``request`` before any frame."""
        forwarded = self._forward(request)
        return forwarded if isinstance(forwarded, Request) else None

    def _forward(
        self,
        request: Request,
    ) -> Request | Tuple[str, Dict[str, Any]]:
        """Normalize one request for the Windows child, or name the refusal
        (message and details) this adapter answers instead."""
        args = dict(request.args)
        requested_platform = args.pop("platform", None)
        if requested_platform not in (None, "windows", "win32"):
            return (
                "Windows companion attach/request platform must be "
                "'windows' or 'win32'",
                {"requested_platform": requested_platform},
            )
        if request.command == "attach":
            hwnd = args.pop("hwnd", None)
            window_id = args.get("window_id")
            if hwnd is not None and window_id is not None:
                if str(hwnd) != str(window_id):
                    return (
                        "attach hwnd and window_id disagree",
                        {"hwnd": str(hwnd), "window_id": str(window_id)},
                    )
            if hwnd is not None:
                args["window_id"] = str(hwnd)
        return Request(
            command=request.command,
            args=args,
            id=request.id,
            client_protocol=request.client_protocol,
            deadline_mono=request.deadline_mono,
            transport=Transport.STDIO.value,
        )

    def process(self, request: Request) -> Response:
        forwarded = self._forward(request)
        if not isinstance(forwarded, Request):
            message, details = forwarded
            return self._validation_error(request, message, **details)
        child_request = forwarded
        _inject_qualification_transport_fault(request.command, "before_dispatch")
        response = self._transport.process(child_request)
        _inject_qualification_transport_fault(request.command, "after_response")
        if not response.ok:
            error = response.error or ErrorPayload(
                type="Unknown", message="Windows companion command failed"
            )
            return Response(
                ok=False,
                protocol=response.protocol,
                request_id=response.request_id,
                error=ErrorPayload(
                    type=error.type,
                    message=error.message,
                    details={
                        **dict(error.details or {}),
                        "platform": "windows",
                        "companion_transport": "wsl_interop_stdio",
                    },
                ),
                transport=Transport.STDIO.value,
            )
        if not isinstance(response.result, dict):
            return response
        if response.result.get("schema") == NAVIGATION_BRIEF_SCHEMA:
            return Response(
                ok=True,
                protocol=response.protocol,
                request_id=response.request_id,
                result=dict(response.result),
                transport=Transport.STDIO.value,
            )
        result = dict(response.result)
        result["platform"] = "windows"
        result["companion_transport"] = "wsl_interop_stdio"
        observation = result.get("observation")
        if isinstance(observation, dict):
            result["observation"] = {
                **observation,
                "platform": "windows",
                "companion_transport": "wsl_interop_stdio",
            }
        if request.command == "windows":
            windows = result.get("windows") or []
            result["windows"] = [
                _qualify_window(item) for item in windows if isinstance(item, dict)
            ]
            result["count"] = len(result["windows"])
            result["next"] = {
                "command": "attach",
                "choose": "windows[].attach",
                "arguments": (
                    "Pass the selected value unchanged as the attach selector, "
                    "beside your own explicit mode; do not wrap it in another "
                    "attach key."
                ),
                "requires_explicit_choice": True,
            }
        elif request.command == "attach":
            window = result.get("window")
            if isinstance(window, dict):
                result["window"] = _qualify_window(window)
        return Response(
            ok=True,
            protocol=response.protocol,
            request_id=response.request_id,
            result=result,
            transport=Transport.STDIO.value,
        )

    def _validation_error(
        self,
        request: Request,
        message: str,
        **details: Any,
    ) -> Response:
        # Refused before any frame reached the companion child: the honest
        # dispatch state is a known NO, never silence.
        merge_marks(NO, method=request.command, origin="windows_companion")
        return Response(
            ok=False,
            protocol=self.protocol,
            request_id=request.id if request.id is not None else "",
            error=ErrorPayload(
                type="ValueError",
                message=message,
                details={
                    **details,
                    "platform": "windows",
                    "companion_transport": "wsl_interop_stdio",
                },
            ),
            transport=Transport.STDIO.value,
        )

    def close(self) -> None:
        self._transport.close()

