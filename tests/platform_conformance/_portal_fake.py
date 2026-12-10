"""Deterministic transport double for portal client contract tests."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from src.backends.linux.portal_transport import PortalResponse, PortalTransportError


class FakePortalTransport:
    def __init__(self, *, fail_method: Optional[str] = None) -> None:
        self.fail_method = fail_method
        self.calls: List[Dict[str, Any]] = []
        self.closed: List[str] = []
        self._counter = 0

    def new_handle_token(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}_{self._counter}"

    def request(
        self,
        interface: str,
        method: str,
        signature: str,
        values: tuple[Any, ...],
        *,
        handle_token: str,
        timeout: float,
    ) -> PortalResponse:
        self.calls.append({
            "kind": "request",
            "interface": interface,
            "method": method,
            "signature": signature,
            "values": values,
            "timeout": timeout,
        })
        path = f"/org/freedesktop/portal/desktop/request/1_77/{handle_token}"
        if self.fail_method == method:
            return PortalResponse(2, {}, path)
        if method == "CreateSession":
            return PortalResponse(
                0,
                {"session_handle": "/org/freedesktop/portal/desktop/session/1_77/vtcu"},
                path,
            )
        if method == "Start":
            return PortalResponse(
                0,
                {"streams": [(2001, {"size": (1280, 720)})], "restore_token": "secret"},
                path,
            )
        return PortalResponse(0, {}, path)

    def call(
        self,
        interface: str,
        method: str,
        signature: str,
        values: tuple[Any, ...],
        **kwargs: Any,
    ) -> tuple[()]:
        if self.fail_method == method:
            raise PortalTransportError(f"forced {method} failure")
        self.calls.append({
            "kind": "call",
            "interface": interface,
            "method": method,
            "signature": signature,
            "values": values,
        })
        return ()

    def call_fd(self, *args: Any, **kwargs: Any) -> int:
        method = str(args[1]) if len(args) > 1 else ""
        if self.fail_method == method:
            raise PortalTransportError(f"forced {method} failure")
        self.calls.append({"kind": "fd", "method": method})
        return os.open(os.devnull, os.O_RDONLY)

    def close_session(self, session_path: str) -> None:
        self.closed.append(session_path)
