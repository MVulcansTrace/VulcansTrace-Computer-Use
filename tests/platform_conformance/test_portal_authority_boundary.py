"""The portal send boundary is an authority sink.

Every test drives the real :class:`GioPortalTransport` over a recording
fake connection and the real dispatch methods of a client whose session
lifecycle is stubbed - stubbed away precisely because consent and session
state must never substitute for the guard. The effect rows asserted here
are the ones the transport's own guard records at the D-Bus boundary.
"""

from __future__ import annotations

import dataclasses
import os
import types
from typing import Any, Dict, List, Optional

import pytest

from src.platform import authority
from src.platform.contracts import InputError
from src.session_authority import admit_standalone
from src.backends.linux.portal_client import PortalRemoteDesktopClient
from src.backends.linux.portal_transport import (
    REMOTE_DESKTOP_INPUT_METHODS,
    GioPortalTransport,
)

_REMOTE_DESKTOP = "org.freedesktop.portal.RemoteDesktop"


def _granted(action: Dict[str, Any]) -> Any:
    """A best-effort standalone admission for one act action."""
    return admit_standalone(
        "act", {"mode": "best_effort", "action": action}, authority.GrantLedger()
    )


def _click_grant() -> Any:
    return _granted({"type": "click", "coords": [10, 20]})


class _RecordingConnection:
    """Stands in for the Gio DBusConnection. ``fail_at`` makes the Nth
    send raise *after* recording it - a reply lost after the message left
    the process."""

    def __init__(self, fail_at: Optional[int] = None) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.fail_at = fail_at

    def call_sync(self, bus, path, interface, method, parameters, *rest, **kwargs):
        self.calls.append(
            {"interface": interface, "method": method, "parameters": parameters.unpack()}
        )
        if self.fail_at is not None and len(self.calls) == self.fail_at:
            raise RuntimeError("injected lost reply after send")
        return None

    def call_with_unix_fd_list_sync(self, bus, path, interface, method, parameters, *rest, **kwargs):
        from gi.repository import GLib

        self.calls.append(
            {"interface": interface, "method": method, "parameters": parameters.unpack()}
        )
        if self.fail_at is not None and len(self.calls) == self.fail_at:
            raise RuntimeError("injected lost reply after send")
        return GLib.Variant("(h)", (0,)), _SingleFdList()


class _SingleFdList:
    def get(self, index: int) -> int:
        return os.open(os.devnull, os.O_RDONLY)


def _portal_client(
    connection: Any, *, stream_properties: Optional[Dict[str, Any]] = None
) -> PortalRemoteDesktopClient:
    transport = GioPortalTransport(connection=connection)
    client = object.__new__(PortalRemoteDesktopClient)
    client._transport = transport
    client._stream_properties = dict(stream_properties or {})
    # Session lifecycle is not authority: stubbed so these tests exercise
    # only the input-send boundary.
    client.ensure_session = lambda: (
        types.SimpleNamespace(session_id="/review/session", stream_node_id=1),
        None,
    )
    return client


def _router(client: PortalRemoteDesktopClient) -> Any:
    from src.platform.input_router import InputRouter

    router = object.__new__(InputRouter)
    router._portal_client = client
    router._drivers = ["portal_remote_desktop"]
    router._backend = object()
    router._a11y_client = None
    return router


def _portal_input_rows(operation: Any) -> List[Any]:
    return [
        row
        for row in operation.context.execution.effects
        if row.kind == authority.PORTAL_INPUT
    ]


# -- the send boundary refuses without a grant -------------------------------


def test_click_without_grant_refuses_before_any_send():
    conn = _RecordingConnection()
    with pytest.raises(authority.AuthorityRefusedError) as refused:
        _portal_client(conn).dispatch_click(10, 20)
    assert refused.value.code == authority.AUTHORITY_MISSING
    assert conn.calls == []


def test_router_click_without_grant_refuses_before_any_send():
    conn = _RecordingConnection()
    with pytest.raises(authority.AuthorityRefusedError) as refused:
        _router(_portal_client(conn)).click(10, 20)
    assert refused.value.code == authority.AUTHORITY_MISSING
    assert conn.calls == []


_INPUT_PROBES = {
    "NotifyPointerMotion": ("oa{sv}dd", ("/review/session", {}, 1.0, 2.0)),
    "NotifyPointerMotionAbsolute": ("oa{sv}udd", ("/review/session", {}, 1, 10.0, 20.0)),
    "NotifyPointerButton": ("oa{sv}iu", ("/review/session", {}, 272, 1)),
    "NotifyPointerAxis": ("oa{sv}dd", ("/review/session", {}, 0.0, 3.0)),
    "NotifyPointerAxisDiscrete": ("oa{sv}ii", ("/review/session", {}, 0, 3)),
    "NotifyKeyboardKeycode": ("oa{sv}iu", ("/review/session", {}, 38, 1)),
    "NotifyKeyboardKeysym": ("oa{sv}iu", ("/review/session", {}, 99, 1)),
    "NotifyTouchDown": ("oa{sv}uidd", ("/review/session", {}, 0, 5.0, 6.0)),
    "NotifyTouchMotion": ("oa{sv}uidd", ("/review/session", {}, 0, 5.0, 6.0)),
    "NotifyTouchUp": ("oa{sv}u", ("/review/session", {}, 0)),
}


@pytest.mark.parametrize("method", sorted(REMOTE_DESKTOP_INPUT_METHODS))
def test_every_input_method_is_guarded_at_the_boundary(method):
    signature, values = _INPUT_PROBES[method]
    conn = _RecordingConnection()
    transport = GioPortalTransport(connection=conn)
    with pytest.raises(authority.AuthorityRefusedError) as refused:
        transport.call(_REMOTE_DESKTOP, method, signature, values)
    assert refused.value.code == authority.AUTHORITY_MISSING
    assert conn.calls == []


# -- exact mode never reaches the seat through the portal --------------------


def test_exact_mode_grant_cannot_reach_portal_input():
    conn = _RecordingConnection()
    client = _portal_client(conn)
    operation = _click_grant()
    operation.context.grant = dataclasses.replace(operation.grant, mode="exact")
    with pytest.raises(authority.AuthorityRefusedError) as refused:
        with authority.executing(operation.context):
            client.dispatch_click(10, 20)
    assert refused.value.code == authority.ROUTE_UNQUALIFIED
    assert conn.calls == []


# -- a valid best-effort grant: sends recorded, effects applied --------------


def test_click_under_best_effort_grant_records_three_applied_effects():
    conn = _RecordingConnection()
    client = _portal_client(conn)
    operation = _click_grant()
    with authority.executing(operation.context):
        result = client.dispatch_click(10, 20)
    assert result.outcome == "applied"
    assert result.dispatched is True
    assert result.applied_prefix == 3
    assert [send["method"] for send in result.sends] == [
        "NotifyPointerMotionAbsolute",
        "NotifyPointerButton",
        "NotifyPointerButton",
    ]
    assert all(send["outcome"] == "applied" for send in result.sends)
    assert [call["method"] for call in conn.calls] == [
        "NotifyPointerMotionAbsolute",
        "NotifyPointerButton",
        "NotifyPointerButton",
    ]
    rows = _portal_input_rows(operation)
    assert [row.outcome for row in rows] == [authority.APPLIED] * 3
    # The boundary presents the material each send acted on: the
    # destination, and the evdev code mapped back to the contract's
    # button names.
    assert rows[0].material == {"coords": [10.0, 20.0]}
    assert rows[1].material == {"button": 1}


def test_click_outside_grant_coordinates_refuses_before_any_send():
    conn = _RecordingConnection()
    client = _portal_client(conn)
    operation = _click_grant()
    with authority.executing(operation.context):
        with pytest.raises(authority.AuthorityRefusedError) as refused:
            client.dispatch_click(50, 60)
    assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
    assert conn.calls == []


def test_click_with_button_outside_grant_refuses_before_the_motion():
    """The whole click is pre-checked: a grant that binds button=right
    refuses a left click before the (individually admissible) motion
    could half-dispatch it."""
    conn = _RecordingConnection()
    client = _portal_client(conn)
    operation = _granted({"type": "click", "coords": [10, 20], "button": "right"})
    with authority.executing(operation.context):
        with pytest.raises(authority.AuthorityRefusedError) as refused:
            client.dispatch_click(10, 20, button=1)
    assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
    assert refused.value.receipt["mismatch"]["argument"] == "button"
    assert conn.calls == []


def test_scroll_under_grant_binds_direction_and_amount():
    conn = _RecordingConnection()
    client = _portal_client(conn)
    operation = _granted({"type": "scroll", "direction": "down", "amount": 3})
    with authority.executing(operation.context):
        result = client.dispatch_scroll("down", 3)
    assert result.outcome == "applied"
    rows = _portal_input_rows(operation)
    assert [row.outcome for row in rows] == [authority.APPLIED]
    assert rows[0].material == {"direction": "down", "amount": 3.0}


def test_keysym_send_under_grant_records_keysym_material():
    conn = _RecordingConnection()
    transport = GioPortalTransport(connection=conn)
    operation = _granted({"type": "press_key", "key": "c"})
    with authority.executing(operation.context):
        transport.call(
            _REMOTE_DESKTOP, "NotifyKeyboardKeysym", "(oa{sv}iu)",
            ("/review/session", {}, 99, 1),
        )
    rows = _portal_input_rows(operation)
    assert [row.outcome for row in rows] == [authority.APPLIED]
    # ``keysym`` is not fixed by a press_key request, so the boundary
    # records it without comparing.
    assert rows[0].material == {"keysym": 99}
    assert len(conn.calls) == 1


def test_text_under_grant_sends_per_char_with_text_bound_at_precheck():
    conn = _RecordingConnection()
    client = _portal_client(conn)
    operation = admit_standalone(
        "type", {"mode": "best_effort", "text": "hi"}, authority.GrantLedger()
    )
    with authority.executing(operation.context):
        result = client.dispatch_text("hi")
    assert result.outcome == "applied"
    assert result.applied_prefix == 4
    assert [send["method"] for send in result.sends] == ["NotifyKeyboardKeysym"] * 4
    rows = _portal_input_rows(operation)
    assert len(rows) == 4
    assert [row.material for row in rows] == [
        {"keysym": ord("h")}, {"keysym": ord("h")},
        {"keysym": ord("i")}, {"keysym": ord("i")},
    ]


def test_text_outside_grant_refuses_before_any_send():
    conn = _RecordingConnection()
    client = _portal_client(conn)
    operation = admit_standalone(
        "type", {"mode": "best_effort", "text": "hi"}, authority.GrantLedger()
    )
    with authority.executing(operation.context):
        with pytest.raises(authority.AuthorityRefusedError) as refused:
            client.dispatch_text("yo")
    assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
    assert conn.calls == []


# -- partial-send truthfulness: a later failure erases nothing ---------------


def test_lost_reply_at_second_send_reports_unknown_with_prefix_intact():
    conn = _RecordingConnection(fail_at=2)
    client = _portal_client(conn)
    operation = _click_grant()
    with authority.executing(operation.context):
        result = client.dispatch_click(10, 20)
    assert result.outcome == "unknown"
    assert result.dispatched is True
    assert result.applied_prefix == 1
    assert [send["outcome"] for send in result.sends] == [
        "applied", "may_have_applied", "not_sent",
    ]
    assert "NotifyPointerButton" in result.detail
    rows = _portal_input_rows(operation)
    assert [row.outcome for row in rows] == [
        authority.APPLIED, authority.MAY_HAVE_APPLIED,
    ]
    assert len(conn.calls) == 2


def test_first_send_failure_stays_not_applied_with_nothing_dispatched():
    conn = _RecordingConnection(fail_at=1)
    client = _portal_client(conn)
    operation = _click_grant()
    with authority.executing(operation.context):
        result = client.dispatch_click(10, 20)
    assert result.outcome == "not_applied"
    assert result.dispatched is False
    assert [send["outcome"] for send in result.sends] == [
        "may_have_applied", "not_sent", "not_sent",
    ]
    assert len(conn.calls) == 1


def test_text_lost_reply_midway_reports_unknown_with_prefix_intact():
    conn = _RecordingConnection(fail_at=3)
    client = _portal_client(conn)
    operation = admit_standalone(
        "type", {"mode": "best_effort", "text": "hi"}, authority.GrantLedger()
    )
    with authority.executing(operation.context):
        result = client.dispatch_text("hi")
    assert result.outcome == "unknown"
    assert result.applied_prefix == 2
    assert [send["outcome"] for send in result.sends] == [
        "applied", "applied", "may_have_applied", "not_sent",
    ]


def test_router_reports_unknown_outcome_for_lost_later_send():
    conn = _RecordingConnection(fail_at=2)
    router = _router(_portal_client(conn))
    operation = _click_grant()
    with authority.executing(operation.context):
        with pytest.raises(InputError) as error:
            router.click(10, 20)
    assert error.value.outcome == "unknown"


# -- the EIS connection is an admitted portal.input effect -------------------


def test_connect_to_eis_refused_without_grant():
    conn = _RecordingConnection()
    transport = GioPortalTransport(connection=conn)
    with pytest.raises(authority.AuthorityRefusedError) as refused:
        transport.call_fd(_REMOTE_DESKTOP, "ConnectToEIS", "(oa{sv})", ("/review/session", {}))
    assert refused.value.code == authority.AUTHORITY_MISSING
    assert conn.calls == []


def test_connect_to_eis_admitted_when_grant_lists_portal_input():
    conn = _RecordingConnection()
    transport = GioPortalTransport(connection=conn)
    operation = _click_grant()
    with authority.executing(operation.context):
        fd = transport.call_fd(_REMOTE_DESKTOP, "ConnectToEIS", "(oa{sv})", ("/review/session", {}))
    assert fd >= 0
    rows = _portal_input_rows(operation)
    assert [row.outcome for row in rows] == [authority.APPLIED]
    assert rows[0].detail == "ConnectToEIS"


# -- what is NOT an input effect stays unguarded -----------------------------


def test_screencast_fd_send_stays_unguarded():
    """Consent/session/capture lifecycle is not authority: only the
    RemoteDesktop input sends (and ConnectToEIS) are gated."""
    conn = _RecordingConnection()
    transport = GioPortalTransport(connection=conn)
    fd = transport.call_fd(
        "org.freedesktop.portal.ScreenCast", "OpenPipeWireRemote", "(oa{sv})", ("/review/session", {})
    )
    assert fd >= 0
    assert [call["method"] for call in conn.calls] == ["OpenPipeWireRemote"]
