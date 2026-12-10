"""Unit tests for response-backed RemoteDesktop input dispatch."""

from src.platform import authority
from src.backends.linux.portal_client import PortalRemoteDesktopClient
from src.platform.portal_contracts import ConsentState, RefusalReason
from src.platform.wayland_probe import probe_wayland_profile
from src.session_authority import admit_standalone
from tests.platform_conformance._portal_fake import FakePortalTransport


WSLG_PORTAL_INTROSPECTION = """
node /org/freedesktop/portal/desktop {
  interface org.freedesktop.portal.FileChooser {};
};
"""

GNOME_PORTAL_INTROSPECTION = """
node /org/freedesktop/portal/desktop {
  interface org.freedesktop.portal.ScreenCast {};
  interface org.freedesktop.portal.RemoteDesktop {};
};
"""


def _profile(introspection: str):
    def runner(argv, timeout):
        if "introspect" in argv:
            return introspection
        return None

    return probe_wayland_profile(
        runner=runner,
        env={"XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "wayland-0"},
    )


def test_remote_desktop_client_unavailable_on_wslg():
    client = PortalRemoteDesktopClient(
        profile=_profile(WSLG_PORTAL_INTROSPECTION),
        transport=FakePortalTransport(),
    )
    assert not client.is_available()
    session, refusal = client.request_session()
    assert session is None
    assert refusal is not None
    assert refusal.reason == RefusalReason.PORTAL_INTERFACE_ABSENT.value


def _click_admission(x: int, y: int):
    """A best-effort admission for one click at (x, y). Dispatch is an
    effect: it runs only inside this operation's authority."""
    return admit_standalone(
        "act",
        {"mode": "best_effort", "action": {"type": "click", "coords": [x, y]}},
        authority.GrantLedger(),
    )


def test_remote_desktop_lifecycle_absolute_click():
    transport = FakePortalTransport()
    client = PortalRemoteDesktopClient(
        profile=_profile(GNOME_PORTAL_INTROSPECTION),
        transport=transport,
    )
    # Consent and session setup are not authority: they need no grant.
    session, refusal = client.request_session()
    assert refusal is None
    assert session is not None and session.state == "opened"
    assert session.stream_node_id == 2001
    assert client.consent_receipt is not None
    assert client.consent_receipt.state == ConsentState.APPROVED.value

    operation = _click_admission(350, 220)
    with authority.executing(operation.context):
        result = client.dispatch_click(350, 220)
        assert result.driver == "portal_remote_desktop"
        assert result.outcome == "applied"
        assert result.resolved_screen == {"x": 350, "y": 220}
        direct_methods = [
            call["method"] for call in transport.calls if call["kind"] == "call"
        ]
        assert direct_methods == [
            "NotifyPointerMotionAbsolute", "NotifyPointerButton", "NotifyPointerButton"
        ]
    closed = client.close()
    assert closed is not None and closed.state == "closed"


def test_remote_desktop_start_refusal_is_not_approval():
    client = PortalRemoteDesktopClient(
        profile=_profile(GNOME_PORTAL_INTROSPECTION),
        transport=FakePortalTransport(fail_method="Start"),
    )
    session, refusal = client.request_session()
    assert session is None
    assert refusal is not None
    assert refusal.reason == RefusalReason.CONSENT_DENIED.value
    assert client.consent_receipt is None


def test_remote_desktop_first_send_failure_is_not_applied():
    """The first send fails with nothing dispatched: not_applied."""
    transport = FakePortalTransport(fail_method="NotifyPointerMotionAbsolute")
    client = PortalRemoteDesktopClient(
        profile=_profile(GNOME_PORTAL_INTROSPECTION),
        transport=transport,
    )
    session, refusal = client.request_session()
    assert refusal is None and session is not None
    operation = _click_admission(1, 2)
    with authority.executing(operation.context):
        result = client.dispatch_click(1, 2)
    assert result.outcome == "not_applied"
    assert result.dispatched is False
    assert [send["outcome"] for send in result.sends] == [
        "may_have_applied", "not_sent", "not_sent",
    ]
    assert "forced" in result.detail


def test_remote_desktop_later_send_failure_reports_unknown_with_prefix():
    """A send that fails after the motion stood must not erase it: the
    outcome is unknown, the earlier send stands in the ledger."""
    transport = FakePortalTransport(fail_method="NotifyPointerButton")
    client = PortalRemoteDesktopClient(
        profile=_profile(GNOME_PORTAL_INTROSPECTION),
        transport=transport,
    )
    session, refusal = client.request_session()
    assert refusal is None and session is not None
    operation = _click_admission(1, 2)
    with authority.executing(operation.context):
        result = client.dispatch_click(1, 2)
    assert result.outcome == "unknown"
    assert result.dispatched is True
    assert result.applied_prefix == 1
    assert [send["outcome"] for send in result.sends] == [
        "applied", "may_have_applied", "not_sent",
    ]
    assert "forced" in result.detail
