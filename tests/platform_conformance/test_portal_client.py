"""Unit tests for the real-response ScreenCast lifecycle."""

import numpy as np

from src.backends.linux.portal_client import PortalScreenCastClient
from src.platform.portal_contracts import ConsentState, RefusalReason
from src.platform.wayland_probe import probe_wayland_profile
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


def test_screencast_client_unavailable_on_wslg():
    client = PortalScreenCastClient(
        profile=_profile(WSLG_PORTAL_INTROSPECTION),
        transport=FakePortalTransport(),
    )
    assert not client.is_available()
    session, refusal = client.request_session()
    assert session is None
    assert refusal is not None
    assert refusal.reason == RefusalReason.PORTAL_INTERFACE_ABSENT.value


def test_screencast_client_runs_create_select_start_and_uses_real_results():
    transport = FakePortalTransport()
    client = PortalScreenCastClient(
        profile=_profile(GNOME_PORTAL_INTROSPECTION),
        transport=transport,
    )
    session, refusal = client.request_session(source_type="monitor", persist_mode="session")
    assert refusal is None
    assert session is not None
    assert session.state == "streaming"
    assert session.stream_node_id == 2001
    assert session.session_id.endswith("/vtcu")
    assert [call["method"] for call in transport.calls] == [
        "CreateSession", "SelectSources", "Start"
    ]
    assert client.consent_receipt is not None
    assert client.consent_receipt.state == ConsentState.APPROVED.value
    assert client.consent_receipt.dialog_outcome == "portal_approved"
    assert client.consent_receipt.restore_token is True

    closed = client.close()
    assert closed is not None and closed.state == "closed"
    assert transport.closed == [session.session_id]


def test_screencast_capture_uses_pipewire_fd_and_stream_node():
    seen = {}

    def read_frame(fd, node_id, timeout):
        seen.update(fd=fd, node_id=node_id, timeout=timeout)
        return np.full((4, 6, 3), 40, dtype=np.uint8)

    client = PortalScreenCastClient(
        profile=_profile(GNOME_PORTAL_INTROSPECTION),
        transport=FakePortalTransport(),
        frame_reader=read_frame,
    )
    frame = client.capture_frame(timeout=0.5)
    assert frame.shape == (4, 6, 3)
    assert seen["node_id"] == 2001
    assert seen["fd"] >= 0
    client.close()


def test_screencast_client_uses_one_configured_lifecycle_deadline():
    transport = FakePortalTransport()
    client = PortalScreenCastClient(
        profile=_profile(GNOME_PORTAL_INTROSPECTION),
        transport=transport,
        frame_reader=lambda *_: np.full((1, 1, 3), 40, dtype=np.uint8),
        request_timeout=3.5,
    )

    client.capture_frame()

    timeouts = [
        call["timeout"] for call in transport.calls
        if call.get("kind") == "request"
    ]
    assert len(timeouts) == 3
    assert all(0 < value <= 3.5 for value in timeouts)
    client.close()


def test_screencast_client_closes_partial_session_on_transport_error():
    class RaisingStartTransport(FakePortalTransport):
        def request(self, *args, **kwargs):
            if args[1] == "Start":
                from src.backends.linux.portal_transport import PortalTransportError

                raise PortalTransportError("consent response timed out")
            return super().request(*args, **kwargs)

    transport = RaisingStartTransport()
    client = PortalScreenCastClient(
        profile=_profile(GNOME_PORTAL_INTROSPECTION),
        transport=transport,
    )

    session, refusal = client.request_session(timeout=0.5)

    assert session is None
    assert refusal is not None
    assert "timed out" in refusal.message
    assert transport.closed == [
        "/org/freedesktop/portal/desktop/session/1_77/vtcu"
    ]


def test_screencast_refuses_when_portal_response_is_not_success():
    client = PortalScreenCastClient(
        profile=_profile(GNOME_PORTAL_INTROSPECTION),
        transport=FakePortalTransport(fail_method="SelectSources"),
    )
    session, refusal = client.request_session()
    assert session is None
    assert refusal is not None
    assert refusal.reason == RefusalReason.CONSENT_DENIED.value


def test_runner_without_response_transport_never_synthesizes_consent():
    profile = _profile(GNOME_PORTAL_INTROSPECTION)
    client = PortalScreenCastClient(runner=lambda argv, timeout: "()", profile=profile)
    session, refusal = client.request_session()
    assert session is None
    assert refusal is not None
    assert client.consent_receipt is None
