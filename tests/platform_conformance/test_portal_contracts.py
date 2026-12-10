"""Unit tests for src/platform/portal_contracts.py (L4 portal contracts)."""

from __future__ import annotations

from src.platform.portal_contracts import (
    PORTAL_CONTRACTS_VERSION,
    ConsentReceipt,
    ConsentState,
    PortalSessionReceipt,
    Refusal,
    RefusalReason,
)


class TestConsentState:
    def test_six_stable_values(self):
        assert {s.value for s in ConsentState} == {
            "approved", "denied", "cancelled", "revoked", "restored", "unknown",
        }


class TestRefusalReason:
    def test_six_stable_values(self):
        assert {r.value for r in RefusalReason} == {
            "portal_interface_absent",
            "consent_denied",
            "consent_revoked",
            "occluded_background_input",
            "compositor_policy",
            "stream_lost",
        }


class TestConsentReceipt:
    def test_round_trip(self):
        receipt = ConsentReceipt(
            interface="org.freedesktop.portal.ScreenCast",
            state="approved",
            restore_token=True,
            restore_scope="persist_until_revoked",
            source_description="monitor:DP-1",
            dialog_outcome="user_approved",
        )
        restored = ConsentReceipt.from_dict(receipt.to_dict())
        assert restored == receipt

    def test_unknown_consent_is_never_usable(self):
        assert not ConsentReceipt(interface="x").is_usable()
        assert ConsentReceipt(interface="x").state == "unknown"

    def test_only_approved_and_restored_are_usable(self):
        usable = {"approved", "restored"}
        for state in {s.value for s in ConsentState}:
            receipt = ConsentReceipt(interface="x", state=state)
            assert receipt.is_usable() is (state in usable)

    def test_from_dict_ignores_unknown_keys(self):
        receipt = ConsentReceipt.from_dict(
            {"interface": "x", "state": "denied", "future_field": 1}
        )
        assert receipt.state == "denied"
        assert not hasattr(receipt, "future_field")


class TestPortalSessionReceipt:
    def test_round_trip_with_nested_consent(self):
        consent = ConsentReceipt(
            interface="org.freedesktop.portal.RemoteDesktop", state="restored",
        )
        receipt = PortalSessionReceipt(
            interface="org.freedesktop.portal.RemoteDesktop",
            session_id="/org/freedesktop/portal/desktop/session/1_42",
            state="streaming",
            stream_node_id=73,
            restore_token=True,
            consent=consent.to_dict(),
        )
        restored = PortalSessionReceipt.from_dict(receipt.to_dict())
        assert restored == receipt
        assert restored.consent["state"] == "restored"

    def test_defaults_describe_a_closed_session(self):
        receipt = PortalSessionReceipt(interface="x")
        assert receipt.state == "closed"
        assert receipt.teardown_reason == ""
        assert receipt.stream_node_id is None
        assert receipt.portal_restarted is False


class TestRefusal:
    def test_round_trip_carrying_causal_receipt(self):
        cause = ConsentReceipt(interface="x", state="denied")
        refusal = Refusal(
            reason=RefusalReason.CONSENT_DENIED.value,
            message="user denied the RemoteDesktop consent dialog",
            receipt=cause.to_dict(),
        )
        restored = Refusal.from_dict(refusal.to_dict())
        assert restored == refusal
        assert restored.receipt["state"] == "denied"

    def test_version_is_one(self):
        assert PORTAL_CONTRACTS_VERSION == 1
