"""Portal consent, session, and refusal contracts (L4).

Typed receipts for xdg-desktop-portal interactions: consent state (including
restore-token scope), ScreenCast/RemoteDesktop session lifecycle, and typed
refusals for unsupported or unconsented routes.

Like ``contracts.py``, these dataclasses carry no behaviour beyond
serialization and import no heavy dependencies (no dbus, no GI), so they are
safe to import anywhere.  Refusal is a first-class outcome: an unsupported
route refuses before dispatch with one of these receipts — it never guesses
and never silently falls back to coordinates.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from enum import Enum
from typing import Any, Dict, Optional

PORTAL_CONTRACTS_VERSION = 1


class ConsentState(str, Enum):
    """Portal consent state machine.

    ``UNKNOWN`` is the zero state: consent that was never requested or whose
    dialog outcome was not observed.  ``ConsentReceipt.is_usable()`` treats
    only ``APPROVED`` and ``RESTORED`` as dispatchable — unknown consent is
    never approval.
    """

    APPROVED = "approved"
    DENIED = "denied"
    CANCELLED = "cancelled"  # user dismissed the dialog without deciding
    REVOKED = "revoked"  # previously granted, later withdrawn (settings or portal)
    RESTORED = "restored"  # resumed from a valid restore token, no dialog shown
    UNKNOWN = "unknown"


class RefusalReason(str, Enum):
    """Why a Wayland capture/input route refused before dispatch.

    String values are journal-persistent; do not rename without a schema
    bump.
    """

    PORTAL_INTERFACE_ABSENT = "portal_interface_absent"
    CONSENT_DENIED = "consent_denied"
    CONSENT_REVOKED = "consent_revoked"
    OCCLUDED_BACKGROUND_INPUT = "occluded_background_input"
    COMPOSITOR_POLICY = "compositor_policy"
    STREAM_LOST = "stream_lost"


@dataclass
class ConsentReceipt:
    """Evidence of one portal consent decision.

    ``restore_scope`` names the persistence class of the restore token, not
    the token itself — tokens are secrets and never appear in receipts.
    """

    interface: str  # e.g. "org.freedesktop.portal.ScreenCast"
    state: str = ConsentState.UNKNOWN.value  # ConsentState value
    restore_token: bool = False  # a token exists (contents never recorded)
    restore_scope: str = ""  # "" | "session" | "persist" | "persist_until_revoked"
    source_description: str = ""  # what the user selected, e.g. "monitor:DP-1"
    dialog_outcome: str = ""  # "user_approved" | "user_denied" | "user_cancelled" | "auto_restored" | ""
    detail: str = ""

    def is_usable(self) -> bool:
        """True only when consent positively authorizes dispatch."""
        return self.state in (ConsentState.APPROVED.value, ConsentState.RESTORED.value)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ConsentReceipt":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class PortalSessionReceipt:
    """Evidence of one portal ScreenCast/RemoteDesktop session lifecycle.

    Every transition (open, source selection, stream start, teardown) updates
    this receipt.  ``teardown_reason`` is empty while the session is live and
    names the cause once closed, so post-mortems can distinguish caller
    teardown from portal failure.
    """

    interface: str  # e.g. "org.freedesktop.portal.ScreenCast"
    session_id: str = ""  # portal session object path or handle
    state: str = "closed"  # "opened" | "source_selected" | "streaming" | "closed" | "failed"
    stream_node_id: Optional[int] = None  # PipeWire node id once streaming
    restore_token: bool = False  # session carries a persistable token
    teardown_reason: str = ""  # "" | "closed_by_caller" | "portal_restart" | "consent_revoked" | "stream_lost"
    portal_restarted: bool = False  # portal process restarted during this session
    consent: Optional[Dict[str, Any]] = None  # serialized ConsentReceipt
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PortalSessionReceipt":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Refusal:
    """A typed, receipt-bearing refusal to dispatch.

    ``receipt`` carries the serialized probe/consent/session receipt that
    caused the refusal, so an agent can see *why* a route refused without
    re-running the probe.
    """

    reason: str  # RefusalReason value
    message: str = ""
    receipt: Optional[Dict[str, Any]] = None  # serialized ProbeReceipt / ConsentReceipt / PortalSessionReceipt

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Refusal":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})
