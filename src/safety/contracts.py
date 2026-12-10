"""Data contracts and risk tier definitions for the Action Risk Policy Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, Optional


class RiskTier(IntEnum):
    """Action risk classification tiers (Tier 0 to Tier 4)."""

    READ_ONLY = 0    # Tier 0: Perception, finds, navigation, status queries
    LOW = 1          # Tier 1: Non-destructive form entry, tab switches, list selects
    MEDIUM = 2       # Tier 2: Non-destructive app state shifts, report exports, filters
    HIGH = 3         # Tier 3: Mutating rules, system config changes, terminal commands
    PROHIBITED = 4   # Tier 4: Disk formatting, creds theft, unauthorized privilege escalation


@dataclass(frozen=True)
class ActionRiskVerdict:
    """Evaluation result produced by the ActionRiskClassifier."""

    tier: RiskTier
    allowed: bool
    requires_approval: bool
    reason: str
    rule_id: str
    action_type: str = "unknown"
    target_name: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    #: What the scene says the control is: its kind (a command or data) and
    #: its role. ``None`` when no scene holds it.
    target_kind: Optional[str] = None
    target_role: Optional[str] = None
    #: The high-risk word in a name, when a name is why the action is held.
    keyword: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert verdict to JSON-serializable dictionary."""
        return {
            "tier": int(self.tier),
            "tier_name": self.tier.name,
            "allowed": self.allowed,
            "requires_approval": self.requires_approval,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "action_type": self.action_type,
            "target_name": self.target_name,
            "target_role": self.target_role,
            "target_kind": self.target_kind,
            "keyword": self.keyword,
            "details": dict(self.details),
        }
