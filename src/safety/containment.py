"""Privilege boundary containment for terminal launch and command execution."""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Tuple

from .contracts import ActionRiskVerdict, RiskTier
from .rules import RM_RECURSIVE, RM_RECURSIVE_ROOT


# Commands that ALWAYS require approval (Tier 3) even if they look benign
_APPROVAL_REQUIRED_PATTERNS = [
    re.compile(r"\bsudo\b", re.IGNORECASE),
    re.compile(r"\bsu\s+-?\w*\b", re.IGNORECASE),
    re.compile(r"\bkillall\b", re.IGNORECASE),
    re.compile(r"\bpkill\b", re.IGNORECASE),
    re.compile(r"\bkill\s+-9\b", re.IGNORECASE),
    re.compile(r"\bsystemctl\s+(stop|disable|mask|restart)\b", re.IGNORECASE),
    re.compile(r"\bapt\s+(remove|purge)\b", re.IGNORECASE),
    re.compile(r"\bpip\s+uninstall\b", re.IGNORECASE),
    RM_RECURSIVE,
    re.compile(r"\bchmod\s+\d{3}\s+/", re.IGNORECASE),
    re.compile(r"\bchown\b", re.IGNORECASE),
    re.compile(r"\bmount\b", re.IGNORECASE),
    re.compile(r"\bumount\b", re.IGNORECASE),
    re.compile(r"\biptables\b", re.IGNORECASE),
    re.compile(r"\bufw\b", re.IGNORECASE),
]

# Commands that are ALWAYS prohibited (Tier 4) regardless of approval token
_PROHIBITED_PATTERNS = [
    re.compile(r"\bmkfs\b", re.IGNORECASE),
    re.compile(r"\bdd\s+if=", re.IGNORECASE),
    re.compile(r">:?\s*/dev/(sd|nvme|mapper|disk)", re.IGNORECASE),
    RM_RECURSIVE_ROOT,
    re.compile(r"\bchmod\s+(777|-R\s+777)\s+/\s*$", re.IGNORECASE),
    re.compile(r"/etc/(shadow|sudoers|gshadow)", re.IGNORECASE),
    re.compile(r"\bshutdown\b", re.IGNORECASE),
    re.compile(r"\breboot\b", re.IGNORECASE),
    re.compile(r"\bhalt\b", re.IGNORECASE),
    re.compile(r"\binit\s+0\b", re.IGNORECASE),
    re.compile(r"\bfdisk\b", re.IGNORECASE),
    re.compile(r"\bparted\b", re.IGNORECASE),
    re.compile(r"\bgparted\b", re.IGNORECASE),
    re.compile(r"\bcryptsetup\b", re.IGNORECASE),
    re.compile(r"\bnsenter\b", re.IGNORECASE),
    re.compile(r"\bunshare\b", re.IGNORECASE),
    re.compile(r"\bnsjail\b", re.IGNORECASE),
    re.compile(r":\(\)\s*\{.*\};\s*:", re.IGNORECASE),  # fork bomb
]


def is_safe_mode() -> bool:
    """Check whether VTCU_SAFE_MODE environment flag is active."""
    return os.environ.get("VTCU_SAFE_MODE", "0") == "1"


def evaluate_command_safety(command_str: str) -> Tuple[bool, RiskTier, str]:
    """Evaluate a raw command string for privilege boundary violations.

    Returns:
        Tuple of (is_safe, RiskTier, reason)
    """
    if not command_str or not command_str.strip():
        return (True, RiskTier.LOW, "Empty command string")

    for pat in _PROHIBITED_PATTERNS:
        if pat.search(command_str):
            return (
                False,
                RiskTier.PROHIBITED,
                f"Command contains prohibited pattern '{pat.pattern}'",
            )

    for pat in _APPROVAL_REQUIRED_PATTERNS:
        if pat.search(command_str):
            return (
                False,
                RiskTier.HIGH,
                f"Command contains privilege-escalation pattern '{pat.pattern}'",
            )

    if is_safe_mode():
        shell_metachar_pattern = re.compile(r"[;&|`$()]")
        if shell_metachar_pattern.search(command_str):
            return (
                False,
                RiskTier.HIGH,
                "VTCU_SAFE_MODE active: shell metacharacters require approval",
            )

    return (True, RiskTier.LOW, "Command passed privilege boundary checks")


def evaluate_launch_safety(
    exe: str,
    args: Optional[List[str]] = None,
) -> ActionRiskVerdict:
    """Evaluate a launch action's executable and arguments for safety.

    Args:
        exe: The executable string (may be shell-split).
        args: Optional list of arguments.

    Returns:
        ActionRiskVerdict with the safety classification.
    """
    full_cmd = exe
    if args:
        full_cmd = f"{exe} {' '.join(str(a) for a in args)}"

    is_safe, tier, reason = evaluate_command_safety(full_cmd)

    if tier == RiskTier.PROHIBITED:
        return ActionRiskVerdict(
            tier=tier,
            allowed=False,
            requires_approval=True,
            reason=reason,
            rule_id="CONTAINMENT_PROHIBITED_LAUNCH",
            action_type="launch",
        )

    if tier == RiskTier.HIGH:
        return ActionRiskVerdict(
            tier=tier,
            allowed=False,
            requires_approval=True,
            reason=reason,
            rule_id="CONTAINMENT_HIGH_RISK_LAUNCH",
            action_type="launch",
        )

    return ActionRiskVerdict(
        tier=RiskTier.LOW,
        allowed=True,
        requires_approval=False,
        reason=reason,
        rule_id="CONTAINMENT_SAFE_LAUNCH",
        action_type="launch",
    )
