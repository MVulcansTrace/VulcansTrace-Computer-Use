"""Action Risk Classifier for desktop and system interaction evaluation."""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import time
from threading import Lock
from typing import Any, Dict, Optional

from .contracts import ActionRiskVerdict, RiskTier
from .containment import evaluate_command_safety, evaluate_launch_safety
from .operator_policy import OperatorPolicy
from .rules import (
    TARGET_IS_DATA,
    action_runs_its_target,
    evaluate_risk_rules,
    high_risk_target_word,
    names_in_request,
)

_MAX_APPROVAL_GRANTS = 4096
def _nested_text_values(value: Any) -> list[str]:
    """Return every string leaf so nested typed targets cross containment."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        result: list[str] = []
        for item in value.values():
            result.extend(_nested_text_values(item))
        return result
    if isinstance(value, (list, tuple)):
        result = []
        for item in value:
            result.extend(_nested_text_values(item))
        return result
    return []




class ActionRiskClassifier:
    """Evaluates action dictionaries against policy rules to produce safety verdicts."""

    def __init__(
        self,
        min_approval_tier: RiskTier = RiskTier.HIGH,
        valid_approval_tokens: Optional[set[str]] = None,
        operator_policy: Optional[OperatorPolicy] = None,
    ) -> None:
        self.min_approval_tier = min_approval_tier
        #: What the operator said before the session started; read-only.
        self.operator_policy = operator_policy
        if valid_approval_tokens:
            raise ValueError(
                "unscoped approval-token allowlists are unsafe; register a "
                "token for one exact action with register_approval_token()"
            )
        self._approval_grants: Dict[str, Dict[str, Any]] = {}
        self._approval_lock = Lock()

    @staticmethod
    def action_fingerprint(action: Dict[str, Any]) -> str:
        """Return a stable digest for one exact action, excluding its token."""
        bounded = {
            key: value for key, value in action.items() if key != "approval_token"
        }
        payload = json.dumps(
            bounded,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def _token_digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def register_approval_token(
        self,
        token: str,
        action: Dict[str, Any],
        *,
        ttl_seconds: float = 60.0,
    ) -> None:
        """Register an out-of-band, one-use grant for one exact action."""
        if not isinstance(token, str) or len(token) < 16:
            raise ValueError("approval token must contain at least 16 characters")
        if not isinstance(action, dict) or not action:
            raise ValueError("approval action must be a non-empty object")
        ttl = float(ttl_seconds)
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError("approval ttl_seconds must be finite and positive")
        fingerprint = self.action_fingerprint(action)
        digest = self._token_digest(token)
        with self._approval_lock:
            now = time.monotonic()
            self._approval_grants = {
                key: grant for key, grant in self._approval_grants.items()
                if float(grant["expires_at"]) > now
            }
            while len(self._approval_grants) >= _MAX_APPROVAL_GRANTS:
                self._approval_grants.pop(next(iter(self._approval_grants)))
            self._approval_grants[digest] = {
                "action_fingerprint": fingerprint, "expires_at": now + ttl,
            }

    def issue_approval(
        self,
        action: Dict[str, Any],
        *,
        ttl_seconds: float = 60.0,
    ) -> str:
        """Create a cryptographically random, scoped, expiring one-use grant."""
        token = secrets.token_urlsafe(32)
        self.register_approval_token(token, action, ttl_seconds=ttl_seconds)
        return token

    def _approval_valid(
        self,
        token: Optional[str],
        action: Dict[str, Any],
        *,
        consume: bool,
    ) -> bool:
        if not isinstance(token, str) or not token:
            return False
        digest = self._token_digest(token)
        with self._approval_lock:
            grant = (self._approval_grants.pop(digest, None) if consume
                     else self._approval_grants.get(digest))
        if grant is None:
            return False
        # A consumed grant is one-use even when the action or expiry check
        # fails. This prevents probing a real token against multiple payloads.
        if time.monotonic() >= float(grant["expires_at"]):
            return False
        return secrets.compare_digest(
            str(grant["action_fingerprint"]),
            self.action_fingerprint(action),
        )

    def classify(
        self,
        action: Dict[str, Any],
        target_name: Optional[str] = None,
        approval_token: Optional[str] = None,
        consume_approval: bool = True,
        target_kind: Optional[str] = None,
        target_role: Optional[str] = None,
    ) -> ActionRiskVerdict:
        """Classify an action dictionary and determine execution allowance.

        Args:
            action: The desktop action payload dictionary.
            target_name: Optional label of the resolved target control.
            approval_token: Optional approval token provided by caller.
            target_kind: What the scene says the resolved control is.
            target_role: The resolved control's role, for the refusal's text.

        Returns:
            ActionRiskVerdict specifying risk tier, allowance, and approval status.
        """
        action_type = str(action.get("type") or action.get("command") or "unknown")
        policy = self.operator_policy
        if policy is not None and any(
            policy.names_the_file(text)
            for text in _nested_text_values(
                [target_name, *(v for k, v in action.items() if k != "approval_token")]
            )
        ):
            return ActionRiskVerdict(
                tier=RiskTier.PROHIBITED,
                allowed=False,
                requires_approval=True,
                reason="The request names the operator's risk policy file",
                rule_id="RULE_OPERATOR_POLICY_FILE",
                action_type=action_type,
            )
        tier, reason, rule_id = evaluate_risk_rules(
            action, target_name=target_name, target_kind=target_kind
        )
        allowed_by_operator = (
            policy is not None
            and rule_id == "RULE_HIGH_RISK_TARGET"
            # Only a control the scene holds has a role to compare.
            and target_kind is not None
            and bool(target_name)
            and policy.allows(str(target_name), target_role)
        )
        if allowed_by_operator:
            tier, reason, rule_id = evaluate_risk_rules(
                action, target_name=target_name, target_kind=target_kind, check_names=False
            )
        keyword: Optional[str] = None
        if rule_id == "RULE_HIGH_RISK_TARGET":
            keyword, in_the_label = high_risk_target_word(
                action, target_name=target_name, target_kind=target_kind
            )
            if in_the_label and target_role:
                reason = (
                    f'The {target_role} "{target_name}" is a command, and its name '
                    f"contains high-risk keyword '{keyword}'"
                )
        if policy is not None and tier < RiskTier.HIGH:
            held = self._held_by_operator(policy, action, target_name, target_kind, target_role)
            if held is not None:
                tier, rule_id = RiskTier.HIGH, "RULE_OPERATOR_HOLD"
                reason = f"{held} is held by the operator for this session"

        # The containment registry is the authoritative command boundary. It
        # inspects every text-bearing action and launch arguments, not just the
        # legacy ``text`` field.
        text_parts = [
            action.get("text"),
            action.get("text_value"),
            action.get("value"),
            action.get("command_str"),
        ]
        text_parts.extend(_nested_text_values(action.get("target")))
        command_text = " ".join(
            str(part) for part in text_parts if part is not None and str(part)
        )
        if command_text:
            _safe, containment_tier, containment_reason = evaluate_command_safety(
                command_text
            )
            if containment_tier > tier:
                tier = containment_tier
                reason = containment_reason
                rule_id = "CONTAINMENT_TEXT"

        if action_type.casefold() == "launch":
            args = action.get("args")
            launch = evaluate_launch_safety(
                str(action.get("exe") or ""),
                list(args) if isinstance(args, (list, tuple)) else (
                    [str(args)] if args is not None and args != "" else None
                ),
            )
            if launch.tier > tier:
                tier = launch.tier
                reason = launch.reason
                rule_id = launch.rule_id

        # Prohibited actions (Tier 4) are rejected unconditionally
        if tier == RiskTier.PROHIBITED:
            return ActionRiskVerdict(
                tier=tier,
                allowed=False,
                requires_approval=True,
                reason=reason,
                rule_id=rule_id,
                action_type=action_type,
                target_name=target_name,
                target_kind=target_kind,
                target_role=target_role,
            )

        # High risk actions (Tier 3+) require approval token
        requires_approval = tier >= self.min_approval_tier
        if requires_approval:
            token_valid = self._approval_valid(
                approval_token,
                action,
                consume=consume_approval,
            )
            allowed = token_valid
            if not token_valid:
                reason = f"{reason} (requires valid approval_token)"
        else:
            allowed = True

        return ActionRiskVerdict(
            tier=tier,
            allowed=allowed,
            requires_approval=requires_approval,
            reason=reason,
            rule_id=rule_id,
            action_type=action_type,
            target_name=target_name,
            target_kind=target_kind,
            target_role=target_role,
            keyword=keyword if rule_id == "RULE_HIGH_RISK_TARGET" else None,
            details={
                "token_provided": approval_token is not None,
                "approval_valid": token_valid if requires_approval else None,
                "approval_scope": "exact_action_one_use" if requires_approval else None,
                **({"allowed_by_operator": True} if allowed_by_operator else {}),
            },
        )

    @staticmethod
    def _held_by_operator(
        policy: OperatorPolicy,
        action: Dict[str, Any],
        target_name: Optional[str],
        target_kind: Optional[str],
        target_role: Optional[str],
    ) -> Optional[str]:
        """How to call the control the operator's file holds, when
        ``action`` runs one. A control the scene holds is judged by its own
        label and role; where no scene holds it, by the names and the role
        the request carries."""
        if not action_runs_its_target(action):
            return None
        if target_kind is not None:
            if target_name and policy.holds(
                target_name, target_role, data=target_kind == TARGET_IS_DATA
            ):
                return f'The {target_role or "control"} "{target_name}"'
            return None
        query = action.get("query")
        role = (query.get("role") if isinstance(query, dict) else None) or action.get("role")
        role = role if isinstance(role, str) else None
        for name in [target_name, *names_in_request(action)]:
            if name and policy.holds(name, role):
                return f'"{name}"'
        return None
