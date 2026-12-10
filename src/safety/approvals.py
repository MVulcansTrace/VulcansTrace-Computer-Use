"""Operator approval of one refused action, kept as files beside a session.

A session that refuses a high-risk action records what it refused under
``<output>/approvals/pending/``. An operator who reads the record and agrees
runs ``vtcu approve <id> --output <output>``, which writes
``granted/<id>.json``. When the same action arrives again the session takes
that grant, once, and lets the action through.

The id is the head of the action's fingerprint, so an approval names one
exact action and nothing else: a different target, text or selector is a
different id and stays refused.

This is a deliberate second step for a person. It is not a boundary against
another process of the same user, which can write these files too.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .classifier import ActionRiskClassifier
from .contracts import ActionRiskVerdict, RiskTier

#: How long a refused action can still be approved.
PENDING_SECONDS = 900.0
#: How long an approval waits for the action to be sent again.
GRANT_SECONDS = 300.0

_ID_LENGTH = 12
_MAX_PENDING = 256
_TEXT_LIMIT = 200
_TEXT_KEYS = ("text", "text_value", "value", "command_str")


class ApprovalError(Exception):
    """An approval that cannot be given: no such request, or it expired."""


class ApprovalStore:
    """The pending requests and grants of one session output directory."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self._pending = self.root / "pending"
        self._granted = self.root / "granted"

    # -- the session's side ------------------------------------------------

    def request(
        self,
        fingerprint: str,
        *,
        action: Dict[str, Any],
        target_name: Optional[str],
        verdict: ActionRiskVerdict,
    ) -> Dict[str, Any]:
        """Record a refused action and return what its caller is told."""
        approval_id = fingerprint[:_ID_LENGTH]
        now = time.time()
        self._prune(now)
        self._write(self._pending / f"{approval_id}.json", {
            "id": approval_id,
            "fingerprint": fingerprint,
            "requested_at": now,
            "expires_at": now + PENDING_SECONDS,
            "action": _described(action),
            "target_name": target_name,
            "tier": verdict.tier.name,
            "rule_id": verdict.rule_id,
            "reason": verdict.reason,
            "target_role": verdict.target_role,
            "keyword": verdict.keyword,
        })
        self._log("requested", approval_id, now)
        return {
            "id": approval_id,
            "expires_in": int(PENDING_SECONDS),
            "scope": "this exact action, one use",
            "how": (
                f"An operator approves this exact action with `vtcu approve {approval_id} "
                "--output DIR`, where DIR is this session's output directory. "
                "Then send the same call again."
            ),
        }

    def take(self, fingerprint: str, *, consume: bool = True) -> bool:
        """Whether an operator approved exactly this action; ``consume``
        uses the approval up, so that it admits one action."""
        approval_id = fingerprint[:_ID_LENGTH]
        path = self._granted / f"{approval_id}.json"
        grant = _read(path)
        if grant is None:
            return False
        now = time.time()
        live = grant.get("fingerprint") == fingerprint and _number(grant.get("expires_at")) > now
        if not live or consume:
            try:
                path.unlink()
            except FileNotFoundError:
                # Another reader took it between the read and here.
                return False
        if not live:
            return False
        if consume:
            (self._pending / f"{approval_id}.json").unlink(missing_ok=True)
            self._log("consumed", approval_id, now)
        return True

    # -- the operator's side -----------------------------------------------

    def pending(self) -> List[Dict[str, Any]]:
        """Every request that can still be approved, oldest first."""
        now = time.time()
        rows = []
        for path in sorted(self._pending.glob("*.json")):
            record = _read(path)
            if record is None or _number(record.get("expires_at")) <= now:
                continue
            record["approved"] = (self._granted / path.name).exists()
            record["expires_in"] = int(_number(record.pop("expires_at")) - now)
            rows.append(record)
        return sorted(rows, key=lambda row: _number(row.get("requested_at")))

    def grant(self, approval_id: str, *, ttl_seconds: float = GRANT_SECONDS) -> Dict[str, Any]:
        """Approve one pending request for ``ttl_seconds``."""
        if not approval_id.isalnum():
            raise ApprovalError(f"no pending request {approval_id!r}")
        record = _read(self._pending / f"{approval_id}.json")
        now = time.time()
        if record is None:
            raise ApprovalError(f"no pending request {approval_id!r}")
        if _number(record.get("expires_at")) <= now:
            raise ApprovalError(
                f"request {approval_id!r} expired; have the action sent again and approve the new request"
            )
        ttl = float(ttl_seconds)
        if not 0 < ttl < float("inf"):
            raise ApprovalError("ttl must be a positive number of seconds")
        self._write(self._granted / f"{approval_id}.json", {
            "id": approval_id,
            "fingerprint": record["fingerprint"],
            "granted_at": now,
            "expires_at": now + ttl,
        })
        self._log("granted", approval_id, now)
        return {
            "approved": approval_id,
            "expires_in": int(ttl),
            "action": record.get("action"),
            "target_name": record.get("target_name"),
            "reason": record.get("reason"),
        }

    # -- files ---------------------------------------------------------------

    def _write(self, path: Path, record: Dict[str, Any]) -> None:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        scratch = path.with_name(f".{path.name}.{os.getpid()}")
        descriptor = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(record, handle, ensure_ascii=False, default=str)
        os.replace(scratch, path)

    def _log(self, event: str, approval_id: str, at: float) -> None:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(self.root / "log.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"event": event, "id": approval_id, "at": at}) + "\n")

    def _prune(self, now: float) -> None:
        """Drop expired records, and the oldest requests beyond the cap."""
        live: List[Tuple[float, Path]] = []
        for folder in (self._pending, self._granted):
            for path in folder.glob("*.json"):
                record = _read(path)
                if record is None or _number(record.get("expires_at")) <= now:
                    path.unlink(missing_ok=True)
                elif folder is self._pending:
                    live.append((_number(record.get("requested_at")), path))
        for _, path in sorted(live)[: max(0, len(live) - _MAX_PENDING + 1)]:
            path.unlink(missing_ok=True)


def classify_with_operator_approval(
    classifier: ActionRiskClassifier,
    store: Optional[ApprovalStore],
    action: Dict[str, Any],
    *,
    target_name: Optional[str] = None,
    target_kind: Optional[str] = None,
    target_role: Optional[str] = None,
    approval_token: Optional[str] = None,
    consume: bool = True,
) -> Tuple[ActionRiskVerdict, Optional[Dict[str, Any]]]:
    """Classify ``action``; a refusal an operator may lift comes back with
    the request to approve, and one already approved is let through.

    ``consume=False`` is a preflight: it reports what a later call will
    decide and leaves the operator's approval in place for that call.
    """
    verdict = classifier.classify(
        action,
        target_name=target_name,
        target_kind=target_kind,
        target_role=target_role,
        approval_token=approval_token,
        consume_approval=consume,
    )
    approvable = (
        not verdict.allowed and verdict.requires_approval and verdict.tier < RiskTier.PROHIBITED
    )
    if store is None or not approvable:
        return verdict, None
    fingerprint = classifier.action_fingerprint(action)
    if store.take(fingerprint, consume=consume):
        token = classifier.issue_approval(action)
        return classifier.classify(
            action,
            target_name=target_name,
            target_kind=target_kind,
            target_role=target_role,
            approval_token=token,
        ), None
    return verdict, store.request(
        fingerprint, action=action, target_name=target_name, verdict=verdict
    )


def risk_blocked(result: Dict[str, Any], request: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """A refusal's reply, with the request to approve when there is one."""
    if request is not None:
        result["approval_request"] = request
    return result


def _described(action: Dict[str, Any]) -> Dict[str, Any]:
    """The action as an operator reads it: no token, long text cut short."""
    shown = {key: value for key, value in action.items() if key != "approval_token"}
    for key in _TEXT_KEYS:
        value = shown.get(key)
        if isinstance(value, str) and len(value) > _TEXT_LIMIT:
            shown[key] = f"{value[:_TEXT_LIMIT]}… ({len(value)} characters)"
    return shown


def _read(path: Path) -> Optional[Dict[str, Any]]:
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return record if isinstance(record, dict) else None


def _number(value: Any) -> float:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0
