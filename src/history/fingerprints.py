"""Versioned session fingerprints for cross-run comparison.

A fingerprint summarizes a run's behavior in a deterministic digest. Two
semantically equivalent runs (same commands, same outcomes) produce the same
digest; different commands or outcomes produce a different digest.

Unstable fields (timestamps, absolute paths, raw node IDs) are excluded from
the canonical digest.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .index import HistoryIndex

FINGERPRINT_VERSION = 1


@dataclass
class SessionFingerprint:
    """Typed fingerprint of one run."""

    version: int = FINGERPRINT_VERSION
    run_id: str = ""
    environment: Dict[str, Any] = field(default_factory=dict)
    selector_distribution: Dict[str, Any] = field(default_factory=dict)
    event_behavior: Dict[str, Any] = field(default_factory=dict)
    outcome_recovery: Dict[str, Any] = field(default_factory=dict)
    performance: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "run_id": self.run_id,
            "environment": self.environment,
            "selector_distribution": self.selector_distribution,
            "event_behavior": self.event_behavior,
            "outcome_recovery": self.outcome_recovery,
            "performance": self.performance,
            "digest": self.digest(),
        }

    def digest(self) -> str:
        """Canonical SHA-256 digest of the stable fingerprint fields."""
        payload = json.dumps(
            {
                "version": self.version,
                "environment": self._canonical(self.environment),
                "selector_distribution": self._canonical(self.selector_distribution),
                "event_behavior": self._canonical(self.event_behavior),
                "outcome_recovery": self._canonical(self.outcome_recovery),
                "performance": self._canonical(self.performance),
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def _canonical(d: Dict[str, Any]) -> Dict[str, Any]:
        """Remove unstable keys from a sub-fingerprint dict."""
        return {
            k: v
            for k, v in sorted(d.items())
            if k not in ("run_id", "started_wall", "finished_wall", "absolute_paths")
            and not k.startswith("_")
        }


# --- Build ---------------------------------------------------------------


def session_fingerprint(
    index: HistoryIndex,
    run_id: Optional[str] = None,
) -> SessionFingerprint:
    """Compute a typed fingerprint for a run.

    If ``run_id`` is None, uses the most recent run in the index.
    """
    c = index.conn

    # Resolve run_id.
    if run_id is None:
        row = c.execute(
            "SELECT run_id FROM runs ORDER BY started_wall DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return SessionFingerprint()
        run_id = row[0]

    fp = SessionFingerprint(run_id=run_id)

    # --- Environment ---
    run_row = c.execute(
        "SELECT * FROM runs WHERE run_id = ?", (run_id,)
    ).fetchone()
    if run_row:
        fp.environment = {
            "protocol_version": run_row["protocol_version"],
            "schema_version": run_row["schema_version"],
            "status": run_row["status"],
        }

    # --- Selector/backend distribution ---
    req_rows = c.execute(
        "SELECT command, outcome, COUNT(*) as cnt "
        "FROM requests WHERE run_id = ? GROUP BY command, outcome",
        (run_id,),
    ).fetchall()
    command_outcomes: Dict[str, Dict[str, int]] = {}
    total_commands = 0
    for row in req_rows:
        cmd = row["command"]
        outcome = row["outcome"]
        cnt = row["cnt"]
        command_outcomes.setdefault(cmd, {})[outcome] = cnt
        total_commands += cnt
    fp.selector_distribution = {
        "command_count": total_commands,
        "commands": command_outcomes,
    }

    # --- Event behavior ---
    ev_rows = c.execute(
        "SELECT type, structural, COUNT(*) as cnt "
        "FROM events WHERE run_id = ? GROUP BY type, structural",
        (run_id,),
    ).fetchall()
    event_types: Dict[str, int] = {}
    structural_count = 0
    for row in ev_rows:
        etype = row["type"]
        cnt = row["cnt"]
        event_types[etype] = event_types.get(etype, 0) + cnt
        if row["structural"]:
            structural_count += cnt
    fp.event_behavior = {
        "event_count": sum(event_types.values()),
        "type_distribution": event_types,
        "structural_events": structural_count,
    }

    # --- Outcome/recovery ---
    outcome_counts: Dict[str, int] = {}
    for row in req_rows:
        outcome = row["outcome"] or "unknown"
        outcome_counts[outcome] = outcome_counts.get(outcome, 0) + row["cnt"]
    recovery_count = c.execute(
        "SELECT COUNT(*) FROM requests WHERE run_id = ? AND command = 'recover'",
        (run_id,),
    ).fetchone()[0]
    fp.outcome_recovery = {
        "outcomes": outcome_counts,
        "recovery_invocations": recovery_count,
    }

    # --- Performance ---
    perf_row = c.execute(
        "SELECT "
        "  COUNT(*) as cnt, "
        "  MIN(elapsed_ms) as min_ms, "
        "  MAX(elapsed_ms) as max_ms, "
        "  AVG(elapsed_ms) as avg_ms "
        "FROM requests WHERE run_id = ? AND elapsed_ms IS NOT NULL",
        (run_id,),
    ).fetchone()
    if perf_row and perf_row["cnt"] and perf_row["cnt"] > 0:
        elapsed_values = [
            r["elapsed_ms"]
            for r in c.execute(
                "SELECT elapsed_ms FROM requests "
                "WHERE run_id = ? AND elapsed_ms IS NOT NULL ORDER BY elapsed_ms",
                (run_id,),
            ).fetchall()
        ]
        fp.performance = {
            "min_ms": round(perf_row["min_ms"], 1),
            "max_ms": round(perf_row["max_ms"], 1),
            "avg_ms": round(perf_row["avg_ms"], 1),
            "p50_ms": round(_percentile(elapsed_values, 50), 1),
            "p95_ms": round(_percentile(elapsed_values, 95), 1),
        }

    return fp


# --- Helpers -------------------------------------------------------------


def _percentile(values: List[float], pct: int) -> float:
    """Simple percentile calculation for a sorted list."""
    if not values:
        return 0.0
    n = len(values)
    if n == 1:
        return values[0]
    k = (pct / 100) * (n - 1)
    lo = int(k)
    hi = min(lo + 1, n - 1)
    frac = k - lo
    return values[lo] * (1 - frac) + values[hi] * frac
