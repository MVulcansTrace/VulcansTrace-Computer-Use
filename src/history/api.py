"""Public history query APIs.

Typed functions over the :class:`~src.history.index.HistoryIndex` that join
event journal records with RunJournal records. Every result carries its
evidence basis and uncertainty — gaps, drops, and missing segments are
surfaced explicitly.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .index import HistoryIndex
from .locator import SemanticLocator, event_to_locator, resolve_events_by_locator


# --- Result dataclasses --------------------------------------------------


@dataclass
class HistoryPage:
    """Paginated event results."""

    events: List[Dict[str, Any]] = field(default_factory=list)
    count: int = 0
    revision: int = 0
    has_more: bool = False
    gap: bool = False
    gap_detail: Optional[str] = None
    integrity: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "events": self.events,
            "count": self.count,
            "revision": self.revision,
            "has_more": self.has_more,
            "gap": self.gap,
            "gap_detail": self.gap_detail,
            "integrity": self.integrity,
        }


@dataclass
class CausalSlice:
    """Bounded evidence slice for one dispatched action."""

    action_id: str = ""
    request: Optional[Dict[str, Any]] = None
    events: List[Dict[str, Any]] = field(default_factory=list)
    revision_before: Optional[int] = None
    revision_after: Optional[int] = None
    outcome: str = "unknown"
    evidence_basis: List[str] = field(default_factory=list)
    uncertainty: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "request": self.request,
            "events": self.events,
            "revision_before": self.revision_before,
            "revision_after": self.revision_after,
            "outcome": self.outcome,
            "evidence_basis": self.evidence_basis,
            "uncertainty": self.uncertainty,
        }


@dataclass
class ChangeReport:
    """Event-based diff between two revisions."""

    revision_from: int = 0
    revision_to: int = 0
    structural_events: List[Dict[str, Any]] = field(default_factory=list)
    state_events: List[Dict[str, Any]] = field(default_factory=list)
    targets_affected: List[str] = field(default_factory=list)
    event_count: int = 0
    uncertainty: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "revision_from": self.revision_from,
            "revision_to": self.revision_to,
            "structural_events": self.structural_events,
            "state_events": self.state_events,
            "targets_affected": self.targets_affected,
            "event_count": self.event_count,
            "uncertainty": self.uncertainty,
        }


@dataclass
class EvidenceSlice:
    """Bounded evidence for a locator or revision state."""

    locator: Optional[SemanticLocator] = None
    revision: Optional[int] = None
    triggering_request: Optional[Dict[str, Any]] = None
    events: List[Dict[str, Any]] = field(default_factory=list)
    evidence_basis: List[str] = field(default_factory=list)
    uncertainty: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "locator": self.locator.to_dict() if self.locator else None,
            "revision": self.revision,
            "triggering_request": self.triggering_request,
            "events": self.events,
            "evidence_basis": self.evidence_basis,
            "uncertainty": self.uncertainty,
        }


# --- Query functions -----------------------------------------------------


def events_since(
    index: HistoryIndex,
    *,
    since_revision: int = 0,
    limit: int = 500,
) -> HistoryPage:
    """Return events after ``since_revision`` from the index."""
    rows = index.conn.execute(
        "SELECT * FROM events WHERE revision > ? ORDER BY revision LIMIT ?",
        (since_revision, limit + 1),
    ).fetchall()
    has_more = len(rows) > limit
    events = [_row_to_event(r) for r in rows[:limit]]
    revision = events[-1]["revision"] if events else since_revision
    integrity = history_integrity(index)
    problems = _integrity_problems(integrity)
    return HistoryPage(
        events=events,
        count=len(events),
        revision=revision,
        has_more=has_more,
        gap=bool(problems),
        gap_detail="; ".join(problems) if problems else None,
        integrity=integrity,
    )


def history_integrity(index: HistoryIndex) -> Dict[str, Any]:
    """Return source-integrity evidence captured during index rebuild."""
    raw = index.meta("event_integrity")
    if not raw:
        return {
            "gaps": [],
            "missing_archives": [],
            "corrupt_lines": 0,
            "segments_read": 0,
        }
    try:
        value = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {
            "gaps": [],
            "missing_archives": [],
            "corrupt_lines": 0,
            "segments_read": 0,
            "metadata_corrupt": True,
        }
    return value if isinstance(value, dict) else {"metadata_corrupt": True}


def events_for(
    index: HistoryIndex,
    locator: SemanticLocator,
    *,
    revision_range: Optional[tuple[int, int]] = None,
) -> List[Dict[str, Any]]:
    """Find events matching a semantic locator within an optional revision range."""
    if revision_range:
        rev_min, rev_max = revision_range
        rows = index.conn.execute(
            "SELECT * FROM events WHERE revision >= ? AND revision <= ? ORDER BY revision",
            (rev_min, rev_max),
        ).fetchall()
    else:
        rows = index.conn.execute(
            "SELECT * FROM events ORDER BY revision"
        ).fetchall()
    events = [_row_to_event(r) for r in rows]
    return resolve_events_by_locator(events, locator)


def actions_for(
    index: HistoryIndex,
    locator: SemanticLocator,
    *,
    revision_range: Optional[tuple[int, int]] = None,
) -> List[Dict[str, Any]]:
    """Find dispatched actions (from RunJournal) that targeted nodes matching a locator.

    An action targets a locator if events within its revision range match
    the locator. Returns the RunJournal request records.
    """
    # Get all requests with revision bounds.
    req_rows = index.conn.execute(
        "SELECT * FROM requests WHERE revision_before IS NOT NULL ORDER BY revision_before"
    ).fetchall()
    results: List[Dict[str, Any]] = []
    for row in req_rows:
        rev_before = row["revision_before"] or 0
        rev_after = row["revision_after"] or 0
        if revision_range:
            if rev_after < revision_range[0] or rev_before > revision_range[1]:
                continue
        # Check if any events in this action's range match the locator.
        ev_rows = index.conn.execute(
            "SELECT * FROM events WHERE revision > ? AND revision <= ? ORDER BY revision",
            (rev_before, rev_after),
        ).fetchall()
        events = [_row_to_event(r) for r in ev_rows]
        matches = resolve_events_by_locator(events, locator)
        if matches:
            results.append({
                "request_id": row["request_id"],
                "run_id": row["run_id"],
                "command": row["command"],
                "outcome": row["outcome"],
                "revision_before": rev_before,
                "revision_after": rev_after,
                "matching_events": len(matches),
            })
    return results


def action_slice(
    index: HistoryIndex,
    action_id: str,
) -> CausalSlice:
    """Build a bounded causal evidence slice for one action_id."""
    slice_ = CausalSlice(action_id=action_id)

    # Find events with this action_id.
    ev_rows = index.conn.execute(
        "SELECT * FROM events WHERE action_id = ? ORDER BY revision",
        (action_id,),
    ).fetchall()
    slice_.events = [_row_to_event(r) for r in ev_rows]

    if slice_.events:
        revs = [e["revision"] for e in slice_.events]
        slice_.revision_before = min(revs) - 1
        slice_.revision_after = max(revs)
        slice_.evidence_basis.append(f"{len(slice_.events)} events with action_id={action_id}")
    else:
        slice_.uncertainty.append(f"no events found for action_id={action_id}")

    # Try to find the triggering request via revision range.
    if slice_.revision_before is not None:
        req_row = index.conn.execute(
            "SELECT * FROM requests WHERE revision_before <= ? AND revision_after >= ? "
            "ORDER BY revision_before DESC LIMIT 1",
            (slice_.revision_before + 1, slice_.revision_after or 0),
        ).fetchone()
        if req_row:
            slice_.request = _row_to_request(req_row)
            slice_.outcome = req_row["outcome"] or "unknown"
            slice_.revision_before = req_row["revision_before"]
            slice_.revision_after = req_row["revision_after"]
            slice_.evidence_basis.append(
                f"matched request {req_row['request_id']} "
                f"(command={req_row['command']}, outcome={req_row['outcome']})"
            )
        else:
            slice_.uncertainty.append("no RunJournal request overlaps this action's revision range")

    return slice_


def changes_between(
    index: HistoryIndex,
    revision_a: int,
    revision_b: int,
) -> ChangeReport:
    """Event-based diff between two revisions."""
    if revision_a > revision_b:
        revision_a, revision_b = revision_b, revision_a
    report = ChangeReport(revision_from=revision_a, revision_to=revision_b)
    rows = index.conn.execute(
        "SELECT * FROM events WHERE revision > ? AND revision <= ? ORDER BY revision",
        (revision_a, revision_b),
    ).fetchall()
    events = [_row_to_event(r) for r in rows]
    report.event_count = len(events)
    targets: set[str] = set()
    for event in events:
        is_structural = event.get("structural", False)
        etype = event.get("type", "")
        if is_structural or "children-changed" in etype or "window:" in etype:
            report.structural_events.append(event)
        else:
            report.state_events.append(event)
        target = event.get("target") or {}
        tid = target.get("id") or target.get("name") or "?"
        targets.add(tid)
    report.targets_affected = sorted(targets)
    if not events:
        report.uncertainty.append(
            f"no events between revisions {revision_a} and {revision_b}"
        )
    return report


def explain_state(
    index: HistoryIndex,
    *,
    locator: Optional[SemanticLocator] = None,
    revision: Optional[int] = None,
) -> EvidenceSlice:
    """Build a bounded evidence slice for a locator or revision.

    If a locator is given, finds the most recent action that affected it.
    If a revision is given, finds the request that produced it.
    """
    slice_ = EvidenceSlice(locator=locator, revision=revision)

    if locator is not None:
        evs = events_for(index, locator)
        slice_.events = evs
        if evs:
            latest_rev = max(e["revision"] for e in evs)
            slice_.revision = latest_rev
            slice_.evidence_basis.append(
                f"{len(evs)} events match locator '{locator.name}'/'{locator.role}'"
            )
            # Find the triggering request.
            req_row = index.conn.execute(
                "SELECT * FROM requests WHERE revision_after >= ? "
                "ORDER BY revision_after ASC LIMIT 1",
                (latest_rev,),
            ).fetchone()
            if req_row:
                slice_.triggering_request = _row_to_request(req_row)
                slice_.evidence_basis.append(
                    f"request {req_row['request_id']} (command={req_row['command']})"
                )
            else:
                slice_.uncertainty.append("no RunJournal request accounts for the latest event")
        else:
            slice_.uncertainty.append(f"no events match locator '{locator.name}'/'{locator.role}'")

    elif revision is not None:
        rows = index.conn.execute(
            "SELECT * FROM events WHERE revision <= ? ORDER BY revision DESC LIMIT 20",
            (revision,),
        ).fetchall()
        slice_.events = [_row_to_event(r) for r in rows]
        req_row = index.conn.execute(
            "SELECT * FROM requests WHERE revision_after >= ? "
            "ORDER BY revision_after ASC LIMIT 1",
            (revision,),
        ).fetchone()
        if req_row:
            slice_.triggering_request = _row_to_request(req_row)
            slice_.evidence_basis.append(
                f"request {req_row['request_id']} produced revision {revision}"
            )
        else:
            slice_.uncertainty.append(f"no request accounts for revision {revision}")

    return slice_


def _integrity_problems(integrity: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    gaps = integrity.get("gaps") or []
    if gaps:
        missing = sum(int(g.get("missing_revisions", 0)) for g in gaps if isinstance(g, dict))
        problems.append(f"{len(gaps)} revision gap(s), {missing} missing revision(s)")
    missing_archives = integrity.get("missing_archives") or []
    if missing_archives:
        problems.append(f"{len(missing_archives)} missing archive(s)")
    corrupt = int(integrity.get("corrupt_lines") or 0)
    if corrupt:
        problems.append(f"{corrupt} corrupt line(s) skipped")
    if integrity.get("metadata_corrupt"):
        problems.append("history integrity metadata is corrupt")
    return problems


# --- Helpers -------------------------------------------------------------


def _row_to_event(row: Any) -> Dict[str, Any]:
    """Convert a SQLite row to an event dict."""
    target_json = row["target_json"]
    target = json.loads(target_json) if target_json else {}
    return {
        "revision": row["revision"],
        "type": row["type"],
        "source": row["source"],
        "target": target,
        "action_id": row["action_id"],
        "timestamp": row["timestamp"],
        "structural": bool(row["structural"]),
    }


def _row_to_request(row: Any) -> Dict[str, Any]:
    """Convert a SQLite row to a request dict."""
    return {
        "request_id": row["request_id"],
        "run_id": row["run_id"],
        "command": row["command"],
        "outcome": row["outcome"],
        "revision_before": row["revision_before"],
        "revision_after": row["revision_after"],
        "elapsed_ms": row["elapsed_ms"],
    }
