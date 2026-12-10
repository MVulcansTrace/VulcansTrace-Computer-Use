"""Offline RunJournal tooling: inspect, validate, summarize, diff.

None of these require a desktop connection — they read JSONL files only.

Usage::

    python -m src.runjournal_tools inspect <file>
    python -m src.runjournal_tools validate <file>
    python -m src.runjournal_tools summarize <file>
    python -m src.runjournal_tools diff <file_a> <file_b>
"""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from .runjournal import (
    RUNJOURNAL_SCHEMA_VERSION,
    read_runjournal,
    scan_runjournal,
)


# --- Core functions ------------------------------------------------------


def inspect_journal(path: str | Path) -> str:
    """Return a human-readable chronology of a RunJournal."""
    records = read_runjournal(path)
    if not records:
        return f"(empty or missing: {path})"
    lines: list[str] = []
    for r in records:
        seq = r.get("seq", "?")
        rtype = r.get("type", "?")
        rid = str(r.get("run_id", "?"))[:8]
        detail = ""
        if rtype == "run_started":
            detail = f"proto={r.get('protocol_version', '?')} schema={r.get('schema_version', '?')}"
        elif rtype == "request_received":
            detail = f"cmd={r.get('command', '?')} req={r.get('request_id', '?')}"
        elif rtype == "dispatch_finished":
            detail = (
                f"cmd={r.get('command', '?')} outcome={r.get('outcome', '?')} "
                f"rev={r.get('revision_before', '?')}→{r.get('revision_after', '?')} "
                f"{r.get('elapsed_ms', '?')}ms"
            )
        elif rtype == "run_finished":
            detail = f"commands={r.get('command_count', '?')}"
        elif rtype == "run_aborted":
            detail = f"reason={r.get('reason', '?')}"
        lines.append(f"[{seq:>4}] {rtype:<22} run={rid}  {detail}")
    return "\n".join(lines)


def validate_journal(path: str | Path) -> list[str]:
    """Validate a RunJournal structurally.

    Returns a list of human-readable problem strings (empty = clean).
    Combines ``scan_runjournal`` with schema-version and completeness checks.
    """
    problems = list(scan_runjournal(path))
    records = read_runjournal(path)
    if not records:
        return problems or ["empty or missing file"]
    # Check schema version of the last run_started.
    started = [r for r in records if r.get("type") == "run_started"]
    if started:
        sv = started[-1].get("schema_version")
        if sv is not None and sv != RUNJOURNAL_SCHEMA_VERSION:
            problems.append(
                f"schema version mismatch: file has {sv}, "
                f"expected {RUNJOURNAL_SCHEMA_VERSION}"
            )
    return problems


def summarize_journal(path: str | Path) -> str:
    """Return a one-line summary of a RunJournal."""
    records = read_runjournal(path)
    if not records:
        return f"(empty or missing: {path})"
    run_records = _last_run(records)
    run_id = str(run_records[0].get("run_id", "?"))[:8] if run_records else "?"
    dispatches = [r for r in run_records if r.get("type") == "dispatch_finished"]
    outcomes: dict[str, int] = {}
    for d in dispatches:
        o = d.get("outcome", "?")
        outcomes[o] = outcomes.get(o, 0) + 1
    first_ts = run_records[0].get("ts_mono", 0.0) if run_records else 0.0
    last_ts = run_records[-1].get("ts_mono", 0.0) if run_records else 0.0
    duration = last_ts - first_ts
    has_finished = any(r.get("type") == "run_finished" for r in run_records)
    has_aborted = any(r.get("type") == "run_aborted" for r in run_records)
    status = "aborted" if has_aborted else ("finished" if has_finished else "incomplete")
    outcome_str = " ".join(f"{k}:{v}" for k, v in sorted(outcomes.items()))
    return (
        f"run={run_id} commands={len(dispatches)} "
        f"outcomes=[{outcome_str}] duration={duration:.1f}s status={status}"
    )


def diff_journals(path_a: str | Path, path_b: str | Path) -> str:
    """Compare two RunJournals semantically.

    Reports the first divergence (command or outcome mismatch) and all
    outcome deltas. Identifies each by position, command, and request_id.
    """
    dispatches_a = _extract_dispatches(read_runjournal(path_a))
    dispatches_b = _extract_dispatches(read_runjournal(path_b))
    lines = [
        f"A: {len(dispatches_a)} commands  B: {len(dispatches_b)} commands",
    ]

    first_div = _find_first_divergence(dispatches_a, dispatches_b)
    if first_div:
        idx, a, b, reason = first_div
        lines.append(f"\nFirst divergence at command #{idx + 1}: {reason}")
        if a:
            lines.append(
                f"  A: cmd={a.get('command', '?')} outcome={a.get('outcome', '?')} "
                f"req={a.get('request_id', '?')}"
            )
        if b:
            lines.append(
                f"  B: cmd={b.get('command', '?')} outcome={b.get('outcome', '?')} "
                f"req={b.get('request_id', '?')}"
            )
    else:
        lines.append("\nNo divergence: all commands and outcomes match.")

    deltas = _outcome_deltas(dispatches_a, dispatches_b)
    if deltas:
        lines.append(f"\nOutcome deltas ({len(deltas)}):")
        lines.extend(deltas)

    return "\n".join(lines)


# --- Helpers -------------------------------------------------------------


def _last_run(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the records belonging to the last run in the file."""
    started_indices = [
        i for i, r in enumerate(records) if r.get("type") == "run_started"
    ]
    if started_indices:
        return records[started_indices[-1]:]
    return records


def _extract_dispatches(
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Extract dispatch_finished records from the last run."""
    return [
        r for r in _last_run(records) if r.get("type") == "dispatch_finished"
    ]


def _find_first_divergence(
    a: list[dict[str, Any]],
    b: list[dict[str, Any]],
) -> tuple[int, dict | None, dict | None, str] | None:
    """Find the first position where two dispatch lists diverge."""
    for i in range(max(len(a), len(b))):
        ra = a[i] if i < len(a) else None
        rb = b[i] if i < len(b) else None
        if ra is None:
            return i, None, rb, "A ended early"
        if rb is None:
            return i, ra, None, "B ended early"
        if ra.get("command") != rb.get("command"):
            return i, ra, rb, (
                f"command mismatch: A={ra.get('command')} B={rb.get('command')}"
            )
        if ra.get("outcome") != rb.get("outcome"):
            return i, ra, rb, (
                f"outcome mismatch: A={ra.get('outcome')} B={rb.get('outcome')}"
            )
    return None


def _outcome_deltas(
    a: list[dict[str, Any]],
    b: list[dict[str, Any]],
) -> list[str]:
    """Return lines describing commands with different outcomes."""
    deltas: list[str] = []
    for i in range(min(len(a), len(b))):
        oa, ob = a[i].get("outcome"), b[i].get("outcome")
        if oa != ob:
            deltas.append(
                f"  #{i + 1} {a[i].get('command', '?')}: A={oa} B={ob}"
            )
    return deltas


# --- CLI -----------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline RunJournal tools (no desktop connection required)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="human-readable chronology")
    p_inspect.add_argument("file")

    p_validate = sub.add_parser("validate", help="structural validation")
    p_validate.add_argument("file")

    p_summarize = sub.add_parser("summarize", help="one-line summary")
    p_summarize.add_argument("file")

    p_diff = sub.add_parser("diff", help="semantic diff of two journals")
    p_diff.add_argument("a")
    p_diff.add_argument("b")

    args = parser.parse_args(argv)

    if args.command == "inspect":
        print(inspect_journal(args.file))
    elif args.command == "validate":
        problems = validate_journal(args.file)
        if problems:
            for p in problems:
                print(f"  FAIL {p}")
            return 1
        print("  OK journal is clean")
        return 0
    elif args.command == "summarize":
        print(summarize_journal(args.file))
    elif args.command == "diff":
        print(diff_journals(args.a, args.b))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
