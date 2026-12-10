"""Small, flag-gated timing primitives shared by runtime diagnostics.

The collectors in this module are deliberately context-scoped.  A process-wide
"read and clear" accumulator lets one desktop session consume another
session's timings; a :class:`contextvars.ContextVar` keeps each action or
observation independent, including concurrent sessions on different threads.
"""

from __future__ import annotations

from contextvars import ContextVar, Token
import os
from typing import Any, Dict, Optional


_TRUE_VALUES = frozenset({"1", "true", "on", "yes"})
_PROC_TIMING: ContextVar[Optional[Dict[str, Dict[str, Any]]]] = ContextVar(
    "vtcu_proc_timing",
    default=None,
)


def timing_enabled(name: str) -> bool:
    """Return whether the named diagnostic environment flag is enabled."""

    return os.environ.get(name, "").strip().lower() in _TRUE_VALUES


def begin_process_timing() -> Optional[Token]:
    """Start an isolated subprocess-timing scope when its flag is enabled."""

    if not timing_enabled("VTCU_PROC_TIMING"):
        return None
    return _PROC_TIMING.set({})


def record_process_timing(binary: str, wall_ms: float, *, failed: bool) -> None:
    """Accumulate one subprocess call in the current timing scope."""

    current = _PROC_TIMING.get()
    if current is None:
        return
    entry = current.setdefault(
        str(binary),
        {"count": 0, "failures": 0, "total_ms": 0.0, "max_ms": 0.0},
    )
    elapsed = max(0.0, float(wall_ms))
    entry["count"] = int(entry["count"]) + 1
    entry["failures"] = int(entry["failures"]) + int(bool(failed))
    entry["total_ms"] = round(float(entry["total_ms"]) + elapsed, 1)
    entry["max_ms"] = round(max(float(entry["max_ms"]), elapsed), 1)


def finish_process_timing(token: Optional[Token]) -> Dict[str, Dict[str, Any]]:
    """Return the current scope's counters and restore the prior context."""

    if token is None:
        return {}
    snapshot = snapshot_process_timing()
    _PROC_TIMING.reset(token)
    return snapshot


def snapshot_process_timing() -> Dict[str, Dict[str, Any]]:
    """Copy the current scope's counters without ending the scope."""

    current = _PROC_TIMING.get() or {}
    snapshot = {
        binary: {
            "count": int(data["count"]),
            "failures": int(data["failures"]),
            "total_ms": float(data["total_ms"]),
            "max_ms": float(data["max_ms"]),
        }
        for binary, data in current.items()
    }
    return snapshot
