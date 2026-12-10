"""Structured JSONL trace logger.

Every action execution emits one JSON line. The trace is:
  - Human-readable (one action per line, parseable with jq)
  - Machine-readable (the AI can read it back to understand what happened)
  - Version-controllable (diff two runs, see what changed)

Entry shape:
    {"seq": 1, "ts": 1717836241.41, "action": "launch", "status": "ok",
     "elapsed_ms": 3120.3, "detail": {"exe": "app.exe"}}
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Optional, TextIO


class TraceLogger:
    """Writes JSONL entries — one per action."""

    def __init__(self, output: Optional[str] = None):
        """If output is a file path, writes there. Otherwise writes to stdout."""
        self._file: Optional[TextIO] = None
        self._path: Optional[Path] = None
        self._seq = 0

        if output:
            self._path = Path(output).expanduser().resolve()
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(self._path, "w", encoding="utf-8")

    def log(
        self,
        action: str,
        status: str,
        elapsed_ms: float = 0.0,
        **fields: Any,
    ) -> None:
        """Write one JSONL entry.

        Args:
            action: The action type (click, set_text, etc.)
            status: "ok", "skip", "error"
            elapsed_ms: Wall-clock time for this action
            **fields: Any additional fields merged into the top level
                      (selector, method, error, reason, etc.)
        """
        self._seq += 1
        entry: dict[str, Any] = {
            "seq": self._seq,
            "ts": round(time.time(), 3),
            "action": action,
            "status": status,
            "elapsed_ms": round(elapsed_ms, 1),
        }
        if fields:
            entry.update(fields)

        line = json.dumps(entry, default=str, ensure_ascii=False)

        if self._file:
            self._file.write(line + "\n")
            self._file.flush()
        else:
            print(line)

    def close(self) -> None:
        if self._file:
            self._file.close()
            self._file = None
            if self._path:
                print(f"Trace: {self._path}", file=sys.stderr)
