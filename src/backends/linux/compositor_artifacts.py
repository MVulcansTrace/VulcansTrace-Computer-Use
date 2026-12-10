"""Shared native-chooser lane receipts and artifact publication.

One adapter for the two surfaces that drive the opt-in private GNOME cell:
the ``compositor-capture``/``compositor-session`` CLI commands and the
opt-in MCP compositor tool group. Both publish the same capture artifacts
and speak the same receipt vocabulary, so a refusal on one surface means
exactly what it means on the other.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any

from ...platform.contracts import CaptureUnavailableError, PlatformError


def write_compositor_capture(
    png: bytes, receipt: dict, output_root: str, selection: dict | None = None,
) -> dict:
    """Persist one exact capture (PNG, raw receipt, optional selection)."""
    root = Path(output_root)
    root.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix="capture-", dir=root))
    screenshot = output / "screenshot.png"
    screenshot.write_bytes(png)
    result = {
        "status": "ok", "capture": receipt, "screenshot": str(screenshot),
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
    }
    if selection is not None:
        result["selection"] = selection
    (output / "receipt.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def compositor_error_receipt(exc: Exception, *, mutation: bool) -> dict[str, Any]:
    """Normalize one chooser-lane failure into the shared receipt vocabulary.

    ``outcome`` carries the certainty contract: ``not_applied`` means the
    failure happened before any dispatch, so the desktop is untouched and a
    corrected retry (with fresh authority for clicks) is allowed. Anything
    a mutating call cannot prove pre-dispatch fails closed to ``unknown``,
    which every surface treats as terminal. Read-only calls have no input
    to lose, so only the platform's own verdict can make them unknown.
    """
    if isinstance(exc, PlatformError):
        outcome = exc.outcome
        code = getattr(exc, "code", None) or "native_operation_failed"
    else:
        # Artifact I/O and programming errors are not platform verdicts.
        # A mutating caller may not assume an unfamiliar exception proves
        # no dispatch; a read has no input to lose.
        outcome = "unknown" if mutation else "not_applied"
        code = type(exc).__name__
    receipt: dict[str, Any] = {
        "status": "refused" if outcome == "not_applied" else "error",
        "code": code,
        "message": str(exc),
        "outcome": outcome,
        # The dispatch fact comes from the raiser (VisualSelectionError
        # carries it as it carries authority/route); only exceptions that
        # state nothing fall back to the certainty contract, which never
        # falsifies a known dispatch into NO.
        "dispatched": getattr(exc, "dispatched", False if outcome == "not_applied" else None),
    }
    if isinstance(exc, CaptureUnavailableError):
        receipt["capture_refusal"] = {
            "code": exc.code, "message": str(exc), "route": exc.route,
        }
    authority = getattr(exc, "authority", None)
    if isinstance(authority, dict):
        receipt["authority"] = dict(authority)
    route = getattr(exc, "route", None)
    if isinstance(route, str) and route and "capture_refusal" not in receipt:
        receipt["route"] = route
    receipt["postcondition"] = {
        "verified": False,
        "terminal": outcome == "unknown",
        "retry_allowed": outcome != "unknown",
        "mutation_outcome": outcome,
    }
    return receipt
