"""Persistence boundary for one native Windows topology snapshot."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .display_providers import probe_display_model
from .windows_display_provider import (
    ensure_windows_dpi_awareness,
    get_last_windows_topology_snapshot,
    validate_windows_topology_snapshot,
)


def write_windows_topology_snapshot(path: str | Path) -> dict[str, Any]:
    """Probe through the production dispatcher and persist one JSON receipt."""

    _ = probe_display_model()
    receipt = get_last_windows_topology_snapshot()
    if receipt is None:
        dpi = ensure_windows_dpi_awareness()
        receipt = {
            "schema": "vtcu.windows_topology_snapshot/1",
            "schema_version": 1,
            "status": "unavailable",
            "passed": False,
            "provider": "win32_displayconfig",
            "topology_fingerprint": "",
            "topology_generation": 0,
            "layout": "unresolved",
            "dpi_awareness": dpi.to_dict(),
            "outputs": [],
            "global_bounds": {"left": 0, "top": 0, "width": 0, "height": 0},
            "mss": {
                "available": False,
                "parity": False,
                "virtual_bounds": None,
                "outputs": [],
                "errors": [],
            },
            "host": {},
            "companion": None,
            "errors": ["native Windows topology dispatcher produced no receipt"],
        }
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    result = validate_windows_topology_snapshot(receipt)
    return {
        **result,
        "receipt": str(output),
        "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "snapshot": receipt,
    }


__all__ = ["write_windows_topology_snapshot"]
