"""The surface catalog must answer honestly or not at all.

A discovery surface that overclaims is worse than none: it would send a
caller to a capability this host cannot run, which is the failure mode
the runtime report already refuses elsewhere.
"""
from __future__ import annotations

from typing import Any, Dict

from src.platform.surface_catalog import (
    SURFACES,
    Surface,
    build_surface_catalog,
)


def _entry(catalog: Dict[str, Any], surface_id: str) -> Dict[str, Any]:
    return next(item for item in catalog["surfaces"] if item["id"] == surface_id)


def test_every_catalogued_surface_names_a_real_way_to_reach_it() -> None:
    catalog = build_surface_catalog()

    assert len(catalog["surfaces"]) == len(SURFACES)
    for entry in catalog["surfaces"]:
        assert entry["reach"], f"{entry['id']} has no reach"
        assert entry["purpose"]
        assert entry["status"] in {"available", "unavailable_here", "absent"}
        # An unusable surface must say why; an available one must not
        # carry an excuse it does not have.
        if entry["status"] == "available":
            assert "reason" not in entry
        else:
            assert entry["reason"]


def test_available_lists_only_surfaces_this_host_can_run() -> None:
    catalog = build_surface_catalog()
    available = set(catalog["available"])

    assert available == {
        entry["id"]
        for entry in catalog["surfaces"]
        if entry["status"] == "available"
    }
    # These ship in the wheel and are importable wherever the tool runs.
    assert {"benchmark_corpus", "approval_tokens", "run_journal_redaction"} <= available


def test_a_host_blocked_surface_is_named_not_advertised() -> None:
    """Windows federation is real, and it is not reachable from Linux."""
    entry = _entry(build_surface_catalog(), "windows_federation")

    assert entry["status"] in {"available", "unavailable_here"}
    if entry["status"] == "unavailable_here":
        assert "not Windows" in entry["reason"]
        assert "--federate-windows" in entry["reason"]


def test_an_uninstalled_module_reads_as_absent_never_available(
    monkeypatch,
) -> None:
    """Import resolution decides availability; the catalog never assumes."""
    ghost = Surface(
        id="ghost",
        purpose="a surface that is not installed",
        reach="nowhere",
        module="src.this_module_does_not_exist",
    )
    monkeypatch.setattr("src.platform.surface_catalog.SURFACES", (ghost,))

    catalog = build_surface_catalog()

    assert catalog["available"] == []
    assert _entry(catalog, "ghost")["status"] == "absent"
    assert "not importable" in _entry(catalog, "ghost")["reason"]
