"""
Pytest config: makes src/ importable from tests/ without sys.path hacks,
classifies every test into an isolation tier based on its path, and can write
an accounting report for a complete serial run.

An explicit ``@pytest.mark.tier_*`` marker takes precedence over the path
rules below.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

# Project root is the directory holding this file.
_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(_ROOT))


# ---------------------------------------------------------------------------
# Tier classification rules
# ---------------------------------------------------------------------------

# Each entry is (path_substring, tier_name). The first match wins.
# Order matters: more specific patterns must come first.
TIER_RULES: list[tuple[str, str]] = [
    # Tier 3: depends on the actual host.
    ("tests/benchmarks/", "tier_host_truthfulness"),
    ("tests/ops/test_pinned_baseline.py", "tier_host_truthfulness"),
    # Tier 2: end-to-end flow against a mocked driver.
    ("tests/test_a11y_worker.py", "tier_scenario"),
    # Tier 1: unit (everything else).
]


def _classify(path: str) -> str:
    for substring, tier in TIER_RULES:
        if substring in path:
            return tier
    return "tier_unit"


# ---------------------------------------------------------------------------
# Accounting report for a complete run
# ---------------------------------------------------------------------------

_VERIFICATION = pytest.StashKey[dict[str, Any]]()


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.getgroup("verification").addoption(
        "--verification-report", metavar="PATH",
        help="Write a machine-readable report of a complete serial run of tests/; "
             "refuses a narrowed or parallel run and never overwrites a report.",
    )


def pytest_configure(config: pytest.Config) -> None:
    destination = config.getoption("verification_report")
    if destination is None:
        return
    root = config.rootpath
    if (
        len(config.args) != 1
        or "::" in str(config.args[0])
        or Path(config.invocation_params.dir, config.args[0]).resolve() != root / "tests"
    ):
        raise pytest.UsageError("a verification report requires the complete tests/ directory")
    for option in ("keyword", "markexpr", "lf", "stepwise", "ignore", "ignore_glob", "deselect"):
        if config.getoption(option, default=None):
            raise pytest.UsageError(f"a verification report cannot narrow collection with {option}")
    if config.getoption("numprocesses", default=0) not in (None, 0):
        raise pytest.UsageError("a verification report requires a serial run (-n 0)")
    path = Path(destination)
    if not path.is_absolute():
        path = root / path
    if path.exists() or path.is_symlink():
        raise pytest.UsageError(f"verification report already exists: {path}")
    config.stash[_VERIFICATION] = {
        "schema": "vtcu.test_verification/2",
        "collection_complete": False,
        "counts": {"collected": 0},
        "tests": [],
        "_path": path,
        "_rows": {},
        "_collected": None,
    }


def _account_for_collection(config: pytest.Config, items: list[pytest.Item]) -> None:
    state = config.stash.get(_VERIFICATION, None)
    if state is None:
        return
    rows = state["_rows"]
    for item in items:
        if item.nodeid in rows:
            raise pytest.UsageError(f"duplicate collected test identity: {item.nodeid}")
        rows[item.nodeid] = {"nodeid": item.nodeid, "phases": {}}
    state["tests"] = [rows[nodeid] for nodeid in sorted(rows)]
    state["_collected"] = set(rows)
    state["counts"] = {"collected": len(rows)}


def pytest_collection_finish(session: pytest.Session) -> None:
    state = session.config.stash.get(_VERIFICATION, None)
    if state is None or state["_collected"] is None:
        return
    if {item.nodeid for item in session.items} != state["_collected"]:
        raise pytest.UsageError("another selector changed the complete run")
    state["collection_complete"] = session.testsfailed == 0


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item):
    report = yield
    state = item.config.stash.get(_VERIFICATION, None)
    if state is not None:
        phase = {"outcome": report.outcome, "duration": report.duration}
        if report.failed or report.skipped:
            phase["longrepr"] = report.longreprtext
            phase["sections"] = report.sections
        if hasattr(report, "wasxfail"):
            phase["wasxfail"] = report.wasxfail
        state["_rows"][item.nodeid]["phases"][report.when] = phase
    return report


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    state = session.config.stash.get(_VERIFICATION, None)
    if state is None:
        return
    state["exit_code"] = int(exitstatus)
    state["collect_only"] = bool(session.config.getoption("collectonly"))
    state["execution_complete"] = (
        state["collection_complete"] and not state["collect_only"]
        and all(
            "teardown" in row["phases"]
            and ("call" in row["phases"] or row["phases"].get("setup", {}).get("outcome") != "passed")
            for row in state["tests"]
        )
    )
    state["passed"] = (
        exitstatus == 0 and state["execution_complete"] and state["counts"]["collected"] > 0
    )
    path = state["_path"]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump({key: value for key, value in state.items() if not key.startswith("_")}, stream, indent=2)
        stream.write("\n")


def pytest_terminal_summary(terminalreporter) -> None:
    state = terminalreporter.config.stash.get(_VERIFICATION, None)
    if state is not None:
        terminalreporter.write_sep("-", f"verification: {state['counts']['collected']} collected")
        terminalreporter.write_line(f"Verification report: {state['_path']}")


# ---------------------------------------------------------------------------
# Hooks
# ---------------------------------------------------------------------------

@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Apply isolation tiers, then account for a requested complete run."""
    for item in items:
        existing = {mark.name for mark in item.iter_markers()}
        if any(m in existing for m in ("tier_unit", "tier_scenario", "tier_host_truthfulness")):
            continue
        item.add_marker(_classify(str(item.fspath)))
    _account_for_collection(config, items)
