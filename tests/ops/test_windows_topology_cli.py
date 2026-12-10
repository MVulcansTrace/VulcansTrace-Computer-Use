"""CLI contracts for native Windows topology snapshots."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.cli import main
from src.platform import windows_topology_snapshot
from src.platform.windows_display_provider import SNAPSHOT_SCHEMA


def test_windows_topology_command_writes_and_reports_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "snapshot.json"
    expected = {
        "passed": True,
        "schema": SNAPSHOT_SCHEMA,
        "errors": [],
        "receipt": str(output),
        "sha256": "a" * 64,
        "snapshot": {
            "outputs": [{"provider_id": "win32:abc"}],
            "topology_fingerprint": "b" * 64,
        },
    }
    monkeypatch.setattr(
        windows_topology_snapshot,
        "write_windows_topology_snapshot",
        lambda path: expected if Path(path) == output else pytest.fail("wrong output"),
    )

    rc = main(["windows-topology", "--output", str(output), "--json"])

    assert rc == 0
    assert json.loads(capsys.readouterr().out) == expected


def test_windows_topology_default_output_is_not_the_callers_directory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bare invocation must write into the evidence tree, not the cwd.

    The receipt used to default to the relative filename
    `windows-topology-snapshot.json`, so running the command from a checkout
    left an untracked receipt in the repository root.
    """
    seen: list[Path] = []

    def _record(path: Path | str) -> dict[str, object]:
        seen.append(Path(path))
        return {
            "passed": True,
            "schema": SNAPSHOT_SCHEMA,
            "errors": [],
            "receipt": str(path),
            "sha256": "a" * 64,
            "snapshot": {"outputs": [], "topology_fingerprint": "b" * 64},
        }

    monkeypatch.setattr(
        windows_topology_snapshot, "write_windows_topology_snapshot", _record
    )

    assert main(["windows-topology"]) == 0

    destination = seen[0]
    assert destination.parent != Path(".")
    assert destination.parts[0] == "state"


def test_windows_topology_command_returns_nonzero_when_unresolved(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "snapshot.json"
    monkeypatch.setattr(
        windows_topology_snapshot,
        "write_windows_topology_snapshot",
        lambda _path: {
            "passed": False,
            "schema": SNAPSHOT_SCHEMA,
            "errors": ["native topology unavailable"],
            "receipt": str(output),
            "snapshot": {},
        },
    )

    rc = main(["windows-topology", "--output", str(output)])

    assert rc == 1
    assert "UNRESOLVED" in capsys.readouterr().err
