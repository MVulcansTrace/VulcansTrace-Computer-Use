"""A round lane starts its session under the operator's risk policy file."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from ops.fresh_pair_round import (
    build_admission,
    build_budget_config,
    main,
    risk_policy_fault,
)

_POLICY = {"schema": "vtcu.risk_policy/1", "hold": [{"label": "Fix it", "role": "button"}]}
_CAPTURE_READY = {"missing": [], "unreachable": None}


def _write(tmp_path: Path, body) -> Path:
    path = tmp_path / "lane.risk-policy.json"
    path.write_text(body if isinstance(body, str) else json.dumps(body))
    return path


def _server_command(tmp_path: Path, **extra) -> list[str]:
    """The command the recorder starts for a lane: the installed MCP server."""
    config = build_budget_config(
        tmp_path, lane="a", environment={}, mcp_python=Path(sys.executable),
        windows_python=None, windows_repo=None, max_calls=5,
        deadline_monotonic=10.0, started_monotonic=0.0, **extra)
    args = config["mcpServers"]["vtcu"]["args"]
    return json.loads(args[args.index("--underlying-command-json") + 1])


def _fault(interpreter: Path, policy: Path) -> dict[str, str]:
    fault = risk_policy_fault(interpreter, policy)
    assert fault is not None, "the interpreter took a file it should refuse"
    return fault


def test_the_lanes_server_starts_under_the_operators_file(tmp_path: Path) -> None:
    path = _write(tmp_path, _POLICY)

    command = _server_command(tmp_path, risk_policy=path)
    assert command[command.index("--risk-policy") + 1] == str(path)

    assert "--risk-policy" not in _server_command(tmp_path)


def test_the_lanes_interpreter_is_asked_whether_it_takes_the_file(tmp_path: Path) -> None:
    interpreter = Path(sys.executable)
    assert risk_policy_fault(interpreter, _write(tmp_path, _POLICY)) is None

    wrong_schema = _fault(
        interpreter, _write(tmp_path, {"schema": "vtcu.risk_policy/2", "hold": []}))
    assert wrong_schema["reason"] == "risk_policy_invalid"
    assert "schema" in wrong_schema["detail"]

    absent = _fault(interpreter, tmp_path / "no-such.risk-policy.json")
    assert absent["reason"] == "risk_policy_invalid"
    assert "cannot be read" in absent["detail"]

    # A wheel from before the option has nothing that reads the file.
    bare = tmp_path / "bare"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(bare)], check=True,
                   capture_output=True)
    older = _fault(bare / "bin" / "python", _write(tmp_path, _POLICY))
    assert older["reason"] == "risk_policy_unsupported"

    unaskable = _fault(tmp_path / "no-such-python", _write(tmp_path, _POLICY))
    assert unaskable["reason"] == "risk_policy_unchecked"


def test_a_file_the_server_would_refuse_stops_the_lane_before_it_is_staged(
        tmp_path: Path, capsys) -> None:
    path = _write(tmp_path, {"schema": "vtcu.risk_policy/1", "holds": []})

    code = main(["--output", str(tmp_path / "round"), "--lane", "a",
                 "--task", "kcalc-multiply", "--model", "scripted/deterministic",
                 "--mcp-python", sys.executable, "--allow-dirty-desktop",
                 "--risk-policy", str(path)])

    refusal = json.loads(capsys.readouterr().out)
    assert code == 2
    assert refusal["status"] == "refused"
    assert refusal["reason"] == "risk_policy_invalid"
    assert "holds" in refusal["detail"]
    assert refusal["risk_policy"] == str(path)
    assert list((tmp_path / "round" / "a").iterdir()) == []


def test_admission_names_the_file_and_its_digest(tmp_path: Path, monkeypatch) -> None:
    path = _write(tmp_path, _POLICY)
    monkeypatch.chdir(tmp_path)
    arguments = argparse.Namespace(
        lane="a", model="scripted/deterministic", max_calls=45, deadline=900,
        mcp_python="/somewhere/bin/python", wheel=None, companion=None,
        windows_python=None, windows_repo=None, risk_policy=path.name)
    task_definition = SimpleNamespace(name="kcalc-multiply")

    admitted = build_admission(arguments, task_definition, True, _CAPTURE_READY, True)
    # The server starts in another directory: a relative path is made absolute.
    assert admitted["risk_policy"] == str(path.resolve())
    assert admitted["risk_policy_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()

    arguments.risk_policy = None
    without = build_admission(arguments, task_definition, True, _CAPTURE_READY, True)
    assert without["risk_policy"] is None
    assert without["risk_policy_sha256"] is None
