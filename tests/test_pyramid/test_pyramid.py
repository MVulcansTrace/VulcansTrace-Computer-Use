"""Behavior contracts for isolation tiers and the complete-run accounting report."""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from typing import Any

import pytest

from conftest import _classify

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNNER = REPO_ROOT / "scripts/run_test_pyramid.sh"


class TestPyramidShape:
    def test_unmatched_contract_is_unit(self):
        assert _classify("tests/test_new_contract.py") == "tier_unit"

    def test_scenario_tier(self):
        assert _classify("tests/test_a11y_worker.py") == "tier_scenario"

    def test_host_boundaries_override_directory_defaults(self):
        assert _classify("tests/ops/test_pinned_baseline.py") == "tier_host_truthfulness"
        assert _classify("tests/capabilities/test_matrix.py") == "tier_unit"
        assert _classify("tests/benchmarks/test_capture_perf.py") == "tier_host_truthfulness"

    def test_no_test_requires_a_mnt_c_evidence_root(self):
        """A test may read a /mnt/c/ evidence root only behind a skip guard."""
        violations = []
        for path in sorted((REPO_ROOT / "tests").rglob("test_*.py")):
            rel = str(path.relative_to(REPO_ROOT))
            text = path.read_text(encoding="utf-8")
            if "/mnt/c/VTCU" not in text:
                continue
            has_skip = "pytest.skip" in text or "skipif" in text
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = ""
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        func_name = node.func.attr
                    if func_name in ("open", "read_text", "read_bytes", "iterdir", "glob", "rglob"):
                        if not has_skip:
                            violations.append(f"{rel}:{node.lineno} accesses filesystem without skip guard")
        assert not violations, f"tests require a /mnt/c/ evidence root: {violations}"


@pytest.mark.skipif(os.name == "nt", reason="The shell runner is a POSIX entry point")
class TestPyramidRunner:
    def test_help_lists_available_modes(self):
        result = subprocess.run([str(RUNNER), "--help"], capture_output=True, text=True, timeout=10)
        assert result.returncode == 0, result.stderr
        assert all(mode in result.stdout for mode in ("fast", "full"))

    def test_unknown_mode_refuses(self):
        result = subprocess.run([str(RUNNER), "unknown-mode"], capture_output=True, text=True, timeout=10)
        assert result.returncode == 2

    @pytest.mark.parametrize("display", [None, ":77"])
    def test_a_run_without_a_display_gets_a_runtime_directory_of_its_own(
            self, tmp_path: Path, display: str | None):
        """The accessibility bus a session starts is named after DISPLAY; with
        none it takes the path of the login's own in the runtime directory and
        removes that socket on the way out."""
        (tmp_path / "mini").mkdir()
        root = _mini(tmp_path / "mini")
        login = tmp_path / "login-runtime"
        login.mkdir(mode=0o700)
        (root / "tests/test_first.py").write_text(
            "import json, os\nfrom pathlib import Path\n\n"
            "def test_contract():\n"
            "    Path('seen.json').write_text(json.dumps({key: os.environ.get(key)\n"
            "        for key in ('XDG_RUNTIME_DIR', 'WAYLAND_DISPLAY')}))\n"
        )
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("PYTEST_") and key != "DISPLAY"}
        env.update({"XDG_RUNTIME_DIR": str(login), "WAYLAND_DISPLAY": "wayland-0"})
        if display:
            env["DISPLAY"] = display

        result = subprocess.run([str(root / "scripts/run_test_pyramid.sh"), "full"],
                                env=env, capture_output=True, text=True, timeout=60)

        assert result.returncode == 0, result.stdout + result.stderr
        seen = json.loads((root / "seen.json").read_text())
        if display:
            assert seen == {"XDG_RUNTIME_DIR": str(login), "WAYLAND_DISPLAY": "wayland-0"}
        else:
            assert seen["XDG_RUNTIME_DIR"] != str(login)
            assert not Path(seen["XDG_RUNTIME_DIR"]).exists(), "removed when the run ends"
            assert seen["WAYLAND_DISPLAY"] == str(login / "wayland-0")


def _mini(root: Path) -> Path:
    """Exercise the real hooks/runner against independent, observable test bodies."""
    shutil.copyfile(REPO_ROOT / "conftest.py", root / "conftest.py")
    (root / "scripts").mkdir()
    shutil.copy2(RUNNER, root / "scripts/run_test_pyramid.sh")
    (root / ".venv/bin").mkdir(parents=True)
    shim = root / ".venv/bin/python"
    shim.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} \"$@\"\n")
    shim.chmod(0o755)
    (root / "pytest.ini").write_text(
        "[pytest]\nmarkers =\n"
        "    tier_unit: unit\n    tier_scenario: scenario\n    tier_host_truthfulness: host\n"
    )
    (root / "tests").mkdir()
    _contract(root, "first", "assert True")
    return root


def _contract(root: Path, module: str, body: str) -> None:
    (root / f"tests/test_{module}.py").write_text(
        "import json, os\nfrom pathlib import Path\nimport pytest\n\n"
        "def test_contract():\n"
        "    with Path('executed.jsonl').open('a') as stream:\n"
        f"        stream.write(json.dumps([{module!r}, os.getpid()]) + '\\n')\n"
        f"    {body}\n"
    )


def _run(root: Path, *options: str, target: str = "tests") -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    return subprocess.run(
        [sys.executable, "-B", "-m", "pytest", target, "-n", "0", "-q",
         "--verification-report=report.json", *options],
        cwd=root, env=env, capture_output=True, text=True, timeout=30,
    )


def _report(root: Path) -> dict[str, Any]:
    return json.loads((root / "report.json").read_text())


def _executed(root: Path) -> list[list[str | int]]:
    path = root / "executed.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


class TestVerificationReport:
    def test_report_accounts_for_every_test(self, tmp_path: Path):
        root = _mini(tmp_path)
        _contract(root, "second", "assert True")
        result = _run(root)
        assert result.returncode == 0, result.stdout + result.stderr
        assert {row[0] for row in _executed(root)} == {"first", "second"}
        report = _report(root)
        assert report["passed"] and report["collection_complete"] and report["execution_complete"]
        assert report["counts"] == {"collected": 2}
        rows = {row["nodeid"]: row for row in report["tests"]}
        assert len(report["tests"]) == len(rows) == 2
        assert all(row["phases"]["call"]["outcome"] == "passed" for row in rows.values())

    def test_a_failure_is_reported_with_its_message(self, tmp_path: Path):
        root = _mini(tmp_path)
        _contract(root, "broken", "assert False, 'new regression'")
        result = _run(root)
        assert result.returncode == 1, result.stdout + result.stderr
        report = _report(root)
        assert report["passed"] is False and report["execution_complete"] is True
        call = {row["nodeid"]: row for row in report["tests"]}["tests/test_broken.py::test_contract"]["phases"]["call"]
        assert call["outcome"] == "failed"
        assert "new regression" in call["longrepr"]

    @pytest.mark.skipif(os.name == "nt", reason="The shell runner is a POSIX entry point")
    def test_full_mode_runs_everything_serially_and_writes_one_report(self, tmp_path: Path):
        root = _mini(tmp_path)
        _contract(root, "second", "assert True")
        result = subprocess.run(
            [str(root / "scripts/run_test_pyramid.sh"), "full"], cwd=root,
            env={key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")},
            capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        events = _executed(root)
        assert {row[0] for row in events} == {"first", "second"}
        assert len({row[1] for row in events}) == 1
        reports = list((root / "state/test-pyramid").glob("*.json"))
        assert len(reports) == 1
        assert json.loads(reports[0].read_text())["passed"] is True

    @pytest.mark.skipif(os.name == "nt", reason="The shell runner is a POSIX entry point")
    def test_full_mode_gives_the_tests_a_session_bus_of_their_own(self, tmp_path: Path):
        """A lane started from a desktop login must not read that desktop:
        its tests get a session bus that is not the caller's."""
        root = _mini(tmp_path)
        _contract(root, "bus", "Path('bus.txt').write_text(os.environ['DBUS_SESSION_BUS_ADDRESS'])")
        env = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
        env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/nonexistent/the-callers-bus"
        result = subprocess.run(
            [str(root / "scripts/run_test_pyramid.sh"), "full"], cwd=root, env=env,
            capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        seen = (root / "bus.txt").read_text()
        assert seen.startswith("unix:") and seen != env["DBUS_SESSION_BUS_ADDRESS"]

    def test_skipped_test_is_not_reported_as_passed(self, tmp_path: Path):
        root = _mini(tmp_path)
        (root / "tests/test_skip.py").write_text(
            "import pytest\n@pytest.mark.skip(reason='host prerequisite absent')\n"
            "def test_skip():\n    raise AssertionError('must not run')\n"
        )
        result = _run(root)
        assert result.returncode == 0, result.stdout + result.stderr
        row = next(row for row in _report(root)["tests"] if "test_skip.py" in row["nodeid"])
        assert row["phases"]["setup"]["outcome"] == "skipped"
        assert "call" not in row["phases"]
        assert "host prerequisite absent" in row["phases"]["setup"]["longrepr"]

    @pytest.mark.parametrize("target,options", [
        ("tests/test_first.py", []),
        ("tests", ["-k", "first"]),
        ("tests", ["-m", "tier_unit"]),
        ("tests", ["--ignore=tests/test_first.py"]),
        ("tests", ["-n", "2"]),
    ], ids=["file", "keyword", "marker", "ignore", "parallel"])
    def test_narrowed_or_parallel_run_refuses_before_execution(self, tmp_path: Path, target, options):
        root = _mini(tmp_path)
        result = _run(root, *options, target=target)
        assert result.returncode == 4, result.stdout + result.stderr
        assert _executed(root) == []

    def test_late_plugin_cannot_silently_drop_a_test(self, tmp_path: Path):
        root = _mini(tmp_path)
        (root / "narrow_plugin.py").write_text(
            "import pytest\n@pytest.hookimpl(trylast=True)\n"
            "def pytest_collection_modifyitems(items):\n    items.clear()\n"
        )
        with (root / "conftest.py").open("a") as stream:
            stream.write("\npytest_plugins = ['narrow_plugin']\n")
        result = _run(root)
        assert result.returncode == 4, result.stdout + result.stderr
        assert _executed(root) == []
        assert _report(root)["collection_complete"] is False

    def test_existing_report_cannot_be_overwritten(self, tmp_path: Path):
        root = _mini(tmp_path)
        path = root / "report.json"
        path.write_text("retained evidence\n")
        result = _run(root)
        assert result.returncode == 4, result.stdout + result.stderr
        assert path.read_text() == "retained evidence\n"
        assert _executed(root) == []
