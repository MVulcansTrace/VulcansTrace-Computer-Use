"""STATUS.md must not name a test, script or file that is not there."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CHECK = REPO_ROOT / "scripts" / "check_status.py"

_TEST_FILE = "class TestThing:\n    def test_inside(self):\n        pass\n\n\ndef test_plain():\n    pass\n"


def _run(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(CHECK), "--root", str(root)],
                          capture_output=True, text=True, timeout=30)


def _repo(tmp_path: Path, page: str) -> Path:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_thing.py").write_text(_TEST_FILE, encoding="utf-8")
    (tmp_path / "STATUS.md").write_text(page, encoding="utf-8")
    return tmp_path


def _works(*rows: str) -> str:
    return "\n".join(["# Status", "", "## Works", "", "| Capability | Proof |", "|---|---|", *rows, ""])


def test_the_repository_page_holds():
    result = _run(REPO_ROOT)
    assert result.returncode == 0, result.stderr


def test_named_tests_and_files_that_exist_pass(tmp_path):
    page = _works(
        "| One | `tests/test_thing.py::test_plain` |",
        "| Two | `tests/test_thing.py::TestThing::test_inside` |",
        "| Three | `tests/test_thing.py::test_plain[case-1]` and `tests/test_thing.py` |",
    )
    result = _run(_repo(tmp_path, page))
    assert result.returncode == 0, result.stderr
    assert "4 references checked" in result.stdout


def test_a_missing_file_fails(tmp_path):
    result = _run(_repo(tmp_path, _works("| One | `tests/test_gone.py::test_plain` |")))
    assert result.returncode == 1
    assert "STATUS.md:7: tests/test_gone.py does not exist" in result.stderr


def test_a_test_that_is_not_defined_fails(tmp_path):
    page = _works(
        "| One | `tests/test_thing.py::test_renamed` |",
        "| Two | `tests/test_thing.py::TestThing::test_plain` |",
    )
    result = _run(_repo(tmp_path, page))
    assert result.returncode == 1
    assert "tests/test_thing.py::test_renamed is not defined" in result.stderr
    assert "tests/test_thing.py::TestThing::test_plain is not defined" in result.stderr


def test_a_works_row_without_a_test_fails_and_other_sections_need_none(tmp_path):
    page = _works("| One | measured by hand |") + "\n## Not proven\n\n| Capability | Why |\n|---|---|\n| Two | never run |\n"
    result = _run(_repo(tmp_path, page))
    assert result.returncode == 1
    assert result.stderr.count("names no test") == 1


def test_no_page_fails(tmp_path):
    result = _run(tmp_path)
    assert result.returncode == 1 and "does not exist" in result.stderr
