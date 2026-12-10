#!/usr/bin/env python3
"""Check that STATUS.md names things that exist.

STATUS.md says what works and names the test that proves each row. This
script fails when the page has gone stale:

* a repository path it names does not exist;
* a test it names as ``path::name`` is not defined in that file;
* a row of the "Works" table names no test.

It reads files and runs nothing.

    python scripts/check_status.py [--root DIR]

Exit 0 when the page holds, 1 with one line per problem otherwise.
"""
from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

#: Top-level folders whose paths the page may name.
ROOTS = ("tests", "scripts", "ops", "src", "docs", "examples", "packaging", "probes", "demos")
REFERENCE = re.compile(r"`((?:%s)/[\w./-]+)((?:::[\w\[\]., =-]+)*)`" % "|".join(ROOTS))
WORKS_HEADING = "## Works"


def _defined(path: Path, names: list[str]) -> bool:
    """Whether ``Class::test`` or ``test`` is defined in ``path``."""
    body = ast.parse(path.read_text(encoding="utf-8")).body
    for name in names:
        name = name.split("[", 1)[0]  # a parametrized id names its function
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
                body = getattr(node, "body", [])
                break
        else:
            return False
    return True


def check(root: Path) -> tuple[list[str], int]:
    """Problems found in ``root/STATUS.md``, and how many references were read."""
    page = root / "STATUS.md"
    if not page.is_file():
        return [f"{page} does not exist"], 0
    problems: list[str] = []
    checked = 0
    section = ""
    for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
        if line.startswith("## "):
            section = line.strip()
        references = REFERENCE.findall(line)
        for relative, selector in references:
            checked += 1
            path = root / relative
            if not path.exists():
                problems.append(f"STATUS.md:{number}: {relative} does not exist")
            elif selector:
                names = [part for part in selector.split("::") if part]
                if not _defined(path, names):
                    problems.append(f"STATUS.md:{number}: {relative}{selector} is not defined")
        is_row = line.startswith("|") and not set(line) <= set("|-: ")
        if section == WORKS_HEADING and is_row and not line.startswith("| Capability"):
            if not any(relative.startswith("tests/") for relative, _ in references):
                problems.append(f"STATUS.md:{number}: a row under '{WORKS_HEADING}' names no test")
    return problems, checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check that STATUS.md names things that exist.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="Repository root (default: this checkout)")
    args = parser.parse_args(argv)
    problems, checked = check(args.root)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print(f"STATUS.md: {len(problems)} problem(s) in {checked} references", file=sys.stderr)
        return 1
    print(f"STATUS.md: {checked} references checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
