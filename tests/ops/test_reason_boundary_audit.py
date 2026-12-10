"""The boundary half of the reason-provenance audit.

`tests/test_reason_provenance.py` guards the *payload*; it reports clean on
row 26's real evidence because the typed reason was destroyed before publish.
This file guards the *boundary*, which is where that destruction happened:
code that holds a typed reason and reports a generic one.

Both shapes here are at zero today, each closed by a named fix. A regression
prints the offending sites rather than a bare count, because the value of
this audit is the address, not the number.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"


@pytest.fixture(scope="module")
def trees() -> dict[Path, ast.Module]:
    parsed: dict[Path, ast.Module] = {}
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        parsed[path] = ast.parse(path.read_text())
    assert len(parsed) > 100, "expected the whole source tree"
    return parsed


def _rel(path: Path) -> str:
    return str(path.relative_to(SOURCE_ROOT.parent))


def test_no_handler_discards_the_exception_it_reports_on(trees: dict[Path, ast.Module]):
    """`except T as exc:` that reports without ever reading `exc`.

    This is how a typed cause becomes an invented one: the handler knows
    what happened and describes something else. Closed by the Wayland route
    work, which stopped `InputRouter` re-raising typed route errors as a
    bare, retryable `InputError`.
    """
    offenders: list[str] = []
    for path, tree in trees.items():
        for node in ast.walk(tree):
            if not isinstance(node, ast.ExceptHandler) or not node.name:
                continue
            names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
            if node.name in names:
                continue
            reports = any(
                isinstance(inner, (ast.Return, ast.Raise)) for inner in ast.walk(node)
            )
            if reports:
                offenders.append(f"{_rel(path)}:{node.lineno} (as {node.name})")
    assert offenders == [], "handlers reporting without reading their exception:\n" + "\n".join(
        offenders
    )


def test_no_typed_exception_is_re_raised_as_its_own_ancestor(trees: dict[Path, ast.Module]):
    """Widening a caught error to its base class discards the distinction.

    A caller that could have branched on "this can never work here" instead
    sees the generic parent and retries. Decided against the project's real
    class hierarchy, not a name heuristic.
    """
    bases: dict[str, list[str]] = {}
    for tree in trees.values():
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                bases[node.name] = [b.id for b in node.bases if isinstance(b, ast.Name)]

    def ancestors(name: str, seen: tuple[str, ...] = ()) -> list[str]:
        found: list[str] = []
        for base in bases.get(name, []):
            if base in seen:
                continue
            found.append(base)
            found += ancestors(base, seen + (base,))
        return found

    offenders: list[str] = []
    for path, tree in trees.items():
        for handler in ast.walk(tree):
            if not isinstance(handler, ast.ExceptHandler) or handler.type is None:
                continue
            caught = [n.id for n in ast.walk(handler.type) if isinstance(n, ast.Name)]
            for node in ast.walk(handler):
                if not (isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call)):
                    continue
                raised = getattr(node.exc.func, "id", None)
                if raised is None or raised not in bases:
                    continue
                for caught_name in caught:
                    if caught_name in bases and raised in ancestors(caught_name):
                        offenders.append(
                            f"{_rel(path)}:{node.lineno} {caught_name} -> {raised}"
                        )
    assert offenders == [], "typed errors widened to an ancestor:\n" + "\n".join(offenders)
