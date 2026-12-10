"""What an operator says about one application's controls before a session
starts: which to hold though no word marks them, and which to let through
though a word does.

The file is read once, where the session is started. No request can name it,
and a request that carries its path or its name is refused.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Tuple

SCHEMA = "vtcu.risk_policy/1"
#: A request that carries the file's name is refused, so the name has to be
#: one that ordinary text does not contain.
_SHORTEST_FILE_NAME = 8


class OperatorPolicyError(ValueError):
    """The policy file cannot be read as the operator wrote it."""


def _folded(text: Any) -> str:
    return " ".join(str(text).split()).casefold()


def _label_matches(parts: Tuple[str, ...], label: str) -> bool:
    """Whether ``label`` is the entry's label, whose ``*`` stand for any text."""
    if len(parts) == 1:
        return label == parts[0]
    first, last = parts[0], parts[-1]
    if (
        len(label) < len(first) + len(last)
        or not label.startswith(first)
        or not label.endswith(last)
    ):
        return False
    at, end = len(first), len(label) - len(last)
    for part in parts[1:-1]:
        found = label.find(part, at, end)
        if found < 0:
            return False
        at = found + len(part)
    return True


@dataclass(frozen=True)
class _Entry:
    parts: Tuple[str, ...]
    role: Optional[str]


@dataclass(frozen=True)
class OperatorPolicy:
    """One file's entries, and the spellings of the file a request may not carry."""

    hold: Tuple[_Entry, ...]
    allow: Tuple[_Entry, ...]
    protected: Tuple[str, ...]

    def holds(self, label: str, role: Optional[str] = None, *, data: bool = False) -> bool:
        """Whether the file holds a control. An entry that names a role
        holds that role, and a control whose role is not known; an entry
        that names none holds commands."""
        label, role = _folded(label), _folded(role or "") or None
        for entry in self.hold:
            if entry.role is None:
                if data:
                    continue
            elif role is not None and role != entry.role:
                continue
            if _label_matches(entry.parts, label):
                return True
        return False

    def allows(self, label: str, role: Optional[str]) -> bool:
        """Whether the file allows exactly this role and label."""
        label, role = _folded(label), _folded(role or "")
        return bool(role) and any(
            entry.role == role and entry.parts == (label,) for entry in self.allow
        )

    def names_the_file(self, text: str) -> bool:
        folded = text.casefold()
        return any(spelling in folded for spelling in self.protected)


def _entries(document: dict, key: str, *, exact: bool) -> Tuple[_Entry, ...]:
    rows = document.get(key, [])
    if not isinstance(rows, list):
        raise OperatorPolicyError(f"`{key}` must be a list of entries")
    entries = []
    for number, row in enumerate(rows, start=1):
        where = f"`{key}` entry {number}"
        if not isinstance(row, dict):
            raise OperatorPolicyError(f"{where} must be an object with `label` and `role`")
        unknown = sorted(set(row) - {"label", "role"})
        if unknown:
            raise OperatorPolicyError(f"{where} has an unknown key: {unknown[0]}")
        label, role = row.get("label"), row.get("role")
        if not isinstance(label, str) or not _folded(label).replace("*", "").strip():
            raise OperatorPolicyError(f"{where} needs a `label` with text in it")
        if role is not None and (not isinstance(role, str) or not _folded(role)):
            raise OperatorPolicyError(f"{where} has a `role` that is not text")
        if exact and role is None:
            raise OperatorPolicyError(f"{where} needs a `role`: an allowed control is named exactly")
        if exact and "*" in label:
            raise OperatorPolicyError(f"{where} may not use `*`: an allowed control is named exactly")
        entries.append(_Entry(
            parts=tuple(_folded(label).split("*")),
            role=_folded(role) if role is not None else None,
        ))
    return tuple(entries)


def load_operator_policy(path: str | Path) -> OperatorPolicy:
    """Read the operator's file. Anything in it that is not understood
    refuses the whole file: a session never runs on half a policy."""
    given = Path(path).expanduser()
    try:
        document = json.loads(given.read_text(encoding="utf-8"))
    except OSError as exc:
        raise OperatorPolicyError(f"the risk policy file cannot be read: {exc}") from exc
    except ValueError as exc:
        raise OperatorPolicyError(f"the risk policy file is not valid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise OperatorPolicyError(f'the risk policy file needs "schema": "{SCHEMA}"')
    unknown = sorted(set(document) - {"schema", "hold", "allow"})
    if unknown:
        raise OperatorPolicyError(f"the risk policy file has an unknown key: {unknown[0]}")
    resolved = given.resolve()
    if len(resolved.name) < _SHORTEST_FILE_NAME:
        raise OperatorPolicyError(
            f"the risk policy file's name needs {_SHORTEST_FILE_NAME} characters or more: "
            "a request that carries the name is refused"
        )
    spellings = {str(resolved), str(given.absolute()), resolved.name, given.name}
    return OperatorPolicy(
        hold=_entries(document, "hold", exact=False),
        allow=_entries(document, "allow", exact=True),
        protected=tuple(sorted(spelling.casefold() for spelling in spellings)),
    )
