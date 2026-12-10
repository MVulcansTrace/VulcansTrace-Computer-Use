"""The Windows tree must speak the documented cross-platform role vocabulary.

`src/discover/win.py` emitted
the raw UIA control-type name straight into `role`, so `find {"role": "edit"}`
answered `absent` with zero near_misses against a Notepad window holding 86
scene nodes, while `{"role": "DocumentControl"}` resolved. Every documented
example in `AGENTS.md` uses the semantic form, so an agent following the
documentation verbatim was told the control did not exist.

These tests pin the contract - an observable consumer query works - not the
mapping table, which `src/backends/roles.py` already owns.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.roles import NORMALIZED_ROLES, ATSPI_ROLE_MAP, WIN_NAME_MAP  # noqa: E402
import src.discover.win as discover_win  # noqa: E402


class _Ctrl:
    """The uiautomation control surface `_control_to_dict` actually reads."""

    def __init__(self, control_type: str, name: str = "", auto_id: str = "") -> None:
        self.ControlTypeName = control_type
        self.Name = name
        self.AutomationId = auto_id
        self.ClassName = ""
        self.IsEnabled = True
        self.IsOffscreen = False

    def GetSelectionItemPattern(self) -> Any:  # pragma: no cover - not exercised
        return None


def _dict_for(control_type: str, monkeypatch) -> dict:
    monkeypatch.setattr(discover_win, "_control_patterns", lambda ctrl: [], raising=False)
    monkeypatch.setattr(discover_win, "_control_bbox", lambda ctrl: None, raising=False)
    return discover_win._control_to_dict(_Ctrl(control_type, name="Save"), depth=0)


def test_the_roles_agents_are_documented_to_query_are_the_roles_emitted(monkeypatch):
    """`AGENTS.md` tells every agent to ask for role 'button' and 'edit'."""
    assert _dict_for("ButtonControl", monkeypatch)["role"] == "button"
    assert _dict_for("EditControl", monkeypatch)["role"] == "edit"
    assert _dict_for("DocumentControl", monkeypatch)["role"] == "document"
    assert _dict_for("MenuItemControl", monkeypatch)["role"] == "menu item"


def test_the_raw_uia_type_stays_addressable(monkeypatch):
    """Normalizing must not destroy information the selector cascade uses."""
    row = _dict_for("DocumentControl", monkeypatch)
    assert row["control_type"] == "DocumentControl"


def test_no_emitted_role_is_a_raw_uia_control_type_name(monkeypatch):
    for control_type in ("ButtonControl", "EditControl", "PaneControl",
                         "TabItemControl", "ProgressBarControl", "WindowControl"):
        role = _dict_for(control_type, monkeypatch)["role"]
        assert not role.endswith("Control"), f"{control_type} leaked its raw name as {role!r}"


def test_the_declared_vocabulary_contains_everything_the_maps_emit():
    """A role outside the set makes `normalize_role_name` re-map its own output."""
    emitted = set(WIN_NAME_MAP.values()) | set(ATSPI_ROLE_MAP.values())
    assert emitted <= NORMALIZED_ROLES, sorted(emitted - NORMALIZED_ROLES)
