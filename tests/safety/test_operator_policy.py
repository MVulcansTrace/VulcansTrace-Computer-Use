"""The operator's policy file: controls to hold and to allow, said before a
session starts, and out of the agent's reach."""

from __future__ import annotations

import argparse
import json
import types

import pytest

from src import cli
from src.mcp_server import TOOL_DEFS
from src.safety import RiskTier
from src.safety.operator_policy import OperatorPolicyError, load_operator_policy
from src.session import DesktopSession


class _Backend:
    def __init__(self) -> None:
        self.clicks = 0
        self.typed = 0

    def click_at(self, x: int, y: int, **_options) -> str:
        self.clicks += 1
        return "fake_click"

    def click(self, **_selector) -> str:
        self.clicks += 1
        return "fake_invoke"

    def click_coords(self, x: int, y: int) -> None:
        self.click_at(x, y)

    def hover(self, **_selector) -> str:
        return "fake_hover"

    def snapshot_tree(self):
        return []

    def snapshot_scene_tree(self):
        return []

    def invalidate_caches(self, force: bool = False) -> None:
        pass

    def type_text(self, text: str) -> str:
        self.typed += 1
        return "fake_keyboard"


def _button(name: str, left: int) -> dict:
    return {
        "role": "button",
        "name": name,
        "actions": ["click"],
        "screen_bbox": {"left": left, "top": 100, "width": 50, "height": 30},
    }


_SCENE = {
    "tree:fix": _button("Fix it", 100),
    "tree:fix-first": _button("What should I fix first?", 200),
    "tree:clear": _button("Clear", 300),
    "tree:clear-filters": _button("Clear Agent chat filters", 400),
    "tree:suppress": _button("Suppress ENG-PORTSCAN-001", 500),
    "tree:delete-line": {**_button("Delete Line", 600), "role": "menu item"},
    "tree:delete-rule": _button("Delete rule", 700),
    "tree:clear-item": {**_button("Clear", 800), "role": "menu item"},
    "tree:input": {
        "role": "edit",
        "name": "Command",
        "screen_bbox": {"left": 100, "top": 200, "width": 200, "height": 30},
    },
}

_POLICY = {
    "schema": "vtcu.risk_policy/1",
    "hold": [
        {"label": "Fix it", "role": "button"},
        {"label": "clear", "role": "button"},
        {"label": "Suppress *"},
    ],
    "allow": [{"label": "Delete Line", "role": "menu item"}],
}


def _write(tmp_path, body, name: str = "vtle.risk-policy.json"):
    path = tmp_path / "operator" / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(body) if not isinstance(body, str) else body)
    return path


def _session(tmp_path, policy_path=None) -> DesktopSession:
    session = DesktopSession(
        backend=_Backend(),
        output=tmp_path / "session",
        settle=0.01,
        annotate=False,
        risk_policy=load_operator_policy(policy_path) if policy_path else None,
    )
    _show(session)
    return session


def _show(session) -> None:
    """Put the window's controls in the scene. The fake backend reports an
    empty window, so a click that lands empties the scene the session holds."""
    session.scene = {"nodes": json.loads(json.dumps(_SCENE))}


def _click(session, name: str, role: str = "button", kind: str = "click") -> dict:
    return session.act(
        {"type": kind, "query": {"name": name, "role": role}}, observe=False
    )


@pytest.mark.parametrize("name", ["Fix it", "Clear", "Suppress ENG-PORTSCAN-001"])
def test_a_control_the_file_holds_is_held_though_no_word_marks_it(tmp_path, name) -> None:
    session = _session(tmp_path, _write(tmp_path, _POLICY))
    res = _click(session, name)

    assert res["status"] == "risk_policy_blocked"
    assert session.backend.clicks == 0
    verdict = res["verdict"]
    assert verdict["rule_id"] == "RULE_OPERATOR_HOLD"
    assert verdict["tier"] == RiskTier.HIGH
    assert (verdict["target_name"], verdict["target_role"]) == (name, "button")
    assert f'button "{name}"' in verdict["reason"]
    assert res["approval_request"]["scope"] == "this exact action, one use"
    session.close()


@pytest.mark.parametrize("name, role", [
    ("What should I fix first?", "button"),   # another label
    ("Clear Agent chat filters", "button"),   # a label is matched whole
    ("Clear", "menu item"),                   # the entry names a button
])
def test_the_file_holds_only_the_kind_and_label_it_names(tmp_path, name, role) -> None:
    session = _session(tmp_path, _write(tmp_path, _POLICY))
    res = _click(session, name, role)
    assert res["status"] != "risk_policy_blocked"
    assert session.backend.clicks == 1
    session.close()


def test_pointing_at_a_held_control_runs_nothing_and_is_not_held(tmp_path) -> None:
    session = _session(tmp_path, _write(tmp_path, _POLICY))
    assert _click(session, "Fix it", kind="hover")["status"] != "risk_policy_blocked"
    session.close()


def test_a_held_control_is_held_by_a_point_on_it(tmp_path) -> None:
    session = _session(tmp_path, _write(tmp_path, _POLICY))
    res = session.act({"type": "click", "coords": [125, 115]}, observe=False)
    assert res["status"] == "risk_policy_blocked"
    assert res["verdict"]["rule_id"] == "RULE_OPERATOR_HOLD"
    assert session.backend.clicks == 0
    session.close()


def test_a_held_name_is_held_before_any_observation(tmp_path) -> None:
    session = _session(tmp_path, _write(tmp_path, _POLICY))
    session.scene = None
    res = session.act({"type": "click", "name": "Fix it"}, observe=False)
    assert res["status"] == "risk_policy_blocked"
    assert res["verdict"]["rule_id"] == "RULE_OPERATOR_HOLD"
    session.close()


def test_an_operator_approves_a_held_control_for_one_use(tmp_path) -> None:
    session = _session(tmp_path, _write(tmp_path, _POLICY))
    refused = _click(session, "Fix it")
    approval_id = refused["approval_request"]["id"]
    assert cli.main(["approve", approval_id, "--output", str(session.output)]) == 0

    assert _click(session, "Fix it")["status"] != "risk_policy_blocked"
    assert session.backend.clicks == 1
    _show(session)
    assert _click(session, "Fix it")["status"] == "risk_policy_blocked"
    session.close()


def test_a_control_the_file_allows_passes_for_the_whole_session(tmp_path) -> None:
    session = _session(tmp_path, _write(tmp_path, _POLICY))
    assert _click(session, "Delete Line", "menu item")["status"] == "ok"
    assert session.backend.clicks == 1
    for _ in range(3):
        _show(session)
        assert _click(session, "Delete Line", "menu item")["status"] != "risk_policy_blocked"
    assert not (session.output / "approvals" / "pending").exists()
    session.close()


def test_the_file_allows_only_the_kind_and_label_it_names(tmp_path) -> None:
    session = _session(tmp_path, _write(tmp_path, _POLICY))
    assert _click(session, "Delete rule")["status"] == "risk_policy_blocked"
    session.scene["nodes"]["tree:delete-line"]["role"] = "button"
    assert _click(session, "Delete Line")["status"] == "risk_policy_blocked"
    assert session.backend.clicks == 0
    session.close()


def test_an_allowed_name_is_still_held_where_no_scene_shows_the_control(tmp_path) -> None:
    """The file allows a menu item; a bare name could be anything."""
    session = _session(tmp_path, _write(tmp_path, _POLICY))
    session.scene = None
    res = session.act({"type": "click", "name": "Delete Line"}, observe=False)
    assert res["status"] == "risk_policy_blocked"
    session.close()


def test_allowing_a_control_does_not_allow_what_is_typed_into_it(tmp_path) -> None:
    policy = {**_POLICY, "allow": [{"label": "Command", "role": "edit"}]}
    session = _session(tmp_path, _write(tmp_path, policy))
    held = session.type(target="tree:input", text="sudo systemctl status")
    assert held["status"] == "risk_policy_blocked"
    refused = session.act({"type": "type", "text": "mkfs.ext4 /dev/sda1"})
    assert refused["verdict"]["tier"] == RiskTier.PROHIBITED
    session.close()


def test_a_control_the_file_both_holds_and_allows_is_held(tmp_path) -> None:
    policy = {
        "schema": "vtcu.risk_policy/1",
        "hold": [{"label": "Delete *"}],
        "allow": [{"label": "Delete Line", "role": "menu item"}],
    }
    session = _session(tmp_path, _write(tmp_path, policy))
    res = _click(session, "Delete Line", "menu item")
    assert res["status"] == "risk_policy_blocked"
    assert res["verdict"]["rule_id"] == "RULE_OPERATOR_HOLD"
    session.close()


def test_a_session_without_a_file_holds_by_the_words_alone(tmp_path) -> None:
    session = _session(tmp_path)
    assert _click(session, "Fix it")["status"] != "risk_policy_blocked"
    assert _click(session, "Suppress ENG-PORTSCAN-001")["status"] != "risk_policy_blocked"
    held = _click(session, "Delete Line", "menu item")
    assert held["status"] == "risk_policy_blocked"
    assert held["verdict"]["rule_id"] == "RULE_HIGH_RISK_TARGET"
    session.close()


def _spellings(path):
    return [str(path), str(path).upper(), path.name, f"cat {path.parent}/./{path.name}"]


def test_the_agent_cannot_type_the_file_s_path_or_name(tmp_path) -> None:
    path = _write(tmp_path, _POLICY)
    session = _session(tmp_path, path)
    for text in _spellings(path):
        res = session.type(target="tree:input", text=text)
        assert res["status"] == "risk_policy_blocked", text
        assert res["verdict"]["tier"] == RiskTier.PROHIBITED
        assert res["verdict"]["rule_id"] == "RULE_OPERATOR_POLICY_FILE"
        assert "approval_request" not in res
        assert str(path.parent) not in res["verdict"]["reason"]
    assert session.backend.typed == 0
    session.close()


def test_the_agent_cannot_open_the_file(tmp_path) -> None:
    path = _write(tmp_path, _POLICY)
    session = _session(tmp_path, path)
    launched = session.attach(exe="gedit", arguments=[str(path)])
    assert launched["status"] == "risk_policy_blocked"
    assert launched["verdict"]["rule_id"] == "RULE_OPERATOR_POLICY_FILE"

    session.scene["nodes"]["tree:file-row"] = {
        "role": "table cell",
        "name": path.name,
        "screen_bbox": {"left": 100, "top": 400, "width": 200, "height": 30},
    }
    for action in (
        {"type": "click", "target": "tree:file-row"},
        {"type": "click", "query": {"name": path.name}},
        {"type": "click", "coords": [150, 415]},
    ):
        res = session.act(action, observe=False)
        assert res["status"] == "risk_policy_blocked", action
        assert res["verdict"]["rule_id"] == "RULE_OPERATOR_POLICY_FILE"
    assert session.backend.clicks == 0
    session.close()


def _property_names(schema) -> list:
    if isinstance(schema, dict):
        own = list(schema.get("properties") or {})
        return own + [name for value in schema.values() for name in _property_names(value)]
    if isinstance(schema, list):
        return [name for value in schema for name in _property_names(value)]
    return []


def test_no_tool_takes_a_policy_file_from_the_agent() -> None:
    """The file is named where the session starts, never in a request."""
    for tool in TOOL_DEFS:
        names = _property_names(tool["inputSchema"])
        assert names == [name for name in names if "polic" not in name.casefold()], tool["name"]


def test_the_session_commands_take_the_file_from_the_operator(tmp_path, monkeypatch) -> None:
    path = _write(tmp_path, _POLICY)
    monkeypatch.setattr(
        "src.platform.factory.create_platform",
        lambda: types.SimpleNamespace(backend=_Backend()),
    )
    built = {}

    def factory(backend, output, **options):
        built.update(options)
        return types.SimpleNamespace()

    args = argparse.Namespace(output=str(tmp_path / "out"), risk_policy=str(path))
    cli._build_session(args, session_factory=factory)
    policy = built["risk_policy"]
    assert policy.holds("Fix it", "button") and policy.allows("Delete Line", "menu item")

    built.clear()
    cli._build_session(argparse.Namespace(output=str(tmp_path / "out")), session_factory=factory)
    assert built["risk_policy"] is None

    parser = cli.build_parser()
    for command in ("session", "mcp"):
        parsed = parser.parse_args([command, "--risk-policy", str(path)])
        assert parsed.risk_policy == str(path)


@pytest.mark.parametrize("body, problem", [
    ("{not json", "not valid JSON"),
    ({"hold": []}, "schema"),
    ({"schema": "vtcu.risk_policy/2", "hold": []}, "schema"),
    ({"schema": "vtcu.risk_policy/1", "holds": []}, "holds"),
    ({"schema": "vtcu.risk_policy/1", "hold": [{"role": "button"}]}, "label"),
    ({"schema": "vtcu.risk_policy/1", "hold": [{"label": "  "}]}, "label"),
    ({"schema": "vtcu.risk_policy/1", "hold": [{"label": "*"}]}, "label"),
    ({"schema": "vtcu.risk_policy/1", "hold": [{"label": "Fix", "kind": "button"}]}, "kind"),
    ({"schema": "vtcu.risk_policy/1", "allow": [{"label": "Delete Line"}]}, "role"),
    ({"schema": "vtcu.risk_policy/1", "allow": [{"label": "Delete *", "role": "button"}]}, "*"),
    ({"schema": "vtcu.risk_policy/1", "hold": "Fix it"}, "list"),
])
def test_a_file_that_is_not_understood_is_refused_whole(tmp_path, body, problem) -> None:
    with pytest.raises(OperatorPolicyError) as raised:
        load_operator_policy(_write(tmp_path, body))
    assert problem in str(raised.value)


def test_a_file_that_is_missing_is_refused(tmp_path) -> None:
    with pytest.raises(OperatorPolicyError):
        load_operator_policy(tmp_path / "absent.json")


def test_the_file_for_vulcanstrace_linux_edition_reads_as_written() -> None:
    """The file the plan's runs on VulcansTrace Linux Edition start with."""
    from pathlib import Path

    policy = load_operator_policy(Path(__file__).parents[2] / "ops" / "vtle.risk-policy.json")
    for label in ("Fix it", "Clear", "Suppress ENG-PRIVESC-001", "Resolve selected finding"):
        assert policy.holds(label, "button"), label
    for label in ("Clear Agent chat filters", "Active Suppressions", "What should I fix first?"):
        assert not policy.holds(label, "button"), label
    assert policy.allows("Show related PrivilegeEscalation findings", "button")
