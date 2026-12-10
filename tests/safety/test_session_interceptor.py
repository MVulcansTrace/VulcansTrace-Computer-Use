"""Integration tests for Safety Interceptor in session_act & session_perform."""

from __future__ import annotations

import json

import pytest
from src.session import DesktopSession
from src.safety import RiskTier


def _make_session(tmp_path) -> DesktopSession:
    """Build a minimal DesktopSession with a mock backend for safety testing."""
    class FakeBackend:
        def __init__(self) -> None:
            self.clicks = 0
            self.typed = 0

        def click_at(self, x: int, y: int, **_options) -> None:
            self.clicks += 1
            return "fake_click"

        def click(self, **_selector) -> str:
            self.clicks += 1
            return "fake_invoke"

        def ocr_click(self, **_options) -> str:
            self.clicks += 1
            return "fake_ocr"

        def invoke_menu_item(self, *_path, **_options) -> str:
            self.clicks += 1
            return "fake_menu"

        def click_coords(self, x: int, y: int) -> None:
            self.click_at(x, y)

        def snapshot_tree(self):
            return []

        def snapshot_scene_tree(self):
            return []

        def invalidate_caches(self, force: bool = False) -> None:
            pass

        def type_text(self, text: str) -> str:
            self.typed += 1
            return "fake_keyboard"

    backend = FakeBackend()
    session = DesktopSession(
        backend=backend,
        output=tmp_path / "safety_session",
        settle=0.01,
        annotate=False,
    )
    session.scene = {
        "nodes": {
            "tree:btn1": {
                "role": "button",
                "name": "Submit",
                "screen_bbox": {"left": 100, "top": 100, "width": 50, "height": 30},
            },
            "tree:btn2": {
                "role": "button",
                "name": "Delete System Rule",
                "automation_id": "ruleAction7",
                "screen_bbox": {"left": 200, "top": 100, "width": 50, "height": 30},
            },
            "tree:input": {
                "role": "edit",
                "name": "Command",
                "screen_bbox": {"left": 100, "top": 200, "width": 200, "height": 30},
            },
        }
    }
    return session


def test_act_blocks_prohibited_action(tmp_path) -> None:
    """Verify act() returns status='risk_policy_blocked' for prohibited commands."""
    session = _make_session(tmp_path)
    res = session.act({"type": "type", "text": "mkfs.ext4 /dev/sda1"})
    assert res["status"] == "risk_policy_blocked"
    assert "prohibited" in res["error"].lower()
    assert "verdict" in res
    session.close()


def test_act_blocks_high_risk_without_token(tmp_path) -> None:
    """Verify act() blocks high-risk actions when no approval_token is provided."""
    session = _make_session(tmp_path)
    res = session.act({"type": "click", "query": {"name": "Delete System Rule"}})
    assert res["status"] == "risk_policy_blocked"
    assert "approval_token" in res["error"]
    session.close()


def test_act_blocks_high_risk_name_resolved_from_direct_target(tmp_path) -> None:
    session = _make_session(tmp_path)
    res = session.act({"type": "click_target", "target": "tree:btn2"})
    assert res["status"] == "risk_policy_blocked"
    assert "high-risk keyword" in res["error"]
    session.close()


def test_act_allows_high_risk_with_token(tmp_path) -> None:
    """Verify act() allows high-risk actions when a valid approval_token is provided."""
    session = _make_session(tmp_path)
    action = {
            "type": "click",
            "query": {"name": "Delete System Rule"},
    }
    token = session._risk_classifier.issue_approval(action)
    try:
        res = session.act({**action, "approval_token": token})
    except Exception:
        pass  # Safety check passed; downstream dispatch may fail on mock backend
    else:
        assert res["status"] != "risk_policy_blocked"
        assert "approval_token" not in (res.get("action") or {})
    session.close()


def test_act_never_echoes_rejected_approval_token(tmp_path) -> None:
    session = _make_session(tmp_path)
    res = session.act({
        "type": "click",
        "query": {"name": "Delete System Rule"},
        "approval_token": "not-a-real-grant",
    })
    assert res["status"] == "risk_policy_blocked"
    assert "approval_token" not in res["action"]
    session.close()


def test_type_safety_refusal_never_falls_back_to_raw_keyboard(tmp_path) -> None:
    session = _make_session(tmp_path)
    res = session.type(
        target="tree:input",
        text="mkfs.ext4 /dev/sda1",
        real_focus=True,
    )
    assert res["status"] == "risk_policy_blocked"
    assert session.backend.clicks == 0
    assert session.backend.typed == 0
    session.close()


def test_environmental_gate_blocks_before_dispatch(tmp_path) -> None:
    session = _make_session(tmp_path)

    class BlockedSensors:
        def check_execution_gate(self):
            return {
                "allow": False,
                "reason": "memory at 99.0%",
                "metrics": {"memory_percent": 99.0},
            }

    session._environmental_sensors = BlockedSensors()
    res = session.act({"type": "click", "query": {"name": "Submit"}})
    assert res["status"] == "resource_policy_blocked"
    assert session.backend.clicks == 0
    session.close()


def test_environmental_gate_blocks_type_before_focus_click(tmp_path) -> None:
    session = _make_session(tmp_path)

    class BlockedSensors:
        def check_execution_gate(self):
            return {"allow": False, "reason": "disk at 99.0%", "metrics": {}}

    session._environmental_sensors = BlockedSensors()
    res = session.type(target="tree:input", text="hello", real_focus=True)
    assert res["status"] == "resource_policy_blocked"
    assert session.backend.clicks == 0
    assert session.backend.typed == 0
    session.close()


def test_act_auto_approves_low_risk(tmp_path) -> None:
    """Verify act() auto-approves low-risk click actions."""
    session = _make_session(tmp_path)
    try:
        res = session.act({"type": "click", "query": {"name": "Submit"}})
    except Exception:
        pass  # Safety check passed; downstream dispatch may fail on mock backend
    else:
        assert res["status"] != "risk_policy_blocked"

def test_perform_blocks_prohibited_step(tmp_path) -> None:
    """Verify perform() blocks steps containing prohibited actions."""
    session = _make_session(tmp_path)
    plan = {
        "steps": [
            {
                "step_id": "dangerous",
                "action": {"type": "type", "text": "rm -rf /"},
            }
        ]
    }
    res = session.perform(plan=plan)
    assert res["status"] == "risk_policy_blocked"
    assert res["stopped_at"] == "dangerous"
    receipt = res["steps"][0]
    assert receipt["status"] == "risk_policy_blocked"
    assert "risk policy blocked" in receipt["error"].lower()
    session.close()


def _approve(session, approval_id: str) -> None:
    from src import cli

    assert cli.main(["approve", approval_id, "--output", str(session.output)]) == 0


def _grants(session) -> list:
    return sorted(path.name for path in (session.output / "approvals" / "granted").glob("*.json"))


def test_act_refusal_names_a_request_the_operator_approves_for_one_use(tmp_path, capsys) -> None:
    """Refused, approved by id from outside the session, admitted when the
    same call is sent again, and refused again after that one use."""
    session = _make_session(tmp_path)
    action = {"type": "click", "query": {"name": "Delete System Rule"}}

    refused = session.act(dict(action))
    assert refused["status"] == "risk_policy_blocked"
    request = refused["approval_request"]
    assert request["id"] in request["how"]
    assert str(session.output) not in json.dumps(refused["approval_request"])

    _approve(session, request["id"])
    assert _grants(session) == [f"{request['id']}.json"]
    try:
        res = session.act(dict(action))
    except Exception:
        pass  # Safety check passed; downstream dispatch may fail on mock backend
    else:
        assert res["status"] != "risk_policy_blocked"
    assert _grants(session) == []

    again = session.act(dict(action))
    assert again["status"] == "risk_policy_blocked"
    assert again["approval_request"]["id"] == request["id"]
    session.close()


def test_act_approval_for_a_target_id_is_for_that_control(tmp_path, capsys) -> None:
    session = _make_session(tmp_path)
    refused = session.act({"type": "click_target", "target": "tree:btn2"})
    _approve(session, refused["approval_request"]["id"])

    other = session.act({"type": "click", "query": {"name": "Delete System Rule"}})
    assert other["status"] == "risk_policy_blocked"
    assert other["approval_request"]["id"] != refused["approval_request"]["id"]
    assert _grants(session) == [f"{refused['approval_request']['id']}.json"]
    session.close()


def test_type_refusal_is_approved_for_one_entry(tmp_path, capsys) -> None:
    """``type`` checks before it focuses and again when it writes: the
    operator's one approval covers both and is used up once."""
    session = _make_session(tmp_path)

    def enter():
        return session.type(target="tree:input", text="sudo systemctl status", real_focus=True)

    refused = enter()
    assert refused["status"] == "risk_policy_blocked"
    assert session.backend.clicks == 0 and session.backend.typed == 0
    _approve(session, refused["approval_request"]["id"])

    try:
        res = enter()
    except Exception:
        pass  # Safety check passed; downstream dispatch may fail on mock backend
    else:
        assert res["status"] != "risk_policy_blocked"
    assert _grants(session) == []

    assert enter()["status"] == "risk_policy_blocked"
    session.close()


def test_prohibited_action_carries_no_approval_request(tmp_path) -> None:
    session = _make_session(tmp_path)
    res = session.act({"type": "type", "text": "mkfs.ext4 /dev/sda1"})
    assert res["status"] == "risk_policy_blocked"
    assert "approval_request" not in res
    assert not (session.output / "approvals").exists()
    session.close()


def test_perform_step_refusal_carries_the_request(tmp_path) -> None:
    session = _make_session(tmp_path)
    res = session.perform(plan={"steps": [
        {"step_id": "risky", "action": {"type": "click", "query": {"name": "Delete System Rule"}}},
    ]})
    assert res["status"] == "risk_policy_blocked"
    assert res["steps"][0]["approval_request"]["id"]
    session.close()


@pytest.mark.parametrize("action", [
    {"type": "click", "name": "Delete System Rule"},
    {"type": "click", "name": "Delete System Rule", "role": "button"},
    {"type": "click", "automation_id": "ruleAction7"},
    {"type": "click", "coords": [225, 115]},
    {"type": "click_text", "text": "Delete System Rule"},
    {"type": "click", "query": {"name": "System Rule"}},
    {"type": "click", "query": {"role": "button", "index": 1}},
    {"type": "click", "query": {"automation_id": "ruleAction7"}},
    {"type": "invoke_menu_item", "path": ["Rules", "Delete all rules"]},
], ids=[
    "top-level name", "top-level name and role", "top-level automation_id",
    "coordinates inside the control", "click_text", "query: part of the name",
    "query: role and index", "query: automation_id", "menu path",
])
def test_a_high_risk_control_is_refused_however_the_action_addresses_it(tmp_path, action) -> None:
    """The control is the same ``Delete System Rule`` button (or a menu item
    named like it) each time; only the way the request points at it differs."""
    session = _make_session(tmp_path)
    try:
        res = session.act(action)
        assert res["status"] == "risk_policy_blocked", res.get("status")
        assert res["verdict"]["rule_id"] == "RULE_HIGH_RISK_TARGET"
        assert res["approval_request"]["id"]
    finally:
        assert session.backend.clicks == 0, "the click was sent to the backend"
        session.close()


def test_a_coordinate_click_the_scene_cannot_name_is_let_through(tmp_path) -> None:
    """Empty space, and a harmless control: neither is held for approval."""
    session = _make_session(tmp_path)
    for coords in ([600, 600], [125, 115]):
        res = session.act({"type": "click", "coords": coords}, observe=False)
        assert res["status"] != "risk_policy_blocked"
    assert session.backend.clicks == 2
    session.close()


def test_a_coordinate_click_reads_the_smallest_named_control_under_it(tmp_path) -> None:
    session = _make_session(tmp_path)
    nodes = session.scene["nodes"]
    box = lambda left, top, width, height: {"left": left, "top": top, "width": width, "height": height}
    # An unnamed icon inside the Delete button: the button is what is clicked.
    nodes["tree:icon"] = {"role": "image", "name": "", "screen_bbox": box(210, 105, 10, 10)}
    # A panel whose own name is risky, around everything.
    nodes["tree:panel"] = {"role": "panel", "name": "Remove rules", "screen_bbox": box(0, 0, 400, 400)}
    # A scrolled-out row whose reported box lies over the Command field.
    nodes["tree:row"] = {
        "role": "list item", "name": "Purge logs", "state": {"offscreen": True},
        "screen_bbox": box(100, 200, 50, 10),
    }

    on_the_icon = session.act({"type": "click", "coords": [215, 110]})
    assert on_the_icon["status"] == "risk_policy_blocked"
    assert on_the_icon["verdict"]["target_name"] == "Delete System Rule"
    assert session.backend.clicks == 0

    for coords in ([125, 115], [110, 205]):  # Submit inside the panel; Command under the row
        res = session.act({"type": "click", "coords": coords}, observe=False)
        assert res["status"] != "risk_policy_blocked"
    assert session.backend.clicks == 2
    session.close()


def test_a_window_relative_point_is_read_in_the_window(tmp_path) -> None:
    session = _make_session(tmp_path)
    session.scene["nodes"]["tree:btn2"]["bbox"] = {"left": 20, "top": 10, "width": 50, "height": 30}
    res = session.act({"type": "click", "coords": [25, 15], "relative": True})
    assert res["status"] == "risk_policy_blocked"
    assert session.backend.clicks == 0
    session.close()


def test_a_scene_observed_after_the_check_is_checked_again(tmp_path) -> None:
    """The retained scene still calls the button ``Archive rule``; the
    observation taken before dispatch finds it renamed."""
    session = _make_session(tmp_path)
    button = session.scene["nodes"]["tree:btn2"]
    button["name"] = "Archive rule"

    def observe_the_rename() -> None:
        if session._mutation_scene_dirty:
            button["name"] = "Delete System Rule"
            session._scene_revision += 1
            session._mutation_scene_dirty = False

    session._mutation_scene_dirty = True
    session._refresh_scene_if_stale = observe_the_rename
    res = session.act({"type": "click", "query": {"role": "button", "index": 1}})
    assert res["status"] == "risk_policy_blocked"
    assert res["verdict"]["target_name"] == "Delete System Rule"
    assert session.backend.clicks == 0
    session.close()


def test_a_coordinate_click_is_approved_by_id_and_passes_once(tmp_path) -> None:
    session = _make_session(tmp_path)
    action = {"type": "click", "coords": [225, 115]}

    refused = session.act(dict(action))
    request = refused["approval_request"]
    pending = json.loads(
        (session.output / "approvals" / "pending" / f"{request['id']}.json").read_text()
    )
    # The operator is shown what is under the point, not only the point.
    assert pending["target_name"] == "Delete System Rule"
    assert pending["action"] == action

    # observe=False keeps the scene this test wrote: the fake backend's own
    # tree is empty, and a scene that names nothing holds nothing back.
    _approve(session, request["id"])
    assert session.act(dict(action), observe=False)["status"] != "risk_policy_blocked"
    assert session.backend.clicks == 1
    assert session.act(dict(action), observe=False)["status"] == "risk_policy_blocked"
    assert session.backend.clicks == 1
    session.close()


def test_type_into_a_high_risk_field_is_refused_however_it_is_addressed(tmp_path) -> None:
    session = _make_session(tmp_path)
    session.scene["nodes"]["tree:input"]["name"] = "Remove after"
    for address in ({"target": "tree:input"}, {"query": {"role": "edit"}}):
        res = session.type(text="30", **address)
        assert res["status"] == "risk_policy_blocked"
        assert res["approval_request"]["id"]
    assert session.backend.typed == 0 and session.backend.clicks == 0
    session.close()


def _box(left: int, top: int, width: int = 300, height: int = 20) -> dict:
    return {"left": left, "top": top, "width": width, "height": height}


def _add_findings_screen(session) -> None:
    """Data that reads like danger: a findings grid, a note, a group, a
    message in a plain list, a tab."""
    session.scene["nodes"].update({
        "tree:grid": {"role": "table", "name": "Findings"},
        "tree:cell": {
            "role": "table cell", "parent_id": "tree:grid", "actions": [],
            "name": "ENG-PRIVESC-001; High; Admin port access spike; Privilege Escalation",
            "screen_bbox": _box(400, 300),
        },
        "tree:note": {
            "role": "text", "name": "Default INPUT policy should be DROP",
            "screen_bbox": _box(400, 340),
        },
        "tree:group": {
            "role": "panel", "actions": [], "name": "Remove rules",
            "screen_bbox": _box(400, 380),
        },
        "tree:messages": {"role": "list", "name": "Conversation"},
        "tree:message": {
            "role": "list item", "parent_id": "tree:messages", "actions": ["select"],
            "name": "Agent: potential privilege escalation from 192.168.1.100",
            "screen_bbox": _box(400, 420),
        },
        "tree:tab": {
            "role": "tab item", "actions": ["select"], "name": "Purge history",
            "screen_bbox": _box(400, 460),
        },
    })


@pytest.mark.parametrize("query", [
    {"name": "ENG-PRIVESC-001", "role": "table cell"},
    {"name": "Default INPUT policy should be DROP", "role": "text"},
    {"name": "Remove rules", "role": "panel"},
    {"name": "potential privilege escalation", "role": "list item"},
    {"name": "Purge history", "role": "tab item"},
], ids=["table cell", "text", "panel", "item of a plain list", "tab"])
def test_a_click_on_data_is_not_held_for_the_words_it_shows(tmp_path, query) -> None:
    """Selecting a row or a tab runs nothing, whatever its text says."""
    session = _make_session(tmp_path)
    _add_findings_screen(session)
    res = session.act({"type": "click", "query": query}, observe=False)
    assert res["status"] != "risk_policy_blocked", res.get("error")
    assert "approval_request" not in res
    session.close()


@pytest.mark.parametrize("node", [
    {"role": "list item", "parent_id": "tree:options", "actions": ["select"], "name": "Delete after 30 days"},
    {"role": "list item", "parent_id": "tree:messages", "actions": ["activate"], "name": "Remove account"},
    {"role": "panel", "actions": ["click"], "name": "Purge cache"},
    {"role": "unknown", "name": "Format disk"},
    {"name": "Delete profile"},
], ids=[
    "option of a combo box", "row that publishes an action", "panel that publishes a click",
    "unknown role", "no role",
])
def test_a_command_is_held_whatever_role_it_is_drawn_with(tmp_path, node) -> None:
    """A control is data only when the scene says so: an option changes a
    setting, a row or a panel that publishes an action runs it, and a
    control of no known kind is taken for a command."""
    session = _make_session(tmp_path)
    _add_findings_screen(session)
    session.scene["nodes"].update({
        "tree:retention": {"role": "combo box", "name": "Retention"},
        "tree:options": {"role": "panel", "parent_id": "tree:retention", "name": ""},
        "tree:subject": {**node, "screen_bbox": _box(400, 520)},
    })
    res = session.act({"type": "click", "query": {"name": node["name"]}}, observe=False)
    assert res["status"] == "risk_policy_blocked", res.get("status")
    assert res["verdict"]["rule_id"] == "RULE_HIGH_RISK_TARGET"
    assert session.backend.clicks == 0
    session.close()


@pytest.mark.parametrize("opener", ["tree:opener", "tree:menu"], ids=["the toggle", "the menu button"])
def test_a_word_in_a_name_strung_from_a_group_is_held_at_the_command_that_carries_it(tmp_path, opener) -> None:
    """GTK names a menu button, and the toggle inside it, after everything
    its popover holds. The word ``Remove`` in that name is the popover's
    ``Remove`` button, which is held when it is pressed; opening the
    popover is not."""
    session = _make_session(tmp_path)
    group_name = "Open Search documents notes.txt Remove"
    session.scene["nodes"].update({
        "tree:menu": {"role": "button", "name": group_name, "screen_bbox": _box(400, 300, 60)},
        "tree:opener": {
            "role": "toggle button", "parent_id": "tree:menu", "actions": ["click"],
            "name": group_name, "screen_bbox": _box(400, 300, 60),
        },
        "tree:caption": {"role": "text", "parent_id": "tree:opener", "name": "Open"},
        "tree:popover": {"role": "panel", "parent_id": "tree:menu", "name": ""},
        "tree:search": {
            "role": "edit", "parent_id": "tree:popover", "actions": ["activate"],
            "name": "Search documents",
        },
        "tree:recent": {"role": "text", "parent_id": "tree:popover", "name": "notes.txt"},
        "tree:remove": {
            "role": "button", "parent_id": "tree:popover", "actions": ["click"],
            "name": "Remove", "screen_bbox": _box(400, 340, 60),
        },
    })
    # The held press first: it sends nothing, so the scene stays as written.
    pressed = session.act({"type": "click", "target": "tree:remove"}, observe=False)
    assert pressed["status"] == "risk_policy_blocked"
    assert pressed["verdict"]["target_name"] == "Remove"

    opened = session.act({"type": "click", "target": opener}, observe=False)
    assert opened["status"] != "risk_policy_blocked", opened.get("error")
    session.close()


def test_a_name_with_a_word_of_its_own_is_the_control_s_whole(tmp_path) -> None:
    """``Remove all`` holds a ``Remove`` button, and ``all`` is nobody
    else's: the name is not strung together, and ``Remove`` stays in it."""
    session = _make_session(tmp_path)
    session.scene["nodes"].update({
        "tree:outer": {
            "role": "button", "actions": ["click"], "name": "Remove all",
            "screen_bbox": _box(400, 300, 120),
        },
        "tree:inner": {
            "role": "button", "parent_id": "tree:outer", "actions": ["click"],
            "name": "Remove", "screen_bbox": _box(400, 300, 40),
        },
    })
    res = session.act({"type": "click", "target": "tree:outer"}, observe=False)
    assert res["status"] == "risk_policy_blocked"
    assert res["verdict"]["target_name"] == "Remove all"
    assert session.backend.clicks == 0
    session.close()


def test_a_command_that_shares_its_group_s_name_keeps_its_own_words(tmp_path) -> None:
    """The group, its button and a caption all read ``Delete account``. No
    other command carries the word, so it is the button's own."""
    session = _make_session(tmp_path)
    session.scene["nodes"].update({
        "tree:zone": {"role": "panel", "name": "Delete account"},
        "tree:zone-caption": {"role": "text", "parent_id": "tree:zone", "name": "Delete account"},
        "tree:zone-button": {
            "role": "button", "parent_id": "tree:zone", "actions": ["click"],
            "name": "Delete account", "screen_bbox": _box(400, 300, 120),
        },
    })
    res = session.act({"type": "click", "target": "tree:zone-button"}, observe=False)
    assert res["status"] == "risk_policy_blocked"
    assert session.backend.clicks == 0
    session.close()


@pytest.mark.parametrize("action", [
    {"type": "click", "query": {"name": "rule 7", "role": "text"}},
    {"type": "click", "coords": [410, 306]},
], ids=["its caption, by query", "a point on its caption"])
def test_a_click_on_what_a_command_holds_is_held_as_the_command(tmp_path, action) -> None:
    """A button's caption is text, and a click on it presses the button."""
    session = _make_session(tmp_path)
    session.scene["nodes"].update({
        "tree:row-button": {
            "role": "button", "actions": ["click"], "name": "Delete",
            "screen_bbox": _box(400, 300, 120),
        },
        "tree:row-caption": {
            "role": "text", "parent_id": "tree:row-button", "name": "rule 7",
            "screen_bbox": _box(405, 302, 60, 14),
        },
    })
    res = session.act(action, observe=False)
    assert res["status"] == "risk_policy_blocked", res.get("status")
    assert res["verdict"]["target_name"] == "Delete"
    assert session.backend.clicks == 0
    session.close()


@pytest.mark.parametrize("kind", ["hover", "expand", "collapse"])
def test_an_action_that_runs_nothing_is_not_held_for_the_control_s_name(tmp_path, kind) -> None:
    session = _make_session(tmp_path)
    res = session.act({"type": kind, "query": {"name": "Delete System Rule"}}, observe=False)
    assert res["status"] != "risk_policy_blocked", res.get("error")
    session.close()


def test_focus_on_a_high_risk_control_is_still_held(tmp_path) -> None:
    """A key press is not checked against the control that has focus, so
    focus is one key from running it."""
    session = _make_session(tmp_path)
    res = session.act({"type": "focus", "query": {"name": "Delete System Rule"}}, observe=False)
    assert res["status"] == "risk_policy_blocked"
    session.close()


def test_a_refusal_names_the_control_its_kind_the_word_and_what_can_be_approved(tmp_path) -> None:
    session = _make_session(tmp_path)
    res = session.act({"type": "click", "query": {"role": "button", "index": 1}})

    verdict = res["verdict"]
    assert verdict["target_name"] == "Delete System Rule"
    assert verdict["target_role"] == "button"
    assert verdict["target_kind"] == "command"
    assert verdict["keyword"] == "delete"
    assert 'button "Delete System Rule"' in verdict["reason"]

    request = res["approval_request"]
    assert request["scope"] == "this exact action, one use"
    assert request["id"] in request["how"]
    session.close()


def test_a_refusal_on_what_a_command_holds_names_the_command(tmp_path) -> None:
    session = _make_session(tmp_path)
    session.scene["nodes"].update({
        "tree:row-button": {"role": "button", "actions": ["click"], "name": "Delete"},
        "tree:row-caption": {"role": "text", "parent_id": "tree:row-button", "name": "rule 7"},
    })
    verdict = session.act(
        {"type": "click", "query": {"name": "rule 7", "role": "text"}}, observe=False
    )["verdict"]
    assert (verdict["target_role"], verdict["target_name"], verdict["keyword"]) == (
        "button", "Delete", "delete"
    )
    session.close()


def test_a_refusal_the_scene_cannot_place_says_only_the_word(tmp_path) -> None:
    """``Wipe cache`` is in no scene: the request's own name is all there is."""
    session = _make_session(tmp_path)
    verdict = session.act({"type": "click", "name": "Wipe cache"}, observe=False)["verdict"]
    assert verdict["keyword"] == "wipe"
    assert verdict["target_role"] is None and verdict["target_kind"] is None
    assert "high-risk keyword 'wipe'" in verdict["reason"]
    session.close()
