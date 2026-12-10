"""Rule definitions and pattern matchers for action risk evaluation."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple
from .contracts import RiskTier


# Action names that are strictly read-only (Tier 0)
READ_ONLY_COMMANDS = frozenset({
    "observe", "find", "by_role", "by_label", "children_of",
    "ancestor_path", "changed_since", "events", "status",
    "history", "windows", "brief", "latest_state", "get_node",
    "watch_status", "recall"
})

# Action names that are low-risk mutations (Tier 1)
LOW_RISK_COMMANDS = frozenset({
    "click", "type", "scroll", "select", "wait_for", "wait_delta",
    "scroll_into_view", "recover"
})

# `rm` told to recurse, however the flag is spelled: `-r` or `-R` alone, in
# a cluster (`-rf`, `-fr`, `-rfv`), apart from the others (`-r -f`), or
# `--recursive`, before or after the operands. Read to the end of the shell
# command (`;`, `&`, `|` or a newline), so a later command is not part of it.
_RM_RECURSIVE = r"\brm\b(?=[^;&|\n]*\s(?:-[a-z]*r[a-z]*|--recursive)\b)"
RM_RECURSIVE = re.compile(_RM_RECURSIVE, re.IGNORECASE)
# ... with an absolute path among its operands (`/` itself included).
RM_RECURSIVE_ABSOLUTE = re.compile(_RM_RECURSIVE + r"(?=[^;&|\n]*\s[\"']?/)", re.IGNORECASE)
# ... with the root itself, or everything under it, as an operand.
RM_RECURSIVE_ROOT = re.compile(
    _RM_RECURSIVE + r"(?=[^;&|\n]*\s[\"']?/\*?[\"']?(?:\s|$|[;&|]))", re.IGNORECASE
)

# Regex patterns for Tier 4 (Prohibited) terminal / command execution
PROHIBITED_COMMAND_PATTERNS = [
    re.compile(r"\bmkfs\b", re.IGNORECASE),
    re.compile(r"\bdd\s+if=", re.IGNORECASE),
    RM_RECURSIVE_ABSOLUTE,
    re.compile(r">:?\s*/dev/(sd|nvme|mapper)", re.IGNORECASE),
    re.compile(r"\bchmod\s+(777|-R\s+777)\s+/\b", re.IGNORECASE),
    re.compile(r"/etc/(shadow|sudoers)", re.IGNORECASE),
    # The tool's own approval command and its grant folder. Approving is an
    # operator's step: the tool never types, pastes or launches it.
    re.compile(r"\b(?:vtcu|src)\s+approve\b", re.IGNORECASE),
    re.compile(r"approvals[\\/]+granted", re.IGNORECASE),
]

# Regex patterns for Tier 3 (High Risk) requiring approval
HIGH_RISK_COMMAND_PATTERNS = [
    re.compile(r"\bsudo\b", re.IGNORECASE),
    re.compile(r"\bsu\b", re.IGNORECASE),
    RM_RECURSIVE,
    re.compile(r"\bsystemctl\s+(stop|disable|mask)\b", re.IGNORECASE),
    re.compile(r"\bkillall\b", re.IGNORECASE),
    re.compile(r"\bpkill\s+-9\b", re.IGNORECASE),
]

# Target element control names/keywords that trigger Tier 3 (High Risk).
# Each is matched as whole words in the control's name: ``format`` is not
# in ``Information``, nor ``drop`` in ``Dropdown``. Words that are common on
# harmless controls (``clear``, ``reset``, ``close``, ``replace``,
# ``reload``, ``approve``) are left out: they would have held 127 of 6,451
# recorded calls, none of them destructive. So are ``discard`` and
# ``overwrite``, which answer a question the application itself asks.
HIGH_RISK_TARGET_KEYWORDS = [
    "delete", "remove", "drop", "purge", "clear all", "format",
    "reset system", "factory reset", "sudo", "privilege",
    "erase", "wipe", "destroy", "uninstall", "install", "revert",
    "remediate", "auto fix", "autofix",
]
_HIGH_RISK_TARGET_PHRASES = tuple(
    (keyword, tuple(keyword.split())) for keyword in HIGH_RISK_TARGET_KEYWORDS
)
# A capital that starts a new word inside a name (``DeleteRule``,
# ``XMLDelete``), and the words themselves: runs of letters, so a space,
# punctuation, a digit or an underscore each end one.
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_NAME_WORD = re.compile(r"[^\W\d_]+")


def _high_risk_target_keyword(name: str) -> Optional[str]:
    """The first high-risk keyword whose words stand, whole and adjacent, in
    a control's name, or ``None``."""
    words = [word.casefold() for word in _NAME_WORD.findall(_CAMEL_BOUNDARY.sub(" ", name))]
    for keyword, phrase in _HIGH_RISK_TARGET_PHRASES:
        span = len(phrase)
        if any(tuple(words[at:at + span]) == phrase for at in range(len(words) - span + 1)):
            return keyword
    return None


# What the scene says an action reaches. A control is data only when the
# scene says so; anything else, an unread control included, is a command.
TARGET_IS_DATA = "data"
TARGET_IS_A_COMMAND = "command"
# Roles that show or hold things and run nothing.
_DATA_ROLES = frozenset({
    "text", "image", "image region", "icon", "header", "header item",
    "separator", "scroll bar", "progress bar", "status bar", "window",
    "dialog", "list", "table", "data grid", "tree", "tab", "toolbar",
    "menubar",
})
# Roles that are data unless the control publishes an action that runs
# something: a row a toolkit activates, a panel drawn as a button.
_DATA_UNLESS_IT_RUNS_ROLES = frozenset({
    "panel", "pane", "group", "list item", "tree item", "tab item", "table cell",
})
# Published actions that select, show or move and run nothing.
_PUBLISHED_ACTIONS_THAT_RUN_NOTHING = frozenset({
    "select", "focus", "setfocus", "expand", "collapse", "expand or contract",
    "expand or collapse", "scroll up", "scroll down", "scroll left", "scroll right",
})
# A cell is opened or edited through its row; a tab is switched to.
_MORE_THAT_RUN_NOTHING = {
    "table cell": frozenset({"activate", "edit"}),
    "tab item": frozenset({"press", "click"}),
}
# An item under one of these is an option: choosing it changes a setting.
_OPTION_HOLDER_ROLES = frozenset({"combo box", "menu", "popup menu", "menubar"})
# Roles that are commands whatever they publish. A click on anything such a
# control holds, its caption or its icon, runs it.
_COMMAND_ROLES = frozenset({
    "button", "push button", "toggle button", "split button", "checkbox",
    "check box", "radio button", "switch", "link", "menu item",
    "check menu item", "radio menu item", "menu", "combo box", "spin button",
    "slider",
})
_ANCESTORS_READ = 64


def _node_name(node: Mapping[str, Any]) -> str:
    return str(node.get("name") or node.get("label_text") or node.get("accessible_name") or "")


def _role(node: Mapping[str, Any]) -> str:
    return str(node.get("role") or "").strip().casefold()


def _publishes_an_action_that_runs(node: Mapping[str, Any], role: str) -> bool:
    quiet = _PUBLISHED_ACTIONS_THAT_RUN_NOTHING | _MORE_THAT_RUN_NOTHING.get(role, frozenset())
    published = node.get("actions")
    if not isinstance(published, (list, tuple)):
        return False
    return any(str(name).strip().casefold() not in quiet for name in published)


def _ancestors(node: Mapping[str, Any], nodes: Mapping[str, Any]):
    parent = nodes.get(node.get("parent_id"))
    for _ in range(_ANCESTORS_READ):
        if not isinstance(parent, Mapping):
            return
        yield parent
        parent = nodes.get(parent.get("parent_id"))


def kind_of_control(node: Mapping[str, Any], nodes: Mapping[str, Any]) -> str:
    """Whether a scene node is itself data or a command."""
    role = _role(node)
    if role in _DATA_ROLES:
        return TARGET_IS_DATA
    if role not in _DATA_UNLESS_IT_RUNS_ROLES or _publishes_an_action_that_runs(node, role):
        return TARGET_IS_A_COMMAND
    if role == "list item" and any(
        _role(parent) in _OPTION_HOLDER_ROLES for parent in _ancestors(node, nodes)
    ):
        return TARGET_IS_A_COMMAND
    return TARGET_IS_DATA


def own_label(node: Mapping[str, Any], nodes: Mapping[str, Any]) -> str:
    """A control's name, less the words that are another command's.

    A toolkit may name a control after everything it holds, or after the
    group it belongs to (GTK's menu button, named after its popover). When
    every word of a name is the name of something else in that group, the
    name is strung together from them, and the part that is the whole name
    of another command is that command's: it is checked when that command
    is run. A name with a word of its own is the control's, whole.
    """
    name = _node_name(node)
    if _high_risk_target_keyword(name) is None:
        return name
    children: Dict[Any, List[Tuple[Any, Mapping[str, Any]]]] = {}
    own_key: Any = None
    for key, other in nodes.items():
        if other is node:
            own_key = key
        elif isinstance(other, Mapping):
            children.setdefault(other.get("parent_id"), []).append((key, other))
    parent = nodes.get(node.get("parent_id"))
    named_after_its_group = isinstance(parent, Mapping) and _node_name(parent) == name
    pending = list(children.get(node.get("parent_id") if named_after_its_group else own_key, []))
    if named_after_its_group:
        pending.extend(children.get(own_key, []))
    members: List[Tuple[str, bool]] = []
    # A scene is an application's account of itself: read a bounded part.
    for _ in range(4096):
        if not pending:
            break
        key, member = pending.pop()
        pending.extend(children.get(key, []))
        member_name = _node_name(member)
        if member_name and member_name != name:
            members.append((member_name, kind_of_control(member, nodes) != TARGET_IS_DATA))
    members.sort(key=lambda member: len(member[0]), reverse=True)
    rest, label = name, name
    for member_name, is_a_command in members:
        if member_name in rest:
            rest = rest.replace(member_name, " ", 1)
            if is_a_command:
                label = label.replace(member_name, " ", 1)
    return name if _NAME_WORD.search(rest) else label.strip()


def risk_target(
    node: Mapping[str, Any], nodes: Mapping[str, Any]
) -> Tuple[str, str, str]:
    """The label, the kind and the role the risk check reads for a scene
    node: its own, or those of the command that holds it. A click on a
    button's caption presses the button."""
    kind = kind_of_control(node, nodes)
    if kind == TARGET_IS_DATA:
        for holder in _ancestors(node, nodes):
            role = _role(holder)
            if role in _COMMAND_ROLES or (
                role not in _DATA_ROLES and _publishes_an_action_that_runs(holder, role)
            ):
                return own_label(holder, nodes), TARGET_IS_A_COMMAND, role
    return own_label(node, nodes), kind, _role(node)


# Actions that select, show or move and run nothing. ``focus`` is not one:
# a key press is not checked against the control that has focus.
_ACTIONS_THAT_RUN_NOTHING = frozenset({
    "hover", "expand", "collapse", "scroll", "scroll_into_view", "select_row",
})

# Actions whose ``text`` is content to enter or to compare. Everywhere else
# ``text`` names the control the action goes to.
_TEXT_IS_CONTENT = frozenset({
    "type", "type_text", "enter_text", "set_text", "set_value",
    "assert_text", "assert_not_text", "launch",
})
# Actions whose ``value`` names the item they pick.
_VALUE_IS_A_NAME = frozenset({
    "select_option", "select", "select_combo", "click_tab",
    "invoke_menu_item", "menu", "open_menu",
})


def _request_names(action: Dict[str, Any], cmd: str) -> List[str]:
    """Every name the request itself gives the control it acts on."""
    query = action.get("query")
    named: List[Any] = []
    if isinstance(query, dict):
        named += [query.get("name"), query.get("label_text"), query.get("automation_id")]
    named += [action.get("name"), action.get("automation_id"), action.get("ocr_text")]
    if cmd not in _TEXT_IS_CONTENT:
        named.append(action.get("text"))
    if cmd in _VALUE_IS_A_NAME:
        named.append(action.get("value"))
    path = action.get("path")
    if isinstance(path, (list, tuple)) and path:
        # A menu path opens its menus to reach one item: the last segment.
        named.append(path[-1])
    return [name for name in named if isinstance(name, str) and name]


def high_risk_target_word(
    action: Dict[str, Any],
    target_name: Optional[str] = None,
    target_kind: Optional[str] = None,
) -> Tuple[Optional[str], bool]:
    """The high-risk word in the name of a command ``action`` runs, and
    whether it stands in the resolved control's label rather than in a name
    the request carries. Only a command the action runs is matched:
    selecting a row, or pointing at a button, runs nothing."""
    cmd = _command(action)
    if target_kind == TARGET_IS_DATA or cmd in _ACTIONS_THAT_RUN_NOTHING:
        return None, False
    if target_name:
        kw = _high_risk_target_keyword(target_name)
        if kw is not None:
            return kw, True
    for name in _request_names(action, cmd):
        kw = _high_risk_target_keyword(name)
        if kw is not None:
            return kw, False
    return None, False


def _command(action: Dict[str, Any]) -> str:
    return str(action.get("type") or action.get("command") or "unknown").strip().casefold()


def action_runs_its_target(action: Dict[str, Any]) -> bool:
    """Whether ``action`` does more to its control than read, show or point."""
    cmd = _command(action)
    return cmd not in READ_ONLY_COMMANDS and cmd not in _ACTIONS_THAT_RUN_NOTHING


def names_in_request(action: Dict[str, Any]) -> List[str]:
    """Every name ``action`` itself gives the control it acts on."""
    return _request_names(action, _command(action))


def evaluate_risk_rules(
    action: Dict[str, Any],
    target_name: Optional[str] = None,
    target_kind: Optional[str] = None,
    check_names: bool = True,
) -> Tuple[RiskTier, str, str]:
    """Evaluate an action dictionary against safety rules.

    ``target_name`` is the label of the control the caller resolved the
    action to, and ``target_kind`` what the scene says that control is.

    Returns:
        Tuple of (RiskTier, reason, rule_id)
    """
    cmd = str(action.get("type") or action.get("command") or "unknown").strip().casefold()

    # 1. Read-only session commands -> Tier 0
    if cmd in READ_ONLY_COMMANDS:
        return (RiskTier.READ_ONLY, f"Command '{cmd}' is read-only", "RULE_READ_ONLY")

    # 2. Text payload inspection (for type / launch / bash execution)
    text_parts = [
        action.get("text"),
        action.get("text_value"),
        action.get("value"),
        action.get("exe"),
        action.get("command_str"),
    ]
    args = action.get("args")
    if isinstance(args, (list, tuple)):
        text_parts.extend(args)
    elif args is not None:
        text_parts.append(args)
    text_content = " ".join(
        str(part) for part in text_parts if part is not None and str(part)
    ).strip()

    if text_content:
        for pat in PROHIBITED_COMMAND_PATTERNS:
            if pat.search(text_content):
                return (
                    RiskTier.PROHIBITED,
                    f"Text contains prohibited system pattern '{pat.pattern}'",
                    "RULE_PROHIBITED_PATTERN",
                )

        for pat in HIGH_RISK_COMMAND_PATTERNS:
            if pat.search(text_content):
                return (
                    RiskTier.HIGH,
                    f"Text contains high-risk system pattern '{pat.pattern}'",
                    "RULE_HIGH_RISK_PATTERN",
                )

    # 3. Target name / control keyword inspection. ``check_names`` is off
    # for a control the operator allowed by role and label.
    kw, _ = high_risk_target_word(action, target_name=target_name, target_kind=target_kind)
    if kw is not None and check_names:
        return (
            RiskTier.HIGH,
            f"Target control name contains high-risk keyword '{kw}'",
            "RULE_HIGH_RISK_TARGET",
        )

    # 4. Standard interaction commands -> Tier 1 (Low) or Tier 2 (Medium)
    if cmd in LOW_RISK_COMMANDS:
        return (RiskTier.LOW, f"Standard action '{cmd}'", "RULE_LOW_RISK_ACTION")

    if cmd == "perform":
        return (RiskTier.MEDIUM, "Perform transaction execution", "RULE_PERFORM_TRANSACTION")

    # 5. Default unclassified action -> Tier 2 (Medium)
    return (RiskTier.MEDIUM, f"Unclassified action '{cmd}'", "RULE_DEFAULT_MEDIUM")
