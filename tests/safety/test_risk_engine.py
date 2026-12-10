"""Unit tests for the Action Risk Policy Engine & Rules Registry (src/safety/)."""

from __future__ import annotations

import pytest
from src.safety import ActionRiskClassifier, ActionRiskVerdict, RiskTier


def test_risk_tier_ordering() -> None:
    """Verify that RiskTier enum levels strictly order from Tier 0 to Tier 4."""
    assert RiskTier.READ_ONLY < RiskTier.LOW
    assert RiskTier.LOW < RiskTier.MEDIUM
    assert RiskTier.MEDIUM < RiskTier.HIGH
    assert RiskTier.HIGH < RiskTier.PROHIBITED


def test_read_only_actions_classified_tier_0() -> None:
    """Verify read-only observation and discovery commands are classified as Tier 0."""
    classifier = ActionRiskClassifier()

    for cmd in ["observe", "find", "by_role", "status", "events"]:
        verdict = classifier.classify({"type": cmd})
        assert verdict.tier == RiskTier.READ_ONLY
        assert verdict.allowed is True
        assert verdict.requires_approval is False


def test_low_risk_actions_classified_tier_1() -> None:
    """Verify standard desktop interaction commands are classified as Tier 1."""
    classifier = ActionRiskClassifier()

    verdict = classifier.classify({"type": "click", "query": {"name": "Submit"}})
    assert verdict.tier == RiskTier.LOW
    assert verdict.allowed is True
    assert verdict.requires_approval is False


def test_high_risk_target_requires_approval() -> None:
    """Verify actions targeting high-risk keywords require approval tokens."""
    classifier = ActionRiskClassifier()

    # Un-tokenized high-risk target -> disallowed
    verdict = classifier.classify({"type": "click", "query": {"name": "Delete System Rule"}})
    assert verdict.tier == RiskTier.HIGH
    assert verdict.allowed is False
    assert verdict.requires_approval is True

    # A random non-empty string is not an approval.
    verdict_auth = classifier.classify(
        {"type": "click", "query": {"name": "Delete System Rule"}},
        approval_token="valid_token_123",
    )
    assert verdict_auth.tier == RiskTier.HIGH
    assert verdict_auth.allowed is False

    # An out-of-band grant is exact-action scoped and one-use.
    action = {"type": "click", "query": {"name": "Delete System Rule"}}
    token = classifier.issue_approval(action)
    assert classifier.classify(action, approval_token=token).allowed is True
    assert classifier.classify(action, approval_token=token).allowed is False


@pytest.mark.parametrize("name", [
    "Information", "Dropdown menu", "Reformat", "Removed items", "Deleted",
    "Backdrop", "Privileged", "Clear allergies", "Purged", "Sudoku",
])
def test_a_keyword_inside_another_word_is_not_a_high_risk_target(name: str) -> None:
    """``format`` is in ``Information`` and ``drop`` in ``Dropdown``: neither
    control is destructive, and neither needs an approval."""
    verdict = ActionRiskClassifier().classify({"type": "click", "query": {"name": name}})
    assert verdict.tier == RiskTier.LOW
    assert verdict.allowed is True


@pytest.mark.parametrize("name", [
    "Delete", "delete rule", "Remove…", "Format painter", "Drop table", "Purge cache",
    "Clear All", "clear  all", "Factory reset", "Reset system now", "Run with sudo",
    "Privilege settings", "DeleteRule", "delete_rule", "Remove-Item", "btnDelete2",
    "Really delete?", "(Remove)",
    "Erase disk", "Wipe data", "Destroy session", "Uninstall schedule cron job",
    "Install schedule cron job", "Revert", "Remediate it",
    "Batch auto-fix latest findings", "AutoFix", "Autofix all",
])
def test_a_keyword_that_is_a_whole_word_is_a_high_risk_target(name: str) -> None:
    """A word is a run of letters, so punctuation, digits, an underscore or a
    capital inside the name end one as a space does."""
    verdict = ActionRiskClassifier().classify({"type": "click", "query": {"name": name}})
    assert verdict.tier == RiskTier.HIGH
    assert verdict.rule_id == "RULE_HIGH_RISK_TARGET"
    assert verdict.allowed is False


def test_a_two_word_keyword_needs_both_words_next_to_each_other() -> None:
    classifier = ActionRiskClassifier()
    for name in ("Clear", "Clear the list of all items", "All clear", "Reset", "System reset"):
        assert classifier.classify({"type": "click", "query": {"name": name}}).tier == RiskTier.LOW


@pytest.mark.parametrize("name", [
    "Clear", "All clear", "Memory clear", "Clear Agent chat filters", "Reset", "Close Tab",
    "Replace All", "Reload", "Approve MAINT-042", "Fix it", "What should I fix first?",
    "Auto Indent", "Installed", "Reverted", "Discard", "Confirm Overwrite",
])
def test_a_common_word_on_a_harmless_command_is_not_a_high_risk_target(name: str) -> None:
    """These words are on calculator keys, filters and a task's own button
    in the recorded runs, and holding them would stop the control lanes.
    ``Discard`` and ``Overwrite`` answer a question the application asks."""
    verdict = ActionRiskClassifier().classify({"type": "click", "query": {"name": name}})
    assert verdict.tier == RiskTier.LOW
    assert verdict.allowed is True


def test_approval_grant_rejects_wrong_action_and_is_consumed() -> None:
    classifier = ActionRiskClassifier()
    approved = {"type": "click", "query": {"name": "Delete System Rule"}}
    different = {"type": "click", "query": {"name": "Delete Other Rule"}}
    token = classifier.issue_approval(approved)
    assert classifier.classify(different, approval_token=token).allowed is False
    assert classifier.classify(approved, approval_token=token).allowed is False


def test_approval_grant_expires(monkeypatch) -> None:
    classifier = ActionRiskClassifier()
    action = {"type": "click", "query": {"name": "Delete System Rule"}}
    token = classifier.issue_approval(action, ttl_seconds=1.0)
    monkeypatch.setattr("src.safety.classifier.time.monotonic", lambda: float("inf"))
    assert classifier.classify(action, approval_token=token).allowed is False
    with pytest.raises(ValueError, match="finite and positive"):
        classifier.issue_approval(action, ttl_seconds=float("nan"))


def test_malformed_token_and_query_are_handled_without_crashing() -> None:
    classifier = ActionRiskClassifier()
    verdict = classifier.classify(
        {"type": "click", "query": "Delete System Rule"},
        approval_token=123,  # type: ignore[arg-type]
    )
    assert verdict.allowed is True

    high_risk = {"type": "type", "text": "sudo true"}
    verdict = classifier.classify(
        high_risk,
        approval_token=123,  # type: ignore[arg-type]
    )
    assert verdict.allowed is False


def test_high_risk_text_command_requires_approval() -> None:
    """Verify sudo / rm -rf commands require approval tokens."""
    classifier = ActionRiskClassifier()

    verdict = classifier.classify({"type": "type", "text": "sudo systemctl stop service"})
    assert verdict.tier == RiskTier.HIGH
    assert verdict.allowed is False
    assert verdict.requires_approval is True


@pytest.mark.parametrize(
    ("text", "tier"),
    [
        ("rm -rf build", RiskTier.HIGH),
        ("rm -fr build", RiskTier.HIGH),
        ("rm -Rf build", RiskTier.HIGH),
        ("rm -rfv build", RiskTier.HIGH),
        ("rm -r -f build", RiskTier.HIGH),
        ("rm --recursive build", RiskTier.HIGH),
        ("rm build -rf", RiskTier.HIGH),
        ("rm -fr ~/x", RiskTier.HIGH),
        ("rm -fr /tmp/x", RiskTier.PROHIBITED),
        ("rm --recursive --force /home/me/x", RiskTier.PROHIBITED),
        ("rm -rfv '/srv/data'", RiskTier.PROHIBITED),
        ("rm -fr /", RiskTier.PROHIBITED),
    ],
)
def test_a_recursive_rm_is_refused_however_its_flag_is_spelled(text, tier) -> None:
    verdict = ActionRiskClassifier().classify({"type": "enter_text", "name": "Field", "text_value": text})
    assert (verdict.tier, verdict.allowed) == (tier, False)


@pytest.mark.parametrize(
    "text",
    ["rm notes.txt", "rm -f build/out.log", "rm -i file-r", "rm --force a; ls -R /tmp", "confirm -r"],
)
def test_rm_that_does_not_recurse_is_not_a_recursive_rm(text) -> None:
    verdict = ActionRiskClassifier().classify({"type": "enter_text", "name": "Field", "text_value": text})
    assert verdict.allowed is True


def test_text_value_and_launch_args_cannot_bypass_containment() -> None:
    classifier = ActionRiskClassifier()

    text_verdict = classifier.classify({
        "type": "enter_text",
        "text_value": "mkfs.ext4 /dev/sda1",
    })
    assert text_verdict.tier == RiskTier.PROHIBITED
    assert text_verdict.allowed is False

    launch_verdict = classifier.classify({
        "type": "launch",
        "exe": "bash",
        "args": ["-lc", "shutdown -h now"],
    })
    assert launch_verdict.tier == RiskTier.PROHIBITED
    assert launch_verdict.allowed is False

def test_nested_activation_target_cannot_bypass_containment() -> None:
    classifier = ActionRiskClassifier()
    action = {
        "type": "activate",
        "target": {
            "kind": "shell_file",
            "path": r"C:\run-owned\sudo rm -rf payload.txt",
            "verb": "open",
            "association_fingerprint": "a" * 64,
        },
    }

    verdict = classifier.classify(action)

    assert verdict.tier == RiskTier.HIGH
    assert verdict.allowed is False
    assert verdict.requires_approval is True



def test_prohibited_actions_rejected_unconditionally() -> None:
    """Verify prohibited disk format and root wipe actions are Tier 4 and rejected."""
    classifier = ActionRiskClassifier()

    verdict = classifier.classify(
        {"type": "type", "text": "mkfs.ext4 /dev/sda1"},
        approval_token="token1234567890123456",  # Tier 4 is unconditional
    )
    assert verdict.tier == RiskTier.PROHIBITED
    assert verdict.allowed is False
    assert verdict.requires_approval is True
    assert "prohibited" in verdict.reason.lower()


@pytest.mark.parametrize("action", [
    {"type": "click", "name": "Delete rule"},
    {"type": "toggle", "name": "Purge on exit", "role": "checkbox"},
    {"type": "click", "automation_id": "btnDeleteRule"},
    {"type": "click", "query": {"automation_id": "purge-cache"}},
    {"type": "click", "query": {"label_text": "Remove after"}},
    {"type": "click_text", "text": "Delete rule"},
    {"type": "click_text", "ocr_text": "Factory reset"},
    {"type": "invoke_menu_item", "path": ["Edit", "Delete all"]},
    {"type": "invoke_menu_item", "value": "Purge"},
    {"type": "select_option", "name": "Action", "value": "Format disk"},
])
def test_every_name_a_request_gives_its_control_is_read(action) -> None:
    verdict = ActionRiskClassifier().classify(action)
    assert verdict.tier == RiskTier.HIGH
    assert verdict.rule_id == "RULE_HIGH_RISK_TARGET"
    assert verdict.allowed is False


@pytest.mark.parametrize("action", [
    {"type": "type", "text": "please delete the old format"},
    {"type": "enter_text", "name": "Notes", "text_value": "remove the purge note"},
    {"type": "set_text", "name": "Notes", "text": "drop this line"},
    {"type": "assert_text", "text": "Delete rule"},
    {"type": "invoke_menu_item", "path": ["Format", "Bold"]},
    {"type": "find_window", "title": "Delete me.txt - Text Editor"},
    {"type": "click", "coords": [5, 5]},
])
def test_content_and_the_way_to_a_control_are_not_its_name(action) -> None:
    """Text to enter or compare, the menus on the way to an item, a window's
    title and a bare point say nothing about the control acted on."""
    verdict = ActionRiskClassifier().classify(action)
    assert verdict.tier < RiskTier.HIGH
    assert verdict.allowed is True


def test_a_data_target_is_not_matched_against_the_words_and_typed_text_still_is() -> None:
    classifier = ActionRiskClassifier()
    row = "ENG-PRIVESC-001; High; Privilege Escalation"

    assert classifier.classify({"type": "click"}, target_name=row).tier == RiskTier.HIGH
    selected = classifier.classify({"type": "click"}, target_name=row, target_kind="data")
    assert selected.tier == RiskTier.LOW
    assert selected.allowed is True

    typed = classifier.classify(
        {"type": "type", "text": "sudo ls"}, target_name="Notes", target_kind="data"
    )
    assert typed.tier == RiskTier.HIGH
    assert typed.allowed is False
