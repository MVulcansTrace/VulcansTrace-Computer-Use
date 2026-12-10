"""An operator approves one refused action by id, and it passes once."""

from __future__ import annotations

import json

import pytest

from src import cli
from src.safety import ActionRiskClassifier, RiskTier, approvals
from src.safety.approvals import (
    GRANT_SECONDS,
    PENDING_SECONDS,
    ApprovalError,
    ApprovalStore,
    classify_with_operator_approval,
)

DELETE = {"type": "click", "query": {"name": "Delete System Rule"}}
OTHER = {"type": "click", "query": {"name": "Delete Everything"}}


@pytest.fixture
def store(tmp_path) -> ApprovalStore:
    return ApprovalStore(tmp_path / "approvals")


def _classify(store, action=DELETE, classifier=None, **options):
    return classify_with_operator_approval(
        classifier or ActionRiskClassifier(), store, dict(action), **options
    )


def _refused(store, action=DELETE, **options) -> dict:
    verdict, request = _classify(store, action, **options)
    assert verdict.allowed is False
    assert request is not None
    return request


def _allowed(store, action=DELETE, **options) -> bool:
    verdict, request = _classify(store, action, **options)
    assert request is None or not verdict.allowed
    return verdict.allowed


def test_a_refused_action_waits_for_the_operator_and_passes_once_approved(store):
    request = _refused(store)

    (row,) = store.pending()
    assert row["id"] == request["id"]
    assert row["action"] == DELETE
    assert row["rule_id"] == "RULE_HIGH_RISK_TARGET"
    assert row["approved"] is False

    receipt = store.grant(request["id"])
    assert receipt["approved"] == request["id"]
    assert receipt["action"] == DELETE
    assert store.pending()[0]["approved"] is True

    assert _allowed(store) is True
    # One approval, one action: the same call is refused again, and asks again.
    again = _refused(store)
    assert again["id"] == request["id"]
    assert store.pending()[0]["approved"] is False


def test_an_approval_admits_only_the_action_it_names(store):
    request, other = _refused(store), _refused(store, OTHER)
    assert request["id"] != other["id"]
    store.grant(request["id"])

    _refused(store, OTHER)
    _refused(store, {**DELETE, "button": "right"})
    assert _allowed(store) is True


def test_one_classifier_s_approval_is_not_tied_to_that_classifier(store):
    """The approval belongs to the output directory: a session started
    after it (a one-shot ``act``, a restarted server) still finds it."""
    request = _refused(store, classifier=ActionRiskClassifier())
    store.grant(request["id"])
    assert _allowed(store, classifier=ActionRiskClassifier()) is True


def test_a_preflight_leaves_the_approval_for_the_call_that_acts(store):
    store.grant(_refused(store, consume=False)["id"])

    assert _allowed(store, consume=False) is True
    assert _allowed(store, consume=False) is True
    assert _allowed(store) is True
    _refused(store)


def test_an_approval_that_is_not_used_in_time_expires(store, monkeypatch):
    clock = [1_000_000.0]
    monkeypatch.setattr(approvals.time, "time", lambda: clock[0])
    store.grant(_refused(store)["id"], ttl_seconds=30)

    clock[0] += 31
    _refused(store)


def test_a_request_that_is_not_approved_in_time_expires(store, monkeypatch):
    clock = [1_000_000.0]
    monkeypatch.setattr(approvals.time, "time", lambda: clock[0])
    request = _refused(store)

    clock[0] += PENDING_SECONDS + 1
    assert store.pending() == []
    with pytest.raises(ApprovalError, match="expired"):
        store.grant(request["id"])
    assert _allowed(store) is False


@pytest.mark.parametrize("approval_id", ["0123456789ab", "../granted/x", "", "a b"])
def test_an_id_no_request_carries_cannot_be_approved(store, approval_id):
    _refused(store)
    with pytest.raises(ApprovalError, match="no pending request"):
        store.grant(approval_id)


@pytest.mark.parametrize("ttl", [0, -5, float("inf"), float("nan")])
def test_an_approval_needs_a_real_lifetime(store, ttl):
    request = _refused(store)
    with pytest.raises(ApprovalError, match="ttl"):
        store.grant(request["id"], ttl_seconds=ttl)
    assert _allowed(store) is False


def test_a_grant_file_that_names_another_action_admits_nothing(store, tmp_path):
    """The id is only the head of the fingerprint: a file under the right
    name that holds a different fingerprint is not this action's approval."""
    request = _refused(store)
    granted = tmp_path / "approvals" / "granted"
    granted.mkdir(parents=True)
    forged = granted / f"{request['id']}.json"
    forged.write_text(json.dumps({
        "id": request["id"],
        "fingerprint": ActionRiskClassifier.action_fingerprint(OTHER),
        "expires_at": approvals.time.time() + GRANT_SECONDS,
    }))

    _refused(store)
    assert not forged.exists()


@pytest.mark.parametrize("content", ["", "not json", "[]", '{"fingerprint": 7}'])
def test_an_unreadable_grant_file_admits_nothing(store, tmp_path, content):
    request = _refused(store)
    granted = tmp_path / "approvals" / "granted"
    granted.mkdir(parents=True)
    (granted / f"{request['id']}.json").write_text(content)
    _refused(store)


def test_a_prohibited_action_is_never_offered_for_approval(store, tmp_path):
    verdict, request = _classify(store, {"type": "type", "text": "mkfs.ext4 /dev/sda1"})
    assert verdict.tier == RiskTier.PROHIBITED and verdict.allowed is False
    assert request is None
    assert not (tmp_path / "approvals").exists()


def test_an_allowed_action_writes_nothing(store, tmp_path):
    assert _allowed(store, {"type": "click", "query": {"name": "Submit"}}) is True
    assert not (tmp_path / "approvals").exists()


def test_the_request_shows_long_text_cut_short_and_never_a_token(store):
    text = "sudo " + "x" * 500
    _refused(store, {"type": "type", "text": text, "approval_token": "not-a-real-grant-0000"})
    (row,) = store.pending()
    assert "approval_token" not in row["action"]
    assert row["action"]["text"].startswith("sudo xxx")
    assert len(row["action"]["text"]) < 260
    assert "505 characters" in row["action"]["text"]


def test_every_step_is_written_to_the_log_in_order(store, tmp_path):
    request = _refused(store)
    store.grant(request["id"])
    assert _allowed(store) is True
    lines = (tmp_path / "approvals" / "log.jsonl").read_text().splitlines()
    assert [json.loads(line)["event"] for line in lines] == ["requested", "granted", "consumed"]
    assert {json.loads(line)["id"] for line in lines} == {request["id"]}


def test_old_requests_are_dropped_beyond_the_cap(store, monkeypatch):
    monkeypatch.setattr(approvals, "_MAX_PENDING", 3)
    ids = [
        _refused(store, {"type": "click", "query": {"name": f"Delete rule {index}"}})["id"]
        for index in range(5)
    ]
    assert [row["id"] for row in store.pending()] == ids[-3:]


@pytest.mark.parametrize("action", [
    {"type": "type", "text": "vtcu approve 0123456789ab --output state/"},
    {"type": "type", "text": "python -m src approve 0123456789ab -o state"},
    {"type": "type", "text_value": ".venv/bin/vtcu  APPROVE 0123456789ab"},
    {"type": "launch", "exe": "/usr/bin/vtcu", "args": ["approve", "0123456789ab"]},
    {"type": "type", "text": "cp /tmp/x state/approvals/granted/0123456789ab.json"},
])
def test_the_tool_never_types_or_launches_its_own_approval(store, action):
    verdict, request = _classify(store, action)
    assert verdict.tier == RiskTier.PROHIBITED
    assert verdict.allowed is False and request is None


def test_the_command_lists_what_waits_and_approves_by_id(tmp_path, capsys):
    output = tmp_path / "session"
    store = ApprovalStore(output / "approvals")
    assert cli.main(["approve", "--output", str(output)]) == 0
    assert json.loads(capsys.readouterr().out) == {"pending": []}

    request = _refused(store)
    assert cli.main(["approve", "--output", str(output)]) == 0
    (row,) = json.loads(capsys.readouterr().out)["pending"]
    assert row["id"] == request["id"] and row["target_name"] is None
    assert row["action"] == DELETE

    assert cli.main(["approve", request["id"], "--output", str(output), "--ttl", "45"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["approved"] == request["id"] and receipt["expires_in"] == 45
    assert _allowed(store) is True


def test_the_command_fails_for_an_id_that_is_not_waiting(tmp_path, capsys):
    assert cli.main(["approve", "0123456789ab", "--output", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "no pending request" in captured.err
