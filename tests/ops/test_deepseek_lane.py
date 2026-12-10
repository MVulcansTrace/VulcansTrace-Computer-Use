"""The DeepSeek lane: what it sends, what it charges, and when it stops."""
from __future__ import annotations

import json
from pathlib import Path
import time

import pytest

from ops import deepseek_lane
from ops.deepseek_lane import FRAMING_RESERVE, MAX_OUTPUT_TOKENS, TokenBudget, drive, encoded
from ops.fresh_pair_round import lane_stop_owner, served_models
from ops.fresh_pair_tasks import REVISED_LINE, _lane_report

TOOLS = [
    {"name": "windows", "description": "List windows.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "type", "description": "Type text.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "compositor_click", "description": "Not offered.", "inputSchema": {"type": "object"}},
    {"name": "close", "description": "End the session.", "inputSchema": {"type": "object", "properties": {}}},
]


class FakeClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, bool]] = []
        self.last_text: str | None = None

    def _rpc(self, method: str, params: dict) -> dict:
        assert method == "tools/list"
        return {"result": {"tools": TOOLS}}

    def call(self, name: str, arguments: dict, *, default_mode: bool = True) -> dict:
        self.calls.append((name, arguments, default_mode))
        self.last_text = '{"windows": [{"title": "Note"}],  "count": 1}'
        return json.loads(self.last_text)


class ClosingClient(FakeClient):
    """`close` answers as the server does: `closing: true`, or an error."""

    def __init__(self, *, closes: bool = True) -> None:
        super().__init__()
        self.closes = closes

    def call(self, name: str, arguments: dict, *, default_mode: bool = True) -> dict:
        if name != "close":
            return super().call(name, arguments, default_mode=default_mode)
        self.calls.append((name, arguments, default_mode))
        self.last_text = ('{"closing": true}' if self.closes
                          else '{"status": "error", "error": "session_busy"}')
        return json.loads(self.last_text)


def _reply(message: dict, *, prompt: int = 1000, completion: int = 50) -> tuple[int, dict]:
    return 200, {"id": "r", "model": "deepseek-v4-flash",
                 "choices": [{"message": message, "finish_reason": "tool_calls" if message.get("tool_calls") else "stop"}],
                 "usage": {"prompt_tokens": prompt, "completion_tokens": completion,
                           "prompt_cache_hit_tokens": prompt // 2, "prompt_cache_miss_tokens": prompt - prompt // 2}}


def _drive(tmp_path: Path, send, *, cap: int = 90_000, allowed_tools=("windows", "type"), **kw):
    return drive(FakeClient() if "client" not in kw else kw.pop("client"), task="Do the task.",
                 system_prompt="You are a desktop user.", allowed_tools=allowed_tools,
                 lane_root=tmp_path, token_cap=cap, max_requests=10,
                 deadline=time.monotonic() + 60, send=send, key_source=lambda: b"sk-test", **kw)


def test_a_request_that_extends_the_last_is_charged_its_billed_input_plus_the_new_bytes():
    budget = TokenBudget(90_000)
    first = {"messages": [{"role": "user", "content": "x" * 400}], "tools": [{"a": 1}], "max_tokens": 2048}
    assert budget.quote(first) == len(encoded(first)) + FRAMING_RESERVE

    budget.settle(first, budget.admit(first), {"prompt_tokens": 120, "completion_tokens": 30})
    added = {"role": "tool", "tool_call_id": "c1", "content": "y" * 300}
    second = {**first, "messages": [*first["messages"], added]}
    assert budget.spent == 150
    assert budget.quote(second) == 120 + len(encoded(added)) + FRAMING_RESERVE

    rewritten = {**first, "messages": [{"role": "user", "content": "z" * 400}, added]}
    assert budget.quote(rewritten) == len(encoded(rewritten)) + FRAMING_RESERVE


def test_the_cap_stops_the_lane_before_a_request_that_could_exceed_it(tmp_path):
    sent: list[bytes] = []

    def send(payload: bytes, key: bytes):
        sent.append(payload)
        return _reply({"content": "", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "windows", "arguments": "{}"}}]},
            prompt=3000, completion=100)

    # Room for the first request and its billed 3,100 tokens, never for a second.
    outcome = _drive(tmp_path, send, cap=3100 + 3000 + FRAMING_RESERVE + MAX_OUTPUT_TOKENS)

    assert len(sent) == 1, "the second request could exceed the cap and must not be sent"
    assert outcome["status"] == "token_budget_stop"
    assert outcome["tokens_billed"] == 3100
    assert outcome["budget_stop"]["before_request"] == 2
    receipt = json.loads((tmp_path / "agent/process-result.json").read_text())
    assert receipt["status"] == "token_budget_stop"


def test_the_model_works_through_the_tools_and_its_report_is_scored(tmp_path):
    bodies: list[dict] = []
    replies = iter([
        _reply({"content": "", "reasoning_content": "Look first.", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "windows", "arguments": "{}"}}]}),
        _reply({"content": f"The copy reads: {REVISED_LINE}", "reasoning_content": "Done."}),
    ])

    def send(payload: bytes, key: bytes):
        assert b"sk-test" not in payload
        bodies.append(json.loads(payload))
        return next(replies)

    client = FakeClient()
    outcome = _drive(tmp_path, send, client=client)

    assert outcome["status"] == "completed"
    assert client.calls == [("windows", {}, False)], "the model's arguments reach the tool unchanged"
    first = bodies[0]
    assert [t["function"]["name"] for t in first["tools"]] == ["windows", "type"]
    assert (first["model"], first["reasoning_effort"], first["thinking"]) == (
        "deepseek-v4-flash", "high", {"type": "enabled"})
    assistant, tool = bodies[1]["messages"][2:4]
    assert assistant["reasoning_content"] == "Look first."
    assert tool == {"role": "tool", "tool_call_id": "c1", "content": client.last_text}
    assert outcome["tokens_billed"] == 2 * 1050
    assert _lane_report(tmp_path, tmp_path / "agent-output.jsonl", deepseek_lane.MODEL) == (
        f"The copy reads: {REVISED_LINE}")
    assert served_models(tmp_path) == ["deepseek-v4-flash"]


def test_preflight_reads_no_key_and_sends_nothing(tmp_path):
    def refuse(*_args):
        raise AssertionError("preflight must not reach the provider or the credential")

    outcome = drive(FakeClient(), task="Do the task.", system_prompt="s", allowed_tools=("windows",),
                    lane_root=tmp_path, token_cap=90_000, max_requests=10,
                    deadline=time.monotonic() + 60, preflight=True, send=refuse, key_source=refuse)

    assert outcome["status"] == "preflight_admitted_no_model_request"
    assert outcome["requests"] == 0
    assert outcome["first_request"]["prompt_reserved"] > outcome["first_request"]["tool_schema_bytes"]
    assert lane_stop_owner(tmp_path)["owner"] == "harness"


def test_a_provider_refusal_is_owned_by_the_provider(tmp_path):
    outcome = _drive(tmp_path, lambda payload, key: (429, {"error": {"message": "rate limited"}}))

    assert outcome["status"] == "provider_refused"
    assert lane_stop_owner(tmp_path)["owner"] == "provider"
    assert served_models(tmp_path) == []


@pytest.mark.parametrize("arguments", ["not json", "[1]"])
def test_malformed_tool_arguments_are_answered_without_calling_the_tool(tmp_path, arguments):
    replies = iter([
        _reply({"content": "", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "windows", "arguments": arguments}}]}),
        _reply({"content": "stopping"}),
    ])
    bodies: list[dict] = []

    def send(payload: bytes, key: bytes):
        bodies.append(json.loads(payload))
        return next(replies)

    client = FakeClient()
    _drive(tmp_path, send, client=client)

    assert client.calls == []
    assert "not a JSON object" in bodies[1]["messages"][-1]["content"]


_REPORT = f"Reopened the copy and read it:\n{REVISED_LINE}"
#: Room for one 3,100-token reply and never a second request.
_ONE_TURN = 3100 + 3000 + FRAMING_RESERVE + MAX_OUTPUT_TOKENS


def _close_with(text: str) -> tuple[int, dict]:
    return _reply({"content": text, "tool_calls": [
        {"id": "c9", "type": "function", "function": {"name": "close", "arguments": "{}"}}]},
        prompt=3000, completion=100)


def _drive_closing(tmp_path: Path, replies: list, *, cap: int, closes: bool = True):
    bodies: list[dict] = []
    pending = iter(replies)

    def send(payload: bytes, key: bytes):
        bodies.append(json.loads(payload))
        return next(pending)

    client = ClosingClient(closes=closes)
    outcome = _drive(tmp_path, send, cap=cap, client=client, allowed_tools=("windows", "close"))
    receipt = json.loads((tmp_path / "agent/process-result.json").read_text())
    return outcome, receipt, bodies, client


@pytest.mark.parametrize("text", [_REPORT, "Closing the session."], ids=["report", "closing_note"])
def test_at_the_cap_a_close_is_recorded_beside_the_stop_and_the_report_left_to_the_scorer(tmp_path, text):
    """Five runs closed and the cap refused the turn after. The runner knows
    two facts - the session closed, the budget refused the next request -
    and records both; whether the reply beside the close was the report is
    the task scorer's question, so a closing note and a report end alike."""
    outcome, receipt, bodies, client = _drive_closing(tmp_path, [_close_with(text)], cap=_ONE_TURN)

    assert len(bodies) == 1, "nothing is sent past the cap"
    assert client.calls == [("close", {}, False)]
    assert (outcome["status"], receipt["status"]) == ("token_budget_stop", "token_budget_stop")
    assert outcome["session_closed_by_model"] is True
    assert receipt["lane"]["session_closed_by_model"] is True
    assert _lane_report(tmp_path, tmp_path / "agent-output.jsonl", deepseek_lane.MODEL) == text


def test_with_a_turn_to_spare_the_model_still_speaks_after_close(tmp_path):
    """Passing runs put a one-line note beside `close` and the report in the
    next turn; ending on any text beside a close would have failed them."""
    outcome, receipt, bodies, _ = _drive_closing(
        tmp_path, [_close_with("Closing the session."), _reply({"content": _REPORT})], cap=90_000)

    assert len(bodies) == 2
    assert outcome["status"] == "completed" and outcome["session_closed_by_model"] is True
    assert _lane_report(tmp_path, tmp_path / "agent-output.jsonl", deepseek_lane.MODEL) == _REPORT


def test_a_failed_close_is_not_recorded_as_closed_and_reaches_the_model(tmp_path):
    outcome, _, bodies, _ = _drive_closing(
        tmp_path, [_close_with(_REPORT), _reply({"content": _REPORT})], cap=90_000, closes=False)

    assert bodies[1]["messages"][-1] == {
        "role": "tool", "tool_call_id": "c9", "content": '{"status": "error", "error": "session_busy"}'}
    assert outcome["status"] == "completed" and "session_closed_by_model" not in outcome


def test_at_the_cap_a_failed_close_is_only_a_budget_stop(tmp_path):
    outcome, _, _, _ = _drive_closing(tmp_path, [_close_with(_REPORT)], cap=_ONE_TURN, closes=False)

    assert outcome["status"] == "token_budget_stop" and "session_closed_by_model" not in outcome


def test_a_model_with_no_lane_is_refused_before_anything_is_staged(tmp_path, capsys):
    """The round runs the control and DeepSeek only. Any other model used to
    fall through to a command-line transport; now it is refused before a
    fixture is staged, so no lane is spent on a model nothing can drive."""
    from ops.fresh_pair_round import build_parser, run_lane

    code = run_lane(build_parser().parse_args([
        "--output", str(tmp_path), "--lane", "a", "--model", "zai/glm-5.3-flash",
        "--allow-dirty-desktop"]))

    assert code == 2
    assert json.loads(capsys.readouterr().out)["reason"] == "model_unsupported"
    assert not (tmp_path / "a" / "baseline.json").exists()
