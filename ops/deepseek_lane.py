#!/usr/bin/env python3
"""One real-model lane: DeepSeek V4 Flash driving the tool through the round's MCP proxy.

The model is called on DeepSeek's OpenAI-compatible endpoint directly, with
no agent harness in between. Each request therefore carries only the round's
system prompt, the task, the tool descriptions and the replies the tool gave,
so the tokens a lane uses are a measure of the tool, not of a harness.

A total token cap is enforced BEFORE every request: the tokens already billed
plus an upper bound on the next prompt plus the full output allowance must fit
under it, or the lane stops without sending. The prompt bound is one token per
byte of the request, except that a request extending the previous one byte for
byte is charged the previous request's billed input plus one token per new
byte, plus a fixed reserve for message framing. Every token counts against the
cap, cached input and reasoning included.

``fresh_pair_round.py --model deepseek/deepseek-v4-flash --token-cap N`` runs
this lane; it is not meant to be started on its own.
"""
from __future__ import annotations

from http.client import HTTPSConnection
import json
from pathlib import Path
import ssl
import subprocess
import time
from typing import Any, Callable, Mapping, Sequence

#: The lane selector, spelled as OMP spells the model.
MODEL = "deepseek/deepseek-v4-flash"
WIRE_MODEL = "deepseek-v4-flash"
HOST = "api.deepseek.com"
PATH = "/chat/completions"
REASONING_EFFORT = "high"
#: Output allowance per request; reasoning counts against it. At high
#: effort 2,048 was spent on reasoning alone and cut a turn off mid-thought.
MAX_OUTPUT_TOKENS = 8192
#: Tokens reserved on every request for role and tool-call framing.
FRAMING_RESERVE = 1024

Send = Callable[[bytes, bytes], tuple[int, dict[str, Any]]]


class BudgetStop(Exception):
    """The next request could exceed the total token cap; nothing was sent."""


def encoded(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


class TokenBudget:
    """Cumulative tokens billed in one lane, checked before each request."""

    def __init__(self, cap: int) -> None:
        if cap <= 0:
            raise ValueError("token cap must be positive")
        self.cap = cap
        self.spent = 0
        self._previous: tuple[bytes, list[bytes], int] | None = None

    def quote(self, body: Mapping[str, Any]) -> int:
        """An upper bound on the prompt tokens of ``body``."""
        tools = encoded(body.get("tools") or [])
        messages = [encoded(message) for message in body["messages"]]
        if self._previous is not None:
            previous_tools, previous_messages, billed_input = self._previous
            if tools == previous_tools and messages[: len(previous_messages)] == previous_messages:
                added = sum(len(message) for message in messages[len(previous_messages):])
                return billed_input + added + FRAMING_RESERVE
        return len(encoded(body)) + FRAMING_RESERVE

    def admit(self, body: Mapping[str, Any]) -> int:
        """Return the prompt reservation, or raise BudgetStop before anything is sent."""
        prompt = self.quote(body)
        output = int(body["max_tokens"])
        if self.spent + prompt + output > self.cap:
            raise BudgetStop(
                f"{self.spent} spent + {prompt} prompt reserve + {output} output reserve "
                f"> {self.cap}"
            )
        return prompt

    def settle(self, body: Mapping[str, Any], reserved: int, usage: Any) -> None:
        """Charge what the provider billed; an unmetered request keeps its whole reservation."""
        prompt = usage.get("prompt_tokens") if isinstance(usage, dict) else None
        completion = usage.get("completion_tokens") if isinstance(usage, dict) else None
        if isinstance(prompt, int) and isinstance(completion, int):
            self.spent += prompt + completion
            self._previous = (
                encoded(body.get("tools") or []),
                [encoded(message) for message in body["messages"]],
                prompt,
            )
        else:
            self.spent += reserved + int(body["max_tokens"])
            self._previous = None


#: How a save-copy run on this lane is billed, the medians of the sixty runs
#: on 559fc0ed: the first prompt (system prompt, task and tool list), what
#: each later prompt adds (the previous reasoning, call and reply), and the
#: output of one request, reasoning included.
FIRST_PROMPT_TOKENS = 7_123
PROMPT_GROWTH_TOKENS = 1_050
COMPLETION_TOKENS = 310


def requests_within(cap: int) -> int:
    """How many requests ``cap`` admits in a typical save-copy run.

    Every request re-sends the conversation, so each prompt is one reply
    longer than the last, and ``TokenBudget.admit`` holds back the next
    prompt and a full output allowance. With the medians above this gives
    24 at 500,000 and 31 at 750,000, the medians at which those sets were
    stopped; runs whose replies ran longer or shorter stopped up to 2 either
    side.
    """
    spent = requests = 0
    prompt = FIRST_PROMPT_TOKENS
    while spent + prompt + FRAMING_RESERVE + MAX_OUTPUT_TOKENS <= cap:
        spent += prompt + COMPLETION_TOKENS
        prompt += PROMPT_GROWTH_TOKENS
        requests += 1
    return requests


def credential() -> bytes:
    """The DeepSeek API key, from OMP's own token command; never logged or put in a prompt."""
    result = subprocess.run(
        ["omp", "token", "deepseek"], cwd="/", stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=False,
    )
    key = result.stdout.strip()
    if result.returncode or not key.startswith(b"sk-") or not all(32 < c < 127 for c in key):
        raise RuntimeError("OMP did not supply a DeepSeek API key; nothing was sent")
    return key


def post(payload: bytes, key: bytes) -> tuple[int, dict[str, Any]]:
    """One non-streaming request, no retry."""
    connection = HTTPSConnection(HOST, 443, timeout=180, context=ssl.create_default_context())
    try:
        connection.request("POST", PATH, body=payload, headers={
            "Authorization": "Bearer " + key.decode(),
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
        response = connection.getresponse()
        data = response.read()
    finally:
        connection.close()
    try:
        info = json.loads(data)
    except ValueError:
        info = {"error": {"message": data[:500].decode(errors="replace")}}
    return response.status, info if isinstance(info, dict) else {"error": {"message": str(info)}}


def tool_definitions(listed: Sequence[Mapping[str, Any]], allowed: Sequence[str]) -> list[dict[str, Any]]:
    """The allowed MCP tools, as OpenAI-style function definitions."""
    return [
        {"type": "function", "function": {
            "name": tool["name"],
            "description": tool.get("description") or "",
            "parameters": tool.get("inputSchema") or {"type": "object", "properties": {}},
        }}
        for tool in listed if tool.get("name") in allowed
    ]


def _append(path: Path, row: Mapping[str, Any]) -> None:
    with path.open("a") as handle:
        handle.write(json.dumps(row) + "\n")


def drive(
    client: Any, *, task: str, system_prompt: str, allowed_tools: Sequence[str],
    lane_root: Path, token_cap: int, max_requests: int, deadline: float,
    preflight: bool = False, send: Send = post, key_source: Callable[[], bytes] = credential,
) -> dict[str, Any]:
    """Let the model work the task through ``client`` until it answers or a limit stops it.

    ``client`` is the round's MCP connection (``call``, ``last_text``,
    ``_rpc``). The lane writes ``agent-output.jsonl`` as assistant rows the
    round's scorers read, ``deepseek-requests.jsonl`` with one row per request
    (reservation, billed usage, served model; never the key), and
    ``agent/process-result.json`` with the status that says who stopped it.
    """
    listed = client._rpc("tools/list", {}).get("result", {}).get("tools", [])
    tools = tool_definitions(listed, allowed_tools)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": task},
    ]
    budget = TokenBudget(token_cap)
    transcript = lane_root / "agent-output.jsonl"
    requests_log = lane_root / "deepseek-requests.jsonl"
    transcript.write_text("")
    requests_log.write_text("")
    usage_total = {"prompt_tokens": 0, "completion_tokens": 0,
                   "prompt_cache_hit_tokens": 0, "prompt_cache_miss_tokens": 0}
    served: list[str] = []
    outcome: dict[str, Any] = {"model": MODEL, "wire_model": WIRE_MODEL, "token_cap": token_cap,
                               "reasoning_effort": REASONING_EFFORT, "tools": len(tools)}
    key = b""
    requests = 0
    status = "request_cap"
    try:
        while requests < max_requests:
            if time.monotonic() >= deadline:
                status = "deadline_exceeded"
                break
            body = {
                "model": WIRE_MODEL, "messages": messages, "tools": tools,
                "max_tokens": MAX_OUTPUT_TOKENS, "reasoning_effort": REASONING_EFFORT,
                "thinking": {"type": "enabled"}, "stream": False,
            }
            try:
                reserved = budget.admit(body)
            except BudgetStop as stop:
                outcome["budget_stop"] = {"before_request": requests + 1, "reason": str(stop)}
                status = "token_budget_stop"
                break
            payload = encoded(body)
            if preflight:
                status = "preflight_admitted_no_model_request"
                outcome["first_request"] = {"bytes": len(payload), "prompt_reserved": reserved,
                                            "tool_schema_bytes": len(encoded(tools))}
                break
            if not key:
                key = key_source()
            if key in payload:
                raise RuntimeError("the API key appeared in a request body; nothing was sent")
            requests += 1
            started = time.monotonic()
            try:
                code, info = send(payload, key)
            except OSError as error:
                status = "provider_transport_error"
                _append(requests_log, {"request": requests, "error": type(error).__name__})
                break
            usage = info.get("usage") if code == 200 else None
            budget.settle(body, reserved, usage)
            row = {"request": requests, "status": code, "bytes": len(payload),
                   "prompt_reserved": reserved, "spent_after": budget.spent,
                   "seconds": round(time.monotonic() - started, 3),
                   "served_model": info.get("model"), "usage": usage}
            if code != 200:
                row["error"] = info.get("error")
                _append(requests_log, row)
                status = "provider_refused"
                break
            choice = (info.get("choices") or [{}])[0]
            message = choice.get("message") or {}
            row["finish_reason"] = choice.get("finish_reason")
            _append(requests_log, row)
            if isinstance(usage, dict):
                for field in usage_total:
                    usage_total[field] += int(usage.get(field) or 0)
            name = info.get("model")
            if isinstance(name, str) and name and name not in served:
                served.append(name)
            calls = message.get("tool_calls") or []
            blocks: list[dict[str, Any]] = []
            if message.get("reasoning_content"):
                blocks.append({"type": "thinking", "thinking": message["reasoning_content"]})
            if message.get("content"):
                blocks.append({"type": "text", "text": message["content"]})
            for call in calls:
                blocks.append({"type": "tool_use", "id": call.get("id"),
                               "name": (call.get("function") or {}).get("name"),
                               "input": (call.get("function") or {}).get("arguments")})
            _append(transcript, {"type": "assistant", "message": {
                "role": "assistant", "model": name, "content": blocks}})
            assistant: dict[str, Any] = {"role": "assistant", "content": message.get("content") or ""}
            if message.get("reasoning_content"):
                assistant["reasoning_content"] = message["reasoning_content"]
            if calls:
                assistant["tool_calls"] = calls
            messages.append(assistant)
            if not calls:
                status = "completed" if choice.get("finish_reason") == "stop" else "model_stopped"
                break
            for call in calls:
                function = call.get("function") or {}
                tool = function.get("name")
                try:
                    arguments = json.loads(function.get("arguments") or "{}")
                except ValueError:
                    arguments = None
                if tool not in allowed_tools:
                    text = json.dumps({"status": "error", "error": f"unknown tool {tool!r}"})
                elif not isinstance(arguments, dict):
                    text = json.dumps({"status": "error", "error": "tool arguments are not a JSON object"})
                else:
                    payload_reply = client.call(tool, arguments, default_mode=False)
                    text = client.last_text if client.last_text is not None else json.dumps(payload_reply)
                    if tool == "close" and isinstance(payload_reply, dict) and payload_reply.get("closing") is True:
                        # A fact beside the stop, never a verdict: whether
                        # the reply beside it was the report is the task
                        # scorer's to judge, from the transcript.
                        outcome["session_closed_by_model"] = True
                messages.append({"role": "tool", "tool_call_id": call.get("id"), "content": text})
    except Exception as error:
        status = "harness_error"
        outcome["error"] = f"{type(error).__name__}: {error}"
    finally:
        key = b""
    outcome.update({
        "status": status, "requests": requests, "tokens_billed": budget.spent,
        "usage": usage_total, "served_models": served,
    })
    agent = lane_root / "agent"
    agent.mkdir(exist_ok=True)
    (agent / "process-result.json").write_text(json.dumps({
        "status": status, "return_code": 0 if status == "completed" else 1,
        "admission": {"dispatched_requests": requests}, "lane": outcome,
    }, indent=2) + "\n")
    return outcome
