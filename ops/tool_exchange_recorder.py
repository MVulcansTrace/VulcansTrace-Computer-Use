#!/usr/bin/env python3
"""Transparent MCP stdio proxy that records every tool exchange.

Sits between an agent (or the scripted control driver) and the MCP server
under test. Every line is forwarded unchanged in both directions; each
``tools/call`` request and its response is appended to a JSONL log as one row
(turn, tool, request arguments, decoded response, wire bytes, elapsed time).
The control lane reads that log to score a round.

Usage:
    tool_exchange_recorder.py --log tool-exchange.jsonl \
        --underlying-command-json '["python", "-m", "src", "mcp"]'
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO


def _terminate_process(process: subprocess.Popen[Any] | None) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=10)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)


def extract_tool_result_data(response: Any) -> Any:
    """Extract inner tool result payload from MCP envelope or raw object."""
    if isinstance(response, Mapping):
        content = response.get("content")
        if isinstance(content, Sequence) and not isinstance(content, (str, bytes)):
            for item in content:
                if isinstance(item, Mapping) and item.get("type") == "text":
                    text = item.get("text")
                    if isinstance(text, str):
                        try:
                            return json.loads(text)
                        except json.JSONDecodeError:
                            return {"text": text}
        if "result" in response and isinstance(response.get("result"), Mapping):
            return extract_tool_result_data(response["result"])
        return dict(response)
    if isinstance(response, str):
        try:
            return json.loads(response)
        except json.JSONDecodeError:
            return {"text": response}
    return response


def serve_proxy(
    *,
    command: Sequence[str],
    log_path: Path,
    input_stream: TextIO = sys.stdin,
    output_stream: TextIO = sys.stdout,
    strip_pythonpath: bool = False,
) -> int:
    """Serve transparent MCP proxy recording every tool exchange."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    if strip_pythonpath:
        env.pop("PYTHONPATH", None)
    process = subprocess.Popen(
        list(command),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        env=env,
        start_new_session=True,
    )
    turn_counter = 0
    pending_tool_calls: dict[Any, dict[str, Any]] = {}
    try:
        if process.stdin is None or process.stdout is None:
            raise RuntimeError("Underlying MCP stdio pipes unavailable")
        for request_line in input_stream:
            try:
                request = json.loads(request_line)
            except Exception:
                continue
            process.stdin.write(request_line)
            process.stdin.flush()
            if not isinstance(request, dict) or "id" not in request:
                continue
            req_id = request["id"]
            method = request.get("method")
            if method == "tools/call":
                turn_counter += 1
                params = request.get("params") or {}
                tool_name = str(params.get("name", ""))
                clean_tool = tool_name.removeprefix("mcp__vtcu__")
                arguments = params.get("arguments") or {}
                pending_tool_calls[req_id] = {
                    "turn": turn_counter,
                    "tool": clean_tool,
                    "request": arguments,
                    "started": time.monotonic(),
                }
            while True:
                source_line = process.stdout.readline()
                if not source_line:
                    return process.poll() or 0
                try:
                    source = json.loads(source_line)
                except Exception:
                    output_stream.write(source_line)
                    output_stream.flush()
                    continue
                if isinstance(source, dict) and source.get("id") == req_id:
                    if req_id in pending_tool_calls:
                        pending = pending_tool_calls.pop(req_id)
                        elapsed_ms = round(
                            (time.monotonic() - pending["started"]) * 1000, 2
                        )
                        result = source.get("result")
                        resp_data = extract_tool_result_data(result)
                        entry = {
                            "turn": pending["turn"],
                            "tool": pending["tool"],
                            "request": pending["request"],
                            "response": resp_data,
                            # The projected response omits MCP image blocks.
                            # Count the actual forwarded UTF-8 frame as well.
                            "response_wire_bytes": len(source_line.encode("utf-8")),
                            "image_base64_bytes": sum(
                                len(item["data"])
                                for item in (
                                    result.get("content", [])
                                    if isinstance(result, dict)
                                    and isinstance(result.get("content"), list)
                                    else []
                                )
                                if isinstance(item, dict)
                                and item.get("type") == "image"
                                and isinstance(item.get("data"), str)
                            ),
                            "elapsed_ms": elapsed_ms,
                        }
                        with log_path.open("a", encoding="utf-8") as f:
                            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
                    output_stream.write(source_line)
                    output_stream.flush()
                    break
                else:
                    output_stream.write(source_line)
                    output_stream.flush()
        process.stdin.close()
        return process.wait(timeout=30)
    finally:
        _terminate_process(process)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--log",
        type=Path,
        required=True,
        help="Path to tool exchange log file",
    )
    parser.add_argument(
        "--underlying-command-json",
        type=str,
        required=True,
        help="JSON-encoded underlying MCP command sequence",
    )
    parser.add_argument(
        "--strip-pythonpath",
        action="store_true",
        help="Do not pass PYTHONPATH to the underlying MCP (installed-wheel runs)",
    )
    args = parser.parse_args(argv)
    return serve_proxy(
        command=json.loads(args.underlying_command_json),
        log_path=args.log,
        strip_pythonpath=args.strip_pythonpath,
    )


if __name__ == "__main__":
    raise SystemExit(main())
