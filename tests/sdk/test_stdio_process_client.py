"""Contract tests for the private child-process JSONL client."""

from __future__ import annotations

import sys

import pytest

from src.sdk.contracts import Request, Transport
from src.sdk.stdio_process_client import StdioProcessClient


_CHILD = r'''
import json
import sys

commands = ["hello", "status", "fail", "close"]
print(json.dumps({
    "event": "ready",
    "ok": True,
    "protocol": 10,
    "result": {
        "status": {"protocol": 10, "commands": commands, "attached": False},
        "observation": None,
    },
}), flush=True)
for raw in sys.stdin:
    request = json.loads(raw)
    command = request.get("command")
    request_id = request.get("id", "")
    if command == "hello":
        result = {
            "status": "ok",
            "protocol": 10,
            "min_client_protocol": 1,
            "commands": commands,
        }
        response = {"id": request_id, "ok": True, "protocol": 10, "result": result}
    elif command == "fail":
        response = {
            "id": request_id,
            "ok": False,
            "protocol": 10,
            "error": {"type": "ActionFailed", "message": "expected failure"},
            "result": {"status": "action_failed", "outcome": "not_applied"},
        }
    else:
        response = {
            "id": request_id,
            "ok": True,
            "protocol": 10,
            "result": {"status": "ok", "command": command},
        }
    print(json.dumps(response), flush=True)
    if command == "close":
        break
'''


def _client() -> StdioProcessClient:
    return StdioProcessClient(
        [sys.executable, "-u", "-c", _CHILD],
        startup_timeout=5.0,
        request_timeout=5.0,
    )


def test_start_consumes_ready_and_exposes_initial_status():
    client = _client()
    try:
        ready = client.start()
        assert ready["event"] == "ready"
        assert client.protocol == 10
        assert client.initial_status == {
            "protocol": 10,
            "commands": ["hello", "status", "fail", "close"],
            "attached": False,
        }
        assert client.closed is False
    finally:
        client.close()
    assert client.closed is True
    assert client.returncode == 0


def test_hello_and_successful_request_use_typed_stdio_contract():
    client = _client()
    try:
        client.start()
        caps = client.hello(10)
        assert caps.protocol_version == 10
        assert caps.min_client_protocol == 1
        assert caps.transports == (Transport.STDIO.value,)

        response = client.process(Request(command="status", id=17))
        assert response.ok is True
        assert response.request_id == 17
        assert response.result == {"status": "ok", "command": "status"}
        assert response.transport == Transport.STDIO.value
    finally:
        client.close()


def test_error_result_is_retained_as_typed_error_details():
    client = _client()
    try:
        client.start()
        response = client.process(Request(command="fail", id="f1"))
        assert response.ok is False
        assert response.error is not None
        assert response.error.type == "ActionFailed"
        assert response.error.message == "expected failure"
        assert response.error.details == {
            "status": "action_failed",
            "outcome": "not_applied",
        }
    finally:
        client.close()


def test_explicit_close_response_is_not_redispatched_during_cleanup():
    client = _client()
    client.start()
    response = client.process(Request(command="close"))
    assert response.ok is True
    with pytest.raises(ConnectionError, match="protocol is closed"):
        client.process(Request(command="status"))
    client.close()
    assert client.returncode == 0
    with pytest.raises(RuntimeError, match="cannot be restarted"):
        client.start()


def test_invalid_ready_frame_fails_closed_and_reaps_child():
    client = StdioProcessClient(
        [sys.executable, "-u", "-c", "print('not-json', flush=True)"],
        startup_timeout=5.0,
        request_timeout=5.0,
    )
    with pytest.raises(ConnectionError, match="malformed JSON"):
        client.start()
    assert client.closed is True


def test_constructor_rejects_shell_like_empty_argv_items():
    with pytest.raises(ValueError, match="non-empty"):
        StdioProcessClient([sys.executable, ""])


def test_timeout_poisons_transport_and_reaps_child():
    child = r'''
import json
import sys
import time
ready = {
    "event": "ready",
    "ok": True,
    "protocol": 10,
    "result": {"status": {"commands": ["status"]}},
}
print(json.dumps(ready), flush=True)
for raw in sys.stdin:
    time.sleep(10)
'''
    client = StdioProcessClient(
        [sys.executable, "-u", "-c", child],
        startup_timeout=5.0,
        request_timeout=0.05,
    )
    client.start()
    with pytest.raises(TimeoutError, match="did not answer"):
        client.process(Request(command="status", id="late"))
    assert client.closed is True
    with pytest.raises(ConnectionError, match="protocol is closed"):
        client.process(Request(command="status", id="next"))


def test_response_id_mismatch_fails_closed():
    child = r'''
import json
import sys
ready = {
    "event": "ready",
    "ok": True,
    "protocol": 10,
    "result": {"status": {"commands": ["status"]}},
}
print(json.dumps(ready), flush=True)
for raw in sys.stdin:
    response = {
        "id": "wrong",
        "ok": True,
        "protocol": 10,
        "result": {"status": "ok"},
    }
    print(json.dumps(response), flush=True)
'''
    client = StdioProcessClient(
        [sys.executable, "-u", "-c", child],
        startup_timeout=5.0,
        request_timeout=5.0,
    )
    client.start()
    with pytest.raises(ConnectionError, match="id mismatch"):
        client.process(Request(command="status", id="expected"))
    assert client.closed is True
