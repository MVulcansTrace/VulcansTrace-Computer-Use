"""Linux-safe mission manifest and federated runner contracts."""

from __future__ import annotations

import io
import json
import sys
from typing import Any, Optional

from src.cli import build_parser, cmd_mcp
from src.mcp_server import McpSessionServer
from src.sdk.client import serve_jsonl
from src.sdk.contracts import ErrorPayload, Request, Response, ServerCapabilities, Transport
from src.sdk.federated_client import FederatedDesktopClient
from src.sdk.mission import (
    MISSION_MANIFEST_SCHEMA,
    MISSION_MANIFEST_JSON_SCHEMA,
    MISSION_RECEIPT_SCHEMA,
    MissionRunner,
    MissionManifestValidator,
    project_public_mission_receipt,
)
from src.sdk.navigation_contract import canonical_json_bytes, validate_semantic_handle
from src.sdk.transactional_transfer import ClipboardSnapshot
from ..test_mcp_server import _reference_rpc, _result_payload
from ..test_mcp_target_refs import _make_handle


_CHILD_COMMANDS = (
    "windows",
    "attach",
    "observe",
    "act",
    "status",
    "close",
)


class _MissionChild:
    protocol = 11
    commands = _CHILD_COMMANDS

    def __init__(self, platform: str) -> None:
        self.platform = platform
        self.requests: list[Request] = []
        self.closed = False
        self.done = False
        self.act_outcome = "applied"
        self.raise_command: Optional[str] = None
        identity = "101" if platform == "wslg" else "202"
        key = "window_id" if platform == "wslg" else "hwnd"
        self.desktop_windows = [
            {
                key: identity,
                "title": platform.title(),
                "pid": 10 if platform == "wslg" else 20,
            }
        ]

    def hello(self, client_protocol=None):
        return ServerCapabilities(
            protocol_version=self.protocol,
            min_client_protocol=1,
            commands=self.commands,
            transports=(
                Transport.IN_PROCESS.value
                if self.platform == "wslg"
                else Transport.STDIO.value,
            ),
        )

    def process(self, request: Request) -> Response:
        self.requests.append(request)
        if request.command == self.raise_command:
            raise ConnectionError(f"{self.platform} transport lost")
        if request.command == "windows":
            result: dict[str, Any] = {
                "status": "ok",
                "windows": list(self.desktop_windows),
                "count": len(self.desktop_windows),
            }
        elif request.command == "attach":
            key = "window_id" if self.platform == "wslg" else "hwnd"
            identity = request.args[key]
            result = {
                "status": "ok",
                "attached": True,
                "window": {key: identity, "title": self.platform.title()},
            }
        elif request.command == "act":
            self.done = True
            result = {"status": "ok", "outcome": self.act_outcome}
        elif request.command == "observe":
            result = {"status": "ok", "state": {"done": self.done}}
        elif request.command == "status":
            result = {"status": "ok", "child": self.platform}
        else:
            result = {"status": "ok"}
        return Response(
            ok=True,
            protocol=self.protocol,
            request_id=request.id if request.id is not None else "",
            result=result,
            transport=request.transport,
        )

    def close(self) -> None:
        self.closed = True


class _ClipboardBridge:
    def __init__(self) -> None:
        self.values = {
            "wslg": ClipboardSnapshot(format="text/plain", text="linux-before"),
            "windows": ClipboardSnapshot(format="text/plain", text="windows-before"),
        }

    def read(self, platform: str) -> ClipboardSnapshot:
        return self.values[platform]

    def write(self, platform: str, text: str) -> None:
        self.values[platform] = ClipboardSnapshot(format="text/plain", text=text)

    def clear(self, platform: str) -> None:
        self.values[platform] = ClipboardSnapshot(format="empty")


def _router():
    wslg = _MissionChild("wslg")
    windows = _MissionChild("windows")
    bridge = _ClipboardBridge()
    return (
        FederatedDesktopClient(
            wslg,
            windows,
            clipboard_bridge=bridge,
        ),
        wslg,
        windows,
        bridge,
    )


def _export(step_id: str, name: str, value_type: str) -> dict[str, Any]:
    return {
        "$export": {
            "step_id": step_id,
            "name": name,
            "type": value_type,
        }
    }


def test_submitted_type_requires_mission_postcondition():
    validator = MissionManifestValidator(
        child_commands={"type"},
        federation_commands=set(),
    )
    manifest = {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "submitted-type-proof",
        "budget": {
            "deadline_seconds": 30,
            "max_steps": 1,
            "max_mutations": 1,
        },
        "steps": [
            {
                "step_id": "submit",
                "platform": "wslg",
                "request": {
                    "command": "type",
                    "query": {"name": "Input", "role": "edit"},
                    "text": "run",
                    "submit": {"key": "Return"},
                },
            }
        ],
        "cleanup": [],
    }

    validation = validator.validate(manifest)

    assert validation.valid is False
    assert validation.report["errors"] == [
        {
            "code": "postcondition_required",
            "path": "manifest.steps[0].expect",
            "message": (
                "submitted type requires a mission response postcondition"
            ),
        }
    ]


def test_manifest_json_schema_describes_response_postconditions():
    step_schema = MISSION_MANIFEST_JSON_SCHEMA["$defs"]["step"]
    assert step_schema["properties"]["expect"] == {
        "$ref": "#/$defs/postcondition"
    }
    postcondition = MISSION_MANIFEST_JSON_SCHEMA["$defs"]["postcondition"]
    condition = MISSION_MANIFEST_JSON_SCHEMA["$defs"][
        "postconditionCondition"
    ]
    assert postcondition["additionalProperties"] is False
    assert postcondition["required"] == ["all"]
    assert condition["additionalProperties"] is False
    assert condition["required"] == ["path"]
    assert condition["oneOf"] == [
        {"required": ["equals"]},
        {"required": ["equals_export"]},
        {"required": ["exists"]},
    ]

    validator = MissionManifestValidator(
        child_commands={"type"},
        federation_commands=set(),
    )
    validation = validator.validate(
        {
            "schema": MISSION_MANIFEST_SCHEMA,
            "mission_id": "published-postcondition",
            "budget": {
                "deadline_seconds": 30,
                "max_steps": 1,
                "max_mutations": 1,
            },
            "steps": [
                {
                    "step_id": "submit",
                    "platform": "wslg",
                    "request": {
                        "command": "type",
                        "query": {"name": "Input", "role": "edit"},
                        "text": "run",
                        "submit": {"key": "Return"},
                    },
                    "expect": postcondition["examples"][0],
                }
            ],
            "cleanup": [],
        }
    )

    assert validation.valid is True


def test_export_wait_requires_typed_export_declaration():
    validator = MissionManifestValidator(
        child_commands={"wait_for"},
        federation_commands=set(),
    )
    manifest = {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "export-authority-proof",
        "budget": {
            "deadline_seconds": 30,
            "max_steps": 1,
            "max_mutations": 0,
        },
        "steps": [
            {
                "step_id": "wait-export",
                "platform": "wslg",
                "request": {
                    "command": "wait_for",
                    "expect": {
                        "export_completed": {
                            "path": "/tmp/bundle.json",
                        }
                    },
                },
            }
        ],
        "cleanup": [],
    }

    validation = validator.validate(manifest)

    assert validation.valid is False
    assert validation.report["errors"] == [
        {
            "code": "typed_export_required",
            "path": "manifest.steps[0].exports",
            "message": (
                "export_completed wait requires a typed export declaration"
            ),
        }
    ]


def _verified_manifest() -> dict[str, Any]:
    return {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "simulated-cross-os-qa",
        "budget": {
            "deadline_seconds": 30,
            "max_steps": 7,
            "max_mutations": 4,
        },
        "evidence": {"mode": "structured"},
        "steps": [
            {
                "step_id": "inventory",
                "platform": "federation",
                "request": {"command": "windows"},
                "exports": {
                    "windows_hwnd": {
                        "path": ["windows", 1, "hwnd"],
                        "type": "windows_hwnd",
                    }
                },
            },
            {
                "step_id": "attach-windows",
                "platform": "windows",
                "request": {
                    "command": "attach",
                    "hwnd": _export("inventory", "windows_hwnd", "windows_hwnd"),
                },
            },
            {
                "step_id": "mutate-windows",
                "platform": "windows",
                "request": {
                    "command": "act",
                    "action": {"type": "click", "name": "Run", "role": "button"},
                },
            },
            {
                "step_id": "verify-windows",
                "platform": "windows",
                "request": {"command": "observe", "verbosity": "compact"},
                "expect": {
                    "all": [{"path": ["state", "done"], "equals": True}]
                },
                "reconciles": ["mutate-windows"],
            },
            {
                "step_id": "deliver-clipboard",
                "platform": "federation",
                "request": {
                    "command": "deliver_clipboard",
                    "platform": "windows",
                    "clipboard_content": "cross-os-proof",
                },
                "exports": {
                    "delivery_id": {
                        "path": ["delivery_id"],
                        "type": "delivery_id",
                    }
                },
            },
        ],
        "cleanup": [
            {
                "step_id": "restore-clipboard",
                "platform": "federation",
                "request": {
                    "command": "restore_clipboard",
                    "delivery_id": _export(
                        "deliver-clipboard", "delivery_id", "delivery_id"
                    ),
                },
            }
        ],
    }

def _response_result(response: Response) -> dict[str, Any]:
    assert response.result is not None
    return response.result


def _response_error(response: Response) -> ErrorPayload:
    assert response.error is not None
    return response.error



def test_public_mission_runtime_projection_keeps_identity_not_inventories() -> None:
    state = {
        "schema": MISSION_RECEIPT_SCHEMA,
        "mission_outcome": "verified",
        "runtime": {
            "active_platform": "wslg",
            "ok": True,
            "protocol": 11,
            "errors": [],
            "recoveries": [],
            "resources": {"artifacts": {}},
            "source": {
                "display_server": "wayland",
                "pin_manifest_hash": "a" * 64,
                "protocol_version": 11,
                "tool_commit": "b" * 40,
                "tool_dirty": False,
                "private": "omitted",
            },
            "children": {
                "wslg": {
                    "attachment": {"window_id": 101},
                    "protocol": 11,
                    "session_generation": "session-wslg",
                    "transport": "in_process",
                    "watcher_active": False,
                    "watcher_generation": None,
                    "watcher_state": None,
                    "runtime_provenance": {"module_sha256": {"large": "c" * 64}},
                    "windows": [{"window_id": 101}],
                }
            },
        },
    }

    projected = project_public_mission_receipt(state)

    assert projected["runtime"]["children"]["wslg"] == {
        "attachment": {"window_id": 101},
        "protocol": 11,
        "session_generation": "session-wslg",
        "transport": "in_process",
        "watcher_active": False,
        "watcher_generation": None,
        "watcher_state": None,
    }
    assert "private" not in projected["runtime"]["source"]
    assert state["runtime"]["children"]["wslg"]["windows"] == [{"window_id": 101}]


def test_validate_is_read_only_and_reports_exact_contract() -> None:
    router, wslg, windows, _ = _router()

    response = router.process(
        Request(command="mission_validate", args={"manifest": _verified_manifest()})
    )

    assert response.ok is True
    result = _response_result(response)
    assert result["status"] == "valid"
    assert result["dispatch_allowed"] is True
    assert result["task_steps"] == 5
    assert result["cleanup_steps"] == 1
    assert len(result["manifest_sha256"]) == 64
    assert result["mission_executed"] is False
    assert result["validation_scope"] == {
        "manifest_contract_valid": True,
        "task_completeness_verified": False,
    }
    assert result["postcondition"] == {
        "verified": False,
        "claim_success_allowed": False,
        "claim_blocker": "validation_does_not_execute_work",
    }
    assert result["next"] == {
        "command": "mission_run",
        "when": (
            "the accepted manifest exactly represents the complete intended "
            "workflow"
        ),
        "manifest_source": "exact_unchanged_mission_validate_request",
        "manifest_sha256": result["manifest_sha256"],
        "success_requires": (
            "mission_run.postcondition.claim_success_allowed=true"
        ),
    }
    visual = _verified_manifest()
    visual["evidence"]["mode"] = "redacted_visual"
    accepted = router.process(
        Request(command="mission_validate", args={"manifest": visual})
    )
    accepted_result = _response_result(accepted)
    assert accepted_result["valid"] is True
    assert accepted_result["evidence_mode"] == "redacted_visual"
    assert wslg.requests == []
    assert windows.requests == []


def test_complete_simulated_mission_proves_routing_interpolation_and_cleanup() -> None:
    router, wslg, windows, bridge = _router()

    response = router.process(
        Request(
            command="mission_run",
            args={"manifest": _verified_manifest()},
            transport=Transport.STDIO.value,
        )
    )

    assert response.ok is True
    receipt = _response_result(response)
    assert receipt["schema"] == MISSION_RECEIPT_SCHEMA
    assert receipt["mission_outcome"] == "verified"
    assert receipt["task_outcome"] == "verified"
    assert receipt["cleanup_outcome"] == "verified"
    assert receipt["recovery_outcome"] == "not_required"
    assert receipt["budget"]["steps_dispatched"] == 6
    assert receipt["budget"]["mutations_dispatched"] == 4
    assert receipt["task_steps"][3]["reconciled_steps"] == ["mutate-windows"]
    assert len(canonical_json_bytes(receipt)) <= 8_192
    assert all(
        "result" not in step and "authority" not in step
        for step in receipt["task_steps"] + receipt["cleanup_steps"]
    )
    assert all(
        set(attempt)
        <= {
            "schema",
            "phase",
            "index",
            "step_id",
            "platform",
            "command",
            "request_id",
            "request_sha256",
            "mutation",
            "dispatched",
            "outcome",
            "error",
            "export_error",
            "budget_boundary",
            "reconciled_from_child_journal",
        }
        for attempt in receipt["task_attempts"] + receipt["cleanup_attempts"]
    )
    assert receipt["cleanup_liabilities"] == [
        {
            "liability_id": receipt["cleanup_liabilities"][0]["liability_id"],
            "type": "clipboard_delivery",
            "identity": receipt["cleanup_liabilities"][0]["identity"],
            "created_step_id": "deliver-clipboard",
            "cleanup_command": "restore_clipboard",
            "status": "resolved",
            "resolved_step_id": "restore-clipboard",
        }
    ]
    assert bridge.values["windows"].text == "windows-before"

    assert not any(request.command == "act" for request in wslg.requests)
    attach = next(request for request in windows.requests if request.command == "attach")
    assert attach.args == {"hwnd": "202"}
    assert attach.transport == Transport.STDIO.value
    assert isinstance(attach.id, str)
    assert attach.id.startswith("mission-request:")
    act = next(request for request in windows.requests if request.command == "act")
    assert act.args["action"]["name"] == "Run"
    assert act.id != attach.id

    status = router.process(
        Request(
            command="mission_status",
            args={"run_id": str(receipt["run_id"])},
        )
    )
    assert status.ok is True
    status_result = _response_result(status)
    assert status_result["mission_outcome"] == "verified"
    assert status_result["retained_runs"] == 1
    assert status_result["durable"] is False
    assert status_result["resume_supported"] is False
    assert "result" in status_result["task_steps"][0]
    assert "authority" in status_result["task_steps"][0]


def test_wrong_platform_and_forward_export_refuse_before_dispatch() -> None:
    router, wslg, windows, _ = _router()
    wrong_platform = _verified_manifest()
    wrong_platform["steps"][0]["platform"] = "windows"

    response = router.process(
        Request(command="mission_run", args={"manifest": wrong_platform})
    )

    assert response.ok is False
    error = _response_error(response)
    assert error.type == "MissionValidationError"
    assert error.details["dispatch_allowed"] is False
    assert error.details["validation"]["errors"][0]["code"] == "wrong_platform"
    assert wslg.requests == []
    assert windows.requests == []

    forward_ref = _verified_manifest()
    forward_ref["steps"][0]["request"]["value"] = _export(
        "attach-windows", "windows_hwnd", "windows_hwnd"
    )
    response = router.process(
        Request(command="mission_validate", args={"manifest": forward_ref})
    )
    assert response.ok is True
    validation = _response_result(response)
    assert validation["valid"] is False
    assert validation["errors"][0]["code"] == "invalid"
    assert wslg.requests == []
    assert windows.requests == []


def test_step_budget_refuses_next_dispatch_at_boundary() -> None:
    router, _, windows, _ = _router()
    manifest = _verified_manifest()
    manifest["budget"]["max_steps"] = 2

    response = router.process(
        Request(command="mission_run", args={"manifest": manifest})
    )

    assert response.ok is True
    receipt = _response_result(response)
    assert receipt["mission_outcome"] == "budget_exhausted"
    assert receipt["task_steps"][-1]["outcome"] == "budget_exhausted"
    assert receipt["task_steps"][-1]["dispatched"] is False
    assert receipt["task_steps"][-1]["budget_boundary"] == "max_steps"
    assert not any(request.command == "act" for request in windows.requests)
    assert receipt["budget"]["steps_dispatched"] == 2


def test_mutation_budget_refuses_before_the_next_mutation() -> None:
    router, _, windows, _ = _router()
    manifest = _verified_manifest()
    manifest["budget"]["max_mutations"] = 1

    response = router.process(
        Request(command="mission_run", args={"manifest": manifest})
    )

    receipt = _response_result(response)
    assert receipt["task_steps"][-1]["step_id"] == "mutate-windows"
    assert receipt["task_steps"][-1]["outcome"] == "budget_exhausted"
    assert receipt["task_steps"][-1]["budget_boundary"] == "max_mutations"
    assert receipt["task_steps"][-1]["dispatched"] is False
    assert not any(request.command == "act" for request in windows.requests)


def test_shared_deadline_stops_after_an_overrun_without_next_dispatch() -> None:
    now = [0.0]
    dispatched: list[str] = []

    def dispatch(request: Request) -> Response:
        dispatched.append(request.command)
        now[0] = 2.0
        return Response(
            ok=True,
            protocol=11,
            request_id=request.id if request.id is not None else "",
            result={"status": "ok"},
        )

    runner = MissionRunner(
        dispatch=dispatch,
        protocol=11,
        child_commands=(),
        federation_commands=(),
        clock=lambda: now[0],
    )
    manifest = {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "deadline-boundary",
        "budget": {
            "deadline_seconds": 1,
            "max_steps": 2,
            "max_mutations": 0,
        },
        "steps": [
            {
                "step_id": "status",
                "platform": "federation",
                "request": {"command": "status"},
            },
            {
                "step_id": "windows",
                "platform": "federation",
                "request": {"command": "windows"},
            },
        ],
        "cleanup": [],
    }

    receipt = runner.run(manifest)

    assert dispatched == ["status"]
    assert receipt["task_outcome"] == "budget_exhausted"
    assert receipt["task_steps"][0]["outcome"] == "budget_exhausted"
    assert receipt["task_steps"][0]["expectation"]["dispatch_outcome"] == "verified"


def test_jsonl_session_exposes_mission_validation_and_status() -> None:
    router, _, _, _ = _router()
    input_stream = io.StringIO(
        json.dumps(
            {
                "id": "validate",
                "command": "mission_validate",
                "manifest": _verified_manifest(),
            }
        )
        + "\n"
        + json.dumps({"id": "status", "command": "mission_status"})
        + "\n"
        + json.dumps({"id": "close", "command": "close"})
        + "\n"
    )
    output_stream = io.StringIO()

    serve_jsonl(router, input_stream, output_stream)

    ready, validated, status, closed = [
        json.loads(line) for line in output_stream.getvalue().splitlines()
    ]
    assert ready["event"] == "ready"
    assert validated["id"] == "validate"
    assert validated["ok"] is True
    assert validated["result"]["status"] == "valid"
    assert status["result"]["status"] == "idle"
    assert closed["ok"] is True


def test_transport_unknown_stops_without_redispatch_or_following_mutation() -> None:
    router, _, windows, _ = _router()
    manifest = _verified_manifest()
    windows.raise_command = "act"

    response = router.process(
        Request(command="mission_run", args={"manifest": manifest})
    )

    receipt = _response_result(response)
    assert receipt["mission_outcome"] == "unknown"
    assert receipt["task_steps"][-1]["step_id"] == "mutate-windows"
    assert receipt["task_steps"][-1]["outcome"] == "unknown"
    assert sum(request.command == "act" for request in windows.requests) == 1
    assert not any(request.command == "observe" for request in windows.requests)
    assert receipt["cleanup_steps"][0]["outcome"] == "refused"
    assert receipt["cleanup_steps"][0]["dispatched"] is False


def test_unknown_mission_latches_before_a_new_mission_dispatch() -> None:
    router, _, windows, _ = _router()
    manifest = _verified_manifest()
    windows.raise_command = "act"

    first = router.process(
        Request(command="mission_run", args={"manifest": manifest})
    )
    act_count = sum(
        request.command == "act"
        for request in windows.requests
    )
    second = router.process(
        Request(command="mission_run", args={"manifest": manifest})
    )

    assert _response_result(first)["mission_outcome"] == "unknown"
    assert second.ok is False
    assert second.error is not None
    assert second.error.type == "MissionUncertaintyRefused"
    assert second.error.details["code"] == "unresolved_mission_uncertainty"
    assert second.error.details["dispatch_allowed"] is False
    assert isinstance(second.error.details["run_id"], str)
    assert sum(
        request.command == "act"
        for request in windows.requests
    ) == act_count


def test_outer_expectation_cannot_override_unknown_dispatch_certainty() -> None:
    router, _, windows, _ = _router()
    manifest = _verified_manifest()
    windows.act_outcome = "unknown"
    manifest["steps"][2]["expect"] = {
        "all": [{"path": ["status"], "equals": "ok"}]
    }

    response = router.process(
        Request(command="mission_run", args={"manifest": manifest})
    )

    receipt = _response_result(response)
    assert receipt["task_steps"][-1]["step_id"] == "mutate-windows"
    assert receipt["task_steps"][-1]["expectation"]["met"] is True
    assert receipt["task_steps"][-1]["outcome"] == "unknown"
    assert receipt["mission_outcome"] == "unknown"
    assert not any(request.command == "observe" for request in windows.requests)


def test_applied_mutation_without_registered_reconciliation_cannot_verify() -> None:
    router, _, _, _ = _router()
    manifest = _verified_manifest()
    manifest["steps"][3].pop("reconciles")

    response = router.process(
        Request(command="mission_run", args={"manifest": manifest})
    )

    receipt = _response_result(response)
    assert receipt["task_outcome"] == "applied"
    assert receipt["mission_outcome"] == "applied"
    assert receipt["unreconciled_applied_steps"] == ["mutate-windows"]


def test_mcp_adds_mission_tools_only_for_negotiated_federated_client() -> None:
    router, _, _, _ = _router()
    server = McpSessionServer(router)
    input_stream = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    )
    output_stream = io.StringIO()

    server.serve(input_stream, output_stream)

    response = json.loads(output_stream.getvalue())
    names = {tool["name"] for tool in response["result"]["tools"]}
    assert {
        "mission_validate",
        "mission_run",
        "mission_status",
        "mission_resume",
    } <= names


def test_mcp_cli_accepts_the_same_federation_boundary_as_session() -> None:
    args = build_parser().parse_args(
        [
            "mcp",
            "--mode",
            "best_effort",
            "--federate-windows",
            "--windows-python",
            "python.exe",
            "--windows-output",
            "state/windows-mcp",
            "--no-initial-observe",
        ]
    )

    assert args.federate_windows is True
    assert args.windows_python == "python.exe"
    assert args.windows_output == "state/windows-mcp"


class _LocalSession:
    PROTOCOL_VERSION = 11
    MIN_CLIENT_PROTOCOL = 1
    COMMANDS = _CHILD_COMMANDS

    def __init__(self) -> None:
        self.child = _MissionChild("wslg")
        self.closed = False

    def _hello(self, request: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": "ok",
            "protocol": self.PROTOCOL_VERSION,
            "min_client_protocol": self.MIN_CLIENT_PROTOCOL,
            "commands": list(self.COMMANDS),
        }

    def process(self, payload: dict[str, Any]) -> dict[str, Any]:
        command = str(payload["command"])
        args = {
            key: value
            for key, value in payload.items()
            if key not in {"command", "id", "client_protocol", "transport"}
        }
        response = self.child.process(
            Request(
                command=command,
                args=args,
                id=payload.get("id"),
                transport=Transport.IN_PROCESS.value,
            )
        )
        if response.ok:
            return response.result or {}
        error = response.error or ErrorPayload(type="Unknown", message="unknown")
        return {
            "status": "error",
            "error": error.type,
            "message": error.message,
        }

    def close(self) -> None:
        self.closed = True
        self.child.close()


def test_mcp_cli_runs_one_federated_mission_lifetime(monkeypatch, tmp_path) -> None:
    import src.cli as cli
    import src.windows_companion as windows_companion

    local = _LocalSession()
    windows = _MissionChild("windows")
    monkeypatch.setattr(cli, "_build_session", lambda _args: local)
    monkeypatch.setattr(
        cli,
        "_attach_session",
        lambda _session, _args: {"attached": False},
    )
    monkeypatch.setattr(
        windows_companion,
        "open_windows_companion",
        lambda _config, stderr=None: windows,
    )
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "mission_validate",
                "arguments": {"manifest": _verified_manifest()},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "close", "arguments": {}},
        },
    ]
    stdin = io.StringIO(
        "".join(json.dumps(request) + "\n" for request in requests)
    )
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    args = build_parser().parse_args(
        [
            "mcp",
            "--mode",
            "best_effort",
            "--federate-windows",
            "--full-tool-surface",
            "--no-initial-observe",
            "--output",
            str(tmp_path / "state"),
        ]
    )

    exit_code = cmd_mcp(args)

    responses = [
        json.loads(line) for line in stdout.getvalue().splitlines()
    ]
    tool_names = {
        tool["name"] for tool in responses[0]["result"]["tools"]
    }
    mission_result = json.loads(
        responses[1]["result"]["content"][0]["text"]
    )
    assert exit_code == 0
    assert {"mission_validate", "mission_run", "mission_status"} <= tool_names
    assert mission_result["status"] == "valid"
    assert local.closed is True
    assert windows.closed is True


class _PlainMcpClient:
    protocol = 11
    commands = _CHILD_COMMANDS
    closed = False

    def hello(self, client_protocol=None):
        raise AssertionError("not used")

    def process(self, request: Request) -> Response:
        return Response(
            ok=False,
            protocol=11,
            request_id=request.id if request.id is not None else "",
            error=ErrorPayload(type="UnknownCommand", message="not supported"),
        )

    def close(self) -> None:
        self.closed = True


def test_plain_mcp_client_does_not_advertise_mission_tools() -> None:
    client = _PlainMcpClient()
    server = McpSessionServer(client)
    input_stream = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    )
    output_stream = io.StringIO()

    server.serve(input_stream, output_stream)

    response = json.loads(output_stream.getvalue())
    names = {tool["name"] for tool in response["result"]["tools"]}
    assert "mission_run" not in names


def test_realizing_find_consumes_mission_mutation_budget() -> None:
    manifest = {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "realizing-find-budget",
        "budget": {
            "deadline_seconds": 30,
            "max_steps": 1,
            "max_mutations": 0,
        },
        "evidence": {"mode": "structured"},
        "steps": [
            {
                "step_id": "realize",
                "platform": "wslg",
                "request": {
                    "command": "find",
                    "handle": {
                        "schema": "vtcu.semantic_handle/1",
                    },
                    "realization": {
                        "enabled": True,
                        "mechanisms": ["scroll"],
                        "max_view_transitions": 1,
                    },
                },
                "expect": {
                    "all": [{"path": ["status"], "equals": "visible"}]
                },
            }
        ],
        "cleanup": [],
    }
    validator = MissionManifestValidator(
        child_commands={"find"},
        federation_commands=set(),
    )

    classified = validator.validate(manifest)
    assert classified.valid is True
    assert classified.report["mutations"] == 1

    calls: list[Request] = []

    def dispatch(request: Request) -> Response:
        calls.append(request)
        return Response(
            ok=True,
            protocol=11,
            result={"status": "visible"},
        )

    runner = MissionRunner(
        dispatch=dispatch,
        protocol=11,
        child_commands={"find"},
        federation_commands=set(),
    )
    exhausted = runner.run(manifest)
    assert exhausted["mission_outcome"] == "budget_exhausted"
    assert calls == []

    manifest["budget"]["max_mutations"] = 1
    accepted = validator.validate(manifest)
    assert accepted.valid is True
    assert accepted.report["mutations"] == 1


class _FindMissionChild(_MissionChild):
    commands = _CHILD_COMMANDS + ("find",)

    def __init__(self, platform: str, *, handle: dict[str, Any] | None = None) -> None:
        super().__init__(platform)
        self.handle = handle

    def process(self, request: Request) -> Response:
        if request.command == "find":
            result = {
                "status": "visible",
                "matches": [
                    {
                        "rank": 1,
                        "handle": self.handle or _make_handle(platform=self.platform),
                        "state": "visible",
                        "ancestor_path": ["Root"],
                    }
                ],
            }
            return Response(
                ok=True,
                protocol=self.protocol,
                request_id=request.id if request.id is not None else "",
                result=result,
                transport=request.transport,
            )
        if request.command == "act":
            action = request.args.get("action")
            if isinstance(action, dict) and "handle" in action:
                validate_semantic_handle(action["handle"])
        return super().process(request)


def _find_router(handle: dict[str, Any] | None = None):
    wslg = _FindMissionChild("wslg", handle=handle)
    windows = _FindMissionChild("windows", handle=handle)
    bridge = _ClipboardBridge()
    return (
        FederatedDesktopClient(
            wslg,
            windows,
            clipboard_bridge=bridge,
        ),
        wslg,
        windows,
        bridge,
    )




def _reference_mission(handle):
    return {
        "schema": MISSION_MANIFEST_SCHEMA, "mission_id": "mcp-target-reference",
        "budget": {"deadline_seconds": 30, "max_steps": 3, "max_mutations": 1},
        "evidence": {"mode": "structured"},
        "steps": [
            {"step_id": "mutate", "platform": "windows", "request": {
                "command": "act", "action": {"type": "click", "handle": handle},
            }},
            {"step_id": "verify", "platform": "windows", "request": {"command": "observe"},
             "expect": {"all": [{"path": ["state", "done"], "equals": True}]},
             "reconciles": ["mutate"]},
        ],
        "cleanup": [],
    }


def test_mcp_mission_runs_with_returned_reference():
    router, _, windows, _ = _find_router(_make_handle(platform="windows"))
    server = McpSessionServer(router)
    try:
        _reference_rpc(server, "attach", {"platform": "windows", "hwnd": "202"})
        found = _result_payload(_reference_rpc(server, "find", {"query": {"name": "Run"}}))
        manifest = _reference_mission(found["matches"][0]["handle"])
        validation = _result_payload(_reference_rpc(server, "mission_validate", {"manifest": manifest}))
        assert validation["valid"] is True, validation
        assert windows.done is False
        result = _result_payload(_reference_rpc(server, "mission_run", {"manifest": manifest}))
        assert result["mission_outcome"] == "verified", result
        assert windows.done is True
        assert sum(request.command == "act" for request in windows.requests) == 1
    finally:
        _reference_rpc(server, "close")


def test_mcp_mission_refuses_foreign_and_full_authority_before_dispatch():
    router, wslg, windows, _ = _router()
    server = McpSessionServer(router)
    try:
        for value, code in (
            ("target:" + "f" * 32 + ":1", "target_reference_foreign_session"),
            (_make_handle(platform="windows"), "target_reference_invalid"),
        ):
            response = _reference_rpc(server, "mission_run", {"manifest": _reference_mission(value)})
            result = _result_payload(response)
            assert response["result"]["isError"] is True
            assert result["error"] == code
            assert result["outcome"] == "not_applied" and result["dispatched"] is False
        assert wslg.requests == [] and windows.requests == []
    finally:
        _reference_rpc(server, "close")


def test_mcp_mission_resolves_runner_owned_object_export_without_wire_roundtrip():
    router, _, windows, _ = _find_router(_make_handle(platform="windows"))
    server = McpSessionServer(router)
    try:
        _reference_rpc(server, "attach", {"platform": "windows", "hwnd": "202"})
        manifest = _reference_mission(_export("locate", "target", "object"))
        manifest["steps"].insert(0, {
            "step_id": "locate", "platform": "windows",
            "request": {"command": "find", "query": {"name": "Run"}},
            "exports": {"target": {"path": ["matches", 0, "handle"], "type": "object"}},
        })
        result = _result_payload(_reference_rpc(server, "mission_run", {"manifest": manifest}))
        assert result["mission_outcome"] == "verified", result
        assert windows.done is True
        assert sum(request.command == "act" for request in windows.requests) == 1
    finally:
        _reference_rpc(server, "close")
