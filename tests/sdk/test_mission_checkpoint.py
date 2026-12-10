"""Linux-safe durable checkpoint and reconciled-resume contracts."""

from __future__ import annotations

import copy
import io
import json
from pathlib import Path
from typing import Any, Optional

import pytest

from src.runjournal import _project_response, command_request_digest
from src.sdk.contracts import Request, Response, ServerCapabilities, Transport
from src.sdk.federated_client import FederatedDesktopClient
from src.sdk.mission import MISSION_MANIFEST_SCHEMA
from src.sdk.mission_checkpoint import (
    MissionCheckpointError,
    MissionCheckpointJournal,
)
from src.mcp_server import McpSessionServer
from src.sdk.navigation_contract import validate_semantic_handle
from src.sdk.transactional_transfer import ClipboardSnapshot
from ..test_mcp_target_refs import _make_handle


_CHILD_COMMANDS = (
    "windows",
    "attach",
    "observe",
    "act",
    "launch",
    "close_launch",
    "history",
    "status",
    "close",
)


class _SharedDesktop:
    def __init__(self) -> None:
        self.done = False
        self.mutation_count = 0
        self.boundaries: dict[str, dict[str, Any]] = {}
        self.journal_override: Optional[str] = None
        self.base_windows_hwnd = "202"
        self.base_launch_id: Optional[str] = None
        self.act_outcomes: list[str] = ["applied"]
        self.close_outcomes: list[str] = ["closed"]
        self.launched = False
        self.launch_id = "launch:test-owned"
        self.current: dict[str, Optional[dict[str, Any]]] = {
            "wslg": None,
            "windows": None,
        }

    def windows(self, platform: str) -> list[dict[str, Any]]:
        if platform == "wslg":
            return [{"window_id": "101", "title": "WSLg Fixture", "pid": 10}]
        base_window: dict[str, Any] = {
            "hwnd": self.base_windows_hwnd,
            "title": "Windows Fixture",
            "pid": 20,
        }
        if self.base_launch_id is not None:
            base_window["launch_id"] = self.base_launch_id
            base_window["owned"] = True
        windows = [base_window]
        if self.launched:
            windows.append(
                {
                    "hwnd": "303",
                    "title": "Owned Fixture",
                    "pid": 30,
                    "launch_id": self.launch_id,
                    "owned": True,
                }
            )
        return windows


class _DurableChild:
    protocol = 11
    commands = _CHILD_COMMANDS

    def __init__(
        self,
        platform: str,
        shared: _SharedDesktop,
        *,
        session_generation: str,
    ) -> None:
        self.platform = platform
        self.watcher_active = True
        self.shared = shared
        self.session_generation = session_generation
        self.watcher_generation = 1
        self.requests: list[Request] = []
        self.closed = False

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
            generation=0,
        )

    def process(self, request: Request) -> Response:
        if self.closed:
            raise ConnectionError(f"{self.platform} transport is closed")
        self.requests.append(request)
        command = request.command
        if command == "windows":
            result: dict[str, Any] = {
                "status": "ok",
                "windows": copy.deepcopy(self.shared.windows(self.platform)),
                "count": len(self.shared.windows(self.platform)),
            }
        elif command == "attach":
            key = "window_id" if self.platform == "wslg" else "hwnd"
            identity = str(request.args[key])
            selected = next(
                item
                for item in self.shared.windows(self.platform)
                if str(item.get(key)) == identity
            )
            self.shared.current[self.platform] = copy.deepcopy(selected)
            result = {
                "status": "ok",
                "attached": True,
                "window": copy.deepcopy(selected),
            }
        elif command == "act":
            outcome = (
                self.shared.act_outcomes.pop(0)
                if self.shared.act_outcomes
                else "applied"
            )
            if outcome == "applied":
                self.shared.mutation_count += 1
                self.shared.done = True
            result = {"status": "ok", "outcome": outcome}
        elif command == "observe":
            result = {"status": "ok", "state": {"done": self.shared.done}}
        elif command == "launch":
            self.shared.launched = True
            result = {
                "status": "launched",
                "launch_id": self.shared.launch_id,
                "owned": True,
            }
        elif command == "close_launch":
            outcome = (
                self.shared.close_outcomes.pop(0)
                if self.shared.close_outcomes
                else "closed"
            )
            if outcome == "not_applied":
                result = {"status": "ok", "outcome": "not_applied"}
            else:
                self.shared.launched = False
                result = {
                    "status": "closed",
                    "launch_id": self.shared.launch_id,
                    "forced": False,
                    "remaining_process_ids": [],
                }
        elif command == "history":
            target = str(request.args.get("request_id") or "")
            boundary = copy.deepcopy(
                self.shared.boundaries.get(
                    target,
                    {
                        "status": "not_found",
                        "found": False,
                        "request_id": target,
                        "command": None,
                        "certainty": "unknown",
                        "attempt_count": 0,
                        "attempts": [],
                        "drift": [],
                    },
                )
            )
            if self.shared.journal_override is not None and boundary["found"]:
                boundary["certainty"] = self.shared.journal_override
                boundary["status"] = "uncertain"
            result = {"status": "ok", "request": boundary}
        elif command == "status":
            result = {
                "status": "ok",
                "protocol": self.protocol,
                "session_generation": self.session_generation,
                "runtime_provenance": {
                    "installed": False,
                    "verified": False,
                    "app_root": f"/fixture/{self.platform}",
                    "install_receipt": f"/fixture/{self.platform}/install-receipt.json",
                    "protocol": self.protocol,
                    "module_sha256": {"session": "a" * 64},
                    "reason": "deterministic test child",
                },
                "window": copy.deepcopy(self.shared.current[self.platform]),
                "event_stream": {
                    "status": "native",
                    "generation": self.watcher_generation,
                    "active": self.watcher_active,
                },
            }
        else:
            result = {"status": "ok"}

        if isinstance(request.id, str) and request.id.startswith("mission-request:"):
            explicit = result.get("outcome")
            certainty = (
                explicit
                if explicit in {"applied", "not_applied", "unknown"}
                else "applied"
            )
            # Journalled as a child session journals it: each attempt keeps
            # its command, the digest of the request this child received and
            # its finished row's certainty, status and response projection;
            # the aggregate names the first attempt's (src/runjournal.py).
            previous = self.shared.boundaries.get(request.id)
            attempts = list(previous["attempts"]) if previous else []
            attempts.append(
                {
                    "attempt": len(attempts) + 1,
                    "command": command,
                    "request_sha256": command_request_digest(command, request.args),
                    "finished": {
                        "outcome_certainty": certainty,
                        "response_status": result.get("status", "ok"),
                        "response_projection": _project_response(result),
                    },
                }
            )
            self.shared.boundaries[request.id] = {
                "status": "complete",
                "found": True,
                "request_id": request.id,
                "command": attempts[0]["command"],
                "request_sha256": attempts[0]["request_sha256"],
                "certainty": certainty,
                "attempt_count": len(attempts),
                "attempts": attempts,
                "drift": [],
            }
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
            "wslg": ClipboardSnapshot(format="empty"),
            "windows": ClipboardSnapshot(format="empty"),
        }

    def read(self, platform: str) -> ClipboardSnapshot:
        return self.values[platform]

    def write(self, platform: str, text: str) -> None:
        self.values[platform] = ClipboardSnapshot(format="text/plain", text=text)

    def clear(self, platform: str) -> None:
        self.values[platform] = ClipboardSnapshot(format="empty")


def _router(
    root: Path,
    *,
    shared: Optional[_SharedDesktop] = None,
    replacement_factory=None,
):
    shared = shared or _SharedDesktop()
    wslg = _DurableChild("wslg", shared, session_generation="wslg-1")
    windows = _DurableChild("windows", shared, session_generation="windows-1")
    recovery = {"windows": replacement_factory} if replacement_factory else None
    router = FederatedDesktopClient(
        wslg,
        windows,
        clipboard_bridge=_ClipboardBridge(),
        mission_root=root,
        child_recovery=recovery,
    )
    return router, wslg, windows, shared


def _export(step_id: str, name: str, value_type: str) -> dict[str, Any]:
    return {
        "$export": {
            "step_id": step_id,
            "name": name,
            "type": value_type,
        }
    }


def _mission(*, max_mutations: int = 5) -> dict[str, Any]:
    return {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "durable-cross-os-test",
        "budget": {
            "deadline_seconds": 60,
            "max_steps": 8,
            "max_mutations": max_mutations,
        },
        "evidence": {"mode": "structured"},
        "steps": [
            {
                "step_id": "inventory",
                "platform": "federation",
                "request": {"command": "windows"},
                "exports": {
                    "hwnd": {
                        "path": ["windows", 1, "hwnd"],
                        "type": "windows_hwnd",
                    }
                },
            },
            {
                "step_id": "attach",
                "platform": "windows",
                "request": {
                    "command": "attach",
                    "hwnd": _export("inventory", "hwnd", "windows_hwnd"),
                },
            },
            {
                "step_id": "mutate",
                "platform": "windows",
                "request": {
                    "command": "act",
                    "action": {"type": "click", "name": "Run", "role": "button"},
                },
            },
            {
                "step_id": "verify",
                "platform": "windows",
                "request": {"command": "observe", "verbosity": "compact"},
                "expect": {"all": [{"path": ["state", "done"], "equals": True}]},
                "reconciles": ["mutate"],
            },
        ],
        "cleanup": [],
    }


def _cleanup_mission() -> dict[str, Any]:
    manifest = _mission(max_mutations=4)
    manifest["mission_id"] = "durable-cleanup-test"
    manifest["steps"] = manifest["steps"][:2] + [
        {
            "step_id": "launch",
            "platform": "windows",
            "request": {"command": "launch", "exe": "fixture.exe"},
        }
    ]
    manifest["cleanup"] = [
        {
            "step_id": "close-launch",
            "platform": "windows",
            "request": {"command": "close_launch"},
        }
    ]
    return manifest


def _result(response: Response) -> dict[str, Any]:
    assert response.ok is True, response.error
    assert response.result is not None
    return response.result


def _run_id_after_failed_run(router: FederatedDesktopClient) -> str:
    status = _result(router.process(Request(command="mission_status")))
    assert isinstance(status["run_id"], str)
    return status["run_id"]


def _fail_post_dispatch_checkpoint(monkeypatch, step_id: str):
    original = MissionCheckpointJournal.append
    armed = {"value": True}

    def injected(self, **kwargs):
        receipt = kwargs.get("step_receipt") or {}
        if (
            armed["value"]
            and kwargs.get("reason") in {"step_finished", "cleanup_step_finished"}
            and receipt.get("step_id") == step_id
        ):
            armed["value"] = False
            raise MissionCheckpointError(
                "injected_checkpoint_loss",
                "injected loss after child response and before checkpoint",
            )
        return original(self, **kwargs)

    monkeypatch.setattr(MissionCheckpointJournal, "append", injected)
    return original


def test_child_recovery_contract_refuses_unknown_platform(tmp_path: Path) -> None:
    shared = _SharedDesktop()
    wslg = _DurableChild("wslg", shared, session_generation="wslg-1")
    windows = _DurableChild("windows", shared, session_generation="windows-1")
    with pytest.raises(ValueError, match="child_recovery"):
        FederatedDesktopClient(
            wslg,
            windows,
            mission_root=tmp_path,
            child_recovery={"other": lambda: windows},
        )


def test_durable_run_writes_reopenable_chain_and_projected_receipts(tmp_path: Path) -> None:
    router, _, _, _ = _router(tmp_path)
    receipt = _result(
        router.process(Request(command="mission_run", args={"manifest": _mission()}))
    )
    assert receipt["durable"] is True
    assert receipt["resume_supported"] is True
    assert receipt["execution_persisted"] is True
    assert receipt["mission_outcome"] == "verified"

    loaded = MissionCheckpointJournal.load(tmp_path, receipt["run_id"])
    assert loaded.manifest_sha256 == receipt["manifest_sha256"]
    assert loaded.checkpoint_count >= 2 * len(receipt["task_steps"]) + 2
    assert len(loaded.step_receipts) == len(receipt["task_steps"])
    retained = b"".join(
        path.read_bytes()
        for path in sorted(loaded.run_path.rglob("*.json"))
    )
    assert b'"title":"Windows Fixture"' not in retained
    assert b'"screenshot"' not in retained
    assert b'"scene"' not in retained
    assert b'"/fixture/' not in retained
    assert b'"install_receipt_sha256"' in retained


def test_applied_response_lost_before_checkpoint_reconciles_without_redispatch(
    monkeypatch,
    tmp_path: Path,
) -> None:
    router, _, windows, shared = _router(tmp_path)
    original = _fail_post_dispatch_checkpoint(monkeypatch, "mutate")
    failed = router.process(Request(command="mission_run", args={"manifest": _mission()}))
    assert failed.ok is False
    run_id = _run_id_after_failed_run(router)
    first_ids = [request.id for request in windows.requests if request.command == "act"]
    assert shared.mutation_count == 1

    monkeypatch.setattr(MissionCheckpointJournal, "append", original)
    resumed = _result(
        router.process(
            Request(
                command="mission_resume",
                args={"run_id": run_id, "manifest": _mission()},
            )
        )
    )
    assert resumed["mission_outcome"] == "verified"
    assert resumed["task_steps"][2]["reconciled_from_child_journal"] is True
    assert shared.mutation_count == 1
    assert [request.id for request in windows.requests if request.command == "act"] == first_ids


def test_unknown_child_journal_outcome_is_terminal_and_never_redispatched(
    monkeypatch,
    tmp_path: Path,
) -> None:
    router, _, windows, shared = _router(tmp_path)
    original = _fail_post_dispatch_checkpoint(monkeypatch, "mutate")
    failed = router.process(Request(command="mission_run", args={"manifest": _mission()}))
    assert failed.ok is False
    run_id = _run_id_after_failed_run(router)
    shared.journal_override = "unknown"
    first_count = sum(request.command == "act" for request in windows.requests)

    monkeypatch.setattr(MissionCheckpointJournal, "append", original)
    resumed = _result(
        router.process(
            Request(
                command="mission_resume",
                args={"run_id": run_id, "manifest": _mission()},
            )
        )
    )
    assert resumed["mission_outcome"] == "unknown"
    assert resumed["status"] == "completed"
    assert sum(request.command == "act" for request in windows.requests) == first_count
    refused = router.process(
        Request(
            command="mission_resume",
            args={"run_id": run_id, "manifest": _mission()},
        )
    )
    assert refused.ok is False
    assert refused.error is not None
    assert refused.error.details["resume"]["code"] == "terminal_uncertainty"


def test_reconciled_not_applied_retries_same_request_id_once(
    monkeypatch,
    tmp_path: Path,
) -> None:
    shared = _SharedDesktop()
    shared.act_outcomes = ["not_applied", "applied"]
    router, _, windows, _ = _router(tmp_path, shared=shared)
    original = _fail_post_dispatch_checkpoint(monkeypatch, "mutate")
    failed = router.process(Request(command="mission_run", args={"manifest": _mission()}))
    assert failed.ok is False
    run_id = _run_id_after_failed_run(router)
    monkeypatch.setattr(MissionCheckpointJournal, "append", original)

    resumed = _result(
        router.process(
            Request(
                command="mission_resume",
                args={"run_id": run_id, "manifest": _mission()},
            )
        )
    )
    act_ids = [request.id for request in windows.requests if request.command == "act"]
    assert resumed["mission_outcome"] == "verified"
    assert len(act_ids) == 2
    assert len(set(act_ids)) == 1
    assert shared.mutation_count == 1
    assert resumed["budget"]["mutations_dispatched"] == 3


def test_manifest_digest_drift_refuses_before_retry(tmp_path: Path) -> None:
    shared = _SharedDesktop()
    shared.act_outcomes = ["not_applied", "applied"]
    router, _, windows, _ = _router(tmp_path, shared=shared)
    paused = _result(
        router.process(Request(command="mission_run", args={"manifest": _mission()}))
    )
    changed = _mission()
    changed["mission_id"] = "changed-mission"
    before = sum(request.command == "act" for request in windows.requests)
    response = router.process(
        Request(
            command="mission_resume",
            args={"run_id": paused["run_id"], "manifest": changed},
        )
    )
    assert response.ok is False
    assert response.error is not None
    assert response.error.details["resume"]["code"] == "mission_id_drift"
    assert sum(request.command == "act" for request in windows.requests) == before


def test_detached_receipt_tamper_refuses_before_retry(tmp_path: Path) -> None:
    shared = _SharedDesktop()
    shared.act_outcomes = ["not_applied", "applied"]
    router, _, windows, _ = _router(tmp_path, shared=shared)
    paused = _result(
        router.process(Request(command="mission_run", args={"manifest": _mission()}))
    )
    loaded = MissionCheckpointJournal.load(tmp_path, paused["run_id"])
    target = loaded.run_path / loaded.step_receipts[0]["file"]
    target.write_bytes(target.read_bytes() + b" ")
    before = sum(request.command == "act" for request in windows.requests)
    response = router.process(
        Request(
            command="mission_resume",
            args={"run_id": paused["run_id"], "manifest": _mission()},
        )
    )
    assert response.ok is False
    assert response.error is not None
    assert response.error.details["resume"]["code"] == "step_receipt_digest_drift"
    assert sum(request.command == "act" for request in windows.requests) == before


def test_stale_attachment_refuses_before_retry(tmp_path: Path) -> None:
    shared = _SharedDesktop()
    shared.act_outcomes = ["not_applied", "applied"]
    router, _, windows, _ = _router(tmp_path, shared=shared)
    paused = _result(
        router.process(Request(command="mission_run", args={"manifest": _mission()}))
    )
    shared.current["windows"] = {"hwnd": "999", "title": "Replacement", "pid": 99}
    before = sum(request.command == "act" for request in windows.requests)
    response = router.process(
        Request(
            command="mission_resume",
            args={"run_id": paused["run_id"], "manifest": _mission()},
        )
    )
    assert response.ok is False
    assert response.error is not None
    assert response.error.details["resume"]["code"] == "resume_preflight_failed"
    assert sum(request.command == "act" for request in windows.requests) == before



def test_watcher_loss_without_restart_refuses_before_retry(tmp_path: Path) -> None:
    shared = _SharedDesktop()
    shared.act_outcomes = ["not_applied", "applied"]
    router, _, windows, _ = _router(tmp_path, shared=shared)
    paused = _result(
        router.process(Request(command="mission_run", args={"manifest": _mission()}))
    )
    windows.watcher_active = False
    before = sum(request.command == "act" for request in windows.requests)
    response = router.process(
        Request(
            command="mission_resume",
            args={"run_id": paused["run_id"], "manifest": _mission()},
        )
    )
    assert response.ok is False
    assert response.error is not None
    assert response.error.details["resume"]["code"] == "resume_preflight_failed"
    assert sum(request.command == "act" for request in windows.requests) == before


def test_registered_lifecycle_rebinds_replaced_window_before_retry(
    tmp_path: Path,
) -> None:
    shared = _SharedDesktop()
    shared.base_launch_id = "launch:base-window"
    shared.act_outcomes = ["not_applied", "applied"]
    router, _, windows, _ = _router(tmp_path, shared=shared)
    paused = _result(
        router.process(Request(command="mission_run", args={"manifest": _mission()}))
    )
    shared.base_windows_hwnd = "204"
    shared.current["windows"] = None
    resumed = _result(
        router.process(
            Request(
                command="mission_resume",
                args={"run_id": paused["run_id"], "manifest": _mission()},
            )
        )
    )
    assert resumed["mission_outcome"] == "verified"
    assert any(
        item["type"] == "lifecycle_window_rebound"
        for item in resumed["resume_preflight"]["recovery"]
    )
    current = shared.current["windows"]
    assert current is not None and current["hwnd"] == "204"
    act_ids = [request.id for request in windows.requests if request.command == "act"]
    assert len(act_ids) == 2 and len(set(act_ids)) == 1
    assert shared.mutation_count == 1


def test_watcher_generation_advance_is_reconciled_before_exact_retry(tmp_path: Path) -> None:
    shared = _SharedDesktop()
    shared.act_outcomes = ["not_applied", "applied"]
    router, _, windows, _ = _router(tmp_path, shared=shared)
    paused = _result(
        router.process(Request(command="mission_run", args={"manifest": _mission()}))
    )
    windows.watcher_generation = 2
    resumed = _result(
        router.process(
            Request(
                command="mission_resume",
                args={"run_id": paused["run_id"], "manifest": _mission()},
            )
        )
    )
    assert resumed["mission_outcome"] == "verified"
    assert resumed["recovery_outcome"] == "verified"
    assert any(
        item["type"] == "watcher_generation_changed"
        for item in resumed["resume_preflight"]["recovery"]
    )
    act_ids = [request.id for request in windows.requests if request.command == "act"]
    assert len(act_ids) == 2 and len(set(act_ids)) == 1
    assert shared.mutation_count == 1


def test_companion_replacement_reopens_child_journal_without_duplicate_mutation(
    monkeypatch,
    tmp_path: Path,
) -> None:
    shared = _SharedDesktop()
    replacements: list[_DurableChild] = []

    def replacement_factory():
        shared.current["windows"] = None
        child = _DurableChild(
            "windows",
            shared,
            session_generation=f"windows-{len(replacements) + 2}",
        )
        replacements.append(child)
        return child

    router, _, windows, _ = _router(
        tmp_path,
        shared=shared,
        replacement_factory=replacement_factory,
    )
    original = _fail_post_dispatch_checkpoint(monkeypatch, "mutate")
    failed = router.process(Request(command="mission_run", args={"manifest": _mission()}))
    assert failed.ok is False
    run_id = _run_id_after_failed_run(router)
    windows.closed = True
    monkeypatch.setattr(MissionCheckpointJournal, "append", original)

    resumed = _result(
        router.process(
            Request(
                command="mission_resume",
                args={"run_id": run_id, "manifest": _mission()},
            )
        )
    )
    assert replacements
    assert resumed["mission_outcome"] == "verified"
    assert resumed["recovery_outcome"] == "verified"
    assert shared.mutation_count == 1
    assert sum(
        request.command == "act"
        for child in [windows, *replacements]
        for request in child.requests
    ) == 1
    assert sum(
        request.command == "attach"
        for child in replacements
        for request in child.requests
    ) == 1


def test_cleanup_not_applied_resumes_from_persisted_liability_with_same_id(
    tmp_path: Path,
) -> None:
    shared = _SharedDesktop()
    shared.close_outcomes = ["not_applied", "closed"]
    router, _, windows, _ = _router(tmp_path, shared=shared)
    manifest = _cleanup_mission()
    paused = _result(
        router.process(Request(command="mission_run", args={"manifest": manifest}))
    )
    assert paused["status"] == "paused"
    assert paused["phase"] == "cleanup"
    assert paused["cleanup_liabilities"][0]["status"] == "outstanding"

    resumed = _result(
        router.process(
            Request(
                command="mission_resume",
                args={"run_id": paused["run_id"], "manifest": manifest},
            )
        )
    )
    close_ids = [
        request.id for request in windows.requests if request.command == "close_launch"
    ]
    assert resumed["mission_outcome"] == "verified"
    assert resumed["cleanup_outcome"] == "verified"
    assert resumed["cleanup_liabilities"][0]["status"] == "resolved"
    assert len(close_ids) == 2 and len(set(close_ids)) == 1
    assert shared.launched is False


def test_mcp_invokes_durable_resume_with_unchanged_manifest(tmp_path: Path) -> None:
    shared = _SharedDesktop()
    shared.act_outcomes = ["not_applied", "applied"]
    router, _, _, _ = _router(tmp_path, shared=shared)
    manifest = _mission()
    paused = _result(
        router.process(Request(command="mission_run", args={"manifest": manifest}))
    )
    server = McpSessionServer(router)
    input_stream = io.StringIO(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "mission_resume",
                    "arguments": {
                        "run_id": paused["run_id"],
                        "manifest": manifest,
                    },
                },
            }
        )
        + "\n"
    )
    output_stream = io.StringIO()
    server.serve(input_stream, output_stream)
    envelope = json.loads(output_stream.getvalue())
    content = json.loads(envelope["result"]["content"][0]["text"])
    assert envelope["id"] == 7
    assert content["mission_outcome"] == "verified"
    assert content["durable"] is True


class _FindDurableChild(_DurableChild):
    commands = _CHILD_COMMANDS + ("find",)

    def __init__(
        self,
        platform: str,
        shared: _SharedDesktop,
        *,
        session_generation: str,
        handle: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(platform, shared, session_generation=session_generation)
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


def _find_router(
    root: Path,
    *,
    shared: Optional[_SharedDesktop] = None,
    handle: dict[str, Any] | None = None,
):
    shared = shared or _SharedDesktop()
    wslg = _FindDurableChild(
        "wslg", shared, session_generation="wslg-1", handle=handle
    )
    windows = _FindDurableChild(
        "windows", shared, session_generation="windows-1", handle=handle
    )
    router = FederatedDesktopClient(
        wslg,
        windows,
        clipboard_bridge=_ClipboardBridge(),
        mission_root=root,
    )
    return router, wslg, windows, shared




def test_mcp_mission_target_ref_expansion_digest_invariance_and_fresh_session_refusal(
    tmp_path: Path,
) -> None:
    shared = _SharedDesktop()
    shared.act_outcomes = ["not_applied", "applied"]
    handle = _make_handle(platform="windows")
    router, _, _, _ = _find_router(tmp_path, shared=shared, handle=handle)
    server = McpSessionServer(router)
    fresh_server = None
    try:
        attach_resp = server._handle_line(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "attach", "arguments": {"platform": "windows", "hwnd": "202"}},
                }
            )
        )
        assert attach_resp is not None and not attach_resp.get("error")

        find_resp = server._handle_line(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "find",
                        "arguments": {"query": {"name": "Run", "role": "button"}},
                    },
                }
            )
        )
        assert find_resp is not None and not find_resp.get("error")
        find_payload = json.loads(find_resp["result"]["content"][0]["text"])
        match = find_payload["matches"][0]
        token = match["handle"]
        assert isinstance(token, str) and token.startswith("target:")

        manifest = _mission()
        manifest["steps"][2]["request"]["action"] = {"type": "click", "handle": token}

        # 1. Run mission via MCP in this session -> pauses on not_applied
        run_resp = server._handle_line(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "mission_run",
                        "arguments": {"manifest": manifest},
                    },
                }
            )
        )
        assert run_resp is not None and not run_resp.get("error")
        run_payload = json.loads(run_resp["result"]["content"][0]["text"])
        assert run_payload["status"] == "paused"
        assert run_payload["durable"] is True
        paused_run_id = run_payload["run_id"]

        # 2. Same-session resume with the same manifest containing the opaque ref
        # Manifest digest invariance: token expands to identical handle, no manifest digest drift
        resume_resp = server._handle_line(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "mission_resume",
                        "arguments": {
                            "run_id": paused_run_id,
                            "manifest": manifest,
                        },
                    },
                }
            )
        )
        assert resume_resp is not None and not resume_resp.get("error")
        resume_payload = json.loads(resume_resp["result"]["content"][0]["text"])
        assert resume_payload["mission_outcome"] == "verified"
        assert resume_payload["durable"] is True
        assert shared.mutation_count == 1

        # 3. Fresh MCP session refusal before checkpoint mutation / native request
        fresh_server = McpSessionServer(router)
        checkpoint_files_before = {
            p: (p.stat().st_size, p.stat().st_mtime_ns)
            for p in tmp_path.glob("**/*")
            if p.is_file()
        }

        fresh_resp = fresh_server._handle_line(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "mission_resume",
                        "arguments": {
                            "run_id": paused_run_id,
                            "manifest": manifest,
                        },
                    },
                }
            )
        )
        assert fresh_resp is not None
        assert fresh_resp["result"]["isError"] is True
        fresh_payload = json.loads(fresh_resp["result"]["content"][0]["text"])
        assert fresh_payload["status"] == "refused"
        assert fresh_payload["error"] == "target_reference_foreign_session"
        assert fresh_payload["dispatched"] is False
        assert fresh_payload["outcome"] == "not_applied"

        # Confirm no checkpoint files were modified or added after the refusal
        checkpoint_files_after = {
            p: (p.stat().st_size, p.stat().st_mtime_ns)
            for p in tmp_path.glob("**/*")
            if p.is_file()
        }
        assert set(checkpoint_files_before.keys()) == set(
            checkpoint_files_after.keys()
        )
        for p, stat in checkpoint_files_before.items():
            assert checkpoint_files_after[p] == stat
        assert shared.mutation_count == 1
    finally:
        try:
            server.client.close()
        finally:
            server._target_references.close()
        if fresh_server is not None:
            try:
                fresh_server.client.close()
            finally:
                fresh_server._target_references.close()
