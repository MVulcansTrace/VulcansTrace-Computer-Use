"""Hermetic contracts for the source-qualified Windows+WSLg router."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from src.cli import build_parser, cmd_session
from src.sdk.contracts import (
    ErrorPayload,
    Request,
    Response,
    ServerCapabilities,
    Transport,
)
from src.sdk.deep_find import FindBudget, make_payload
from src.sdk.federated_client import FederatedDesktopClient
from src.sdk.mission import MISSION_MANIFEST_SCHEMA
from src.sdk.navigation_brief import (
    NavigationBriefHistory,
    blocker_projection,
    parse_navigation_brief_options,
    project_runtime_source,
    project_window,
)
from src.sdk.navigation_contract import (
    DEEP_FIND_SCHEMA,
    NAVIGATION_BRIEF_SCHEMA,
    NAVIGATION_ROUTE_SCHEMA,
    canonical_json_bytes,
    validate_navigation_payload,
)
from src.sdk.navigation_target import (
    mint_semantic_handle,
    provider_snapshot_identity,
)
from src.sdk.transactional_transfer import ClipboardSnapshot


_COMMANDS = (
    "windows",
    "attach",
    "observe",
    "act",
    "type",
    "find",
    "navigation_route",
    "wait_for",
    "status",
    "brief",
    "close",
)
_FEDERATION_COMMANDS = (
    "register_shared_artifact",
    "verify_shared_artifact_open",
    "artifact_status",
    "transfer_file",
    "transfer_status",
    "deliver_clipboard",
    "clipboard_delivery_status",
    "restore_clipboard",
    "correlate_window",
    "correlations",
    "attach_correlated",
)
_MISSION_COMMANDS = (
    "mission_validate",
    "mission_run",
    "mission_status",
    "mission_resume",
)



def _fake_deep_find(
    platform: str,
    query: Dict[str, Any],
    label_override: Optional[str],
    *,
    role_override: Optional[str] = None,
    automation_id_override: Optional[str] = None,
) -> Dict[str, Any]:
    identity = "101" if platform == "wslg" else "202"
    key = "window_id" if platform == "wslg" else "hwnd"
    name = str(
        label_override
        or query.get("name")
        or query.get("automation_id")
        or "Document"
    )
    node = {
        "id": "tree:document",
        "name": name,
        "role": str(role_override or query.get("role") or "EditControl"),
        "automation_id": str(
            automation_id_override or query.get("automation_id") or ""
        ),
        "sources": ["tree"],
        "parent_id": None,
        "state": {"visible": True, "offscreen": False},
        "actionable": True,
    }
    scene = {"source": "provider", "nodes": {"tree:document": node}}
    authority = {
        "platform": platform,
        "router_source": "router:sha256:" + ("1" if platform == "wslg" else "2") * 64,
        "child_protocol": 10,
        "serving_runtime_sha256": None,
        "session_generation": f"{platform}-session",
        "watcher_generation": 1,
        "window": {"identity": identity, "generation": 1},
        "attachment": {"platform": platform, "identity": {key: identity}},
        "scene_revision": 1,
        "provider_snapshot": provider_snapshot_identity(
            scene,
            "tree:document",
            node,
        ),
    }
    handle = mint_semantic_handle(
        authority=authority,
        query=query,
        scene=scene,
        node_id="tree:document",
        node=node,
        ancestor_labels=[],
        freshness="fresh",
    )
    return make_payload(
        status="visible",
        scope="active_platform",
        query=query,
        searched_windows=[
            {
                "platform": platform,
                "identity": identity,
                "generation": 1,
                "current": True,
                "provider_revision": "provider-scene:sha256:" + "3" * 64,
                "freshness": "fresh",
                "complete": True,
                "status": "searched",
                "match_count": 1,
                "realization": None,
            }
        ],
        matches=[
            {
                "handle": handle,
                "state": "visible",
                "ancestor_path": [],
                "rank": 1,
            }
        ],
        budget=FindBudget.parse(None),
        freshness="fresh",
    )


class _FakeClient:
    protocol = 10
    commands = _COMMANDS

    def __init__(self, platform: str) -> None:
        self.platform = platform
        self.requests = []
        self.closed = False
        self.fail_command: Optional[str] = None
        self.fail_details: dict[str, object] = {"outcome": "not_applied"}
        self.raise_command: Optional[str] = None
        self.close_error: Optional[Exception] = None
        self.current_title = platform.title()
        self.find_label_override: Optional[str] = None
        self.find_absent = False
        self.find_absent_next: Optional[dict] = None
        self.find_absent_near_misses: list[dict] = []
        self.find_provider_unavailable = False
        identity = "101" if platform == "wslg" else "202"
        key = "window_id" if platform == "wslg" else "hwnd"
        geometry = (
            {"x": 10, "y": 20, "width": 100, "height": 80}
            if platform == "wslg"
            else {"x": 5, "y": 7, "width": 110, "height": 100}
        )
        self.desktop_windows = [
            {
                key: identity,
                "title": platform.title(),
                "pid": 10 if platform == "wslg" else 20,
                "geometry": geometry,
            }
        ]
        self.screenshot = f"{platform}.png"
        self.focused_id: Optional[str] = identity
        self.on_attach = None
        self.brief_history = NavigationBriefHistory()

    def hello(self, client_protocol=None):
        if self.raise_command == "hello":
            raise ConnectionError("handshake lost")
        return ServerCapabilities(
            protocol_version=10,
            min_client_protocol=1,
            commands=self.commands,
            transports=(
                Transport.IN_PROCESS.value
                if self.platform == "wslg"
                else Transport.STDIO.value
            ,),
        )

    def navigation_brief(self, args):
        options = parse_navigation_brief_options(args)
        raw_window = {
            **self.desktop_windows[0],
            "title": self.current_title,
            "focused": True,
        }
        window = project_window(raw_window, platform=self.platform)
        assert window is not None
        source = project_runtime_source({}, protocol=self.protocol)
        available_probes = [
            {
                "name": "native_watcher_health",
                "status": "ok",
                "generation": 1,
            },
            {
                "name": "window_inventory",
                "status": "ok",
                "count": 1,
            },
        ]
        probes = (
            available_probes[: options.max_fresh_probes]
            if options.fresh
            else []
        )
        blocker = blocker_projection(
            platform=self.platform,
            scope={
                "platform": self.platform,
                "window_identity": (
                    window["identity"].get("hwnd")
                    or window["identity"].get("window_id")
                ),
            },
            scene_status="current",
            modal_windows=[],
            dialogs=[],
            popups=[],
        )
        payload = {
            "router": {
                "kind": "local",
                "source": source,
                "protocol": self.protocol,
                "active_platform": self.platform,
                "attachment": window,
                "freshness": {
                    "requested": options.fresh,
                    "class": (
                        "fresh"
                        if len(probes) == len(available_probes)
                        else "retained_current"
                    ),
                    "probes": probes,
                    "probe_count": len(probes),
                    "max_fresh_probes": options.max_fresh_probes,
                    "deadline_ms": options.deadline_ms,
                },
            },
            "children": [
                {
                    "platform": self.platform,
                    "status": "healthy",
                    "protocol": self.protocol,
                    "session_generation": f"{self.platform}-session",
                    "serving_runtime": source,
                    "watcher": {
                        "active": True,
                        "generation": 1,
                        "revision": 3,
                        "scene_revision": 3,
                        "scene_stale": False,
                        "resync_required": False,
                    },
                    "attachment": window,
                }
            ],
            "windows": {
                "scope": "active_platform",
                "known": [window],
            },
            "workspace": {
                "active_platform": self.platform,
                "attachment": window,
                "page": {
                    "group": "page",
                    "id": f"{self.platform}:page",
                    "role": "page",
                    "label": self.platform.title(),
                    "actionable": False,
                    "selected": False,
                },
                "selection": None,
            },
            "blocker": blocker,
            "transition": None,
            "scene": {
                "status": "current",
                "freshness": "retained_current",
                "scene_revision": 3,
                "current_revision": 3,
                "counts": {"nodes": 1, "actionable": 0},
                "truncated": False,
            },
            "landmarks": [],
            "cleanup_liabilities": [],
            "safe_next_reads": [
                {"command": "changed_since", "since_revision": 3}
            ],
        }
        return self.brief_history.issue(payload, options)

    def process(self, request):
        self.requests.append(request)
        if self.raise_command == request.command:
            raise ConnectionError(f"{self.platform} transport lost")
        if self.fail_command == request.command:
            return Response(
                ok=False,
                protocol=10,
                request_id=request.id if request.id is not None else "",
                error=ErrorPayload(
                    type="ActionFailed",
                    message=f"{self.platform} refused",
                    details=self.fail_details,
                ),
                transport=request.transport,
            )
        if request.command == "brief":
            result = self.navigation_brief(request.args)
        elif request.command == "windows":
            result = {
                "windows": [
                    {
                        **item,
                        "focused": str(item.get("window_id", item.get("hwnd")))
                        == str(self.focused_id),
                    }
                    for item in self.desktop_windows
                ],
                "count": len(self.desktop_windows),
            }
        elif request.command == "attach":
            identity = request.args.get("window_id", request.args.get("hwnd"))
            key = "window_id" if self.platform == "wslg" else "hwnd"
            self.focused_id = str(identity)
            if self.on_attach is not None:
                self.on_attach(str(identity))
            result = {
                "status": "ok",
                "attached": True,
                "window": {key: identity, "title": self.platform.title()},
                "observation": {"status": "ok", "revision": len(self.requests)},
            }
        elif request.command == "status":
            identity = "101" if self.platform == "wslg" else "202"
            key = "window_id" if self.platform == "wslg" else "hwnd"
            result = {
                "status": "ok",
                "child": self.platform,
                "window": {key: identity, "title": self.current_title},
            }
        elif request.command == "observe":
            identity = "101" if self.platform == "wslg" else "202"
            key = "window_id" if self.platform == "wslg" else "hwnd"
            result = {
                "status": "ok",
                "screenshot": self.screenshot,
                "window": {
                    key: identity,
                    "title": self.current_title,
                    "pid": 10 if self.platform == "wslg" else 20,
                    "geometry": dict(self.desktop_windows[0]["geometry"]),
                },
            }
        elif request.command == "wait_for" and isinstance(
            (request.args.get("expect") or {}).get("export_completed"), (str, dict)
        ):
            spec = request.args["expect"]["export_completed"]
            path = spec if isinstance(spec, str) else spec.get("path")
            target = Path(path)
            file_stat = target.stat()
            result = {
                "status": "ok",
                "satisfied": True,
                "polls": 2,
                "elapsed": 0.1,
                "trace": "trace.jsonl",
                "export": {
                    "path": str(target),
                    "size": file_stat.st_size,
                    "mtime_ns": file_stat.st_mtime_ns,
                    "age": 1.0,
                    "fresh": True,
                    "freshness_source": "last_action",
                    "seen_stable": 2,
                    "stable_polls": 2,
                    "satisfied": True,
                },
            }
        elif request.command == "find":
            query = request.args.get("query") or {}
            if (
                self.find_provider_unavailable
                and request.args.get("scope")
                in {"current_window", "active_platform"}
            ):
                result = make_payload(
                    status="inconclusive",
                    scope=str(request.args["scope"]),
                    query=dict(query),
                    searched_windows=[
                        {
                            "platform": self.platform,
                            "identity": (
                                "101" if self.platform == "wslg" else "202"
                            ),
                            "generation": 1,
                            "current": True,
                            "provider_revision": None,
                            "freshness": "unknown",
                            "complete": False,
                            "status": "provider_unavailable",
                            "match_count": 0,
                            "realization": None,
                        }
                    ],
                    matches=[],
                    budget=FindBudget.parse(request.args.get("budget")),
                    freshness="unknown",
                    partial="provider_unavailable",
                )
            elif (
                self.find_absent
                and request.args.get("scope")
                in {"current_window", "active_platform"}
            ):
                result = make_payload(
                    status="absent",
                    scope=str(request.args["scope"]),
                    query=dict(query),
                    searched_windows=[
                        {
                            "platform": self.platform,
                            "identity": (
                                "101" if self.platform == "wslg" else "202"
                            ),
                            "generation": 1,
                            "current": True,
                            "provider_revision": "provider-scene:sha256:"
                            + "3" * 64,
                            "freshness": "fresh",
                            "complete": True,
                            "status": "searched",
                            "match_count": 0,
                            "realization": None,
                        }
                    ],
                    matches=[],
                    budget=FindBudget.parse(request.args.get("budget")),
                    freshness="fresh",
                    next_operation=self.find_absent_next,
                    **({"near_misses": self.find_absent_near_misses} if self.find_absent_near_misses else {}),
                )
            elif request.args.get("scope") in {"current_window", "active_platform"}:
                result = _fake_deep_find(
                    self.platform,
                    dict(query),
                    self.find_label_override,
                )
            else:
                result = {
                    "status": "resolved",
                    "node_id": "tree:document",
                    "matches": [
                        {
                            "id": "tree:document",
                            "name": query.get("name"),
                            "label": self.find_label_override or query.get("name"),
                            "role": "EditControl",
                        }
                    ],
                }
        elif request.command == "applications":
            result = {
                "status": "ok",
                "applications": [
                    {
                        "kind": "aumid",
                        "display_name": "Calculator",
                        "application_id": "App",
                        "app_user_model_id": (
                            "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"
                        ),
                        "package_identity_fingerprint": "a" * 64,
                        "executable": "CalculatorApp.exe",
                    }
                ],
                "shell_associations": [{"extension": ".txt"}],
                "count": 1,
                "truncated": False,
                "replayable": True,
                "inventory_generation": 3,
            }
        else:
            result = {"status": "ok", "command": request.command}
        return Response(
            ok=True,
            protocol=10,
            request_id=request.id if request.id is not None else "",
            result=result,
            transport=request.transport,
        )

    def close(self):
        self.closed = True
        if self.close_error is not None:
            raise self.close_error


def _router(
    *,
    active_platform=None,
    shared_root="/mnt",
    clipboard_bridge=None,
    frame_correlator=None,
):
    wslg = _FakeClient("wslg")
    windows = _FakeClient("windows")
    return (
        FederatedDesktopClient(
            wslg,
            windows,
            active_platform=active_platform,
            shared_root=shared_root,
            clipboard_bridge=clipboard_bridge,
            frame_correlator=frame_correlator or (
                lambda _wslg, _windows, geometry: {
                    "matched": True,
                    "authority": "unique-exact-current-frame-match",
                    "match_origin": {
                        "x": geometry["x"],
                        "y": geometry["y"],
                    },
                    "exact_match_count": 1,
                    "current_frame_only": True,
                }
            ),
        ),
        wslg,
        windows,
    )


def test_windows_fans_out_and_returns_independent_attach_namespaces():
    router, wslg, windows = _router()
    response = router.process(Request(command="windows", id="inventory"))

    assert response.ok is True
    assert response.request_id == "inventory"
    assert response.result["count"] == 2
    assert response.result["counts"] == {"wslg": 1, "windows": 1}
    assert [item["attach"] for item in response.result["windows"]] == [
        {"platform": "wslg", "window_id": "101"},
        {"platform": "windows", "hwnd": "202"},
    ]
    next_request = response.result["next"]
    assert next_request["command"] == "find"
    assert next_request["scope"] == "workspace"
    assert next_request["fresh"] is True
    assert next_request["conditional_attach"]["choose"] == "windows[].attach"
    assert next_request["implicit_inventory_guess"] == "forbidden"
    assert wslg.requests[-1].args["desktop"] is True
    assert windows.requests[-1].args["desktop"] is True
    assert wslg.requests[-1].transport == Transport.IN_PROCESS.value
    assert windows.requests[-1].transport == Transport.STDIO.value


def test_attach_switches_exact_child_and_target_commands_never_broadcast():
    router, wslg, windows = _router()

    local = router.process(
        Request(
            command="attach",
            args={"platform": "wslg", "window_id": "101"},
        )
    )
    assert local.ok is True
    assert local.result["active_platform"] == "wslg"
    assert local.result["window"]["attach"] == {
        "platform": "wslg",
        "window_id": "101",
    }
    router.process(Request(command="observe"))
    assert wslg.requests[-1].command == "observe"
    assert not any(item.command == "observe" for item in windows.requests)

    native = router.process(
        Request(
            command="attach",
            args={"platform": "windows", "hwnd": "202"},
        )
    )
    assert native.result["observation"]["platform"] == "windows"
    router.process(Request(command="act", args={"action": {"type": "click"}}))
    assert windows.requests[-1].command == "act"
    assert sum(item.command == "act" for item in wslg.requests) == 0

    router.process(
        Request(
            command="attach",
            args={"platform": "wslg", "window_id": "101"},
        )
    )
    returned = router.process(Request(command="observe"))
    assert returned.result["platform"] == "wslg"
    assert router.active_platform == "wslg"


def test_attach_success_returns_workspace_brief_continuation():
    router, _, _ = _router()

    response = router.process(
        Request(
            command="attach",
            args={"platform": "wslg", "window_id": "101"},
        )
    )

    assert response.ok is True
    assert response.result["next"] == {
        "command": "brief",
        "arguments": {
            "navigation": {
                "fresh": False,
                "max_bytes": 16_384,
                "max_items": 64,
                "max_fresh_probes": 0,
                "deadline_ms": 2_000,
            }
        },
        "reason": (
            "Attachment proves native identity only; read the workspace, "
            "blocker, cleanup, and latest causal state before reporting "
            "orientation."
        ),
    }


@pytest.mark.parametrize(
    "args,message",
    [
        ({"window_id": "101"}, "requires platform"),
        ({"platform": "linux", "window_id": "101"}, "requires platform"),
        ({"platform": "wslg", "hwnd": "202"}, "refuses a Windows hwnd"),
        (
            {"platform": "windows", "window_id": "101"},
            "refuses a WSLg window_id",
        ),
    ],
)
def test_attach_refuses_missing_unknown_or_cross_namespace_identity(args, message):
    router, wslg, windows = _router()
    response = router.process(Request(command="attach", args=args))
    assert response.ok is False
    assert message in response.error.message
    assert wslg.requests == []
    assert windows.requests == []


def test_failed_switch_clears_binding_instead_of_falling_back_to_old_platform():
    router, wslg, windows = _router(active_platform="wslg")
    windows.fail_command = "attach"

    failed = router.process(
        Request(
            command="attach",
            args={"platform": "windows", "hwnd": "202"},
        )
    )
    assert failed.ok is False
    assert failed.error.details["platform"] == "windows"
    assert router.active_platform is None

    blocked = router.process(Request(command="act", args={"action": {}}))
    assert blocked.ok is False
    assert blocked.error.type == "ActivePlatformRequired"
    assert not any(item.command == "act" for item in wslg.requests)


def test_target_platform_must_match_active_binding():
    router, wslg, windows = _router(active_platform="wslg")
    response = router.process(
        Request(command="observe", args={"platform": "windows"})
    )
    assert response.ok is False
    assert response.error.details["active_platform"] == "wslg"
    assert response.error.details["requested_platform"] == "windows"
    assert wslg.requests == []
    assert windows.requests == []


def test_semantic_handle_platform_drift_refuses_before_child_dispatch():
    router, wslg, windows = _router(active_platform="wslg")
    response = router.process(
        Request(
            command="find",
            args={
                "handle": {
                    "authority": {
                        "platform": "windows",
                    }
                }
            },
        )
    )

    assert response.ok is False
    assert response.error.type == "SemanticHandleRefused"
    assert response.error.details["code"] == "platform_drift"
    assert response.error.details["active_platform"] == "wslg"
    assert response.error.details["handle_platform"] == "windows"
    assert wslg.requests == []
    assert windows.requests == []


def test_installed_windows_find_without_additive_next_is_normalized() -> None:
    payload = _fake_deep_find(
        "windows",
        {"automation_id": "num1Button", "role": "button"},
        "One",
    )
    payload.pop("next")
    normalized = FederatedDesktopClient._deep_find_child_payload(payload)

    assert normalized["status"] == "visible"
    assert normalized["next"] == {
        "command": "act",
        "arguments": {
            "action": {
                "type": "click",
                "query": {
                    "automation_id": "num1Button",
                },
            }
        },
        "reason": (
            "installed child cannot consume its returned handle; "
            "use this exact observed provider selector without rebuilding "
            "native handle fields"
        ),
    }
    assert normalized["matches"][0]["handle"] is None


def test_installed_windows_find_with_null_next_omits_unconsumable_handle() -> None:
    payload = _fake_deep_find(
        "windows",
        {"automation_id": "num1Button", "role": "button"},
        "One",
    )

    normalized = FederatedDesktopClient._deep_find_child_payload(payload)

    assert normalized["matches"][0]["handle"] is None
    assert normalized["next"]["command"] == "act"
    assert normalized["next"]["arguments"] == {
        "action": {
            "type": "click",
            "query": {
                "automation_id": "num1Button",
            },
        }
    }


def test_installed_windows_find_with_null_next_uses_observed_automation_id() -> None:
    payload = _fake_deep_find(
        "windows",
        {"name": "One"},
        "One",
        role_override="ButtonControl",
        automation_id_override="num1Button",
    )

    normalized = FederatedDesktopClient._deep_find_child_payload(payload)

    assert normalized["matches"][0]["handle"] is None
    assert normalized["next"]["arguments"] == {
        "action": {
            "type": "click",
            "query": {"automation_id": "num1Button"},
        }
    }



def test_workspace_find_searches_both_lanes_without_switching_attachment():
    router, wslg, windows = _router(active_platform="wslg")
    response = router.process(
        Request(
            command="find",
            args={
                "query": {"name": "Shared control", "role": "button"},
                "scope": "workspace",
            },
        )
    )

    assert response.ok is True
    result = response.result or {}
    assert result["schema"] == DEEP_FIND_SCHEMA
    assert result["scope"] == "workspace"
    assert result["status"] == "ambiguous"
    assert result["partial"] == "multiple_windows_ambiguous"
    assert {row["state"] for row in result["matches"]} == {
        "visible",
        "other_window",
    }
    assert router.active_platform == "wslg"
    assert wslg.requests[-1].args["scope"] == "active_platform"
    assert windows.requests[-1].args["scope"] == "active_platform"
    assert wslg.requests[-1].args["realization"] == {"enabled": False}
    assert windows.requests[-1].args["realization"] == {"enabled": False}



def test_workspace_find_provider_unavailable_returns_exact_fresh_retry():
    router, wslg, windows = _router(active_platform="wslg")
    wslg.find_provider_unavailable = True
    windows.find_provider_unavailable = True
    query = {"name": "Agent command help"}

    response = router.process(
        Request(
            command="find",
            args={"query": query, "scope": "workspace"},
        )
    )

    assert response.ok is True
    result = response.result or {}
    assert result["status"] == "inconclusive"
    assert result["partial"] == "provider_unavailable"
    assert result["matches"] == []
    assert result["next"] == {
        "command": "find",
        "arguments": {
            "query": query,
            "scope": "workspace",
            "fresh": True,
            "return_handle": True,
            "realization": {"enabled": False},
        },
        "reason": (
            "The first provider child or read was unavailable; retry "
            "this exact workspace query once with fresh evidence and "
            "no view transition."
        ),
    }


def test_fresh_workspace_child_loss_replays_once_then_refuses_guess():
    """The first fresh workspace failure names the failed lanes and replays the
    exact fresh query; the second consecutive failure stops inviting an
    inventory guess; a later success resets the counter."""
    router, wslg, windows = _router(active_platform=None)
    wslg.fail_command = "find"
    windows.fail_command = "find"
    request = Request(
        command="find",
        args={
            "query": {"name": "Agent workspace input", "role": "edit"},
            "scope": "workspace",
            "fresh": True,
        },
    )

    first = router.process(request).result or {}
    assert first["status"] == "inconclusive"
    assert first["partial"] == "child_unavailable"
    assert first["matches"] == []
    assert first["next"]["command"] == "find"
    assert first["next"]["arguments"]["fresh"] is True
    assert first["next"]["arguments"]["query"] == request.args["query"]
    assert "wslg:" in first["next"]["reason"] and "windows:" in first["next"]["reason"]

    second = router.process(request).result or {}
    assert second["next"]["command"] == "windows"
    assert "forbidden" in second["next"]["reason"]
    assert "wslg:" in second["next"]["reason"]

    wslg.fail_command = None
    windows.fail_command = None
    recovered = router.process(request).result or {}
    assert recovered["next"] is None or recovered["next"]["command"] != "windows"
    wslg.fail_command = "find"
    windows.fail_command = "find"
    again = router.process(request).result or {}
    assert again["next"]["command"] == "find"


def test_workspace_find_child_loss_is_inconclusive_not_false_absence():
    router, wslg, windows = _router(active_platform="wslg")
    windows.fail_command = "find"
    response = router.process(
        Request(
            command="find",
            args={
                "query": {"name": "Shared control", "role": "button"},
                "scope": "workspace",
            },
        )
    )

    assert response.ok is True
    result = response.result or {}
    assert result["status"] == "inconclusive"
    assert result["partial"] == "child_unavailable"
    assert len(result["matches"]) == 1
    assert router.active_platform == "wslg"
    assert len([row for row in wslg.requests if row.command == "find"]) == 1


def test_targeted_child_failure_cannot_shadow_public_error_message():
    router, wslg, _ = _router(active_platform="wslg")
    wslg.fail_command = "find"
    wslg.fail_details = {
        "message": "child provider detail",
        "code": "provider_unavailable",
    }

    response = router.process(
        Request(
            command="find",
            args={
                "query": {"name": "Agent workspace input", "role": "edit"},
                "scope": "current_window",
            },
        )
    )

    assert response.ok is False
    assert response.error is not None
    assert response.error.message == "wslg refused"
    assert response.error.details["message"] == "child provider detail"


def test_workspace_find_refuses_insufficient_window_budget_before_children():
    router, wslg, windows = _router(active_platform="wslg")
    response = router.process(
        Request(
            command="find",
            args={
                "query": {"name": "Shared control"},
                "scope": "workspace",
                "budget": {"max_windows": 1},
            },
        )
    )

    assert response.ok is True
    result = response.result or {}
    assert result["status"] == "inconclusive"
    assert result["partial"] == "window_scope_truncated"
    assert not any(row.command == "find" for row in wslg.requests)
    assert not any(row.command == "find" for row in windows.requests)


def test_workspace_find_orients_without_active_attachment():
    """A cold non-fresh workspace find runs the fresh search directly instead
    of naming it as ``next``; both lanes are read fresh
    and the router stays unattached."""
    router, wslg, windows = _router()
    windows.find_absent = True
    response = router.process(
        Request(
            command="find",
            args={"query": {"name": "Shared control"}, "scope": "workspace"},
        )
    )
    assert response.ok is True
    result = response.result or {}
    assert result["schema"] == DEEP_FIND_SCHEMA
    assert result["status"] == "other_window"
    assert result["freshness"] == "fresh"
    assert result["next"]["command"] == "attach"
    assert result["next"]["arguments"] == {"platform": "wslg", "window_id": "101"}
    assert router.active_platform is None
    child_finds = [
        row for client in (wslg, windows) for row in client.requests if row.command == "find"
    ]
    assert len(child_finds) == 2
    assert all(row.args.get("fresh") is True for row in child_finds)



def test_cold_workspace_find_returns_exact_attach_next() -> None:
    router, _, windows = _router()
    windows.find_absent = True

    response = router.process(
        Request(
            command="find",
            args={
                "query": {"name": "Keep", "role": "button"},
                "scope": "workspace",
                "fresh": True,
            },
        )
    )

    assert response.ok is True
    assert response.result["status"] == "other_window"
    assert response.result["next"] == {
        "command": "attach",
        "arguments": {
            "platform": "wslg",
            "window_id": "101",
        },
        "reason": (
            "The unique match is in another exact native window; attach this "
            "returned authority before replaying find or act."
        ),
    }
    assert router.active_platform is None


def test_cold_workspace_absent_carries_child_near_misses_without_next() -> None:
    """A workspace absent stays absent and silent on ``next`` but names
    the controls that shared a word with the query."""
    router, wslg, windows = _router()
    wslg.find_absent = True
    windows.find_absent = True
    wslg.find_absent_near_misses = [
        {
            "observed": {"name": "Commands \u2014 command help", "role": "button", "automation_id": ""},
            "platform": "wslg",
            "identity": "101",
            "shared_tokens": ["command"],
            "state": "other_window",
        }
    ]

    response = router.process(
        Request(
            command="find",
            args={"query": {"name": "Agent command"}, "scope": "workspace", "fresh": True},
        )
    )

    assert response.ok is True
    assert response.result["status"] == "absent"
    assert response.result["next"] is None
    assert response.result["near_misses"] == wslg.find_absent_near_misses
    assert router.active_platform is None


def test_cold_workspace_absent_carries_the_one_child_relaxation_rescoped() -> None:
    """When every lane is absent and exactly one child names a relaxation, the
    workspace verdict stays absent and replays that relaxation at workspace
    scope."""
    router, wslg, windows = _router()
    wslg.find_absent = True
    windows.find_absent = True
    wslg.find_absent_next = {
        "command": "find",
        "arguments": {
            "query": {"name": "Agent command help"},
            "scope": "active_platform",
            "fresh": True,
            "return_handle": True,
            "realization": {"enabled": False},
        },
        "reason": "role 'window' dropped matches exactly one target.",
    }
    query = {"name": "Agent command help", "role": "window"}

    response = router.process(
        Request(
            command="find",
            args={"query": query, "scope": "workspace", "fresh": True},
        )
    )

    assert response.ok is True
    assert response.result["status"] == "absent"
    assert response.result["partial"] is None
    assert response.result["next"]["command"] == "find"
    assert response.result["next"]["arguments"]["query"] == {"name": "Agent command help"}
    assert response.result["next"]["arguments"]["scope"] == "workspace"
    assert router.active_platform is None

    windows.find_absent_next = dict(wslg.find_absent_next)
    both = router.process(
        Request(
            command="find",
            args={"query": query, "scope": "workspace", "fresh": True},
        )
    )
    assert both.result["status"] == "absent"
    assert both.result["next"] is None


def test_cold_partial_unique_match_returns_exact_attach_next() -> None:
    router, _, windows = _router()
    windows.raise_command = "find"

    response = router.process(
        Request(
            command="find",
            args={
                "query": {"name": "Keep", "role": "button"},
                "scope": "workspace",
                "fresh": True,
            },
        )
    )

    assert response.ok is True
    assert response.result["status"] == "inconclusive"
    assert response.result["next"] == {
        "command": "attach",
        "arguments": {
            "platform": "wslg",
            "window_id": "101",
        },
        "reason": (
            "The unique match is in another exact native window; attach this "
            "returned authority before replaying find or act."
        ),
    }
    assert router.active_platform is None
    assert response.result["matches"][0]["handle"] is None


def test_cold_partial_unique_match_omits_pre_attach_handle() -> None:
    test_cold_partial_unique_match_returns_exact_attach_next()


def test_cold_navigation_brief_prioritizes_workspace_find():
    router, _, _ = _router()

    response = router.process(
        Request(command="brief", args={"navigation": {}})
    )

    assert response.ok is True
    target_gate = response.result["router"]["target_selection_gate"]
    assert target_gate["cold"] is True
    assert target_gate["default_next"] == {
        "command": "find",
        "scope": "workspace",
    }
    assert target_gate["implicit_inventory_guess"] == "forbidden"
    assert "exact platform" in target_gate["windows_first_only_when"]
    assert "exact native window title" in (
        target_gate["windows_first_only_when"]
    )
    safe_next = response.result["safe_next_reads"]
    assert any(
        row.get("command") == "find" and row.get("scope") == "workspace"
        for row in safe_next
    )
    assert any(
        row.get("command") == "windows"
        and "exact platform" in row.get("when", "")
        for row in safe_next
    )
    assert router.active_platform is None

def test_windows_next_requires_exact_task_match_or_workspace_find():
    router, _, _ = _router()

    response = router.process(Request(command="windows"))

    assert response.ok is True
    next_request = response.result["next"]
    assert next_request["command"] == "find"
    assert next_request["scope"] == "workspace"
    assert next_request["implicit_inventory_guess"] == "forbidden"
    assert next_request["conditional_attach"]["choose"] == "windows[].attach"
    assert "exact platform" in next_request["conditional_attach"]["when"]
    assert "exact native window title" in (
        next_request["conditional_attach"]["when"]
    )


def _watch_round_desktop(windows):
    """The exact round-1/2 desktop: app, its RAIL mirror, VS Code, shell."""
    windows.desktop_windows = [
        {"hwnd": "65758", "title": "Taskbar", "pid": 7004,
         "process_name": "explorer.exe", "window_class": "Shell_TrayWnd",
         "kind": "desktop_shell", "geometry": {}},
        {"hwnd": "3867960", "title": "VulcansTrace (Ubuntu-26.04)", "pid": 13712,
         "process_name": "msrdc.exe", "window_class": "RAIL_WINDOW",
         "kind": "wslg_mirror", "geometry": {}},
        {"hwnd": "525584",
         "title": "VulcansTrace-Computer-Use [WSL: Ubuntu-26.04] - Visual Studio Code",
         "pid": 8036, "process_name": "Code.exe",
         "window_class": "Chrome_WidgetWin_1", "kind": "application",
         "geometry": {}},
        {"hwnd": "65792", "title": "Program Manager", "pid": 7004,
         "process_name": "explorer.exe", "window_class": "Progman",
         "kind": "desktop_shell", "geometry": {}},
    ]


def test_windows_inventory_excludes_shell_and_mirror_rows_and_links_mirror():
    router, wslg, windows = _router()
    wslg.desktop_windows = [
        {"window_id": "4194319", "title": "VulcansTrace", "pid": 10, "geometry": {}}
    ]
    _watch_round_desktop(windows)

    response = router.process(Request(command="windows"))

    assert response.ok is True
    rows = response.result["windows"]
    assert [(row["platform"], row["title"], row["selection"]) for row in rows] == [
        ("wslg", "VulcansTrace", "candidate"),
        ("windows",
         "VulcansTrace-Computer-Use [WSL: Ubuntu-26.04] - Visual Studio Code",
         "candidate"),
        ("windows", "Taskbar", "excluded"),
        ("windows", "VulcansTrace (Ubuntu-26.04)", "excluded"),
        ("windows", "Program Manager", "excluded"),
    ]
    mirror = rows[3]
    assert mirror["mirror_of"] == {"platform": "wslg", "window_id": "4194319"}
    assert mirror["attach"] == {"platform": "windows", "hwnd": "3867960"}
    assert "wslg lane" in mirror["selection_reason"]
    assert "shell" in rows[2]["selection_reason"]
    assert rows[1]["process_name"] == "Code.exe"
    assert response.result["count"] == 5


def test_windows_inventory_mirror_without_unique_wslg_match_has_no_link():
    router, wslg, windows = _router()
    wslg.desktop_windows = [
        {"window_id": "1", "title": "VulcansTrace", "pid": 10, "geometry": {}},
        {"window_id": "2", "title": "VulcansTrace", "pid": 11, "geometry": {}},
    ]
    _watch_round_desktop(windows)

    rows = router.process(Request(command="windows")).result["windows"]
    mirror = next(row for row in rows if row.get("kind") == "wslg_mirror")
    assert mirror["selection"] == "excluded"
    assert "mirror_of" not in mirror


def test_attach_refuses_retained_mirror_hwnd_and_returns_wslg_attach():
    router, wslg, windows = _router()
    wslg.desktop_windows = [
        {"window_id": "4194319", "title": "VulcansTrace", "pid": 10, "geometry": {}}
    ]
    _watch_round_desktop(windows)
    router.process(Request(command="windows"))
    dispatched_before = len(windows.requests)

    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": 3867960})
    )

    assert response.ok is False
    assert response.error.type == "MirrorWindowRefused"
    assert response.error.details["kind"] == "wslg_mirror"
    assert response.error.details["next"]["command"] == "attach"
    assert response.error.details["next"]["arguments"] == {
        "platform": "wslg", "window_id": "4194319",
    }
    # The Windows lane is read for what the hwnd is now; no attach reaches it.
    assert [request.command for request in windows.requests[dispatched_before:]] == ["windows"]
    assert router.active_platform is None

    # A non-mirror row on the same lane still attaches with its exact title.
    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": 525584, "title": "VulcansTrace-Computer-Use [WSL: Ubuntu-26.04] - Visual Studio Code"})
    )
    assert response.ok is True
    assert router.active_platform == "windows"


def test_attach_refuses_window_a_verified_absent_workspace_find_already_searched():
    """Three verified-absent workspace finds, then
    ``windows``, then attach to an operator window titled like the task noun.
    The attach is an inventory guess and must refuse before dispatch."""
    router, wslg, windows = _router()
    wslg.find_absent = True
    windows.find_absent = True
    for name in ("Search Agent commands", "Agent command", "firewall"):
        absent = router.process(
            Request(command="find", args={"query": {"name": name}, "scope": "workspace", "fresh": True})
        )
        assert absent.result["status"] == "absent"
    router.process(Request(command="windows"))
    attach_calls_before = len([r for r in windows.requests if r.command == "attach"])

    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": "202"})
    )

    assert response.ok is False
    assert response.error.type == "SearchedWindowRefused"
    assert response.error.details["hwnd"] == "202"
    assert response.error.details["retained_title"] == "Windows"
    assert [q["name"] for q in response.error.details["searched_queries"]] == [
        "Search Agent commands", "Agent command", "firewall",
    ]
    assert response.error.details["postcondition"]["completion_blocker"] == "searched_window_no_match"
    assert len([r for r in windows.requests if r.command == "attach"]) == attach_calls_before
    assert router.active_platform is None

    # The WSLg subject was searched too; the refusal is symmetric.
    wslg_response = router.process(
        Request(command="attach", args={"platform": "wslg", "window_id": "101"})
    )
    assert wslg_response.error.type == "SearchedWindowRefused"

    # A wrong title assertion is still a guess.
    wrong = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": "202", "title": "Agents"})
    )
    assert wrong.error.type == "SearchedWindowRefused"

    # The task-bound clause: the exact native title beside the selector
    # attaches and is echoed on the receipt.
    bound = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": "202", "title": "Windows"})
    )
    assert bound.ok is True
    assert bound.result["task_bound_title"] == "Windows"
    assert router.active_platform == "windows"


def test_cold_attach_after_inventory_refuses_without_title_and_echoes_it():
    """``windows`` then ``attach`` to an
    operator window no find has vouched for is a guess. The exact native
    title beside the selector is the deliberate escape and is echoed."""
    router, wslg, windows = _router()
    wslg.desktop_windows = [
        {"window_id": "4194319", "title": "VulcansTrace", "pid": 10, "geometry": {}}
    ]
    _watch_round_desktop(windows)
    router.process(Request(command="windows"))
    attach_calls_before = len([r for r in windows.requests if r.command == "attach"])

    cold = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": 525584})
    )
    assert cold.ok is False
    assert cold.error.type == "ColdAttachRefused"
    assert cold.error.details["hwnd"] == "525584"
    assert cold.error.details["retained_title"] == "VulcansTrace-Computer-Use [WSL: Ubuntu-26.04] - Visual Studio Code"
    assert cold.error.details["next"]["command"] == "find"
    assert cold.error.details["next"]["scope"] == "workspace"
    assert cold.error.details["postcondition"]["completion_blocker"] == "cold_attach_unvouched"
    assert len([r for r in windows.requests if r.command == "attach"]) == attach_calls_before
    assert router.active_platform is None

    wrong = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": 525584, "title": "Visual Studio Code"})
    )
    assert wrong.error.type == "ColdAttachRefused"

    bound = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": 525584, "title": "VulcansTrace-Computer-Use [WSL: Ubuntu-26.04] - Visual Studio Code"})
    )
    assert bound.ok is True
    assert bound.result["task_bound_title"] == "VulcansTrace-Computer-Use [WSL: Ubuntu-26.04] - Visual Studio Code"
    assert router.active_platform == "windows"

    # Symmetric: the WSLg subject is cold too until the task names it.
    subject = router.process(
        Request(command="attach", args={"platform": "wslg", "window_id": "4194319"})
    )
    assert subject.error.type == "ColdAttachRefused"
    named = router.process(
        Request(command="attach", args={"platform": "wslg", "window_id": "4194319", "title": "VulcansTrace"})
    )
    assert named.ok is True


def test_find_next_vouches_for_attach_without_title():
    """A workspace find whose ``next`` is an attach is evidence; that row
    attaches without a title for the rest of the session."""
    router, wslg, windows = _router()
    windows.raise_command = "find"
    router.process(Request(command="windows"))
    found = router.process(
        Request(command="find", args={"query": {"name": "Keep", "role": "button"}, "scope": "workspace", "fresh": True})
    )
    assert found.result["next"]["arguments"] == {"platform": "wslg", "window_id": "101"}

    response = router.process(
        Request(command="attach", args={"platform": "wslg", "window_id": "101"})
    )
    assert response.ok is True
    assert "task_bound_title" not in response.result
    assert router.active_platform == "wslg"


def test_attach_before_any_inventory_is_not_cold():
    """Without a served inventory the router has nothing to gate on; an
    explicit selector attaches as before."""
    router, _, _ = _router()
    response = router.process(
        Request(command="attach", args={"platform": "wslg", "window_id": "101"})
    )
    assert response.ok is True



def test_find_match_clears_searched_window_refusal():
    router, wslg, windows = _router()
    wslg.find_absent = True
    windows.find_absent = True
    router.process(
        Request(command="find", args={"query": {"name": "nothing"}, "scope": "workspace", "fresh": True})
    )
    windows.find_absent = False
    matched = router.process(
        Request(command="find", args={"query": {"name": "Keep", "role": "button"}, "scope": "workspace", "fresh": True})
    )
    assert matched.result["matches"]

    response = router.process(
        Request(command="attach", args={"platform": "wslg", "window_id": "101"})
    )
    assert response.ok is True



def test_attach_without_retained_inventory_does_not_refuse():
    router, _, _ = _router()
    response = router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": 3867960})
    )
    assert response.ok is True

def test_transport_loss_is_source_qualified_and_never_retried_elsewhere():
    router, wslg, windows = _router(active_platform="windows")
    windows.raise_command = "act"

    response = router.process(Request(command="act", id=7, args={"action": {}}))
    assert response.ok is False
    assert response.request_id == 7
    assert response.error.type == "ConnectionError"
    assert response.error.details["platform"] == "windows"
    assert response.error.details["child_transport"] == "stdio"
    assert not any(item.command == "act" for item in wslg.requests)


def test_inventory_failure_is_loud_but_preserves_source_qualified_diagnostics():
    router, _, windows = _router()
    windows.raise_command = "windows"
    response = router.process(Request(command="windows"))

    assert response.ok is False
    assert response.error.type == "FederationInventoryFailed"
    details = response.error.details
    assert details["counts"] == {"wslg": 1, "windows": 0}
    assert details["available_windows"][0]["platform"] == "wslg"
    assert details["platform_errors"]["windows"]["details"]["platform"] == (
        "windows"
    )


def test_a_child_whose_registry_read_failed_keeps_its_listed_rows_and_its_failure():
    """Across the router: the WSLg child answers ``partial`` with
    the rows its X server listed. The merged reply is still a failure, and
    those rows are available beside it rather than dropped."""
    router, wslg, _ = _router()
    wslg.fail_command = "windows"
    wslg.fail_details = {
        "status": "partial",
        "error": "accessibility_inventory_failed",
        "inventory_complete": False,
        "windows": [{"window_id": "101", "title": "Wslg", "attach": {"window_id": "101"}}],
    }
    response = router.process(Request(command="windows"))

    assert response.ok is False
    assert response.error.type == "FederationInventoryFailed"
    details = response.error.details
    assert details["counts"] == {"wslg": 1, "windows": 1}
    assert {row["platform"] for row in details["available_windows"]} == {"wslg", "windows"}
    assert details["platform_errors"]["wslg"]["details"]["inventory_complete"] is False


def test_status_reports_both_children_and_active_platform():
    router, _, _ = _router(active_platform="windows")
    response = router.process(Request(command="status"))
    assert response.ok is True
    assert response.result["status"] == "ok"
    assert response.result["active_platform"] == "windows"
    assert response.result["platforms"]["wslg"]["active"] is False
    assert response.result["platforms"]["windows"]["active"] is True
    assert response.result["platforms"]["windows"]["status"]["platform"] == (
        "windows"
    )

def test_federated_navigation_brief_is_deterministic_and_source_qualified():
    router, wslg, windows = _router(active_platform="windows")
    request = Request(command="brief", args={"navigation": {}})

    first = router.process(request)
    second = router.process(request)

    assert first.ok is True
    assert first.result == second.result
    assert first.result["schema"] == NAVIGATION_BRIEF_SCHEMA
    assert first.result["router"]["kind"] == "federated"
    assert first.result["router"]["active_platform"] == "windows"
    assert [row["platform"] for row in first.result["children"]] == [
        "windows",
        "wslg",
    ]
    assert {
        row["platform"] for row in first.result["windows"]["known"]
    } == {"windows", "wslg"}
    assert first.result["blocker"]["scope"] == {
        "platform": "windows",
        "window_identity": "202",
    }
    assert first.result["budget"]["actual_bytes"] == len(
        canonical_json_bytes(first.result)
    )
    _ = validate_navigation_payload(NAVIGATION_BRIEF_SCHEMA, first.result)
    assert {
        row.get("command") for row in first.result["safe_next_reads"]
    } >= {"find", "mission_validate"}
    mission_next = next(
        row
        for row in first.result["safe_next_reads"]
        if row.get("command") == "mission_validate"
    )
    assert "actually combines both Windows and WSLg" in mission_next["when"]
    assert "exact ordered workflow" in mission_next["reason"]
    assert mission_next["manifest_contract"]["schema"] == (
        "vtcu.cross_os_mission_manifest/1"
    )
    assert mission_next["disallowed_detours"] == [
        "find",
        "navigation_route",
        "manual_mutation",
    ]
    workflow_gate = first.result["router"]["workflow_gate"]
    assert workflow_gate["next"] == {
        "command": "mission_validate",
        "contract_source": "mission_validate.tool_schema",
    }
    assert workflow_gate["manual_mutations_before_validation"] == (
        "forbidden_when_required"
    )
    assert workflow_gate["requires_cross_platform_combination"] is True
    assert workflow_gate["single_platform_owned_cleanup"] == "not_sufficient"
    assert {
        "typed artifact authority",
        "return to the starting lane",
        "owned cleanup within the cross-platform workflow",
    } == set(workflow_gate["requires_mission_when"])
    assert any(
        row.get("code") == "named_target_requires_find"
        and row.get("next") == {
            "command": "find",
            "scope": "current_window",
        }
        for row in first.result["limitations"]
    )
    assert {row.command for row in wslg.requests + windows.requests} == {
        "brief"
    }


def test_federated_navigation_workflow_gate_requires_cross_platform_combination():
    router, _, _ = _router(active_platform="windows")

    response = router.process(Request(command="brief", args={"navigation": {}}))

    assert response.ok is True
    workflow_gate = response.result["router"]["workflow_gate"]
    assert workflow_gate["requires_cross_platform_combination"] is True
    assert workflow_gate["single_platform_owned_cleanup"] == "not_sufficient"
    assert "owned cleanup" not in workflow_gate["requires_mission_when"]


def test_federated_navigation_brief_deduplicates_mandatory_mission_contract():
    router, _, _ = _router(active_platform="wslg")

    response = router.process(Request(command="brief", args={"navigation": {}}))

    assert response.ok is True
    result = response.result
    assert result["router"]["workflow_gate"]["next"] == {
        "command": "mission_validate",
        "contract_source": "mission_validate.tool_schema",
    }
    mission_read = next(
        row
        for row in result["safe_next_reads"]
        if row.get("command") == "mission_validate"
    )
    assert mission_read["manifest_contract"]["schema"] == (
        "vtcu.cross_os_mission_manifest/1"
    )
    assert result["budget"]["actual_bytes"] <= 16_384


def test_federated_navigation_brief_reports_exact_window_delta():
    router, _, windows = _router(active_platform="windows")
    initial = router.process(
        Request(


            command="brief",
            args={"navigation": {"since_revision": 0}},
        )
    )
    assert initial.ok is True
    assert {
        row["identity"] for row in initial.result["windows"]["changes"]
    } == {"windows:202", "wslg:101"}

    windows.current_title = "Findings"
    changed = router.process(
        Request(
            command="brief",
            args={
                "navigation": {
                    "since_revision": initial.result["revision"],
                }
            },
        )
    )

    assert changed.ok is True
    assert changed.result["revision"] == initial.result["revision"] + 1
    assert [
        (row["change"], row["identity"])
        for row in changed.result["windows"]["changes"]
    ] == [("changed", "windows:202")]


def test_federated_fresh_probe_budget_is_shared_and_fully_receipted():
    router, wslg, windows = _router(active_platform="wslg")
    response = router.process(
        Request(
            command="brief",
            args={
                "navigation": {
                    "fresh": True,
                    "max_fresh_probes": 3,
                }
            },
        )
    )

    assert response.ok is True
    assert response.result["router"]["freshness"]["probe_count"] == 3
    assert response.result["router"]["freshness"]["class"] == (
        "retained_current"
    )
    assert response.result["router"]["freshness"]["probes"] == [
        {
            "generation": 1,
            "name": "native_watcher_health",
            "platform": "windows",
            "status": "ok",
        },
        {
            "generation": 1,
            "name": "native_watcher_health",
            "platform": "wslg",
            "status": "ok",
        },
        {
            "count": 1,
            "name": "window_inventory",
            "platform": "wslg",
            "status": "ok",
        },
    ]
    assert wslg.requests[-1].args["navigation"]["max_fresh_probes"] == 2
    assert windows.requests[-1].args["navigation"]["max_fresh_probes"] == 1
    assert response.result["router"]["freshness"]["child_reads"] == [
        {
            "command": "brief",
            "platform": "windows",
            "revision": 1,
            "status": "ok",
        },
        {
            "command": "brief",
            "platform": "wslg",
            "revision": 1,
            "status": "ok",
        },
    ]
    fully_fresh = router.process(
        Request(
            command="brief",
            args={
                "navigation": {
                    "fresh": True,
                    "max_fresh_probes": 4,
                }
            },
        )
    )
    assert fully_fresh.ok is True
    assert fully_fresh.result["router"]["freshness"]["probe_count"] == 4
    assert fully_fresh.result["router"]["freshness"]["class"] == "fresh"


def test_federated_navigation_brief_keeps_child_failure_honest():
    router, _, windows = _router(active_platform="windows")
    windows.fail_command = "brief"

    response = router.process(
        Request(command="brief", args={"navigation": {}})
    )

    assert response.ok is True
    child = next(
        row
        for row in response.result["children"]
        if row["platform"] == "windows"
    )
    assert child["status"] == "unavailable"
    assert response.result["blocker"]["classification"] == "inconclusive"
    assert response.result["blocker"]["evidence_quality"] == "unavailable"
    assert any(
        row["code"] == "child_unavailable"
        and row["platform"] == "windows"
        for row in response.result["limitations"]
    )
    _ = validate_navigation_payload(
        NAVIGATION_BRIEF_SCHEMA,
        response.result,
    )


def test_federated_navigation_brief_orients_without_active_platform():
    router, wslg, windows = _router()

    response = router.process(
        Request(command="brief", args={"navigation": {}})
    )

    assert response.ok is True
    assert response.result["router"]["active_platform"] is None
    assert response.result["blocker"]["classification"] == "inconclusive"
    assert any(
        row.get("code") == "no_active_platform"
        for row in response.result["limitations"]
    )
    assert any(
        row.get("command") == "windows"
        and "initial native attachment" in row.get("reason", "")
        for row in response.result["safe_next_reads"]
    )
    assert {row.command for row in wslg.requests + windows.requests} == {
        "brief"
    }


def test_close_attempts_both_children_and_reports_refusal_without_hanging():
    router, wslg, windows = _router(active_platform="windows")
    wslg.close_error = RuntimeError("local close refused")

    response = router.process(Request(command="close", id="done"))
    assert response.ok is True
    assert response.result["status"] == "closed_with_errors"
    assert response.result["platforms"]["wslg"]["ok"] is False
    assert response.result["platforms"]["windows"]["ok"] is True
    assert wslg.closed is True
    assert windows.closed is True
    assert router.closed is True
    assert router.active_platform is None


def test_hello_advertises_only_common_commands_and_source_qualifies_failure():
    router, _, windows = _router()
    response = router.process(
        Request(command="hello", id=9, client_protocol=10)
    )
    assert response.ok is True
    assert response.result["commands"] == list(
        _COMMANDS + _FEDERATION_COMMANDS + _MISSION_COMMANDS
    )
    assert response.result["platforms"] == ["wslg", "windows"]

    windows.raise_command = "hello"
    failed = router.process(Request(command="hello", client_protocol=10))
    assert failed.ok is False
    assert failed.error.details["platform"] == "windows"


def test_constructor_freezes_the_negotiated_dynamic_child_surface():
    wslg = _FakeClient("wslg")
    windows = _FakeClient("windows")
    dynamic = _COMMANDS + ("_qualification_stop_watcher",)

    def hello(_client_protocol=None):
        return ServerCapabilities(
            protocol_version=10,
            min_client_protocol=1,
            commands=dynamic,
            transports=(Transport.STDIO.value,),
        )

    wslg.hello = hello
    windows.hello = hello
    router = FederatedDesktopClient(wslg, windows)

    assert "_qualification_stop_watcher" in router.commands



def test_windows_lifecycle_routes_explicitly_without_an_implicit_switch():
    router, _, windows = _router(active_platform="wslg")

    response = router.process(
        Request(
            command="applications",
            args={
                "platform": "windows",
                "query": "Calculator",
                "limit": 1,
            },
        )
    )

    assert response.ok is True
    assert windows.requests[-1].command == "applications"
    assert windows.requests[-1].args == {"limit": 400}
    result = response.result or {}
    assert result["applications"][0]["activate"] == {
        "platform": "windows",
        "target": {
            "kind": "aumid",
            "app_user_model_id": (
                "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"
            ),
            "package_identity_fingerprint": "a" * 64,
            "inventory_generation": 3,
        },
    }
    assert result["next"] == {
        "command": "activate",
        "arguments": result["applications"][0]["activate"],
    }
    assert result["shell_associations"] == []
    assert router.active_platform == "wslg"


@pytest.mark.parametrize("command, args", [
    ("launch", {"exe": r"C:\Windows\System32\notepad.exe", "arguments": [], "mode": "best_effort"}),
    ("close_launch", {"mode": "best_effort"}),
])
def test_windows_owned_launch_routes_detached_without_an_active_lane(command, args):
    """A cold federated `launch` answered
    ActivePlatformRequired, so owning a Windows launch first meant attaching -
    and activating - some other window."""
    router, _, windows = _router(active_platform=None)

    response = router.process(Request(command=command, args={"platform": "windows", **args}))

    assert response.ok is True, response.error
    assert windows.requests[-1].command == command
    assert windows.requests[-1].args == args
    assert router.active_platform is None


def test_constructor_refuses_protocol_drift_before_any_dispatch():
    wslg = _FakeClient("wslg")
    windows = _FakeClient("windows")
    windows.protocol = 9
    with pytest.raises(ValueError, match="same protocol"):
        FederatedDesktopClient(wslg, windows)


def test_shared_artifact_workflow_binds_linux_export_to_windows_observation(
    tmp_path,
):
    shared_root = tmp_path / "mnt"
    artifact = shared_root / "c" / "Users" / "Ada" / "threat-intel.stix.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(
        json.dumps({"type": "bundle", "objects": [{"type": "note"}]}),
        encoding="utf-8",
    )
    router, wslg, windows = _router(
        active_platform="wslg", shared_root=shared_root
    )

    completion = router.process(
        Request(
            command="wait_for",
            args={
                "expect": {
                    "export_completed": {
                        "path": str(artifact),
                        "stable_polls": 2,
                    }
                }
            },
        )
    )
    assert completion.ok is True
    registered = router.process(
        Request(
            command="register_shared_artifact",
            args={
                "path": "c/Users/Ada/threat-intel.stix.json",
                "format": "stix",
                "fields": ["type", "objects.length"],
                "values": {"type": "bundle"},
                "verification_token": "bundle",
            },
        )
    )
    assert registered.ok is True
    artifact_id = registered.result["artifact"]["artifact_id"]
    assert registered.result["next"]["path"] == (
        r"C:\Users\Ada\threat-intel.stix.json"
    )
    assert registered.result["artifact"]["linux_receipt"]["platform"] == "wslg"

    blocked = router.process(
        Request(
            command="verify_shared_artifact_open",
            args={"artifact_id": artifact_id},
        )
    )
    assert blocked.ok is False
    assert blocked.error.details["required_platform"] == "windows"

    router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": "202"})
    )

    original_process = windows.process
    activation_requests = []

    def process_with_activation(request):
        if request.command == "activate":
            activation_requests.append(request)
            return Response(
                ok=True,
                protocol=10,
                request_id=request.id or "",
                result={
                    "status": "activated",
                    "activation_id": "win-act:test",
                    "created_hwnds": [202],
                },
                transport=request.transport,
            )
        return original_process(request)

    windows.process = process_with_activation
    activated = router.process(
        Request(
            command="activate",
            args={
                "target": {
                    "kind": "shell_file",
                    "artifact_id": artifact_id,
                    "verb": "open",
                    "association_fingerprint": "a" * 64,
                }
            },
        )
    )
    assert activated.ok is True
    assert activated.result["artifact_id"] == artifact_id
    assert activation_requests[0].args["target"] == {
        "kind": "shell_file",
        "path": r"C:\Users\Ada\threat-intel.stix.json",
        "verb": "open",
        "association_fingerprint": "a" * 64,
    }
    windows.current_title = "threat-intel.stix.json - Notepad"
    verified = router.process(
        Request(
            command="verify_shared_artifact_open",
            args={"artifact_id": artifact_id},
        )
    )
    assert verified.ok is True
    assert verified.result["postconditions"] == {
        "source_artifact_ready": True,
        "linux_export_completed": True,
        "transactional_transfer_completed": False,
        "windows_artifact_open": True,
        "same_artifact_sha256": True,
    }
    assert verified.result["windows_receipt"]["query"] == {"name": "bundle"}
    assert verified.result["windows_receipt"]["window"]["platform"] == "windows"
    projected_match = verified.result["windows_receipt"]["resolution"]["matches"][0]
    assert projected_match["token_observed"] is True
    assert projected_match["label_length"] > 0
    assert "label" not in projected_match

    router.process(
        Request(
            command="attach",
            args={"platform": "wslg", "window_id": "101"},
        )
    )
    final = router.process(
        Request(command="artifact_status", args={"artifact_id": artifact_id})
    )
    assert final.ok is True
    assert final.result["status"] == "complete"
    assert final.result["task_complete"] is True
    assert final.result["postconditions"]["returned_to_wslg"] is True
    assert not any(
        item.command in _FEDERATION_COMMANDS
        for item in wslg.requests + windows.requests
    )


def test_shared_artifact_registration_requires_exact_completion_receipt(tmp_path):
    shared_root = tmp_path / "mnt"
    artifact = shared_root / "c" / "evidence.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text('{"type":"bundle","objects":[]}', encoding="utf-8")
    router, _, _ = _router(active_platform="wslg", shared_root=shared_root)

    response = router.process(
        Request(
            command="register_shared_artifact",
            args={
                "path": str(artifact),
                "format": "stix",
                "verification_token": "bundle",
            },
        )
    )

    assert response.ok is False
    assert response.error.type == "ExportCompletionRequired"


def test_failed_exact_export_wait_invalidates_an_older_completion(tmp_path):
    shared_root = tmp_path / "mnt"
    artifact = shared_root / "c" / "evidence.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text('{"type":"bundle","objects":[]}', encoding="utf-8")
    router, wslg, _ = _router(active_platform="wslg", shared_root=shared_root)
    wait = Request(
        command="wait_for",
        args={"expect": {"export_completed": str(artifact)}},
    )
    assert router.process(wait).ok is True

    wslg.fail_command = "wait_for"
    assert router.process(wait).ok is False
    refused = router.process(
        Request(
            command="register_shared_artifact",
            args={
                "path": str(artifact),
                "format": "stix",
                "verification_token": "bundle",
            },
        )
    )

    assert refused.ok is False
    assert refused.error.type == "ExportCompletionRequired"


def test_shared_artifact_registration_refuses_drift_after_completion(tmp_path):
    shared_root = tmp_path / "mnt"
    artifact = shared_root / "c" / "evidence.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text('{"type":"bundle","objects":[]}', encoding="utf-8")
    router, _, _ = _router(active_platform="wslg", shared_root=shared_root)
    router.process(
        Request(
            command="wait_for",
            args={"expect": {"export_completed": str(artifact)}},
        )
    )
    artifact.write_text(
        '{"type":"bundle","objects":[{"type":"note"}]}', encoding="utf-8"
    )

    response = router.process(
        Request(
            command="register_shared_artifact",
            args={
                "path": str(artifact),
                "format": "stix",
                "verification_token": "bundle",
            },
        )
    )

    assert response.ok is False
    assert response.error.details["reason"] == "signature_changed"


def test_shared_artifact_registration_requires_a_bound_verification_token(tmp_path):
    shared_root = tmp_path / "mnt"
    artifact = shared_root / "c" / "evidence.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text('{"type":"bundle","objects":[]}', encoding="utf-8")
    router, _, _ = _router(active_platform="wslg", shared_root=shared_root)
    router.process(
        Request(
            command="wait_for",
            args={"expect": {"export_completed": str(artifact)}},
        )
    )

    response = router.process(
        Request(
            command="register_shared_artifact",
            args={"path": str(artifact), "format": "stix"},
        )
    )

    assert response.ok is False
    assert "verification_token" in response.error.message


def test_shared_artifact_verification_refuses_hash_drift_or_wrong_window(tmp_path):
    shared_root = tmp_path / "mnt"
    artifact = shared_root / "c" / "evidence.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text('{"type":"bundle","objects":[]}', encoding="utf-8")
    router, _, windows = _router(active_platform="wslg", shared_root=shared_root)
    router.process(
        Request(
            command="wait_for",
            args={"expect": {"export_completed": str(artifact)}},
        )
    )
    registered = router.process(
        Request(
            command="register_shared_artifact",
            args={
                "path": str(artifact),
                "format": "stix",
                "verification_token": "bundle",
            },
        )
    )
    artifact_id = registered.result["artifact"]["artifact_id"]
    router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": "202"})
    )

    wrong_window = router.process(
        Request(
            command="verify_shared_artifact_open",
            args={"artifact_id": artifact_id},
        )
    )
    assert wrong_window.ok is False
    assert wrong_window.error.type == "ArtifactWindowMismatch"

    windows.current_title = "evidence.json - Notepad"
    artifact.write_text('{"type":"bundle","objects":[1]}', encoding="utf-8")
    changed = router.process(
        Request(
            command="verify_shared_artifact_open",
            args={"artifact_id": artifact_id},
        )
    )
    assert changed.ok is False
    assert changed.error.details["reason"] == "signature_changed"


def test_shared_artifact_verification_requires_token_in_observed_match(tmp_path):
    shared_root = tmp_path / "mnt"
    artifact = shared_root / "c" / "evidence.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text('{"type":"bundle","objects":[]}', encoding="utf-8")
    router, _, windows = _router(active_platform="wslg", shared_root=shared_root)
    router.process(
        Request(
            command="wait_for",
            args={"expect": {"export_completed": str(artifact)}},
        )
    )
    registered = router.process(
        Request(
            command="register_shared_artifact",
            args={
                "path": str(artifact),
                "format": "stix",
                "verification_token": "bundle",
            },
        )
    )
    artifact_id = registered.result["artifact"]["artifact_id"]
    router.process(
        Request(command="attach", args={"platform": "windows", "hwnd": "202"})
    )
    windows.current_title = "evidence.json - Notepad"
    windows.find_label_override = "unrelated document"

    response = router.process(
        Request(
            command="verify_shared_artifact_open",
            args={"artifact_id": artifact_id},
        )
    )

    assert response.ok is False
    assert response.error.type == "ArtifactContentNotObserved"


def test_transactional_file_delivery_registers_a_stable_shared_artifact(tmp_path):
    source = tmp_path / "linux-private" / "evidence.json"
    source.parent.mkdir()
    source.write_text('{"type":"bundle","objects":[]}', encoding="utf-8")
    shared_root = tmp_path / "mnt"
    destination = shared_root / "c" / "Users" / "Ada" / "evidence.json"
    destination.parent.mkdir(parents=True)
    router, wslg, windows = _router(
        active_platform="wslg", shared_root=shared_root
    )

    delivered = router.process(
        Request(
            command="transfer_file",
            args={
                "source_path": str(source),
                "destination_path": str(destination),
            },
        )
    )

    assert delivered.ok is True
    delivery_id = delivered.result["delivery_id"]
    assert delivered.result["atomic"] is True
    assert delivered.result["next"]["path"] == r"C:\Users\Ada\evidence.json"
    status = router.process(
        Request(command="transfer_status", args={"delivery_id": delivery_id})
    )
    assert status.result["status"] == "unchanged"
    registered = router.process(
        Request(
            command="register_shared_artifact",
            args={
                "path": str(destination),
                "format": "stix",
                "verification_token": "bundle",
            },
        )
    )
    assert registered.ok is True
    assert (
        registered.result["artifact"]["linux_receipt"]["command"]
        == "transfer_file"
    )
    assert not any(
        item.command in {"transfer_file", "transfer_status"}
        for item in wslg.requests + windows.requests
    )


def test_transfer_registration_binds_hash_not_only_size_and_mtime(tmp_path):
    source = tmp_path / "source.txt"
    source.write_text("VulcansTrace", encoding="utf-8")
    shared_root = tmp_path / "mnt"
    destination = shared_root / "c" / "delivery.txt"
    destination.parent.mkdir(parents=True)
    router, _, _ = _router(
        active_platform="wslg", shared_root=shared_root
    )
    delivered = router.process(
        Request(
            command="transfer_file",
            args={
                "source_path": str(source),
                "destination_path": str(destination),
            },
        )
    )
    original_mtime = delivered.result["destination_mtime_ns"]
    destination.write_bytes(b"x" * delivered.result["bytes"])
    os.utime(destination, ns=(original_mtime, original_mtime))

    registered = router.process(
        Request(
            command="register_shared_artifact",
            args={
                "path": str(destination),
                "format": "text",
                "verification_token": "VulcansTrace",
            },
        )
    )

    assert registered.ok is False
    assert registered.error.type == "SharedArtifactRefused"
    assert registered.error.details["reason"] == "hash_changed"


def test_transfer_registration_refuses_same_byte_inode_replacement(tmp_path):
    source = tmp_path / "source.txt"
    source.write_text("VulcansTrace", encoding="utf-8")
    shared_root = tmp_path / "mnt"
    destination = shared_root / "c" / "delivery.txt"
    destination.parent.mkdir(parents=True)
    router, _, _ = _router(
        active_platform="wslg", shared_root=shared_root
    )
    delivered = router.process(
        Request(
            command="transfer_file",
            args={
                "source_path": str(source),
                "destination_path": str(destination),
            },
        )
    )
    replacement = destination.with_name("replacement.txt")
    replacement.write_bytes(source.read_bytes())
    original_mtime = delivered.result["destination_mtime_ns"]
    os.utime(replacement, ns=(original_mtime, original_mtime))
    replacement.replace(destination)

    registered = router.process(
        Request(
            command="register_shared_artifact",
            args={
                "path": str(destination),
                "format": "text",
                "verification_token": "VulcansTrace",
            },
        )
    )

    assert registered.ok is False
    assert registered.error.details["reason"] == "identity_changed"


class _ClipboardBridge:
    def __init__(self):
        self.values = {
            "wslg": ClipboardSnapshot(format="text/plain", text="linux-before"),
            "windows": ClipboardSnapshot(format="text/plain", text="windows-before"),
        }

    def read(self, platform):
        return self.values[platform]

    def write(self, platform, text):
        self.values[platform] = ClipboardSnapshot(format="text/plain", text=text)

    def clear(self, platform):
        self.values[platform] = ClipboardSnapshot(format="empty")


def test_clipboard_delivery_is_hash_only_status_checked_and_restorable():
    bridge = _ClipboardBridge()
    router, _, _ = _router(
        active_platform="windows", clipboard_bridge=bridge
    )

    delivered = router.process(
        Request(
            command="deliver_clipboard",
            args={
                "platform": "windows",
                "clipboard_content": "cross-OS payload",
            },
        )
    )

    assert delivered.ok is True
    assert "cross-OS payload" not in repr(delivered.result)
    delivery_id = delivered.result["delivery_id"]
    current = router.process(
        Request(
            command="clipboard_delivery_status",
            args={"delivery_id": delivery_id},
        )
    )
    assert current.result["status"] == "current"
    restored = router.process(
        Request(command="restore_clipboard", args={"delivery_id": delivery_id})
    )
    assert restored.result["restored"] is True
    assert bridge.values["windows"].text == "windows-before"


def test_controlled_clipboard_token_never_uses_forbidden_manifest_field():
    bridge = _ClipboardBridge()
    router, _, _ = _router(
        active_platform="windows", clipboard_bridge=bridge
    )

    delivered = router.process(
        Request(
            command="deliver_clipboard",
            args={
                "platform": "windows",
                "controlled_token": "W7CLIPBOARD01",
            },
        )
    )
    assert delivered.ok is True
    assert bridge.values["windows"].text == "W7CLIPBOARD01"
    assert "W7CLIPBOARD01" not in repr(delivered.result)

    both = router.process(
        Request(
            command="deliver_clipboard",
            args={
                "platform": "windows",
                "controlled_token": "W7CLIPBOARD01",
                "clipboard_content": "raw",
            },
        )
    )
    assert both.ok is False
    assert both.error.type == "ValueError"


def test_exact_frame_challenge_correlates_and_switches_exact_windows():
    router, wslg, windows = _router(active_platform="wslg")
    windows.desktop_windows.append(
        {"hwnd": "303", "title": "Control", "pid": 30}
    )

    correlated = router.process(
        Request(
            command="correlate_window",
            args={
                "wslg_window_id": "101",
                "windows_hwnd": "202",
                "control_hwnd": "303",
            },
        )
    )

    assert correlated.ok is True
    correlation_id = correlated.result["correlation_id"]
    assert correlated.result["authority"] == "cross-capture-pixel-correlation"
    assert correlated.result["challenge"]["exact_match_count"] == 1
    assert correlated.result["challenge"]["current_frame_only"] is True
    assert correlated.result["authorizes"] == ["platform_switch"]
    assert "coordinate_projection" in correlated.result["does_not_authorize"]

    attached = router.process(
        Request(
            command="attach_correlated",
            args={
                "correlation_id": correlation_id,
                "platform": "windows",
                "observe": False,
            },
        )
    )
    assert attached.ok is True
    assert attached.result["active_platform"] == "windows"
    assert windows.requests[-1].args["hwnd"] == "202"


def test_frame_correlation_refuses_hwnd_that_does_not_enclose_wslg_surface():
    router, _, windows = _router(active_platform="wslg")
    windows.desktop_windows[0]["geometry"] = {
        "x": 200,
        "y": 200,
        "width": 120,
        "height": 105,
    }

    response = router.process(
        Request(
            command="correlate_window",
            args={"wslg_window_id": "101", "windows_hwnd": "202"},
        )
    )

    assert response.ok is False
    assert response.error.type == "CorrelationChallengeFailed"
    assert "not enclosed" in response.error.message


def test_correlated_attach_refuses_recreated_native_identity():
    router, wslg, windows = _router(active_platform="wslg")
    windows.desktop_windows.append(
        {"hwnd": "303", "title": "Control", "pid": 30}
    )
    correlated = router.process(
        Request(
            command="correlate_window",
            args={
                "wslg_window_id": "101",
                "windows_hwnd": "202",
                "control_hwnd": "303",
            },
        )
    )
    windows.desktop_windows[0]["pid"] = 999

    stale = router.process(
        Request(
            command="attach_correlated",
            args={
                "correlation_id": correlated.result["correlation_id"],
                "platform": "windows",
            },
        )
    )

    assert stale.ok is False
    assert stale.error.type == "CorrelationStale"


class _LocalSession:
    PROTOCOL_VERSION = 10
    COMMANDS = _COMMANDS

    def __init__(self) -> None:
        self.closed = False

    def process(self, request: Dict[str, Any]) -> Dict[str, Any]:
        command = request["command"]
        if command == "windows":
            return {
                "windows": [{"window_id": "101", "title": "WSLg App"}],
                "count": 1,
            }
        if command == "attach":
            return {
                "status": "ok",
                "attached": True,
                "window": {
                    "window_id": request.get("window_id"),
                    "title": "WSLg App",
                },
            }
        if command == "status":
            return self.status()
        return {"status": "ok", "command": command}

    def _hello(self, request: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "status": "ok",
            "protocol": 10,
            "min_client_protocol": 1,
            "commands": list(self.COMMANDS),
        }

    def status(self):
        return {"status": "ok", "child": "wslg"}

    def close(self):
        self.closed = True


def test_session_cli_federates_one_public_jsonl_lifetime(monkeypatch, tmp_path):
    import src.cli as cli
    import src.windows_companion as companion

    local = _LocalSession()
    windows = _FakeClient("windows")
    seen = {}
    monkeypatch.setattr(cli, "_build_session", lambda args: local)
    monkeypatch.setattr(
        cli,
        "_attach_session",
        lambda session, args: {"status": "unattached", "attached": False},
    )

    def fake_open(config, *, stderr=None):
        seen["config"] = config
        return windows

    monkeypatch.setattr(companion, "open_windows_companion", fake_open)
    input_stream = io.StringIO(
        "\n".join(
            json.dumps(payload)
            for payload in (
                {"command": "windows", "id": "w"},
                {
                    "command": "attach",
                    "id": "a",
                    "platform": "wslg",
                    "window_id": "101",
                    "title": "WSLg App",
                    "observe": False,
                },
                {"command": "status", "id": "s"},
                {"command": "close", "id": "c"},
            )
        )
        + "\n"
    )
    output_stream = io.StringIO()
    monkeypatch.setattr("sys.stdin", input_stream)
    monkeypatch.setattr("sys.stdout", output_stream)

    args = build_parser().parse_args(
        [
            "session",
            "--mode",
            "best_effort",
            "--federate-windows",
            "--windows-python",
            "/mnt/c/Python/python.exe",
            "--output",
            str(tmp_path / "federated"),
            "--no-initial-observe",
        ]
    )
    assert args.func is cmd_session
    assert cmd_session(args) == 0

    frames = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    assert frames[0]["event"] == "ready"
    assert frames[0]["result"]["status"]["federated_session"] is True
    assert frames[1]["result"]["count"] == 2
    assert frames[2]["result"]["active_platform"] == "wslg"
    assert frames[3]["result"]["active_platform"] == "wslg"
    assert frames[4]["result"]["status"] == "closed"
    assert seen["config"].output == str(tmp_path / "federated" / "windows")
    assert local.closed is True
    assert windows.closed is True


def test_session_cli_refuses_ready_when_a_child_fails_startup_health(
    monkeypatch, tmp_path
):
    import src.cli as cli
    import src.windows_companion as companion

    local = _LocalSession()
    windows = _FakeClient("windows")
    windows.raise_command = "status"
    monkeypatch.setattr(cli, "_build_session", lambda args: local)
    monkeypatch.setattr(
        cli,
        "_attach_session",
        lambda session, args: {"status": "unattached", "attached": False},
    )
    monkeypatch.setattr(
        companion,
        "open_windows_companion",
        lambda config, stderr=None: windows,
    )
    output_stream = io.StringIO()
    error_stream = io.StringIO()
    monkeypatch.setattr("sys.stdin", io.StringIO('{"command":"close"}\n'))
    monkeypatch.setattr("sys.stdout", output_stream)
    monkeypatch.setattr("sys.stderr", error_stream)

    args = build_parser().parse_args(
        [
            "session",
            "--mode",
            "best_effort",
            "--federate-windows",
            "--windows-python",

            "/mnt/c/Python/python.exe",
            "--output",
            str(tmp_path / "failed-federation"),
        ]
    )
    assert cmd_session(args) == 1
    assert output_stream.getvalue() == ""
    assert "startup health check failed" in error_stream.getvalue()
    assert local.closed is True
    assert windows.closed is True


def test_mission_validate_refuses_implicit_lane_sequence_before_dispatch():
    router, wslg, windows = _router(active_platform="wslg")
    before_wslg = len(wslg.requests)
    before_windows = len(windows.requests)
    manifest = {
        "schema": MISSION_MANIFEST_SCHEMA,
        "mission_id": "lane-sequence-refusal",
        "budget": {
            "deadline_seconds": 30,
            "max_steps": 3,
            "max_mutations": 3,
        },
        "steps": [
            {
                "step_id": "attach-windows",
                "platform": "windows",
                "request": {"command": "attach", "hwnd": "202"},
            },
            {
                "step_id": "return-wslg",
                "platform": "wslg",
                "request": {"command": "attach", "window_id": "101"},
            },
            {
                "step_id": "late-windows-action",
                "platform": "windows",
                "request": {
                    "command": "act",
                    "action": {"type": "click", "name": "Run"},
                },
            },
        ],
        "cleanup": [],
    }

    response = router.process(
        Request(
            command="mission_validate",
            args={"manifest": manifest},
        )
    )

    assert response.ok is True
    assert response.result["valid"] is False
    assert response.result["dispatch_allowed"] is False
    assert response.result["errors"] == [
        {
            "path": "manifest.steps[2].platform",
            "code": "implicit_platform_switch",
            "message": (
                "act targets windows while wslg is active; add an explicit "
                "attach before this step"
            ),
        }
    ]
    assert response.result["mission_executed"] is False
    assert response.result["validation_scope"] == {
        "manifest_contract_valid": False,
        "task_completeness_verified": False,
    }
    assert response.result["postcondition"] == {
        "verified": False,
        "claim_success_allowed": False,
        "claim_blocker": "validation_does_not_execute_work",
    }
    assert response.result["next"] == {
        "command": "mission_validate",
        "when": (
            "after correcting the reported validation error and rechecking "
            "the complete intended workflow; additional errors may remain"
        ),
        "manifest_source": "corrected_complete_manifest",
    }
    assert len(wslg.requests) == before_wslg
    assert len(windows.requests) == before_windows



def test_federated_navigation_route_is_inert_and_executes_through_w7_mission():
    router, wslg, windows = _router()
    attached = router.process(
        Request(
            command="attach",
            args={"platform": "wslg", "window_id": "101", "observe": False},
        )
    )
    assert attached.ok is True
    wslg.find_absent = True
    before_attach_requests = len(
        [request for request in windows.requests if request.command == "attach"]
    )

    proposed = router.process(
        Request(
            command="navigation_route",
            args={
                "goal": {"name": "Windows sentinel", "role": "EditControl"},
                "scope": "workspace",
                "source_brief_revision": None,
                "budget": {
                    "max_bytes": 32_768,
                    "max_steps": 8,
                    "max_mutations": 2,
                    "deadline_seconds": 30,
                },
            },
        )
    )

    assert proposed.ok is True
    assert [row for row in wslg.requests if row.command == "find"][-1].args["fresh"] is False
    assert [row for row in windows.requests if row.command == "find"][-1].args["fresh"] is False
    route = proposed.result
    assert route is not None
    assert route["schema"] == NAVIGATION_ROUTE_SCHEMA
    assert route["source"]["execution"]["runner"] == "mission"
    assert router.active_platform == "wslg"
    assert len([request for request in windows.requests if request.command == "attach"]) == before_attach_requests

    executed = router.process(
        Request(
            command="mission_run",
            args={
                "manifest": route["source"]["execution"]["run_request"][
                    "manifest"
                ]
            },
        )
    )

    assert executed.ok is True
    assert executed.result is not None
    assert executed.result["mission_outcome"] == "verified"
    assert router.active_platform == "wslg"
    assert len(executed.result["cleanup_liabilities"]) == 0


def test_federated_route_unknown_attach_is_terminal_and_never_replayed():
    router, wslg, windows = _router()
    assert router.process(
        Request(
            command="attach",
            args={"platform": "wslg", "window_id": "101", "observe": False},
        )
    ).ok
    wslg.find_absent = True
    proposed = router.process(
        Request(
            command="navigation_route",
            args={
                "goal": {"name": "Windows sentinel", "role": "EditControl"},
                "scope": "workspace",
                "source_brief_revision": None,
                "budget": {
                    "max_bytes": 32_768,
                    "max_steps": 8,
                    "max_mutations": 2,
                    "deadline_seconds": 30,
                },
            },
        )
    )
    assert proposed.ok is True and proposed.result is not None
    windows.raise_command = "attach"

    executed = router.process(
        Request(
            command="mission_run",
            args={
                "manifest": proposed.result["source"]["execution"][
                    "run_request"
                ]["manifest"]
            },
        )
    )

    assert executed.ok is True
    assert executed.result is not None
    assert executed.result["mission_outcome"] == "unknown"
    target_attaches = [
        request for request in windows.requests if request.command == "attach"
    ]
    assert len(target_attaches) == 1
    assert not any(request.command == "find" for request in windows.requests[-2:])


def test_workspace_route_can_orient_without_implicit_active_platform():
    router, wslg, windows = _router()
    wslg.find_absent = True

    proposed = router.process(
        Request(
            command="navigation_route",
            args={
                "goal": {"name": "Windows sentinel", "role": "EditControl"},
                "scope": "workspace",
                "source_brief_revision": None,
                "budget": {
                    "max_bytes": 32_768,
                    "max_steps": 8,
                    "max_mutations": 1,
                    "deadline_seconds": 30,
                },
            },
        )
    )

    assert proposed.ok is True and proposed.result is not None
    assert proposed.result["final"]["target_platform"] == "windows"
    assert router.active_platform is None
    assert not any(request.command == "attach" for request in windows.requests)
    assert proposed.result["source"]["starting_attachment"] is None


def test_workspace_route_child_loss_stays_inconclusive_without_dispatch():
    router, wslg, windows = _router(active_platform="wslg")
    wslg.raise_command = "find"

    proposed = router.process(
        Request(
            command="navigation_route",
            args={
                "goal": {"name": "Windows sentinel", "role": "EditControl"},
                "scope": "workspace",
                "source_brief_revision": None,
                "budget": {
                    "max_bytes": 32_768,
                    "max_steps": 8,
                    "max_mutations": 2,
                    "deadline_seconds": 30,
                },
            },
        )
    )

    assert proposed.ok is True and proposed.result is not None
    assert proposed.result["final"]["expected_state"] == "inconclusive"
    assert proposed.result["steps"] == []
    assert proposed.result["limitations"][0]["code"] == "target_inconclusive"
    assert not any(request.command == "attach" for request in windows.requests)
    assert router.active_platform == "wslg"


def test_route_source_revision_drift_stops_before_find_probe():
    router, wslg, windows = _router(active_platform="wslg")
    initial = router.process(
        Request(
            command="brief",
            args={
                "navigation": {
                    "fresh": False,
                    "since_revision": None,
                    "max_bytes": 16_384,
                    "max_items": 64,
                    "max_fresh_probes": 0,
                    "deadline_ms": 2_000,
                }
            },
        )
    )
    assert initial.ok is True and initial.result is not None
    revision = initial.result["revision"]
    wslg.current_title = "Changed WSLg"
    find_count = sum(request.command == "find" for request in wslg.requests)

    refused = router.process(
        Request(
            command="navigation_route",
            args={
                "goal": {"name": "Target"},
                "scope": "workspace",
                "source_brief_revision": revision,
                "budget": {
                    "max_bytes": 32_768,
                    "max_steps": 8,
                    "max_mutations": 2,
                    "deadline_seconds": 30,
                },
            },
        )
    )

    assert refused.ok is False
    assert refused.error is not None
    assert refused.error.details["code"] == "route_invalidated"
    assert sum(request.command == "find" for request in wslg.requests) == find_count
    assert not any(request.command == "attach" for request in windows.requests)


@pytest.mark.parametrize("surface", ["find", "observe", "workspace", "blocked_act"])
def test_focused_native_modal_route_can_be_followed_without_vouching_sibling(surface):
    router, wslg, windows = _router(active_platform="wslg")
    selector = {"title": "Save a File", "pid": 77, "atspi_root": 2, "atspi_path": [3]}
    router.process(Request(command="windows", args={}))
    wslg.find_absent = True
    windows.find_absent = True
    operation = {
        "command": "attach",
        "arguments": {**selector, "platform": "wslg"},
        "reason": "Inspect the focused modal.",
    }
    wslg.find_absent_next = operation
    original_process = wslg.process

    def process(request):
        if request.command == "act":
            return Response(
                ok=False, protocol=10, request_id=request.id or "",
                error=ErrorPayload(
                    type="ActionFailed", message="External modal has input focus",
                    details={
                        "status": "error",
                        "active_modal": {
                            **selector, "modal": True, "focused": True, "attach": selector,
                        },
                        "next_operation": {**operation, "arguments": selector},
                    },
                ),
                transport=request.transport,
            )
        response = original_process(request)
        if request.command == "observe":
            response.result.update({
                "active_modal": {
                    **selector, "modal": True, "focused": True, "attach": selector,
                },
                "next_operation": operation,
            })
        elif request.command == "find" and surface == "workspace":
            identity = "atspi:77:2:3:Save a File"
            payload = make_payload(
                status="other_window", scope="active_platform", query=request.args["query"],
                searched_windows=[{
                    **response.result["searched_windows"][0],
                    "identity": identity, "current": False, "match_count": 1,
                }],
                matches=[{
                    "handle": None, "state": "other_window", "ancestor_path": [], "rank": 1,
                    "observed": {"name": "Name", "role": "edit", "automation_id": ""},
                    "window": {"platform": "wslg", "identity": identity},
                }],
                budget=FindBudget.parse(None), freshness="fresh", next_operation=operation,
            )
            response.result.clear()
            response.result.update(payload)
        return response

    wslg.process = process
    result = router.process(Request(
        command="act" if surface == "blocked_act" else "observe" if surface == "observe" else "find",
        args={"action": {"type": "press_key", "key": "ctrl+s"}} if surface == "blocked_act" else {
            "query": {"name": "Name"},
            "scope": "workspace" if surface == "workspace" else "current_window",
        } if surface != "observe" else {},
    ))
    if surface == "blocked_act":
        assert not result.ok
        route = result.error.details["next_operation"]
    elif surface != "observe":
        assert result.ok, result.error
        validate_navigation_payload(DEEP_FIND_SCHEMA, result.result)
        route = result.result["next"]
    else:
        assert result.ok, result.error
        route = result.result["next_operation"]
    sibling = router.process(Request(command="attach", args={
        **route["arguments"], "atspi_path": [4],
    }))
    assert not sibling.ok
    assert sibling.error.type == "ColdAttachRefused"
    attached = router.process(Request(command=route["command"], args=route["arguments"]))
    assert attached.ok, attached.error
    assert attached.result["attached"] is True


def test_failed_transactional_attach_keeps_previous_route_usable():
    router, wslg, _ = _router(active_platform="wslg")
    router.process(Request(command="windows", args={}))
    wslg.current_title = "Renamed"
    original_process = wslg.process

    def process(request):
        if request.command == "attach" and request.args.get("title") not in {None, wslg.current_title}:
            return Response(
                ok=False, protocol=10, request_id=request.id or "",
                error=ErrorPayload(
                    type="ActionFailed", message="Explicit title no longer matches",
                    details={
                        "attached": False, "binding_preserved": True, "status": "error",
                        "request": dict(request.args),
                    },
                ),
                transport=request.transport,
            )
        return original_process(request)

    wslg.process = process
    failed = router.process(Request(command="attach", args={
        "platform": "wslg", "window_id": "101", "title": "Wslg",
    }))
    assert failed.error.details["attached"] is False
    assert failed.error.details["active_platform"] == "wslg"
    observed = router.process(Request(command="observe", args={}))
    assert observed.ok, observed.error
    assert observed.result["window"]["window_id"] == "101"
    assert observed.result["window"]["title"] == "Renamed"


def _renamed_window_scenario(
    *,
    candidate_pid: Any = 986201,
    candidate_window_id: str = "4194309",
    candidate_count: int = 1,
    skip_initial_attach: bool = False,
    binding_preserved: bool = True,
    echo_window_id: str | None = None,
    mode: str | None = None,
):
    router, wslg, _ = _router()
    wslg.desktop_windows = [
        {"window_id": "4194309", "title": "source-note.txt", "pid": 986201, "geometry": {}}
    ]
    router.process(Request(command="windows", args={}))
    current_title = "source-note.txt"
    current_pid = 986201
    modal_selector = {"title": "Save a File", "pid": 600259, "atspi_root": 0, "atspi_path": [0]}
    modal_operation = {
        "command": "attach",
        "arguments": {**modal_selector, "platform": "wslg"},
        "reason": "Inspect the focused modal.",
    }

    wslg_original = wslg.process

    def process(request: Request) -> Response:
        nonlocal current_title, current_pid
        if request.command == "attach":
            req_title = request.args.get("title")
            req_id = str(request.args.get("window_id", ""))
            if current_title != "source-note.txt" and req_title == "source-note.txt":
                candidates = [
                    {
                        "window_id": candidate_window_id,
                        "title": current_title if i == 0 else f"other-{i}.txt",
                        "pid": candidate_pid,
                        "attach": {"platform": "wslg", "window_id": candidate_window_id},
                        "platform": "wslg",
                    }
                    for i in range(candidate_count)
                ]
                return Response(
                    ok=False,
                    protocol=10,
                    request_id=request.id or "",
                    error=ErrorPayload(
                        type="window_not_found",
                        message="explicit title constraint does not match the selected native window",
                        details={
                            "status": "error",
                            "error": "window_not_found",
                            "message": "explicit title constraint does not match the selected native window",
                            "attached": False,
                            "binding_preserved": binding_preserved,
                            "request": {
                                "pid": None,
                                "window_id": echo_window_id or req_id,
                                "active": False,
                                "selector": {"title": req_title},
                            },
                            "candidates": candidates,
                            "windows": candidates,
                            "next": {
                                "command": "attach",
                                "choose": "candidates[].attach",
                                "reason": "Choose one native desktop window explicitly.",
                            },
                        },
                    ),
                    transport=request.transport,
                )
            if req_title is not None and req_title not in {current_title, "Save a File"}:
                return Response(
                    ok=False,
                    protocol=10,
                    request_id=request.id or "",
                    error=ErrorPayload(
                        type="window_not_found",
                        message="explicit title constraint does not match the selected native window",
                        details={"status": "error", "error": "window_not_found", "attached": False},
                    ),
                    transport=request.transport,
                )
            title = req_title or current_title
            return Response(
                ok=True,
                protocol=10,
                request_id=request.id or "",
                result={
                    "status": "ok",
                    "attached": True,
                    "window": {
                        "window_id": req_id or "4194309",
                        "title": title,
                        "pid": current_pid,
                    },
                },
                transport=request.transport,
            )
        if request.command == "observe":
            res = {
                "status": "ok",
                "window": {
                    "window_id": "4194309",
                    "title": current_title,
                    "pid": current_pid,
                },
            }
            if current_title == "source-note.txt":
                res.update({
                    "active_modal": {
                        **modal_selector,
                        "modal": True,
                        "focused": True,
                        "attach": modal_selector,
                    },
                    "next_operation": modal_operation,
                })
            return Response(
                ok=True,
                protocol=10,
                request_id=request.id or "",
                result=res,
                transport=request.transport,
            )
        return wslg_original(request)

    wslg.process = process

    if not skip_initial_attach:
        initial = router.process(
            Request(
                command="attach",
                args={"platform": "wslg", "window_id": "4194309", "title": "source-note.txt"},
            )
        )
        assert initial.ok is True
        observed_modal = router.process(Request(command="observe", args={}))
        assert observed_modal.ok is True
        portal_route = observed_modal.result.get("next_operation") or observed_modal.result["active_modal"]["attach"]
        portal_args = portal_route.get("arguments", portal_route)
        portal = router.process(Request(command="attach", args=portal_args))
        assert portal.ok is True
    current_title = "revised-note.txt"
    wslg.desktop_windows[0]["title"] = current_title

    stale = router.process(
        Request(
            command="attach",
            args={"platform": "wslg", "window_id": "4194309", "title": "source-note.txt",
                  **({"mode": mode} if mode is not None else {})},
        )
    )
    assert stale.ok is False
    return router, stale


@pytest.mark.parametrize("mode", [None, "best_effort"], ids=["modeless", "with_mode"])
@pytest.mark.parametrize("continuation_source", ["advertised_next", "raw_candidate"])
def test_renamed_window_recovery_follows_offered_continuation(continuation_source: str, mode: str | None):
    router, stale = _renamed_window_scenario(mode=mode)
    if mode is None:
        # The refused attach named no mode, so the corrected attach cannot:
        # it is complete except for the mode only the caller chooses.
        assert stale.error.details.get("postcondition") == {
            "continuation_available": False,
            "requires_exact_next_replay": False,
            "next_requires": ["mode"],
        }
    else:
        # It carries the mode the refused request was made with: an exact replay.
        assert stale.error.details["next"]["arguments"]["mode"] == mode
        assert stale.error.details.get("postcondition") == {
            "continuation_available": True,
            "requires_exact_next_replay": True,
        }

    if continuation_source == "advertised_next":
        next_cmd = stale.error.details["next"]
        replay_req = Request(command=next_cmd["command"], args={"mode": "best_effort", **next_cmd["arguments"]})
    else:
        candidate_attach = stale.error.details["candidates"][0]["attach"]
        replay_req = Request(command="attach", args=candidate_attach)

    recovered = router.process(replay_req)
    assert recovered.ok is True, recovered.error

    observed = router.process(Request(command="observe", args={}))
    assert observed.ok is True, observed.error
    assert observed.result["window"]["title"] == "revised-note.txt"

    wrong = router.process(
        Request(
            command="attach",
            args={"platform": "wslg", "window_id": "4194309", "title": "wrong-title.txt"},
        )
    )
    assert wrong.ok is False
    assert wrong.error.type == "window_not_found"


@pytest.mark.parametrize(
    "scenario_kwargs",
    [
        {"candidate_pid": 999999},
        {"candidate_pid": None},
        {"candidate_pid": 0},
        {"candidate_pid": -1},
        {"candidate_pid": True},
        {"candidate_window_id": "9999999"},
        {"candidate_count": 2},
        {"skip_initial_attach": True},
        {"binding_preserved": False},
        {"echo_window_id": "9999999"},
    ],
)
def test_renamed_window_recovery_refuses_unsafe_cases(scenario_kwargs: dict):
    router, stale = _renamed_window_scenario(**scenario_kwargs)
    assert stale.error.details["next"] is None
    postcondition = stale.error.details.get("postcondition") or {}
    assert postcondition.get("continuation_available") is False
    assert postcondition.get("completion_blocker") == "renamed_window_continuity_unproven"
    assert "missing_semantic_evidence" in postcondition

    unvouched = router.process(
        Request(
            command="attach",
            args={"platform": "wslg", "window_id": "4194309", "title": "revised-note.txt"},
        )
    )
    assert unvouched.ok is False
    assert unvouched.error.type == "ColdAttachRefused"


def _refusing_router(*, wslg_code=None, windows_code=None, active_platform="wslg"):
    """A workspace find where children decline rather than fail to answer."""
    router, wslg, windows = _router(active_platform=active_platform)
    for child, code in ((wslg, wslg_code), (windows, windows_code)):
        if code is None:
            continue
        child.fail_command = "find"
        child.fail_details = {"outcome": "not_applied", "code": code}
    result = router.process(
        Request(
            command="find",
            args={"query": {"name": "Some Private Window"}, "scope": "workspace"},
        )
    ).result
    return result or {}


def test_a_privacy_refusal_is_not_presented_as_an_unavailable_child():
    """A honoured privacy decision must not read as a transient outage.

    `privacy_boundary` is a refusal code in the contract's own vocabulary,
    but the federated merge only ever read `partial`, so the refusal reached
    the agent as `child_unavailable` and the surface then advised that
    "provider loss is transient", telling the caller to replay a query the
    child had already declined - budget spent on an answer that cannot
    change, phrased as permission to retry past a privacy control.
    """
    result = _refusing_router(
        wslg_code="privacy_boundary", windows_code="privacy_boundary"
    )

    assert result["refusal"] == {
        "code": "privacy_boundary",
        "path": "request.query",
    }
    assert [row["status"] for row in result["searched_windows"]] == [
        "privacy_boundary",
        "privacy_boundary",
    ]
    # `partial` means "cut short"; a refusal means "the answer is no".
    # Publishing both is the self-contradiction the contract refuses.
    assert result["partial"] is None
    assert result.get("next") is None


def test_one_lane_cannot_refuse_on_behalf_of_the_other():
    """Naming a workspace-wide refusal requires unanimity.

    Overstating in the other direction would be just as wrong: the wslg lane
    searched and found nothing, which is not a privacy decision.
    """
    result = _refusing_router(windows_code="privacy_boundary")

    assert result.get("refusal") is None
    statuses = [row["status"] for row in result["searched_windows"]]
    assert "privacy_boundary" in statuses
    assert "searched" in statuses
    # No invented outage either: the refusing lane was not "cut short", and
    # its own row carries the reason.
    assert result["partial"] is None
    # Still no replay advice: one lane's refusal is enough to stop inviting
    # a retry past it, even when we cannot speak for the whole search.
    assert result.get("next") is None


def test_distinct_refusal_codes_name_themselves_and_still_suppress_replay():
    """Different decisions cannot be merged into one, and neither invites a
    replay."""
    result = _refusing_router(
        wslg_code="privacy_boundary", windows_code="handle_invalid"
    )

    assert result.get("refusal") is None
    assert sorted(row["status"] for row in result["searched_windows"]) == [
        "handle_invalid",
        "privacy_boundary",
    ]
    # Neither may be generalised into an outage over the other's decision.
    assert result["partial"] is None
    assert result.get("next") is None


def test_a_genuine_outage_keeps_its_transient_retry_advice():
    """The guard must not swallow the case it was built beside.

    `child_unavailable` and `provider_unavailable` sit in *both* the refusal
    and partial vocabularies, so a first version of this fix read every
    outage as a decision and silently removed the retry advice that makes a
    transient provider loss recoverable.
    """
    router, wslg, windows = _router(active_platform="wslg")
    for child in (wslg, windows):
        child.fail_command = "find"
        child.fail_details = {"outcome": "not_applied", "error": "connection reset"}
    result = router.process(
        Request(
            command="find",
            args={"query": {"name": "Anything"}, "scope": "workspace"},
        )
    ).result or {}

    assert result.get("refusal") is None
    assert result["partial"] == "child_unavailable"
    assert result["next"]["command"] == "find"
    assert result["next"]["arguments"]["query"] == {"name": "Anything"}
    assert result["next"]["arguments"]["fresh"] is True


def test_every_inventory_row_attach_object_names_its_platform():
    """Rule 1 says send the row's attach object unchanged, so it must be usable.

    A child row with no top-level identity arrives carrying the child's
    own default (``{"window_id": ...}`` from
    ``session_dispatch._dispatch_windows``). That used to pass through
    unstamped, so one response could hand back a main window with
    ``platform`` and a modal dialog without it - and the dialog, obeyed
    exactly, was refused "federated attach requires platform". Observed
    on a Notepad++ Save As dialog.
    """
    main_window = {"title": "*new 156 - Notepad++", "hwnd": "1181576"}
    dialog = {
        "title": "Save As",
        "modal": True,
        # No hwnd/window_id at top level: only the child's default object.
        "attach": {"window_id": 2885810},
    }

    rows = [
        FederatedDesktopClient._qualify_window(row, "windows")
        for row in (main_window, dialog)
    ]

    assert [row["attach"].get("platform") for row in rows] == [
        "windows",
        "windows",
    ]
    # The child's own selector survives beside the stamped platform.
    assert rows[1]["attach"]["window_id"] == 2885810
    # Stamping must not mutate the caller's row.
    assert dialog["attach"] == {"window_id": 2885810}
