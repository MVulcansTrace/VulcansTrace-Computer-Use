"""Hermetic Windows-companion platform-boundary tests."""

from __future__ import annotations

import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.cli import build_parser, cmd_windows_companion
from src.sdk.contracts import (
    ErrorPayload,
    Request,
    Response,
    ServerCapabilities,
    Transport,
)
from src.sdk.navigation_contract import NAVIGATION_BRIEF_SCHEMA
from src.sdk.windows_companion_client import WindowsCompanionClient
from src.windows_companion import (
    WindowsCompanionConfig,
    build_windows_session_argv,
    wsl_to_windows_path,
)


class _FakeTransport:
    protocol = 10
    commands = ("hello", "windows", "attach", "status", "close")
    closed = False
    initial_status = {"protocol": 10, "commands": list(commands)}

    def __init__(self) -> None:
        self.requests = []

    def start(self):
        return {
            "event": "ready",
            "ok": True,
            "protocol": 10,
            "result": {"status": self.initial_status, "observation": None},
        }

    def hello(self, client_protocol=None):
        return ServerCapabilities(
            protocol_version=10,
            min_client_protocol=1,
            commands=self.commands,
            transports=(Transport.STDIO.value,),
        )

    def process(self, request):
        self.requests.append(request)
        if request.command == "windows":
            result = {
                "windows": [
                    {
                        "window_id": 459990,
                        "title": "Notepad++",
                        "attach": {"window_id": 459990},
                    }
                ],
                "count": 1,
            }
        elif request.command == "attach":
            result = {
                "status": "ok",
                "attached": True,
                "window": {
                    "window_id": int(request.args["window_id"]),
                    "title": "Notepad++",
                },
            }
        else:
            result = {"status": "ok"}
        return Response(
            ok=True,
            protocol=10,
            request_id=request.id if request.id is not None else "",
            result=result,
            transport=Transport.STDIO.value,
        )

    def close(self):
        self.closed = True


def test_windows_results_expose_platform_qualified_hwnd_attach():
    transport = _FakeTransport()
    client = WindowsCompanionClient(transport)  # type: ignore[arg-type]
    response = client.process(Request(command="windows", id="w1"))
    assert response.ok is True
    assert response.result["platform"] == "windows"
    assert response.result["companion_transport"] == "wsl_interop_stdio"
    assert response.result["windows"] == [
        {
            "window_id": 459990,
            "title": "Notepad++",
            "platform": "windows",
            "hwnd": "459990",
            "attach": {"platform": "windows", "hwnd": "459990"},
        }
    ]


def test_platform_qualified_attach_translates_hwnd_only_at_child_boundary():
    transport = _FakeTransport()
    client = WindowsCompanionClient(transport)  # type: ignore[arg-type]
    response = client.process(
        Request(
            command="attach",
            args={"platform": "windows", "hwnd": "459990", "observe": False},
        )
    )
    child_request = transport.requests[-1]
    assert child_request.args == {"window_id": "459990", "observe": False}
    assert response.result["window"]["attach"] == {
        "platform": "windows",
        "hwnd": "459990",
    }


def test_attach_refuses_cross_platform_or_conflicting_native_identity():
    client = WindowsCompanionClient(_FakeTransport())  # type: ignore[arg-type]
    wrong_platform = client.process(
        Request(command="attach", args={"platform": "wslg", "hwnd": "1"})
    )
    assert wrong_platform.ok is False
    assert wrong_platform.error.message.endswith("'windows' or 'win32'")
    assert wrong_platform.error.details["platform"] == "windows"

    conflict = client.process(
        Request(command="attach", args={"hwnd": "1", "window_id": "2"})
    )
    assert conflict.ok is False
    assert conflict.error.message == "attach hwnd and window_id disagree"
    assert conflict.error.details["hwnd"] == "1"


def test_ready_and_status_are_source_qualified():
    client = WindowsCompanionClient(_FakeTransport())  # type: ignore[arg-type]
    ready = client.start()
    assert ready["result"]["status"]["platform"] == "windows"
    assert client.initial_status["companion_transport"] == "wsl_interop_stdio"


def test_nested_attach_observation_is_source_qualified():
    transport = _FakeTransport()

    def attach_with_observation(request):
        return Response(
            ok=True,
            protocol=10,
            result={"attached": True, "observation": {"status": "ok"}},
            transport=Transport.STDIO.value,
        )

    transport.process = attach_with_observation
    client = WindowsCompanionClient(transport)  # type: ignore[arg-type]
    response = client.process(Request(command="attach", args={"hwnd": "1"}))
    assert response.result["observation"]["platform"] == "windows"



def test_navigation_brief_preserves_frozen_top_level_schema():
    transport = _FakeTransport()
    payload = {
        "schema": NAVIGATION_BRIEF_SCHEMA,
        "sentinel": "exact",
    }

    def navigation_brief(request):
        return Response(
            ok=True,
            protocol=10,
            request_id=request.id if request.id is not None else "",
            result=payload,
            transport=Transport.STDIO.value,
        )

    transport.process = navigation_brief
    client = WindowsCompanionClient(transport)  # type: ignore[arg-type]
    response = client.process(Request(command="brief", id="brief-1"))

    assert response.ok is True
    assert response.result == payload
    assert response.transport == Transport.STDIO.value

def test_child_domain_error_details_are_source_qualified():
    transport = _FakeTransport()

    def failed_request(request):
        return Response(
            ok=False,
            protocol=10,
            request_id=request.id if request.id is not None else "",
            error=ErrorPayload(
                type="ActionFailed",
                message="not applied",
                details={"outcome": "not_applied"},
            ),
            transport=Transport.STDIO.value,
        )

    transport.process = failed_request
    client = WindowsCompanionClient(transport)  # type: ignore[arg-type]
    response = client.process(Request(command="act", id="failed-1"))
    assert response.ok is False
    assert response.error.details == {
        "outcome": "not_applied",
        "platform": "windows",
        "companion_transport": "wsl_interop_stdio",
    }


def test_qualification_transport_fault_is_armed_and_phase_exact(monkeypatch):
    import src.sdk.windows_companion_client as companion_client

    class InjectedExit(RuntimeError):
        pass

    def injected_exit(code):
        raise InjectedExit(str(code))

    monkeypatch.setattr(companion_client.os, "_exit", injected_exit)
    monkeypatch.setenv(
        "VTCU_QUALIFICATION_COMPANION_TRANSPORT_FAULT_ARMED", "1"
    )

    before_transport = _FakeTransport()
    before = WindowsCompanionClient(before_transport)  # type: ignore[arg-type]
    monkeypatch.setenv(
        "VTCU_QUALIFICATION_COMPANION_TRANSPORT_FAULT",
        "before_dispatch:status",
    )
    with pytest.raises(InjectedExit, match="86"):
        before.process(Request(command="status", id="before"))
    assert before_transport.requests == []

    after_transport = _FakeTransport()
    after = WindowsCompanionClient(after_transport)  # type: ignore[arg-type]
    monkeypatch.setenv(
        "VTCU_QUALIFICATION_COMPANION_TRANSPORT_FAULT",
        "after_response:status",
    )
    with pytest.raises(InjectedExit, match="86"):
        after.process(Request(command="status", id="after"))
    assert [request.id for request in after_transport.requests] == ["after"]

    monkeypatch.delenv("VTCU_QUALIFICATION_COMPANION_TRANSPORT_FAULT_ARMED")
    unarmed = WindowsCompanionClient(_FakeTransport())  # type: ignore[arg-type]
    assert unarmed.process(Request(command="status")).ok is True


def test_windows_paths_are_not_retranslated():
    assert wsl_to_windows_path(r"C:\VTCU\repo") == r"C:\VTCU\repo"
    unc = r"\\wsl.localhost\Ubuntu\home\user\repo"
    assert wsl_to_windows_path(unc) == unc


def test_session_argv_reuses_existing_session_command_without_a_shell(monkeypatch):
    import src.windows_companion as companion

    monkeypatch.setattr(companion, "resolve_windows_python", lambda _: "/mnt/c/py.exe")
    monkeypatch.setattr(
        companion,
        "wsl_to_windows_path",
        lambda value: r"C:\translated" + ("\\repo" if "repo" in value else "\\state"),
    )
    argv = build_windows_session_argv(
        WindowsCompanionConfig(repo="/repo", output="/state")
    )
    assert argv[0] == "/mnt/c/py.exe"
    assert "session" in argv
    assert "--no-initial-observe" in argv
    assert "shell=True" not in " ".join(argv)


def test_windows_companion_command_is_registered():
    args = build_parser().parse_args(
        [
            "windows-companion",
            "--mode",
            "best_effort",
            "--windows-python",
            "/mnt/c/Python/python.exe",
            "--output",
            "state/win",
        ]
    )
    assert args.func is cmd_windows_companion
    assert args.windows_python == "/mnt/c/Python/python.exe"
    assert args.output == "state/win"


def test_windows_companion_child_argv_carries_the_operators_mode(monkeypatch):
    """The child `session` command admits its startup attach, so the bridge
    forwards the operator's explicit --mode (never a default)."""
    import src.windows_companion as companion

    monkeypatch.setattr(companion, "resolve_windows_python", lambda _: "/mnt/c/py.exe")
    monkeypatch.setattr(
        companion,
        "wsl_to_windows_path",
        lambda value: r"C:\translated" + ("\\repo" if "repo" in value else "\\state"),
    )
    argv = build_windows_session_argv(
        WindowsCompanionConfig(repo="/repo", output="/state", mode="best_effort")
    )
    assert "--mode" in argv
    assert argv[argv.index("--mode") + 1] == "best_effort"


def test_windows_companion_runtime_manifest_pins_available_opencv_variant():
    requirements = Path("requirements-windows-companion.txt").read_text(
        encoding="utf-8"
    )
    pins = {
        line.strip()
        for line in requirements.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert "opencv-python==4.14.0.94" in pins
    assert not any(pin.startswith("opencv-python-headless==") for pin in pins)
    assert "uiautomation==2.0.29" in pins
    assert "pyautogui==0.9.54" in pins
    assert "websockets==17.0.1" in pins
    assert "rapidocr-onnxruntime==1.2.3" in pins
    assert "onnxruntime==1.27.0" in pins


def test_open_companion_reaps_child_when_handshake_fails(monkeypatch):
    import src.windows_companion as companion

    class FailingClient:
        protocol = 10

        def __init__(self):
            self.closed = False

        def start(self):
            return {"event": "ready", "ok": True, "protocol": 10}

        def hello(self, client_protocol):
            raise ConnectionError("handshake failed")

        def close(self):
            self.closed = True

    client = FailingClient()
    monkeypatch.setattr(companion, "build_windows_session_argv", lambda _: ("py",))
    monkeypatch.setattr(companion, "StdioProcessClient", lambda *a, **k: object())
    monkeypatch.setattr(companion, "WindowsCompanionClient", lambda _: client)
    with pytest.raises(ConnectionError, match="handshake failed"):
        companion.open_windows_companion(WindowsCompanionConfig())
    assert client.closed is True


def test_cli_passes_streams_and_config_to_bridge(monkeypatch):
    import src.windows_companion as companion

    seen = {}

    def fake_serve(config, input_stream, output_stream, *, stderr=None):
        seen.update(
            config=config,
            input_stream=input_stream,
            output_stream=output_stream,
            stderr=stderr,
        )

    monkeypatch.setattr(companion, "serve_windows_companion", fake_serve)
    stdin = io.StringIO('{"command":"close"}\n')
    stdout = io.StringIO()
    stderr = io.StringIO()
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr("sys.stdout", stdout)
    monkeypatch.setattr("sys.stderr", stderr)
    args = SimpleNamespace(
        windows_python="py.exe",
        windows_repo=None,
        output="state/windows-companion",
        startup_timeout=12.0,
        request_timeout=13.0,
        mode="best_effort",
    )
    assert cmd_windows_companion(args) == 0
    assert seen["config"].startup_timeout == 12.0
    assert seen["config"].mode == "best_effort"
    assert seen["input_stream"] is stdin
    assert seen["output_stream"] is stdout
    assert seen["stderr"] is stderr
