"""The installed entry refuses a cell authority command before its first effect, or runs it inside the launch.

Consumer-visible behavior only: exit status, stderr, and whether a command
function ran at all. A command function patched to write a marker is the
"effect": if the entry refuses, the marker is never created. The accepted
cases run through a fake ``run_owned`` that executes the callback with
admission established (the same callback the real launcher calls in ``W``), so
the command's own parser sees the pinned arguments the session receives.

The predecessor entry was ``src.cli._dispatch``
reached directly: on a cell it started the worker with no binding and no state
pin. ``test_the_predecessor_entry_body_ran_the_effect_where_this_entry_refuses``
holds that difference.
"""
from __future__ import annotations

import argparse
import os
import sys

import pytest

try:  # Unix-only; the tests below are skipped elsewhere.
    import pwd
except ImportError:  # pragma: no cover - Windows has no secure cell
    pwd = None  # type: ignore[assignment]

from src import cell_a2, cell_entry, cli
from src.platform import a11y_client
from src.platform.contracts import WorkerError

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or pwd is None,
    reason="the secure cell is a Linux deployment",
)

#: One valid invocation per authority command, and the function it would run.
AUTHORITY_INVOCATIONS = [
    ("cmd_session", ["session", "--output", "{state}"]),
    ("cmd_mcp", ["mcp", "--output", "{state}"]),
    ("cmd_daemon", ["daemon", "--output", "{state}"]),
    ("cmd_act", ["act", "--mode", "best_effort", "--type", "click"]),
    ("cmd_run", ["run", "--script", "x.json", "--mode", "best_effort"]),
    ("cmd_observe", ["observe"]),
    ("cmd_screenshot", ["screenshot"]),
    ("cmd_discover", ["discover"]),
    ("cmd_capabilities", ["capabilities"]),
    ("cmd_doctor", ["doctor"]),
    ("cmd_capture_templates", ["capture-templates", "--ui", "x.json"]),
    ("cmd_templates_check", ["templates-check", "--templates-dir", "d"]),
]


@pytest.fixture
def plain_host(monkeypatch):
    """Not the cell: the entry is the dispatch it always was."""
    monkeypatch.setattr(cell_a2, "cell_required", lambda: False)


@pytest.fixture
def cell(monkeypatch):
    """The cell says yes for routing; the caller is not the admitted owner."""
    monkeypatch.setattr(cell_a2, "cell_required", lambda: True)
    monkeypatch.setattr(cell_a2, "owner_refusal", lambda: "this process is not the admitted owner")
    monkeypatch.delenv("XAUTHORITY", raising=False)


def _policy(tmp_path, monkeypatch):
    """The cell's bus policy, admitting this account and no wildcard."""
    policy = tmp_path / "a11y-bus.conf"
    user = pwd.getpwuid(os.getuid()).pw_name
    policy.write_text(f'<busconfig><policy context="default"><allow user="{user}"/></policy></busconfig>')
    monkeypatch.setattr(cell_entry, "BUS_POLICY", str(policy))


def _implicit_credential(tmp_path, monkeypatch, mode: int):
    _policy(tmp_path, monkeypatch)
    share = tmp_path / "share"
    share.mkdir(mode=0o700)
    cookie = share / "Xauthority"
    cookie.write_bytes(b"cookie")
    cookie.chmod(mode)
    monkeypatch.setattr(cell_entry, "CREDENTIAL", str(cookie))
    monkeypatch.delenv("XAUTHORITY", raising=False)
    return cookie


@pytest.fixture
def safe_credential(tmp_path, monkeypatch, cell):
    """A private cookie at the cell's implicit path; the bus admits the caller."""
    return _implicit_credential(tmp_path, monkeypatch, 0o600)


@pytest.fixture
def exposed_credential(tmp_path, monkeypatch, cell):
    """A cookie another account can read at the cell's implicit path."""
    return _implicit_credential(tmp_path, monkeypatch, 0o644)


@pytest.fixture
def inside_launch(monkeypatch):
    """Simulate ``W``: the CLI continuation runs with the kernel binding admitted."""
    def run_owned(kind, argv, **_kwargs):
        assert kind == "cli"
        with monkeypatch.context() as local:
            local.setattr(cell_a2, "owner_refusal", lambda **_: None)
            return cell_entry._run(argv)

    monkeypatch.setattr(cell_a2, "run_owned", run_owned)


def _recording_command(monkeypatch, name: str, seen: list[argparse.Namespace]):
    def command(args):
        seen.append(args)
        return 0

    monkeypatch.setattr(cli, name, command)
    return seen


def test_a_non_cell_host_is_unchanged(plain_host, monkeypatch):
    seen: list = []
    _recording_command(monkeypatch, "cmd_session", seen)

    assert cli.main(["session", "--output", "state/session"]) == 0

    (args,) = seen
    assert args.output == "state/session"


def test_a_cell_session_without_output_is_refused_before_any_effect(
    cell, safe_credential, monkeypatch, tmp_path, capsys
):
    seen: list = []
    _recording_command(monkeypatch, "cmd_session", seen)

    assert cli.main(["session", "--verbosity", "compact"]) == cell_entry.EXIT_REFUSED == 64

    assert seen == []
    assert not (tmp_path / "state").exists()
    assert "--output <dir> is required" in capsys.readouterr().err


def test_a_cell_session_with_unwritable_state_is_refused_before_any_effect(
    cell, safe_credential, monkeypatch, tmp_path, capsys
):
    seen: list = []
    _recording_command(monkeypatch, "cmd_session", seen)
    root = tmp_path / "state"
    root.mkdir()
    root.chmod(0o777)

    assert cli.main(["session", "--output", str(root)]) == 64

    assert seen == []
    assert "refusing to start: session state root" in capsys.readouterr().err


@pytest.mark.parametrize(("function", "argv"), AUTHORITY_INVOCATIONS)
def test_every_authority_command_is_refused_before_its_effect_when_the_credential_is_exposed(
    function, argv, cell, exposed_credential, monkeypatch, tmp_path, capsys
):
    seen: list = []
    _recording_command(monkeypatch, function, seen)
    invocation = [token.replace("{state}", str(tmp_path / "state")) for token in argv]

    assert cli.main(invocation) == 64

    assert seen == []
    assert "X11 credential" in capsys.readouterr().err


def test_the_implicit_credential_is_pinned_and_judged_when_the_caller_named_none(
    cell, exposed_credential, monkeypatch, capsys
):
    seen: list = []
    _recording_command(monkeypatch, "cmd_screenshot", seen)

    assert cli.main(["screenshot"]) == 64

    assert seen == []
    assert os.environ["XAUTHORITY"] == str(exposed_credential)
    assert "X11 credential" in capsys.readouterr().err


def test_a_private_implicit_credential_reaches_the_session_pinned(
    cell, safe_credential, inside_launch, monkeypatch, tmp_path
):
    seen: list = []
    _recording_command(monkeypatch, "cmd_session", seen)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)

    assert cli.main(["session", "--output", str(tmp_path / "state"), "--verbosity", "compact"]) == 0

    (args,) = seen
    assert args.output == str(tmp_path / "state")
    assert args.selector_memory == str(tmp_path / "state" / "selectors")
    assert os.environ["XAUTHORITY"] == str(safe_credential)
    assert list(cwd.iterdir()) == []


@pytest.mark.parametrize("command", ["mcp", "daemon"])
def test_mcp_and_daemon_receive_pinned_session_state(
    command, cell, safe_credential, inside_launch, monkeypatch, tmp_path
):
    seen: list = []
    _recording_command(monkeypatch, f"cmd_{command}", seen)

    assert cli.main([command, "--output", str(tmp_path / "state")]) == 0

    (args,) = seen
    assert args.output == str(tmp_path / "state")
    assert args.selector_memory == str(tmp_path / "state" / "selectors")


def test_doctor_self_test_without_private_evidence_is_refused_before_its_effect(
    cell, safe_credential, monkeypatch, capsys
):
    seen: list = []
    _recording_command(monkeypatch, "cmd_doctor", seen)

    assert cli.main(["doctor", "--self-test"]) == 64

    assert seen == []
    assert "self-test report: --output <dir> is required" in capsys.readouterr().err


def test_doctor_self_test_evidence_is_pinned_private(
    cell, safe_credential, inside_launch, monkeypatch, tmp_path
):
    seen: list = []
    _recording_command(monkeypatch, "cmd_doctor", seen)
    bundle = tmp_path / "bundle"

    assert cli.main(["doctor", "--self-test", "--output", str(bundle)]) == 0

    (args,) = seen
    assert args.output == str(bundle)
    assert bundle.stat().st_mode & 0o777 == 0o700


def test_help_is_printed_by_the_parser_without_a_launch(cell, exposed_credential, capsys):
    assert cli.main(["session", "--help"]) == 0

    output = capsys.readouterr()
    assert "usage:" in output.out
    assert output.err == ""


def test_an_invalid_option_is_a_usage_error_not_a_launch(cell, exposed_credential, capsys):
    assert cli.main(["session", "--no-such-option"]) == 2

    assert "unrecognized arguments" in capsys.readouterr().err


def test_a_dry_run_runs_without_the_launch(cell, exposed_credential, monkeypatch):
    seen: list = []
    _recording_command(monkeypatch, "cmd_run", seen)

    assert cli.main(["run", "--script", "x.json", "--mode", "best_effort", "--dry-run"]) == 0

    assert len(seen) == 1


def test_templates_check_against_a_frame_runs_without_the_launch(cell, exposed_credential, monkeypatch):
    seen: list = []
    _recording_command(monkeypatch, "cmd_templates_check", seen)

    assert cli.main(["templates-check", "--templates-dir", "d", "--frame", "f"]) == 0

    assert len(seen) == 1


@pytest.mark.parametrize(
    ("function", "argv"),
    [
        ("cmd_nested_wayland_cell", ["nested-wayland-cell"]),
        ("cmd_compositor_session", ["compositor-session"]),
        ("cmd_compositor_capture", ["compositor-capture", "--list"]),
        ("cmd_windows_companion", ["windows-companion"]),
    ],
)
def test_a_development_harness_is_refused_on_the_cell(function, argv, cell, monkeypatch, capsys):
    seen: list = []
    _recording_command(monkeypatch, function, seen)

    assert cli.main(argv) == 64

    assert seen == []
    assert "refusing to start" in capsys.readouterr().err


def test_windows_federation_is_refused_on_the_cell(cell, monkeypatch, tmp_path, capsys):
    seen: list = []
    _recording_command(monkeypatch, "cmd_session", seen)

    assert cli.main(["session", "--output", str(tmp_path / "state"), "--federate-windows"]) == 64

    assert seen == []
    assert "interop" in capsys.readouterr().err


def test_the_worker_callback_refuses_a_direct_call_outside_the_binding(cell, monkeypatch, tmp_path, capsys):
    seen: list = []
    _recording_command(monkeypatch, "cmd_session", seen)

    assert cell_entry._run(["session", "--output", str(tmp_path / "state")]) == 64

    assert seen == []
    assert "outside the owner-bound launch" in capsys.readouterr().err


def test_the_predecessor_entry_body_ran_the_effect_where_this_entry_refuses(cell, monkeypatch, tmp_path):
    """``cli._dispatch`` is the predecessor's ``main`` body."""
    monkeypatch.setattr(cell_entry, "CREDENTIAL", str(tmp_path / "missing-credential"))
    seen: list = []
    _recording_command(monkeypatch, "cmd_session", seen)

    assert cli._dispatch(["session", "--output", str(tmp_path / "state")]) == 0
    assert len(seen) == 1  # the predecessor reached the command on the same cell

    assert cli.main(["session"]) == 64  # no output: refused before the command
    assert len(seen) == 1


def test_the_worker_spawn_is_refused_before_any_child_on_the_cell(cell, monkeypatch):
    def never(*args, **kwargs):
        raise AssertionError("the entry must refuse before a child process exists")

    monkeypatch.setattr(a11y_client.subprocess, "Popen", never)
    client = a11y_client.A11yClient()

    with pytest.raises(WorkerError, match="outside the cell's owner-bound launch"):
        client.start()
    assert client.generation == 0 and not client.alive


def test_a_plain_library_client_spawn_is_unchanged_off_the_cell(plain_host, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("spawn reached")

    monkeypatch.setattr(a11y_client.subprocess, "Popen", boom)
    client = a11y_client.A11yClient()

    with pytest.raises(RuntimeError, match="spawn reached"):
        client.start()
