"""Deterministic Windows companion package and installer contracts."""

from __future__ import annotations

import contextlib
import io
import json
import re
import zipfile
from pathlib import Path

import pytest

from src.cli import (
    build_parser,
    cmd_package_windows_companion,
    cmd_session,
    cmd_verify_windows_companion_package,
)
from src.windows_package import (
    WindowsPackageConfig,
    WindowsPackageError,
    build_windows_companion_package,
    verify_windows_companion_package,
)


REPO = Path(__file__).resolve().parents[1]


def test_package_is_deterministic_manifest_closed_and_verifiable(tmp_path):
    first = tmp_path / "first.zip"
    second = tmp_path / "second.zip"
    config = dict(repo=REPO, version="test-1", protocol=10)

    one = build_windows_companion_package(
        WindowsPackageConfig(output=first, **config)
    )
    two = build_windows_companion_package(
        WindowsPackageConfig(output=second, **config)
    )

    assert first.read_bytes() == second.read_bytes()
    assert one["sha256"] == two["sha256"]
    assert one["verified"] is True
    verified = verify_windows_companion_package(first)
    assert verified["protocol"] == 10
    assert verified["version"] == "test-1"
    assert verified["install_scope"] == "per-user"
    assert verified["service_installed"] is False

    with zipfile.ZipFile(first) as archive:
        manifest = json.loads(
            archive.read("vtcu-windows-companion/manifest.json")
        )
        paths = {item["path"] for item in manifest["files"]}
        assert "app/src/__main__.py" in paths
        assert "app/requirements-windows-companion.txt" in paths
        assert {"install.ps1", "uninstall.ps1", "README.md"} <= paths
        assert not any("__pycache__" in path for path in paths)


def test_package_verifier_refuses_extra_or_unsafe_members(tmp_path):
    package = tmp_path / "package.zip"
    build_windows_companion_package(
        WindowsPackageConfig(
            repo=REPO,
            output=package,
            version="test-1",
        )
    )
    with zipfile.ZipFile(package, "a") as archive:
        archive.writestr("vtcu-windows-companion/unregistered.txt", "drift")

    with pytest.raises(WindowsPackageError, match="closure mismatch"):
        verify_windows_companion_package(package)

    unsafe = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(unsafe, "w") as archive:
        archive.writestr("../escape", "bad")
    with pytest.raises(WindowsPackageError, match="unsafe archive member"):
        verify_windows_companion_package(unsafe)


def test_package_builder_refuses_symlink_output(tmp_path):
    target = tmp_path / "target.zip"
    target.write_bytes(b"keep")
    alias = tmp_path / "alias.zip"
    alias.symlink_to(target)

    with pytest.raises(WindowsPackageError, match="symbolic link"):
        build_windows_companion_package(
            WindowsPackageConfig(
                repo=REPO,
                output=alias,
                version="test-1",
            )
        )

    assert target.read_bytes() == b"keep"


def test_package_builder_refuses_symlinked_source_module(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    real_module = tmp_path / "outside.py"
    real_module.write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "src" / "linked.py").symlink_to(real_module)
    (repo / "requirements-windows-companion.txt").write_text(
        "example==1\n", encoding="utf-8"
    )
    assets = repo / "packaging" / "windows-companion"
    assets.mkdir(parents=True)
    for name in ("install.ps1", "uninstall.ps1", "README.md"):
        (assets / name).write_text(name, encoding="utf-8")

    with pytest.raises(WindowsPackageError, match="source is a symlink"):
        build_windows_companion_package(
            WindowsPackageConfig(
                repo=repo,
                output=tmp_path / "package.zip",
                version="test-1",
            )
        )


def test_installer_is_per_user_receipted_staged_and_service_free():
    installer = (
        REPO / "packaging" / "windows-companion" / "install.ps1"
    ).read_text(encoding="utf-8")
    uninstaller = (
        REPO / "packaging" / "windows-companion" / "uninstall.ps1"
    ).read_text(encoding="utf-8")

    assert "$env:LOCALAPPDATA" in installer
    assert "Get-FileHash" in installer
    assert ".stage-" in installer and ".backup-" in installer
    assert "install-receipt.json" in installer
    assert "service_installed = $false" in installer
    assert "-3.11 -m venv" in installer
    assert "Package contains an unregistered file" in installer
    assert "InstallRoot must be below the per-user" in installer
    assert "-SkipDependencies requires" in installer
    assert "ReparsePoint" in installer and "ReparsePoint" in uninstaller
    assert "$Cursor = $Target" in installer
    assert "Remove-Item -LiteralPath $Target" in uninstaller
    assert "Installation receipt does not authorize" in uninstaller
    assert "New-Service" not in installer
    assert "Start-Service" not in installer


def test_installer_verifies_the_launch_a_federated_session_performs(monkeypatch):
    """The installer's startup check stands for the bridge's launch only while it starts the companion the
    same way: the same bootstrap, the same session arguments.  A check that starts something else (as the
    bare ``import src`` did) receipts an installation that the bridge then cannot start."""
    import src.windows_companion as companion

    installer = (
        REPO / "packaging" / "windows-companion" / "install.ps1"
    ).read_text(encoding="utf-8")
    monkeypatch.setattr(companion, "resolve_windows_python", lambda _: "python.exe")
    monkeypatch.setattr(
        companion,
        "wsl_to_windows_path",
        lambda value: "$AppRoot" if value == "/repo" else '(Join-Path $WorkRoot "output")',
    )
    argv = companion.build_windows_session_argv(
        companion.WindowsCompanionConfig(windows_python="python.exe", repo="/repo", output="/state")
    )

    bootstrap = argv[argv.index("-c") + 1]
    assert f"$Bootstrap = @'\n{bootstrap}\n'@" in installer
    spelled = ", ".join(
        "$Bootstrap" if value == bootstrap else value if value.startswith(("$", "(")) else f'"{value}"'
        for value in argv[1:]
    )
    assert f"$Arguments = @({spelled})" in installer


def test_installed_launcher_fixes_only_session_options_the_cli_accepts():
    """The installer writes ``vtcu-companion.cmd``, the companion's native diagnostic launcher: it starts
    ``python -m src session`` with fixed options and has no startup check of its own, so an option the CLI no
    longer accepts ends it with exit 2 before the session starts (``--no-coverage``, removed
    from the CLI, stayed in the launcher). Every option it fixes must parse as the session command."""
    installer = (
        REPO / "packaging" / "windows-companion" / "install.ps1"
    ).read_text(encoding="utf-8")
    block = re.search(r'\$LauncherText = @"\n(.*?)\n"@', installer, re.S)
    assert block is not None, "install.ps1 no longer writes the launcher from $LauncherText"
    commands = [line for line in block.group(1).splitlines() if " -m src " in line]
    assert len(commands) == 1
    interpreter, _, rest = commands[0].partition(" -m src ")
    assert interpreter == '"$FinalPython" -X utf8 -u'
    fixed = rest.split()
    assert fixed[0] == "session" and fixed[-1] == "%*"
    refused = io.StringIO()
    with contextlib.redirect_stderr(refused):
        try:
            args = build_parser().parse_args(fixed[:-1])
        except SystemExit as exc:
            pytest.fail(f"the launcher's fixed options are refused by the CLI (exit {exc.code}): "
                        f"{refused.getvalue().strip()}")
    assert args.func is cmd_session


def test_package_cli_builds_and_verifies(monkeypatch, tmp_path):
    output = tmp_path / "cli.zip"
    args = build_parser().parse_args(
        [
            "package-windows-companion",
            "--repo",
            str(REPO),
            "--output",
            str(output),
            "--package-version",
            "cli-test",
        ]
    )
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdout", stdout)
    assert args.func is cmd_package_windows_companion
    assert cmd_package_windows_companion(args) == 0
    assert json.loads(stdout.getvalue())["verified"] is True

    verify_args = build_parser().parse_args(
        ["verify-windows-companion-package", str(output)]
    )
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdout", stdout)
    assert verify_args.func is cmd_verify_windows_companion_package
    assert cmd_verify_windows_companion_package(verify_args) == 0
    assert json.loads(stdout.getvalue())["version"] == "cli-test"
