"""The cell A2 entry point pins session state, and judges the display credential, before it launches anything.

Outside the cell, ``python -m src session`` defaults its output and its
learned-selector store to paths relative to the working directory. That
default used to put the owner's state wherever the caller happened to stand: an unwritable
directory failed ``act`` after its effect, a shared one let another principal
create the state first. These tests hold the entry point to its contract: state
lives under one caller-private root named by ``--output``, and anything else is
refused before the launch is requested. So is a start on a display whose X11
credential another account can read or replace: in the cell as provisioned the
cookie was mode 0644 and an account the accessibility bus refuses typed into
the subject with it.

The launch itself is ``src.cell_a2.run_owned`` (the same callback and binding
the installed ``python -m src session`` uses), so these tests record that call
rather than the launcher's exec argv.
"""
from __future__ import annotations

import os
import pwd
from pathlib import Path

import pytest

from ops import cell_a2_session as entry
from src import cell_a2, cell_entry


@pytest.fixture(autouse=True)
def no_inherited_credential(monkeypatch):
    """The developer's own ``XAUTHORITY`` is not the subject of these tests."""
    monkeypatch.delenv("XAUTHORITY", raising=False)


@pytest.fixture
def launch(monkeypatch):
    """Record every accepted run_owned call as ``(continuation kind, argv)``; none reaches a real launcher."""
    calls: list[tuple[str, list[str]]] = []

    def run_owned(kind: str, argv: list[str], **_kwargs: object) -> int:
        calls.append((kind, list(argv)))
        return 0

    monkeypatch.setattr(cell_a2, "run_owned", run_owned)
    return calls


def _cookie(tmp_path, monkeypatch) -> Path:
    policy = tmp_path / "a11y-bus.conf"
    policy.write_text(
        f'<busconfig><policy context="default"><allow user="{pwd.getpwuid(os.getuid()).pw_name}"/></policy></busconfig>'
    )
    monkeypatch.setattr(cell_entry, "BUS_POLICY", str(policy))
    share = tmp_path / "share"
    share.mkdir(mode=0o700)
    cookie = share / "Xauthority"
    cookie.write_bytes(b"cookie")
    cookie.chmod(0o600)
    return cookie


@pytest.fixture
def credential(tmp_path, monkeypatch):
    """A cookie file of the caller's in a directory of the caller's, named by ``XAUTHORITY``; the bus admits the caller."""
    cookie = _cookie(tmp_path, monkeypatch)
    monkeypatch.setenv("XAUTHORITY", str(cookie))
    return cookie


@pytest.fixture
def implicit_credential(tmp_path, monkeypatch):
    """The cell's own cookie: ``XAUTHORITY`` is absent and the entry must pin and judge it."""
    cookie = _cookie(tmp_path, monkeypatch)
    monkeypatch.setattr(cell_entry, "CREDENTIAL", str(cookie))
    monkeypatch.delenv("XAUTHORITY", raising=False)
    return cookie


def _option(argv: list[str], name: str) -> str:
    return argv[argv.index(name) + 1]


def test_state_is_pinned_under_the_output_root_whatever_the_working_directory(tmp_path, monkeypatch):
    elsewhere = tmp_path / "unwritable-cwd"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    root = tmp_path / "state"

    argv, reason = entry.session_arguments(["--verbosity", "compact", "--output", str(root), "--settle", "0.5"])

    assert reason is None
    assert argv[:4] == ["--verbosity", "compact", "--settle", "0.5"]
    assert _option(argv, "--output") == str(root)
    assert _option(argv, "--selector-memory") == str(root / "selectors")
    assert not (elsewhere / "state").exists()
    assert (root / "selectors").stat().st_mode & 0o777 == 0o700


def test_relative_output_is_resolved_before_the_session_can_change_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    argv, _ = entry.session_arguments(["-o", "state"])

    assert _option(argv, "--output") == str(tmp_path / "state")
    assert _option(argv, "--selector-memory") == str(tmp_path / "state" / "selectors")


def test_missing_output_is_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    argv, reason = entry.session_arguments(["--verbosity", "compact"])

    assert argv is None and "--output" in reason
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("mode", [0o777, 0o770, 0o755 | 0o002])
def test_state_root_others_can_write_is_refused(tmp_path, mode):
    root = tmp_path / "state"
    root.mkdir()
    root.chmod(mode)

    argv, reason = entry.session_arguments(["--output", str(root)])

    assert argv is None and "writable by group or others" in reason


def test_state_root_created_by_another_principal_is_refused(tmp_path, monkeypatch):
    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    monkeypatch.setattr(os, "geteuid", lambda: root.stat().st_uid + 1)

    argv, reason = entry.session_arguments(["--output", str(root)])

    assert argv is None and "not by the caller" in reason


def test_state_root_under_a_directory_others_can_rewrite_is_refused(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)

    argv, reason = entry.session_arguments(["--output", str(shared / "state")])

    assert argv is None and str(shared) in reason


def test_state_root_under_a_sticky_shared_directory_is_accepted(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o1777)

    argv, reason = entry.session_arguments(["--output", str(shared / "state")])

    assert reason is None
    assert (shared / "state").stat().st_mode & 0o777 == 0o700


def test_symlinked_state_root_is_judged_by_what_it_names(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    target.chmod(0o777)
    link = tmp_path / "link"
    link.symlink_to(target)

    argv, reason = entry.session_arguments(["--output", str(link)])

    assert argv is None and str(target) in reason


def test_named_selector_store_is_kept_and_held_to_the_same_rule(tmp_path):
    root = tmp_path / "state"
    private = tmp_path / "selectors"
    shared = tmp_path / "shared-selectors"
    shared.mkdir()
    shared.chmod(0o777)

    argv, reason = entry.session_arguments(["--output", str(root), "--selector-memory", str(private)])
    assert reason is None and _option(argv, "--selector-memory") == str(private)

    argv, reason = entry.session_arguments(["--output", str(root), "--selector-memory", str(shared)])
    assert argv is None and reason.startswith("selector store:")


def test_disabled_selector_memory_creates_no_store(tmp_path):
    root = tmp_path / "state"

    argv, reason = entry.session_arguments(["--output", str(root), "--no-selector-memory"])

    assert reason is None
    assert "--no-selector-memory" in argv and "--selector-memory" not in argv
    assert not (root / "selectors").exists()


def test_a_refusal_never_reaches_the_launch(tmp_path, launch, capsys):
    root = tmp_path / "state"
    root.mkdir()
    root.chmod(0o777)

    code = entry.main(["--output", str(root)])

    assert code == entry.EXIT_REFUSED == 64
    assert launch == []
    assert "refusing to start" in capsys.readouterr().err


def test_an_accepted_start_requests_the_owner_bound_launch_with_the_pinned_state(tmp_path, launch, credential):
    root = tmp_path / "state"

    code = entry.main(["--output", str(root), "--verbosity", "compact"])

    assert code == 0
    ((kind, argv),) = launch
    assert kind == "cli"
    assert argv[0] == "session"
    assert _option(argv, "--output") == str(root)
    assert _option(argv, "--selector-memory") == str(root / "selectors")


def test_an_absent_xauthority_is_pinned_to_the_cell_credential(tmp_path, launch, implicit_credential):
    root = tmp_path / "state"

    assert entry.main(["--output", str(root)]) == 0

    assert os.environ["XAUTHORITY"] == str(implicit_credential)
    ((kind, argv),) = launch
    assert kind == "cli"
    assert argv[0] == "session"


def test_an_absent_implicit_credential_is_refused(tmp_path, launch, monkeypatch, capsys):
    monkeypatch.setattr(cell_entry, "CREDENTIAL", str(tmp_path / "missing"))

    assert entry.main(["--output", str(tmp_path / "state")]) == entry.EXIT_REFUSED

    assert launch == []
    assert "refusing to start: X11 credential" in capsys.readouterr().err


@pytest.mark.parametrize(("cookie_mode", "share_mode"), [(0o644, 0o700), (0o602, 0o700), (0o600, 0o777), (0o600, 0o1777)])
def test_a_display_credential_others_can_read_or_replace_never_reaches_the_launch(
    tmp_path, launch, capsys, credential, cookie_mode, share_mode
):
    credential.chmod(cookie_mode)
    credential.parent.chmod(share_mode)

    code = entry.main(["--output", str(tmp_path / "state")])

    assert code == entry.EXIT_REFUSED
    assert launch == []
    assert "refusing to start: X11 credential" in capsys.readouterr().err


def test_a_named_display_credential_that_is_not_there_is_refused(tmp_path, launch, credential):
    credential.unlink()

    assert entry.main(["--output", str(tmp_path / "state")]) == entry.EXIT_REFUSED
    assert launch == []


def test_a_private_display_credential_is_left_for_the_launched_session(tmp_path, launch, credential):
    entry.main(["--output", str(tmp_path / "state")])

    ((kind, _argv),) = launch
    assert kind == "cli"
    assert os.environ["XAUTHORITY"] == str(credential)
