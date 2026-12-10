"""Protocol-11 activation authority and cleanup contract tests.

The shell_file primitive ``_activate_shell_file`` is dispatched only once its
``win32.ShellExecuteExW`` admission returns, and the aumid primitive
``_activate_aumid`` only once its ``ActivateApplication`` admission returns:
a refused admission leaves no dispatch evidence (the shipped primitive, the
manager, a whole session and the MCP surface, with only native/host leaves
standing in).
"""

from __future__ import annotations

import ast
import contextlib
import copy
import ctypes
import json
import ntpath
import os
import sys
import types
import uuid
from ctypes import wintypes
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from src.backends.win import WinBackend
from src.backends.win import activation as act_mod
from src.backends.win.activation import (
    APPLICATION_LIMIT,
    SAFE_SHELL_EXTENSIONS,
    WindowsActivationManager,
    validate_shell_file_target,
)
from src.backends.win import _helpers
from src.backends.win.windows import WindowMixin
from src.mcp_agent_results import _never_dispatched
from src.mcp_server import McpSessionServer
from src.platform import authority
from src.platform.contracts import AuthorityRefusedError, InputError
from src.platform.dispatch_scope import YES, mark
from src.platform.dispatch_scope import (
    AUXILIARY,
    NO,
    PRIMARY,
    auxiliary_scope,
    begin_request_scope,
    current_scope,
    end_request_scope,
    publish_execution,
    retry_safety,
)
from src.runjournal import RunJournalWriter
from src.session import DesktopSession, _read_json_object
from src.session_authority import OperationAuthority, sink_refusal_envelope
from tests.authority_helpers import best_effort_operation
from tests.authority_helpers import admission_context, best_effort_grant

APP_AUMID = "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"
APP_FINGERPRINT = "a" * 64
ASSOCIATION_FINGERPRINT = "b" * 64


def _activation_primitive(result: Any, *, after: Any = None):
    """Stand in for the real activation primitive, boundary mark included.

    The production rule is that entering `activate` is not dispatch and only
    the activation primitive itself is. A stub that replaces that primitive
    must therefore also replace its mark, or the test asserts the absence of
    a boundary it deliberately removed. Like the shipped primitive it hands
    back the permit its dispatch leg was admitted under, so ``activate()``
    can record on it the focus the activation took; ``after`` runs once the
    primitive has crossed (the launched application raising its window).
    """

    def _run(*_args: Any, **_kwargs: Any) -> Any:
        mark()
        permit = _helpers._dispatch_leg(YES, "win32.ShellExecuteExW")
        if after is not None:
            after()
        return result, permit

    return _run



def _application() -> dict[str, Any]:
    return {
        "kind": "aumid",
        "app_user_model_id": APP_AUMID,
        "application_id": "App",
        "package_family_name": "Microsoft.WindowsCalculator_8wekyb3d8bbwe",
        "package_full_name": "Microsoft.WindowsCalculator_1.0_x64__8wekyb3d8bbwe",
        "package_identity_fingerprint": APP_FINGERPRINT,
        "executable": "CalculatorApp.exe",
        "supported_surfaces": ["aumid"],
    }


def _association() -> dict[str, Any]:
    return {
        "extension": ".txt",
        "verb": "open",
        "executable": r"C:\Windows\System32\notepad.exe",
        "executable_basename": "notepad.exe",
        "command_sha256": "c" * 64,
        "association_fingerprint": ASSOCIATION_FINGERPRINT,
    }


def _inventory(*, app: dict[str, Any] | None = None) -> dict[str, Any]:
    applications = [_application() if app is None else app]
    return {
        "status": "ok",
        "applications": applications,
        "shell_associations": [_association()],
        "count": len(applications),
        "truncated": False,
        "replayable": True,
        "collected_utc": "2026-08-24T00:00:00Z",
        "inventory_fingerprint": "d" * 64,
    }


def _process(
    pid: int,
    creation: int,
    *,
    image: str,
    aumid: str | None = None,
) -> dict[str, Any]:
    return {
        "pid": pid,
        "creation_time_100ns": creation,
        "image_path": image,
        "image_basename": ntpath.basename(image).lower(),
        "app_user_model_id": aumid,
    }


class FakeBackend:
    def __init__(self) -> None:
        self._window: Any | None = None
        self._pid: int | None = None
        self._activation_manager = WindowsActivationManager()
        self.window_inventories: list[list[dict[str, Any]]] = [
            [{"window_id": 100, "pid": 1000, "title": "Existing"}]
        ]
        self.cleanup_calls = 0

    def applications(self, limit: int = APPLICATION_LIMIT) -> dict[str, Any]:
        return self._activation_manager.applications(limit=limit)

    def normalize_activation_target(
        self, target: Any, *, allowed_roots: tuple[Path, ...] = ()
    ) -> dict[str, Any]:
        return self._activation_manager.normalize_target(
            target, allowed_roots=allowed_roots
        )

    def activate_target(
        self,
        target: Any,
        wait: float = 5.0,
        *,
        allowed_roots: tuple[Path, ...] = (),
    ) -> dict[str, Any]:
        return self._activation_manager.activate(
            target,
            wait=wait,
            windows_backend=self,
            allowed_roots=allowed_roots,
            target_is_normalized=True,
        )

    def close_activation(
        self, activation_id: str, timeout: float = 5.0
    ) -> dict[str, Any]:
        return self._activation_manager.close_activation(
            activation_id, timeout=timeout, windows_backend=self
        )

    def cleanup_active_activation(self, timeout: float = 5.0) -> dict[str, Any] | None:
        self.cleanup_calls += 1
        return self._activation_manager.cleanup_on_shutdown(
            windows_backend=self, timeout=timeout
        )

    def active_activation_status(self) -> dict[str, Any] | None:
        return self._activation_manager.active_activation()

    def list_desktop_windows(self) -> list[dict[str, Any]]:
        if len(self.window_inventories) > 1:
            windows = self.window_inventories.pop(0)
        else:
            windows = self.window_inventories[0]
        result = copy.deepcopy(windows)
        activation = self.active_activation_status() or {}
        bound_ids = {
            int(item.get("window_id") or 0)
            for item in activation.get("bound_windows") or []
        }
        created_ids = {
            int(item.get("window_id") or 0)
            for item in activation.get("created_windows") or []
        }
        for item in result:
            item["attach"] = {"window_id": item.get("window_id")}
            window_id = int(item.get("window_id") or 0)
            if window_id in bound_ids:
                item["activation"] = {
                    "activation_id": activation.get("activation_id"),
                    "lifecycle": activation.get("lifecycle"),
                    "owned": False,
                    "created_by_activation": window_id in created_ids,
                }
        return result

    def list_windows(self) -> list[dict[str, Any]]:
        return self.list_desktop_windows()

    def get_window_info(self) -> dict[str, Any]:
        return {}

    def _clear_window_binding(self) -> None:
        self._window = None


def _prime(
    manager: WindowsActivationManager,
    monkeypatch: pytest.MonkeyPatch,
    *,
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    value = inventory or _inventory()
    monkeypatch.setattr(
        act_mod, "collect_applications_inventory", lambda limit: copy.deepcopy(value)
    )
    return manager.applications()


def _process_sequence(
    monkeypatch: pytest.MonkeyPatch, *states: dict[int, dict[str, Any]]
) -> None:
    remaining = list(states)

    def collect() -> dict[int, dict[str, Any]]:
        if len(remaining) > 1:
            return copy.deepcopy(remaining.pop(0))
        return copy.deepcopy(remaining[0])

    monkeypatch.setattr(act_mod, "_list_process_identities", collect)


def _aumid_target(generation: int) -> dict[str, Any]:
    return {
        "kind": "aumid",
        "app_user_model_id": APP_AUMID,
        "package_identity_fingerprint": APP_FINGERPRINT,
        "inventory_generation": generation,
    }


def _shell_target(path: Path) -> dict[str, Any]:
    return {
        "kind": "shell_file",
        "path": str(path),
        "verb": "open",
        "association_fingerprint": ASSOCIATION_FINGERPRINT,
    }


def test_shell_target_accepts_regular_allowlisted_file(tmp_path: Path) -> None:
    document = tmp_path / "report.txt"
    document.write_text("hello", encoding="utf-8")
    assert validate_shell_file_target(
        str(document), "open", allowed_roots=(tmp_path,)
    ) == document.resolve()


def test_shell_target_refuses_symlink_before_resolution(tmp_path: Path) -> None:
    real = tmp_path / "real.txt"
    real.write_text("hello", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="reparse-backed"):
        validate_shell_file_target(str(link), "open")


def test_shell_target_refuses_reparse_backed_parent(tmp_path: Path) -> None:
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    document = target_dir / "document.txt"
    document.write_text("hello", encoding="utf-8")
    linked_dir = tmp_path / "linked"
    linked_dir.symlink_to(target_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="reparse-backed"):
        validate_shell_file_target(str(linked_dir / "document.txt"), "open")


def test_shell_target_refuses_non_document_extension(tmp_path: Path) -> None:
    candidate = tmp_path / "payload.application"
    candidate.write_text("content", encoding="utf-8")
    assert ".application" not in SAFE_SHELL_EXTENSIONS
    with pytest.raises(ValueError, match="not allowlisted"):
        validate_shell_file_target(str(candidate), "open")


def test_shell_target_refuses_outside_session_root(tmp_path: Path) -> None:
    document = tmp_path / "report.txt"
    document.write_text("hello", encoding="utf-8")
    allowed = tmp_path / "session"
    allowed.mkdir()
    with pytest.raises(ValueError, match="outside the session-owned"):
        validate_shell_file_target(
            str(document), "open", allowed_roots=(allowed,)
        )


def test_shell_target_refuses_non_open_verb(tmp_path: Path) -> None:
    document = tmp_path / "report.txt"
    document.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError, match="only 'open'"):
        validate_shell_file_target(str(document), "runas")


def test_applications_generation_and_limit_are_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = WindowsActivationManager()
    first = _prime(manager, monkeypatch)
    second = manager.applications()
    assert first["inventory_generation"] == 1
    assert second["inventory_generation"] == 2
    application = second["applications"][0]
    assert application["target"] == _aumid_target(2)
    assert application["activate"] == {
        "target": _aumid_target(2),
    }
    assert manager.normalize_target(application["target"]) == _aumid_target(2)
    with pytest.raises(ValueError, match="1..400"):
        manager.applications(limit=APPLICATION_LIMIT + 1)


def test_missing_unrelated_association_does_not_block_inventory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(act_mod.os, "name", "nt")

    def snapshot(extension: str) -> dict[str, Any]:
        if extension == ".png":
            raise RuntimeError("no handler")
        return {
            "extension": extension,
            "verb": "open",
            "association_fingerprint": "a" * 64,
        }

    monkeypatch.setattr(act_mod, "_association_snapshot", snapshot)
    associations = act_mod.collect_shell_associations()
    unavailable = next(item for item in associations if item["extension"] == ".png")
    txt = next(item for item in associations if item["extension"] == ".txt")
    assert unavailable["available"] is False
    assert txt["available"] is True


def test_aumid_replay_requires_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    manager = WindowsActivationManager()
    with pytest.raises(RuntimeError, match="call applications"):
        manager.normalize_target(_aumid_target(1))


def test_aumid_replay_refuses_fabricated_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = WindowsActivationManager()
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    fabricated = _aumid_target(generation)
    fabricated["app_user_model_id"] = "Fabricated.Package!App"
    with pytest.raises(RuntimeError, match="not one exact object"):
        manager.normalize_target(fabricated)
    fabricated = _aumid_target(generation)
    fabricated["package_identity_fingerprint"] = "f" * 64
    with pytest.raises(RuntimeError, match="not one exact object"):
        manager.normalize_target(fabricated)


def test_aumid_live_package_drift_refuses_before_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = WindowsActivationManager()
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    drifted = _application()
    drifted["package_identity_fingerprint"] = "e" * 64
    monkeypatch.setattr(
        act_mod,
        "collect_applications_inventory",
        lambda limit: _inventory(app=drifted),
    )
    dispatched: list[str] = []
    monkeypatch.setattr(
        act_mod, "_activate_aumid", lambda aumid: dispatched.append(aumid) or _activation_primitive(2000)()
    )
    with pytest.raises(RuntimeError, match="identity drifted before dispatch"):
        manager.activate(
            _aumid_target(generation), wait=0, windows_backend=FakeBackend()
        )
    assert dispatched == []


def test_aumid_exact_process_and_window_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = FakeBackend()
    manager = backend._activation_manager
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    before = {1000: _process(1000, 10, image=r"C:\existing.exe")}
    after = {
        **before,
        2000: _process(
            2000,
            20,
            image=r"C:\Program Files\WindowsApps\CalculatorApp.exe",
            aumid=APP_AUMID,
        ),
    }
    _process_sequence(monkeypatch, before, after)
    backend.window_inventories = [
        [{"window_id": 100, "pid": 1000}],
        [
            {"window_id": 100, "pid": 1000},
            {"window_id": 200, "pid": 2000},
        ],
    ]
    monkeypatch.setattr(act_mod, "_activate_aumid", _activation_primitive(2000))
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: 100)

    with best_effort_operation("activate"):
        result = manager.activate(
            _aumid_target(generation), wait=0, windows_backend=backend
        )

    assert result["status"] == "activated"
    assert result["identity_binding"]["status"] == "verified"
    assert result["lifecycle"] == "brokered_new_process"
    assert result["created_hwnds"] == [200]
    assert result["foreground_restored"] is True


class _ForegroundUser32:
    """A foreground the activation may move and the sink may restore."""

    def __init__(self, foreground: int) -> None:
        self.foreground = foreground
        self.set_foreground_calls: list[int] = []

    def SetForegroundWindow(self, hwnd: Any) -> int:
        self.set_foreground_calls.append(int(hwnd.value or 0))
        self.foreground = int(hwnd.value or 0)
        return 1


def _activated_desktop(
    monkeypatch: pytest.MonkeyPatch, backend: FakeBackend, *, settled_window: dict[str, Any]
) -> _ForegroundUser32:
    """An activation that starts pid 2000 and leaves ``settled_window`` in
    the foreground (window 100 of pid 1000 was there before)."""
    before = {1000: _process(1000, 10, image=r"C:\existing.exe")}
    after = {
        **before,
        2000: _process(
            2000,
            20,
            image=r"C:\Program Files\WindowsApps\CalculatorApp.exe",
            aumid=APP_AUMID,
        ),
        3000: _process(3000, 30, image=r"C:\bystander.exe"),
    }
    _process_sequence(monkeypatch, before, after)
    backend.window_inventories = [
        [{"window_id": 100, "pid": 1000}],
        [
            {"window_id": 100, "pid": 1000},
            {"window_id": 200, "pid": 2000},
            {"window_id": 300, "pid": 3000},
        ],
    ]
    user32 = _ForegroundUser32(foreground=100)
    monkeypatch.setattr(
        act_mod,
        "os",
        types.SimpleNamespace(name="nt", environ=os.environ, lstat=os.lstat, path=os.path),
    )
    monkeypatch.setattr(act_mod, "_user32", user32, raising=False)
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: user32.foreground)
    monkeypatch.setattr(act_mod.time, "sleep", lambda _seconds: None)
    settled = int(settled_window["window_id"])
    monkeypatch.setattr(
        act_mod,
        "_activate_aumid",
        _activation_primitive(2000, after=lambda: setattr(user32, "foreground", settled)),
    )
    return user32


def test_aumid_activation_restores_the_foreground_it_took_as_owned_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The activated application's window settled in front: the activation
    acquired ``focus:100`` and the restoration is admitted as its cleanup."""
    backend = FakeBackend()
    manager = backend._activation_manager
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    user32 = _activated_desktop(
        monkeypatch, backend, settled_window={"window_id": 200, "pid": 2000}
    )

    with best_effort_operation("activate") as context:
        result = manager.activate(
            _aumid_target(generation), wait=0, windows_backend=backend
        )

    assert result["status"] == "activated"
    assert result["created_hwnds"] == [200]
    assert user32.set_foreground_calls == [100]
    assert result["foreground_restored"] is True
    assert result["foreground"]["transitions"] == [200]
    assert result["foreground"]["restoration_attempts"] == 1
    assert "restoration_withheld" not in result["foreground"]
    effects = [(e.kind, e.role, e.resource, e.outcome) for e in context.execution.effects]
    assert effects == [
        (authority.PROCESS_LAUNCH, authority.PRIMARY, "focus:100", authority.APPLIED),
        (authority.FOCUS_ACTIVATE, authority.CLEANUP, "focus:100", authority.APPLIED),
    ]
    assert context.execution.owned["focus:100"] == {
        "family": "focus",
        "name": "100",
        "state": {"foreground": 200},
        "sequence": 1,
        "released": True,
    }


def test_aumid_activation_withholds_restoration_when_a_bystander_settled_in_front(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The foreground moved to a window of a process the activation did not
    start: VT-CU cannot prove it caused that, so it reports and stops."""
    backend = FakeBackend()
    manager = backend._activation_manager
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    user32 = _activated_desktop(
        monkeypatch, backend, settled_window={"window_id": 300, "pid": 3000}
    )

    with best_effort_operation("activate") as context:
        result = manager.activate(
            _aumid_target(generation), wait=0, windows_backend=backend
        )

    assert result["status"] == "activated"
    assert user32.set_foreground_calls == []
    assert user32.foreground == 300
    assert result["foreground_restored"] is False
    assert result["foreground"]["restoration_attempts"] == 0
    assert result["foreground"]["restoration_withheld"]["code"] == authority.CLEANUP_UNAUTHORIZED
    assert "focus:100" not in context.execution.owned
    assert [e.role for e in context.execution.effects] == [authority.PRIMARY]


_CALCULATOR_IMAGE = r"C:\Program Files\WindowsApps\CalculatorApp.exe"
_NOTEPAD_IMAGE = r"C:\Windows\System32\notepad.exe"

#: Every process the acquisition scenarios draw on. Pid 1000 owns window 100,
#: the foreground before the activation. Pids 2000/2001/2500 are processes of
#: one AUMID (the activated application's family), 4000/5000/5001 of one
#: shell association's image, and 3000 belongs to neither.
_ACQUISITION_PROCESSES = {
    1000: _process(1000, 10, image=r"C:\existing.exe"),
    2000: _process(2000, 20, image=_CALCULATOR_IMAGE, aumid=APP_AUMID),
    2001: _process(2001, 21, image=_CALCULATOR_IMAGE, aumid=APP_AUMID),
    2500: _process(2500, 25, image=_CALCULATOR_IMAGE, aumid=APP_AUMID),
    3000: _process(3000, 30, image=r"C:\bystander.exe"),
    4000: _process(4000, 40, image=_NOTEPAD_IMAGE),
    5000: _process(5000, 50, image=_NOTEPAD_IMAGE),
    5001: _process(5001, 51, image=_NOTEPAD_IMAGE),
}


def _acquisition_desktop(
    monkeypatch: pytest.MonkeyPatch,
    backend: FakeBackend,
    *,
    primitive: str,
    api_pid: int,
    preexisting: dict[int, int],
    created: dict[int, int],
    settled: int,
) -> _ForegroundUser32:
    """A desktop for the focus-acquisition proof.

    Window 100 (pid 1000) is in front. ``preexisting`` and ``created`` map
    hwnd -> pid for the windows that existed before the activation and the
    ones it made appear. ``primitive`` is the activation primitive; its API
    answers ``api_pid`` and it leaves window ``settled`` in front."""
    before_pids = {1000, *preexisting.values()}
    after_pids = {*before_pids, *created.values(), api_pid}
    _process_sequence(
        monkeypatch,
        {pid: _ACQUISITION_PROCESSES[pid] for pid in sorted(before_pids)},
        {pid: _ACQUISITION_PROCESSES[pid] for pid in sorted(after_pids)},
    )
    windows_before = [{"window_id": 100, "pid": 1000}] + [
        {"window_id": hwnd, "pid": pid} for hwnd, pid in preexisting.items()
    ]
    backend.window_inventories = [
        windows_before,
        windows_before
        + [{"window_id": hwnd, "pid": pid} for hwnd, pid in created.items()],
    ]
    user32 = _ForegroundUser32(foreground=100)
    monkeypatch.setattr(
        act_mod,
        "os",
        types.SimpleNamespace(name="nt", environ=os.environ, lstat=os.lstat, path=os.path),
    )
    monkeypatch.setattr(act_mod, "_user32", user32, raising=False)
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: user32.foreground)
    monkeypatch.setattr(act_mod.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(
        act_mod,
        primitive,
        _activation_primitive(
            api_pid, after=lambda: setattr(user32, "foreground", settled)
        ),
    )
    return user32


def _assert_focus_outcome(
    context: Any,
    result: dict[str, Any],
    user32: _ForegroundUser32,
    *,
    settled: int,
    restored: bool,
) -> None:
    """What the effect boundary saw and what the receipt says about it."""
    assert result["status"] == "activated"
    foreground = result["foreground"]
    if restored:
        assert user32.set_foreground_calls == [100]
        assert result["foreground_restored"] is True
        assert foreground["restoration_attempts"] == 1
        assert "restoration_withheld" not in foreground
        assert context.execution.owned["focus:100"]["state"] == {"foreground": settled}
        assert context.execution.owned["focus:100"]["released"] is True
        assert [e.role for e in context.execution.effects] == [
            authority.PRIMARY,
            authority.CLEANUP,
        ]
    else:
        # Nothing was sent: the foreground is exactly where the activation
        # left it, no acquisition exists to clean up, and the receipt says so.
        assert user32.set_foreground_calls == []
        assert user32.foreground == settled
        assert result["foreground_restored"] is False
        assert foreground["restoration_attempts"] == 0
        assert (
            foreground["restoration_withheld"]["code"] == authority.CLEANUP_UNAUTHORIZED
        )
        assert "focus:100" not in context.execution.owned
        assert [e.role for e in context.execution.effects] == [authority.PRIMARY]


@pytest.mark.parametrize(
    ("preexisting", "created", "settled", "restored"),
    [
        # The process the API addressed (2000): its window in front is the
        # activation's own effect - created now, or already there (reuse).
        pytest.param(
            {}, {200: 2000}, 200, True, id="api-process-window-created-by-the-activation"
        ),
        pytest.param({200: 2000}, {}, 200, True, id="api-process-window-already-there"),
        # Another process of the same application: family, but only a window
        # that did not exist before can be shown to be the activation's doing.
        pytest.param(
            {},
            {200: 2000, 201: 2001},
            201,
            True,
            id="new-window-of-another-family-process",
        ),
        pytest.param(
            {250: 2500},
            {200: 2000},
            250,
            False,
            id="pre-existing-window-of-a-family-sibling",
        ),
        # The window is what must be new, not its process: a sibling instance
        # already running that raises a window of its own during the activation.
        pytest.param(
            {250: 2500},
            {200: 2000, 251: 2500},
            251,
            True,
            id="new-window-of-a-pre-existing-family-process",
        ),
        # A process outside the family: never, new or not.
        pytest.param(
            {}, {200: 2000, 300: 3000}, 300, False, id="new-window-of-a-foreign-process"
        ),
        pytest.param(
            {300: 3000},
            {200: 2000},
            300,
            False,
            id="pre-existing-window-of-a-foreign-process",
        ),
    ],
)
def test_aumid_activation_acquires_only_the_focus_it_caused(
    monkeypatch: pytest.MonkeyPatch,
    preexisting: dict[int, int],
    created: dict[int, int],
    settled: int,
    restored: bool,
) -> None:
    """The foreground the activation may push back is the
    foreground it can be shown to have taken. A window of the addressed
    process qualifies; a window of another process of the same application
    qualifies only if it did not exist before the activation. Family
    membership alone never establishes causality, so a sibling instance's
    pre-existing window in front is reported and left alone."""
    backend = FakeBackend()
    manager = backend._activation_manager
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    user32 = _acquisition_desktop(
        monkeypatch,
        backend,
        primitive="_activate_aumid",
        api_pid=2000,
        preexisting=preexisting,
        created=created,
        settled=settled,
    )

    with best_effort_operation("activate") as context:
        result = manager.activate(
            _aumid_target(generation), wait=0, windows_backend=backend
        )

    _assert_focus_outcome(context, result, user32, settled=settled, restored=restored)


@pytest.mark.parametrize(
    ("preexisting", "created", "settled", "restored"),
    [
        pytest.param(
            {}, {500: 5000}, 500, True, id="api-process-window-created-by-the-activation"
        ),
        pytest.param(
            {},
            {500: 5000, 501: 5001},
            501,
            True,
            id="new-window-of-another-process-of-the-same-image",
        ),
        pytest.param(
            {400: 4000}, {500: 5000}, 400, False, id="users-own-window-of-the-same-image"
        ),
    ],
)
def test_shell_activation_acquires_only_the_focus_it_caused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    preexisting: dict[int, int],
    created: dict[int, int],
    settled: int,
    restored: bool,
) -> None:
    """The same proof for a shell document, whose family is every process of
    the associated image: the user's own notepad, already open and in front,
    is not the activation's doing."""
    backend = FakeBackend()
    manager = backend._activation_manager
    _prime(manager, monkeypatch)
    document = tmp_path / "document.txt"
    document.write_text("token", encoding="utf-8")
    monkeypatch.setattr(act_mod, "_association_snapshot", lambda _ext: _association())
    user32 = _acquisition_desktop(
        monkeypatch,
        backend,
        primitive="_activate_shell_file",
        api_pid=5000,
        preexisting=preexisting,
        created=created,
        settled=settled,
    )

    with best_effort_operation("activate") as context:
        result = manager.activate(
            _shell_target(document),
            wait=0,
            windows_backend=backend,
            allowed_roots=(tmp_path,),
        )

    _assert_focus_outcome(context, result, user32, settled=settled, restored=restored)


def test_failed_aumid_activation_withholds_restoration_it_cannot_own(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The primitive crossed and then failed; something raised a window.
    With no process binding nothing proves the activation owns that focus,
    so the failure receipt reports the moved foreground and restores
    nothing (it used to push it back unconditionally)."""
    backend = FakeBackend()
    manager = backend._activation_manager
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    user32 = _activated_desktop(
        monkeypatch, backend, settled_window={"window_id": 200, "pid": 2000}
    )

    def crossed_then_failed(*_args: Any, **_kwargs: Any) -> Any:
        mark()
        _helpers._dispatch_leg(YES, "win32.ShellExecuteExW")
        user32.foreground = 200
        raise RuntimeError("ActivateApplication failed: 0x80004005")

    monkeypatch.setattr(act_mod, "_activate_aumid", crossed_then_failed)

    with best_effort_operation("activate") as context:
        result = manager.activate(
            _aumid_target(generation), wait=0, windows_backend=backend
        )

    assert result["status"] == "failed"
    assert result["api_result"]["success"] is False
    assert user32.set_foreground_calls == []
    assert result["foreground"]["final"] == 200
    assert result["foreground"]["restored"] is False
    assert result["foreground"]["restoration_withheld"]["code"] == authority.CLEANUP_UNAUTHORIZED
    assert [e.role for e in context.execution.effects] == [authority.PRIMARY]


def test_aumid_window_may_bind_distinct_exact_package_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = FakeBackend()
    manager = backend._activation_manager
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    before = {1000: _process(1000, 10, image=r"C:\existing.exe")}
    after = {
        **before,
        2000: _process(
            2000,
            20,
            image=r"C:\Program Files\WindowsApps\CalculatorApp.exe",
            aumid=APP_AUMID,
        ),
        2001: _process(
            2001,
            21,
            image=r"C:\Program Files\WindowsApps\CalculatorApp.exe",
            aumid=APP_AUMID,
        ),
    }
    _process_sequence(monkeypatch, before, after)
    backend.window_inventories = [
        [{"window_id": 100, "pid": 1000}],
        [{"window_id": 201, "pid": 2001}],
    ]
    monkeypatch.setattr(act_mod, "_activate_aumid", _activation_primitive(2000))
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: 100)

    with best_effort_operation("activate"):
        result = manager.activate(
            _aumid_target(generation), wait=0, windows_backend=backend
        )

    assert result["lifecycle"] == "brokered_new_process"
    assert result["created_hwnds"] == [201]
    correlated = result["identity_binding"]["correlated_window_processes"]
    assert {item["pid"] for item in correlated} == {2000, 2001}


def test_unrelated_new_window_never_gains_cleanup_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = FakeBackend()
    manager = backend._activation_manager
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    before = {1000: _process(1000, 10, image=r"C:\existing.exe")}
    after = {
        **before,
        2000: _process(
            2000,
            20,
            image=r"C:\Program Files\WindowsApps\CalculatorApp.exe",
            aumid=APP_AUMID,
        ),
        5000: _process(5000, 50, image=r"C:\unrelated-updater.exe"),
    }
    _process_sequence(monkeypatch, before, after)
    backend.window_inventories = [
        [{"window_id": 100, "pid": 1000}],
        [
            {"window_id": 100, "pid": 1000},
            {"window_id": 500, "pid": 5000},
        ],
    ]
    monkeypatch.setattr(act_mod, "_activate_aumid", _activation_primitive(2000))
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: 100)

    with best_effort_operation("activate"):
        result = manager.activate(
            _aumid_target(generation), wait=0, windows_backend=backend
        )

    assert result["lifecycle"] == "unresolved"
    assert result["cleanup"]["authorized"] is False
    assert result["created_hwnds"] == []


def test_second_exact_aumid_activation_classifies_reuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = FakeBackend()
    manager = backend._activation_manager
    generation = _prime(manager, monkeypatch)["inventory_generation"]
    existing = {1000: _process(1000, 10, image=r"C:\existing.exe")}
    running = {
        **existing,
        2000: _process(
            2000,
            20,
            image=r"C:\Program Files\WindowsApps\CalculatorApp.exe",
            aumid=APP_AUMID,
        ),
    }
    _process_sequence(monkeypatch, existing, running, running, running)
    backend.window_inventories = [
        [{"window_id": 100, "pid": 1000}],
        [
            {"window_id": 100, "pid": 1000},
            {"window_id": 200, "pid": 2000},
        ],
        [
            {"window_id": 100, "pid": 1000},
            {"window_id": 200, "pid": 2000},
        ],
        [
            {"window_id": 100, "pid": 1000},
            {"window_id": 200, "pid": 2000},
        ],
    ]
    monkeypatch.setattr(act_mod, "_activate_aumid", _activation_primitive(2000))
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: 100)

    with best_effort_operation("activate"):
        first = manager.activate(
            _aumid_target(generation), wait=0, windows_backend=backend
        )
    with best_effort_operation("activate"):
        second = manager.activate(
            _aumid_target(generation), wait=0, windows_backend=backend
        )

    assert first["lifecycle"] == "brokered_new_process"
    assert second["repeat"] is True
    assert second["lifecycle"] == "reused_existing_instance"
    active = manager.active_activation()
    assert active is not None
    assert len(active["repeat_receipts"]) == 1


def test_shell_association_and_file_identity_are_rechecked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()
    manager = backend._activation_manager
    _prime(manager, monkeypatch)
    document = tmp_path / "document.txt"
    document.write_text("token", encoding="utf-8")
    monkeypatch.setattr(act_mod, "_association_snapshot", lambda _ext: _association())
    normalized = manager.normalize_target(
        _shell_target(document), allowed_roots=(tmp_path,)
    )
    document.write_text("changed", encoding="utf-8")
    dispatched: list[Path] = []
    monkeypatch.setattr(
        act_mod, "_activate_shell_file", lambda path: dispatched.append(path) or _activation_primitive(3000)()
    )
    with pytest.raises(RuntimeError, match="file identity drifted"):
        manager.activate(
            normalized,
            wait=0,
            windows_backend=backend,
            allowed_roots=(tmp_path,),
            target_is_normalized=True,
        )
    assert dispatched == []


def test_shell_exact_binding_and_cleanup_revalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()
    manager = backend._activation_manager
    _prime(manager, monkeypatch)
    document = tmp_path / "document.txt"
    document.write_text("token", encoding="utf-8")
    monkeypatch.setattr(act_mod, "_association_snapshot", lambda _ext: _association())
    before = {1000: _process(1000, 10, image=r"C:\existing.exe")}
    after = {
        **before,
        3000: _process(3000, 30, image=r"C:\Windows\System32\notepad.exe"),
    }
    _process_sequence(monkeypatch, before, after, after)
    backend.window_inventories = [
        [{"window_id": 100, "pid": 1000}],
        [
            {"window_id": 100, "pid": 1000},
            {"window_id": 300, "pid": 3000},
        ],
        [
            {"window_id": 100, "pid": 1000},
            {"window_id": 300, "pid": 3000},
        ],
    ]
    monkeypatch.setattr(act_mod, "_activate_shell_file", _activation_primitive(3000))
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: 100)

    with best_effort_operation("activate"):
        result = manager.activate(
            _shell_target(document),
            wait=0,
            windows_backend=backend,
            allowed_roots=(tmp_path,),
        )
    with best_effort_operation("close_activation"):
        cleanup = manager.close_activation(
            result["activation_id"], timeout=0, windows_backend=backend
        )

    assert result["lifecycle"] == "brokered_new_process"
    assert cleanup["status"] == "closed"
    assert cleanup["closed_hwnds"] == [300]
    assert cleanup["forced"] is False
    assert cleanup["process_termination"] is False


def test_cleanup_refuses_window_identity_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()
    manager = backend._activation_manager
    _prime(manager, monkeypatch)
    document = tmp_path / "document.txt"
    document.write_text("token", encoding="utf-8")
    monkeypatch.setattr(act_mod, "_association_snapshot", lambda _ext: _association())
    before = {1000: _process(1000, 10, image=r"C:\existing.exe")}
    after = {
        **before,
        3000: _process(3000, 30, image=r"C:\Windows\System32\notepad.exe"),
    }
    drifted = {
        **before,
        3000: _process(3000, 31, image=r"C:\Windows\System32\notepad.exe"),
    }
    _process_sequence(monkeypatch, before, after, drifted)
    backend.window_inventories = [
        [{"window_id": 100, "pid": 1000}],
        [{"window_id": 300, "pid": 3000}],
        [{"window_id": 300, "pid": 3000}],
    ]
    monkeypatch.setattr(act_mod, "_activate_shell_file", _activation_primitive(3000))
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: 100)
    with best_effort_operation("activate"):
        result = manager.activate(
            _shell_target(document),
            wait=0,
            windows_backend=backend,
            allowed_roots=(tmp_path,),
        )

    with best_effort_operation("close_activation"):
        cleanup = manager.close_activation(
            result["activation_id"], timeout=0, windows_backend=backend
        )

    assert cleanup["status"] == "not_applied"
    assert cleanup["dispatched"] is False
    assert manager.active_activation() is not None


def test_session_normalizes_and_risk_binds_exact_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()
    session = DesktopSession(backend, tmp_path / "state")
    monkeypatch.setattr(
        act_mod, "collect_applications_inventory", lambda limit: _inventory()
    )
    apps = session.process(
        {
            "command": "applications",
            "query": "Calculator",
            "limit": 1,
        }
    )
    assert apps["filtered"] is True
    assert apps["match_count"] == 1
    assert apps["shell_associations"] == []
    target = apps["applications"][0]["activate"]["target"]
    generation = apps["inventory_generation"]
    assert target == _aumid_target(generation)
    before = {1000: _process(1000, 10, image=r"C:\existing.exe")}
    after = {
        **before,
        2000: _process(
            2000,
            20,
            image=r"C:\Program Files\WindowsApps\CalculatorApp.exe",
            aumid=APP_AUMID,
        ),
    }
    _process_sequence(monkeypatch, before, after)
    backend.window_inventories = [
        [{"window_id": 100, "pid": 1000}],
        [{"window_id": 200, "pid": 2000}],
    ]
    monkeypatch.setattr(act_mod, "_activate_aumid", _activation_primitive(2000))
    monkeypatch.setattr(act_mod, "_native_foreground_window", lambda: 100)

    result = session.process(
        {
            "command": "activate",
            "target": target,
            "wait": 0,
            "mode": "best_effort",
        }
    )

    assert result["status"] == "activated"
    assert result["dispatched"] is True
    assert result["requested"]["app_user_model_id"] == APP_AUMID
    session.close()
    assert backend.cleanup_calls == 1


def test_runtime_provenance_reads_powershell_bom_receipt(tmp_path: Path) -> None:
    receipt = tmp_path / "install-receipt.json"
    receipt.write_text(
        '{"package":"vulcanstrace-windows-companion","protocol":11}',
        encoding="utf-8-sig",
    )
    assert _read_json_object(receipt)["protocol"] == 11


def test_protocol_version_and_runtime_provenance_are_public(tmp_path: Path) -> None:
    session = DesktopSession(FakeBackend(), tmp_path / "state")
    status = session.status()
    assert status["protocol"] == 11
    assert status["runtime_provenance"]["installed"] is False
    assert status["runtime_provenance"]["verified"] is False
    session.close()


# -- shell_file: dispatched only once its ShellExecuteExW admission returns --

_SF_METHOD = "win32.ShellExecuteExW"
_SF_ROW = "win32.ShellExecuteExW:shell_file activation"
_SF_NOTHING = {PRIMARY: (0, 0), AUXILIARY: (0, 0)}
_SF_ADMITTED = "admitted"
_SF_RESTRICTED = "restricted"  # refused by the operation's latch (an `unknown` InputError, no code)
_SF_HANDLE = 0x5A5A
_SF_PID = 3000
_SF_LEGS = 4096  # provenance bound: every leg of a slice, never a truncated view
_SF_E_UNEXPECTED = -2147418113  # 0x8000FFFF
_SF_RPC_E_CHANGED_MODE = -2147417850
_SF_COM = [("CoInitializeEx", 2), ("CoUninitialize",)]
_SF_ENTERED = [("CoInitializeEx", 2), ("ShellExecuteExW",), ("GetProcessId", _SF_HANDLE),
               ("CloseHandle", _SF_HANDLE), ("CoUninitialize",)]
_SF_ACTIVATE = {"target": {"kind": "shell_file"}}
_SF_UNLISTED = authority.AUTHORITY_EFFECT_UNLISTED
_SF_STALE = authority.AUTHORITY_STALE


def _sf_struct() -> Any:
    """``SHELLEXECUTEINFOW`` exactly as the module declares it. The class
    exists only when the module imported on Windows (it sits under
    ``if os.name == "nt"``), so its own class body is compiled here: the
    shipped primitive fills the shipped layout and the test re-declares
    nothing about it."""
    tree = ast.parse(Path(act_mod.__file__).read_text(encoding="utf-8"))
    node = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "_SHELLEXECUTEINFOW")
    namespace: dict[str, Any] = {"ctypes": ctypes, "wintypes": wintypes}
    exec(compile(ast.Module(body=[node], type_ignores=[]), act_mod.__file__, "exec"), namespace)
    return namespace["_SHELLEXECUTEINFOW"]


def _sf_order(scope: Any, since: int) -> list[str]:
    """The slice's legs and marks in the order they were recorded - every
    fact takes the scope's next slice coordinate - read back through the
    scope's own slicing."""
    order: list[str] = []
    for at in range(since, len(scope)):
        if len(scope.provenance(since=at, limit=_SF_LEGS)) > len(scope.provenance(since=at + 1, limit=_SF_LEGS)):
            order.append("leg")
        elif sum(scope.peek_marks(since=at)) > sum(scope.peek_marks(since=at + 1)):
            order.append("mark")
    return order


def _sf_state(since: int, *, ordered: bool = False) -> SimpleNamespace:
    """The request scope's slice from ``since`` - marks and legs per owner,
    whether anything in it is unresolved, the scoped evidence - beside the
    operation's effect rows and latch."""
    scope = current_scope()
    assert scope is not None
    context = authority.current_context()
    execution = context.execution if context is not None else None
    return SimpleNamespace(
        marks={owner: scope.peek_marks(owner, since=since) for owner in (PRIMARY, AUXILIARY)},
        legs=[(leg["method"], leg["dispatched"], leg["ownership"])
              for leg in scope.provenance(since=since, limit=_SF_LEGS)],
        order=_sf_order(scope, since) if ordered else None,
        unresolved=scope.has_unresolved(since=since),
        evidence=scope.evidence(since=since),
        ledger=[(e.detail, e.kind, e.role, e.outcome) for e in execution.effects] if execution is not None else [],
        latched=execution is not None and execution.restriction is not None,
    )


def _sf_world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """The native and host leaves under the shipped activation code: COM
    (ole32), the shell (shell32), the process handle (kernel32), the
    foreground (user32), ``os.name``, the registry association, the
    process inventory, the pointer for earlier input and the authority
    clock. Each records what reached it; ``ShellExecuteExW`` also records
    the structure it was handed and the request scope at its ingress."""
    struct = _sf_struct()
    w = SimpleNamespace(events=[], shell=[], reply=1, handle=_SF_HANDLE, pid=_SF_PID, coinit=0, settles=None,
                        foreground=100, move_fails=False, since=0, admissions=[], during_inventory=None,
                        provider_generation=1, binding_generation=1, clock=0.0, root=tmp_path, journals=0,
                        struct=struct)

    class _Ole32:
        @staticmethod
        def CoInitializeEx(_reserved: Any, flags: int) -> int:
            w.events.append(("CoInitializeEx", flags))
            return w.coinit

        @staticmethod
        def CoUninitialize() -> None:
            w.events.append(("CoUninitialize",))

    class _Shell32:
        @staticmethod
        def ShellExecuteExW(info_ref: Any) -> int:
            info = info_ref._obj
            w.shell.append(SimpleNamespace(
                info={name: getattr(info, name) for name, _ in struct._fields_}, size=ctypes.sizeof(struct),
                ingress=_sf_state(w.since, ordered=True) if current_scope() is not None else None))
            w.events.append(("ShellExecuteExW",))
            if w.reply == "raise":
                raise OSError("ShellExecuteExW raised at entry")
            if w.reply and w.handle:
                info.hProcess = w.handle
            if w.reply and w.settles is not None:
                w.foreground = w.settles
            return w.reply

    class _Kernel32:
        @staticmethod
        def GetProcessId(handle: Any) -> int:
            w.events.append(("GetProcessId", handle.value))
            if w.pid == "raise":
                raise OSError("GetProcessId failed after ShellExecuteExW returned")
            return w.pid

        @staticmethod
        def CloseHandle(handle: Any) -> int:
            w.events.append(("CloseHandle", handle.value))
            return 1

    class _User32:
        @staticmethod
        def GetForegroundWindow() -> int:
            return w.foreground

        @staticmethod
        def SetForegroundWindow(hwnd: Any) -> int:
            w.events.append(("SetForegroundWindow", int(hwnd.value or 0)))
            w.foreground = int(hwnd.value or 0)
            return 1

    def processes() -> dict[int, dict[str, Any]]:
        hook, w.during_inventory = w.during_inventory, None
        if hook is not None:
            hook()
        live = {1000: _process(1000, 10, image=r"C:\existing.exe")}
        if w.shell:
            live[_SF_PID] = _process(_SF_PID, 30, image=_NOTEPAD_IMAGE)
        return live

    pointer = types.ModuleType("pyautogui")

    def move_to(**kwargs: Any) -> None:
        w.events.append(("moveTo", kwargs["x"], kwargs["y"]))
        if w.move_fails:
            raise RuntimeError("the pointer moved and the moveTo reply was lost")

    setattr(pointer, "moveTo", move_to)
    setattr(pointer, "dragTo", lambda **kwargs: w.events.append(("dragTo", kwargs["x"], kwargs["y"])))
    monkeypatch.setitem(sys.modules, "pyautogui", pointer)
    monkeypatch.setattr(act_mod, "os", types.SimpleNamespace(name="nt", environ=os.environ, lstat=os.lstat,
                                                             path=os.path))
    monkeypatch.setattr(act_mod, "_SHELLEXECUTEINFOW", struct, raising=False)
    monkeypatch.setattr(act_mod, "_ole32", _Ole32, raising=False)
    monkeypatch.setattr(act_mod, "_shell32", _Shell32, raising=False)
    monkeypatch.setattr(act_mod, "_kernel32", _Kernel32, raising=False)
    monkeypatch.setattr(act_mod, "_user32", _User32, raising=False)
    monkeypatch.setattr(act_mod.ctypes, "get_last_error", lambda: 1155, raising=False)
    monkeypatch.setattr(act_mod.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(act_mod, "collect_applications_inventory", lambda limit: _inventory())
    monkeypatch.setattr(act_mod, "_association_snapshot", lambda _ext: _association())
    monkeypatch.setattr(act_mod, "_list_process_identities", processes)
    clock = authority.time.time
    monkeypatch.setattr(authority, "time", SimpleNamespace(time=lambda: clock() + w.clock))
    require = authority.require_effect

    def observed(kind: str, **kwargs: Any) -> Any:
        if kwargs.get("record", True):
            row = [kind, kwargs.get("detail", ""), _SF_ADMITTED]
            w.admissions.append(row)
            try:
                return require(kind, **kwargs)
            except AuthorityRefusedError as refused:
                row[2] = refused.code
                raise
            except InputError:
                row[2] = _SF_RESTRICTED
                raise
        return require(kind, **kwargs)

    monkeypatch.setattr(authority, "require_effect", observed)
    return w


class _SfBackend(WinBackend):
    """The real Windows backend. Only the desktop window inventory read
    stands in: window 100 of pid 1000 is in front, and once ShellExecuteExW
    was entered window 300 of the launched pid 3000 exists too."""

    def __init__(self, world: SimpleNamespace) -> None:
        super().__init__()
        self._sf = world

    def list_desktop_windows(self) -> list[dict[str, Any]]:
        windows = [{"window_id": 100, "pid": 1000}]
        if self._sf.shell:
            windows.append({"window_id": 300, "pid": _SF_PID})
        return windows

    def list_windows(self) -> list[dict[str, Any]]:
        return self.list_desktop_windows()

    def get_window_info(self) -> dict[str, Any]:
        return {}


class _SfProviderBackend(_SfBackend):
    """A constructed host whose backend exposes a provider supervisor - the
    shipped WinBackend has none - so the session binds the provider's live
    generation into its activate grant."""

    def __init__(self, world: SimpleNamespace) -> None:
        super().__init__(world)
        self._a11y_client = SimpleNamespace(worker_instance_id="provider-1", generation=1,
                                            ensure_running=lambda: None, retire_grant=None)


class _SfWindow(WindowMixin):
    """An attached window whose TransformPattern (the UIA provider leaf) the
    shipped ``resize_window`` drives."""

    def __init__(self, world: SimpleNamespace) -> None:
        pattern = SimpleNamespace(Resize=lambda width, height: world.events.append(("Resize", width, height)))
        self._window = SimpleNamespace(GetTransformPattern=lambda: pattern)


@pytest.fixture
def shell_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """A shell_file activation over the real WinBackend and its activation
    manager: the exact target replayed from ``applications`` and normalized
    by the manager, the coordinate preflight admitting any earlier pointer
    input of the same request."""
    w = _sf_world(tmp_path, monkeypatch)
    w.backend = _SfBackend(w)
    w.backend.set_coordinate_authority_validator(
        lambda *, action, points, capture: {"display_generation": 1, "topology_fingerprint": "t", "qualified": False})
    manager = w.backend._get_activation_manager()
    manager.applications()
    w.document = tmp_path / "report.txt"
    w.document.write_text("token", encoding="utf-8")
    w.target = manager.normalize_target(_shell_target(w.document), allowed_roots=(tmp_path,))
    return w


@contextlib.contextmanager
def _sf_request() -> Any:
    """One request scope, as the session opens one per request."""
    scope, token = begin_request_scope()
    try:
        yield scope
    finally:
        end_request_scope(token)


@contextlib.contextmanager
def _sf_grant(w: SimpleNamespace, operation: str | None = "activate", request: dict[str, Any] | None = None, *,
              provider_bound: bool = False, binding_bound: bool = False) -> Any:
    """A shipped best-effort grant (the activate grant unless another is
    named), judged at every sink against the live provider and attachment
    generations. It binds either only when asked: the session's own
    activate grant binds neither on a WinBackend. ``operation=None``: no
    grant at all."""
    if operation is None:
        yield None
        return
    ledger = authority.GrantLedger("test-session")
    facts = admission_context(
        issuer_instance_id=ledger.instance_id,
        provider_instance_generation=w.provider_generation if provider_bound else None,
        binding_generation=w.binding_generation if binding_bound else None,
    )
    grant = best_effort_grant(operation, _SF_ACTIVATE if request is None else request, context=facts)
    context = authority.ExecutionContext(
        grant=grant, ledger=ledger, origin="session", provider_generation=lambda: w.provider_generation,
        binding_generation=lambda: w.binding_generation, environment=authority.environment_identity,
    )
    with authority.executing(context):
        yield context
    ledger.retire(grant.grant_id)


def _sf_activate(w: SimpleNamespace, *, owner: Any = None) -> SimpleNamespace:
    """One shell_file activation through ``WinBackend.activate_target`` ->
    ``WindowsActivationManager.activate`` -> ``_activate_shell_file``, inside
    the current request scope: the manager's receipt, the admissions and
    native calls it caused, and the scope's slice after it."""
    scope = current_scope()
    assert scope is not None
    w.since = len(scope)
    asked, entered, seen = len(w.admissions), len(w.shell), len(w.events)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        result = w.backend.activate_target(w.target, wait=0, allowed_roots=(w.root,))
    return SimpleNamespace(result=result, admissions=[tuple(row) for row in w.admissions[asked:]],
                           shell=w.shell[entered:], events=w.events[seen:], after=_sf_state(w.since))


def _sf_publish(w: SimpleNamespace, run: SimpleNamespace, context: Any, scope: Any) -> dict[str, Any]:
    """What the session publishes over the request: the receipt
    (``OperationAuthority.attach``), the request's measured facts joined
    onto the manager's (``publish_execution``, as ``_process_journaled``
    does) and the run journal's durable certainty."""
    response = copy.deepcopy(run.result)
    if context is not None:
        decision = authority.AuthorizationDecision(requested_mode="best_effort", grant=context.grant)
        OperationAuthority(decision, context, None, {}, {}, {}).attach(response)
    publish_execution(response, scope.evidence())
    w.journals += 1
    path = w.root / f"runjournal-{w.journals}.jsonl"
    journal = RunJournalWriter(path)
    request_id = journal.record_request("activate", {"command": "activate"})
    journal.record_response(request_id, "activate", response, revision_before=0, revision_after=0, elapsed=0.0)
    journal.finish()
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    response["journal_certainty"] = [r for r in rows if r.get("type") == "dispatch_finished"][-1][
        "outcome_certainty"]
    return response


def _sf_provider_replaced(w: SimpleNamespace) -> None:
    """The provider is replaced while the activation reads the process
    inventory - after admission, before the primitive."""
    def replaced() -> None:
        w.provider_generation += 1
    w.during_inventory = replaced


def _sf_reattached(w: SimpleNamespace) -> None:
    def reattached() -> None:
        w.binding_generation += 1
    w.during_inventory = reattached


def _sf_deadline_passed(w: SimpleNamespace) -> None:
    def late() -> None:
        w.clock = authority.DEFAULT_DEADLINE + 1.0
    w.during_inventory = late


def _sf_assert_never_dispatched(run: SimpleNamespace, published: dict[str, Any], code: str) -> None:
    """A refused shell admission after the COM and SHELLEXECUTEINFOW setup:
    ShellExecuteExW was never entered, the request scope holds nothing of
    the activation - no mark, no leg, no row, no unresolved record from the
    manager - and every consumer reads the clean refusal."""
    assert run.shell == [] and run.events == _SF_COM
    assert run.admissions == [(authority.PROCESS_LAUNCH, _SF_ROW, code)]
    result = run.result
    assert (result["status"], result["activated"], result["api_result"]["success"]) == ("failed", False, False)
    assert result["api_result"]["error"].startswith("AuthorityRefusedError: ")
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_SF_NOTHING, [], [], False)
    assert run.after.unresolved is False
    evidence = run.after.evidence
    assert (evidence.primary, evidence.auxiliary, evidence.dispatched) == (NO, NO, NO)
    assert retry_safety(evidence) == (True, [])
    for answer in (result, published):
        execution = answer["execution"]
        assert answer["dispatched"] is False
        assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
        assert (execution["unresolved_effects"], execution["retry_safe"]) == (False, True)
        assert "retry_blocked_by" not in execution
        assert _never_dispatched(answer) is True
    assert published["journal_certainty"] == "not_applied"


def _sf_assert_clean_receipt(published: dict[str, Any]) -> None:
    receipt = published["authorization"]
    assert (receipt["primary_outcome"], receipt["applied_prefix"], receipt["uncertainty"], receipt["effects"]) == (
        "not_applied", [], None, [])
    assert receipt["retry_safe"] is True and receipt["requested_mutation_applied"] is False


#: refusal -> (grant, how it is bound, how the world moves before the sink, the code the shell guard answers)
_SF_REFUSALS: dict[str, tuple[tuple[str | None, dict[str, Any] | None], dict[str, bool], Any, str]] = {
    "no_operation_grant": ((None, None), {}, None, authority.AUTHORITY_MISSING),
    "close_activation_grant": (("close_activation", {"activation_id": "win-act:other"}), {}, None, _SF_UNLISTED),
    "press_key_grant": (("act", {"action": {"type": "press_key", "key": "ctrl+s"}}), {}, None, _SF_UNLISTED),
    "provider_replaced": (("activate", None), {"provider_bound": True}, _sf_provider_replaced, _SF_STALE),
    "bound_attachment_moved": (("activate", None), {"binding_bound": True}, _sf_reattached,
                               authority.AUTHORITY_DISPLACED),
    "grant_expired": (("activate", None), {}, _sf_deadline_passed, authority.AUTHORITY_EXPIRED),
}


@pytest.mark.parametrize("refusal", sorted(_SF_REFUSALS))
def test_shell_activation_refused_by_its_admission_is_never_dispatched(shell_route, refusal):
    """COM is initialized and the SHELLEXECUTEINFOW prepared, then the guard
    refuses ``process.launch`` before ShellExecuteExW is entered: outside an
    operation there is no grant; the close_activation and press_key grants
    list no process launch; the provider is replaced, the deadline passes,
    or - for a grant explicitly bound to an attachment epoch, which the
    session's own unbound activate grant never is - the attachment moves
    while the activation reads the process inventory. The manager turns the
    refusal into its failed receipt; with no mark left behind it records no
    unresolved launch, publishes no dispatch, and the journal and receipt
    read the same clean refusal."""
    w = shell_route
    grant, bound, moves, code = _SF_REFUSALS[refusal]
    if moves is not None:
        moves(w)
    with _sf_grant(w, *grant, **bound) as context:
        with _sf_request() as scope:
            run = _sf_activate(w)
        published = _sf_publish(w, run, context, scope)
    _sf_assert_never_dispatched(run, published, code)
    if context is not None:
        _sf_assert_clean_receipt(published)


@pytest.mark.parametrize("refusal", ["close_activation_grant", "no_operation_grant", "provider_replaced"])
def test_shell_activation_refused_under_an_auxiliary_owner_leaves_no_auxiliary_activity(shell_route, refusal):
    """A refused launch invoked nothing, so an auxiliary caller has no
    activity to answer for either: no auxiliary mark, no PRIMARY one, and no
    revalidation demanded over a desktop nothing touched."""
    w = shell_route
    grant, bound, moves, code = _SF_REFUSALS[refusal]
    if moves is not None:
        moves(w)
    with _sf_grant(w, *grant, **bound) as context:
        with _sf_request() as scope:
            run = _sf_activate(w, owner=AUXILIARY)
        published = _sf_publish(w, run, context, scope)
    _sf_assert_never_dispatched(run, published, code)


def test_shell_activation_refusal_envelope_follows_the_helpers_own_evidence(shell_route):
    """Diagnostic, not the session route: there the manager swallows the
    refusal into its failed receipt and the session's own
    ``sink_refusal_envelope`` call site is never reached. Handed the shipped
    helper's typed refusal and its own slice's evidence, the envelope takes
    the pre-dispatch branch - it would take ``after_dispatch`` only if that
    evidence said something left."""
    w = shell_route
    with _sf_grant(w, "close_activation", {"activation_id": "win-act:other"}):
        with _sf_request() as scope:
            since = len(scope)
            with pytest.raises(AuthorityRefusedError) as refused:
                act_mod._activate_shell_file(w.document)
            evidence = scope.evidence(since=since)
    assert w.shell == [] and w.events == _SF_COM
    assert (refused.value.code, refused.value.outcome) == (_SF_UNLISTED, "not_applied")
    assert evidence.dispatched is NO
    envelope = sink_refusal_envelope(refused.value, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "after_dispatch" not in envelope["refusal"]


def test_shell_activation_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(shell_route):
    """The activate grant's effect budget was spent by earlier foreground
    activations of the same operation, each through the shared guarded leg.
    The guard refuses the launch: this slice adds no mark, leg, row or
    unresolved record, while every earlier leg and applied row stays and
    still decides the request."""
    w = shell_route
    with _sf_grant(w) as context:
        with _sf_request() as scope:
            for _ in range(context.grant.max_effects):
                with _helpers._guarded_leg("win32.SetForegroundWindow", detail="earlier foreground activation"):
                    pass
            before = _sf_state(0)
            run = _sf_activate(w)
            whole = _sf_state(0)
        published = _sf_publish(w, run, context, scope)
    assert len(before.ledger) == context.grant.max_effects
    assert run.shell == [] and run.events == _SF_COM
    assert run.admissions == [(authority.PROCESS_LAUNCH, _SF_ROW, authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_SF_NOTHING, [], False)
    assert (run.result["dispatched"], run.result["execution"]["retry_safe"]) == (False, True)
    assert _never_dispatched(run.result) is True
    assert (whole.marks, whole.legs, whole.ledger, whole.latched, whole.unresolved) == (
        before.marks, before.legs, before.ledger, before.latched, before.unresolved)
    assert {row[3] for row in whole.ledger} == {authority.APPLIED}
    assert (whole.evidence.primary, whole.evidence.auxiliary) == (YES, NO)
    execution = published["execution"]
    assert published["dispatched"] is True and execution["unresolved_effects"] is False
    assert execution["retry_blocked_by"] == ["requested_mutation_effect_unmeasured"]
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["applied_prefix"] == list(range(1, context.grant.max_effects + 1))
    assert receipt["retry_safe"] is False


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_shell_activation_refused_by_the_operations_latch_adds_no_dispatch(shell_route, owner):
    """An operation already latched by an earlier unresolved foreground
    activation refuses the launch before ShellExecuteExW. That refusal
    invoked nothing: no new mark, leg or unresolved record - the
    restriction, the earlier activity and its uncertainty stay exactly as
    they were, under the owner that really acted."""
    w = shell_route
    with _sf_grant(w) as context:
        with _sf_request() as scope:
            with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
                with pytest.raises(RuntimeError):
                    with _helpers._guarded_leg("win32.SetForegroundWindow", detail="earlier foreground activation"):
                        raise RuntimeError("activation reply lost")
            before = _sf_state(0)
            assert before.latched
            run = _sf_activate(w)
            whole = _sf_state(0)
        published = _sf_publish(w, run, context, scope)
    assert run.shell == [] and run.events == _SF_COM
    assert run.admissions == [(authority.PROCESS_LAUNCH, _SF_ROW, _SF_RESTRICTED)]
    assert run.result["api_result"]["error"].startswith("InputError: ")
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_SF_NOTHING, [], False)
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert (whole.marks, whole.legs, whole.ledger, whole.latched, whole.unresolved) == (
        before.marks, before.legs, before.ledger, True, before.unresolved)
    assert [row[3] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False
    assert published["journal_certainty"] == "unknown"


def _sf_earlier_foreground(owner: Any) -> Any:
    """An earlier foreground activation of the same operation, through the
    shared guarded leg, applied on return; the provider is then replaced
    while the launch reads the process inventory."""
    def earlier(w: SimpleNamespace) -> None:
        with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
            with _helpers._guarded_leg("win32.SetForegroundWindow", detail="earlier foreground activation"):
                pass
        _sf_provider_replaced(w)

    return earlier


def _sf_earlier_activation_failed(w: SimpleNamespace) -> None:
    """An earlier activation of the same request: admitted, ShellExecuteExW
    entered and answered failure, so the manager recorded the launch as
    unresolved; the provider is then replaced before the next launch."""
    w.reply = 0
    first = _sf_activate(w)
    w.reply = 1
    assert first.result["status"] == "failed" and len(first.shell) == 1 and first.after.unresolved is True
    _sf_provider_replaced(w)


def _sf_earlier_hover(w: SimpleNamespace) -> None:
    w.backend.hover_at(210, 140)


def _sf_earlier_resize(w: SimpleNamespace) -> None:
    _SfWindow(w).resize_window(1280, 800)


def _sf_earlier_drag(w: SimpleNamespace) -> None:
    w.backend.drag(210, 140, 300, 160)


def _sf_earlier_drag_origin_lost(w: SimpleNamespace) -> None:
    w.move_fails = True
    with pytest.raises(RuntimeError):
        w.backend.drag(210, 140, 300, 160)
    w.move_fails = False


_SF_DRAG = ("act", {"action": {"type": "drag", "coords": [210, 140], "to": [300, 160]}})

#: earlier activity -> (grant, how it is bound, the earlier activity, the code the later launch is refused with)
_SF_EARLIER = {
    "primary_foreground_applied": (("activate", None), {"provider_bound": True}, _sf_earlier_foreground(PRIMARY),
                                   _SF_STALE),
    "auxiliary_foreground_applied": (("activate", None), {"provider_bound": True},
                                     _sf_earlier_foreground(AUXILIARY), _SF_STALE),
    "entered_failed_activation": (("activate", None), {"provider_bound": True}, _sf_earlier_activation_failed,
                                  _SF_STALE),
    "admitted_hover": (("act", {"action": {"type": "hover", "coords": [210, 140]}}), {}, _sf_earlier_hover,
                       _SF_UNLISTED),
    "admitted_resize": (("act", {"action": {"type": "resize", "width": 1280, "height": 800}}), {},
                        _sf_earlier_resize, _SF_UNLISTED),
    "admitted_drag": (_SF_DRAG, {}, _sf_earlier_drag, _SF_UNLISTED),
    "drag_origin_entered_failed": (_SF_DRAG, {}, _sf_earlier_drag_origin_lost, _SF_UNLISTED),
}


@pytest.mark.parametrize("earlier", sorted(_SF_EARLIER))
def test_shell_activation_refusal_after_earlier_activity_keeps_that_activity(shell_route, earlier):
    """A launch refused after the operation already acted is a clean miss
    for its own slice only. What came before - a foreground activation
    under either owner, an earlier launch that was entered and failed, an
    admitted hover, resize or drag, a drag whose origin warp lost its reply
    - keeps its marks, legs, rows, latch and unresolved records: the
    request stays dispatched and never becomes retry-safe."""
    w = shell_route
    grant, bound, prepare, code = _SF_EARLIER[earlier]
    with _sf_grant(w, *grant, **bound) as context:
        with _sf_request() as scope:
            prepare(w)
            before, entered = _sf_state(0), len(w.shell)
            run = _sf_activate(w)
            whole = _sf_state(0)
        published = _sf_publish(w, run, context, scope)
    # This launch: never entered, never dispatched - a clean miss of its own.
    assert run.shell == [] and len(w.shell) == entered and run.events == _SF_COM
    assert run.admissions == [(authority.PROCESS_LAUNCH, _SF_ROW, code)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_SF_NOTHING, [], False)
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert (run.result["dispatched"], _never_dispatched(run.result)) == (False, True)
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched, whole.unresolved) == (
        before.marks, before.legs, before.ledger, before.latched, before.unresolved)
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence)[0] is False
    assert published["dispatched"] is True and published["execution"]["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["retry_safe"] is False and receipt["applied_prefix"]


def _sf_session(w: SimpleNamespace, tmp_path: Path, backend: WinBackend) -> tuple[DesktopSession, dict[str, Any]]:
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    document = session.output / "report.txt"
    document.write_text("token", encoding="utf-8")
    return session, {"target": _shell_target(document), "wait": 0, "mode": "best_effort"}


def _sf_provider_host_replaced(w: SimpleNamespace, backend: Any) -> None:
    def replaced() -> None:
        backend._a11y_client.generation += 1
    w.during_inventory = replaced


#: refusal -> (the host, how the world moves after admission, the code the shell guard answers)
_SF_SESSION_REFUSALS = {
    "provider_replaced": (_SfProviderBackend, _sf_provider_host_replaced, _SF_STALE),
    "grant_expired": (_SfBackend, lambda w, _backend: _sf_deadline_passed(w), authority.AUTHORITY_EXPIRED),
}


@pytest.mark.parametrize("refusal", sorted(_SF_SESSION_REFUSALS))
def test_shell_activation_refused_through_a_session_publishes_a_clean_refusal(tmp_path, monkeypatch, refusal):
    """The whole shipped route: ``activate`` is admitted by the session -
    its grant binds no attachment epoch, and a provider generation only on
    the constructed provider host - then the provider is replaced (or the
    deadline passes) while the activation reads the process inventory, and
    the shell guard refuses. The manager answers with its failed receipt
    (the session's sink-refusal envelope is not reached); the response, its
    published facts, the receipt and the journal all read a refusal that
    launched nothing. The next activation is admitted afresh and launches."""
    w = _sf_world(tmp_path, monkeypatch)
    host, moves, code = _SF_SESSION_REFUSALS[refusal]
    backend = host(w)
    session, arguments = _sf_session(w, tmp_path, backend)
    try:
        session.process({"command": "applications"})
        moves(w, backend)
        response = session.process({"command": "activate", **arguments})
        operation = session._last_operation_authority
        assert operation is not None and operation.grant is not None
        grant = operation.grant
        refused = (list(w.shell), list(w.events), [tuple(row) for row in w.admissions])
        fresh = session.process({"command": "activate", **arguments})
    finally:
        session.close()
    journal = [json.loads(line) for line in (session.output / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal
                 if r.get("type") == "dispatch_finished" and r.get("command") == "activate"]
    shell, events, admissions = refused
    assert grant.binding_generation is None
    assert grant.provider_instance_generation == (1 if refusal == "provider_replaced" else None)
    assert shell == [] and events == _SF_COM
    assert admissions == [(authority.PROCESS_LAUNCH, _SF_ROW, code)]
    assert (response["status"], response["activated"]) == ("failed", False)
    assert response["api_result"]["error"].startswith("AuthorityRefusedError: ") and "refusal" not in response
    execution = response["execution"]
    assert response["dispatched"] is False
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"]) == (False, True)
    assert _never_dispatched(response) is True
    _sf_assert_clean_receipt(response)
    assert certainty[0] == "not_applied"
    assert (fresh["status"], fresh["dispatched"], len(w.shell)) == ("activated", True, 1)
    assert certainty[1] == "applied"


def _sf_mcp(server: McpSessionServer, request_id: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    reply = server._call_tool(request_id, {"name": name, "arguments": arguments})
    return json.loads(reply["result"]["content"][0]["text"])


def test_shell_activation_refused_on_the_mcp_surface_leaves_the_next_activation_unblocked(tmp_path, monkeypatch):
    """The full MCP surface over a WinBackend session (``activate`` is not on
    the agent surface): the deadline passes while the activation reads the
    process inventory and the shell guard refuses. The published execution
    says nothing was dispatched and the effect is not unresolved, so the
    surface's replay guard keeps no unsafe mutation, and a different
    activation is admitted afresh and launches - it is not replayed as
    ``prior_input_unknown`` without being run."""
    w = _sf_world(tmp_path, monkeypatch)
    session, arguments = _sf_session(w, tmp_path, _SfBackend(w))
    server = McpSessionServer(session, tool_surface="full")
    try:
        assert "activate" in server._tool_names
        _sf_mcp(server, 1, "applications", {})
        _sf_deadline_passed(w)
        refused = _sf_mcp(server, 2, "activate", dict(arguments))
        entered = len(w.shell)
        later = _sf_mcp(server, 3, "activate", {**arguments, "wait": 0.01})
    finally:
        session.close()
    assert entered == 0 and refused["status"] == "failed"
    assert refused["dispatched"] is False and _never_dispatched(refused) is True
    assert (refused["execution"]["unresolved_effects"], refused["execution"]["retry_safe"]) == (False, True)
    assert "replay" not in later
    assert (later["status"], later["dispatched"], len(w.shell)) == ("activated", True, 1)


def test_shell_activation_admitted_and_returned_keeps_its_permit_pid_and_cleanup(shell_route):
    """Under the activate grant the admission returns and ShellExecuteExW is
    entered once with the shipped structure, the request scope holding the
    admitted YES leg and the PRIMARY mark at its ingress and the
    dispatch-acknowledged row ``applied``. The process handle yields the
    pid and is closed, COM is uninitialized, and the returned permit
    carries the focus the launch took: its restoration is admitted as this
    operation's cleanup."""
    w = shell_route
    w.settles = 300
    with _sf_grant(w) as context:
        with _sf_request() as scope:
            run = _sf_activate(w)
        published = _sf_publish(w, run, context, scope)
    assert len(run.shell) == 1
    entry = run.shell[0]
    assert entry.info == {
        "cbSize": entry.size, "fMask": 0x540, "hwnd": None, "lpVerb": "open", "lpFile": str(w.document.resolve()),
        "lpParameters": None, "lpDirectory": None, "nShow": 1, "hInstApp": None, "lpIDList": None,
        "lpClass": None, "hkeyClass": None, "dwHotKey": 0, "hIconOrMonitor": None, "hProcess": None,
    }
    assert entry.ingress.legs == [(_SF_METHOD, YES, PRIMARY)]
    assert entry.ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert entry.ingress.ledger == [(_SF_ROW, authority.PROCESS_LAUNCH, authority.PRIMARY, authority.APPLIED)]
    assert not entry.ingress.latched
    assert run.events == _SF_ENTERED + [("SetForegroundWindow", 100)]
    result = run.result
    assert (result["status"], result["pid"], result["lifecycle"]) == ("activated", _SF_PID, "brokered_new_process")
    assert result["identity_binding"]["status"] == "verified" and result["created_hwnds"] == [300]
    assert result["foreground_restored"] is True and result["foreground"]["restoration_attempts"] == 1
    assert context.execution.owned["focus:100"]["released"] is True
    assert run.after.ledger == [
        (_SF_ROW, authority.PROCESS_LAUNCH, authority.PRIMARY, authority.APPLIED),
        ("win32.SetForegroundWindow:activation foreground restoration", authority.FOCUS_ACTIVATE,
         authority.CLEANUP, authority.APPLIED),
    ]
    assert run.after.unresolved is False
    execution = published["execution"]
    assert (published["dispatched"], execution["primary"]["dispatched"], execution["unresolved_effects"]) == (
        True, True, False)
    assert published["journal_certainty"] == "applied"
    assert published["authorization"]["applied_prefix"] == [1, 2]


@pytest.mark.parametrize("handle", [_SF_HANDLE, 0])
def test_shell_helper_admitted_returns_its_pid_and_the_admitted_permit(shell_route, handle):
    """The shipped helper hands back the pid its process handle names (and
    closes that handle) - or no pid when the shell gave no handle - with the
    permit its admitted leg returned, the launch row ``applied``."""
    w = shell_route
    w.handle = handle
    with _sf_grant(w) as context:
        with _sf_request():
            pid, permit = act_mod._activate_shell_file(w.document)
    assert pid == (_SF_PID if handle else None)
    assert isinstance(permit, authority.EffectPermit)
    assert permit.record is context.execution.effects[0]
    assert (permit.record.kind, permit.record.role, permit.record.outcome) == (
        authority.PROCESS_LAUNCH, authority.PRIMARY, authority.APPLIED)
    assert w.events == (_SF_ENTERED if handle else [("CoInitializeEx", 2), ("ShellExecuteExW",), ("CoUninitialize",)])


def test_shell_activation_admitted_without_a_process_handle_binds_by_image(shell_route):
    """No process handle: no pid is read and nothing is closed; the manager
    binds the one new process of the association's image."""
    w = shell_route
    w.handle = 0
    with _sf_grant(w) as context:
        with _sf_request() as scope:
            run = _sf_activate(w)
        published = _sf_publish(w, run, context, scope)
    assert run.events == [("CoInitializeEx", 2), ("ShellExecuteExW",), ("CoUninitialize",)]
    result = run.result
    assert (result["status"], result["pid"], result["lifecycle"]) == ("activated", None, "brokered_new_process")
    assert result["identity_binding"]["process"]["pid"] == _SF_PID
    assert (published["dispatched"], published["journal_certainty"]) == (True, "applied")


#: fault after entry -> (how the native leaf fails, the error the manager reports, the native calls made)
_SF_ENTERED_FAULTS = {
    "shell_returned_false": ("reply", 0, "RuntimeError: ShellExecuteExW failed with Win32 error 1155",
                             [("CoInitializeEx", 2), ("ShellExecuteExW",), ("CoUninitialize",)]),
    "shell_raised_at_entry": ("reply", "raise", "OSError: ShellExecuteExW raised at entry",
                              [("CoInitializeEx", 2), ("ShellExecuteExW",), ("CoUninitialize",)]),
    "pid_read_failed": ("pid", "raise", "OSError: GetProcessId failed after ShellExecuteExW returned", _SF_ENTERED),
}


@pytest.mark.parametrize("fault", sorted(_SF_ENTERED_FAULTS))
def test_shell_activation_entered_then_failed_keeps_its_uncertainty(shell_route, fault):
    """Past the guard ShellExecuteExW is invoked, whatever it then does:
    answering failure, raising at entry, or returning a handle whose pid
    cannot be read (the handle is still closed, COM still uninitialized).
    The leg, the mark and the legacy ``applied`` row stand, the manager
    records the launch as unresolved, and every consumer reads ``unknown`` -
    never a clean refusal."""
    w = shell_route
    leaf, value, error, events = _SF_ENTERED_FAULTS[fault]
    setattr(w, leaf, value)
    with _sf_grant(w) as context:
        with _sf_request() as scope:
            run = _sf_activate(w)
        published = _sf_publish(w, run, context, scope)
    assert len(run.shell) == 1 and run.events == events
    assert run.shell[0].ingress.legs == [(_SF_METHOD, YES, PRIMARY)]
    assert run.shell[0].ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert run.admissions == [(authority.PROCESS_LAUNCH, _SF_ROW, _SF_ADMITTED)]
    result = run.result
    assert (result["status"], result["api_result"]["error"]) == ("failed", error)
    assert run.after.ledger == [(_SF_ROW, authority.PROCESS_LAUNCH, authority.PRIMARY, authority.APPLIED)]
    assert run.after.unresolved is True and not run.after.latched
    execution = result["execution"]
    assert (result["dispatched"], execution["primary"]["dispatched"], execution["unresolved_effects"]) == (
        True, True, True)
    assert execution["retry_blocked_by"] == ["requested_mutation_effect_unmeasured", "unresolved_effects"]
    assert _never_dispatched(result) is False and _never_dispatched(published) is False
    assert published["journal_certainty"] == "unknown"


@pytest.mark.parametrize("failure", ["coinitialize_failed", "shellexecuteinfo_failed"])
def test_shell_activation_failing_in_its_setup_asks_nothing_and_dispatches_nothing(shell_route, monkeypatch,
                                                                                   failure):
    """Setup is not dispatch: a CoInitializeEx failure (nothing to
    uninitialize) or a SHELLEXECUTEINFOW that cannot be prepared (COM still
    uninitialized) stops before the admission is asked for, as shipped."""
    w = shell_route
    if failure == "coinitialize_failed":
        w.coinit = _SF_E_UNEXPECTED
        error, events = "RuntimeError: CoInitializeEx failed: 0x8000FFFF", [("CoInitializeEx", 2)]
    else:
        class _Unallocatable(w.struct):
            def __init__(self) -> None:
                super().__init__()
                raise MemoryError("SHELLEXECUTEINFOW could not be allocated")

        monkeypatch.setattr(act_mod, "_SHELLEXECUTEINFOW", _Unallocatable)
        error, events = "MemoryError: SHELLEXECUTEINFOW could not be allocated", _SF_COM
    with _sf_grant(w) as context:
        with _sf_request() as scope:
            run = _sf_activate(w)
        published = _sf_publish(w, run, context, scope)
    assert (run.admissions, run.shell, run.events) == ([], [], events)
    assert run.result["api_result"]["error"] == error
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.unresolved) == (_SF_NOTHING, [], [], False)
    assert (published["dispatched"], _never_dispatched(published)) == (False, True)
    assert published["journal_certainty"] == "not_applied"
    _sf_assert_clean_receipt(published)


@pytest.mark.parametrize(("coinit", "uninitialized"), [(0, True), (1, True), (_SF_RPC_E_CHANGED_MODE, False)],
                         ids=["s_ok", "s_false", "rpc_e_changed_mode"])
def test_shell_activation_uninitializes_only_the_com_it_initialized(shell_route, coinit, uninitialized):
    """S_OK and S_FALSE initialized COM on this thread and are balanced by
    CoUninitialize; RPC_E_CHANGED_MODE initialized nothing and is not."""
    w = shell_route
    w.coinit = coinit
    with _sf_grant(w):
        with _sf_request():
            run = _sf_activate(w)
    assert run.result["status"] == "activated"
    assert run.events == (_SF_ENTERED if uninitialized else _SF_ENTERED[:-1])


_SF_GRANTS = {
    "activate": ("activate", None),
    "launch": ("launch", {"exe": "notepad.exe"}),
    "attach": ("attach", {"window_id": "1"}),
    "act_launch": ("act", {"action": {"type": "launch", "exe": "notepad.exe"}}),
}


@pytest.mark.parametrize("grant", sorted(_SF_GRANTS))
@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_shell_activation_admitted_keeps_ambient_ownership_and_the_grants_effect_role(shell_route, owner, grant):
    """Ownership is the caller's: inside an auxiliary scope the launch leg
    and its mark are AUXILIARY, otherwise PRIMARY - never hardcoded. The
    grant, not the scope, selects the effect's role: every grant that lists
    a process launch lists it as the operation's primary effect."""
    w = shell_route
    with _sf_grant(w, *_SF_GRANTS[grant]):
        with _sf_request():
            run = _sf_activate(w, owner=owner)
    other = AUXILIARY if owner == PRIMARY else PRIMARY
    entry = run.shell[0]
    assert entry.ingress.legs == [(_SF_METHOD, YES, owner)]
    assert entry.ingress.marks == {owner: (1, 0), other: (0, 0)}
    assert entry.ingress.ledger == [(_SF_ROW, authority.PROCESS_LAUNCH, authority.PRIMARY, authority.APPLIED)]
    assert run.result["status"] == "activated"


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_shell_activation_admitted_records_its_mark_after_its_admitted_leg(shell_route, owner):
    """Representation only - the authorized source shape, not a
    consumer-visible fact: at ShellExecuteExW's ingress the scope holds the
    admitted YES leg first and the ambient mark after it (``_dispatch_leg``
    -> mark -> primitive). No consumer reads the order."""
    w = shell_route
    with _sf_grant(w):
        with _sf_request():
            run = _sf_activate(w, owner=owner)
    assert run.shell[0].ingress.order == ["leg", "mark"]


# -- aumid: dispatched only once its ActivateApplication admission returns --
#
# The request, grant, publication and world-move helpers of the shell_file
# section (``_sf_request``, ``_sf_grant``, ``_sf_publish``, ``_sf_state``,
# ``_sf_deadline_passed``...) name no primitive and are shared; only the
# native leaves differ.

_AM_METHOD = "uia.IApplicationActivationManager.ActivateApplication"
_AM_ROW = "uia.IApplicationActivationManager.ActivateApplication:aumid activation"
_AM_PID = 2000
_AM_IMAGE = r"C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_1.0_x64__8wekyb3d8bbwe\CalculatorApp.exe"
_AM_CLSID = "{45ba127d-10a8-46ea-8ab7-56ea9078943c}"  # CLSID_ApplicationActivationManager
_AM_IID = "{2e941141-7f97-4756-ba1d-9decde894a3d}"  # IID_IApplicationActivationManager
_AM_INTERFACE = "IApplicationActivationManager"  # how the leaves name the one interface pointer they handed out
_AM_E_FILE_NOT_FOUND = -2147024894  # 0x80070002
_AM_CO_E_CLASSSTRING = -2147221005  # 0x800401F3
_AM_CO_E_IIDSTRING = -2147221004  # 0x800401F4
_AM_REGDB_E_CLASSNOTREG = -2147221164  # 0x80040154
_AM_ACCESS_VIOLATION = "exception: access violation reading 0x0000000000000000"
_AM_SETUP = [("CLSIDFromString", _AM_CLSID), ("IIDFromString", _AM_IID), ("CoInitializeEx", 0),
             ("CoCreateInstance", _AM_CLSID, None, 0x4, _AM_IID)]
_AM_CLEANUP = [("Release", _AM_INTERFACE), ("CoUninitialize",)]
_AM_REFUSED = _AM_SETUP + _AM_CLEANUP
_AM_ENTERED = _AM_SETUP + [("ActivateApplication", _AM_INTERFACE, APP_AUMID, None, 0)] + _AM_CLEANUP
_AM_GRANT = ("activate", {"target": {"kind": "aumid"}})
_AM_EXPIRED = authority.AUTHORITY_EXPIRED
#: IApplicationActivationManager's vtable slots as the native object exports them.
_AM_RELEASE_SLOT = ctypes.CFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)
_AM_ACTIVATE_SLOT = ctypes.CFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                     wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))


def _am_guid() -> Any:
    """``_GUID`` exactly as the module declares it under ``if os.name ==
    "nt"`` - its own class body compiled here, as ``_sf_struct`` does."""
    tree = ast.parse(Path(act_mod.__file__).read_text(encoding="utf-8"))
    node = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "_GUID")
    namespace: dict[str, Any] = {"ctypes": ctypes, "wintypes": wintypes}
    exec(compile(ast.Module(body=[node], type_ignores=[]), act_mod.__file__, "exec"), namespace)
    return namespace["_GUID"]


def _am_guid_text(guid: Any) -> str:
    data4 = bytes(byte & 0xFF for byte in guid.Data4)
    fields = (guid.Data1, guid.Data2, guid.Data3, data4[0], data4[1], int.from_bytes(data4[2:], "big"))
    return "{%s}" % uuid.UUID(fields=fields)


def _am_guid_parse(text: str, guid: Any) -> None:
    parsed = uuid.UUID(text)
    guid.Data1, guid.Data2, guid.Data3 = parsed.fields[:3]
    for index, byte in enumerate(parsed.bytes[8:]):
        guid.Data4[index] = byte - 256 if byte > 127 else byte


def _am_winfunctype(w: SimpleNamespace) -> Any:
    """``ctypes.WINFUNCTYPE`` on this host. x64 Windows has one calling
    convention, so the Windows prototype is the C one: the shipped
    primitive's prototypes are built, bound to the vtable slots it reads
    and called through for real. A structured exception raised inside the
    native call (the leaf leaves it in ``w.raised``) surfaces when the call
    returns as the ``OSError`` Windows ctypes raises for it."""
    def winfunctype(restype: Any, *argtypes: Any) -> Any:
        native = ctypes.CFUNCTYPE(restype, *argtypes)

        class _Prototype(native.__mro__[1]):  # the function-pointer base CFUNCTYPE derives from
            _restype_ = restype
            _argtypes_ = argtypes
            _flags_ = native._flags_

            def __call__(self, *args: Any) -> Any:
                answer = super().__call__(*args)
                raised, w.raised = w.raised, None
                if raised is not None:
                    raise OSError(raised)
                return answer

        return _Prototype

    return winfunctype


def _am_world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """The shell world's host leaves (``os.name``, the foreground, the
    pointer, the application inventory, the authority clock and the
    admission observer) with the COM leaves of AUMID activation: ole32
    (CLSIDFromString, IIDFromString, CoInitializeEx, CoCreateInstance,
    CoUninitialize), the module's own ``_GUID``, the calling convention, and
    one IApplicationActivationManager object in memory whose vtable slots -
    Release and ActivateApplication - are native callbacks. The shipped
    primitive casts the interface pointer, reads the slots and calls through
    them. ActivateApplication records what it was handed and the request
    scope at its ingress; once it was entered the activated pid 2000 exists."""
    w = _sf_world(tmp_path, monkeypatch)
    w.activations, w.callback_errors = [], []
    w.hresult, w.aumid_pid, w.fault, w.raised = 0, _AM_PID, None, None
    w.clsid_hr, w.iid_hr, w.cocreate_hr, w.null_interface = 0, 0, 0, False

    def named(this: int) -> Any:
        return _AM_INTERFACE if this == w.com else this

    def activate_application(this: int, aumid: str, arguments: Any, options: int, pid_out: Any) -> int:
        try:
            w.activations.append(SimpleNamespace(
                aumid=aumid, arguments=arguments, options=options,
                ingress=_sf_state(w.since, ordered=True) if current_scope() is not None else None))
            w.events.append(("ActivateApplication", named(this), aumid, arguments, options))
            if w.fault is not None:
                w.raised = w.fault
                return 0
            if w.settles is not None:
                w.foreground = w.settles
            if w.hresult == 0:
                pid_out[0] = w.aumid_pid
            return w.hresult
        except Exception as error:  # nothing raises through a native callback
            w.callback_errors.append(error)
            return 0

    def release(this: int) -> int:
        w.events.append(("Release", named(this)))
        return 0

    w.slots = (_AM_RELEASE_SLOT(release), _AM_ACTIVATE_SLOT(activate_application))
    w.vtable = (ctypes.c_void_p * 4)(None, None, *(ctypes.cast(slot, ctypes.c_void_p).value for slot in w.slots))
    w.object = (ctypes.c_void_p * 1)(ctypes.addressof(w.vtable))
    w.com = ctypes.addressof(w.object)

    class _Ole32:
        @staticmethod
        def CLSIDFromString(text: str, guid_ref: Any) -> int:
            w.events.append(("CLSIDFromString", text))
            if w.clsid_hr == 0:
                _am_guid_parse(text, guid_ref._obj)
            return w.clsid_hr

        @staticmethod
        def IIDFromString(text: str, guid_ref: Any) -> int:
            w.events.append(("IIDFromString", text))
            if w.iid_hr == 0:
                _am_guid_parse(text, guid_ref._obj)
            return w.iid_hr

        @staticmethod
        def CoInitializeEx(_reserved: Any, flags: int) -> int:
            w.events.append(("CoInitializeEx", flags))
            return w.coinit

        @staticmethod
        def CoCreateInstance(clsid_ref: Any, outer: Any, context: int, iid_ref: Any, interface_ref: Any) -> int:
            w.events.append(("CoCreateInstance", _am_guid_text(clsid_ref._obj), outer, context,
                             _am_guid_text(iid_ref._obj)))
            if w.cocreate_hr == 0 and not w.null_interface:
                interface_ref._obj.value = w.com
            return w.cocreate_hr

        @staticmethod
        def CoUninitialize() -> None:
            w.events.append(("CoUninitialize",))

    def processes() -> dict[int, dict[str, Any]]:
        hook, w.during_inventory = w.during_inventory, None
        if hook is not None:
            hook()
        live = {1000: _process(1000, 10, image=r"C:\existing.exe")}
        if w.activations:
            live[_AM_PID] = _process(_AM_PID, 20, image=_AM_IMAGE, aumid=APP_AUMID)
        return live

    monkeypatch.setattr(act_mod, "_GUID", _am_guid(), raising=False)
    monkeypatch.setattr(act_mod, "_ole32", _Ole32, raising=False)
    monkeypatch.setattr(ctypes, "WINFUNCTYPE", _am_winfunctype(w), raising=False)
    monkeypatch.setattr(act_mod, "_list_process_identities", processes)
    return w


class _AmBackend(_SfBackend):
    """The real Windows backend. Only the desktop window inventory read
    stands in: window 100 of pid 1000 is in front, and once
    ActivateApplication was entered window 200 of the activated pid 2000
    exists too."""

    def list_desktop_windows(self) -> list[dict[str, Any]]:
        windows = [{"window_id": 100, "pid": 1000}]
        if self._sf.activations:
            windows.append({"window_id": 200, "pid": _AM_PID})
        return windows


class _AmProviderBackend(_AmBackend):
    """The constructed provider host of ``_SfProviderBackend``, over the
    AUMID world."""

    def __init__(self, world: SimpleNamespace) -> None:
        super().__init__(world)
        self._a11y_client = SimpleNamespace(worker_instance_id="provider-1", generation=1,
                                            ensure_running=lambda: None, retire_grant=None)


@pytest.fixture
def aumid_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """An aumid activation over the real WinBackend and its activation
    manager: the exact target ``applications`` returned, replayed unchanged
    and normalized by the manager; the coordinate preflight admits any
    earlier pointer input of the same request."""
    w = _am_world(tmp_path, monkeypatch)
    w.backend = _AmBackend(w)
    w.backend.set_coordinate_authority_validator(
        lambda *, action, points, capture: {"display_generation": 1, "topology_fingerprint": "t", "qualified": False})
    manager = w.backend._get_activation_manager()
    inventory = manager.applications()
    w.target = manager.normalize_target(inventory["applications"][0]["target"])
    return w


def _am_activate(w: SimpleNamespace, *, owner: Any = None) -> SimpleNamespace:
    """One aumid activation through ``WinBackend.activate_target`` ->
    ``WindowsActivationManager.activate`` -> ``_activate_aumid``, inside the
    current request scope: the manager's receipt, the admissions and native
    calls it caused, and the scope's slice after it."""
    scope = current_scope()
    assert scope is not None
    w.since = len(scope)
    asked, entered, seen = len(w.admissions), len(w.activations), len(w.events)
    with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
        result = w.backend.activate_target(w.target, wait=0)
    assert w.callback_errors == []
    return SimpleNamespace(result=result, admissions=[tuple(row) for row in w.admissions[asked:]],
                           activations=w.activations[entered:], events=w.events[seen:], after=_sf_state(w.since))


def _am_assert_never_dispatched(run: SimpleNamespace, published: dict[str, Any], code: str) -> None:
    """A refused admission after the COM setup: ActivateApplication was
    never entered, the interface was released and COM uninitialized, the
    request scope holds nothing of the activation - no mark, no leg, no row,
    no unresolved record from the manager - and every consumer reads the
    clean refusal."""
    assert run.activations == [] and run.events == _AM_REFUSED
    assert run.admissions == [(authority.FOCUS_ACTIVATE, _AM_ROW, code)]
    result = run.result
    assert (result["status"], result["activated"], result["api_result"]["success"]) == ("failed", False, False)
    assert result["api_result"]["error"].startswith("AuthorityRefusedError: ")
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.latched) == (_SF_NOTHING, [], [], False)
    assert run.after.unresolved is False
    evidence = run.after.evidence
    assert (evidence.primary, evidence.auxiliary, evidence.dispatched) == (NO, NO, NO)
    assert retry_safety(evidence) == (True, [])
    for answer in (result, published):
        execution = answer["execution"]
        assert answer["dispatched"] is False
        assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
        assert (execution["unresolved_effects"], execution["retry_safe"]) == (False, True)
        assert "retry_blocked_by" not in execution
        assert _never_dispatched(answer) is True
    assert published["journal_certainty"] == "not_applied"


def _am_operation_ended(w: SimpleNamespace, context: Any) -> None:
    """The operation is retired while the activation reads the process
    inventory: its execution is closed before the sink."""
    def ended() -> None:
        context.ledger.retire(context.grant.grant_id)
    w.during_inventory = ended


#: refusal -> (grant, how it is bound, how the world moves before the sink, the code the aumid guard answers)
_AM_REFUSALS: dict[str, tuple[tuple[str | None, dict[str, Any] | None], dict[str, bool], Any, str]] = {
    "no_operation_grant": ((None, None), {}, None, authority.AUTHORITY_MISSING),
    "close_activation_grant": (("close_activation", {"activation_id": "win-act:other"}), {}, None, _SF_UNLISTED),
    "resize_grant": (("act", {"action": {"type": "resize", "width": 1280, "height": 800}}), {}, None, _SF_UNLISTED),
    "provider_replaced": (_AM_GRANT, {"provider_bound": True}, lambda w, _c: _sf_provider_replaced(w), _SF_STALE),
    "bound_attachment_moved": (_AM_GRANT, {"binding_bound": True}, lambda w, _c: _sf_reattached(w),
                               authority.AUTHORITY_DISPLACED),
    "grant_expired": (_AM_GRANT, {}, lambda w, _c: _sf_deadline_passed(w), _AM_EXPIRED),
    "execution_closed": (_AM_GRANT, {}, _am_operation_ended, authority.AUTHORITY_CONSUMED),
}


@pytest.mark.parametrize("refusal", sorted(_AM_REFUSALS))
def test_aumid_activation_refused_by_its_admission_is_never_dispatched(aumid_route, refusal):
    """CLSIDFromString, IIDFromString, CoInitializeEx and CoCreateInstance
    succeed, then the guard refuses ``focus.activate`` before
    ActivateApplication is entered: outside an operation there is no grant;
    the close_activation and resize grants list no activation; the provider
    is replaced, the deadline passes, the operation ends, or - for a grant
    explicitly bound to an attachment epoch, which the session's own
    activate grant never is - the attachment moves while the activation
    reads the process inventory. The interface is released and COM
    uninitialized; the manager turns the refusal into its failed receipt
    and, with no mark left behind, records no unresolved activation and
    publishes no dispatch; the journal and receipt read the same clean
    refusal."""
    w = aumid_route
    grant, bound, moves, code = _AM_REFUSALS[refusal]
    with _sf_grant(w, *grant, **bound) as context:
        if moves is not None:
            moves(w, context)
        with _sf_request() as scope:
            run = _am_activate(w)
        published = _sf_publish(w, run, context, scope)
    _am_assert_never_dispatched(run, published, code)
    if context is not None:
        _sf_assert_clean_receipt(published)


@pytest.mark.parametrize("refusal", ["close_activation_grant", "no_operation_grant", "provider_replaced"])
def test_aumid_activation_refused_under_an_auxiliary_owner_leaves_no_auxiliary_activity(aumid_route, refusal):
    """A refused activation invoked nothing, so an auxiliary caller has no
    activity to answer for either: no auxiliary mark, no PRIMARY one, and
    no revalidation demanded over a desktop nothing touched."""
    w = aumid_route
    grant, bound, moves, code = _AM_REFUSALS[refusal]
    with _sf_grant(w, *grant, **bound) as context:
        if moves is not None:
            moves(w, context)
        with _sf_request() as scope:
            run = _am_activate(w, owner=AUXILIARY)
        published = _sf_publish(w, run, context, scope)
    _am_assert_never_dispatched(run, published, code)


def test_aumid_activation_refusal_envelope_follows_the_helpers_own_evidence(aumid_route):
    """Diagnostic, not the session route: there the manager swallows the
    refusal into its failed receipt and the session's own
    ``sink_refusal_envelope`` call site is never reached. Handed the shipped
    helper's typed refusal and its own slice's evidence, the envelope takes
    the pre-dispatch branch - it would take ``after_dispatch`` only if that
    evidence said something left."""
    w = aumid_route
    with _sf_grant(w, "close_activation", {"activation_id": "win-act:other"}):
        with _sf_request() as scope:
            since = len(scope)
            with pytest.raises(AuthorityRefusedError) as refused:
                act_mod._activate_aumid(APP_AUMID)
            evidence = scope.evidence(since=since)
    assert w.activations == [] and w.events == _AM_REFUSED
    assert (refused.value.code, refused.value.outcome) == (_SF_UNLISTED, "not_applied")
    assert evidence.dispatched is NO
    envelope = sink_refusal_envelope(refused.value, dispatched=evidence.dispatched)
    assert (envelope["status"], envelope["outcome"], envelope["refusal"]["retryable"]) == (
        "refused", "not_applied", False)
    assert "after_dispatch" not in envelope["refusal"]


def test_aumid_activation_refused_by_an_exhausted_effect_budget_keeps_the_spent_budget(aumid_route):
    """The activate grant's effect budget was spent by earlier foreground
    activations of the same operation, each through the shared guarded leg.
    The guard refuses the activation: this slice adds no mark, leg, row or
    unresolved record, while every earlier leg and applied row stays and
    still decides the request."""
    w = aumid_route
    with _sf_grant(w, *_AM_GRANT) as context:
        with _sf_request() as scope:
            for _ in range(context.grant.max_effects):
                with _helpers._guarded_leg("win32.SetForegroundWindow", detail="earlier foreground activation"):
                    pass
            before = _sf_state(0)
            run = _am_activate(w)
            whole = _sf_state(0)
        published = _sf_publish(w, run, context, scope)
    assert len(before.ledger) == context.grant.max_effects
    assert run.activations == [] and run.events == _AM_REFUSED
    assert run.admissions == [(authority.FOCUS_ACTIVATE, _AM_ROW, authority.AUTHORITY_EFFECT_BUDGET_EXHAUSTED)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_SF_NOTHING, [], False)
    assert (run.result["dispatched"], run.result["execution"]["retry_safe"]) == (False, True)
    assert _never_dispatched(run.result) is True
    assert (whole.marks, whole.legs, whole.ledger, whole.latched, whole.unresolved) == (
        before.marks, before.legs, before.ledger, before.latched, before.unresolved)
    assert {row[3] for row in whole.ledger} == {authority.APPLIED}
    assert (whole.evidence.primary, whole.evidence.auxiliary) == (YES, NO)
    execution = published["execution"]
    assert published["dispatched"] is True and execution["unresolved_effects"] is False
    assert execution["retry_blocked_by"] == ["requested_mutation_effect_unmeasured"]
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["applied_prefix"] == list(range(1, context.grant.max_effects + 1))
    assert receipt["retry_safe"] is False


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_aumid_activation_refused_by_the_operations_latch_adds_no_dispatch(aumid_route, owner):
    """An operation already latched by an earlier unresolved foreground
    activation refuses the aumid activation before ActivateApplication.
    That refusal invoked nothing: no new mark, leg or unresolved record -
    the restriction, the earlier activity and its uncertainty stay exactly
    as they were, under the owner that really acted."""
    w = aumid_route
    with _sf_grant(w, *_AM_GRANT) as context:
        with _sf_request() as scope:
            with auxiliary_scope() if owner == AUXILIARY else contextlib.nullcontext():
                with pytest.raises(RuntimeError):
                    with _helpers._guarded_leg("win32.SetForegroundWindow", detail="earlier foreground activation"):
                        raise RuntimeError("activation reply lost")
            before = _sf_state(0)
            assert before.latched
            run = _am_activate(w)
            whole = _sf_state(0)
        published = _sf_publish(w, run, context, scope)
    assert run.activations == [] and run.events == _AM_REFUSED
    assert run.admissions == [(authority.FOCUS_ACTIVATE, _AM_ROW, _SF_RESTRICTED)]
    assert run.result["api_result"]["error"].startswith("InputError: ")
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_SF_NOTHING, [], False)
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert (whole.marks, whole.legs, whole.ledger, whole.latched, whole.unresolved) == (
        before.marks, before.legs, before.ledger, True, before.unresolved)
    assert [row[3] for row in whole.ledger] == [authority.MAY_HAVE_APPLIED]
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert execution["retry_safe"] is False and _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["uncertainty"]["effects"] == [1] and receipt["retry_safe"] is False
    assert published["journal_certainty"] == "unknown"


def _am_earlier_activation_failed(w: SimpleNamespace) -> None:
    """An earlier aumid activation of the same request: admitted,
    ActivateApplication entered and answered a failure HRESULT, so the
    manager recorded the activation as unresolved; the provider is then
    replaced before the next activation."""
    w.hresult = _AM_E_FILE_NOT_FOUND
    first = _am_activate(w)
    w.hresult = 0
    assert first.result["status"] == "failed" and len(first.activations) == 1 and first.after.unresolved is True
    _sf_provider_replaced(w)


def _am_then_expired(earlier: Any) -> Any:
    """``earlier``, then the deadline passes while the next activation reads
    the process inventory (the act grants list the activation as
    preparation, so only the clock can refuse it there)."""
    def prepare(w: SimpleNamespace) -> None:
        earlier(w)
        _sf_deadline_passed(w)

    return prepare


#: earlier activity -> (grant, how it is bound, the earlier activity, the code the later activation is refused with)
_AM_EARLIER = {
    "primary_foreground_applied": (_AM_GRANT, {"provider_bound": True}, _sf_earlier_foreground(PRIMARY), _SF_STALE),
    "auxiliary_foreground_applied": (_AM_GRANT, {"provider_bound": True}, _sf_earlier_foreground(AUXILIARY),
                                     _SF_STALE),
    "entered_failed_activation": (_AM_GRANT, {"provider_bound": True}, _am_earlier_activation_failed, _SF_STALE),
    "admitted_hover": (("act", {"action": {"type": "hover", "coords": [210, 140]}}), {},
                       _am_then_expired(_sf_earlier_hover), _AM_EXPIRED),
    "admitted_resize": (("act", {"action": {"type": "resize", "width": 1280, "height": 800}}), {},
                        _sf_earlier_resize, _SF_UNLISTED),
    "admitted_drag": (_SF_DRAG, {}, _am_then_expired(_sf_earlier_drag), _AM_EXPIRED),
    "drag_origin_entered_failed": (_SF_DRAG, {}, _am_then_expired(_sf_earlier_drag_origin_lost), _AM_EXPIRED),
}


@pytest.mark.parametrize("earlier", sorted(_AM_EARLIER))
def test_aumid_activation_refusal_after_earlier_activity_keeps_that_activity(aumid_route, earlier):
    """An activation refused after the operation already acted is a clean
    miss for its own slice only. What came before - a foreground activation
    under either owner, an earlier aumid activation that was entered and
    failed, an admitted hover, resize or drag, a drag whose origin warp lost
    its reply - keeps its marks, legs, rows, latch and unresolved records:
    the request stays dispatched and never becomes retry-safe."""
    w = aumid_route
    grant, bound, prepare, code = _AM_EARLIER[earlier]
    with _sf_grant(w, *grant, **bound) as context:
        with _sf_request() as scope:
            prepare(w)
            before, entered = _sf_state(0), len(w.activations)
            run = _am_activate(w)
            whole = _sf_state(0)
        published = _sf_publish(w, run, context, scope)
    # This activation: never entered, never dispatched - a clean miss of its own.
    assert run.activations == [] and len(w.activations) == entered and run.events == _AM_REFUSED
    assert run.admissions == [(authority.FOCUS_ACTIVATE, _AM_ROW, code)]
    assert (run.after.marks, run.after.legs, run.after.unresolved) == (_SF_NOTHING, [], False)
    assert (run.after.evidence.primary, run.after.evidence.auxiliary) == (NO, NO)
    assert (run.result["dispatched"], _never_dispatched(run.result)) == (False, True)
    # What came before: kept exactly, and still deciding the request.
    assert (whole.marks, whole.legs, whole.ledger, whole.latched, whole.unresolved) == (
        before.marks, before.legs, before.ledger, before.latched, before.unresolved)
    assert whole.evidence.dispatched is YES and retry_safety(whole.evidence)[0] is False
    assert published["dispatched"] is True and published["execution"]["retry_safe"] is False
    assert _never_dispatched(published) is False
    receipt = published["authorization"]
    assert receipt["retry_safe"] is False and receipt["applied_prefix"]


#: refusal -> (the host, how the world moves after admission, the code the aumid guard answers)
_AM_SESSION_REFUSALS = {
    "provider_replaced": (_AmProviderBackend, _sf_provider_host_replaced, _SF_STALE),
    "grant_expired": (_AmBackend, lambda w, _backend: _sf_deadline_passed(w), _AM_EXPIRED),
}


@pytest.mark.parametrize("refusal", sorted(_AM_SESSION_REFUSALS))
def test_aumid_activation_refused_through_a_session_publishes_a_clean_refusal(tmp_path, monkeypatch, refusal):
    """The whole shipped route: ``activate`` replays the exact target
    ``applications`` returned and is admitted by the session - its grant
    binds no attachment epoch, and a provider generation only on the
    constructed provider host - then the provider is replaced (or the
    deadline passes) while the activation reads the process inventory, and
    the aumid guard refuses. The manager answers with its failed receipt
    (the session's sink-refusal envelope is not reached); the response, its
    published facts, the receipt and the journal all read a refusal that
    activated nothing. The next activation is admitted afresh and enters
    ActivateApplication."""
    w = _am_world(tmp_path, monkeypatch)
    host, moves, code = _AM_SESSION_REFUSALS[refusal]
    backend = host(w)
    session = DesktopSession(backend, tmp_path / "session", settle=0, annotate=False)
    try:
        inventory = session.process({"command": "applications"})
        arguments = {"target": inventory["applications"][0]["target"], "wait": 0, "mode": "best_effort"}
        moves(w, backend)
        response = session.process({"command": "activate", **arguments})
        operation = session._last_operation_authority
        assert operation is not None and operation.grant is not None
        grant = operation.grant
        refused = (list(w.activations), list(w.events), [tuple(row) for row in w.admissions])
        fresh = session.process({"command": "activate", **arguments})
    finally:
        session.close()
    journal = [json.loads(line) for line in (session.output / "runjournal.jsonl").read_text(
        encoding="utf-8").splitlines()]
    certainty = [r["outcome_certainty"] for r in journal
                 if r.get("type") == "dispatch_finished" and r.get("command") == "activate"]
    activations, events, admissions = refused
    assert grant.binding_generation is None
    assert grant.provider_instance_generation == (1 if refusal == "provider_replaced" else None)
    assert activations == [] and events == _AM_REFUSED
    assert admissions == [(authority.FOCUS_ACTIVATE, _AM_ROW, code)]
    assert (response["status"], response["activated"]) == ("failed", False)
    assert response["api_result"]["error"].startswith("AuthorityRefusedError: ") and "refusal" not in response
    execution = response["execution"]
    assert response["dispatched"] is False
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (False, False)
    assert (execution["unresolved_effects"], execution["retry_safe"]) == (False, True)
    assert _never_dispatched(response) is True
    _sf_assert_clean_receipt(response)
    assert certainty[0] == "not_applied"
    assert (fresh["status"], fresh["dispatched"], len(w.activations)) == ("activated", True, 1)
    assert certainty[1] == "applied"


def test_aumid_activation_refused_on_the_mcp_surface_leaves_the_next_activation_unblocked(tmp_path, monkeypatch):
    """The full MCP surface over a WinBackend session (``activate`` is not on
    the agent surface): the deadline passes while the activation reads the
    process inventory and the aumid guard refuses. The published execution
    says nothing was dispatched and the effect is not unresolved, so the
    surface's replay guard keeps no unsafe mutation, and a different
    activation is admitted afresh and enters ActivateApplication - it is not
    replayed as ``prior_input_unknown`` without being run."""
    w = _am_world(tmp_path, monkeypatch)
    session = DesktopSession(_AmBackend(w), tmp_path / "session", settle=0, annotate=False)
    server = McpSessionServer(session, tool_surface="full")
    try:
        assert "activate" in server._tool_names
        inventory = _sf_mcp(server, 1, "applications", {})
        arguments = {"target": inventory["applications"][0]["target"], "wait": 0, "mode": "best_effort"}
        _sf_deadline_passed(w)
        refused = _sf_mcp(server, 2, "activate", dict(arguments))
        entered = len(w.activations)
        later = _sf_mcp(server, 3, "activate", {**arguments, "wait": 0.01})
    finally:
        session.close()
    assert entered == 0 and refused["status"] == "failed"
    assert refused["dispatched"] is False and _never_dispatched(refused) is True
    assert (refused["execution"]["unresolved_effects"], refused["execution"]["retry_safe"]) == (False, True)
    assert "replay" not in later
    assert [tuple(row) for row in w.admissions if row[1] == _AM_ROW] == [
        (authority.FOCUS_ACTIVATE, _AM_ROW, _AM_EXPIRED), (authority.FOCUS_ACTIVATE, _AM_ROW, _SF_ADMITTED)]
    assert (later["status"], later["dispatched"], len(w.activations)) == ("activated", True, 1)


def test_aumid_activation_admitted_and_returned_keeps_its_permit_pid_and_cleanup(aumid_route):
    """Under the activate grant the admission returns and ActivateApplication
    is entered once through the interface's own vtable slot - the AUMID, no
    arguments, AO_NONE - with the admitted YES leg and the PRIMARY mark in
    the request scope at its ingress and the dispatch-acknowledged row
    ``applied``. The interface is released, COM uninitialized, the pid binds
    the activated process and its new window, and the returned permit
    carries the focus the activation took: its restoration is admitted as
    this operation's cleanup."""
    w = aumid_route
    w.settles = 200
    with _sf_grant(w, *_AM_GRANT) as context:
        with _sf_request() as scope:
            run = _am_activate(w)
        published = _sf_publish(w, run, context, scope)
    assert len(run.activations) == 1
    entry = run.activations[0]
    assert (entry.aumid, entry.arguments, entry.options) == (APP_AUMID, None, 0)
    assert entry.ingress.legs == [(_AM_METHOD, YES, PRIMARY)]
    assert entry.ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert entry.ingress.ledger == [(_AM_ROW, authority.FOCUS_ACTIVATE, authority.PRIMARY, authority.APPLIED)]
    assert not entry.ingress.latched
    assert run.events == _AM_ENTERED + [("SetForegroundWindow", 100)]
    result = run.result
    assert (result["status"], result["pid"], result["lifecycle"]) == ("activated", _AM_PID, "brokered_new_process")
    assert result["identity_binding"]["status"] == "verified" and result["created_hwnds"] == [200]
    assert result["foreground_restored"] is True and result["foreground"]["restoration_attempts"] == 1
    assert context.execution.owned["focus:100"]["state"] == {"foreground": 200}
    assert context.execution.owned["focus:100"]["released"] is True
    assert run.after.ledger == [
        (_AM_ROW, authority.FOCUS_ACTIVATE, authority.PRIMARY, authority.APPLIED),
        ("win32.SetForegroundWindow:activation foreground restoration", authority.FOCUS_ACTIVATE,
         authority.CLEANUP, authority.APPLIED),
    ]
    assert run.after.unresolved is False
    execution = published["execution"]
    assert (published["dispatched"], execution["primary"]["dispatched"], execution["unresolved_effects"]) == (
        True, True, False)
    assert published["journal_certainty"] == "applied"
    assert published["authorization"]["applied_prefix"] == [1, 2]


@pytest.mark.parametrize("arguments", [None, "--from-activation"])
def test_aumid_helper_admitted_returns_its_pid_and_the_admitted_permit(aumid_route, arguments):
    """The shipped helper hands ActivateApplication the AUMID, its arguments
    and AO_NONE, and hands back the pid it answered with the permit its
    admitted leg returned, the activation row ``applied``."""
    w = aumid_route
    with _sf_grant(w, *_AM_GRANT) as context:
        with _sf_request():
            pid, permit = act_mod._activate_aumid(APP_AUMID, arguments)
    assert w.callback_errors == []
    assert pid == _AM_PID
    assert isinstance(permit, authority.EffectPermit)
    assert permit.record is context.execution.effects[0]
    assert (permit.record.kind, permit.record.role, permit.record.outcome) == (
        authority.FOCUS_ACTIVATE, authority.PRIMARY, authority.APPLIED)
    assert w.events == _AM_SETUP + [("ActivateApplication", _AM_INTERFACE, APP_AUMID, arguments, 0)] + _AM_CLEANUP


#: fault after entry -> (the leaf that fails, its value, the error the manager reports)
_AM_ENTERED_FAULTS = {
    "activation_failed_hresult": ("hresult", _AM_E_FILE_NOT_FOUND,
                                  "RuntimeError: IApplicationActivationManager::ActivateApplication failed: 0x80070002"),
    "activation_without_process_id": ("aumid_pid", 0, "RuntimeError: ActivateApplication returned no process ID"),
    "activation_raised_at_entry": ("fault", _AM_ACCESS_VIOLATION, f"OSError: {_AM_ACCESS_VIOLATION}"),
}


@pytest.mark.parametrize("fault", sorted(_AM_ENTERED_FAULTS))
def test_aumid_activation_entered_then_failed_keeps_its_uncertainty(aumid_route, fault):
    """Past the guard ActivateApplication is invoked, whatever it then does:
    answering a failure HRESULT, succeeding without a process id, or raising
    inside the call. The interface is still released and COM uninitialized;
    the leg, the mark and the legacy ``applied`` row stand, the manager
    records the activation as unresolved, and every consumer reads
    ``unknown`` - never a clean refusal."""
    w = aumid_route
    leaf, value, error = _AM_ENTERED_FAULTS[fault]
    setattr(w, leaf, value)
    with _sf_grant(w, *_AM_GRANT) as context:
        with _sf_request() as scope:
            run = _am_activate(w)
        published = _sf_publish(w, run, context, scope)
    assert len(run.activations) == 1 and run.events == _AM_ENTERED
    assert run.activations[0].ingress.legs == [(_AM_METHOD, YES, PRIMARY)]
    assert run.activations[0].ingress.marks == {PRIMARY: (1, 0), AUXILIARY: (0, 0)}
    assert run.admissions == [(authority.FOCUS_ACTIVATE, _AM_ROW, _SF_ADMITTED)]
    result = run.result
    assert (result["status"], result["api_result"]["error"]) == ("failed", error)
    assert run.after.ledger == [(_AM_ROW, authority.FOCUS_ACTIVATE, authority.PRIMARY, authority.APPLIED)]
    assert run.after.unresolved is True and not run.after.latched
    execution = result["execution"]
    assert (result["dispatched"], execution["primary"]["dispatched"], execution["unresolved_effects"]) == (
        True, True, True)
    assert execution["retry_blocked_by"] == ["requested_mutation_effect_unmeasured", "unresolved_effects"]
    assert _never_dispatched(result) is False and _never_dispatched(published) is False
    assert published["journal_certainty"] == "unknown"


#: setup failure -> (the leaf that fails, its value, the error the manager reports, the native calls made)
_AM_SETUP_FAILURES = {
    "clsid_unresolved": ("clsid_hr", _AM_CO_E_CLASSSTRING,
                         "RuntimeError: cannot resolve CLSID_ApplicationActivationManager", _AM_SETUP[:1]),
    "iid_unresolved": ("iid_hr", _AM_CO_E_IIDSTRING,
                       "RuntimeError: cannot resolve IID_IApplicationActivationManager", _AM_SETUP[:2]),
    "coinitialize_failed": ("coinit", _SF_E_UNEXPECTED, "RuntimeError: CoInitializeEx failed: 0x8000FFFF",
                            _AM_SETUP[:3]),
    "cocreate_failed": ("cocreate_hr", _AM_REGDB_E_CLASSNOTREG,
                        "RuntimeError: CoCreateInstance(ApplicationActivationManager) failed: 0x80040154",
                        _AM_SETUP + [("CoUninitialize",)]),
    "cocreate_without_interface": ("null_interface", True,
                                   "RuntimeError: CoCreateInstance(ApplicationActivationManager) failed: 0x00000000",
                                   _AM_SETUP + [("CoUninitialize",)]),
}


@pytest.mark.parametrize("failure", sorted(_AM_SETUP_FAILURES))
def test_aumid_activation_failing_in_its_setup_asks_nothing_and_dispatches_nothing(aumid_route, failure):
    """Setup is not dispatch: an unresolvable CLSID or IID (nothing
    initialized), a CoInitializeEx failure (nothing to uninitialize), or a
    CoCreateInstance that fails or hands back no interface (nothing to
    release, COM still uninitialized) stops before the admission is asked
    for, as shipped."""
    w = aumid_route
    leaf, value, error, events = _AM_SETUP_FAILURES[failure]
    setattr(w, leaf, value)
    with _sf_grant(w, *_AM_GRANT) as context:
        with _sf_request() as scope:
            run = _am_activate(w)
        published = _sf_publish(w, run, context, scope)
    assert (run.admissions, run.activations, run.events) == ([], [], events)
    assert run.result["api_result"]["error"] == error
    assert (run.after.marks, run.after.legs, run.after.ledger, run.after.unresolved) == (_SF_NOTHING, [], [], False)
    assert (published["dispatched"], _never_dispatched(published)) == (False, True)
    assert published["journal_certainty"] == "not_applied"
    _sf_assert_clean_receipt(published)


@pytest.mark.parametrize("path", ["admitted", "refused"])
@pytest.mark.parametrize(("coinit", "uninitialized"), [(0, True), (1, True), (_SF_RPC_E_CHANGED_MODE, False)],
                         ids=["s_ok", "s_false", "rpc_e_changed_mode"])
def test_aumid_activation_uninitializes_only_the_com_it_initialized(aumid_route, coinit, uninitialized, path):
    """S_OK and S_FALSE initialized COM on this thread and are balanced by
    CoUninitialize whether the activation was admitted or refused;
    RPC_E_CHANGED_MODE initialized nothing and is not. The interface is
    released either way."""
    w = aumid_route
    w.coinit = coinit
    grant = _AM_GRANT if path == "admitted" else ("close_activation", {"activation_id": "win-act:other"})
    with _sf_grant(w, *grant):
        with _sf_request():
            run = _am_activate(w)
    expected = _AM_ENTERED if path == "admitted" else _AM_REFUSED
    assert run.result["status"] == ("activated" if path == "admitted" else "failed")
    assert run.events == (expected if uninitialized else expected[:-1])


#: grant -> (grant, the role it lists focus.activate in)
_AM_GRANTS = {
    "activate": (_AM_GRANT, authority.PRIMARY),
    "launch": (("launch", {"exe": "notepad.exe"}), authority.PRIMARY),
    "attach": (("attach", {"window_id": "1"}), authority.PRIMARY),
    "act_launch": (("act", {"action": {"type": "launch", "exe": "notepad.exe"}}), authority.PRIMARY),
    "act_press_key": (("act", {"action": {"type": "press_key", "key": "ctrl+s"}}), authority.PREPARATION),
    "act_hover": (("act", {"action": {"type": "hover", "coords": [210, 140]}}), authority.PREPARATION),
}


@pytest.mark.parametrize("grant", sorted(_AM_GRANTS))
@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_aumid_activation_admitted_keeps_ambient_ownership_and_the_grants_effect_role(aumid_route, owner, grant):
    """Ownership is the caller's: inside an auxiliary scope the activation
    leg and its mark are AUXILIARY, otherwise PRIMARY - never hardcoded. The
    grant, not the scope, selects the effect's role: the lifecycle and
    launch grants list ``focus.activate`` as their primary effect, the
    press_key and hover grants as preparation for their own primary input,
    and the admitted row carries that role under either owner."""
    w = aumid_route
    request, role = _AM_GRANTS[grant]
    with _sf_grant(w, *request) as context:
        with _sf_request() as scope:
            run = _am_activate(w, owner=owner)
        published = _sf_publish(w, run, context, scope)
    other = AUXILIARY if owner == PRIMARY else PRIMARY
    entry = run.activations[0]
    assert entry.ingress.legs == [(_AM_METHOD, YES, owner)]
    assert entry.ingress.marks == {owner: (1, 0), other: (0, 0)}
    assert entry.ingress.ledger == [(_AM_ROW, authority.FOCUS_ACTIVATE, role, authority.APPLIED)]
    assert run.result["status"] == "activated"
    execution = published["execution"]
    assert (execution["primary"]["dispatched"], execution["auxiliary"]["dispatched"]) == (
        owner == PRIMARY, owner == AUXILIARY)
    assert [effect["role"] for effect in published["authorization"]["effects"]] == [role]


@pytest.mark.parametrize("owner", [PRIMARY, AUXILIARY])
def test_aumid_activation_admitted_records_its_mark_after_its_admitted_leg(aumid_route, owner):
    """Representation only - the authorized source shape, not a
    consumer-visible fact: at ActivateApplication's ingress the scope holds
    the admitted YES leg first and the ambient mark after it
    (``_dispatch_leg`` -> mark -> primitive). No consumer reads the order."""
    w = aumid_route
    with _sf_grant(w, *_AM_GRANT):
        with _sf_request():
            run = _am_activate(w, owner=owner)
    assert run.activations[0].ingress.order == ["leg", "mark"]


# -- R1: cleanup of an activation a governed session inherited ------


def _inherited_activation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, governed: bool,
                          reused: bool = False) -> SimpleNamespace:
    """A shell activation an ungoverned legacy session made through the
    shipped ``applications`` and ``activate`` - the shell world's native
    leaves under the shipped primitive: brokered (notepad's pid 3000 and its
    window 300 are new) or, ``reused``, of a notepad instance already
    running. ``w.session`` cleans it up: a governed session a trusted
    initializer constructs over that same backend - which ``DesktopSession``
    accepts with whatever activation it already holds - or, with
    ``governed=False``, the legacy session itself. ``w.closes`` records each
    WM_CLOSE posted, after which that window leaves the desktop inventory;
    ``w.handover`` keeps the request scope's slice as the backend's
    ``close_activation`` returns or raises, ``w.raised`` what it raised."""
    w = _sf_world(tmp_path, monkeypatch)
    w.backend = _SfBackend(w)
    if reused:
        running = {1000: _process(1000, 10, image=r"C:\existing.exe"),
                   _SF_PID: _process(_SF_PID, 30, image=_NOTEPAD_IMAGE)}
        monkeypatch.setattr(act_mod, "_list_process_identities", lambda: copy.deepcopy(running))
    w.closes, w.handover, w.raised = [], None, None

    def post(hwnd: Any, message: int, _wparam: Any, _lparam: Any) -> int:
        w.closes.append((int(hwnd.value or 0), message))
        w.shell.clear()
        return 1

    monkeypatch.setattr(act_mod._user32, "PostMessageW", staticmethod(post), raising=False)
    w.legacy = DesktopSession(w.backend, tmp_path / "legacy", settle=0, annotate=False)
    document = w.legacy.output / "report.txt"
    document.write_text("token", encoding="utf-8")
    w.legacy.process({"command": "applications"})
    activated = w.legacy.process({"command": "activate", "mode": "best_effort", "wait": 0,
                                  "target": _shell_target(document)})
    assert activated["lifecycle"] == ("reused_existing_instance" if reused else "brokered_new_process"), activated
    w.activation_id = activated["activation_id"]
    w.session = w.legacy
    if governed:
        w.session = DesktopSession(w.backend, tmp_path / "governed", settle=0, annotate=False,
                                   protected_selection=authority.PROTECTED_SELECTION_CANDIDATE)
    close = w.backend.close_activation

    def observed(*args: Any, **kwargs: Any) -> Any:
        inside = w.handover is None and current_scope() is not None
        try:
            return close(*args, **kwargs)
        except BaseException as exc:
            if inside:
                w.raised = exc
            raise
        finally:
            if inside:
                w.handover = _sf_state(0)

    monkeypatch.setattr(w.backend, "close_activation", observed)
    return w


def _close_activation(w: SimpleNamespace, timeout: float = 0.0) -> dict[str, Any]:
    """The caller's ``close_activation``; ``w.after`` is the activation
    manager's active record and last cleanup as the request left them, read
    before both sessions close."""
    try:
        reply = w.session.process({"command": "close_activation", "mode": "best_effort",
                                   "activation_id": w.activation_id, "timeout": timeout})
        manager = w.backend._get_activation_manager()
        w.after = (manager.active_activation(), manager.last_cleanup())
        return reply
    finally:
        for session in (w.session, w.legacy):
            if not session.closed:
                session.close()


def _close_activation_journal(w: SimpleNamespace) -> list[str]:
    lines = (w.session.output / "runjournal.jsonl").read_text(encoding="utf-8").splitlines()
    return [row["outcome_certainty"] for row in map(json.loads, lines)
            if row.get("type") == "dispatch_finished" and row.get("command") == "close_activation"]


def test_a_governed_close_of_an_inherited_activation_refuses_before_entry(tmp_path, monkeypatch):
    """The sibling of C1. A trusted
    initializer governs a session over a backend whose activation manager
    already holds a brokered activation, and the governed caller closes it.
    WM_CLOSE runs the activation-created window's own handlers and nothing
    can present an effect boundary for it, so the cleanup refuses - once
    after its premature mark, published ``dispatched`` and ``unknown`` with
    nothing posted. Now nothing is posted, marked, recorded or changed: the
    refusal is published and journalled not_applied, a new operation needs
    fresh admission, and the activation stays active for a cleanup that can
    be admitted."""
    w = _inherited_activation(tmp_path, monkeypatch, governed=True)
    reply = _close_activation(w)
    assert w.closes == []
    assert (w.handover.marks, w.handover.legs, w.handover.ledger, w.handover.unresolved) == (_SF_NOTHING, [], [],
                                                                                             False)
    assert isinstance(w.raised, AuthorityRefusedError) and w.raised.code == authority.PROTECTED_SELECTION_REFUSED
    assert w.raised.receipt["protected_scope"]["reason"] == "effect_disjointness_unestablished"
    assert (reply["status"], reply["outcome"], reply["refusal"]["retryable"]) == ("refused", "not_applied", False)
    assert "dispatched" not in reply and "after_dispatch" not in reply["refusal"], reply
    assert reply["authorization"]["effects"] == [] and _close_activation_journal(w) == ["not_applied"]
    active, last_cleanup = w.after
    assert (active["activation_id"], active["lifecycle"], last_cleanup) == (w.activation_id, "brokered_new_process",
                                                                           None)


def test_a_governed_cleanup_of_a_reused_activation_still_completes_without_entry(tmp_path, monkeypatch):
    """What the protection leaves alone: an activation that reused an
    already-running instance owns no window, so its cleanup closes nothing
    and only retires the record. The governed cleanup completes as before:
    not_owned, nothing posted, marked or recorded."""
    w = _inherited_activation(tmp_path, monkeypatch, governed=True, reused=True)
    reply = _close_activation(w)
    assert w.closes == []
    assert (w.handover.marks, w.handover.legs, w.handover.ledger) == (_SF_NOTHING, [], [])
    assert (reply["status"], reply["dispatched"]) == ("not_owned", False), reply
    assert w.after[0] is None


def test_an_ungoverned_close_of_the_activation_enters_as_it_always_did(tmp_path, monkeypatch):
    """Outside a governed session the activation's cleanup is unchanged:
    WM_CLOSE to the activation-created window 300, admitted and then marked
    once; the window leaves, the cleanup is closed and the activation
    retired."""
    w = _inherited_activation(tmp_path, monkeypatch, governed=False)
    reply = _close_activation(w, timeout=1.0)
    assert w.closes == [(300, act_mod.WM_CLOSE)]
    assert (w.handover.legs, w.handover.marks) == ([("win32.PostMessageW", YES, PRIMARY)],
                                                   {PRIMARY: (1, 0), AUXILIARY: (0, 0)})
    assert (reply["status"], reply["dispatched"], reply["closed_hwnds"], reply["remaining_hwnds"]) == (
        "closed", True, [300], []), reply
    assert w.after[0] is None and w.after[1]["status"] == "closed"
