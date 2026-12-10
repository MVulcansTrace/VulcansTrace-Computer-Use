"""Focused contracts for the typed session command registry.

These tests pin observable command identity, semantic mutation classes,
normalization, routing, availability, and the exact window-inventory guard
while exercising the production ``CommandSpec`` adapters.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import pytest

from src.script.schema import ScriptError
from src.sdk.client import InProcessClient
from src.sdk.federated_client import FederatedDesktopClient
from src.session import DesktopSession
from src.session_dispatch import (
    CORE_COMMAND_SPECS,
    NONPUBLIC_SESSION_COMMAND_SPECS,
    MutationClass,
    _dispatch_act,
    _dispatch_attach,
)


EXPECTED_CORE_COMMANDS = (
    "observe",
    "act",
    "type",
    "fill_form",
    "perform",
    "find",
    "navigation_route",
    "launch",
    "close_launch",
    "applications",
    "activate",
    "close_activation",
    "attach",
    "windows",
    "status",
    "recall",
    "recover",
    "scroll_into_view",
    "wait_for",
    "wait_delta",
    "events",
    "watch_status",
    "brief",
    "goal",
    "close",
    "latest_state",
    "get_node",
    "by_role",
    "by_label",
    "children_of",
    "ancestor_path",
    "changed_since",
    "history",
)

EXPECTED_FEDERATED_ROUTER_COMMANDS = (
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
    "mission_validate",
    "mission_run",
    "mission_status",
    "mission_resume",
)


EXPECTED_STATIC_MUTATION_CLASSES: dict[MutationClass, tuple[str, ...]] = {
    "read": (
        "observe",
        "find",
        "navigation_route",
        "applications",
        "windows",
        "status",
        "recall",
        "wait_for",
        "wait_delta",
        "events",
        "watch_status",
        "brief",
        "goal",
        "latest_state",
        "get_node",
        "by_role",
        "by_label",
        "children_of",
        "ancestor_path",
        "changed_since",
        "history",
        "hello",
        "_qualification_read_text",
    ),
    "mutate": (
        "act",
        "type",
        "fill_form",
        "perform",
        "attach",
        "scroll_into_view",
        "_qualification_stop_watcher",
    ),
    "launch": ("launch",),
    "activate": ("activate",),
    "close": (
        "close_launch",
        "close_activation",
        "close",
    ),
    "recover": ("recover",),
}
EXPECTED_DYNAMIC_MUTATION_CLASS_CASES: tuple[tuple[str, dict[str, Any], MutationClass], ...] = (
    ("find", {}, "read"),
    ("find", {"realization": {"enabled": False}}, "read"),
    ("find", {"realization": {"enabled": True}}, "mutate"),
    ("attach", {}, "mutate"),
    ("attach", {"exe": "probe.exe"}, "launch"),
)

_VALID_ROUTE_BUDGET = {
    "max_bytes": 32_768,
    "max_steps": 4,
    "max_mutations": 1,
    "deadline_seconds": 30,
}


class _ProbeBackend:
    def list_desktop_windows(self) -> list[dict[str, Any]]:
        return [{"window_id": "42", "title": "Probe"}]

    def list_windows(self) -> list[dict[str, Any]]:
        return [{"window_id": "42", "title": "Probe"}]

    def owned_launch_status(self) -> None:
        return None

    def qualification_read_text(self) -> dict[str, Any]:
        return {"status": "ok", "text_sha256": "0" * 64}


class _DispatchProbe:
    COMMAND_SPECS = DesktopSession.COMMAND_SPECS
    COMMAND_SPEC_BY_NAME = DesktopSession.COMMAND_SPEC_BY_NAME
    COMMANDS = DesktopSession.COMMANDS

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
        self.backend = _ProbeBackend()
        # Session state attach keeps, read with a default the catch-all
        # handler below would otherwise answer with a function.
        self._attach_history: list[dict[str, Any]] = []

    def _record(
        self,
        name: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> dict[str, Any]:
        self.calls.append((name, args, kwargs))
        if name == "attach":
            return {"status": "ok", "attached": True}
        if name == "status":
            return {"status": "ok", "probe": True}
        return {"status": "ok", "handler": name}

    def __getattr__(self, name: str) -> Any:
        def handler(*args: Any, **kwargs: Any) -> dict[str, Any]:
            return self._record(name, args, kwargs)

        return handler

    def _current_window(self) -> dict[str, Any]:
        self.calls.append(("_current_window", (), {}))
        return {}

    def _dialog_index(self) -> dict[str, Any]:
        self.calls.append(("_dialog_index", (), {}))
        return {}

    def _reconcile_windows(self, windows: list[dict[str, Any]]) -> None:
        self.calls.append(("_reconcile_windows", (windows,), {}))

    def modal_stack(self) -> list[dict[str, Any]]:
        self.calls.append(("modal_stack", (), {}))
        return []

    def attach_target_route_notice(self, *, mode: Any = None) -> None:
        """No target-route gap on the probe; the notice has its own tests."""
        return None

    def attach_pointer_notice(self) -> None:
        """No pointer limitation on the probe; the notice has its own tests."""
        return None

    def note_bound_window_closed(self, result: dict[str, Any]) -> None:
        """A post-act hook with its own tests; it selects no handler."""

    def note_active_external_modal(self, result: dict[str, Any]) -> None:
        """A post-act hook with its own tests; it selects no handler."""

    def note_followed_dialog_window(self, result: dict[str, Any], window_before: Any,
                                    mode: Any = None) -> None:
        """A post-act hook with its own tests; it selects no handler."""

    def attach_save_route(self) -> None:
        """No save chooser on the probe; the route has its own tests."""
        return None


class _GuardProbe:
    """Stand-in session that runs the production guard around a stub body.

    ``DesktopSession.process`` refuses a closed session (``self.closed``),
    claims the focus-journal owner from
    ``self.output`` and delegates to ``_process_owned``, which holds the
    window-inventory guard. The probe supplies that path and forwards to the
    real ``_process_owned`` at call time, so only ``_process_inner`` (the
    command body) is stubbed and the guard under test is production code.
    """

    COMMAND_SPEC_BY_NAME = DesktopSession.COMMAND_SPEC_BY_NAME

    def __init__(self) -> None:
        # Claimed as a context value only; nothing is written under it.
        self.output = Path("/nonexistent/vtcu-guard-probe")
        # An open session: ``process`` asks before anything else.
        self.closed = False
        self.begin_count = 0
        self.end_count = 0
        self.inner: list[tuple[dict[str, Any], Any]] = []

    def _process_owned(self, request: dict[str, Any]) -> dict[str, Any]:
        return DesktopSession._process_owned(_as_desktop_session(self), request)

    def _begin_window_inventory_mutation(self) -> None:
        self.begin_count += 1

    def _end_window_inventory_mutation(self) -> None:
        self.end_count += 1

    def _process_inner(self, request: dict[str, Any], command: Any) -> dict[str, Any]:
        self.inner.append((request, command))
        return {"status": "ok"}


def _as_desktop_session(probe: object) -> DesktopSession:
    return cast(DesktopSession, probe)


def _frozen_mutation_class(
    command: str,
    request: dict[str, Any],
) -> MutationClass:
    if command == "find":
        realization = request.get("realization")
        if isinstance(realization, dict) and realization.get("enabled") is True:
            return "mutate"
    elif command == "attach" and request.get("exe"):
        return "launch"
    for mutation_class, commands in EXPECTED_STATIC_MUTATION_CLASSES.items():
        if command in commands:
            return mutation_class
    raise AssertionError(f"unclassified command: {command}")


_SIMPLE_HANDLER_CASES = (
    ("observe", {}, "observe"),
    ("act", {}, "act"),
    ("type", {}, "type"),
    ("fill_form", {}, "fill_form"),
    ("perform", {}, "perform"),
    ("find", {"query": {"name": "Save"}}, "find"),
    (
        "navigation_route",
        {
            "goal": {"name": "Save", "role": "button"},
            "scope": "current_window",
            "source_brief_revision": None,
            "budget": _VALID_ROUTE_BUDGET,
        },
        "navigation_route",
    ),
    ("launch", {}, "launch"),
    ("close_launch", {}, "close_launch"),
    ("applications", {}, "applications"),
    ("activate", {}, "activate"),
    ("close_activation", {}, "close_activation"),
    ("attach", {"observe": False}, "attach"),
    ("status", {}, "status"),
    ("recall", {}, "recall"),
    ("recover", {}, "recover"),
    ("scroll_into_view", {}, "scroll_into_view"),
    ("wait_for", {}, "wait_for"),
    ("wait_delta", {}, "wait_delta"),
    ("events", {}, "events"),
    ("watch_status", {}, "watch_status"),
    ("brief", {}, "brief"),
    ("latest_state", {}, "latest_state"),
    ("get_node", {}, "get_node"),
    ("by_role", {}, "by_role"),
    ("by_label", {}, "by_label"),
    ("children_of", {}, "children_of"),
    ("ancestor_path", {}, "ancestor_path"),
    ("changed_since", {}, "changed_since"),
    ("history", {}, "_handle_history"),
)


def _dispatch(
    probe: _DispatchProbe,
    command: str,
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any]:
    request = {"command": command, **(arguments or {})}
    return DesktopSession._dispatch_command(
        _as_desktop_session(probe),
        command,
        request,
    )


def test_command_identity_order_and_extension_composition() -> None:
    assert DesktopSession.CORE_COMMANDS == EXPECTED_CORE_COMMANDS
    assert DesktopSession.COMMANDS == EXPECTED_CORE_COMMANDS
    assert len(set(DesktopSession.COMMANDS)) == 33
    assert "hello" not in DesktopSession.COMMANDS
    assert DesktopSession.CORE_COMMAND_SPECS is CORE_COMMAND_SPECS
    assert DesktopSession.PUBLIC_COMMAND_SPECS == CORE_COMMAND_SPECS
    assert DesktopSession.NONPUBLIC_COMMAND_SPECS is NONPUBLIC_SESSION_COMMAND_SPECS


def test_registry_identity_version_acl_and_classification_contract() -> None:
    specs = DesktopSession.COMMAND_SPECS
    candidate_commands = (
        EXPECTED_CORE_COMMANDS
        + ("hello", "_qualification_stop_watcher", "_qualification_read_text")
    )
    classified_commands = tuple(
        command for commands in EXPECTED_STATIC_MUTATION_CLASSES.values() for command in commands
    )

    assert tuple(spec.name for spec in specs) == candidate_commands
    assert len(specs) == 36
    assert len({spec.name for spec in specs}) == 36
    assert {spec.version for spec in specs} == {1}
    assert [spec.acl for spec in specs[:33]] == ["public"] * 33
    assert [(spec.name, spec.acl) for spec in specs[33:]] == [
        ("hello", "transport"),
        ("_qualification_stop_watcher", "qualification"),
        ("_qualification_read_text", "qualification"),
    ]
    assert len(classified_commands) == len(set(classified_commands))
    assert set(classified_commands) == set(candidate_commands)
    for mutation_class, commands in EXPECTED_STATIC_MUTATION_CLASSES.items():
        for command in commands:
            assert DesktopSession.COMMAND_SPEC_BY_NAME[command].classify({}) == mutation_class
    assert {command for command, _request, _expected in EXPECTED_DYNAMIC_MUTATION_CLASS_CASES} == {
        "find",
        "attach",
    }


@pytest.mark.parametrize(
    ("command", "command_request", "expected"),
    EXPECTED_DYNAMIC_MUTATION_CLASS_CASES,
)
def test_dynamic_semantic_mutation_class_contract(
    command: str,
    command_request: dict[str, Any],
    expected: MutationClass,
) -> None:
    spec = DesktopSession.COMMAND_SPEC_BY_NAME[command]
    assert _frozen_mutation_class(command, command_request) == expected
    assert spec.classify(command_request) == expected


def test_nonpublic_dispatch_records_keep_handlers_and_native_readback_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = _DispatchProbe()
    hello_request = {"command": "hello", "protocol": 11}

    assert DesktopSession._dispatch_command(
        _as_desktop_session(probe),
        "hello",
        hello_request,
    ) == {"status": "ok", "handler": "_hello"}
    assert _dispatch(probe, "_qualification_stop_watcher") == {
        "status": "ok",
        "handler": "_inject_qualification_watcher_fault",
    }
    monkeypatch.delenv("VTCU_QUALIFICATION_NATIVE_READBACK", raising=False)
    with pytest.raises(ScriptError, match="native qualification readback is disabled"):
        _dispatch(probe, "_qualification_read_text")
    monkeypatch.setenv("VTCU_QUALIFICATION_NATIVE_READBACK", "1")
    assert _dispatch(probe, "_qualification_read_text") == {
        "status": "ok",
        "text_sha256": "0" * 64,
    }

    assert probe.calls == [
        ("_hello", (hello_request,), {}),
        ("_inject_qualification_watcher_fault", (), {}),
    ]


@pytest.mark.parametrize(
    ("command", "arguments", "expected_handler"),
    _SIMPLE_HANDLER_CASES,
)
def test_each_public_desktop_command_selects_its_current_handler(
    command: str,
    arguments: dict[str, Any],
    expected_handler: str,
) -> None:
    probe = _DispatchProbe()

    _dispatch(probe, command, arguments)

    assert probe.calls[0][0] == expected_handler


def test_windows_and_close_keep_special_dispatch_adapters() -> None:
    probe = _DispatchProbe()

    windows = _dispatch(probe, "windows")
    closing = _dispatch(probe, "close")

    # The guidance prose is checked against the attach contract by
    # tests/test_execution_contract_closure.py, not pinned here.
    assert isinstance(windows.pop("next"), str)
    assert windows == {
        "windows": [
            {
                "window_id": "42",
                "title": "Probe",
                "attach": {"window_id": "42"},
            }
        ],
        "count": 1,
        "scope": "desktop",
        "attached": False,
        "launch": None,
        "modal_stack": [],
    }
    assert closing == {"closing": True, "status": {"status": "ok", "probe": True}}
    assert not any(name == "close" for name, _args, _kwargs in probe.calls)


def test_windows_widens_to_desktop_when_attachment_has_no_window_id() -> None:
    """A native-only attachment must not hide every switchable window.

    Attached to a portal dialog (AT-SPI only, no X11 window), the
    application-scoped inventory answers with that dialog alone while `next`
    tells the agent to attach to a listed window_id the list does not
    contain. The agent surface has no desktop flag to reach past it, so the
    documented cold-start escape hatch becomes a dead end.
    """

    class _NativeOnlyProbe(_DispatchProbe):
        def _current_window(self) -> dict[str, Any]:
            return {"title": "Save a File"}

    probe = _NativeOnlyProbe()
    probe.backend.list_windows = lambda: [  # type: ignore[method-assign]
        {"title": "Save a File"}
    ]

    windows = _dispatch(probe, "windows")

    assert windows["attached"] is True
    assert windows["scope"] == "desktop"
    assert windows["count"] == 1
    assert windows["windows"][0]["window_id"] == "42"
    assert "no native window id" in windows["scope_widened"]


def test_windows_guidance_never_names_a_selector_the_rows_lack() -> None:
    """`windows` advised "call
    attach with its native window_id" while, on native Wayland, every row's
    `window_id` is None and the authority is the row's `attach` object. A
    lane was handed that advice, improvised `exe` alongside the attach fields,
    was refused `invalid_request`, and spent 6 of its 22 calls on attach
    before the clock ended it. Advice must name the selector the rows carry.
    """

    class _WaylandProbe(_DispatchProbe):
        def _current_window(self) -> dict[str, Any]:
            return {"title": "runbook.txt"}

    probe = _WaylandProbe()
    wayland_row = lambda: [  # noqa: E731 - test fixture
        {
            "title": "runbook.txt",
            "window_id": None,
            "pid": 696815,
            "attach": {"title": "runbook.txt", "pid": 696815,
                       "atspi_root": 1, "atspi_path": [0]},
        }
    ]
    # Both listers: the attached inventory has no native id, so dispatch
    # widens to the desktop one, which on this lane is equally id-less.
    probe.backend.list_windows = wayland_row  # type: ignore[method-assign]
    probe.backend.list_desktop_windows = wayland_row  # type: ignore[method-assign]

    windows = _dispatch(probe, "windows")
    row = windows["windows"][0]
    guidance = windows["next"]

    # The premise: this row genuinely has no native window_id.
    assert row["window_id"] is None
    assert row["attach"]["atspi_root"] == 1
    # The contract: the advice names the field that is there, not the one
    # that is not.
    assert "window_id" not in guidance
    assert "attach" in guidance


def test_windows_keeps_application_scope_when_a_window_id_is_switchable() -> None:
    """The widening is only for the dead end: an attached inventory that can
    name a window to switch to stays application-scoped and reconciled."""

    class _AttachedProbe(_DispatchProbe):
        def _current_window(self) -> dict[str, Any]:
            return {"window_id": "42"}

    probe = _AttachedProbe()

    windows = _dispatch(probe, "windows")

    assert windows["scope"] == "application"
    assert "scope_widened" not in windows
    assert any(name == "_reconcile_windows" for name, _args, _kwargs in probe.calls)


def test_core_coercion_and_payload_defaults_are_preserved() -> None:
    probe = _DispatchProbe()

    _dispatch(
        probe,
        "observe",
        {"label": 0, "resync": 0, "skip_ocr": 1},
    )
    _dispatch(
        probe,
        "act",
        {"action": ["not", "a", "mapping"], "observe": 0},
    )
    _dispatch(
        probe,
        "type",
        {
            "text": 7,
            "real_focus": 0,
            "replace": 0,
            "observe": 0,
            "timeout": "2.5",
        },
    )
    _dispatch(
        probe,
        "wait_for",
        {"expect": ["not", "a", "mapping"], "timeout": "3", "poll": "0.25"},
    )

    observe = probe.calls[0]
    assert observe == (
        "observe",
        (),
        {
            "label": "observe",
            "verbosity": None,
            "since_revision": None,
            "resync": False,
            "visuals": None,
            "skip_ocr": True,
        },
    )
    assert probe.calls[1] == (
        "act",
        ({},),
        {
            "settle": None,
            "observe": False,
            "verbosity": None,
            "expect": None,
            "retry": None,
        },
    )
    assert probe.calls[2] == (
        "type",
        (),
        {
            "query": None,
            "target": None,
            "handle": None,
            "text": "7",
            "submit": None,
            "real_focus": False,
            "replace": False,
            "verify": "auto",
            "expect": None,
            "settle": None,
            "observe": False,
            "verbosity": None,
            "timeout": 2.5,
            "approval_token": None,
        },
    )
    assert probe.calls[3] == (
        "wait_for",
        ({},),
        {"timeout": 3.0, "poll": 0.25, "verbosity": None},
    )


def test_navigation_validation_refuses_before_handler_selection() -> None:
    probe = _DispatchProbe()

    find = _dispatch(probe, "find")
    route = _dispatch(
        probe,
        "navigation_route",
        {
            "goal": {"name": "Save"},
            "scope": "current_window",
            "source_brief_revision": None,
            "budget": _VALID_ROUTE_BUDGET,
            "execute": True,
        },
    )

    assert find["status"] == "refused"
    assert find["outcome"] == "not_applied"
    assert route["status"] == "refused"
    assert route["refusal"]["path"] == "request"
    assert probe.calls == []


def test_find_workspace_scope_reaches_handler_for_local_scope_refusal() -> None:
    probe = _DispatchProbe()

    result = _dispatch(
        probe,
        "find",
        {"query": {"name": "Save"}, "scope": "workspace"},
    )

    assert result["status"] == "ok"
    assert probe.calls == [
        (
            "find",
            ({"name": "Save"},),
            {
                "handle": None,
                "scope": "workspace",
                "fresh": False,
                "return_handle": True,
                "read_text": False,
                "realization": None,
                "budget": None,
            },
        )
    ]




@pytest.mark.parametrize(
    "arguments",
    (
        {"query": {"name": "Save"}, "fresh": 1},
        {"query": {"name": "Save"}, "return_handle": 0},
    ),
)
def test_find_rejects_non_boolean_flags(arguments: dict[str, Any]) -> None:
    probe = _DispatchProbe()

    result = _dispatch(probe, "find", arguments)

    assert result["status"] == "refused"
    assert result["outcome"] == "not_applied"
    assert probe.calls == []


def test_find_route_attach_and_brief_preserve_adapter_specific_projection() -> None:
    probe = _DispatchProbe()

    _dispatch(
        probe,
        "find",
        {
            "query": {"name": "Save"},
            "scope": "current_window",
            "fresh": True,
            "return_handle": False,
        },
    )
    _dispatch(
        probe,
        "navigation_route",
        {
            "goal": {"name": "Save", "role": "button"},
            "scope": "active_platform",
            "source_brief_revision": 8,
            "budget": _VALID_ROUTE_BUDGET,
        },
    )
    _dispatch(
        probe,
        "attach",
        {"exe": "probe.exe", "active": 1, "observe": 1, "verbosity": "compact"},
    )
    _dispatch(probe, "brief", {"acts": "7"})
    navigation_request = {"command": "brief", "navigation": {"fresh": True}}
    DesktopSession._dispatch_command(
        _as_desktop_session(probe),
        "brief",
        navigation_request,
    )

    assert probe.calls[0] == (
        "find",
        ({"name": "Save"},),
        {
            "handle": None,
            "scope": "current_window",
            "fresh": True,
            "return_handle": False,
            "read_text": False,
            "realization": None,
            "budget": None,
        },
    )
    assert probe.calls[1] == (
        "navigation_route",
        (),
        {
            "goal": {"name": "Save", "role": "button"},
            "scope": "active_platform",
            "source_brief_revision": 8,
            "budget": _VALID_ROUTE_BUDGET,
        },
    )
    assert probe.calls[2][0] == "attach"
    assert probe.calls[2][2]["exe"] == "probe.exe"
    assert probe.calls[2][2]["active"] is True
    assert probe.calls[3] == (
        "observe",
        (),
        {"label": "attach", "verbosity": "compact"},
    )
    assert probe.calls[4] == ("brief", (), {"acts": 7})
    assert probe.calls[5] == ("navigation_brief", (navigation_request,), {})


@pytest.mark.parametrize(
    "command",
    (
        "act",
        "type",
        "fill_form",
        "perform",
        "recover",
        "attach",
        "scroll_into_view",
        "close",
    ),
)
def test_current_static_window_inventory_guard_is_preserved(command: str) -> None:
    probe = _GuardProbe()
    spec = DesktopSession.COMMAND_SPEC_BY_NAME[command]
    assert spec.guards_window_inventory({"command": command}) is True

    DesktopSession.process(_as_desktop_session(probe), {"command": command})

    assert probe.begin_count == 1
    assert probe.end_count == 1
    assert probe.inner == [({"command": command}, command)]


@pytest.mark.parametrize(
    "command_request",
    (
        {"command": "observe"},
        {"command": "launch"},
        {"command": "activate"},
        {"command": "find", "realization": {"enabled": False}},
        {"command": "find"},
    ),
)
def test_current_read_or_unguarded_command_does_not_expand_inventory_guard(
    command_request: dict[str, Any],
) -> None:
    probe = _GuardProbe()
    command = str(command_request["command"])
    spec = DesktopSession.COMMAND_SPEC_BY_NAME[command]
    assert spec.guards_window_inventory(command_request) is False

    DesktopSession.process(_as_desktop_session(probe), command_request)

    assert probe.begin_count == 0
    assert probe.end_count == 0
    assert probe.inner == [(command_request, command_request["command"])]


def test_find_realization_is_the_only_dynamic_inventory_guard() -> None:
    probe = _GuardProbe()
    request = {"command": "find", "realization": {"enabled": True}}
    spec = DesktopSession.COMMAND_SPEC_BY_NAME["find"]
    assert spec.guards_window_inventory(request) is True

    DesktopSession.process(_as_desktop_session(probe), request)

    assert probe.begin_count == 1
    assert probe.end_count == 1
    assert probe.inner == [(request, "find")]


def test_public_and_qualification_availability_are_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = _DispatchProbe()
    client = InProcessClient(_as_desktop_session(probe))
    advertised = DesktopSession.advertised_commands.fget
    assert advertised is not None

    monkeypatch.delenv("VTCU_QUALIFICATION_WATCHER_FAULT", raising=False)
    base = advertised(_as_desktop_session(probe))
    monkeypatch.setenv("VTCU_QUALIFICATION_WATCHER_FAULT", "1")
    armed = advertised(_as_desktop_session(probe))

    assert base == DesktopSession.COMMANDS
    assert client.commands == DesktopSession.COMMANDS
    assert armed == DesktopSession.COMMANDS + ("_qualification_stop_watcher",)
    assert "hello" not in armed
    assert "_qualification_read_text" not in armed


def test_federated_commands_remain_client_owned_and_ordered() -> None:
    child_commands = ("status", "act", "close")

    commands = FederatedDesktopClient._public_commands(child_commands, child_commands)

    assert commands == child_commands + EXPECTED_FEDERATED_ROUTER_COMMANDS


def test_unknown_command_error_preserves_declared_command_order() -> None:
    probe = _DispatchProbe()

    with pytest.raises(ScriptError) as exc_info:
        _dispatch(probe, "not-a-command")

    assert str(exc_info.value) == (
        "unknown command 'not-a-command'; expected one of "
        + ", ".join(EXPECTED_CORE_COMMANDS)
    )


class _ActSpy:
    """Records whether dispatch reached the session at all."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        # Dispatch reads the bound window before acting; the spy has none.
        self.backend = None

    def act(self, action: dict[str, Any], **_: Any) -> dict[str, Any]:
        self.calls.append(action)
        return {"status": "ok"}

    def note_bound_window_closed(self, result: dict[str, Any]) -> None:
        """The post-act hook; nothing for this spy to record."""

    def note_active_external_modal(self, result: dict[str, Any]) -> None:
        """The post-act hook; nothing for this spy to record."""

    def note_followed_dialog_window(self, result: dict[str, Any], window_before: Any,
                                    mode: Any = None) -> None:
        """The post-act hook; nothing for this spy to record."""


def test_a_flattened_act_envelope_names_the_envelope_not_a_missing_type():
    """The refusal must not deny a field the request plainly contains.

    `act` takes `{"action": {...}}`. A caller that flattens it reached
    `_validate_action` with an empty dict and was told "Action is missing a
    string 'type'" - of a request whose top level *is* `"type":
    "press_key"`. A live agent believed it, kept its `type`, and burned
    calls 12 and 14 on the same wrong shape. This is the envelope mirror of
    `test_misplaced_action_type_names_the_key_holding_it`.
    """
    spy = _ActSpy()
    with pytest.raises(ScriptError) as error:
        _dispatch_act(spy, {"type": "press_key", "key": "ctrl+h"})

    message = str(error.value)
    assert "beside 'action', not inside it" in message
    assert '{"action": {"type": "press_key"' in message
    assert "missing a string 'type'" not in message
    assert spy.calls == [], "a refused request must not dispatch"


def test_a_flattened_alias_is_corrected_in_the_same_refusal():
    """Both of the agent's mistakes in one answer, not one per round trip.

    Call 12 flattened *and* misnamed the type (`key`). Resolving the alias
    here collapses what cost four calls (12-15) into one refusal.
    """
    with pytest.raises(ScriptError) as error:
        _dispatch_act(_ActSpy(), {"type": "key", "key": "ctrl+h"})

    message = str(error.value)
    assert "'key' (use 'press_key')" in message
    assert '"type": "press_key"' in message


def test_an_action_that_is_merely_absent_keeps_the_plain_refusal():
    """The guard must not invent an envelope diagnosis for an empty request.

    With nothing to name, dispatch proceeds and schema validation owns the
    message - otherwise the fix would itself start describing a condition
    the request does not have.
    """
    spy = _ActSpy()
    _dispatch_act(spy, {})
    _dispatch_act(spy, {"type": "banana"})
    _dispatch_act(spy, {"type": 7})
    assert spy.calls == [{}, {}, {}]


class _UnattachedSession:
    """A session that supplies no target, exactly as a wrapped call leaves it."""

    def attach(self, **_kwargs: Any) -> dict[str, Any]:
        return {
            "status": "unattached",
            "attached": False,
            "next": {"command": "windows", "reason": "No target was supplied."},
        }


def test_a_wrapped_attach_object_is_named_and_corrected_in_its_refusal():
    """`windows` hands back a body, not a field; wrapping it loses the target.

    Nesting the row under a key produces a request with no selector at
    all, which the attach path cannot distinguish from an empty call - so
    a true "no target was supplied" sent an external evaluator hunting
    for a missing window instead of unwrapping one object.
    """
    result = _dispatch_attach(
        cast(Any, _UnattachedSession()),
        {
            "command": "attach",
            "id": 7,
            "transport": "stdio",
            "mode": "best_effort",
            "observe": False,
            "attach": {
                "platform": "wslg",
                "title": "VulcansTrace Fixture",
                "pid": 4242,
            },
        },
    )

    assert result["attached"] is False
    assert "attach' object was read as an unknown field" in result["next"]["reason"]
    # The correction is the caller's own request, flattened: everything it
    # sent - its own mode and options - except the wrapper and the envelope.
    assert result["next"]["command"] == "attach"
    assert result["next"]["arguments"] == {
        "mode": "best_effort",
        "observe": False,
        "pid": 4242,
        "title": "VulcansTrace Fixture",
        "platform": "wslg",
    }
    assert "request" not in result["next"]


def test_an_attach_with_no_selector_anywhere_keeps_the_plain_refusal():
    """With no wrapper to name, the guard must not invent one.

    An empty call really has no target, and inventing a shape diagnosis
    would describe a condition the request does not have.
    """
    bare = _dispatch_attach(cast(Any, _UnattachedSession()), {"command": "attach"})
    unrelated = _dispatch_attach(
        cast(Any, _UnattachedSession()),
        {"command": "attach", "settle": {"timeout": 5}},
    )

    assert bare["next"] == {
        "command": "windows",
        "reason": "No target was supplied.",
    }
    assert unrelated["next"]["command"] == "windows"


def test_workspace_find_reads_go_to_the_lane_that_has_the_windows() -> None:
    """An empty platform must not hold half the provider-read pool.

    Reads were split evenly across platforms BEFORE anything knew where the
    windows were, and the parent is capped at 8 (`FIND_BUDGET_LIMITS`), so the
    lane holding every window received 4 - two short of a six-window desktop.
    The post-close reopen was then unreachable at EVERY legal budget: measured
    reads were exactly `budget // 2` in all four arms of a model-free
    budget sweep, and the target window was never read.
    """
    from src.sdk.federated_client import _child_provider_reads, _child_read_allowance

    total = 8
    # First of two lanes: it may use the pool, keeping one read per pending
    # sibling. An even split would have handed it 4.
    first = _child_read_allowance(total, 0, 2)
    assert first == 7

    # That lane is empty, so it spends nothing and returns its share.
    empty_payload = {"searched_windows": []}
    spent = _child_provider_reads(empty_payload)
    assert spent == 0

    # The populated lane can now cover six windows. Under the even split it
    # got 4 and the sixth window - the reopen target - was never read.
    second = _child_read_allowance(total, spent, 1)
    assert second >= 6

    # A lane that does read is charged, so the pool cannot be overspent.
    busy_payload = {"searched_windows": [
        {"provider_reads": 1}, {"provider_reads": 2}, {"provider_reads": None}]}
    assert _child_provider_reads(busy_payload) == 3
    assert _child_read_allowance(total, 3, 1) == 5
    # Never below one: a sibling is always able to answer.
    assert _child_read_allowance(total, 99, 1) == 1
