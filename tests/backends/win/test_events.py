"""Contracts for the production Windows UIA event watcher.

The tests inject Linux-safe adapters. They exercise owner-thread lifecycle,
bounded callback transport, strict callback identity, canonical wake-only
normalization, and exact-attachment session integration without pretending to
be native UIA.
"""

from __future__ import annotations

import gc
import sys
import threading
import time
import weakref
from pathlib import Path
from typing import Any, Callable, Sequence
from unittest.mock import MagicMock

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from src.backends.win import WinBackend  # noqa: E402
from src.backends.win.events import (  # noqa: E402
    WinUiaEventRegistrationError,
    WinUiaEventWatcher,
    _RawUiaEventAdapter,
    _RegistrationSpec,
    _RegistrationToken,
    _normalize_uia_record,
)
from src.session import DesktopSession  # noqa: E402


_SPECS = (
    _RegistrationSpec("property", "property", "property"),
    _RegistrationSpec("structure", "structure", "structure"),
    _RegistrationSpec("automation", "automation:invoke", "automation", 20009),
    _RegistrationSpec("focus", "focus", "focus"),
)


class _Handler:
    def __init__(self, label: str) -> None:
        self.label = label


class _Interface:
    def __init__(self, label: str) -> None:
        self.label = label


class _FakeAdapter:
    def __init__(
        self,
        emit: Callable[[dict[str, Any]], None],
        *,
        specs: Sequence[_RegistrationSpec] = _SPECS,
        fail_add: str | None = None,
        fail_remove: str | None = None,
        fail_close: bool = False,
        block_add: str | None = None,
        block_remove: str | None = None,
    ) -> None:
        self.emit = emit
        self.specs = tuple(specs)
        self.fail_add = fail_add
        self.fail_remove = fail_remove
        self.fail_close = fail_close
        self.block_add = block_add
        self.block_remove = block_remove
        self.block_entered = threading.Event()
        self.block_release = threading.Event()
        self.added: list[tuple[str, int]] = []
        self.removed: list[tuple[str, int]] = []
        self.closed: list[int] = []
        self.active_during_add: list[bool] = []
        self.handlers = {
            spec.label: _Handler(spec.label) for spec in self.specs
        }
        self.interfaces = {
            spec.label: _Interface(spec.label) for spec in self.specs
        }
        self.watcher: WinUiaEventWatcher | None = None

    def specifications(self) -> Sequence[_RegistrationSpec]:
        return self.specs

    def add(self, specification: _RegistrationSpec) -> _RegistrationToken:
        self.added.append((specification.label, threading.get_native_id()))
        self.active_during_add.append(bool(self.watcher and self.watcher.active))
        if specification.label == self.block_add:
            self.block_entered.set()
            if not self.block_release.wait(timeout=2.0):
                raise RuntimeError("fake add block timed out")
        if specification.label == self.fail_add:
            raise RuntimeError(f"add failed: {specification.label}")
        return _RegistrationToken(
            family=specification.family,
            label=specification.label,
            kind=specification.kind,
            handler=self.handlers[specification.label],
            interface=self.interfaces[specification.label],
            event_id=specification.event_id,
        )

    def remove(self, registration: _RegistrationToken) -> None:
        self.removed.append((registration.label, threading.get_native_id()))
        if registration.label == self.block_remove:
            self.block_entered.set()
            if not self.block_release.wait(timeout=2.0):
                raise RuntimeError("fake remove block timed out")
        if registration.label == self.fail_remove:
            raise RuntimeError(f"remove failed: {registration.label}")

    def close(self) -> None:
        self.closed.append(threading.get_native_id())
        if self.fail_close:
            raise RuntimeError("close failed")


class _Factory:
    def __init__(self, **adapter_options: Any) -> None:
        self.adapter_options = adapter_options
        self.adapter: _FakeAdapter | None = None
        self.watcher: WinUiaEventWatcher | None = None
        self.calls: list[tuple[int, int, int, int]] = []
        self.fail = False

    def __call__(
        self,
        hwnd: int,
        pid: int,
        generation: int,
        emit: Callable[[dict[str, Any]], None],
    ) -> _FakeAdapter:
        self.calls.append((hwnd, pid, generation, threading.get_native_id()))
        if self.fail:
            raise RuntimeError("factory failed")
        self.adapter = _FakeAdapter(emit, **self.adapter_options)
        self.adapter.watcher = self.watcher
        return self.adapter


def _watcher(
    callback: Callable[[dict[str, Any]], None] | None = None,
    *,
    factory: _Factory | None = None,
    queue_capacity: int = 2048,
    startup_timeout: float = 1.0,
    shutdown_timeout: float = 1.0,
    late_drain_seconds: float = 0.0,
) -> tuple[WinUiaEventWatcher, _Factory]:
    chosen = factory or _Factory()
    watcher = WinUiaEventWatcher(
        hwnd=12345,
        pid=42,
        callback=callback or MagicMock(),
        adapter_factory=chosen,
        queue_capacity=queue_capacity,
        startup_timeout=startup_timeout,
        shutdown_timeout=shutdown_timeout,
        late_drain_seconds=late_drain_seconds,
    )
    chosen.watcher = watcher
    return watcher, chosen


def _wait_for(predicate: Callable[[], bool], timeout: float = 1.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError("condition did not become true")


def _raw(
    watcher: WinUiaEventWatcher,
    family: str = "property",
    **changes: Any,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "family": family,
        "generation": watcher.generation,
        "sender": {
            "process_id": 42,
            "native_window_handle": 0,
            "automation_id": "Target",
            "name": "Target control",
            "control_type": 50002,
            "bounding_rectangle": {
                "left": 10,
                "top": 20,
                "right": 110,
                "bottom": 60,
            },
        },
    }
    record.update(changes)
    return record


class TestRawAdapterContract:
    def test_bounding_rectangle_is_cache_only_on_pinned_comtypes(self):
        class _Core:
            UIA_ProcessIdPropertyId = 30002
            UIA_NativeWindowHandlePropertyId = 30020
            UIA_AutomationIdPropertyId = 30011
            UIA_NamePropertyId = 30005
            UIA_ControlTypePropertyId = 30003
            UIA_BoundingRectanglePropertyId = 30001
            UIA_IsEnabledPropertyId = 30010
            UIA_HasKeyboardFocusPropertyId = 30008
            UIA_IsOffscreenPropertyId = 30022
            UIA_SelectionItemIsSelectedPropertyId = 30079
            UIA_ToggleToggleStatePropertyId = 30086
            UIA_ExpandCollapseExpandCollapseStatePropertyId = 30070
            UIA_ValueValuePropertyId = 30045
            UIA_RangeValueValuePropertyId = 30047

        adapter = object.__new__(_RawUiaEventAdapter)
        adapter.core = _Core()

        assert 30001 in adapter._cache_property_ids()
        assert set(adapter._property_event_ids()) == {
            30005,
            30008,
            30010,
            30022,
            30045,
            30047,
            30070,
            30079,
            30086,
        }


class TestLifecycle:
    def test_requires_exact_primitive_identity(self):
        with pytest.raises(ValueError, match="positive HWND"):
            WinUiaEventWatcher(0, 42, MagicMock())
        with pytest.raises(ValueError, match="positive PID"):
            WinUiaEventWatcher(1, 0, MagicMock())
        with pytest.raises(TypeError, match="callback"):
            bad_callback: Any = None
            WinUiaEventWatcher(1, 2, bad_callback)

    def test_complete_registration_precedes_active_and_remove_is_reverse(self):
        watcher, factory = _watcher()
        watcher.start()
        adapter = factory.adapter
        assert adapter is not None
        assert adapter.active_during_add == [False] * len(_SPECS)
        assert watcher.active is True
        assert watcher.state == "active"
        assert watcher.thread is not None
        assert watcher.thread.daemon is True
        health = watcher.health()
        assert health["startup"]["complete"] is True
        assert health["registered_families"] == [
            "property",
            "structure",
            "automation",
            "focus",
        ]
        watcher.stop()
        add_threads = {thread_id for _, thread_id in adapter.added}
        remove_threads = {thread_id for _, thread_id in adapter.removed}
        assert len(add_threads) == 1
        assert remove_threads == add_threads
        assert [label for label, _ in adapter.removed] == [
            spec.label for spec in reversed(_SPECS)
        ]
        assert adapter.closed == list(add_threads)
        assert watcher.state == "stopped"
        assert watcher.active is False

    def test_start_is_idempotent_only_while_active(self):
        watcher, _factory = _watcher()
        assert watcher.start() is watcher
        assert watcher.start() is watcher
        watcher.stop()
        with pytest.raises(WinUiaEventRegistrationError, match="cannot restart"):
            watcher.start()

    def test_stop_is_idempotent_before_and_after_start(self):
        watcher, factory = _watcher()
        watcher.stop()
        watcher.stop()
        assert factory.calls == []
        watcher.start()
        watcher.stop()
        watcher.stop()
        assert watcher.state == "stopped"

    def test_thread_spawn_failure_is_typed_and_visible(self, monkeypatch):
        watcher, _factory = _watcher()

        def fail_thread(*_args: Any, **_kwargs: Any) -> None:
            raise RuntimeError("spawn failed")

        monkeypatch.setattr(threading, "Thread", fail_thread)
        with pytest.raises(WinUiaEventRegistrationError, match="spawn failed"):
            watcher.start()
        health = watcher.health()
        assert health["state"] == "failed"
        assert "spawn failed" in health["last_error"]

    def test_factory_failure_is_typed_and_visible(self):
        factory = _Factory()
        factory.fail = True
        watcher, _factory = _watcher(factory=factory)
        with pytest.raises(WinUiaEventRegistrationError, match="factory failed"):
            watcher.start()
        assert watcher.health()["state"] == "failed"
        assert watcher.thread is not None
        assert not watcher.thread.is_alive()

    def test_partial_registration_rolls_back_in_reverse_order(self):
        factory = _Factory(fail_add="focus")
        watcher, _factory = _watcher(factory=factory)
        with pytest.raises(WinUiaEventRegistrationError, match="add failed: focus"):
            watcher.start()
        adapter = factory.adapter
        assert adapter is not None
        assert [label for label, _ in adapter.added] == [
            spec.label for spec in _SPECS
        ]
        assert [label for label, _ in adapter.removed] == [
            "automation:invoke",
            "structure",
            "property",
        ]
        owner_threads = {
            thread_id for _, thread_id in adapter.added + adapter.removed
        }
        assert len(owner_threads) == 1
        assert adapter.closed == list(owner_threads)
        health = watcher.health()
        assert health["state"] == "failed"
        assert health["teardown"]["mode"] == "rollback"

    def test_stop_during_registration_rolls_back(self):
        factory = _Factory(block_add="property")
        watcher, _factory = _watcher(
            factory=factory, startup_timeout=1.0, shutdown_timeout=1.0
        )
        start_error: list[BaseException] = []

        def start() -> None:
            try:
                watcher.start()
            except BaseException as exc:
                start_error.append(exc)

        starter = threading.Thread(target=start)
        starter.start()
        _wait_for(
            lambda: bool(
                factory.adapter
                and factory.adapter.block_entered.is_set()
            )
        )
        adapter = factory.adapter
        assert adapter is not None

        stopper = threading.Thread(target=watcher.stop)
        stopper.start()
        _wait_for(watcher._stop_requested.is_set)
        adapter.block_release.set()
        starter.join(timeout=1.0)
        stopper.join(timeout=1.0)
        assert not starter.is_alive()
        assert not stopper.is_alive()
        assert len(start_error) == 1
        assert isinstance(start_error[0], WinUiaEventRegistrationError)
        assert watcher.health()["teardown"]["mode"] == "rollback"

    def test_removal_failure_stays_visible_after_other_removals(self):
        factory = _Factory(fail_remove="structure")
        watcher, _factory = _watcher(factory=factory)
        watcher.start()
        watcher.stop()
        adapter = factory.adapter
        assert adapter is not None
        assert len(adapter.removed) == len(_SPECS)
        health = watcher.health()
        assert health["state"] == "failed"
        assert "remove failed: structure" in health["last_error"]
        assert health["teardown"]["adapter_closed"] is True

    def test_close_failure_stays_visible(self):
        factory = _Factory(fail_close=True)
        watcher, _factory = _watcher(factory=factory)
        watcher.start()
        watcher.stop()
        health = watcher.health()
        assert health["state"] == "failed"
        assert "close failed" in health["last_error"]
        assert health["teardown"]["adapter_closed"] is False

    def test_shutdown_timeout_stays_failed_after_owner_eventually_exits(self):
        factory = _Factory(block_remove="focus")
        watcher, _factory = _watcher(
            factory=factory,
            shutdown_timeout=0.02,
        )
        watcher.start()
        adapter = factory.adapter
        assert adapter is not None
        watcher.stop()
        assert watcher.health()["state"] == "failed"
        assert "did not stop" in watcher.health()["last_error"]
        adapter.block_release.set()
        _wait_for(watcher._owner_exited.is_set)
        assert watcher.health()["state"] == "failed"
        assert watcher.thread is not None
        watcher.thread.join(timeout=1.0)


class TestOwnerFailure:
    def test_owner_death_after_readiness_preserves_startup_receipt(self):
        entered = threading.Event()
        release = threading.Event()

        class _DyingWatcher(WinUiaEventWatcher):
            def _active_loop(self) -> None:
                entered.set()
                release.wait(timeout=1.0)
                raise RuntimeError("owner died")

        factory = _Factory()
        watcher = _DyingWatcher(
            12345,
            42,
            MagicMock(),
            adapter_factory=factory,
            startup_timeout=1.0,
            shutdown_timeout=1.0,
            late_drain_seconds=0.0,
        )
        factory.watcher = watcher
        watcher.start()
        assert entered.wait(timeout=1.0)
        release.set()
        _wait_for(watcher._owner_exited.is_set)
        health = watcher.health()
        assert health["state"] == "failed"
        assert health["startup"]["complete"] is True
        assert "owner died" in health["startup"]["owner_error"]
        assert "owner died" in health["last_error"]


class TestBackendIntegration:
    def test_refuses_unresolved_or_inconsistent_identity_before_spawn(
        self, monkeypatch
    ):
        created: list[tuple[int, int]] = []

        class _Watcher:
            def __init__(self, hwnd, pid, callback):
                del callback
                created.append((hwnd, pid))

        monkeypatch.setattr(
            "src.backends.win.events.WinUiaEventWatcher", _Watcher
        )
        backend = WinBackend()
        callback = MagicMock()

        with pytest.raises(RuntimeError, match="identity is unresolved"):
            backend.start_event_stream(callback)
        backend._window = object()
        backend._pid = 42
        with pytest.raises(RuntimeError, match="NativeWindowHandle"):
            backend.start_event_stream(callback)
        backend._window = type(
            "Window", (), {"NativeWindowHandle": 12345, "ProcessId": 41}
        )()
        with pytest.raises(RuntimeError, match="identity mismatch"):
            backend.start_event_stream(callback)
        backend._window.ProcessId = 42
        backend._window_pid = 43
        with pytest.raises(RuntimeError, match="identity mismatch"):
            backend.start_event_stream(callback)
        assert created == []

    def test_starts_exact_watcher_and_retires_previous_generation(
        self, monkeypatch
    ):
        events: list[tuple[Any, ...]] = []

        class _OldWatcher:
            def stop(self):
                events.append(("old_stop",))

        class _Watcher:
            def __init__(self, hwnd, pid, callback):
                events.append(("init", hwnd, pid, callback))
                self.active = False
                self.error = None
                self.generation = 17

            def start(self):
                self.active = True
                events.append(("start",))
                return self

        monkeypatch.setattr(
            "src.backends.win.events.WinUiaEventWatcher", _Watcher
        )
        backend = WinBackend()
        backend._window = type(
            "Window", (), {"NativeWindowHandle": 12345, "ProcessId": 42}
        )()
        backend._pid = 42
        backend._window_pid = 42
        backend._semantic_event_watcher = _OldWatcher()
        callback = MagicMock()

        watcher = backend.start_event_stream(callback, lightweight=True)

        assert events == [
            ("old_stop",),
            ("init", 12345, 42, callback),
            ("start",),
        ]
        assert watcher.active is True
        assert backend._semantic_event_watcher is watcher
        assert backend._event_watcher_generation == 17


class TestWindowsSessionIntegration:
    @staticmethod
    def _attach_backend(monkeypatch, *, hwnd: int = 12345, pid: int = 42):
        backend = WinBackend()
        current = {"hwnd": hwnd, "pid": pid}

        def bind(next_hwnd: int, next_pid: int) -> None:
            current.update(hwnd=int(next_hwnd), pid=int(next_pid))
            backend._window = type(
                "Window",
                (),
                {
                    "NativeWindowHandle": current["hwnd"],
                    "ProcessId": current["pid"],
                },
            )()
            backend._pid = current["pid"]
            backend._window_pid = current["pid"]

        def get_window_info():
            return {
                "window_id": current["hwnd"],
                "pid": current["pid"],
                "title": "WPF fixture",
                "identity": {"window_pid": current["pid"]},
            }

        def switch_window(window_id=None, **_selector):
            assert window_id is not None
            next_hwnd = int(window_id)
            bind(next_hwnd, 84 if next_hwnd == 23456 else 42)
            return "uia:window_active_focus"

        bind(hwnd, pid)
        monkeypatch.setattr(backend, "get_window_info", get_window_info)
        monkeypatch.setattr(backend, "switch_window", switch_window)
        return backend

    def test_status_refuses_incomplete_windows_registration(
        self, tmp_path, monkeypatch
    ):
        class _StartingWatcher:
            def __init__(self, hwnd, pid, callback):
                self.hwnd = hwnd
                self.pid = pid
                self.callback = callback
                self.generation = 1
                self.active = False
                self.error = None
                self.state = "stopped"

            def start(self):
                self.active = True
                self.state = "starting"
                self.callback(
                    {
                        "type": "object:state-changed:focused",
                        "source": "uia",
                        "target": {},
                        "payload": {"value": True},
                    }
                )
                return self

            def stop(self):
                self.active = False
                self.state = "stopped"

            def health(self):
                return {
                    "backend": "uia",
                    "state": self.state,
                    "active": self.active,
                    "generation": self.generation,
                    "bound_pid": self.pid,
                    "bound_hwnd": str(self.hwnd),
                    "last_error": self.error,
                }

        monkeypatch.setattr(
            "src.backends.win.events.WinUiaEventWatcher", _StartingWatcher
        )
        backend = self._attach_backend(monkeypatch)
        session = DesktopSession(backend, tmp_path / "incomplete")

        status = session.watch_status()

        assert status["mode"] == "unavailable"
        assert status["active"] is False
        assert status["revision"] == 0
        assert status["error"] == "native event registration is incomplete"
        assert "native_watcher" not in status
        assert session._event_callbacks_ignored == 1
        session.close()

    def test_restart_and_reattach_fence_old_windows_generations(
        self, tmp_path, monkeypatch
    ):
        next_generation = 0

        class _Watcher:
            def __init__(self, hwnd, pid, callback):
                nonlocal next_generation
                next_generation += 1
                self.hwnd = hwnd
                self.pid = pid
                self.callback = callback
                self.generation = next_generation
                self.active = False
                self.error = None
                self.state = "stopped"

            def start(self):
                self.active = True
                self.state = "active"
                return self

            def stop(self):
                self.active = False
                self.state = "stopped"

            def health(self):
                return {
                    "backend": "uia",
                    "state": self.state,
                    "active": self.active,
                    "generation": self.generation,
                    "bound_pid": self.pid,
                    "bound_hwnd": str(self.hwnd),
                    "registered_families": [
                        "property",
                        "structure",
                        "automation",
                        "focus",
                    ],
                    "queue": {
                        "capacity": 2048,
                        "high_water": 0,
                        "dropped": 0,
                    },
                    "delivered": 0,
                    "late_callbacks_ignored": 0,
                    "last_error": self.error,
                }

        monkeypatch.setattr(
            "src.backends.win.events.WinUiaEventWatcher", _Watcher
        )
        backend = self._attach_backend(monkeypatch)
        session = DesktopSession(backend, tmp_path / "lifecycle")
        initial = session.event_journal.health()
        first = session.watch_status()
        first_watcher: Any = session._event_watcher
        assert first_watcher is not None
        first_callback = first_watcher.callback
        first_watcher.active = False
        first_watcher.state = "failed"
        first_watcher.error = "owner exited"

        restarted = session.watch_status()
        restart_revision = restarted["revision"]
        first_callback(
            {
                "type": "object:invoked",
                "source": "uia",
                "target": {},
                "payload": {},
            }
        )
        after_restart_stale = session.watch_status()
        second_watcher: Any = session._event_watcher
        assert second_watcher is not None
        second_callback = second_watcher.callback

        attached = session.attach(window_id="23456")
        after_attach = session.watch_status()
        attach_revision = after_attach["revision"]
        second_callback(
            {
                "type": "object:invoked",
                "source": "uia",
                "target": {},
                "payload": {},
            }
        )
        after_attach_stale = session.watch_status()

        assert initial["active"] is False
        assert first["native_watcher"]["generation"] == 1
        assert restarted["native_watcher"]["generation"] == 2
        assert after_restart_stale["revision"] == restart_revision
        assert attached["attached"] is True
        assert after_attach["native_watcher"]["generation"] == 3
        assert after_attach["native_watcher"]["bound_pid"] == 84
        assert after_attach["native_watcher"]["bound_hwnd"] == "23456"
        assert after_attach_stale["revision"] == attach_revision
        assert (
            after_attach_stale["native_watcher"][
                "session_late_callbacks_ignored"
            ]
            == 2
        )
        session.close()


class TestCallbackTransport:
    def test_callback_is_delivered_on_owner_not_native_caller(self):
        received: list[tuple[dict[str, Any], int]] = []
        delivered = threading.Event()

        def callback(record: dict[str, Any]) -> None:
            received.append((record, threading.get_native_id()))
            delivered.set()

        watcher, factory = _watcher(callback)
        watcher.start()
        adapter = factory.adapter
        assert adapter is not None
        caller_thread = threading.get_native_id()
        adapter.emit(
            _raw(
                watcher,
                property_id=30086,
                new_value=1,
            )
        )
        assert delivered.wait(timeout=1.0)
        owner_thread = watcher.health()["startup"]["owner_thread_native_id"]
        record, delivery_thread = received[0]
        assert delivery_thread == owner_thread
        assert delivery_thread != caller_thread
        assert record["type"] == "object:state-changed:checked"
        assert record["wake_only"] is True
        assert record["payload"]["event_to_wake_ms"] >= 0.0
        watcher.stop()
    def test_callback_exception_is_counted_without_killing_owner(self):
        called = threading.Event()

        def callback(_record: dict[str, Any]) -> None:
            called.set()
            raise RuntimeError("delivery failed")

        watcher, factory = _watcher(callback)
        watcher.start()
        assert factory.adapter is not None
        factory.adapter.emit(
            _raw(watcher, property_id=30010, new_value=True)
        )
        assert called.wait(timeout=1.0)
        _wait_for(lambda: watcher.health()["delivery_errors"] == 1)
        health = watcher.health()
        assert health["state"] == "active"
        assert "delivery failed" in health["last_delivery_error"]
        watcher.stop()
    def test_suspend_resume_ignores_callbacks_without_queueing(self):
        callback = MagicMock()
        watcher, factory = _watcher(callback)
        watcher.start()
        assert factory.adapter is not None
        watcher.suspend()
        watcher.suspend()
        factory.adapter.emit(_raw(watcher, "focus"))
        time.sleep(0.02)
        callback.assert_not_called()
        watcher.resume()
        factory.adapter.emit(_raw(watcher, "focus"))
        time.sleep(0.02)
        callback.assert_not_called()
        watcher.resume()
        factory.adapter.emit(_raw(watcher, "focus"))
        _wait_for(lambda: callback.call_count == 1)
        watcher.stop()
    def test_stale_or_retired_generation_is_ignored_and_counted(self):
        callback = MagicMock()
        watcher, factory = _watcher(callback)
        watcher.start()
        watcher._enqueue_native(
            watcher.generation - 1,
            _raw(watcher, property_id=30010, new_value=True),
        )
        assert factory.adapter is not None
        factory.adapter.emit(
            _raw(
                watcher,
                generation=watcher.generation - 1,
                property_id=30010,
                new_value=True,
            )
        )
        _wait_for(
            lambda: watcher.health()["late_callbacks_ignored"] == 2
        )
        watcher.stop()
        factory.adapter.emit(
            _raw(watcher, property_id=30010, new_value=True)
        )
        assert watcher.health()["late_callbacks_ignored"] == 3
        assert watcher.health()["filtered_callbacks"]["stale_generation"] == 3
        callback.assert_not_called()
    def test_queue_overflow_emits_one_sticky_gap_without_blocking_producer(self):
        received: list[dict[str, Any]] = []
        first_entered = threading.Event()
        release = threading.Event()

        def callback(record: dict[str, Any]) -> None:
            received.append(record)
            if record.get("payload", {}).get("value") == "0":
                first_entered.set()
                release.wait(timeout=1.0)

        watcher, factory = _watcher(callback, queue_capacity=2)
        watcher.start()
        adapter = factory.adapter
        assert adapter is not None
        adapter.emit(
            _raw(watcher, property_id=30005, new_value="0")
        )
        assert first_entered.wait(timeout=1.0)
        started = time.monotonic()
        for sequence in range(1, 7):
            adapter.emit(
                _raw(
                    watcher,
                    property_id=30005,
                    new_value=str(sequence),
                )
            )
        producer_elapsed = time.monotonic() - started
        assert producer_elapsed < 0.1
        release.set()
        _wait_for(
            lambda: any(item.get("type") == "source:overflow" for item in received)
        )
        health = watcher.health()
        assert health["queue"]["dropped"] == 4
        assert health["queue"]["overflow_gaps"] == 1
        gaps = [item for item in received if item.get("type") == "source:overflow"]
        assert len(gaps) == 1
        assert gaps[0]["payload"]["dropped"] == 4
        assert gaps[0]["wake_only"] is True
        watcher.stop()
    def test_com_like_object_never_reaches_journal_callback(self):
        class _ComLike:
            pass

        native = _ComLike()
        received: list[dict[str, Any]] = []
        delivered = threading.Event()

        def callback(record: dict[str, Any]) -> None:
            received.append(record)
            delivered.set()

        watcher, factory = _watcher(callback)
        watcher.start()
        assert factory.adapter is not None
        factory.adapter.emit(
            _raw(watcher, property_id=30005, new_value=native)
        )
        assert delivered.wait(timeout=1.0)
        assert received[0]["payload"]["value"] == {
            "unavailable_type": "_ComLike"
        }
        assert received[0]["payload"]["value"] is not native
        watcher.stop()

    def test_handler_implementations_survive_unregister_and_drain(self):
        watcher, factory = _watcher(late_drain_seconds=0.01)
        watcher.start()
        adapter = factory.adapter
        assert adapter is not None
        handler = adapter.handlers["property"]
        reference = weakref.ref(handler)
        watcher.stop()
        del handler
        gc.collect()
        assert reference() is not None
        assert any(reference() is item for item in watcher.handlers)
        assert watcher.health()["handlers_retained"] == len(_SPECS)


class TestIdentityAndNormalization:
    @pytest.mark.parametrize(
        ("property_id", "event_type"),
        (
            (30001, "object:bounds-changed"),
            (30005, "object:property-change:accessible-name"),
            (30008, "object:state-changed:focused"),
            (30010, "object:state-changed:enabled"),
            (30022, "object:state-changed:showing"),
            (30045, "object:property-change:accessible-value"),
            (30047, "object:property-change:accessible-value"),
            (30070, "object:state-changed:expanded"),
            (30079, "object:state-changed:selected"),
            (30086, "object:state-changed:checked"),
        ),
    )
    def test_required_property_ids_are_canonical(
        self, property_id: int, event_type: str
    ):
        raw_value: Any = [1, 2, 30, 40] if property_id == 30001 else 1
        normalized, refusal = _normalize_uia_record(
            {
                "family": "property",
                "generation": 7,
                "property_id": property_id,
                "new_value": raw_value,
                "sender": {
                    "process_id": 42,
                    "native_window_handle": 0,
                },
            },
            bound_pid=42,
            bound_hwnd=12345,
            generation=7,
        )
        assert refusal is None
        assert normalized is not None
        assert normalized["type"] == event_type
        assert normalized["source"] == "uia"
        assert normalized["generation"] == 7
        assert normalized["wake_only"] is True
        assert normalized["payload"]["uia"]["known_identifier"] is True

    def test_bounds_event_uses_cached_sender_geometry_when_value_is_opaque(self):
        normalized, refusal = _normalize_uia_record(
            {
                "family": "property",
                "generation": 7,
                "property_id": 30001,
                "new_value": {"callback_value": "sender_cache"},
                "sender": {
                    "process_id": 42,
                    "bounding_rectangle": [10, 20, 100, 40],
                },
            },
            bound_pid=42,
            bound_hwnd=12345,
            generation=7,
        )

        assert refusal is None
        assert normalized is not None
        assert normalized["payload"]["bbox"] == {
            "left": 10,
            "top": 20,
            "width": 100,
            "height": 40,
            "right": 110,
            "bottom": 60,
        }
        assert normalized["dirty_region"] == normalized["payload"]["bbox"]

    @pytest.mark.parametrize(
        ("event_id", "event_type"),
        (
            (20009, "object:invoked"),
            (20010, "object:selection-changed:add"),
            (20011, "object:selection-changed:remove"),
            (20012, "object:selection-changed:select"),
            (20013, "object:selection-changed:invalidate"),
            (20015, "object:text-changed"),
            (20016, "window:create"),
            (20017, "window:destroy"),
        ),
    )
    def test_required_automation_event_ids_are_canonical(
        self, event_id: int, event_type: str
    ):
        normalized, refusal = _normalize_uia_record(
            {
                "family": "automation",
                "generation": 7,
                "event_id": event_id,
                "sender": {"process_id": 42},
            },
            bound_pid=42,
            bound_hwnd=12345,
            generation=7,
        )
        assert refusal is None
        assert normalized is not None
        assert normalized["type"] == event_type
        assert normalized["wake_only"] is True

    @pytest.mark.parametrize(
        ("change_type", "suffix"),
        tuple(
            enumerate(
                (
                    "add",
                    "remove",
                    "invalidate",
                    "bulk-add",
                    "bulk-remove",
                    "reorder",
                )
            )
        ),
    )
    def test_required_structure_change_ids_are_canonical(
        self, change_type: int, suffix: str
    ):
        normalized, refusal = _normalize_uia_record(
            {
                "family": "structure",
                "generation": 7,
                "change_type": change_type,
                "runtime_id": [42, change_type],
                "sender": {"process_id": 42},
            },
            bound_pid=42,
            bound_hwnd=12345,
            generation=7,
        )
        assert refusal is None
        assert normalized is not None
        assert normalized["type"] == f"object:children-changed:{suffix}"
        assert normalized["structural"] is True
        assert normalized["wake_only"] is True

    def test_foreign_and_unverifiable_senders_are_filtered(self):
        callback = MagicMock()
        watcher, factory = _watcher(callback)
        watcher.start()
        assert factory.adapter is not None
        factory.adapter.emit(
            _raw(
                watcher,
                property_id=30010,
                new_value=True,
                sender={"process_id": 99},
            )
        )
        factory.adapter.emit(
            _raw(
                watcher,
                property_id=30010,
                new_value=True,
                sender={"native_window_handle": 0},
            )
        )
        time.sleep(0.02)
        callback.assert_not_called()
        filtered = watcher.health()["filtered_callbacks"]
        assert filtered["foreign_pid"] == 1
        assert filtered["unverifiable_sender"] == 1
        watcher.stop()

    def test_exact_pid_allows_zero_hwnd_and_unavailable_cached_fields(self):
        received: list[dict[str, Any]] = []
        delivered = threading.Event()
        def callback(record: dict[str, Any]) -> None:
            received.append(record)
            delivered.set()

        watcher, factory = _watcher(callback)
        watcher.start()
        assert factory.adapter is not None
        unavailable = {"unavailable_type": "COMError"}
        factory.adapter.emit(
            _raw(
                watcher,
                property_id=30010,
                new_value=True,
                sender={
                    "process_id": 42,
                    "native_window_handle": 0,
                    "automation_id": unavailable,
                    "name": unavailable,
                    "control_type": unavailable,
                    "bounding_rectangle": unavailable,
                },
            )
        )
        assert delivered.wait(timeout=1.0)
        record = received[0]
        assert record["target"] == {}
        assert record["payload"]["uia"]["sender_native_window_handle"] == 0
        assert record["type"] == "object:state-changed:enabled"
        watcher.stop()

    def test_unknown_identifier_remains_a_wake_without_guessing(self):
        received: list[dict[str, Any]] = []
        delivered = threading.Event()
        def callback(record: dict[str, Any]) -> None:
            received.append(record)
            delivered.set()

        watcher, factory = _watcher(callback)
        watcher.start()
        assert factory.adapter is not None
        factory.adapter.emit(
            _raw(watcher, property_id=39999, new_value="opaque")
        )
        assert delivered.wait(timeout=1.0)
        record = received[0]
        assert record["type"] == "uia:property:39999"
        assert record["wake_only"] is True
        assert record["payload"]["uia"]["known_identifier"] is False
        assert watcher.health()["unknown_identifiers"] == 1
        watcher.stop()


class TestHealth:
    def test_health_is_plain_bounded_and_generation_qualified(self):
        watcher, _factory = _watcher(queue_capacity=3)
        before = watcher.health()
        assert before["state"] == "stopped"
        assert before["bound_pid"] == 42
        assert before["bound_hwnd"] == "12345"
        assert before["queue"] == {
            "capacity": 3,
            "queued": 0,
            "high_water": 0,
            "dropped": 0,
            "overflow_gaps": 0,
        }
        watcher.start()
        active = watcher.health()
        assert active["active"] is True
        assert active["generation"] == watcher.generation
        assert active["last_error"] is None
        assert active["startup"]["complete"] is True
        watcher.stop()
        stopped = watcher.health()
        assert stopped["state"] == "stopped"
        assert stopped["teardown"]["adapter_closed"] is True
        assert stopped["teardown"]["errors"] == []
