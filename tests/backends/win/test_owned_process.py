from __future__ import annotations

import threading
from typing import Any, Callable

import pytest

from src.backends.win import owned_process
from src.backends.win.owned_process import WindowsOwnedProcessTree

from tests.authority_helpers import best_effort_operation

class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        assert seconds >= 0
        self.now += seconds


class FakeKernel32:
    def __init__(self) -> None:
        self.closed_handles: list[int] = []
        self.terminated = False

    def CloseHandle(self, handle: Any) -> int:
        self.closed_handles.append(int(handle.value))
        return 1

    def TerminateJobObject(self, _handle: Any, _exit_code: int) -> int:
        self.terminated = True
        return 1


def make_tree(
    *,
    process_ids: Callable[[], list[int]],
    post_close: Callable[..., list[int]],
) -> tuple[WindowsOwnedProcessTree, FakeKernel32]:
    tree = object.__new__(WindowsOwnedProcessTree)
    kernel32 = FakeKernel32()
    tree._closed = False
    tree._kernel32 = kernel32
    tree._job_handle = 22
    tree._process_handle = 11
    tree.launch_id = "win-launch:test"
    tree._focus_guard_stop = threading.Event()
    focus_thread = threading.Thread(target=lambda: None)
    focus_thread.start()
    focus_thread.join()
    tree._focus_guard_thread = focus_thread
    tree.process_ids = process_ids  # type: ignore[method-assign]
    tree._post_close_to_owned_windows = post_close  # type: ignore[method-assign]
    return tree, kernel32


def test_close_reenumerates_once_and_closes_only_new_owned_hwnds(monkeypatch) -> None:
    clock = FakeClock()
    second_close_posted = False
    post_calls: list[tuple[set[int], set[int] | None]] = []

    def process_ids() -> list[int]:
        return [] if second_close_posted else [73]

    def post_close(
        pids: set[int], *, exclude_hwnds: set[int] | None = None
    ) -> list[int]:
        nonlocal second_close_posted
        post_calls.append((set(pids), None if exclude_hwnds is None else set(exclude_hwnds)))
        if exclude_hwnds is None:
            return [901]
        second_close_posted = True
        return [902]

    tree, kernel32 = make_tree(process_ids=process_ids, post_close=post_close)
    monkeypatch.setattr(owned_process.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(owned_process.time, "sleep", clock.sleep)

    with best_effort_operation("close_launch"):
        receipt = tree.close(timeout=2.0, force=False)

    assert receipt["status"] == "closed"
    assert receipt["close_reenumerated"] is True
    assert receipt["close_reenumeration_delay_seconds"] == pytest.approx(0.5)
    assert receipt["initial_close_hwnds"] == [901]
    assert receipt["new_close_hwnds"] == [902]
    assert receipt["close_hwnds"] == [901, 902]
    assert receipt["forced"] is False
    assert post_calls == [({73}, None), ({73}, {901})]
    assert kernel32.terminated is False
    assert kernel32.closed_handles == [11, 22]


def test_zero_timeout_preserves_single_nonblocking_close(monkeypatch) -> None:
    clock = FakeClock()
    post_calls: list[tuple[set[int], set[int] | None]] = []

    def post_close(
        pids: set[int], *, exclude_hwnds: set[int] | None = None
    ) -> list[int]:
        post_calls.append((set(pids), exclude_hwnds))
        return [901]

    tree, kernel32 = make_tree(process_ids=lambda: [73], post_close=post_close)
    monkeypatch.setattr(owned_process.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(owned_process.time, "sleep", clock.sleep)

    with best_effort_operation("close_launch"):
        receipt = tree.close(timeout=0.0, force=False)

    assert receipt["status"] == "still_running"
    assert receipt["close_reenumerated"] is False
    assert receipt["new_close_hwnds"] == []
    assert receipt["remaining_process_ids"] == [73]
    assert post_calls == [({73}, None)]
    assert kernel32.closed_handles == []


def test_force_semantics_remain_exact_when_timeout_is_zero(monkeypatch) -> None:
    clock = FakeClock()
    kernel_ref: list[FakeKernel32] = []

    def process_ids() -> list[int]:
        return [] if kernel_ref[0].terminated else [73]

    tree, kernel32 = make_tree(
        process_ids=process_ids,
        post_close=lambda _pids, **_kwargs: [901],
    )
    kernel_ref.append(kernel32)
    monkeypatch.setattr(owned_process.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(owned_process.time, "sleep", clock.sleep)

    with best_effort_operation("close_launch"):
        receipt = tree.close(timeout=0.0, force=True)

    assert receipt["status"] == "closed"
    assert receipt["forced"] is True
    assert receipt["forced_process_ids"] == [73]
    assert receipt["close_reenumerated"] is False
    assert kernel32.terminated is True
    assert kernel32.closed_handles == [11, 22]
