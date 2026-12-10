"""The focus journal: ownership, and a grab record on every attempted exit.

Two properties are load-bearing and neither is observable from a healthy
lane, so they are pinned here:

* a shared AT-SPI worker must never let one session's evidence land in
  another session's output, and binding a destination must not disturb a
  worker another session is driving;
* a grab that SUCCEEDS must persist its event interval, because that is
  the ordering the focus investigation exists to capture and it has never
  once occurred on this host (every attempted grab fails
  ``atspi_error: (1)``), so only a deterministic harness can exercise it.
"""

from __future__ import annotations

import json
from pathlib import Path

from src.backends.linux import _helpers
from tests.authority_helpers import best_effort_operation


class _Acc:
    """Stand-in accessible: the helper only ever passes it through."""


def _records(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def _stub_grab(monkeypatch, *, focused_sequence, gir_result):
    """Drive _component_grab_focus down a chosen path without AT-SPI."""
    states = list(focused_sequence)
    monkeypatch.setattr(_helpers, "_component_is_focused",
                        lambda acc: states.pop(0) if states else False)
    monkeypatch.setattr(_helpers, "_focus_journal_wm_active", lambda: "0xdead")
    monkeypatch.setattr(_helpers, "_focus_journal_arm_events", lambda: None)
    monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)

    class _Component:
        @staticmethod
        def grab_focus(acc):
            if isinstance(gir_result, Exception):
                raise gir_result
            return gir_result

    class _Atspi:
        Component = _Component

    monkeypatch.setattr(_helpers, "Atspi", _Atspi)


def test_successful_grab_persists_its_event_interval(monkeypatch, tmp_path):
    """A success must not discard the interval it armed.

    The first implementation wrote the record only under ``if not value``,
    so the very ordering being investigated would have been dropped the
    moment a grab finally worked.
    """
    journal = tmp_path / "focus-journal.jsonl"
    _helpers.set_focus_journal_request_path(str(journal))
    # not focused on entry, focused after the grab -> the success exit
    _stub_grab(monkeypatch, focused_sequence=[False, True], gir_result=True)
    monkeypatch.setattr(_helpers, "_focus_journal_drain",
                        lambda: [{"ms": 1.0, "type": "object:state-changed:focused",
                                  "detail1": 1, "role": "push button", "name": "OK"}])

    with best_effort_operation("act", action_type="focus"):
        assert _helpers._component_grab_focus(_Acc()) is True

    written = _records(journal)
    assert len(written) == 1
    record = written[0]
    assert record["outcome"] == "gir_grab_true"
    assert record["helper_return"] is True
    assert record["gir_attempted"] is True
    assert record["events"], "a successful grab must persist its interval"
    assert record["wm_active_before"] and record["wm_active_after"]
    # A success is not made to pay for a bounded readback it does not need.
    assert "samples" not in record


def test_already_focused_writes_nothing(monkeypatch, tmp_path):
    """The healthy path stays artifact-neutral.

    An already-focused control attempts no grab, so it has nothing to say
    about GrabFocus and must not file a record - this is what keeps a
    clearing control lane free of journal output.
    """
    journal = tmp_path / "focus-journal.jsonl"
    _helpers.set_focus_journal_request_path(str(journal))
    _stub_grab(monkeypatch, focused_sequence=[True], gir_result=True)

    assert _helpers._component_grab_focus(_Acc()) is True
    assert not journal.exists()


def test_failed_grab_records_both_legs(monkeypatch, tmp_path):
    """Both API shapes are named, so a failure cannot hide in one of them.

    The GIR leg ANSWERS False (a decline: nothing uncertain), so the legacy
    leg stays eligible and is recorded too. A GIR leg that RAISES after
    dispatch is uncertain and terminal; that path is pinned in
    ``test_b4_repair9_no_fallthrough.py``.
    """
    journal = tmp_path / "focus-journal.jsonl"
    _helpers.set_focus_journal_request_path(str(journal))
    _stub_grab(monkeypatch, focused_sequence=[False, False], gir_result=False)
    monkeypatch.setattr(_helpers, "_focus_journal_drain", lambda: [])
    monkeypatch.setattr(_helpers, "_focus_journal_poll",
                        lambda acc, since, budget_s=0.5: ([], None))

    with best_effort_operation("act", action_type="focus"):
        assert _helpers._component_grab_focus(_Acc()) is False

    record = _records(journal)[0]
    assert record["outcome"] == "both_attempts_exhausted"
    assert record["gir_attempted"] is True and record["gir_result"] is False
    assert "AttributeError" in record["legacy_error"]
    assert record["samples"] == []


def test_two_sessions_sharing_one_client_produce_a_b_a_artifacts(tmp_path):
    """A->B->A through ONE shared client yields A, B, A - never crossed.

    Two earlier designs failed this. A single mutable field on the client
    made A's next call file under B; disabling on conflict cost BOTH
    sessions their evidence. Ownership is claimed per request, so the
    same worker serves both sessions and each artifact lands at home.
    """
    from src.platform.a11y_client import A11yClient, focus_journal_owner

    shared = A11yClient()
    lane_a = str(tmp_path / "lane-a" / "focus-journal.jsonl")
    lane_b = str(tmp_path / "lane-b" / "focus-journal.jsonl")
    # Whichever session constructed first leaves its default behind.
    shared.set_focus_journal(lane_a)

    stamped: list[object] = []
    for owner in (lane_a, lane_b, lane_a):
        # Exactly what DesktopSession.process wraps every command in.
        with focus_journal_owner(owner):
            stamped.append(shared._request_focus_journal())

    assert stamped == [lane_a, lane_b, lane_a]


def test_request_envelope_carries_the_calling_sessions_journal(tmp_path):
    """The stamp on the wire follows the caller, not the client's default."""
    from src.platform.a11y_client import A11yClient, focus_journal_owner

    client = A11yClient()
    client.set_focus_journal(str(tmp_path / "default" / "focus-journal.jsonl"))
    caller = str(tmp_path / "lane-b" / "focus-journal.jsonl")

    def envelope() -> dict[str, object]:
        request: dict[str, object] = {"id": "1", "op": "health"}
        owner = client._request_focus_journal()
        if owner:
            request["focus_journal"] = owner
        return request

    with focus_journal_owner(caller):
        assert envelope()["focus_journal"] == caller
    # Outside any claim the default still applies, so single-session
    # callers that bypass `process` keep their evidence.
    assert envelope()["focus_journal"].endswith("default/focus-journal.jsonl")


def test_binding_a_journal_never_restarts_a_shared_worker(monkeypatch):
    """Rebinding is not a worker lifecycle event.

    A restart would have killed a worker a concurrent session is driving,
    which is a behaviour change smuggled in as diagnostics.
    """
    from src.platform.a11y_client import A11yClient

    client = A11yClient()
    restarted: list[int] = []
    monkeypatch.setattr(client, "_restart_locked",
                        lambda: restarted.append(1))

    class _Live:
        @staticmethod
        def poll():
            return None

    client._proc = _Live()  # type: ignore
    client.set_focus_journal("/tmp/lane-a/focus-journal.jsonl")
    client.set_focus_journal("/tmp/lane-b/focus-journal.jsonl")

    assert restarted == []
    # The destination is never pushed into the worker's environment, or the
    # first spawner would own every later session's evidence.
    assert "VTCU_FOCUS_JOURNAL" not in client._extra_env


def test_concurrent_sessions_cannot_cross_journal_claims():
    """Overlapping callers, one worker: a claim never leaks across threads.

    The wire itself is serialized - `A11yClient._call` holds the client's
    RLock for the whole RPC - but CALLERS overlap freely and contend on
    that lock, so the claim must be resolved per caller, not per client.
    It is: ownership is a ContextVar, and a context is per thread, so a
    session blocked on the lock still stamps its own destination when it
    proceeds. This forces genuine overlap with a barrier rather than
    asserting the invariant on paper.
    """
    import threading

    from src.platform.a11y_client import A11yClient, focus_journal_owner

    client = A11yClient()
    client.set_focus_journal("/tmp/default/focus-journal.jsonl")
    lanes = {"A": "/tmp/lane-a/focus-journal.jsonl",
             "B": "/tmp/lane-b/focus-journal.jsonl"}
    start = threading.Barrier(len(lanes))
    seen: dict[str, set[str | None]] = {name: set() for name in lanes}

    def drive(name: str) -> None:
        with focus_journal_owner(lanes[name]):
            start.wait(timeout=5)
            for _ in range(200):
                # Resolved exactly where `_call_once` resolves it: inside
                # the calling thread, while the shared client is in use.
                with client._lock:
                    seen[name].add(client._request_focus_journal())

    threads = [threading.Thread(target=drive, args=(name,)) for name in lanes]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert seen == {"A": {lanes["A"]}, "B": {lanes["B"]}}


# NOTE: this pins the claim-resolution invariant only - it issues no RPC and
# starts no worker. The end-to-end property (two sessions, one shared worker,
# concurrent real `DesktopSession.process` failures, each journal holding only
# its own records) is proved live; it needs a desktop and so is not
# reproducible in this suite.
