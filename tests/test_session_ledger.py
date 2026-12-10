"""Tests for the task ledger's truthfulness contract.

The ledger is the one projection that speaks in the *caller's* frame of
reference, so its failure mode is not a crash but a lie: recording an
unproven claim as established, staying silent while a driver thrashes, or
costing response bytes in sessions that never asked for it. Each test here
defends one of those properties.
"""

from __future__ import annotations

import json

import pytest

from src.session_dispatch import _dispatch_goal
from src.session_ledger import STUCK_THRESHOLD, TaskLedger
from src.script.schema import ScriptError


def _record(
    ledger: TaskLedger,
    command: str,
    request: dict[str, object] | None = None,
    response: dict[str, object] | None = None,
    *,
    revision_before: int = 1,
    revision_after: int = 1,
) -> None:
    ledger.record(
        command,
        request or {},
        response or {"status": "ok"},
        revision_before=revision_before,
        revision_after=revision_after,
    )


class _FakeSession:
    """The minimum surface ``_dispatch_goal`` touches."""

    def __init__(self) -> None:
        self.ledger = TaskLedger()
        self._scene_revision = 7


def test_ledger_is_silent_until_a_goal_is_declared() -> None:
    """An undeclared session must pay zero response bytes.

    A perfect drive already costs 4770 B/call against a 5000 B gate, so a
    ledger that published unasked would blow the budget on a clean run.
    """
    ledger = TaskLedger()
    assert ledger.snapshot() is None
    _record(ledger, "act", {"action": {"type": "click", "name": "Save"}}, {"status": "ok", "outcome": "applied"})
    assert ledger.snapshot() is None, "recording must not arm an undeclared ledger"


def test_declaring_a_goal_arms_the_ledger_and_echoes_the_goal_verbatim() -> None:
    ledger = TaskLedger()
    ledger.declare("save a byte-exact copy as 11:30-note.txt, then reopen it", revision=3)
    snapshot = ledger.snapshot()
    assert snapshot is not None
    assert snapshot["goal"] == "save a byte-exact copy as 11:30-note.txt, then reopen it"
    assert snapshot["calls_since_goal"] == 0


def test_only_tool_proven_outcomes_become_established() -> None:
    """The ledger must never launder a caller's claim into evidence."""
    ledger = TaskLedger()
    ledger.declare("replace the document text", revision=1)

    # An unverified mutation: dispatched, but its own receipt withholds.
    _record(
        ledger,
        "act",
        {"action": {"type": "press_key", "key": "ctrl+shift+s"}},
        {"status": "ok", "outcome": "unknown", "dispatched": True},
    )
    snapshot = ledger.snapshot()
    assert snapshot is not None
    assert "established" not in snapshot
    assert snapshot["unverified"] == ["act press_key 'ctrl+shift+s': unknown"]

    # A proven mutation: the receipt itself says applied.
    _record(
        ledger,
        "type",
        {"target": "tree:edit", "text": "body"},
        {"status": "ok", "outcome": "applied"},
    )
    snapshot = ledger.snapshot()
    assert snapshot is not None
    assert snapshot["established"] == ["type tree:edit: applied"]
    # The uncertain entry is history and must survive a later success.
    assert snapshot["unverified"] == ["act press_key 'ctrl+shift+s': unknown"]

def test_transactional_entry_proves_itself_by_readback() -> None:
    """``type`` publishes no top-level outcome; its proof is enter.verified.

    Found live, not in unit tests: a successful transactional entry against
    the fixture returned ``{"status": "ok"}`` and nothing else, so a ledger
    reading only ``outcome`` recorded nothing for the single most reliable
    path in the tool.
    """
    ledger = TaskLedger()
    ledger.declare("write proof into the input", revision=1)
    _record(
        ledger,
        "type",
        {"query": {"name": "Fixture input", "role": "edit"}, "text": "proof"},
        {"status": "ok", "enter": {"verified": True, "readback": "proof"}},
        revision_before=4,
        revision_after=5,
    )
    snapshot = ledger.snapshot()
    assert snapshot is not None
    assert snapshot["established"] == ["type 'Fixture input': verified by readback"]
    assert snapshot["last_action"]["proved"] == "verified by readback"


def test_unverified_readback_establishes_nothing() -> None:
    """``enter.verified: False`` is the tool withholding proof, not granting it."""
    ledger = TaskLedger()
    ledger.declare("write proof into the input", revision=1)
    _record(
        ledger,
        "type",
        {"query": {"name": "Fixture input", "role": "edit"}},
        {"status": "ok", "enter": {"verified": False}},
    )
    assert "established" not in (ledger.snapshot() or {})


def test_explicit_postcondition_counts_as_proof() -> None:
    ledger = TaskLedger()
    ledger.declare("toggle the feature", revision=1)
    _record(
        ledger,
        "act",
        {"action": {"type": "toggle", "name": "Feature toggle"}},
        {"status": "ok", "postcondition": {"verified": True}},
    )
    assert (ledger.snapshot() or {})["established"] == [
        "act toggle 'Feature toggle': postcondition verified"
    ]


def test_reads_never_establish_world_state() -> None:
    """Resolving a target is not a change to the world.

    Recording a successful ``find`` as an established fact is how a ledger
    starts claiming progress it did not make.
    """
    ledger = TaskLedger()
    ledger.declare("open the save dialog", revision=1)
    for command in ("find", "brief", "observe", "ancestor_path", "navigation_route"):
        _record(ledger, command, {"query": {"name": "Save"}}, {"status": "ok"})
    snapshot = ledger.snapshot()
    assert snapshot is not None
    assert "established" not in snapshot
    assert snapshot["calls_since_goal"] == 5


def test_last_action_reports_effect_not_screen_contents() -> None:
    ledger = TaskLedger()
    ledger.declare("press save", revision=41)
    _record(
        ledger,
        "act",
        {"action": {"type": "click_target", "query": {"name": "Save"}}},
        {
            "status": "ok",
            "outcome": "applied",
            "dispatched": True,
            "effects": {"counts": {"structural": 2, "text": 1}},
        },
        revision_before=41,
        revision_after=42,
    )
    snapshot = ledger.snapshot()
    assert snapshot is not None
    action = snapshot["last_action"]
    assert action["command"] == "act"
    assert action["aimed_at"] == "click_target 'Save'"
    assert action["outcome"] == "applied"
    assert action["changed_scene"] is True
    assert action["revision"] == "41->42"
    assert action["causal_events"] == 3


def test_stuck_is_named_only_after_repeated_no_progress_mutations() -> None:
    """A driver cannot see its own thrashing; the session can."""
    ledger = TaskLedger()
    ledger.declare("click the save button", revision=5)
    for _ in range(STUCK_THRESHOLD - 1):
        _record(
            ledger,
            "act",
            {"action": {"type": "click", "name": "Save"}},
            {"status": "ok", "outcome": "not_applied", "dispatched": False},
        )
    snapshot = ledger.snapshot()
    assert snapshot is not None
    assert "stuck" not in snapshot, "slow progress is not thrashing"

    _record(
        ledger,
        "act",
        {"action": {"type": "click", "name": "Save"}},
        {"status": "ok", "outcome": "not_applied", "dispatched": False},
    )
    snapshot = ledger.snapshot()
    assert snapshot is not None
    assert snapshot["stuck"]["mutations_without_progress"] == STUCK_THRESHOLD
    assert "navigation_route" in snapshot["stuck"]["note"]


def test_progress_clears_the_stuck_streak() -> None:
    ledger = TaskLedger()
    ledger.declare("click the save button", revision=5)
    for _ in range(STUCK_THRESHOLD):
        _record(ledger, "act", {"action": {"type": "click"}}, {"status": "ok", "outcome": "not_applied"})
    assert (ledger.snapshot() or {}).get("stuck") is not None
    _record(
        ledger,
        "act",
        {"action": {"type": "click", "name": "Save"}},
        {"status": "ok", "outcome": "applied"},
        revision_before=5,
        revision_after=6,
    )
    assert "stuck" not in (ledger.snapshot() or {})


def test_an_applied_action_that_moved_nothing_is_not_progress() -> None:
    """The live gap. Found by measurement, not by unit reasoning: an armed
    lane ran four consecutive `act` calls that all came back
    ``status: ok, outcome: applied`` with ``changed_scene: false`` and
    ``causal_events: 0``, and `stuck` never fired in 56 armed responses.
    Every test here used
    ``not_applied``, so nothing covered the case where the tool cheerfully
    reports success for an action that did nothing to the world — which is
    the thrash the streak exists to name.
    """
    ledger = TaskLedger()
    ledger.declare("reopen the saved copy", revision=997)
    for _ in range(STUCK_THRESHOLD):
        _record(
            ledger,
            "act",
            {"action": {"type": "click_target", "name": "revised-note.txt"}},
            {"status": "ok", "outcome": "applied", "effects": {"counts": {}}},
            revision_before=997,
            revision_after=997,
        )
    snapshot = ledger.snapshot()
    assert snapshot is not None
    assert snapshot["stuck"]["mutations_without_progress"] == STUCK_THRESHOLD


def test_an_unknown_event_count_still_trusts_the_tools_own_proof() -> None:
    """The other half: silence about effects must not invent thrashing."""
    ledger = TaskLedger()
    ledger.declare("reopen the saved copy", revision=997)
    for _ in range(STUCK_THRESHOLD + 1):
        _record(
            ledger,
            "act",
            {"action": {"type": "click_target", "name": "revised-note.txt"}},
            {"status": "ok", "outcome": "applied"},
            revision_before=997,
            revision_after=997,
        )
    assert "stuck" not in (ledger.snapshot() or {})


def test_a_scene_change_alone_counts_as_progress() -> None:
    """An unverified mutation that moved the world is not thrashing."""
    ledger = TaskLedger()
    ledger.declare("open the menu", revision=1)
    for index in range(STUCK_THRESHOLD + 1):
        _record(
            ledger,
            "act",
            {"action": {"type": "click", "name": "Main Menu"}},
            {"status": "ok", "outcome": "unknown"},
            revision_before=index + 1,
            revision_after=index + 2,
        )
    assert "stuck" not in (ledger.snapshot() or {})


def test_attach_records_the_identity_the_provider_returned() -> None:
    ledger = TaskLedger()
    ledger.declare("attach to the editor", revision=1)
    _record(
        ledger,
        "attach",
        {"platform": "wslg", "title": "notes.txt"},
        {"status": "ok", "window": {"title": "notes.txt", "window_id": 6291461}},
    )
    assert (ledger.snapshot() or {})["established"] == ["attached to notes.txt (native 6291461)"]


def test_attach_without_a_native_window_id_says_so() -> None:
    """A native Wayland attachment has no X11 id; the ledger must not imply one."""
    ledger = TaskLedger()
    ledger.declare("attach to the portal dialog", revision=1)
    _record(
        ledger,
        "attach",
        {"title": "Pick Files"},
        {"status": "ok", "window": {"title": "Pick Files", "window_id": None, "pid": 428221}},
    )
    entry = (ledger.snapshot() or {})["established"][0]
    assert "no native window id" in entry
    assert "428221" in entry


def test_entries_are_bounded_and_keep_the_most_recent() -> None:
    ledger = TaskLedger()
    ledger.declare("do many things", revision=1)
    for index in range(20):
        _record(
            ledger,
            "type",
            {"target": f"field-{index}"},
            {"status": "ok", "outcome": "applied"},
        )
    established = (ledger.snapshot() or {})["established"]
    assert len(established) == 8
    assert established[-1] == "type field-19: applied"
    assert established[0] == "type field-12: applied"


def test_ledger_stays_within_its_byte_budget_when_fully_loaded() -> None:
    """The ledger rides on every armed response, so it is budgeted.

    The measured floor is 4770 B/call against a 5000 B gate: a projection
    that could add a kilobyte would turn a clean drive into a failure.
    """
    ledger = TaskLedger()
    ledger.declare("x" * 400, revision=1)
    for _ in range(20):
        _record(
            ledger,
            "act",
            {"action": {"type": "click_target", "name": "y" * 300}},
            {"status": "ok", "outcome": "ambiguous"},
        )
    encoded = json.dumps(ledger.snapshot(), ensure_ascii=False)
    assert len(encoded.encode("utf-8")) < 2048, f"ledger grew to {len(encoded)} chars"


def test_declaring_a_new_goal_resets_prior_progress() -> None:
    """A new goal is a new task; carrying old facts forward would mislead."""
    ledger = TaskLedger()
    ledger.declare("first task", revision=1)
    _record(ledger, "type", {"target": "a"}, {"status": "ok", "outcome": "applied"})
    ledger.declare("second task", revision=9)
    snapshot = ledger.snapshot()
    assert snapshot is not None
    assert snapshot["goal"] == "second task"
    assert "established" not in snapshot
    assert "last_action" not in snapshot
    assert snapshot["calls_since_goal"] == 0


def test_goal_command_declares_reads_and_clears() -> None:
    session = _FakeSession()

    assert _dispatch_goal(session, {}) == {"status": "ok", "goal": None, "declared": False}

    declared = _dispatch_goal(session, {"goal": "reopen the saved copy"})
    assert declared == {"status": "ok", "goal": "reopen the saved copy", "declared": True}
    assert _dispatch_goal(session, {})["goal"] == "reopen the saved copy"

    cleared = _dispatch_goal(session, {"clear": True})
    assert cleared == {"status": "ok", "goal": None, "declared": False}
    assert session.ledger.snapshot() is None


def test_goal_command_refuses_an_empty_declaration() -> None:
    """Arming the ledger with nothing to aim at is a caller error, not a default."""
    session = _FakeSession()
    with pytest.raises(ScriptError) as excinfo:
        _dispatch_goal(session, {"goal": "   "})
    assert "clear" in str(excinfo.value)
    assert session.ledger.armed is False


def test_the_goal_call_itself_is_not_counted_as_task_progress() -> None:
    ledger = TaskLedger()
    ledger.declare("some goal", revision=1)
    _record(ledger, "goal", {"goal": "some goal"}, {"status": "ok"})
    assert (ledger.snapshot() or {})["calls_since_goal"] == 0
