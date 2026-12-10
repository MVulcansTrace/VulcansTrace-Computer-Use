"""A close is single-shot: its own outcome is the only evidence.

The Linux backend's ``close_window`` returns ``None`` only when removal of the
selected XID was confirmed, and otherwise raises :class:`InputError` typed
``not_applied`` (no request released) or ``unknown`` (may have been released,
removal unconfirmed). These tests pin the session/executor half of that
contract without a live display:

* an unresolved close is never resolved by an inventory, a postcondition or a
  toplevel diff (the same disappearance can be another actor's);
* it is never replayed, never recovered by dismissing another window, and no
  later scripted/plan step acts over it;
* the visit that precedes a close-bearing dismissal stays recorded as applied
  auxiliary activity, so a request the backend proved it never sent still
  reads ``not_applied``;
* a proven pre-send refusal keeps the ordinary handling (a script's
  ``required`` rule, another dialog's dismissal).

The recover cases build the smallest mixin sessions that reach the real code
paths, and run one of them with no grant at all: the block must hold on the
operation's own account, not only through the authority latch.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import pytest

from src.platform import authority
from src.platform.contracts import InputError
from src.platform.dispatch_scope import mark, request_scope
from src.script.executor import Executor
from src.script.schema import is_close_action
from src.session import DesktopSession
from src.session_act import SessionActMixin
from src.session_authority import admit_standalone
from src.session_common import (
    _SessionTraceLogger,
    close_single_shot,
    note_uncertain_close,
    uncertain_close_block,
)
from src.session_exact_binding import SessionExactBindingMixin
from tests.test_session import FakeBackend, _session

UNKNOWN_CLOSE = "Close was dispatched, but removal of window 0x9 was not confirmed"
NOT_SENT_CLOSE = "The attached window 0x9 could not be verified as live; no close was dispatched"


@pytest.fixture(autouse=True)
def _no_ocr(monkeypatch):
    """Observation in these tests never reaches a provider or a model."""
    monkeypatch.setattr("src.vision.ocr.list_text", lambda *a, **k: [])


# -- vocabulary -------------------------------------------------------------


def test_close_classification_is_exact_and_narrow() -> None:
    assert is_close_action({"type": "close_window"})
    assert is_close_action({"type": "close_app"})
    assert is_close_action({"type": "dismiss_dialog", "close": True})
    assert is_close_action({"type": "dismiss", "close": True})
    # The Escape form addresses a surface that still exists.
    assert not is_close_action({"type": "dismiss_dialog", "key": "Escape"})
    assert not is_close_action({"type": "dismiss", "close": False})
    # A mistyped type is refused by validation, never read as a close.
    assert not is_close_action({"type": "close_windw"})
    assert not is_close_action({"type": "press_key", "close": True})


# -- the script engine ------------------------------------------------------


class _ScriptBackend:
    """Records what a script reaches; no display, no provider replies."""

    def __init__(self, close_error: Optional[BaseException] = None) -> None:
        self.calls: List[Any] = []
        self.close_error = close_error

    def close_window(self) -> None:
        self.calls.append("close_window")
        if self.close_error is not None:
            raise self.close_error

    def type_text(self, text: str = "") -> str:
        self.calls.append(("type_text", text))
        return "fake_type_text"

    def click(self, **selector: Any) -> str:
        self.calls.append(("click", selector))
        return "fake_click"

    def screenshot_region(self, bbox: Any = None) -> None:
        return None

    def snapshot_tree(self) -> Dict[str, Any]:
        return {"controls": []}

    def get_window_info(self) -> Dict[str, Any]:
        return {"window_id": "0x9"}


def _executor(tmp_path, backend: _ScriptBackend, actions: List[Dict[str, Any]]):
    logger = _SessionTraceLogger(output=str(tmp_path / "trace.jsonl"))
    executor = Executor(
        {"failure_dir": str(tmp_path / "failures"), "actions": actions},
        logger,
    )
    executor._backend = backend
    return executor, logger


@pytest.mark.parametrize("required", [True, False], ids=["required", "optional"])
def test_an_unresolved_close_stops_the_script_before_the_next_action(
    tmp_path, required
) -> None:
    backend = _ScriptBackend(InputError(UNKNOWN_CLOSE, outcome="unknown"))
    executor, _logger = _executor(
        tmp_path,
        backend,
        [
            {"type": "close_window", "required": required},
            {"type": "type_text", "text": "yes"},
        ],
    )

    assert executor.run() is False
    # Nothing was typed into whatever took focus after the close - not even
    # when the failing action was marked optional: its outcome, not the
    # script's `required` rule, is what makes the rest unsafe.
    assert backend.calls == ["close_window"]
    meta = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert meta["action"] == "meta"
    assert meta["stopped_at"] == 0
    assert meta["stopped_action"] == "close_window"
    assert meta["remaining"] == 1
    assert meta["all_passed"] is False


def test_a_proven_not_sent_close_keeps_the_scripts_ordinary_handling(tmp_path) -> None:
    backend = _ScriptBackend(InputError(NOT_SENT_CLOSE))  # outcome: not_applied
    executor, _logger = _executor(
        tmp_path,
        backend,
        [{"type": "close_window"}, {"type": "type_text", "text": "next"}],
    )

    assert executor.run() is False  # the action failed
    assert backend.calls == ["close_window", ("type_text", "next")]
    meta = json.loads((tmp_path / "trace.jsonl").read_text().splitlines()[-1])
    assert "stopped_at" not in meta


class _VisitBackend(_ScriptBackend):
    """A dismissal visit that crosses the dispatch boundary, then a close."""

    def switch_window(self, **selector: Any) -> str:
        self.calls.append(("switch_window", selector.get("window_id")))
        mark()  # the activation really happened
        return "fake_window"


def test_the_dismiss_visit_is_auxiliary_and_does_not_upgrade_a_not_sent_close(
    tmp_path,
) -> None:
    backend = _VisitBackend(InputError(NOT_SENT_CLOSE))
    executor, logger = _executor(
        tmp_path,
        backend,
        [{"type": "dismiss_dialog", "window_id": "0x9", "close": True}],
    )

    with request_scope() as scope:
        assert executor._run_one(executor.script["actions"][0], 0) is False
        evidence = scope.evidence()

    # The visit is preserved as applied auxiliary activity ...
    assert evidence.auxiliary is True
    # ... and the requested mutation - a close the backend proved it never
    # sent - is still a clean non-dispatch, not `unknown`.
    assert evidence.primary is False
    assert logger.last_entry["outcome"] == "not_applied"
    assert backend.calls == [("switch_window", "0x9"), "close_window"]


# -- act --------------------------------------------------------------------


def _log_failure(
    session: DesktopSession, *, outcome: str, action_type: str = "close_window"
):
    def fake_run_one(_action: Dict[str, Any], _index: int) -> bool:
        session.logger.log(
            action=action_type,
            status="error",
            outcome=outcome,
            error="dispatch may have applied",
        )
        return False

    return fake_run_one


def test_a_failed_close_is_never_resolved_by_inventory_or_postcondition(
    tmp_path, monkeypatch
) -> None:
    session = _session(tmp_path, FakeBackend())
    settled: List[str] = []
    monkeypatch.setattr(
        session,
        "_promote_proven_unknown_outcome",
        lambda *a, **k: settled.append("postcondition") or False,
    )
    monkeypatch.setattr(
        session,
        "_reconcile_lost_ack_against_toplevels",
        lambda *a, **k: settled.append("toplevel") or False,
    )
    monkeypatch.setattr(
        session.executor,
        "_run_one",
        _log_failure(session, outcome="unknown"),
    )

    result = session.act({"type": "close_window"}, observe=False, settle=0)

    # Neither an unmet postcondition nor a toplevel change can attribute a
    # removal to this request; the outcome stays unknown.
    assert settled == []
    assert result["outcome"] == "unknown"
    assert result["retry_allowed"] is False
    assert result["replay_suppressed_reason"].startswith("a close request is single-shot")
    assert result["next"]["command"] == "windows"
    session.close()


def test_an_ordinary_action_keeps_its_inventory_reconciliation(
    tmp_path, monkeypatch
) -> None:
    session = _session(tmp_path, FakeBackend())
    settled: List[str] = []
    monkeypatch.setattr(
        session,
        "_reconcile_lost_ack_against_toplevels",
        lambda *a, **k: settled.append("toplevel") or False,
    )
    monkeypatch.setattr(
        session.executor,
        "_run_one",
        _log_failure(session, outcome="unknown", action_type="press_key"),
    )

    result = session.act({"type": "press_key", "key": "Escape"}, observe=False, settle=0)

    # Only a close is exempt: an ordinary action keeps the existing lost-ack
    # reconciliation path (which here declines to prove anything).
    assert settled == ["toplevel"]
    assert result["outcome"] == "unknown"
    session.close()


@pytest.mark.parametrize("outcome", ["not_applied", "unknown"])
def test_act_retry_never_recovers_or_replays_a_close(tmp_path, outcome) -> None:
    session = _session(tmp_path, FakeBackend())
    dispatches: List[Dict[str, Any]] = []
    recoveries: List[Dict[str, Any]] = []
    observations: List[str] = []
    error = NOT_SENT_CLOSE if outcome == "not_applied" else UNKNOWN_CLOSE
    session._act_once = lambda action, **kwargs: dispatches.append(action) or {
        "status": "error",
        "outcome": outcome,
        "error": error,
    }
    session.recover = lambda **kwargs: recoveries.append(kwargs) or {"recovered": True}
    session._reconcile_unknown_outcome = (
        lambda result, **kwargs: observations.append("reconcile")
    )

    result = session.act(
        {"type": "close_window"},
        retry={"max": 2, "recover": True},
        settle=0,
    )

    assert len(dispatches) == 1
    assert recoveries == []
    assert observations == []
    assert result["retries"] == 0
    assert result["attempts"][0]["replay_suppressed"] is True
    assert result["attempts"][0]["replay_suppressed_reason"].startswith(
        "a close request is single-shot"
    )
    session.close()


def test_act_does_not_replay_after_recovery_left_the_operation_unresolved(
    tmp_path,
) -> None:
    session = _session(tmp_path, FakeBackend())
    dispatches: List[Dict[str, Any]] = []
    session._act_once = lambda action, **kwargs: dispatches.append(action) or {
        "status": "error",
        "outcome": "not_applied",
        "error": "target blocked before dispatch",
    }
    # The recovery dismissed a dialog with a close whose outcome is unknown.
    session.recover = lambda **kwargs: {
        "recovered": False,
        "dismissed": 0,
        "remaining": [],
        "outcome": "unknown",
    }

    result = session.act(
        {"type": "press_key", "key": "Escape"},
        retry={"max": 3, "recover": True},
        settle=0,
    )

    assert len(dispatches) == 1
    assert result["attempts"][0]["replay_suppressed"] is True
    assert "recovery left the operation unresolved" in (
        result["attempts"][0]["replay_suppressed_reason"]
    )
    session.close()


# -- recover(close=True) ----------------------------------------------------


def _recover_close(*, first: str, grant: bool):
    """Recover two unexpected dialogs with ``close=True``.

    ``first`` is how the first close answers: ``"ok"`` (confirmed removal),
    ``"not_applied"`` (typed pre-send refusal) or ``"unknown"`` (released,
    removal unconfirmed). Later closes succeed.
    """

    class _Backend:
        def __init__(self) -> None:
            self.calls: List[List[Any]] = []
            self.current = "A"
            self.dialogs = ["D1", "D2"]
            self.closes = 0
            self.binding = {"_window_id": "A"}

        def list_windows(self) -> List[Dict[str, Any]]:
            return [
                {"title": title, "window_id": title, "role": "dialog"}
                for title in self.dialogs
            ]

        def _snapshot_binding(self) -> Dict[str, Any]:
            return dict(self.binding)

        def _restore_binding(self, snapshot: Dict[str, Any]) -> None:
            self.calls.append(["restore_binding", snapshot.get("_window_id")])

        def switch_window(self, window_id: Any) -> str:
            self.current = str(window_id)
            self.calls.append(["switch", self.current])
            return "fake_window"

        def close_window(self) -> None:
            self.closes += 1
            self.calls.append(["close", self.current])
            if self.closes == 1 and first == "unknown":
                raise InputError(
                    f"Close was dispatched, but removal of window {self.current} "
                    "was not confirmed",
                    outcome="unknown",
                )
            if self.closes == 1 and first == "not_applied":
                raise InputError(
                    f"The attached window {self.current} could not be verified "
                    "as live; no close was dispatched"
                )
            self.dialogs.remove(self.current)

        def get_window_info(self) -> Dict[str, Any]:
            return {"window_id": "A", "title": "Anchor"}

        def native_window_liveness(self, xid: Any) -> str:
            return "live"

    class _Session(SessionActMixin, SessionExactBindingMixin):
        def __init__(self) -> None:
            self.backend = _Backend()
            self.scene, self.known_windows = {}, {}

        def _current_window(self) -> Dict[str, Any]:
            return {"window_id": "A", "title": "Anchor"}

        def _sync_active_window(self) -> None:
            pass

        def _attached_toplevel_inventory(self) -> List[Dict[str, Any]]:
            return []

        def _reconcile_windows(self, windows: Any) -> None:
            pass

        def _recover_observation(self, verbosity: Any) -> Dict[str, Any]:
            return {"dialogs": []}

        def _record_event(self, event: Any) -> None:
            pass

    session = _Session()
    if not grant:
        response = session.recover(close=True)
        return {"calls": session.backend.calls, "response": response}

    operation = admit_standalone(
        "recover",
        {"command": "recover", "mode": "best_effort"},
        authority.GrantLedger(),
    )
    with request_scope():
        with authority.executing(operation.context):
            response = session.recover(close=True)
        response = operation.attach(response)
    return {"calls": session.backend.calls, "response": response}


@pytest.mark.parametrize("grant", [False, True], ids=["direct", "granted"])
def test_an_unknown_close_ends_recover_without_another_effect(grant) -> None:
    row = _recover_close(first="unknown", grant=grant)
    calls, result = row["calls"], row["response"]

    # One dialog was switched to and its close released; nothing else ran.
    assert calls == [["switch", "D1"], ["close", "D1"]]
    assert ["switch", "D2"] not in calls and ["close", "D2"] not in calls
    # No re-anchor activation, no binding juggling on the way out.
    assert ["switch", "A"] not in calls

    first, second = result["dialogs"]
    assert first["close_outcome"] == "unknown"
    assert first["method"] is None
    assert first["dismissed"] is False
    assert second["attempted"] is False
    assert not second.get("method")
    if grant:
        # The sink's uncertainty latched the operation; the step names that.
        assert "mutation-terminal" in second["error"]
    else:
        # No grant: the operation's own close memory blocks it.
        assert "close request may have reached" in second["error"]
    assert result["outcome"] == "unknown"
    assert result["unresolved"].startswith("recover: close_window")
    assert result["recovered"] is False
    if grant:
        # The close's uncertainty is the operation's: the receipt never says
        # the requested mutation completed.
        assert result["authorization"]["requested_mutation_applied"] is not True


@pytest.mark.parametrize("grant", [False, True], ids=["direct", "granted"])
def test_a_not_sent_close_still_lets_the_next_dialog_go(grant) -> None:
    row = _recover_close(first="not_applied", grant=grant)
    calls, result = row["calls"], row["response"]

    assert calls[:2] == [["switch", "D1"], ["close", "D1"]]
    assert ["switch", "D2"] in calls and ["close", "D2"] in calls

    first, second = result["dialogs"]
    assert first["close_outcome"] == "not_applied"
    assert first["method"] is None
    assert first["dismissed"] is False
    assert second["method"] == "close_window"
    assert second["dismissed"] is True
    # A proven non-dispatch is not an operation-level uncertainty.
    assert "outcome" not in result
    session_remaining = [entry["window_id"] for entry in result["remaining"]]
    assert session_remaining == ["D1"]
    if grant:
        # The operation claims no completion for a request whose own close was
        # proven not sent - later dismissal activity cannot upgrade it.
        assert result["authorization"]["requested_mutation_applied"] is not True


def test_a_confirmed_close_still_reanchors_and_counts_as_dismissed() -> None:
    row = _recover_close(first="ok", grant=False)
    calls, result = row["calls"], row["response"]

    assert ["close", "D1"] in calls and ["close", "D2"] in calls
    assert ["switch", "A"] in calls  # re-anchor after a confirmed close
    assert result["recovered"] is True
    assert result["dismissed"] == 2
    assert all(entry["method"] == "close_window" for entry in result["dialogs"])
    assert "outcome" not in result


# -- perform ----------------------------------------------------------------


def _perform_session(tmp_path) -> DesktopSession:
    session = DesktopSession(FakeBackend(), tmp_path / "p", settle=0, annotate=False)
    session._record_event = lambda *a, **k: None
    return session


@pytest.mark.parametrize(
    ("status", "outcome"),
    [("failed", "not_applied"), ("unknown", "unknown")],
)
def test_perform_never_branches_or_replays_a_close_step(
    tmp_path, status, outcome
) -> None:
    session = _perform_session(tmp_path)
    calls: List[Dict[str, Any]] = []

    def fake_act_once(action, **kwargs):
        calls.append(dict(action))
        return {
            "status": "error" if status == "failed" else status,
            "outcome": outcome,
            "error": NOT_SENT_CLOSE,
        }

    session._act_once = fake_act_once
    plan = {
        "steps": [
            {
                "step_id": "close_it",
                "action": {"type": "close_window"},
                "on_error": {
                    "action": {"type": "press_key", "key": "Escape"},
                    "max_retries": 2,
                },
            }
        ]
    }

    result = session.perform(plan)

    assert [call["type"] for call in calls] == ["close_window"]
    assert result["steps"][0]["on_error_suppressed"] == "close_request"
    assert "on_error_attempts" not in result["steps"][0]
    assert result["status"] != "applied"
    session.close()


def test_perform_never_transient_retries_a_close_step(tmp_path) -> None:
    session = _perform_session(tmp_path)
    calls: List[Dict[str, Any]] = []

    def fake_act_once(action, **kwargs):
        calls.append(dict(action))
        # A string that WOULD absorb a transient retry for another action.
        return {
            "status": "error",
            "outcome": "not_applied",
            "error": "a11y worker error during 'backend_call'",
        }

    session._act_once = fake_act_once
    result = session.perform(
        {"steps": [{"step_id": "close_it", "action": {"type": "close_window"}}]}
    )

    assert [call["type"] for call in calls] == ["close_window"]
    assert "transient_retries" not in result["steps"][0]
    assert result["status"] == "failed"
    session.close()


def test_perform_carries_the_dispatches_replay_refusal_into_the_receipt(
    tmp_path,
) -> None:
    session = _perform_session(tmp_path)
    calls: List[Dict[str, Any]] = []

    def fake_act_once(action, **kwargs):
        calls.append(dict(action))
        return {
            "status": "refused",
            "outcome": "not_applied",
            "retry_allowed": False,
            "error": "route_unavailable",
            "refusal": {"code": "route_unavailable", "route": "close_window"},
        }

    session._act_once = fake_act_once
    result = session.perform(
        {
            "steps": [
                {
                    "step_id": "click_it",
                    "action": {"type": "click", "name": "Open"},
                    "on_error": {"action": {"type": "press_key", "key": "Escape"}},
                }
            ]
        }
    )

    # A refusal the attachment cannot have again neither branches nor retries.
    assert [call["type"] for call in calls] == ["click"]
    assert result["steps"][0]["retry_allowed"] is False
    assert "on_error_attempts" not in result["steps"][0]
    session.close()


# -- no dialog button/Escape substituted for a close ------------------------


def _recover_xid_less(*, close: bool):
    """One native (XID-less, ``attach``-carrying) dialog, and a recorder."""

    class _Backend:
        def __init__(self) -> None:
            self.calls: List[List[Any]] = []
            self.binding = {"_window_id": "A"}

        def list_windows(self) -> List[Dict[str, Any]]:
            return [
                {
                    "title": "Save Changes?",
                    "window_id": None,
                    "role": "dialog",
                    "attach": {
                        "title": "Save Changes?",
                        "pid": 7,
                        "atspi_root": 0,
                        "atspi_path": [0],
                    },
                }
            ]

        def _snapshot_binding(self) -> Dict[str, Any]:
            return dict(self.binding)

        def _restore_binding(self, snapshot: Dict[str, Any]) -> None:
            self.calls.append(["restore_binding", snapshot.get("_window_id")])

        def find_window(self, **selector: Any) -> None:
            self.calls.append(["find", selector.get("title")])

        def switch_window(self, window_id: Any) -> str:
            # _dismiss_native_dialog re-anchors on the session's window after
            # the dialog dismissal; close=True never reaches this.
            self.calls.append(["switch", str(window_id)])
            return "fake_window"

        def click(self, **selector: Any) -> str:
            self.calls.append(["click", selector.get("name")])
            return "fake_click"

        def get_window_info(self) -> Dict[str, Any]:
            return {"window_id": "A"}

        def native_window_liveness(self, xid: Any) -> str:
            return "live"

    class _Session(SessionActMixin, SessionExactBindingMixin):
        def __init__(self) -> None:
            self.backend = _Backend()
            self.scene, self.known_windows = {}, {}

        def _current_window(self) -> Dict[str, Any]:
            return {"window_id": "A", "title": "Anchor"}

        def _sync_active_window(self) -> None:
            pass

        def _attached_toplevel_inventory(self) -> List[Dict[str, Any]]:
            return []

        def _reconcile_windows(self, windows: Any) -> None:
            pass

        def _recover_observation(self, verbosity: Any) -> Dict[str, Any]:
            return {"dialogs": []}

        def _record_event(self, event: Any) -> None:
            pass

    session = _Session()
    result = session.recover(close=close)
    return result, session.backend.calls


def test_recover_close_refuses_a_windowless_dialog_and_presses_nothing() -> None:
    """close=True names a window; an XID-less row has none, and its own
    Cancel/Close is a prompt input - not the requested close."""
    result, calls = _recover_xid_less(close=True)

    assert calls == []  # no find, no button press, no binding juggling
    (entry,) = result["dialogs"]
    assert entry["attempted"] is False
    assert entry["close_outcome"] == "not_applied"
    assert entry["method"] is None and entry["dismissed"] is False
    assert "no native window to close" in entry["error"]
    assert result["recovered"] is False


def test_recover_without_close_still_dismisses_the_windowless_dialog() -> None:
    """close=False is the ordinary dialog dismissal (mechanical Escape); it
    keeps pressing the dialog's own non-destructive button."""
    result, calls = _recover_xid_less(close=False)

    assert calls == [
        ["find", "Save Changes?"],
        ["click", "Cancel"],
        ["switch", "A"],  # re-anchor; no activation of the dialog remains
    ]
    (entry,) = result["dialogs"]
    assert entry["method"] == "native_click:Cancel:fake_click"
    assert entry["dismissed"] is True
    assert "close_outcome" not in entry


def test_act_never_runs_a_recovery_dismissal_over_an_unresolved_close(
    tmp_path,
) -> None:
    session = _session(tmp_path, FakeBackend())
    dispatches: List[Dict[str, Any]] = []
    recoveries: List[Dict[str, Any]] = []
    session._act_once = lambda action, **kwargs: dispatches.append(action) or {
        "status": "error",
        "outcome": "not_applied",
        "error": "target blocked before dispatch",
    }
    session.recover = lambda **kwargs: recoveries.append(kwargs) or {"recovered": True}

    with close_single_shot():
        note_uncertain_close("act: close_window")
        result = session.act(
            {"type": "press_key", "key": "Escape"},
            # retry.close would otherwise substitute a close for Escape.
            retry={"max": 3, "recover": True, "close": True},
            settle=0,
        )

    assert len(dispatches) == 1 and recoveries == []
    assert result["attempts"][0]["replay_suppressed"] is True
    assert "no recovery dismissal (Escape or close)" in (
        result["attempts"][0]["replay_suppressed_reason"]
    )
    session.close()


def test_the_close_memory_is_scoped_to_one_request(tmp_path) -> None:
    session = _session(tmp_path, FakeBackend())
    with close_single_shot():
        note_uncertain_close("act: close_window")
        assert uncertain_close_block() is not None
        # A new request starts clean; nothing is suppressed beyond its own
        # operation and any latch a sink installs.
        with session._operation_authority("observe", {"command": "observe"}) as operation:
            assert operation is None
            assert uncertain_close_block() is None
        assert uncertain_close_block() is not None
    assert uncertain_close_block() is None
    session.close()


# -- admission --------------------------------------------------------------


class _AbsentBackend:
    def __init__(self) -> None:
        self._window_id = "0x1"
        self.window_id = "0x1"

    def native_window_liveness(self, _xid: Any) -> str:
        return "absent"


def test_close_app_needs_the_selected_surface_too() -> None:
    class _Session(SessionExactBindingMixin):
        def __init__(self) -> None:
            self.backend = _AbsentBackend()
            self.known_windows: Dict[str, Any] = {}

    session = _Session()
    for kind in ("close_window", "close_app"):
        refusal = session._missing_dismissal_target({"type": kind})
        assert refusal is not None, kind
        assert refusal["error"] == "bound_window_absent"
        assert refusal["retry_allowed"] is False
    assert session._missing_dismissal_target({"type": "press_key"}) is None
