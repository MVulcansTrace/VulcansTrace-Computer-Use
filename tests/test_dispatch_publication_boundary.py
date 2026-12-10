"""Publication at the PUBLIC-COMMAND return boundary.

Attempt-level receipts belong to the legs; the result a public mutating
command returns must publish its own request-level verdict. These tests bind
the boundary itself: a composite that assembles its answer above the attempt
layer must not drop an earlier leg's evidence, and a genuine pre-dispatch
refusal must not gain a dispatch fact it cannot support.
"""

from __future__ import annotations

import pytest

from src.platform.dispatch_scope import (
    DispatchLeg,
    current_scope,
    in_dispatch_scope,
    merge_marks,
    merge_verdict,
    publishes_dispatch_verdict,
    request_scope,
)


def _leg(dispatched):
    scope = current_scope()
    assert scope is not None
    scope.record(DispatchLeg(method="probe", dispatched=dispatched))


class _Command:
    """Stands in for a public mutating command's final assembly."""

    def __init__(self, body):
        self._body = body

    @in_dispatch_scope
    @publishes_dispatch_verdict
    def run(self):
        return self._body()


def _run(body):
    return _Command(body).run()


# -- 1-5: every public command's final assembly publishes its verdict --------


def test_act_yes_survives_final_assembly():
    def body():
        _leg(True)
        # The attempt layer already published; assembly must not lose it.
        return {"status": "ok", "dispatched": True}

    assert _run(body)["dispatched"] is True


def test_type_keyboard_fallback_leg_reaches_the_composite():
    def body():
        _leg(True)  # the fallback really pressed keys
        return {"status": "ok", "steps": [{"step": "keyboard"}]}

    result = _run(body)
    assert result["dispatched"] is True, "composite erased an early leg's evidence"


def test_fill_form_early_dispatch_then_later_failure_stays_yes():
    def body():
        _leg(True)
        _leg(False)
        return {"status": "error", "outcome": "unknown"}

    assert _run(body)["dispatched"] is True


def test_recover_preserves_unknown_from_a_dispatched_leg():
    def body():
        _leg(None)
        return {"status": "ok", "recovered": True}

    assert _run(body)["dispatched"] is None


def test_scroll_into_view_publishes_its_scope_verdict():
    def body():
        _leg(True)
        return {"status": "ok", "fully_visible": True}

    assert _run(body)["dispatched"] is True


# -- 6-8: the three-valued answer, and monotonicity -------------------------


def test_unknown_leg_without_yes_publishes_explicit_unknown():
    def body():
        _leg(None)
        _leg(False)
        return {"status": "error"}

    result = _run(body)
    assert "dispatched" in result
    assert result["dispatched"] is None


def test_later_synthetic_failure_cannot_downgrade_an_earlier_yes():
    def body():
        _leg(True)
        return {"status": "error", "dispatched": False}  # a synthetic failure receipt

    assert _run(body)["dispatched"] is True


def test_later_no_cannot_downgrade_an_earlier_unknown():
    def body():
        _leg(None)
        return {"status": "error", "dispatched": False}

    assert _run(body)["dispatched"] is None


# -- 9: genuine early NO paths keep their honest shape ----------------------


def test_genuine_pre_dispatch_refusal_gains_no_dispatch_fact():
    def body():
        # Returns before any leg: popup guard, stale handle, replay token.
        return {"status": "refused", "outcome": "not_applied"}

    result = _run(body)
    assert "dispatched" not in result, "minted an artificial dispatch record"


def test_a_refusal_after_a_real_leg_still_reports_the_leg():
    def body():
        _leg(True)
        return {"status": "refused", "outcome": "not_applied"}

    # Absence is only correct when nothing crossed. Here something did.
    assert _run(body)["dispatched"] is True


# -- attempt versus request slicing -----------------------------------------


def test_a_sibling_commands_verdict_is_not_inherited():
    with request_scope():
        _leg(True)  # an earlier command in the same request dispatched

        def body():
            return {"status": "refused"}

        # The second command reports ITS work, not the request's history.
        assert "dispatched" not in _Command(body).run()


def test_nested_command_publishes_its_own_slice_and_parent_aggregates():
    inner = _Command(lambda: ({"status": "ok"}, _leg(True))[0])

    def outer_body():
        return {"status": "ok", "inner": inner.run()}

    outer = _Command(outer_body).run()
    assert outer["inner"]["dispatched"] is True
    assert outer["dispatched"] is True


# -- 11: worker marks and published payload agree ---------------------------


def test_worker_mark_is_visible_to_a_receipt_reading_the_recorded_slice():
    """Blocker 1: the worker's YES arrives as a merged LEG, not a counter."""
    with request_scope() as scope:
        baseline = len(scope)
        merge_marks(True, method="toggle", origin="atspi_worker")
        sure, unsure = scope.take_marks()
        counted = True if sure > 0 else (None if unsure > 0 else False)
        assert counted is False, "premise: a merged mark bumps no counter"
        # The receipt-level fact must agree with the payload-level one.
        assert merge_verdict(counted, scope.verdict(since=baseline)) is True
        assert scope.verdict() is True


@pytest.mark.parametrize(
    "existing,verdict,expected",
    [
        (False, True, True),
        (True, False, True),
        (None, False, None),
        (False, None, None),
        (True, None, True),
        (False, False, False),
    ],
)
def test_merge_is_monotone(existing, verdict, expected):
    assert merge_verdict(existing, verdict) is expected


# -- 10 and 12: the durable surfaces carry the same three values ------------


class TestDurableRoundTrip:
    """A live response must never know something the durable trace forgets."""

    @pytest.mark.parametrize("verdict", [True, None, False])
    def test_record_error_round_trips_the_dispatch_state(self, tmp_path, verdict):
        from src.runjournal import RunJournalWriter, read_runjournal

        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rid = rj.record_request("act", {})
        with request_scope():
            _leg(verdict)
            rj.record_error(
                rid, "act", "RuntimeError: worker died",
                revision_before=0, revision_after=0, elapsed=0.1,
            )
        rj.finish()
        record = read_runjournal(tmp_path / "rj.jsonl")[2]
        assert "dispatched" in record, "a missing key READS as a known NO"
        assert record["dispatched"] is verdict

    @pytest.mark.parametrize("verdict", [True, None, False])
    def test_response_projection_keeps_the_value_after_composite_publication(
        self, tmp_path, verdict
    ):
        from src.runjournal import RunJournalWriter, read_runjournal

        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rid = rj.record_request("type", {})
        published = _run(lambda: ({"status": "ok"}, _leg(verdict))[0])
        assert published.get("dispatched", False) is verdict
        rj.record_response(
            rid, "type", published,
            revision_before=0, revision_after=1, elapsed=0.1,
        )
        rj.finish()
        proj = read_runjournal(tmp_path / "rj.jsonl")[2]["response_projection"]
        # NO is carried by an explicit false OR by absence; both read as NO.
        # UNKNOWN and YES must survive as values, never collapse to either.
        assert proj.get("dispatched", False) is verdict


# -- the REAL public methods, not a stand-in -------------------------------


class TestRealPublicCommandReturns:
    """Publication asserted on the genuine `SessionActMixin` methods.

    A stand-in proves the decorator; only the real bodies prove that each
    command's own final assembly carries the verdict out. Each command's leg
    is recorded at a point the shipped body genuinely executes - `act` and
    `fill_form` through the real attempt seam `_act_once`, the others at an
    in-body seam they reach - so the assembly under test is the shipped one.
    """

    @staticmethod
    def _session(leg_value, *, seam=None, legs=None):
        from unittest.mock import MagicMock

        from src import session_act as sa

        pending = list(legs or [])

        class _Session(sa.SessionActMixin):
            def __getattr__(self, name):
                if name.startswith("__"):
                    raise AttributeError(name)
                if name == seam:
                    scope = current_scope()
                    assert scope is not None, "the command opened no scope"
                    scope.record(DispatchLeg(method=name, dispatched=leg_value))
                return MagicMock(name=name)

            def _resolve_verbosity(self, verbosity=None):
                return "compact"

            def _act_once(self, action, **kwargs):
                dispatched = pending.pop(0) if pending else leg_value
                scope = current_scope()
                assert scope is not None, "the command opened no scope"
                scope.record(DispatchLeg(method="act_once", dispatched=dispatched))
                return {
                    "status": "ok" if dispatched else "error",
                    "outcome": "applied" if dispatched else "not_applied",
                }

            def _act_succeeded(self, result):
                return result.get("status") == "ok"

            def _missing_dismissal_target(self, action):
                return None  # a click is not a dismissal

        return _Session()

    # command -> (invocation, seam recording the leg)
    CASES = {
        "act": (lambda s: s.act({"type": "click", "name": "X"}), None),
        # Early seam: `type`'s query resolution, which runs before its entry
        # and submit stages. Named for what it is - an early leg - not for a
        # fallback this harness does not drive.
        "type": (
            lambda s: s.type(query={"name": "Entry"}, text="x"),
            "_update_topology_guard",
        ),
        "fill_form": (lambda s: s.fill_form(fields={"A": "x"}), "_record_event"),
        "recover": (lambda s: s.recover(), "_sync_active_window"),
        "scroll_into_view": (
            lambda s: s.scroll_into_view(query={"name": "E"}),
            "_previous_targets",
        ),
    }

    def _run(self, command, leg_value, **kwargs):
        invoke, seam = self.CASES[command]
        return invoke(self._session(leg_value, seam=seam, **kwargs))

    @pytest.mark.parametrize("command", sorted(CASES))
    def test_yes_leaves_the_real_return_boundary(self, command):
        assert self._run(command, True)["dispatched"] is True

    @pytest.mark.parametrize("command", sorted(CASES))
    def test_unknown_is_explicit_at_the_real_return_boundary(self, command):
        result = self._run(command, None)
        assert "dispatched" in result
        assert result["dispatched"] is None

    @pytest.mark.parametrize("command", sorted(CASES))
    def test_no_stays_no_without_minting_a_record(self, command):
        assert self._run(command, False).get("dispatched", False) is False

    def test_fill_form_earlier_yes_survives_a_later_field_failure(self):
        # The exact composite hazard: assembly must report the leg that
        # dispatched, not the last one that did not.
        result = self._run("fill_form", True, legs=[True, False])
        assert result["dispatched"] is True

    def test_type_early_leg_survives_the_later_stages(self):
        """An early leg must not be erased by later stages that dispatched
        nothing.

        The mark is made through ``merge_marks`` - the same cross-boundary
        primitive the real keyboard/worker lane uses, not a hand-recorded
        leg - at a stage `type` reaches before its entry and submit work.
        The seam is `type`'s query resolution, named honestly: it proves
        early-leg survival through composite assembly, and does NOT claim to
        have driven the keyboard fallback itself.
        """
        from unittest.mock import MagicMock

        from src import session_act as sa

        class _Session(sa.SessionActMixin):
            def __getattr__(self, name):
                if name.startswith("__"):
                    raise AttributeError(name)
                if name == "_update_topology_guard":  # early, pre-submit
                    merge_marks(True, method="press_key", origin="keyboard")
                if name == "_record_event":  # later stage, dispatched nothing
                    current_scope().record(
                        DispatchLeg(method="audit", dispatched=False)
                    )
                return MagicMock(name=name)

            def _resolve_verbosity(self, verbosity=None):
                return "compact"

        result = _Session().type(query={"name": "Entry"}, text="x")
        assert result["dispatched"] is True

    def test_type_keyboard_fallback_leg_survives_the_composite(self):
        """Requirement 2, driven through `type`'s real fallback branch.

        The branch at ``session_act.py`` is entered for real: the selector
        write returns not_applied, the backend exposes no ``enter_text``,
        focus is verified, and the keyboard primitives mark the scope through
        ``merge_marks`` exactly as the shipped lane does. Later stages then
        record a NO, and the returned composite must still be YES.
        """
        from unittest.mock import MagicMock

        from src import session_act as sa

        pressed: list[str] = []

        class _Backend:  # deliberately has no `enter_text`
            def press_key(self, key=None):
                pressed.append(key)
                merge_marks(True, method="press_key", origin="keyboard")

            def type_text(self, text=None):
                pressed.append("type_text")
                merge_marks(True, method="type_text", origin="keyboard")
                return "xdotool"

        class _Session(sa.SessionActMixin):
            backend = _Backend()
            scene = {
                "nodes": {
                    "n1": {
                        "node_id": "n1",
                        "name": "Entry",
                        "role": "edit",
                        "text": "x",
                        "actions": ["activate"],
                    }
                }
            }

            def __getattr__(self, name):
                if name.startswith("__"):
                    raise AttributeError(name)
                return MagicMock(name=name)

            def _resolve_verbosity(self, verbosity=None):
                return "compact"

            def _verify_target_focus(self, *args, **kwargs):
                return True

            def _act_once(self, action, **kwargs):
                # The selector write did not land - this is what sends `type`
                # down the keyboard fallback.
                current_scope().record(
                    DispatchLeg(method="enter_text", dispatched=False)
                )
                return {"status": "error", "outcome": "not_applied"}

            def _act_succeeded(self, result):
                return False

            def observe(self, *args, **kwargs):
                return {}

            def _record_event(self, *args, **kwargs):
                # A later stage that dispatched nothing.
                current_scope().record(DispatchLeg(method="audit", dispatched=False))

        result = _Session().type(query={"name": "Entry"}, text="hello", replace=True)

        assert pressed, "the real keyboard fallback branch was never entered"
        assert "type_text" in pressed
        assert result["dispatched"] is True

    def test_act_yes_survives_the_real_final_assembly(self):
        result = self._run("act", True)
        assert result["dispatched"] is True


class TestErrorPathScopeLifetime:
    """The journal must still have a scope when it authors the error entry."""

    @pytest.mark.parametrize("verdict", [True, None, False])
    def test_a_post_dispatch_exception_journals_the_real_verdict(
        self, verdict, tmp_path
    ):
        """The defect this pins: a command's own scope dies as its `with`
        unwinds, so the journal had nothing left to ask and wrote a missing
        key - which the contract reads as a known NO - over a desktop that
        had really been touched. Exercised through the shipped request path.
        """
        from src.runjournal import RunJournalWriter, read_runjournal
        from src.session import DesktopSession

        path = tmp_path / "rj.jsonl"

        class _Session(DesktopSession):
            def __init__(self) -> None:
                self.backend = None
                self._runjournal = RunJournalWriter(path)
                self._scene_revision = 0

            def _dispatch_command(self, command, request):
                _leg(verdict)  # a leg crossed the boundary ...
                raise RuntimeError("worker died after the write")  # ... then this

        session = _Session()
        with pytest.raises(RuntimeError):
            session._process_inner({"command": "act", "mode": "best_effort"}, "act")
        session._runjournal.finish()

        errors = [r for r in read_runjournal(path) if r.get("outcome") == "error"]
        assert len(errors) == 1
        assert errors[0]["dispatched"] is verdict

    @pytest.mark.parametrize("verdict", [True, None])
    def test_a_leg_before_the_raise_still_reaches_the_journal(self, verdict, tmp_path):
        from src.runjournal import RunJournalWriter, read_runjournal

        rj = RunJournalWriter(tmp_path / "rj.jsonl")
        rid = rj.record_request("act", {})
        # Exactly the production order: scope open, leg dispatched, command
        # raises, journal authored while the scope is still alive.
        with request_scope():
            _leg(verdict)
            try:
                raise RuntimeError("worker died after the write")
            except RuntimeError as exc:
                rj.record_error(
                    rid, "act", f"{type(exc).__name__}: {exc}",
                    revision_before=0, revision_after=0, elapsed=0.1,
                    exception=exc,
                )
        rj.finish()
        assert read_runjournal(tmp_path / "rj.jsonl")[2]["dispatched"] is verdict
