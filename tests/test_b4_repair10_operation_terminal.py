"""An unresolved effect makes the OPERATION terminal, not the
helper that noticed it; a clean miss is still a miss.

* A semantic-only GrabFocus that ANSWERED (or may have applied) and
  never read back restricts the operation, in the worker and - through the
  client's reply merge - in the issuer, to one channel: a direct
  EditableText write on the object that focus addressed. Absent or declined,
  the write stops ``unknown``; no pointer, click, selection chord, keystroke
  or legacy ``setContents`` follows. A declined or never-dispatched grab
  leaves every route open.
* The AT-SPI reveal types its clean misses (answered False, no
  scroll interface, a failed interface read) ``not_applied`` at the sink, so
  the write after them still runs; a scroll that may have applied still stops
  it.
* One uncertain dismissal makes ``recover`` mutation-terminal: no
  later dialog is switched to, attached to, Escaped, Cancelled or closed, and
  the verdict is ``unknown`` everywhere. A clean first failure still lets the
  next dialog be dismissed.

End to end through admission, the real Executor, the real worker
``_op_backend_call`` (real LinuxBackend sinks, the worker's persistent
execution), the real a11y-client reply merge, the real receipt and the real
``RunJournalWriter``. Only the GIR calls and the xdotool subprocess are faked.
"""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from src.backends.linux import _helpers
from src.platform import a11y_worker, authority
from src.platform.a11y_client import _merge_worker_authority
from src.platform.contracts import AuthorityRefusedError, InputError
from src.platform.dispatch_scope import mark, request_scope
from src.runjournal import RunJournalWriter
from src.script.executor import Executor
from src.script.jsonl import TraceLogger
from tests.test_b4_repair7_recipient_instance import RECIPIENT, _act, _Issuer, _node, _selector
from tests.test_b4_repair8_outcome_monotonic import _LedgerDesktop

SCENE = {"nodes": {"tree:40": _node("Notes", [0, 0], 10, "edit", "notes-1", y=100)}}
#: Every xdotool verb that would be a second channel after an unresolved focus.
SECOND_CHANNELS = {"mousemove", "click", "key", "type", "windowactivate", "windowfocus"}


def _journal(path) -> List[str]:
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return [row["outcome_certainty"] for row in rows if "outcome_certainty" in row]


class _Operation:
    """One admitted operation: the issuer's context, and a proxy that sends
    each backend call through the real worker and merges the reply exactly as
    the a11y client does (rows AND restriction)."""

    def __init__(self, desk: _LedgerDesktop, request: Dict[str, Any]) -> None:
        self.desk, self.request = desk, request
        self.op = _Issuer(SCENE)._admit_operation("act", request)
        assert self.op.decision.grant is not None, self.op.decision.denial
        self.calls: List[str] = []

    def invoke(self, method: str, kwargs: Dict[str, Any]) -> Any:
        self.calls.append(method)
        self.desk.n += 1
        params = {"method": method, **RECIPIENT, "args": [], "kwargs": copy.deepcopy(kwargs),
                  "operation_grant": self.op.decision.grant.to_wire(), "dispatch_id": f"r10-{self.desk.n}"}
        try:
            return a11y_worker._op_backend_call(params)["value"]
        except AuthorityRefusedError:
            raise
        except Exception as exc:
            raise InputError(str(exc), outcome=a11y_worker._error_outcome({"op": "backend_call", **params}, exc)) \
                from exc
        finally:
            # Exactly the client's reply merge; the restriction is passed
            # whenever the worker reported one.
            restriction = params.get("_authority_restriction")
            _merge_worker_authority(params.get("_authority_effects"),
                                    **({"restriction": restriction} if restriction is not None else {}))

    def finish(self, error: Optional[BaseException], journal_path) -> Dict[str, Any]:
        """Publish and journal the operation as the session does."""
        worker = "applied" if error is None else getattr(error, "outcome", "unknown")
        response = self.op.attach({"status": "ok" if error is None else "error", "outcome": worker})
        journal = RunJournalWriter(journal_path, provenance={})
        if error is not None:
            carried = InputError(str(error), outcome=worker)
            carried.authorization = response["authorization"]
            journal.record_error("e", "act", str(error), revision_before=0, revision_after=0, elapsed=0.0,
                                 exception=carried, request=self.request)
        journal.record_response("r", "act", response, revision_before=0, revision_after=0, elapsed=0.0)
        journal.finish()
        return response


class _Field:
    """The editable 'Notes' field and the faked provider it lives in."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, desk: _LedgerDesktop, *, grab: str = "applied",
                 readback: str = "false", editable: str = "absent", scroll: str = "applied",
                 swap_on_grab: bool = False) -> None:
        self.desk = desk
        desk.focused = False
        self.acc = desk.acc("notes-1", "Notes", "entry", x=10, y=100, actions=())
        self.twin = desk.acc("notes-2", "Notes", "entry", x=10, y=100, actions=())
        for acc in (self.acc, self.twin):
            acc.text = ""
            acc.get_editable_text_iface = (lambda: None) if editable == "absent" else (lambda: object())
            acc.get_text = lambda: None

        def reveal(kind: Any) -> bool:
            desk.effects.append(("scroll_to", self.acc.obj))
            if scroll == "lost":
                raise RuntimeError("GLib.Error: Timeout was reached")
            if scroll in ("no_object", "other_object"):
                # libatspi's form of a provider's answer that it has no object
                # at a path: the field's own, or its twin's.
                from gi.repository import GLib
                named = self.acc if scroll == "no_object" else self.twin
                raise GLib.Error(f"No such object path '{named.path}'", "atspi_error", 1)
            return scroll == "applied"

        def component() -> Any:
            if scroll == "pre_dispatch":
                raise RuntimeError("GLib.Error: get_component failed")
            # The legacy grab leg answers False: a clean decline.
            return None if scroll == "absent" else SimpleNamespace(scroll_to=reveal, grab_focus=lambda: False)

        self.acc.get_component = component
        desk.live([self.acc])
        reads = [0]

        def is_focused(acc: Any) -> bool:
            reads[0] += 1
            if readback == "raises" and reads[0] > 1:  # the grab's pre-check reads False
                raise RuntimeError("GLib.Error: focus readback lost")
            return desk.focused

        def grab_focus(acc: Any) -> Any:
            desk.effects.append(("grab_focus", acc.obj))
            if swap_on_grab:
                desk.live([self.twin])
            if grab == "lost":
                raise RuntimeError("GLib.Error: Timeout was reached")
            return grab == "applied"

        def set_text_contents(acc: Any, text: str) -> bool:
            desk.effects.append(("editable_text", acc.obj, text))
            if editable == "declines":
                return False
            acc.text = text
            return True

        def xdotool(tool: str, cmd: List[str], **kwargs: Any) -> Any:
            desk.effects.append(tuple(cmd))
            if cmd[1] == "click":
                desk.focused = True
            if cmd[1] == "type":
                self.acc.text = cmd[-1]
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(_helpers, "_component_is_focused", is_focused)
        for name, value in (("_focus_journal_arm_events", lambda: None), ("_focus_journal_drain", lambda: []),
                            ("_focus_journal_wm_active", lambda: None), ("_focus_journal_write", lambda r: None),
                            ("_focus_journal_poll", lambda *a, **k: ([], None))):
            monkeypatch.setattr(_helpers, name, value)
        monkeypatch.setattr(_helpers, "_HAS_ATSPI", grab != "none")
        monkeypatch.setattr(_helpers, "Atspi", SimpleNamespace(
            Component=SimpleNamespace(grab_focus=grab_focus),
            EditableText=SimpleNamespace(set_text_contents=set_text_contents)))
        monkeypatch.setattr(desk.backend, "_get_control_info", lambda acc: {"focused": desk.focused, "value": acc.text})
        monkeypatch.setattr(_helpers, "_run_timed_subprocess", xdotool)
        monkeypatch.setattr(_helpers, "_run_contained_helper", xdotool)

    def channels(self) -> List[tuple]:
        return [e for e in self.desk.effects if e and e[0] == "xdotool" and e[1] in SECOND_CHANNELS]


def _enter_text(monkeypatch, tmp_path, *, text: str = "authorized", presented: Optional[str] = None,
                **field: Any) -> Dict[str, Any]:
    """``type`` into Notes, semantic-only focus, replace: the real executor."""
    desk = _LedgerDesktop(monkeypatch)
    target = _Field(monkeypatch, desk, **field)
    operation = _Operation(desk, _act({"type": "enter_text", "target": "tree:40", "text_value": text,
                                        "replace": True}))

    class _Backend:
        def get_window_info(self) -> Dict[str, Any]:
            return {"focused": True, "window_id": 4242}

        def focus(self, **kw: Any) -> Any:
            return operation.invoke("focus", kw)

        def scroll_into_view(self, **kw: Any) -> Any:
            return operation.invoke("scroll_into_view", kw)

        def set_text(self, **kw: Any) -> Any:
            # A request presenting other text than the admitted one (the
            # worker ingress must refuse it, whatever the latch allows).
            return operation.invoke("set_text", {**kw, "text": presented} if presented is not None else kw)

        def get_control_state(self, **kw: Any) -> Dict[str, Any]:
            return {"focused": desk.focused, "value": target.acc.text}

    executor = Executor({"actions": []}, TraceLogger(output=str(tmp_path / "trace.jsonl")))
    action = {"type": "enter_text", **_selector(SCENE, "tree:40"), "text_value": text, "replace": True,
              "semantic_focus_only": True, "verify": "auto"}
    error: Optional[BaseException] = None
    result: Optional[Dict[str, Any]] = None
    with request_scope():
        with authority.executing(operation.op.context):
            try:
                result = executor._act_enter_text(action, _Backend())
            except Exception as exc:
                error = exc
            restriction = getattr(operation.op.context.execution, "restriction", None)
        response = operation.finish(error, tmp_path / "journal.jsonl")
    receipt = response["authorization"]
    return {"error": error, "result": result, "calls": operation.calls, "sink": list(desk.effects),
            "channels": target.channels(), "written": target.acc.text, "twin": target.twin.text,
            "ledger": [(r["kind"], r["outcome"]) for r in receipt["effects"]], "restriction": restriction,
            "public": response["outcome"], "receipt": receipt, "journal": _journal(tmp_path / "journal.jsonl")}


def _assert_stopped_unknown(row: Dict[str, Any]) -> None:
    """No second channel ran, and no layer reads the stop as a clean miss."""
    assert row["channels"] == [], row["channels"]
    assert row["written"] == "" and row["twin"] == ""
    assert isinstance(row["error"], InputError) and row["error"].outcome == "unknown"
    assert row["public"] == "unknown"
    assert row["journal"] and set(row["journal"]) == {"unknown"}
    assert row["receipt"]["retry_safe"] is False
    assert row["receipt"]["requested_mutation_applied"] is None


# -- an applied, unverified semantic-only focus ------------------------------

@pytest.mark.parametrize("editable", ["absent", "declines"])
@pytest.mark.parametrize("readback", ["false", "raises"])
def test_an_unverified_focus_never_hands_the_write_to_pointer_or_keyboard(monkeypatch, tmp_path, readback,
                                                                           editable):
    row = _enter_text(monkeypatch, tmp_path, readback=readback, editable=editable)
    _assert_stopped_unknown(row)
    assert (authority.ATSPI_FOCUS, authority.APPLIED) in row["ledger"]
    kinds = {kind for kind, _ in row["ledger"]}
    assert not kinds & {authority.POINTER_MOTION, authority.POINTER_BUTTON, authority.KEYBOARD_KEY,
                        authority.KEYBOARD_TEXT}
    assert row["restriction"] is not None


def test_the_legacy_set_contents_route_is_not_the_allowed_write(monkeypatch):
    """No EditableText, but a legacy Text.setContents: still a second route."""
    legacy_writes: List[str] = []
    desk = _LedgerDesktop(monkeypatch)
    target = _Field(monkeypatch, desk, editable="absent")
    target.acc.get_text = lambda: SimpleNamespace(setContents=lambda text: legacy_writes.append(text) or True)
    operation = _Operation(desk, _act({"type": "enter_text", "target": "tree:40", "text_value": "authorized",
                                        "replace": True}))
    with request_scope():
        with authority.executing(operation.op.context):
            assert operation.invoke("focus", {**_selector(SCENE, "tree:40"), "semantic_only": True}) \
                == "atspi_focus_unverified"
            with pytest.raises(InputError) as stopped:
                operation.invoke("set_text", {**_selector(SCENE, "tree:40"), "text": "authorized"})
    assert stopped.value.outcome == "unknown"
    assert legacy_writes == [] and target.channels() == []


def test_the_direct_editable_text_write_still_lands_on_the_focused_object(monkeypatch, tmp_path):
    row = _enter_text(monkeypatch, tmp_path, editable="available")
    assert row["error"] is None
    assert row["result"]["focus_method"] == "atspi_focus_unverified"
    assert row["result"]["method"] == "atspi_editable_text"
    assert [e for e in row["sink"] if e[0] == "editable_text"] == [("editable_text", "notes-1", "authorized")]
    assert row["channels"] == [] and row["written"] == "authorized"
    assert (authority.ATSPI_TEXT, authority.APPLIED) in row["ledger"]
    # The focus stays unresolved in the receipt: never a clean retry.
    assert row["receipt"]["retry_safe"] is False


def test_the_allowed_write_is_bound_to_the_object_the_focus_addressed(monkeypatch, tmp_path):
    """The grab's reply comes back from a different live object at the same
    position: nothing is written to either object."""
    row = _enter_text(monkeypatch, tmp_path, editable="available", swap_on_grab=True)
    assert row["error"] is not None
    assert [e for e in row["sink"] if e[0] == "editable_text"] == []
    assert row["written"] == "" and row["twin"] == "" and row["channels"] == []
    assert row["public"] == "unknown" and row["receipt"]["retry_safe"] is False


def test_the_allowed_write_carries_only_the_admitted_text(monkeypatch, tmp_path):
    row = _enter_text(monkeypatch, tmp_path, editable="available", presented="unapproved")
    assert row["error"] is not None
    assert [e for e in row["sink"] if e[0] == "editable_text"] == []
    assert row["written"] == "" and row["channels"] == []
    assert row["public"] == "unknown"


def test_the_restriction_reaches_the_issuers_own_keyboard_sink(monkeypatch, tmp_path):
    """The latch crosses the worker boundary with the reply: a parent-side
    keystroke (the session's keyboard fallback) is refused before xdotool."""
    desk = _LedgerDesktop(monkeypatch)
    target = _Field(monkeypatch, desk)
    operation = _Operation(desk, _act({"type": "enter_text", "target": "tree:40", "text_value": "authorized",
                                        "replace": True}))
    with request_scope():
        with authority.executing(operation.op.context):
            assert operation.invoke("focus", {**_selector(SCENE, "tree:40"), "semantic_only": True}) \
                == "atspi_focus_unverified"
            for verb in (("key", "ctrl+a"), ("type", "--", "authorized"), ("mousemove", "30", "110")):
                with pytest.raises(InputError) as refused:
                    _helpers._xdotool(*verb)
                assert refused.value.outcome == "unknown"
    assert target.channels() == []


@pytest.mark.parametrize("grab", ["declined", "none"], ids=["declined-grab", "never-dispatched"])
def test_a_clean_focus_miss_keeps_the_ordinary_routes(monkeypatch, tmp_path, grab):
    """Nothing unresolved: the click-and-keyboard tier stays eligible."""
    row = _enter_text(monkeypatch, tmp_path, grab=grab, editable="absent")
    assert row["error"] is None, row["error"]
    assert row["restriction"] is None
    assert [e[1] for e in row["channels"]][:2] == ["mousemove", "click"]
    assert row["written"] == "authorized"


# -- the reveal before the write --------------------------------------------

@pytest.mark.parametrize("scroll", ["declined", "absent", "pre_dispatch"])
def test_a_clean_reveal_miss_lets_the_write_run(monkeypatch, tmp_path, scroll):
    row = _enter_text(monkeypatch, tmp_path, grab="declined", editable="available", scroll=scroll)
    assert row["error"] is None, row["error"]
    assert "focus" in row["calls"] and "set_text" in row["calls"]
    assert row["written"] == "authorized"
    assert row["result"]["scroll_error"]
    assert row["restriction"] is None


def test_an_uncertain_reveal_stops_before_focus_and_write(monkeypatch, tmp_path):
    row = _enter_text(monkeypatch, tmp_path, grab="declined", editable="available", scroll="lost")
    assert row["calls"] == ["scroll_into_view"]
    assert [e for e in row["sink"] if e[0] in ("grab_focus", "editable_text")] == []
    _assert_stopped_unknown(row)
    assert (authority.ATSPI_SCROLL, authority.MAY_HAVE_APPLIED) in row["ledger"]


def test_an_applied_reveal_is_resolved_and_the_write_runs(monkeypatch, tmp_path):
    row = _enter_text(monkeypatch, tmp_path, grab="declined", editable="available", scroll="applied")
    assert row["error"] is None and row["written"] == "authorized"
    assert row["result"]["scroll_method"] == "atspi_component_scroll"


def test_a_reveal_answered_no_object_at_the_controls_own_path_lets_the_write_run(monkeypatch, tmp_path):
    """Qt 6 answers ScrollTo, which it does not implement, that it has no
    object at the control's own path: no handler ran, so the reveal is a clean
    miss and the write runs, where that answer used to end the operation."""
    pytest.importorskip("gi")
    row = _enter_text(monkeypatch, tmp_path, grab="declined", editable="available", scroll="no_object")
    assert row["error"] is None, row["error"]
    assert row["written"] == "authorized"
    assert "no handler ran" in row["result"]["scroll_error"]
    assert row["restriction"] is None
    assert (authority.ATSPI_SCROLL, authority.NOT_APPLIED) in row["ledger"]


def test_the_same_answer_naming_another_object_still_stops_before_focus_and_write(monkeypatch, tmp_path):
    """The answer naming another object's path came from a handler that ran,
    so the reveal stays unresolved."""
    pytest.importorskip("gi")
    row = _enter_text(monkeypatch, tmp_path, grab="declined", editable="available", scroll="other_object")
    assert row["calls"] == ["scroll_into_view"]
    assert [e for e in row["sink"] if e[0] in ("grab_focus", "editable_text")] == []
    _assert_stopped_unknown(row)
    assert (authority.ATSPI_SCROLL, authority.MAY_HAVE_APPLIED) in row["ledger"]


@pytest.mark.parametrize("scroll, ledger", [
    ("declined", [(authority.ATSPI_SCROLL, authority.NOT_APPLIED)]),
    ("absent", []),
    ("pre_dispatch", []),
])
def test_a_standalone_clean_scroll_miss_is_not_applied(monkeypatch, tmp_path, scroll, ledger):
    desk = _LedgerDesktop(monkeypatch)
    _Field(monkeypatch, desk, scroll=scroll)
    operation = _Operation(desk, _act({"type": "scroll_into_view", "name": "Notes", "role": "edit"}))
    error = None
    with request_scope():
        with authority.executing(operation.op.context):
            try:
                operation.invoke("scroll_into_view", {"name": "Notes", "role": "edit"})
            except InputError as exc:
                error = exc
        response = operation.finish(error, tmp_path / "journal.jsonl")
    assert error is not None and error.outcome == "not_applied"
    assert [(r["kind"], r["outcome"]) for r in response["authorization"]["effects"]] == ledger
    assert response["outcome"] == "not_applied"
    assert response["authorization"]["retry_safe"] is True
    # The response row follows the receipt (the error row's heuristic for a
    # dispatched-but-declined primary is inherited and conservative).
    assert _journal(tmp_path / "journal.jsonl")[-1] == "not_applied"


# -- the latch itself ---------------------------------------------------------------

def test_the_restriction_only_narrows_and_admits_exactly_its_channel():
    from tests.test_exact_authority_contract import _grant, _installed

    with _installed(_grant(action_type="enter_text")):
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            focused = authority.resolved_object_now()
            text = {"text": "authorized"}
            # A bare {kind, channel, object} allowance binds no
            # grant, step, material or capability id, so it admits nothing.
            bare = {"kind": authority.ATSPI_TEXT, "channel": authority.CHANNEL_DIRECT_EDITABLE_TEXT,
                    "object": focused}
            authority.restrict_execution("probe bare", allow=bare)
            with pytest.raises(InputError):
                authority.require_effect(authority.ATSPI_TEXT, channel=authority.CHANNEL_DIRECT_EDITABLE_TEXT,
                                         material=text, record=False)
    with _installed(_grant(action_type="enter_text")):
        with authority.resolution_scope():
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/notes"})
            focused = authority.resolved_object_now()
            # A continuation originates from an effect
            # row, and a capability with none is not consumable. Record the
            # applied-but-unverified focus the real mint site always has.
            authority.require_effect(authority.ATSPI_FOCUS, detail="probe focus").applied(
                "probe: dispatched, never read back")
            authority.continuation_capability(authority.ATSPI_TEXT, authority.CHANNEL_DIRECT_EDITABLE_TEXT,
                                              focused, "probe focus")
            allow = authority.execution_restriction()["allow"]
            authority.require_effect(authority.ATSPI_TEXT, channel=authority.CHANNEL_DIRECT_EDITABLE_TEXT,
                                     material=text, record=False)
            for kind, channel in ((authority.ATSPI_TEXT, None), (authority.POINTER_BUTTON, None),
                                  (authority.KEYBOARD_TEXT, None), (authority.ATSPI_FOCUS, None)):
                with pytest.raises(InputError) as refused:
                    authority.require_effect(kind, channel=channel, record=False)
                assert refused.value.outcome == "unknown"
            authority.note_resolution({"bus_name": ":1.42", "object_path": "/o/other"})
            with pytest.raises(InputError):
                authority.require_effect(authority.ATSPI_TEXT, channel=authority.CHANNEL_DIRECT_EDITABLE_TEXT,
                                         material=text, record=False)
            # A second, terminal decision narrows to nothing; it never widens.
            authority.restrict_execution("probe terminal")
            assert authority.mutation_terminal()
            authority.restrict_execution("probe focus", allow=allow)
            assert authority.mutation_terminal()


def test_a_terminal_operation_sends_no_further_worker_request():
    from tests.test_exact_authority_contract import _grant, _installed

    from src.platform.a11y_client import A11yClient

    client = A11yClient.__new__(A11yClient)
    client._generation = 1
    client._worker_instance_id = "w"
    client._request_counter = 0
    with _installed(_grant(action_type="click")):
        authority.restrict_execution("recover: Escape unresolved")
        with pytest.raises(InputError) as refused:
            client._attach_operation_grant({"method": "click"})
    assert refused.value.outcome == "unknown"


# -- recover over two dialogs -------------------------------------------------

def _recover(*, native: bool, first: str, in_window_alert: bool = False) -> Dict[str, Any]:
    """The session's real recover over two unexpected dialogs whose first
    dismissal is ``lost`` (may_have_applied), ``declined`` (answered False)
    or ``pre_dispatch`` (refused before any effect)."""
    from src.session_act import SessionActMixin
    from src.session_authority import admit_standalone

    class _Backend:
        def __init__(self) -> None:
            self.calls: List[List[Any]] = []
            self.current = "A"
            self.n = 0
            self.binding = {"_window_id": "A"}

        def list_windows(self) -> List[Dict[str, Any]]:
            if native:
                return [{"title": t, "window_id": None, "role": "dialog",
                         "attach": {"title": t, "pid": 7, "atspi_root": 0, "atspi_path": [i]}}
                        for i, t in enumerate(["D1", "D2"])]
            return [{"title": t, "window_id": t, "role": "dialog"} for t in ["D1", "D2"]]

        def _snapshot_binding(self) -> Dict[str, Any]:
            return dict(self.binding)

        def _restore_binding(self, snapshot: Dict[str, Any]) -> None:
            self.calls.append(["restore_binding", snapshot.get("_window_id")])

        def switch_window(self, window_id: Any) -> None:
            # Activation is faked without a ledger row:
            # the call record is what proves nothing reached D2.
            self.calls.append(["switch", window_id])

        def find_window(self, **selector: Any) -> None:
            self.current = selector["title"]
            self.calls.append(["find", self.current])

        def _dispatch(self, kind: str, label: str) -> str:
            self.n += 1
            if self.n == 1 and first == "pre_dispatch":
                raise InputError("dismissal target not found", outcome="not_applied")
            self.calls.append([label, self.current if native else self.calls[-1][1]])
            mark()
            with authority.effect(kind) as permit:
                if self.n == 1 and first == "lost":
                    permit.uncertain("reply lost")
                    raise InputError("dismissal acknowledgement lost", outcome="unknown")
                if self.n == 1 and first == "declined":
                    permit.declined("provider answered False")
                    raise InputError("dismissal declined", outcome="not_applied")
                permit.applied()
            return label

        def press_key(self, key: str) -> str:
            return self._dispatch(authority.KEYBOARD_KEY, key)

        def click(self, name: str, role: str) -> str:
            return self._dispatch(authority.ATSPI_ACTION, name)

    class _Session(SessionActMixin):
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
            return {"dialogs": [{"node_id": "tree:alert", "title": "Alert"}] if in_window_alert else []}

        def _record_event(self, event: Any) -> None:
            pass

    session = _Session()
    op = admit_standalone("recover", {"command": "recover", "mode": "best_effort"}, authority.GrantLedger())
    with request_scope():
        with authority.executing(op.context):
            response = session.recover()
        response = op.attach(response)
    calls = session.backend.calls
    return {"calls": calls, "dismissals": [c for c in calls if c[0] in ("Escape", "Cancel", "Close")],
            "dialogs": response["dialogs"], "public": response.get("outcome"),
            "receipt": response["authorization"],
            "ledger": [(e["kind"], e["outcome"]) for e in response["authorization"]["effects"]]}


@pytest.mark.parametrize("native", [False, True], ids=["escape", "native-cancel"])
def test_an_uncertain_dismissal_makes_recover_mutation_terminal(native):
    row = _recover(native=native, first="lost")
    d1, d2 = row["dialogs"]
    label = "Cancel" if native else "Escape"
    assert row["dismissals"] == [[label, "D1"]]
    # Nothing is sent toward D2: no switch, no attach, no dismissal.
    assert not [c for c in row["calls"] if c[1:] == ["D2"]]
    assert d1["outcome"] == "unknown" and d2["attempted"] is False and not d2["method"]
    assert "mutation-terminal" in d2["error"]
    kind = authority.ATSPI_ACTION if native else authority.KEYBOARD_KEY
    assert row["ledger"] == [(kind, authority.MAY_HAVE_APPLIED)]
    assert row["public"] == "unknown"
    assert row["receipt"]["retry_safe"] is False
    if native:
        # The binding goes back without activating the anchor window.
        assert ["switch", "A"] not in row["calls"]
        assert d1["reanchor"] == "binding_restored_without_activation"


def test_an_uncertain_dismissal_also_ends_the_in_window_alert_escape():
    row = _recover(native=False, first="lost", in_window_alert=True)
    assert row["dismissals"] == [["Escape", "D1"]]
    alert = next(d for d in row["dialogs"] if d.get("reason") == "in_window")
    assert alert["attempted"] is False and not alert["method"]


@pytest.mark.parametrize("native", [False, True], ids=["escape", "native-cancel"])
@pytest.mark.parametrize("first", ["declined", "pre_dispatch"])
def test_a_clean_first_dismissal_failure_still_lets_the_next_dialog_go(native, first):
    row = _recover(native=native, first=first)
    d2 = row["dialogs"][1]
    assert d2["method"] and "error" not in d2
    assert row["public"] is None  # recover publishes no verdict of its own here
    assert all(outcome != authority.MAY_HAVE_APPLIED for _, outcome in row["ledger"])


def test_the_journal_row_of_a_terminal_recover_is_unknown(tmp_path):
    row = _recover(native=True, first="lost")
    path = tmp_path / "journal.jsonl"
    journal = RunJournalWriter(path, provenance={})
    with request_scope():
        journal.record_response("r", "recover", {"status": "ok", "outcome": row["public"],
                                                 "dialogs": row["dialogs"],
                                                 "authorization": row["receipt"]},
                                revision_before=0, revision_after=0, elapsed=0.0)
    journal.finish()
    assert _journal(path) == ["unknown"]
