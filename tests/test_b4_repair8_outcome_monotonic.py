"""An operation's outcome is never weaker than its effect evidence.

* S1 - a Selection write whose reply is lost is ``unknown``, never
  ``not_applied`` / "nothing was selected".
* S2 - after a write that may have applied, no second selection route runs.
* S3 - a combo's own expansion click, or an earlier menu segment, that ran
  before a later failure makes the outcome ``unknown``.
* S4 - a menu path's first segment names ONE object across every eligible
  role; role order never chooses.
* Both combo tiers select only the option labelled exactly ``value``.
* Central rule - worker response, receipt and public response all refuse to
  let a later ``not_applied`` erase an applied / may-have-applied effect.

Real end to end: admission, worker ingress, ``LinuxBackend`` method, the
REAL ``_xdotool`` (parse + ``require_effect``; only the subprocess is
faked), the real DoAction / Selection sinks. Every case asserts the full
sink-effect list, the ledger rows, the worker response outcome, and the
receipt and public response the session composes from them.
"""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional

import pytest

from src.backends.linux import _helpers
from src.platform import a11y_worker, authority
from src.platform.contracts import InputError
from src.platform.dispatch_scope import request_scope
from src.runjournal import RunJournalWriter
from tests.test_b4_repair7_recipient_instance import (
    RECIPIENT,
    _Acc,
    _Desktop,
    _Issuer,
    _act,
    _node,
    _selector,
)

COMBO = {"nodes": {"tree:31": _node("Font", [0, 0], 10, "combo box", "font", y=200)}}
EXPAND = [("xdotool", "mousemove", "30", "210"), ("xdotool", "click", "1")]


class _LedgerDesktop(_Desktop):
    """The earlier desktop, but xdotool runs through the REAL ``_xdotool``
    so an expansion click is a ledger effect exactly as in production."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__(monkeypatch)
        self.on_click: Optional[Callable[[], None]] = None
        def run(tool: str, cmd: List[str], **kwargs: Any) -> Any:
            self.effects.append(tuple(["xdotool", *cmd[1:]]))
            if cmd[1:2] == ["click"] and self.on_click is not None:
                self.on_click()
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(_helpers, "_xdotool", _REAL_XDOTOOL)
        monkeypatch.setattr(_helpers, "_run_timed_subprocess", run)
        monkeypatch.setattr(_helpers, "_run_contained_helper", run)
        monkeypatch.setattr(_helpers.shutil, "which", lambda name: "/usr/bin/" + name)


_REAL_XDOTOOL = _helpers._xdotool


@pytest.fixture()
def desk(monkeypatch: pytest.MonkeyPatch, tmp_path) -> _LedgerDesktop:
    desktop = _LedgerDesktop(monkeypatch)
    desktop.journal_path = tmp_path / "journal.jsonl"
    return desktop


def _journal_certainties(path) -> List[str]:
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return [row.get("outcome_certainty") for row in rows if "outcome_certainty" in row]


def _run(desk: _LedgerDesktop, scene: Dict[str, Any], request: Dict[str, Any], method: str,
         kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """Admit, dispatch through the worker inside one request scope, and
    compose every layer: ledger, worker response, receipt, public response
    and both journal rows (the error row and the response row)."""
    operation = _Issuer(scene)._admit_operation("act", request)
    assert operation.decision.grant is not None, operation.decision.denial
    desk.n += 1
    params = {"method": method, **RECIPIENT, "args": [], "kwargs": copy.deepcopy(kwargs),
              "operation_grant": operation.decision.grant.to_wire(), "dispatch_id": f"r8-{desk.n}"}
    before = len(desk.effects)
    error: Optional[BaseException] = None
    journal = RunJournalWriter(desk.journal_path, provenance={})
    with request_scope():
        try:
            a11y_worker._op_backend_call(params)
            worker_outcome = "applied"
        except Exception as exc:  # the worker's own error classification
            error = exc
            worker_outcome = a11y_worker._error_outcome({"op": "backend_call", "method": method, **params}, exc)
        ledger = list(params.get("_authority_effects") or [])
        # The session side: the worker's effect rows arrive as remote
        # effects, and the public response carries the worker's outcome.
        operation.context.remote_effects.extend(ledger)
        response = operation.attach({"status": "applied" if error is None else "error", "outcome": worker_outcome})
        if error is not None:
            journal.record_error("r-err", "act", str(error), revision_before=0, revision_after=0, elapsed=0.0,
                                 exception=error, request=request)
        journal.record_response("r-resp", "act", response, revision_before=0, revision_after=0, elapsed=0.0)
    journal.finish()
    return {"error": error, "sink": desk.effects[before:], "ledger": [(e["kind"], e["outcome"]) for e in ledger],
            "worker": worker_outcome, "public": response["outcome"], "receipt": response["authorization"],
            "journal": _journal_certainties(desk.journal_path)}


def _assert_partial(row: Dict[str, Any]) -> None:
    """Something ran, the requested mutation did not complete: every layer
    says so and none says ``not_applied``."""
    assert isinstance(row["error"], InputError)
    assert row["error"].outcome == "unknown"
    assert row["worker"] == row["public"] == "unknown"
    assert row["journal"] == ["unknown", "unknown"]
    receipt = row["receipt"]
    assert receipt["requested_mutation_applied"] is None
    assert receipt["retry_safe"] is False
    assert receipt["applied_prefix"]
    assert "nothing was" not in str(row["error"])


def _assert_nothing(row: Dict[str, Any]) -> None:
    assert isinstance(row["error"], InputError)
    assert row["sink"] == [] and row["ledger"] == []
    assert row["error"].outcome == row["worker"] == row["public"] == "not_applied"
    assert row["journal"] == ["not_applied", "not_applied"]
    assert row["receipt"]["retry_safe"] is True
    assert row["receipt"]["requested_mutation_applied"] is False


# -- S1 / S2: the Selection write -------------------------------------------------

class _SelCombo(_Acc):
    """A combo whose Selection interface behaves as ``mode`` says."""

    def __init__(self, *args: Any, mode: str, **kwargs: Any) -> None:
        super().__init__(*args, selection=True, **kwargs)
        self.mode = mode

    def get_selection(self) -> Any:
        if self.mode == "no_interface":
            # AT-SPI answers None for an interface the object does not
            # implement. A get_selection() that RAISES is an unread tier and
            # fails closed (test_b4_repair16_discovery_completeness).
            return None
        combo = self

        def select_child(i: int) -> Any:
            combo.effects.append(("select_child", combo.kids[i].obj))
            if combo.mode == "lost_reply":
                raise RuntimeError("GLib.Error: Timeout was reached")
            return combo.mode != "declined"
        return SimpleNamespace(select_child=select_child)


def _sel_combo(desk: _LedgerDesktop, mode: str, items=("Times", "Arial")) -> None:
    desk.live([_SelCombo(desk.effects, "font", "Font", "combo box", x=10, y=200, actions=("press",), mode=mode,
                         kids=[desk.acc(f"font-{n}", n, "list item", x=10, y=230 + 20 * i)
                               for i, n in enumerate(items)])])


BOUND = (_act({"type": "select_combo", "target": "tree:31", "value": "Arial"}),
         {**_selector(COMBO, "tree:31"), "value": "Arial"})
DIRECT = (_act({"type": "select_combo", "name": "Font", "role": "combo box", "value": "Arial"}),
          {"name": "Font", "role": "combo box", "value": "Arial"})


@pytest.mark.parametrize("mode", ["ok", "lost_reply", "declined"])
@pytest.mark.parametrize("request_, kwargs", [BOUND, DIRECT], ids=["bound", "direct"])
def test_the_selection_write_is_withheld_and_the_popup_tier_selects_the_option(desk, request_, kwargs, mode):
    """``Selection.select_child(i)`` names the option only by a
    container index, so it is never dispatched, whatever the provider would
    answer. The option the combo exposes in its own subtree is selected by
    the object-addressed popup tier instead, with no atspi.selection row."""
    _sel_combo(desk, mode)
    row = _run(desk, COMBO, request_, "select_combo", kwargs)
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [*EXPAND, ("do_action", "font-Arial")]
    assert authority.ATSPI_SELECTION not in [kind for kind, _ in row["ledger"]]


def test_no_selection_interface_before_any_write_lets_the_popup_tier_run(desk):
    _sel_combo(desk, "no_interface")
    row = _run(desk, COMBO, *DIRECT[:1], "select_combo", DIRECT[1])
    assert row["error"] is None
    assert row["sink"] == [*EXPAND, ("do_action", "font-Arial")]


# -- one exact-label contract in both tiers --------------------------------

@pytest.mark.parametrize("mode", ["ok", "lost_reply"], ids=["selection-tier", "selection-lost-reply"])
@pytest.mark.parametrize("value", ["Ari", "arial", "rial"])
def test_the_selection_tier_selects_only_the_exact_label(desk, mode, value):
    _sel_combo(desk, mode)
    row = _run(desk, COMBO, _act({"type": "select_combo", "name": "Font", "role": "combo box", "value": value}),
               "select_combo", {"name": "Font", "role": "combo box", "value": value})
    _assert_nothing(row)


@pytest.mark.parametrize("value", ["Ari", "arial"])
def test_the_popup_tier_selects_only_the_exact_label(desk, value):
    desk.live([desk.acc("font", "Font", "combo box", x=10, y=200, actions=("press",),
                        kids=[desk.acc("font-Arial", "Arial", "list item", x=10, y=230)])])
    row = _run(desk, COMBO, _act({"type": "select_combo", "name": "Font", "role": "combo box", "value": value}),
               "select_combo", {"name": "Font", "role": "combo box", "value": value})
    _assert_nothing(row)


# -- S3: the combo's own expansion, then a failure -------------------------------

def _late_combo(desk: _LedgerDesktop, options: List[_Acc]) -> None:
    """A popup-tier combo whose options appear in its subtree only once open."""
    font = desk.acc("font", "Font", "combo box", x=10, y=200, actions=("press",), kids=[])
    desk.live([font])
    desk.on_click = lambda: font.kids.extend(options)


@pytest.mark.parametrize("options", [
    lambda d: [d.acc("font-Arial", "Arial", "list item", actions=())],  # no action, no bounds
    lambda d: [d.acc("font-Times", "Times", "list item", x=10, y=230)],  # the value is missing
    lambda d: [d.acc("font-A0", "Arial", "list item", x=10, y=230), d.acc("font-A1", "Arial", "list item", x=10, y=250)],
    lambda d: [d.acc("font-Arial", "Arial Black", "list item", x=10, y=230)],  # only a partial label
], ids=["option-not-invocable", "option-missing", "option-ambiguous", "option-inexact"])
def test_a_failure_after_the_combos_own_expansion_is_partial(desk, options):
    _late_combo(desk, options(desk))
    row = _run(desk, COMBO, *DIRECT[:1], "select_combo", DIRECT[1])
    assert row["sink"] == EXPAND  # the expansion, nothing else
    assert row["ledger"] and {o for _, o in row["ledger"]} == {authority.APPLIED}
    _assert_partial(row)
    assert "popup may be open" in str(row["error"])


def test_a_failure_visible_before_expansion_dispatches_nothing(desk):
    desk.live([desk.acc("font", "Font", "combo box", x=10, y=200, actions=("press",), kids=[
        desk.acc("font-A0", "Arial", "list item", x=10, y=230), desk.acc("font-A1", "Arial", "list item", x=10, y=250)])])
    _assert_nothing(_run(desk, COMBO, *DIRECT[:1], "select_combo", DIRECT[1]))


def test_an_option_that_appears_on_expansion_is_selected(desk):
    _late_combo(desk, [desk.acc("font-Arial", "Arial", "list item", x=10, y=230)])
    row = _run(desk, COMBO, *DIRECT[:1], "select_combo", DIRECT[1])
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [*EXPAND, ("do_action", "font-Arial")]


# -- S3: menu paths --------------------------------------------------------------

MENU = (_act({"type": "invoke_menu_item", "path": ["Edit", "Open"]}), {"path": ["Edit", "Open"]})
MENU3 = (_act({"type": "invoke_menu_item", "path": ["Edit", "Recent", "a.txt"]}),
         {"path": ["Edit", "Recent", "a.txt"]})


def _menubar(desk: _LedgerDesktop, *kids: _Acc) -> None:
    desk.live([desk.acc("bar", "", "menu bar", actions=(), kids=list(kids))])


@pytest.mark.parametrize("edit_kids, path, expected", [
    (lambda a: [], MENU, [("do_action", "edit")]),
    (lambda a: [a("edit-Open", "Open", "menu item", actions=())], MENU, [("do_action", "edit")]),
    (lambda a: [a("o1", "Open", "menu item", y=40), a("o2", "Open", "menu", y=60)], MENU, [("do_action", "edit")]),
    (lambda a: [a("recent", "Recent", "menu", x=60, y=40, kids=[a("b", "b.txt", "menu item", y=80)])], MENU3,
     [("do_action", "edit"), ("do_action", "recent")]),
    (lambda a: [a("recent", "Recent", "menu", x=60, y=40, kids=[a("a", "a.txt", "menu item", actions=())])], MENU3,
     [("do_action", "edit"), ("do_action", "recent")]),
], ids=["later-missing", "later-not-invocable", "later-ambiguous-across-roles", "third-missing",
        "third-not-invocable"])
def test_a_failure_after_an_earlier_menu_segment_is_partial(desk, edit_kids, path, expected):
    _menubar(desk, desk.acc("edit", "Edit", "menu", x=60, kids=edit_kids(desk.acc)))
    row = _run(desk, {"nodes": {}}, path[0], "invoke_menu_item", path[1])
    assert row["sink"] == expected
    assert row["ledger"] == [(authority.ATSPI_ACTION, authority.APPLIED)] * len(expected)
    _assert_partial(row)


# -- S4: the first segment names one object across every eligible role ----------

@pytest.mark.parametrize("other", [
    lambda a: a("ctx", "", "popup menu", actions=(), kids=[
        a("ctx-Edit", "Edit", "menu item", x=400, kids=[a("ctx-Open", "Open", "menu item", x=400, y=40)])]),
    lambda a: a("edit2", "Edit", "menu", x=120, kids=[a("edit2-Open", "Open", "menu item", x=120, y=40)]),
], ids=["cross-role", "same-role"])
def test_a_first_segment_carried_by_two_eligible_objects_invokes_nothing(desk, other):
    a = desk.acc
    desk.live([other(a), a("bar", "", "menu bar", actions=(), kids=[
        a("edit", "Edit", "menu", x=60, kids=[a("edit-Open", "Open", "menu item", x=60, y=40)])])])
    row = _run(desk, {"nodes": {}}, MENU[0], "invoke_menu_item", MENU[1])
    _assert_nothing(row)
    assert "ambiguous" in str(row["error"])


def test_a_same_label_on_an_ineligible_role_does_not_block_the_path(desk):
    a = desk.acc
    desk.live([a("btn", "Edit", "push button", x=400),
               a("bar", "", "menu bar", actions=(), kids=[
                   a("edit", "Edit", "menu", x=60, kids=[a("edit-Open", "Open", "menu item", x=60, y=40)])])])
    row = _run(desk, {"nodes": {}}, MENU[0], "invoke_menu_item", MENU[1])
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [("do_action", "edit"), ("do_action", "edit-Open")]


# -- the central rule: no layer lets a later not_applied erase an effect --------

@pytest.mark.parametrize("effect_outcome", [authority.APPLIED, authority.MAY_HAVE_APPLIED])
def test_a_later_not_applied_never_erases_an_earlier_effect(effect_outcome):
    effects = [{"kind": authority.ATSPI_ACTION, "role": authority.PRIMARY, "outcome": effect_outcome}]
    error = InputError("a later helper refused", outcome="not_applied")
    assert a11y_worker._error_outcome({"op": "backend_call", "method": "click", "_authority_effects": effects},
                                      error) == "unknown"
    assert authority.monotonic_outcome("not_applied", effects) == "unknown"
    assert authority.monotonic_outcome("applied", effects) == "applied"
    declined = [{"kind": authority.ATSPI_ACTION, "role": authority.PRIMARY, "outcome": authority.NOT_APPLIED}]
    assert authority.monotonic_outcome("not_applied", declined) == "not_applied"


def test_the_receipt_supersedes_a_not_applied_verdict_contradicted_by_effects():
    decision = _Issuer({"nodes": {}})._admit_operation(
        "act", _act({"type": "click", "name": "Save", "role": "button"})).decision
    receipt = authority.build_receipt(
        decision=decision, execution=None,
        remote_effects=[{"kind": authority.ATSPI_ACTION, "role": authority.PRIMARY,
                         "outcome": authority.MAY_HAVE_APPLIED}],
        requested_mutation_applied=False)
    assert receipt["requested_mutation_applied"] is None
    assert receipt["completion_source"] == authority.VERDICT_SUPERSEDED_BY_EFFECTS
    assert receipt["retry_safe"] is False and receipt["uncertainty"]


def test_the_public_response_is_never_weaker_than_its_receipt():
    operation = _Issuer({"nodes": {}})._admit_operation(
        "act", _act({"type": "click", "name": "Save", "role": "button"}))
    operation.context.remote_effects.append(
        {"kind": authority.ATSPI_ACTION, "role": authority.PRIMARY, "outcome": authority.APPLIED})
    response = operation.attach({"status": "error", "outcome": "not_applied"})
    assert response["outcome"] == "unknown"
    assert response["authorization"]["requested_mutation_applied"] is None


# -- the same S1/S2 shape in the shared text/value writes -------------------------
# Two more exact instances: a write that raised after dispatch
# was swallowed and the next write route ran. Real sinks, fault injected at
# the provider call.

from src.backends.linux import LinuxBackend  # noqa: E402
from tests.test_exact_authority_contract import _backend, _grant, _installed, native  # noqa: E402,F401


class _TextAcc:
    """An accessible whose write interfaces behave as the test says."""

    def __init__(self, editable: bool = True, legacy: Optional[Callable[[str], Any]] = None,
                 value: Optional[Callable[[float], Any]] = None) -> None:
        self.editable, self.legacy, self.value = editable, legacy, value

    def get_editable_text_iface(self) -> Any:
        return object() if self.editable else None

    def get_text(self) -> Any:
        return SimpleNamespace(setContents=self.legacy) if self.legacy else None

    def get_value(self) -> Any:
        return SimpleNamespace(set_current_value=self.value) if self.value else None


@pytest.fixture()
def text_sink(monkeypatch, native):
    writes: List[tuple] = []
    backend = _backend()

    def editable(acc: Any, text: str) -> Any:
        writes.append(("set_text_contents", text))
        if text == "LOST":
            raise RuntimeError("GLib.Error: Timeout was reached")
        return text != "DECLINE"

    monkeypatch.setattr(_helpers, "_HAS_ATSPI", True)
    monkeypatch.setattr(_helpers, "Atspi", SimpleNamespace(EditableText=SimpleNamespace(set_text_contents=editable)))
    monkeypatch.setattr(LinuxBackend, "_text_write_receipt",
                        lambda self, acc, text, method: {"method": method, "control_state": {}})
    return SimpleNamespace(backend=backend, writes=writes, native=native, monkeypatch=monkeypatch)


def _text_effects(context: Any) -> List[tuple]:
    return [(e.kind, e.outcome) for e in context.execution.effects]


def test_a_lost_editable_text_reply_is_unknown_and_no_other_write_runs(text_sink):
    legacy: List[str] = []
    acc = _TextAcc(editable=True, legacy=lambda text: legacy.append(text) or True)
    text_sink.monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: acc)
    with _installed(_grant(action_type="set_text")) as context:
        with pytest.raises(InputError) as lost:
            text_sink.backend.set_text(text="LOST", name="field")
    assert lost.value.outcome == "unknown"
    assert text_sink.writes == [("set_text_contents", "LOST")]
    assert legacy == [] and text_sink.native.input_verbs == []  # no setContents, no keystrokes
    assert _text_effects(context) == [(authority.ATSPI_TEXT, authority.MAY_HAVE_APPLIED)]


@pytest.mark.parametrize("editable, text", [(False, "x"), (True, "DECLINE")], ids=["no-interface", "declined"])
def test_editable_text_that_applied_nothing_lets_the_legacy_write_run(text_sink, editable, text):
    legacy: List[str] = []
    acc = _TextAcc(editable=editable, legacy=lambda t: legacy.append(t) or True)
    text_sink.monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: acc)
    with _installed(_grant(action_type="set_text")):
        result = text_sink.backend.set_text(text=text, name="field")
    assert legacy == [text] and result["method"] == "atspi_text"
    assert text_sink.writes == ([] if not editable else [("set_text_contents", text)])


def test_a_lost_legacy_setcontents_reply_is_unknown_and_no_keystrokes_follow(text_sink):
    def lost(text: str) -> Any:
        raise RuntimeError("GLib.Error: Timeout was reached")
    acc = _TextAcc(editable=False, legacy=lost)
    text_sink.monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: acc)
    with _installed(_grant(action_type="set_text")) as context:
        with pytest.raises(InputError) as refused:
            text_sink.backend.set_text(text="x", name="field")
    assert refused.value.outcome == "unknown"
    assert text_sink.native.input_verbs == []
    assert _text_effects(context) == [(authority.ATSPI_TEXT, authority.MAY_HAVE_APPLIED)]


@pytest.mark.parametrize("reply, text_route_runs", [
    ("lost", False), ("declined", True), ("applied", False),
])
def test_a_value_write_that_may_have_applied_stops_there(text_sink, reply, text_route_runs):
    def set_current_value(number: float) -> Any:
        if reply == "lost":
            raise RuntimeError("GLib.Error: Timeout was reached")
        return reply == "applied"
    acc = _TextAcc(editable=True, value=set_current_value)
    text_sink.monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: acc)
    text_sink.monkeypatch.setattr(LinuxBackend, "_read_value_text", lambda self, acc: "5")
    with _installed(_grant(action_type="set_value")) as context:
        if reply == "lost":
            with pytest.raises(InputError) as refused:
                text_sink.backend.set_value(value="5", name="slider")
            assert refused.value.outcome == "unknown"
        else:
            text_sink.backend.set_value(value="5", name="slider")
    assert (text_sink.writes == [("set_text_contents", "5")]) is text_route_runs
    value_rows = [o for k, o in _text_effects(context) if k == authority.ATSPI_VALUE]
    assert value_rows == [{"lost": authority.MAY_HAVE_APPLIED, "declined": authority.NOT_APPLIED,
                           "applied": authority.APPLIED}[reply]]
