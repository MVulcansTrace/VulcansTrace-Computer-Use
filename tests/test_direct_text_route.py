"""The direct semantic text route of ``type``.

GTK 4.22 answers AT-SPI ``GrabFocus`` and ``Component.ScrollTo`` with
``org.freedesktop.DBus.Error.NotSupported`` while application state may still
change. ``type`` used to dispatch both as preparation before its
EditableText write; the raised preparation made the operation terminal and
every GTK4 text entry ended ``unknown`` with the text unwritten.
The repair chooses, before any effect, a route that
needs no keyboard focus for a whole-value replacement: one object-addressed
EditableText write on the freshly resolved control, read back from that same
object - no activation, reveal, realization scroll, focus or fallback tier.

The executor/worker cases run the real ``Executor._act_enter_text``, the real
admission, the real worker ingress and the real ``LinuxBackend`` method; only
the GIR calls and the xdotool subprocess are faked.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional

import pytest

from src.backends.linux import LinuxBackend
from src.backends.linux.atspi import DIRECT_TEXT_ROUTE_UNAVAILABLE
from src.platform import a11y_worker, authority
from src.platform.contracts import InputError, RouteUnavailableError
from src.platform.dispatch_scope import request_scope
from src.script.executor import Executor
from src.script.jsonl import TraceLogger
from src.script.schema import DIRECT_SEMANTIC_TEXT_ROUTE
from tests.test_b4_repair10_operation_terminal import SCENE, _Field, _journal, _Operation
from tests.test_b4_repair7_recipient_instance import _act, _selector
from tests.test_b4_repair8_outcome_monotonic import _LedgerDesktop, _TextAcc, text_sink  # noqa: F401
from tests.test_exact_authority_contract import _grant, _installed, native  # noqa: F401
from tests.test_session import FakeBackend, _session


class _ClientOperation(_Operation):
    """The proxy, re-raising a worker's typed route refusal as the
    real a11y client does (``refusal`` crosses as data and is rebuilt)."""

    def invoke(self, method: str, kwargs: Dict[str, Any]) -> Any:
        try:
            return super().invoke(method, kwargs)
        except InputError as exc:
            if isinstance(exc.__cause__, RouteUnavailableError):
                raise exc.__cause__ from None
            raise


def _type_into_notes(monkeypatch, tmp_path, *, route: Optional[str], text: str = "authorized",
                     presented: Optional[str] = None, readback: Optional[str] = None,
                     **field: Any) -> Dict[str, Any]:
    """``type`` into Notes through the real executor and worker; GrabFocus
    and ScrollTo behave as GTK 4.22 does (they raise after dispatch)."""
    field.setdefault("grab", "lost")
    field.setdefault("scroll", "lost")
    desk = _LedgerDesktop(monkeypatch)
    target = _Field(monkeypatch, desk, **field)
    if readback is not None:
        monkeypatch.setattr(desk.backend, "_get_control_info",
                            lambda acc: {"focused": desk.focused, "value": readback})
    request_action = {"type": "enter_text", "target": "tree:40", "text_value": text, "replace": True}
    if route is not None:
        request_action["text_route"] = route
    operation = _ClientOperation(desk, _act(request_action))

    class _Backend:
        direct_text_replacement = True

        def get_window_info(self) -> Dict[str, Any]:
            return {"focused": False, "window_id": 4242}

        def switch_window(self, **kw: Any) -> Any:
            desk.effects.append(("switch_window",))
            return "switched"

        def focus(self, **kw: Any) -> Any:
            return operation.invoke("focus", kw)

        def scroll_into_view(self, **kw: Any) -> Any:
            return operation.invoke("scroll_into_view", kw)

        def set_text(self, **kw: Any) -> Any:
            return operation.invoke("set_text", {**kw, "text": presented} if presented is not None else kw)

        def get_control_state(self, **kw: Any) -> Dict[str, Any]:
            return {"focused": desk.focused, "value": target.acc.text}

    executor = Executor({"actions": []}, TraceLogger(output=str(tmp_path / "trace.jsonl")))
    action = {**request_action, **_selector(SCENE, "tree:40"), "verify": "auto"}
    action.pop("target")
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
            "written": target.acc.text, "twin": target.twin.text, "restriction": restriction,
            "ledger": [(r["kind"], r["outcome"]) for r in receipt["effects"]],
            "public": response["outcome"], "receipt": receipt, "journal": _journal(tmp_path / "journal.jsonl")}


def _preparation(row: Dict[str, Any]) -> List[tuple]:
    return [e for e in row["sink"] if e[0] in ("grab_focus", "scroll_to", "switch_window")
            or (e[0] == "xdotool" and e[1] in ("mousemove", "click", "key", "type", "windowactivate"))]


# -- executor + worker: the route itself ----------------------------------------------


def test_gtk4_preparation_failure_stops_the_focus_path_before_the_write(monkeypatch, tmp_path):
    """The defect, reproduced: on the focus path GTK4's raised ScrollTo is an
    uncertain preparation, so the write never runs and the outcome is unknown."""
    row = _type_into_notes(monkeypatch, tmp_path, route=None, editable="available")
    assert isinstance(row["error"], InputError) and row["error"].outcome == "unknown"
    assert row["written"] == ""
    assert ("scroll_to", "notes-1") in row["sink"]


def test_direct_route_writes_once_with_no_preparation_and_verifies_the_same_object(monkeypatch, tmp_path):
    row = _type_into_notes(monkeypatch, tmp_path, route=DIRECT_SEMANTIC_TEXT_ROUTE, editable="available")
    assert row["error"] is None, row["error"]
    assert row["calls"] == ["set_text"]
    assert _preparation(row) == []
    assert [e for e in row["sink"] if e[0] == "editable_text"] == [("editable_text", "notes-1", "authorized")]
    assert row["written"] == "authorized"
    result = row["result"]
    assert result["route"] == DIRECT_SEMANTIC_TEXT_ROUTE
    assert result["verified"] is True and result["verification"] == "control_value"
    assert result["focus_method"] is None and result["scroll_method"] is None
    assert row["ledger"] == [(authority.ATSPI_TEXT, authority.APPLIED)]
    assert row["restriction"] is None
    assert row["public"] == "applied" and set(row["journal"]) == {"applied"}


def test_a_control_without_editable_text_refuses_before_anything_is_sent(monkeypatch, tmp_path):
    row = _type_into_notes(monkeypatch, tmp_path, route=DIRECT_SEMANTIC_TEXT_ROUTE, editable="absent")
    assert isinstance(row["error"], RouteUnavailableError)
    assert row["error"].code == DIRECT_TEXT_ROUTE_UNAVAILABLE
    assert "real_focus: true" in row["error"].route
    assert row["sink"] == [] and row["written"] == ""
    assert row["ledger"] == []
    assert row["public"] == "not_applied" and row["receipt"]["retry_safe"] is True


def test_a_declined_write_is_not_handed_to_another_route(monkeypatch, tmp_path):
    row = _type_into_notes(monkeypatch, tmp_path, route=DIRECT_SEMANTIC_TEXT_ROUTE, editable="declines")
    assert isinstance(row["error"], InputError) and row["error"].outcome == "not_applied"
    assert [e for e in row["sink"] if e[0] == "editable_text"] == [("editable_text", "notes-1", "authorized")]
    assert _preparation(row) == [] and row["written"] == ""
    assert row["calls"] == ["set_text"]


def test_a_readback_that_does_not_show_the_text_stays_unknown_and_is_not_written_again(monkeypatch, tmp_path):
    row = _type_into_notes(monkeypatch, tmp_path, route=DIRECT_SEMANTIC_TEXT_ROUTE, editable="available",
                           readback="something else")
    assert row["error"] is not None and getattr(row["error"], "outcome", None) == "unknown"
    assert [e for e in row["sink"] if e[0] == "editable_text"] == [("editable_text", "notes-1", "authorized")]
    assert row["calls"] == ["set_text"] and _preparation(row) == []
    assert row["public"] == "unknown" and row["receipt"]["retry_safe"] is False


def test_the_direct_write_carries_only_the_admitted_text(monkeypatch, tmp_path):
    row = _type_into_notes(monkeypatch, tmp_path, route=DIRECT_SEMANTIC_TEXT_ROUTE, editable="available",
                           presented="unapproved")
    assert row["error"] is not None
    assert [e for e in row["sink"] if e[0] == "editable_text"] == []
    assert row["written"] == "" and _preparation(row) == []


def test_a_replaced_recipient_is_not_written(monkeypatch, tmp_path):
    """The bound control is replaced by a same-named twin at the same place
    (a new object instance): the worker's re-proof of the admitted object
    refuses, and neither object is written."""
    real_field = _Field.__init__

    def field_init(self, mp, desk, **kw):
        real_field(self, mp, desk, **kw)
        desk.live([self.twin])

    monkeypatch.setattr(_Field, "__init__", field_init)
    row = _type_into_notes(monkeypatch, tmp_path, route=DIRECT_SEMANTIC_TEXT_ROUTE, editable="available")
    assert row["error"] is not None
    assert [e for e in row["sink"] if e[0] == "editable_text"] == []
    assert row["written"] == "" and row["twin"] == ""


def test_a_gtk4_entry_answering_raw_role_text_is_written(monkeypatch, tmp_path):
    """GTK 4's entry answers the AT-SPI role ``text`` (an editable text
    widget), which the walk normalizes to ``edit``. The sink presents that same
    vocabulary; read as the static-label ``text``, it refused every GTK4 write
    as a role mismatch (found live once the write was finally reached)."""
    real_field = _Field.__init__

    def field_init(self, mp, desk, **kw):
        real_field(self, mp, desk, **kw)
        self.acc.role = "text"

    monkeypatch.setattr(_Field, "__init__", field_init)
    row = _type_into_notes(monkeypatch, tmp_path, route=DIRECT_SEMANTIC_TEXT_ROUTE, editable="available")
    assert row["error"] is None, row["error"]
    assert row["written"] == "authorized"
    assert row["ledger"] == [(authority.ATSPI_TEXT, authority.APPLIED)]


# -- the Linux backend sink ------------------------------------------------------------


def test_direct_write_reads_back_the_written_object(text_sink):
    acc = _TextAcc(editable=True)
    seen: List[Any] = []
    text_sink.monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: acc)
    text_sink.monkeypatch.setattr(LinuxBackend, "_text_write_receipt",
                                  lambda self, written, text, method: seen.append(written) or
                                  {"method": method, "control_state": {"text": text}})
    with _installed(_grant(action_type="set_text")):
        receipt = text_sink.backend.set_text(text="x", name="field", direct=True)
    assert text_sink.writes == [("set_text_contents", "x")]
    assert seen == [acc] and receipt["control_state"] == {"text": "x"}
    assert text_sink.native.input_verbs == []


@pytest.mark.parametrize("text, outcome", [("DECLINE", "not_applied"), ("LOST", "unknown")])
def test_direct_write_has_no_second_tier(text_sink, text, outcome):
    legacy: List[str] = []
    acc = _TextAcc(editable=True, legacy=lambda t: legacy.append(t) or True)
    text_sink.monkeypatch.setattr(LinuxBackend, "_find_single", lambda self, **sel: acc)
    with _installed(_grant(action_type="set_text")):
        with pytest.raises(InputError) as stopped:
            text_sink.backend.set_text(text=text, name="field", direct=True)
    assert stopped.value.outcome == outcome
    assert text_sink.writes == [("set_text_contents", text)]
    assert legacy == [] and text_sink.native.input_verbs == []


# -- session: the route is chosen before any effect -----------------------------------


class _DirectBackend(FakeBackend):
    direct_text_replacement = True

    def __init__(self) -> None:
        super().__init__()
        self.with_input = True
        self.calls: List[tuple] = []
        self.refuse_direct = False

    def snapshot_tree(self) -> Dict[str, Any]:
        # The provider role of an entry, so fill_form's role-qualified field
        # query resolves it.
        tree = super().snapshot_tree()
        for control in tree["controls"]:
            if control.get("automation_id") == "AgentQueryInput":
                control["role"] = "edit"
        return tree

    def set_text(self, text: str = "", direct: bool = False, **selector: Any) -> Any:
        self.calls.append(("set_text", direct))
        if direct and self.refuse_direct:
            raise RouteUnavailableError("no EditableText", route="real_focus: true",
                                        code=DIRECT_TEXT_ROUTE_UNAVAILABLE)
        self.text_value = text
        return {"method": "atspi_editable_text", "control_state": {"text": text}}

    def focus(self, **selector: Any) -> Any:
        self.calls.append(("focus",))
        return super().focus(**selector)

    def scroll_into_view(self, **selector: Any) -> Any:
        self.calls.append(("scroll_into_view",))
        return "atspi_component_scroll"

    def switch_window(self, window_id: Any = None, **selector: Any) -> Any:
        self.calls.append(("switch_window",))
        return super().switch_window(window_id=window_id, **selector)

    def press_key(self, key: str = "") -> Any:
        self.calls.append(("press_key", key))
        return super().press_key(key=key)

    def type_text(self, text: str = "") -> Any:
        self.calls.append(("type_text",))
        return super().type_text(text=text)


QUERY = {"name": "ask the security agent"}


def _typed(tmp_path, backend: _DirectBackend, **kwargs: Any) -> Dict[str, Any]:
    from unittest.mock import patch

    session = _session(tmp_path, backend)
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            session.observe(label="initial")
            return session.type(query=QUERY, settle=0, observe=False, **kwargs)
    finally:
        session.close()


def test_a_plain_replacement_takes_the_direct_route(tmp_path):
    backend = _DirectBackend()
    result = _typed(tmp_path, backend, text="hello")
    assert result["status"] == "ok", result
    assert backend.calls == [("set_text", True)]
    assert backend.text_value == "hello"
    assert result["enter"]["verified"] is True


@pytest.mark.parametrize("kwargs", [
    {"real_focus": True},
    {"replace": False},
    {"submit": {"key": "Return"}},
], ids=["explicit-focus", "append", "key-submit"])
def test_a_request_that_needs_focus_keeps_the_focus_path(tmp_path, kwargs):
    backend = _DirectBackend()
    _typed(tmp_path, backend, text="hello", **kwargs)
    assert ("set_text", True) not in backend.calls
    assert ("focus",) in backend.calls


def test_a_button_submit_still_takes_the_direct_route_for_the_text(tmp_path):
    backend = _DirectBackend()
    _typed(tmp_path, backend, text="hello", submit={"button": {"name": "agent tools"}})
    assert backend.calls[0] == ("set_text", True)
    assert ("focus",) not in backend.calls


def test_a_refused_direct_write_opens_no_keyboard_route(tmp_path):
    backend = _DirectBackend()
    backend.refuse_direct = True
    backend.focused_control = True  # even a focused target gets no keystrokes
    result = _typed(tmp_path, backend, text="hello")
    assert result["status"] == "refused" and result["outcome"] == "not_applied"
    assert result["retry_allowed"] is False
    assert backend.calls == [("set_text", True)]
    assert backend.text_value == ""


def test_fill_form_fields_keep_focus_only_for_a_key_submit(tmp_path):
    from unittest.mock import patch

    for submit, direct in ((None, True), ({"key": "Return"}, False)):
        backend = _DirectBackend()
        session = _session(tmp_path / str(direct), backend)
        try:
            with patch("src.vision.ocr.list_text", return_value=[]):
                session.observe(label="initial")
                session.fill_form({"ask the security agent": "hello"}, submit=submit, settle=0)
        finally:
            session.close()
        assert (("set_text", True) in backend.calls) is direct
        assert (("focus",) in backend.calls) is not direct


def test_direct_is_accepted_at_worker_ingress_only_as_a_narrowing_flag(monkeypatch):
    """``direct`` presented to the worker can only remove routes: it needs
    no grant ownership, while an unknown field still refuses."""
    operation = _Operation(_LedgerDesktop(monkeypatch), _act({"type": "enter_text", "target": "tree:40",
                                                                "text_value": "authorized", "replace": True}))
    grant = operation.op.decision.grant
    base = {"method": "set_text", "pid": 777, "window_id": "4242", "args": [],
            "operation_grant": grant.to_wire(), "dispatch_id": "ingress-1"}
    selector = _selector(SCENE, "tree:40")
    accepted = copy.deepcopy(base) | {"kwargs": {**selector, "text": "authorized", "direct": True}}
    refused = copy.deepcopy(base) | {"kwargs": {**selector, "text": "authorized", "bogus": True},
                                     "dispatch_id": "ingress-2"}
    monkeypatch.setattr(LinuxBackend, "set_text", lambda self, **kw: {"method": "stub", "control_state": {}})
    with request_scope():
        with authority.executing(operation.op.context):
            assert a11y_worker._op_backend_call(accepted)["value"]["method"] == "stub"
            with pytest.raises(Exception) as unknown_field:
                a11y_worker._op_backend_call(refused)
    assert "bogus" in str(unknown_field.value)
