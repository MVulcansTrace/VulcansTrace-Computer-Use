"""A later stage of a compound call that RAISES is still that stage.

``type`` with a submit and ``fill_form`` are one operation of several
stages. A later stage that raised - its scene refresh refused by the exact
binding after the earlier write dirtied the scene, a failure after its own
click dispatched - used to unwind past the compound: the request envelope
rebuilt a bare result without the completed stages' receipts and wore the
pre-dispatch ``refusal`` label over the already-invoked write, which the
agent projection rightly refused to ship, so the MCP reply kept neither the
stage receipts nor the authorization receipt. The same class of loss reached
``recover``, ``perform`` and any raised failure crossing the typed client.
These tests pin what is published instead, on the session, the typed client
and the agent surface.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Tuple
from unittest.mock import patch

import pytest

from src.mcp_agent_results import _project_agent_result
from src.mcp_server import McpSessionServer
from src.platform import authority, helper_domain
from src.platform.contracts import AuthorityRefusedError, InputError, RouteUnavailableError, WorkerError
from src.platform.dispatch_scope import mark
from src.sdk.client import InProcessClient
from src.sdk.contracts import Request
from src.session_authority import SESSION_OWNER_DAEMON, lasting_refusal_guidance
from src.session_exact_binding import ExactBindingRefused
from tests.test_exact_native_binding import (
    A,
    B,
    _FormWorld,
    _assert_write_kept_submit_unattempted,
    _body,
    _bound,
    _observe,
)
from tests.test_session import FakeBackend, NativeDialogBackend, _ContainmentBackend, _session


def _agent(session: Any, name: str, arguments: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """One call through the real default agent MCP surface over ``session``."""
    server = McpSessionServer(session, tool_surface="agent")
    try:
        with patch("src.vision.ocr.list_text", return_value=[]):
            wire = server._call_tool(1, {"name": name, "arguments": dict(arguments)})
    finally:
        server._dispose()
    block = next(block for block in wire["result"]["content"] if block["type"] == "text")
    return wire, json.loads(block["text"])


def _postcondition(name: str, raw: Dict[str, Any]) -> Tuple[Any, Any, Any]:
    post = _project_agent_result(name, raw)["postcondition"]  # raises on a contract self-violation
    return post["mutation_outcome"], post["retry_allowed"], post["terminal"]


def _node_id(session: Any, name: str) -> str:
    return next(key for key, node in session.scene["nodes"].items() if node.get("name") == name)


# -- 1. the refresh before a node-id or key submit -------------------------------------------


@pytest.mark.parametrize("form", ["node_id_button", "key"])
def test_a_refused_refresh_before_a_node_id_or_key_submit_is_the_pre_submit_stage(
        tmp_path: Path, form: str) -> None:
    """The write dirtied the retained scene; the submit re-resolves no query,
    so `_act_once` refreshed it before dispatching and the binding refusal
    raised out of the whole call. It is now the pre-submit observation
    failing - exactly the query submit's result - with the text kept."""
    session, world = _bound(tmp_path, _FormWorld())
    _observe(session)
    submit = {"button": _node_id(session, "Agent Tools")} if form == "node_id_button" else {"key": "Return"}
    with patch("src.vision.ocr.list_text", return_value=[]):
        raw = _body(session.process({
            "command": "type", "query": {"name": "Ask the Security Agent"}, "text": "persisted-prefix",
            "submit": submit, "settle": 0, "mode": "best_effort"}))
    session.close()
    _assert_write_kept_submit_unattempted(raw, world)
    assert world.text_value == "persisted-prefix" and ("key", A, "Return") not in world.dispatches
    assert raw["enter"]["outcome"] == "applied" and "refusal" not in raw
    assert raw["submit"]["kind"] == ("button" if form == "node_id_button" else "key")
    assert raw["authorization"]["decision"] == "granted"
    assert _postcondition("type", raw) == ("applied", False, False)


def test_the_agent_surface_keeps_the_written_text_and_its_receipt_beside_a_refused_submit_refresh(
        tmp_path: Path) -> None:
    session, world = _bound(tmp_path, _FormWorld())
    _observe(session)
    wire, agent = _agent(session, "type", {
        "query": {"name": "Ask the Security Agent"}, "text": "persisted-prefix", "settle": 0,
        "mode": "best_effort", "submit": {"button": _node_id(session, "Agent Tools")}})
    assert world.dispatches == [("set_text", A)] and world.click_calls == []
    assert agent.get("type") != "NavigationContractError"
    assert (agent["status"], agent["error"]) == ("error", "pre_submit_observation_refused")
    assert agent["enter"]["outcome"] == "applied" and agent["submit"]["attempted"] is False
    assert agent["authorization"]["decision"] == "granted"
    assert (agent["postcondition"]["mutation_outcome"], agent["postcondition"]["retry_allowed"]) == ("applied", False)
    assert wire["result"]["isError"] is True  # the call did not complete; it is not a success


# -- 2. a later form field whose refresh raised -----------------------------------------------


class _TwoFieldWorld(_FormWorld):
    """A second edit field: a form with a later field whose query lookup
    refreshes the scene the first field's write dirtied."""

    def snapshot_tree(self) -> Dict[str, Any]:
        tree = super().snapshot_tree()
        tree["controls"].append({"automation_id": "SecondField", "name": "Second Field", "role": "edit",
                                 "bbox": {"left": 10, "top": 80, "width": 200, "height": 24}})
        return tree


def test_a_later_field_whose_refresh_is_refused_keeps_the_field_written_before_it(tmp_path: Path) -> None:
    session, world = _bound(tmp_path, _TwoFieldWorld())
    _observe(session)
    with patch("src.vision.ocr.list_text", return_value=[]):
        raw = _body(session.process({
            "command": "fill_form", "mode": "best_effort", "settle": 0,
            "fields": {"Ask the Security Agent": "persisted-prefix", "Second Field": "second"}}))
    session.close()
    assert world.dispatches == [("set_text", A)]  # the second field was never written
    assert (raw["status"], raw.get("error"), raw.get("retry_allowed")) == ("error", "field_refused", False)
    assert "refusal" not in raw and raw["fields_filled"] == 1
    first, second = raw["field_results"]
    assert (first["verified"], first["outcome"]) == (True, "applied")
    assert (second["status"], second["outcome"], second["refusal"]["code"]) == (
        "refused", "not_applied", "exact_binding_inconclusive")
    assert raw["execution"]["primary"]["dispatched"] is True and raw["execution"]["retry_safe"] is False
    assert raw["authorization"]["decision"] == "granted"
    assert _postcondition("fill_form", raw) == ("applied", False, False)


# -- 3. a submit stage that raised after its own click dispatched -----------------------------


class _LostAfterSubmitBackend(FakeBackend):
    """The submit click really dispatches; what follows it in the same
    stage then fails (the event journal read below raises)."""

    def __init__(self) -> None:
        super().__init__()
        self.with_input = True
        self.submitted = False

    def set_text(self, text: str = "", **selector: Any) -> Any:
        mark()
        return super().set_text(text=text, **selector)

    def click(self, **selector: Any) -> Any:
        mark()
        self.submitted = True
        return super().click(**selector)


def _journal_lost_after(session: Any, backend: Any, monkeypatch: pytest.MonkeyPatch, flag: str) -> None:
    real = session.event_journal.read

    def read(*args: Any, **kwargs: Any) -> Any:
        if getattr(backend, flag):
            raise OSError("event journal unreadable after the dispatch")
        return real(*args, **kwargs)

    monkeypatch.setattr(session.event_journal, "read", read)


def test_a_submit_stage_that_raised_after_it_dispatched_is_unknown_beside_the_written_text(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    backend = _LostAfterSubmitBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        _journal_lost_after(session, backend, monkeypatch, "submitted")
        raw = session.process({
            "command": "type", "mode": "best_effort", "query": {"name": "Ask the Security Agent"},
            "text": "persisted-prefix", "settle": 0, "observe": False,
            "submit": {"button": {"name": "Agent Tools", "role": "button"}}})
    session.close()
    assert backend.text_value == "persisted-prefix" and len(backend.click_calls) == 1
    assert raw["status"] == "error" and "refusal" not in raw
    assert (raw["enter"]["outcome"], raw["enter"]["verified"]) == ("applied", True)
    staged = raw["submit"]["result"]
    assert (staged["status"], staged["outcome"], staged["raised"], staged["retry_allowed"]) == (
        "error", "unknown", "OSError", False)
    assert staged["execution"]["primary"]["dispatched"] is True  # the stage's own slice
    assert raw["authorization"]["decision"] == "granted"
    assert _postcondition("type", raw) == ("unknown", False, True)


def _lasting_helper_refusal() -> AuthorityRefusedError:
    """A worker's covered-helper refusal that recurs until the worker is replaced."""
    return helper_domain.refusal(
        authority.HELPER_DOMAIN_UNAVAILABLE, "the worker's helper channel is broken", stage="binding",
        channel="broken", until=helper_domain.UNTIL_WORKER_REPLACED, cause="no_reply", since=1791900000.0)


def _raise_in_submit_stage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any, *,
                           dispatched_first: bool) -> Tuple[Dict[str, Any], BaseException]:
    """A `type` whose text write runs for real and whose submit stage raises
    `make(session)` - after the stage's own primitive ran when
    `dispatched_first`. The shipped executor hands a backend refusal back as
    the stage's result; this is anything that raises past it instead."""
    backend = _LostAfterSubmitBackend()
    session = _session(tmp_path, backend)
    session.session_owner = SESSION_OWNER_DAEMON
    real = session._act_once
    raised: list = []

    def act_once(action: Dict[str, Any], *args: Any, **kwargs: Any) -> Any:
        if action.get("type") == "enter_text":
            return real(action, *args, **kwargs)
        if dispatched_first:
            mark()  # the submit's own primitive was invoked
        raised.append(make(session))
        raise raised[-1]

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        monkeypatch.setattr(session, "_act_once", act_once)
        raw = session.process({
            "command": "type", "mode": "best_effort", "query": {"name": "Ask the Security Agent"},
            "text": "persisted-prefix", "settle": 0, "observe": False,
            "submit": {"button": {"name": "Agent Tools", "role": "button"}}})
    session.close()
    assert backend.text_value == "persisted-prefix" and backend.click_calls == []
    assert raw["status"] == "error" and "refusal" not in raw and raw["enter"]["outcome"] == "applied"
    assert raw["authorization"]["decision"] == "granted"
    assert raw["submit"]["result"]["raised"] == type(raised[-1]).__name__
    return raw, raised[-1]


@pytest.mark.parametrize(("make", "status", "code"), [
    pytest.param(lambda _session: _lasting_helper_refusal(), "refused",
                 authority.HELPER_DOMAIN_UNAVAILABLE, id="effect_sink"),
    pytest.param(lambda _session: RouteUnavailableError("no route to the submit button", route="atspi"),
                 "refused", "route_unavailable", id="route"),
    pytest.param(lambda _session: ValueError("the submit target could not be prepared"), "error", None,
                 id="untyped"),
])
def test_a_submit_stage_that_raised_before_it_dispatched_is_that_stage_not_applied(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any, status: str, code: Any) -> None:
    """Raised before the stage dispatched: that stage is not applied -
    `refused` with its refusal for a typed refusal, an effect sink's with its
    own guidance addressed to the session's owner - the text and the receipt
    kept, the call not retryable, no pre-dispatch label on the call."""
    raw, exc = _raise_in_submit_stage(tmp_path, monkeypatch, make, dispatched_first=False)
    staged = raw["submit"]["result"]
    assert (staged["status"], staged["outcome"]) == (status, "not_applied")
    if code is not None:
        assert (raw["error"], staged["refusal"]["code"]) == ("submit_refused", code)
    if isinstance(exc, AuthorityRefusedError):
        assert staged["next"] == {"command": None, "reason": lasting_refusal_guidance(
            exc.receipt, owner=SESSION_OWNER_DAEMON)}
    assert _postcondition("type", raw) == ("applied", False, False)


@pytest.mark.parametrize(("make", "code"), [
    pytest.param(lambda session: session._exact_binding_error("exact_binding_inconclusive"),
                 "exact_binding_inconclusive", id="exact_binding"),
    pytest.param(lambda _session: AuthorityRefusedError("authority_revoked", "the operation's grant was revoked"),
                 "authority_revoked", id="effect_sink"),
])
def test_a_refusal_raised_after_the_submit_dispatched_rides_as_its_later_refusal(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any, code: str) -> None:
    """Raised after the stage's own primitive ran, a refusal describes what
    was not run: the stage is `unknown` and unreplayable, the refusal rides
    under `later_refusal`, and neither the stage nor the call wears the
    pre-dispatch `refusal` label."""
    raw, _exc = _raise_in_submit_stage(tmp_path, monkeypatch, make, dispatched_first=True)
    staged = raw["submit"]["result"]
    assert (staged["status"], staged["outcome"], staged["retry_allowed"]) == ("error", "unknown", False)
    assert "refusal" not in staged and staged["later_refusal"]["code"] == code
    assert staged["execution"]["primary"]["dispatched"] is True
    assert _postcondition("type", raw) == ("unknown", False, True)


# -- 4. a request-level refusal after the requested mutation's primitive ran ------------------


@pytest.mark.parametrize("make_refusal", [
    pytest.param(lambda session: session._exact_binding_error("exact_binding_inconclusive"), id="exact_binding"),
    pytest.param(lambda session: AuthorityRefusedError(
        "authority_revoked", "the operation's grant was revoked"), id="effect_sink"),
])
def test_a_refusal_after_the_primitive_ran_is_published_without_the_pre_dispatch_label(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make_refusal: Any) -> None:
    """The request envelope's post-dispatch shape: `unknown`, no replay, the
    refusal under `later_refusal`. Wearing `refusal` it contradicted the
    invoked primary, and the agent projection threw the whole result away."""
    session = _session(tmp_path, FakeBackend())

    def act_then_refused(*_args: Any, **_kwargs: Any) -> Any:
        mark()  # the requested mutation's own primitive
        raise make_refusal(session)

    monkeypatch.setattr(session, "act", act_then_refused)
    request = {"mode": "best_effort", "action": {"type": "press_key", "key": "a"}, "observe": False}
    raw = session.process({"command": "act", **request})
    assert (raw["status"], raw["outcome"], raw["retry_allowed"]) == ("error", "unknown", False)
    assert "refusal" not in raw and raw["later_refusal"]["after_dispatch"] is True
    assert raw["execution"]["primary"]["dispatched"] is True
    assert _postcondition("act", raw) == ("unknown", False, True)
    _wire, agent = _agent(session, "act", request)
    assert agent.get("type") != "NavigationContractError"
    assert agent["authorization"]["decision"] == "granted"
    assert agent["postcondition"]["mutation_outcome"] == "unknown"


# -- 5. a raised failure keeps its authorization receipt ---------------------------------------


def test_a_raised_failure_after_dispatch_keeps_its_authorization_across_the_typed_client(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    session = _session(tmp_path, FakeBackend())

    def act_then_lost(*_args: Any, **_kwargs: Any) -> Any:
        mark()
        raise WorkerError("the worker reply was lost after the key", outcome="unknown")

    monkeypatch.setattr(session, "act", act_then_lost)
    request = {"mode": "best_effort", "action": {"type": "press_key", "key": "a"}, "observe": False}
    response = InProcessClient(session).process(Request(command="act", args=dict(request)))
    assert response.ok is False and response.error is not None
    assert response.error.type == "WorkerError" and response.error.details is not None
    receipt = response.error.details["authorization"]
    assert (receipt["decision"], receipt["requested_mode"], receipt["retry_safe"]) == ("granted", "best_effort", False)
    assert response.error.details["execution"]["primary"]["dispatched"] is True
    _wire, agent = _agent(session, "act", request)
    assert agent["authorization"]["decision"] == "granted"
    assert (agent["postcondition"]["mutation_outcome"], agent["postcondition"]["terminal"]) == ("unknown", True)


# -- 6. other compound surfaces -------------------------------------------------------------------


class _TwoFieldBackend(FakeBackend):
    """Two form fields; the second field's write lands and its
    acknowledgement is lost (the backend says so: `unknown`)."""

    def __init__(self) -> None:
        super().__init__()
        self.with_input = True
        self.values: Dict[str, str] = {}

    def snapshot_tree(self) -> Dict[str, Any]:
        tree = super().snapshot_tree()
        tree["controls"].extend([
            {"automation_id": "FirstField", "name": "First Field", "role": "edit",
             "bbox": {"left": 10, "top": 70, "width": 200, "height": 24}},
            {"automation_id": "SecondField", "name": "Second Field", "role": "edit",
             "bbox": {"left": 10, "top": 100, "width": 200, "height": 24}},
        ])
        return tree

    def set_text(self, text: str = "", **selector: Any) -> Any:
        mark()
        self.values[str(selector.get("automation_id"))] = text
        result = super().set_text(text=text, **selector)
        if selector.get("automation_id") == "SecondField":
            raise InputError("the second field's write acknowledgement was lost", outcome="unknown")
        return result


def test_a_form_field_whose_write_is_unknown_makes_the_form_unknown_not_applied(tmp_path: Path) -> None:
    backend = _TwoFieldBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        raw = session.process({"command": "fill_form", "mode": "best_effort", "settle": 0,
                               "fields": {"First Field": "one", "Second Field": "two"}})
    session.close()
    assert backend.values == {"FirstField": "one", "SecondField": "two"}
    # One vocabulary with `type`: an unknown stage is an unknown call, terminal and never replayed.
    assert _postcondition("fill_form", raw) == ("unknown", False, True)
    first, second = raw["field_results"]
    assert (first.get("outcome"), second.get("outcome"), second["verified"]) == ("applied", "unknown", False)


class _MarkedContainmentBackend(_ContainmentBackend):
    """A wheel step that marks its dispatch, as the real backend's does."""

    def scroll(self, direction: str = "down", amount: int = 3, coords: Any = None, **kwargs: Any) -> Any:
        mark()
        return super().scroll(direction, amount, coords, **kwargs)


def test_a_refused_observation_after_a_wheel_step_keeps_the_scroll_it_made(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The binding gate refuses the observation that follows a wheel step
    (the bound surface became inconclusive): the scroll stays reported, with
    no containment claimed, instead of an unwind that lost `scrolled` and
    wore a pre-dispatch refusal over the scroll itself."""
    backend = _MarkedContainmentBackend()
    session = _session(tmp_path, backend)

    def gate() -> None:
        if backend.scroll_calls:
            raise ExactBindingRefused({"code": "exact_binding_inconclusive",
                                       "message": "the bound window's liveness could not be determined"})

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe()
        monkeypatch.setattr(session, "_require_exact_surface", gate)
        raw = session.process({"command": "scroll_into_view", "query": {"name": "Contained row"},
                               "mode": "best_effort"})
    session.close()
    assert len(backend.scroll_calls) == 1  # no further wheel over an unverified view
    assert (raw["status"], raw["error"], raw["scrolled"], raw["fully_visible"]) == (
        "error", "post_scroll_observation_refused", 1, False)
    assert "refusal" not in raw and raw["execution"]["primary"]["dispatched"] is True
    assert _postcondition("scroll_into_view", raw) == ("applied", False, False)


class _LostNativeDismissBackend(NativeDialogBackend):
    """The native dialog's Cancel click is sent and its worker reply lost."""

    def click(self, **selector: Any) -> Any:
        self.click_calls.append(selector)
        raise WorkerError("the worker reply to Cancel was lost", outcome="unknown")


def test_a_recover_step_whose_worker_reply_was_lost_is_reported_not_raised(tmp_path: Path) -> None:
    """`WorkerError(unknown)` is a `PlatformError`, not an `InputError`: the
    step's uncertainty guard let it escape `recover` with every entry. (A
    session attached to nothing: recover presses a native dialog's Cancel
    only there.)"""
    backend = _LostNativeDismissBackend(attached=False)
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        raw = session.process({"command": "recover", "mode": "best_effort"})
    session.close()
    assert backend.click_calls == [{"name": "Cancel", "role": "button"}]  # nothing after the lost Cancel
    (entry,) = raw["dialogs"]
    assert (entry["outcome"], entry["dismissed"]) == ("unknown", False)
    assert "lost" in entry["error"]
    assert raw["outcome"] == "unknown" and raw["authorization"]["decision"] == "granted"
    assert _postcondition("recover", raw)[0] == "unknown"


def test_restoring_the_exact_surface_never_raises_a_lost_activation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`_restore_exact_surface` runs in `act`'s and `recover`'s `finally`
    and promises never to raise: an activation whose worker reply was lost
    (`WorkerError(unknown)`, not an `InputError`) escaped it and replaced the
    result - or the exception - of the call it was cleaning up after."""
    session, world = _bound(tmp_path)
    world.window_id = B  # left on another surface by some visit

    def lost_activation(window_id: Any = None, **_selector: Any) -> Any:
        world.switch_calls.append(str(window_id))
        raise WorkerError("the worker reply to the activation was lost", outcome="unknown")

    monkeypatch.setattr(world, "switch_window", lost_activation)
    try:
        assert session._restore_exact_surface() is None
    finally:
        session.close()
    assert world.switch_calls[-1] == A  # it did try to go back, once


class _KeyThenLostBackend(FakeBackend):
    def __init__(self) -> None:
        super().__init__()
        self.pressed = False

    def press_key(self, key: str = "") -> Any:
        mark()
        self.pressed = True
        return super().press_key(key=key)


def test_a_perform_step_that_raised_after_it_dispatched_is_unknown_not_failed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    backend = _KeyThenLostBackend()
    session = _session(tmp_path, backend)
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        _journal_lost_after(session, backend, monkeypatch, "pressed")
        raw = session.process({"command": "perform", "mode": "best_effort", "plan": {"steps": [
            {"step_id": "open", "action": {"type": "click", "query": {"name": "Agent Tools", "role": "button"}}},
            {"step_id": "key", "action": {"type": "press_key", "key": "F5"}},
        ]}})
    session.close()
    assert len(backend.click_calls) == 1 and backend.pressed is True
    # A step that raised after its key was sent is unknown - never a plain
    # `failed` beside an applied step, which projected as `applied`, not terminal.
    assert _postcondition("perform", raw) == ("unknown", False, True)
    assert (raw["status"], raw["stopped_at"], raw["completed_steps"]) == ("unknown", "key", ["open"])
    opened, key = raw["steps"]
    assert opened["status"] == "applied"
    assert (key["status"], key.get("outcome")) == ("unknown", "unknown")
