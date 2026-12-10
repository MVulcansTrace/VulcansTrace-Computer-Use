"""Every effect-bearing field has one authoritative owner.

Three blocker
families, one invariant:

* A field the grant leaves unspecified is not caller-authorized: an
  added address, location or value refuses; worker-resolved addressing is
  never replaced by caller addressing.
* A derivation preimage is authoritative only as the latest content the
  worker itself read from the exact element on the exact recipient, with no
  content-capable dispatch since.
* Recipient identity is complete (the frame's D-Bus address is its
  identity) and non-optional: omitted, forged, added, empty or malformed
  identities refuse.

Tests drive ``a11y_worker._op_backend_call`` (the real ingress) with a
recording backend; every refusal asserts the backend was never even bound.
"""

from __future__ import annotations

import inspect
from typing import Any, Dict, List, Mapping, Optional

import pytest

from src.backends.linux import LinuxBackend
from src.platform import a11y_worker, authority
from src.platform.contracts import AuthorityRefusedError
from src.session_authority import SessionAuthorityMixin, admit_standalone
from tests.authority_helpers import admission_context

X11 = {"pid": 777, "window_id": "4242"}
OTHER_X11 = {"pid": 31337, "window_id": "5151"}
ADDRESS = {"bus_name": ":1.42", "object_path": "/org/a11y/atspi/accessible/7"}
NATIVE = {"pid": 888, "atspi_root": 0, "atspi_path": [1], "atspi_title": "Doc", "atspi_address": ADDRESS}


class _World:
    """A recording backend whose reads answer per (recipient, element)."""

    def __init__(self) -> None:
        self.recipient: Optional[str] = None
        self.bound: List[Dict[str, Any]] = []
        self.entered: List[tuple[Any, ...]] = []
        self.content: Dict[tuple[str, Any], str] = {}
        self.points: Dict[tuple[str, Any], Dict[str, int]] = {}

    def ensure(self, pid=None, window_id=None, **kwargs):
        self.bound.append({"pid": pid, "window_id": window_id, **kwargs})
        self.recipient = str(window_id or pid)
        return self

    def _resolve(self, name: Any) -> None:
        # What the real ``_find_single`` records: the object
        # instance this read resolved - here, one per (recipient, name).
        authority.note_resolution({"bus_name": ":1.1", "object_path": f"/obj/{self.recipient}/{name}"})

    def get_control_state(self, automation_id="", name=None, name_re="", role="", index=0, bbox=None, **kw):
        self._resolve(name)
        value = self.content.get((self.recipient, name))
        return None if value is None else {"name": "a label that is not content", "role": role, "value": value}

    def control_coords(self, name=None, **kw):
        self._resolve(name)
        return self.points.get((self.recipient, name))

    def snapshot_tree(self, *args, **kwargs):
        return {"controls": [{"name": value} for value in self.content.values()]}

    def __getattr__(self, method):
        if method.startswith("_"):
            raise AttributeError(method)

        def record(*args, **kwargs):
            self.entered.append((method, args, kwargs))
            return "ok"
        return record


@pytest.fixture()
def world(monkeypatch: pytest.MonkeyPatch) -> _World:
    backend = _World()
    monkeypatch.setattr(a11y_worker, "_BACKEND", None)
    monkeypatch.setattr(a11y_worker, "_ensure_backend", backend.ensure)
    monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))
    return backend


_COUNTER = {"n": 0}


def _grant(action: Mapping[str, Any], intended: Mapping[str, Any] = X11, *, operation: str = "act",
           anchor: Optional[Mapping[str, Any]] = None) -> authority.OperationGrant:
    request = {"mode": "best_effort", "action": dict(action)} if operation == "act" else dict(action)
    decision = authority.admit(operation, request, admission_context(
        worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, target_identity=dict(intended),
        anchor_context=dict(anchor or {})))
    assert decision.grant is not None, decision.denial
    return decision.grant


def _dispatch(grant, method: str, kwargs: Mapping[str, Any], recipient: Mapping[str, Any] = X11, *,
              derived: Optional[List[Dict[str, Any]]] = None, plan_index: Optional[int] = None,
              wire: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    _COUNTER["n"] += 1
    params: Dict[str, Any] = {"method": method, **dict(recipient), "args": [], "kwargs": dict(kwargs),
                              "operation_grant": wire if wire is not None else grant.to_wire(),
                              "dispatch_id": f"r5:{_COUNTER['n']}"}
    if derived is not None:
        params["derived_material"] = derived
    if plan_index is not None:
        params["plan_index"] = plan_index
    return params


def _read(world, grant, method: str, kwargs: Mapping[str, Any], recipient: Mapping[str, Any] = X11,
          plan_index: Optional[int] = None) -> None:
    params: Dict[str, Any] = {"method": method, **dict(recipient), "args": [], "kwargs": dict(kwargs),
                              "operation_grant": grant.to_wire()}
    if plan_index is not None:
        params["plan_index"] = plan_index
    a11y_worker._op_backend_call(params)


def _refused(world: _World, params: Dict[str, Any], code: str, detail: Optional[str] = None) -> AuthorityRefusedError:
    """Refuses with ``code`` before the backend is bound or entered."""
    bound, entered = len(world.bound), len(world.entered)
    with pytest.raises(AuthorityRefusedError) as info:
        a11y_worker._op_backend_call(params)
    assert info.value.code == code, info.value
    if detail is not None:
        found = (info.value.receipt.get("mismatch") or {}).get("detail") or info.value.receipt.get("detail")
        assert found == detail, info.value.receipt
    assert len(world.bound) == bound and len(world.entered) == entered
    return info.value


def _executes(world: _World, params: Dict[str, Any]) -> Dict[str, str]:
    entered = len(world.entered)
    a11y_worker._op_backend_call(params)
    assert len(world.entered) == entered + 1
    return params["_authority_sources"]


SAVE = {"type": "click", "name": "Save", "role": "button"}
SAVE_KW = {"name": "Save", "role": "button"}
REGION = {"left": 890, "top": 690, "width": 20, "height": 20}


# ---------------------------------------------------------------------------
# J1: unspecified is not caller-authorized
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("added", [
    {"coords": [900, 700]},
    {"region": REGION},
    {"bbox": REGION},
    {"atspi_index_path": [7, 7]},
    {"atspi_root_index": 3},
    {"index": 2},
    {"name_re": ".*"},
    {"text_discriminator": "x"},
    {"visual": "template.png"},
])
def test_caller_added_addressing_never_widens_a_name_role_grant(world, added):
    _refused(world, _dispatch(_grant(SAVE), "click", {**SAVE_KW, **added}),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "caller_added_unfixed")
    # Control: the admitted operation itself executes, every field grant-owned.
    assert _executes(world, _dispatch(_grant(SAVE), "click", SAVE_KW)) == {"name": "grant", "role": "grant"}


def test_a_field_no_method_parameter_owns_refuses(world):
    _refused(world, _dispatch(_grant(SAVE), "click", {**SAVE_KW, "action_index": 3}),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "field_unclassified")


def test_protocol_defaults_and_grant_fixed_addressing_execute(world):
    sources = _executes(world, _dispatch(_grant(SAVE), "click", {**SAVE_KW, "index": 0}))
    assert sources["index"] == authority.SOURCE_PROTOCOL_CONSTANT
    fixed = {"type": "click", "region": REGION}
    assert _executes(world, _dispatch(_grant(fixed), "click", {"region": REGION}))["region"] == "grant"
    _refused(world, _dispatch(_grant(fixed), "click", {"region": {**REGION, "left": 1}}),
             authority.AUTHORITY_ARGUMENT_MISMATCH)


def test_reference_grants_admit_only_the_selection_bound_at_admission(world):
    """A ``target``/``query``/``handle`` grant admits exactly the node
    the issuer resolved at admission (``reference_binding``). Swapping in
    another element's selector, or presenting a selection the grant never
    bound, refuses before the backend runs."""
    selection = {**SAVE_KW, "bbox": REGION, "atspi_root_index": 0, "atspi_index_path": [0, 2]}
    bound = {"type": "click", "target": "tree:5", "reference_binding": [
        {**selection, "atspi_object": {"bus_name": ":1.42", "object_path": "/org/a11y/atspi/accessible/5"}}]}
    sources = _executes(world, _dispatch(_grant(bound), "click", selection))
    assert set(sources.values()) == {authority.SOURCE_GRANT}
    forged = {"name": "Delete all", "role": "button", "bbox": REGION, "atspi_root_index": 0,
              "atspi_index_path": [0, 9]}
    _refused(world, _dispatch(_grant(bound), "click", forged), authority.AUTHORITY_ARGUMENT_MISMATCH)
    _refused(world, _dispatch(_grant(bound), "click", {**selection, "atspi_index_path": [0, 9]}),
             authority.AUTHORITY_ARGUMENT_MISMATCH)
    # An unresolved reference (no binding) owns no selection at all.
    unbound = {"type": "click", "target": "tree:5"}
    _refused(world, _dispatch(_grant(unbound), "click", selection),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "caller_added_unfixed")
    for location in ({"coords": [900, 700]}, {"region": REGION}, {"visual": "t.png"}):
        _refused(world, _dispatch(_grant(bound), "click", {**selection, **location}),
                 authority.AUTHORITY_ARGUMENT_MISMATCH, "caller_added_unfixed")


@pytest.mark.parametrize("action, method, kwargs", [
    ({"type": "toggle", "name": "Opt", "role": "check box"}, "toggle",
     {"name": "Opt", "role": "check box", "checked": True}),
    ({"type": "set_expanded", "name": "Node", "role": "tree item"}, "set_expanded",
     {"name": "Node", "role": "tree item", "expanded": True}),
    ({"type": "drag", "coords": [10, 10], "to": [20, 20]}, "drag",
     {"x1": 10, "y1": 10, "x2": 20, "y2": 20, "move_delay": 5.0}),
])
def test_unfixed_value_and_pacing_dimensions_refuse(world, action, method, kwargs):
    _refused(world, _dispatch(_grant(action), method, kwargs),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "caller_added_unfixed")


@pytest.mark.parametrize("kind, state", [("expand", True), ("collapse", False)])
def test_expand_and_collapse_own_the_state_their_type_names(world, kind, state):
    """The action type names the state, as a realizing find's
    ``navigation_safe_expand`` does: the grant owns exactly it. The opposite
    state is still refused (before, every expand and
    collapse act was refused here as an unfixed value)."""
    grant = _grant({"type": kind, "name": "Node", "role": "tree item"})
    node = {"name": "Node", "role": "tree item"}
    _executes(world, _dispatch(grant, "set_expanded", {**node, "expanded": state}))
    _refused(world, _dispatch(_grant({"type": kind, "name": "Node", "role": "tree item"}), "set_expanded",
                              {**node, "expanded": not state}), authority.AUTHORITY_ARGUMENT_MISMATCH)


def test_a_realizing_find_owns_the_expansion_it_names():
    request = {"query": {"name": "Node", "role": "tree item"},
               "realization": {"enabled": True, "mechanisms": ["navigation_safe_expand"]}}
    bound = authority.effect_relevant_arguments("find", request)
    assert authority.admitted_values(bound, "expanded") == [True]
    plain = authority.effect_relevant_arguments("find", {"query": {"name": "Node"}})
    assert authority.admitted_values(plain, "expanded") is None


def test_a_drag_start_is_the_grant_or_a_worker_read_of_the_grants_element(world):
    world.points[("4242", "Handle")] = {"x": 100, "y": 50}
    world.points[("4242", "Other")] = {"x": 300, "y": 90}
    drag = {"type": "drag", "name": "Handle", "role": "slider", "offset": {"x": 5, "y": 0}}
    handle = {"name": "Handle", "role": "slider"}
    grant = _grant(drag)
    _read(world, grant, "control_coords", handle)
    sources = _executes(world, _dispatch(grant, "drag", {"x1": 100, "y1": 50, "x2": 105, "y2": 50}))
    assert sources["x1"] == authority.SOURCE_TARGET_BOUND_OBSERVATION and sources["x2"] == "grant"
    grant = _grant(drag)
    _read(world, grant, "control_coords", handle)
    _refused(world, _dispatch(grant, "drag", {"x1": 101, "y1": 50, "x2": 106, "y2": 50}),
             authority.AUTHORITY_ARGUMENT_MISMATCH)
    grant = _grant(drag)
    _read(world, grant, "control_coords", {"name": "Other", "role": "slider"})
    _refused(world, _dispatch(grant, "drag", {"x1": 300, "y1": 90, "x2": 305, "y2": 90}),
             authority.AUTHORITY_ARGUMENT_MISMATCH)


def test_a_legitimate_name_role_click_lands_on_worker_resolved_bounds(monkeypatch):
    """Real ingress + real LinuxBackend.click: caller coordinates never reach
    the pointer; the legitimate zero-action click uses the bound accessible's
    own bounds."""
    from src.backends.linux import _helpers

    verbs: List[tuple[Any, ...]] = []
    monkeypatch.setattr(_helpers, "_xdotool", lambda *a, **k: verbs.append(a) or "")
    monkeypatch.setattr(_helpers, "_action_count_strict", lambda acc: 0)
    backend = LinuxBackend()
    backend._atspi = True
    monkeypatch.setattr(backend, "_refuse_xdotool_for_native_wayland", lambda *a, **k: None)
    monkeypatch.setattr(backend, "_find_single", lambda **k: type("Acc", (), {"get_role_name": lambda s: "push button"})())
    monkeypatch.setattr(backend, "_authoritative_screen_bounds",
                        lambda acc: {"left": 100, "top": 200, "width": 40, "height": 20})
    monkeypatch.setattr(a11y_worker, "_BACKEND", backend)
    monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: backend)
    monkeypatch.setattr(a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID))
    with pytest.raises(AuthorityRefusedError):
        a11y_worker._op_backend_call(_dispatch(_grant(SAVE), "click", {**SAVE_KW, "coords": [900, 700]}))
    assert verbs == []
    a11y_worker._op_backend_call(_dispatch(_grant(SAVE), "click", SAVE_KW))
    assert [v for v in verbs if v[0] == "mousemove"] == [("mousemove", "120", "210")]


def test_a_popup_token_is_the_slot_the_grant_pins(world):
    popup = {"type": "click", "coords": [5, 6], "popup_capture_id": "popup_capture_x"}
    pinned = lambda: _grant(popup, anchor={"popup_worker_token": "popup-watch-1-1"})  # noqa: E731
    assert _executes(world, _dispatch(pinned(), "popup_selection_dispatch",
                                      {"x": 5, "y": 6, "token": "popup-watch-1-1"}))["token"] \
        == authority.SOURCE_WORKER_RESOLUTION
    _refused(world, _dispatch(pinned(), "popup_selection_dispatch", {"x": 5, "y": 6, "token": "popup-watch-1-2"}),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "popup_token_unbound")
    _refused(world, _dispatch(_grant(popup), "popup_selection_dispatch", {"x": 5, "y": 6, "token": "popup-watch-1-1"}),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "popup_token_unbound")
    _refused(world, _dispatch(_grant(SAVE), "popup_selection_dispatch", {"x": 5, "y": 6, "token": "popup-watch-1-1"}),
             authority.AUTHORITY_ARGUMENT_MISMATCH)


# ---------------------------------------------------------------------------
# J2: observations are target-bound
# ---------------------------------------------------------------------------

ENTER = {"type": "enter_text", "name": "Field A", "role": "edit", "text": "ALPHA"}
FIELD_A = {"name": "Field A", "role": "edit"}


def _append(before: str) -> List[Dict[str, Any]]:
    return [{"key": "text", "value": before + "ALPHA", "basis": "append", "source": "ALPHA", "before": before}]


def test_a_read_first_append_and_splice_on_the_exact_target_execute(world):
    world.content[("4242", "Field A")] = "hello "
    grant = _grant(ENTER)
    _read(world, grant, "get_control_state", FIELD_A)
    sources = _executes(world, _dispatch(grant, "set_text", {**FIELD_A, "text": "hello ALPHA"}, derived=_append("hello ")))
    assert sources["text"] == authority.SOURCE_TARGET_BOUND_OBSERVATION
    world.content[("4242", "Field A")] = "hi X there"
    grant = _grant(ENTER)
    _read(world, grant, "get_control_state", FIELD_A)
    _executes(world, _dispatch(grant, "set_text", {**FIELD_A, "text": "hi ALPHA there"}, derived=[
        {"key": "text", "value": "hi ALPHA there", "basis": "splice", "source": "ALPHA",
         "before": "hi X there", "match": "X"}]))


@pytest.mark.parametrize("read_recipient, read_element", [
    (OTHER_X11, FIELD_A),                                   # same text, another window
    (X11, {"name": "Field C", "role": "edit"}),             # same text, another element
    ({"pid": 777}, FIELD_A),                                # read with an incomplete recipient
    ({"pid": 31337, "window_id": "4242"}, FIELD_A),         # read with a forged recipient
])
def test_a_preimage_observed_anywhere_but_the_exact_target_refuses(world, read_recipient, read_element):
    for window in ("4242", "5151"):
        for name in ("Field A", "Field C"):
            world.content[(window, name)] = "hello "
    world.content[("777", "Field A")] = "hello "
    world.content[("31337", "Field A")] = "hello "
    grant = _grant(ENTER)
    _read(world, grant, "get_control_state", read_element, read_recipient)
    _refused(world, _dispatch(grant, "set_text", {**FIELD_A, "text": "hello ALPHA"}, derived=_append("hello ")),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "derivation_before_unobserved")


def test_only_the_elements_own_content_is_provenance(world):
    world.content[("4242", "Field A")] = "hello "
    grant = _grant(ENTER)
    _read(world, grant, "get_control_state", FIELD_A)
    _read(world, grant, "snapshot_tree", {})
    # The label the same read returned, and tree-snapshot strings, are not.
    _refused(world, _dispatch(grant, "set_text", {**FIELD_A, "text": "a label that is not contentALPHA"},
                              derived=_append("a label that is not content")),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "derivation_before_unobserved")


def test_an_observation_is_current_only_until_content_can_change(world):
    world.content[("4242", "Field A")] = "hello "
    grant = _grant(ENTER)
    _read(world, grant, "get_control_state", FIELD_A)
    # The enter_text cascade focuses (content-neutral) between read and write.
    _executes(world, _dispatch(grant, "focus", {**FIELD_A, "semantic_only": True}))
    _executes(world, _dispatch(grant, "set_text", {**FIELD_A, "text": "hello ALPHA"}, derived=_append("hello ")))
    # That write is content-capable: the earlier read is now history.
    _refused(world, _dispatch(grant, "set_text", {**FIELD_A, "text": "hello ALPHA"}, derived=_append("hello ")),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "derivation_before_unobserved")


def test_a_future_step_read_is_stale_after_an_intervening_write(world):
    world.content[("4242", "Field A")] = "hello "
    plan = {"mode": "best_effort", "plan": {"steps": [
        {"action": {"type": "enter_text", "name": "Field C", "role": "edit", "text": "BETA"}},
        {"action": ENTER}]}}
    grant = _grant(plan, operation="perform")
    _read(world, grant, "get_control_state", FIELD_A, plan_index=1)
    _executes(world, _dispatch(grant, "set_text", {"name": "Field C", "role": "edit", "text": "BETA"}, plan_index=0))
    _refused(world, _dispatch(grant, "set_text", {**FIELD_A, "text": "hello ALPHA"}, plan_index=1,
                              derived=_append("hello ")),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "derivation_before_unobserved")
    _read(world, grant, "get_control_state", FIELD_A, plan_index=1)
    _executes(world, _dispatch(grant, "set_text", {**FIELD_A, "text": "hello ALPHA"}, plan_index=1,
                               derived=_append("hello ")))


# ---------------------------------------------------------------------------
# J3/J4: recipient identity is complete and non-optional
# ---------------------------------------------------------------------------

WRITE = {**FIELD_A, "text": "ALPHA"}
_WITHOUT_ADDRESS = {k: v for k, v in NATIVE.items() if k != "atspi_address"}


@pytest.mark.parametrize("intended, recipient, detail", [
    (NATIVE, _WITHOUT_ADDRESS, "recipient_field_omitted"),
    (NATIVE, {**NATIVE, "atspi_address": {"bus_name": ":1.99", "object_path": "/other"}}, "recipient_field_mismatch"),
    (NATIVE, {**NATIVE, "atspi_address": {**ADDRESS, "object_path": "/org/a11y/atspi/accessible/9"}},
     "recipient_field_mismatch"),
    (NATIVE, {**NATIVE, "atspi_path": [2]}, "recipient_field_mismatch"),
    (_WITHOUT_ADDRESS, _WITHOUT_ADDRESS, "recipient_incomplete"),
    ({}, X11, "recipient_unbound"),
    ({"pid": "abc", "window_id": "4242"}, X11, "recipient_malformed"),
    ({**X11, "hwnd": 5}, X11, "recipient_malformed"),
    ({"pid": 777}, {"pid": 777}, "recipient_incomplete"),
    (X11, {**X11, "atspi_root": 0, "atspi_path": [1], "atspi_address": ADDRESS}, "recipient_field_added"),
    (X11, {**X11, "window_id": "5151"}, "recipient_field_mismatch"),
    (X11, {"window_id": "4242"}, "recipient_field_omitted"),
])
def test_recipient_identity_cannot_be_omitted_forged_added_or_disabled(world, intended, recipient, detail):
    _refused(world, _dispatch(_grant(ENTER, intended), "set_text", WRITE, recipient),
             authority.AUTHORITY_TARGET_MISMATCH, detail)


def test_a_missing_intended_refuses(world):
    grant = _grant(ENTER, X11)
    wire = grant.to_wire()
    wire["target_identity"] = {"authoritative": None}
    _refused(world, _dispatch(grant, "set_text", WRITE, X11, wire=wire),
             authority.AUTHORITY_TARGET_MISMATCH, "recipient_unbound")


@pytest.mark.parametrize("intended", [X11, NATIVE])
def test_the_exact_complete_recipient_executes_and_binds_its_frame(world, intended):
    _executes(world, _dispatch(_grant(ENTER, intended), "set_text", WRITE, intended))
    assert world.bound[-1].get("atspi_address") == intended.get("atspi_address")


def test_a_standalone_grant_can_never_drive_a_worker_mutation(world):
    operation = admit_standalone("compositor_invoke", {"mode": "best_effort", "action_token": "t", "target": "x"},
                                 authority.GrantLedger("standalone"),
                                 target_identity={"action_token": "t", "target": "x"})
    assert operation.grant is not None
    _refused(world, _dispatch(operation.grant, "set_text", WRITE, X11), authority.AUTHORITY_WRONG_WORKER)
    retargeted = operation.grant.to_wire()
    retargeted["worker_instance_id"] = a11y_worker._WORKER_INSTANCE_ID
    _refused(world, _dispatch(operation.grant, "set_text", WRITE, X11, wire=retargeted),
             authority.AUTHORITY_TARGET_MISMATCH, "recipient_malformed")


# ---------------------------------------------------------------------------
# completeness of the authority-source table and the issuer's side
# ---------------------------------------------------------------------------


def test_every_mutating_method_and_every_positional_parameter_is_classified():
    assert set(authority.INGRESS_FIELDS) == set(a11y_worker._MUTATING_METHODS) | {"do_action"}
    for method in a11y_worker._MUTATING_METHODS:
        signature = inspect.signature(inspect.unwrap(getattr(LinuxBackend, method)))
        named = [p.name for p in signature.parameters.values()
                 if p.name != "self" and p.kind not in (p.VAR_KEYWORD, p.VAR_POSITIONAL)]
        assert set(named) <= set(authority.INGRESS_FIELDS[method]), method


def test_every_effect_bearing_field_is_grant_fixable():
    effect_bearing = (authority.FIELD_SELECT, authority.FIELD_LOCATE, authority.FIELD_VALUE, authority.FIELD_PACE)
    unfixable = sorted({field for spec in authority.INGRESS_FIELDS.values()
                        for field, (kind, _) in spec.items()
                        if kind in effect_bearing and field not in authority.MATERIAL_KEYS})
    assert unfixable == []


def test_the_session_binds_the_frame_address_and_pins_only_the_live_popup_slot():
    class _Authority:
        watch_token = "popup-watch-9-1"

    class _Session(SessionAuthorityMixin):
        pass

    session = _Session.__new__(_Session)
    session.backend = type("B", (), {"_window_id": None, "_pid": 888, "_atspi_root": 0, "_atspi_path": [1],
                                     "_atspi_window_title": "Doc", "_atspi_frame_address": dict(ADDRESS),
                                     "window_id": None})()
    assert session._intended_target_identity() == NATIVE
    setattr(session, "_popup_selection", {"capture_id": "popup_capture_A", "authority": _Authority()})
    act = {"action": {"type": "click", "coords": [1, 1], "popup_capture_id": "popup_capture_A"}}
    assert session._popup_worker_token("act", act) == "popup-watch-9-1"
    stale = {"action": {**act["action"], "popup_capture_id": "popup_capture_B"}}
    assert session._popup_worker_token("act", stale) is None
    assert session._popup_worker_token("act", {"action": SAVE}) is None


# ---------------------------------------------------------------------------
# Indirect targets are resolved and bound at ADMISSION
# ---------------------------------------------------------------------------


def _node(name: str, path: List[int], x: int) -> Dict[str, Any]:
    box = {"x": x, "y": 10, "width": 40, "height": 20}
    return {"name": name, "provider_name": name, "role": "button", "sources": ["tree"], "actionable": True,
            "bbox": box, "screen_bbox": box, "atspi_root_index": 0, "atspi_index_path": path, "state": {},
            # The object instance the admitting walk read.
            "atspi_object": {"bus_name": ":1.42", "object_path": f"/org/a11y/atspi/accessible/{name}-{x}"}}


#: Two same-named Save buttons (only the path/bbox tells them apart) and a
#: destructive neighbour.
REF_SCENE = {"nodes": {"tree:5": _node("Save", [0, 2], 10), "tree:7": _node("Save", [0, 9], 200),
                       "tree:9": _node("Delete all", [0, 4], 400)}}


class _Issuer(SessionAuthorityMixin):
    """The session's real admission-time binder over a retained scene."""

    def __init__(self, scene: Mapping[str, Any]) -> None:
        self.scene = scene
        self._previous_targets = None


def _admit_as_session(request: Mapping[str, Any], operation: str = "act") -> authority.OperationGrant:
    bound = _Issuer(REF_SCENE)._bind_references_for_admission(operation, request)
    decision = authority.admit(operation, bound, admission_context(
        worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, target_identity=dict(X11)))
    assert decision.grant is not None, decision.denial
    return decision.grant


def _executor_selector(node_id: str, query: Optional[Mapping[str, Any]] = None,
                       scene: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """What the act path + executor dispatch for this node: the retained
    target map's selector, overlaid (query paths) with the semantic lift."""
    from src.scene import build_scene_targets
    from src.session_act import _bind_semantic_selector

    scene = scene if scene is not None else REF_SCENE
    selector = dict(build_scene_targets(dict(scene))[node_id]["selector"])
    if query is not None:
        semantic: Dict[str, Any] = {"type": "click"}
        _bind_semantic_selector(semantic, dict(query), scene["nodes"][node_id])
        selector.update({k: v for k, v in semantic.items() if k != "type"})
    return {k: v for k, v in selector.items() if k in authority.ELEMENT_SELECTOR_FIELDS}


#: The dialog Save shape: every control shares one provider automation id,
#: so the retained selector carries NO name - the semantic lift does.
AUTO_SCENE = {"nodes": {
    "tree:3": {**_node("source note", [0, 1], 500), "role": "edit",
               "automation_id": "entry-9"},
    "tree:5": {**_node("Save", [0, 2], 10), "automation_id": "btn-47"},
    "tree:7": {**_node("Cancel", [0, 9], 200), "automation_id": "btn-47"},
}}


def _admit_with(scene: Mapping[str, Any], request: Mapping[str, Any],
                operation: str = "act") -> authority.OperationGrant:
    bound = _Issuer(scene)._bind_references_for_admission(operation, request)
    decision = authority.admit(operation, bound, admission_context(
        worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, target_identity=dict(X11)))
    assert decision.grant is not None, decision.denial
    return decision.grant


def test_a_target_grant_executes_only_its_admitted_node(world):
    grant = _admit_as_session({"mode": "best_effort", "action": {"type": "click", "target": "tree:5"}})
    legit = _executor_selector("tree:5")
    assert set(_executes(world, _dispatch(grant, "click", legit)).values()) == {authority.SOURCE_GRANT}
    assert world.entered[-1][2] == legit
    # The same-named twin (only its path/bbox differs) and the destructive
    # neighbour are other elements: refused before the backend is bound.
    for forged in (_executor_selector("tree:7"), _executor_selector("tree:9"),
                   {**legit, "atspi_index_path": [0, 9]}, {**legit, "bbox": REF_SCENE["nodes"]["tree:7"]["bbox"]}):
        _refused(world, _dispatch(grant, "click", forged), authority.AUTHORITY_ARGUMENT_MISMATCH)


def test_query_and_handle_grants_bind_the_node_resolved_at_admission(world):
    query = {"name": "Delete all", "role": "button"}
    for action in ({"type": "click", "query": query}, {"type": "click", "handle": {"query": query}}):
        grant = _admit_as_session({"mode": "best_effort", "action": action})
        _executes(world, _dispatch(grant, "click", _executor_selector("tree:9", query)))
        _refused(world, _dispatch(grant, "click", _executor_selector("tree:5", query)),
                 authority.AUTHORITY_ARGUMENT_MISMATCH)


class _PublicSession(SessionAuthorityMixin):
    """A session whose REAL ``_admit_operation`` admits public requests for a
    live worker bound to recipient ``X11`` over ``REF_SCENE``."""

    def __init__(self) -> None:
        from types import SimpleNamespace

        self.scene = REF_SCENE
        self._previous_targets = None
        self.backend = SimpleNamespace(_window_id=X11["window_id"], _pid=X11["pid"], _a11y_client=SimpleNamespace(
            worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, generation=1))


def _public(world, command: str, request: Mapping[str, Any], kwargs: Mapping[str, Any]) -> str:
    """Admit ``request`` as the session does, dispatch ``kwargs`` to the
    worker; ``executed`` / ``admission:<code>`` / ``worker:<code>``."""
    operation = _PublicSession()._admit_operation(command, request)
    if operation.decision.grant is None:
        return "admission:" + operation.decision.denial.code
    entered, bound = len(world.entered), len(world.bound)
    try:
        a11y_worker._op_backend_call(_dispatch(operation.decision.grant, "click", kwargs))
    except AuthorityRefusedError as exc:
        assert len(world.entered) == entered and len(world.bound) == bound
        return "worker:" + exc.code
    return "executed"


DELETE_SEL = {"name": "Delete all", "role": "button", "atspi_root_index": 0, "atspi_index_path": [0, 4]}
TWIN_SEL = {"name": "Save", "role": "button", "atspi_root_index": 0, "atspi_index_path": [0, 9]}


@pytest.mark.parametrize("command, request_, kwargs", [
    # A caller-written binding on a reference admission cannot resolve.
    ("act", {"mode": "best_effort", "action": {"type": "click", "target": "tree:404",
                                               "reference_binding": [DELETE_SEL]}}, DELETE_SEL),
    ("act", {"mode": "best_effort", "action": {"type": "click", "query": {"name": "Save", "role": "button"},
                                               "reference_binding": [TWIN_SEL]}}, TWIN_SEL),
    ("type", {"mode": "best_effort", "target": "tree:404", "text": "x", "reference_binding": [DELETE_SEL]},
     DELETE_SEL),
    ("fill_form", {"mode": "best_effort", "fields": [{"target": "tree:404", "text": "x",
                                                      "reference_binding": [DELETE_SEL]}]}, DELETE_SEL),
])
def test_an_unresolvable_reference_is_refused_at_admission_whatever_it_carries(world, command, request_, kwargs):
    assert _public(world, command, request_, kwargs) == "admission:" + authority.AUTHORITY_TARGET_MISMATCH
    assert world.entered == []
    response = _PublicSession()._admit_operation(command, request_).refusal
    assert response["outcome"] == "not_applied" and response["admission"]["granted"] is False
    assert response["admission"]["reason"] == "reference_unresolved"
    assert response["error"] in ("ambiguous", "not_found", "no_match")


@pytest.mark.parametrize("action, kwargs", [
    # a caller binding on a RESOLVED reference is discarded, not merged
    ({"type": "click", "target": "tree:5", "reference_binding": [DELETE_SEL]}, DELETE_SEL),
    # selection smuggled inside the query, or written beside the reference
    ({"type": "click", "target": "tree:5", "query": {"name": "Save", "role": "button",
                                                     "atspi_index_path": [0, 9]}}, TWIN_SEL),
    ({"type": "click", "target": "tree:5", "atspi_index_path": [0, 9]}, TWIN_SEL),
])
def test_only_the_issuer_binding_owns_a_references_selection(world, action, kwargs):
    assert _public(world, "act", {"mode": "best_effort", "action": action}, kwargs) == \
        "worker:" + authority.AUTHORITY_ARGUMENT_MISMATCH
    assert world.entered == []
    # Control: the same public request with the executor's selector for
    # the node the issuer bound executes.
    clean = {k: v for k, v in action.items() if k not in ("reference_binding", "atspi_index_path")}
    assert _public(world, "act", {"mode": "best_effort", "action": clean}, _executor_selector("tree:5")) == "executed"


def test_type_and_form_references_bind_per_field():
    issuer = _Issuer(REF_SCENE)
    typed = issuer._bind_references_for_admission("type", {"mode": "best_effort", "target": "tree:9", "text": "x"})
    form = issuer._bind_references_for_admission("fill_form", {"mode": "best_effort", "fields": [
        {"target": "tree:5", "text": "a"}, {"query": {"name": "Delete all"}, "text": "b"}]})
    assert typed["reference_binding"][0]["atspi_index_path"] == [0, 4]
    assert [f["reference_binding"][0]["atspi_index_path"] for f in form["fields"]] == [[0, 2], [0, 4]]
    bound = authority.effect_relevant_arguments("type", typed)
    assert set(authority.admitted_values(bound, "atspi_index_path")) == {
        authority.canonical_material("atspi_index_path", [0, 4])}


def test_a_reference_dispatch_cannot_drop_the_discriminators_that_pin_its_node(world):
    """Omitting the bound path/bbox would let the lookup settle on the
    same-named twin: a reference dispatch whose method accepts a bound
    discriminator must present it (``reference_discriminator_omitted``)."""
    operation = _PublicSession()._admit_operation(
        "act", {"mode": "best_effort", "action": {"type": "focus", "target": "tree:5"}})
    grant = operation.decision.grant
    _refused(world, _dispatch(grant, "focus", {"name": "Save", "role": "button"}),
             authority.AUTHORITY_ARGUMENT_MISMATCH, "reference_discriminator_omitted")
    assert _executes(world, _dispatch(grant, "focus", _executor_selector("tree:5")))


# ---------------------------------------------------------------------------
# The dialog Save click: one automation id, no name on the retained selector
# ---------------------------------------------------------------------------


def test_a_target_grant_executes_on_the_retained_selector_alone(world):
    """A bound target's retained selector omits the semantic lift's name
    when a provider automation id exists. One complete projection is a
    legal spelling of the bound node - the exact click that used to refuse
    on the Save a File dialog ("it presents name=None")."""
    grant = _admit_with(AUTO_SCENE, {"mode": "best_effort", "action": {"type": "click",
                                                                       "target": "tree:5"}})
    selector = _executor_selector("tree:5", scene=AUTO_SCENE)
    assert "name" not in selector and "automation_id" in selector
    assert set(_executes(world, _dispatch(grant, "click", selector)).values()) == {
        authority.SOURCE_GRANT}
    assert world.entered[-1][2] == selector
    # The shared-automation-id Cancel beside it is another element: still
    # refused before the backend is bound.
    _refused(world, _dispatch(grant, "click", _executor_selector("tree:7", scene=AUTO_SCENE)),
             authority.AUTHORITY_ARGUMENT_MISMATCH)


def test_a_reference_dispatch_presenting_no_complete_projection_refuses(world):
    """A dispatch that drops the addressing entirely presents a different
    operation: neither binding projection is complete on the wire, so the
    omission still refuses."""
    grant = _admit_with(AUTO_SCENE, {"mode": "best_effort", "action": {"type": "click",
                                                                       "target": "tree:5"}})
    refused = _refused(world, _dispatch(grant, "click", {"name": "Save", "role": "button"}),
                       authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert (refused.receipt.get("mismatch") or {}).get("omitted") is True


def test_a_bare_submit_button_binds_its_node_so_the_whole_submit_executes(world):
    """``type`` with ``submit {button {name, role}}`` - the DeepSeek request -
    binds the button's node at admission, so the executor's merged submit
    dispatch (retained selector plus the caller's query spelling) is
    admitted material and executes; before this it presented role='button'
    against a grant that never bound the button at all."""
    request = {"mode": "best_effort", "target": "tree:3", "text": "revised-note.txt",
               "submit": {"button": {"name": "Save", "role": "button"}}}
    grant = _admit_with(AUTO_SCENE, request, operation="type")
    selector = _executor_selector("tree:5", scene=AUTO_SCENE)
    dispatch_kwargs = {**selector, "name": "Save"}
    assert set(_executes(world, _dispatch(grant, "click", dispatch_kwargs)).values()) == {
        authority.SOURCE_GRANT}
    # The entry itself stays exactly that node: the submit admits no write
    # to the button or text to the entry beyond the admitted value.
    _refused(world, _dispatch(grant, "click", {**dispatch_kwargs, "atspi_index_path": [0, 9]}),
             authority.AUTHORITY_ARGUMENT_MISMATCH)


def test_the_mismatch_refusal_names_no_grant_identity_or_material_jargon(world):
    """The refusal an agent reads states the mismatch and the way forward;
    it leaks no grant id and no internal vocabulary."""
    grant = _grant(SAVE)
    refused = _refused(world, _dispatch(grant, "click", {"name": "Other", "role": "button"}),
                       authority.AUTHORITY_ARGUMENT_MISMATCH)
    text = str(refused)
    assert "did not admit for this target" in text
    import re as _re
    assert _re.search(r"\b[0-9a-f]{32}\b", text) is None, text
    assert "material operation" not in text
    assert "re-observe" in text


def test_a_binding_projection_that_fixes_nothing_never_excuses_an_omission():
    """Each projection is one complete spelling of the node. One that fixes
    none of the method's fields is no spelling at all, so it cannot make a
    dispatch that drops the node's name and role look complete."""
    bound = {"target": "tree:5",
             authority.REFERENCE_BINDING_KEY: [{}, {"name": "Save", "role": "button"}]}

    mismatch = authority._omission_mismatch(bound, {}, None, frozenset({"name", "role"}))

    assert mismatch is not None and mismatch["omitted"] is True
