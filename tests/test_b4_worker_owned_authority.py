"""Adversarial matrix at the real worker boundary.

Caller
metadata does not create execution authority: every dispatch is judged against
the validated grant record and the worker's OWN ledger state (plan cursor,
dispatch consumption, dispatch-scoped derivation adoption, read observations),
and every caller-supplied field is only a consistency assertion. These tests
drive ``a11y_worker._op_backend_call`` (and ``_op_do_action``) directly with a
fake backend, so each refusal is observed exactly where the worker owns it -
before the backend method is entered. Every refusal family is
paired with its positive control, and every refusal asserts the backend
recorded no call at all.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

import pytest

from src.platform import a11y_worker, authority
from src.platform.a11y_client import A11yClient
from src.platform.contracts import AuthorityRefusedError
from src.session_authority import admit_standalone
from tests.authority_helpers import (
    admission_context,
    best_effort_operation,
    worker_request_authority,
)


# ---------------------------------------------------------------------------
# harness: a fake backend behind the REAL worker boundary
# ---------------------------------------------------------------------------


class _RecordingBackend:
    """Every method the matrix exercises records its entry; reads answer from
    a script so a derivation's ``before`` can be what this worker itself
    returned (worker-owned observation)."""

    def __init__(self) -> None:
        self.entered: List[tuple] = []
        self.read_answer: Any = ""
        self._app_accessible = None
        self._app_accessibles = None
        self._walk_cache = None

    def _record(self, method: str, args: tuple, kwargs: Dict[str, Any]) -> str:
        self.entered.append((method, args, kwargs))
        return "atspi"

    def get_control_state(self, *args: Any, **kwargs: Any) -> Any:
        self.entered.append(("get_control_state", args, kwargs))
        # What the real ``_find_single`` records: the object
        # instance this read resolved, one per element name here.
        authority.note_resolution({"bus_name": ":1.1", "object_path": f"/obj/{kwargs.get('name')}"})
        return self.read_answer

    def set_text(self, *args: Any, **kwargs: Any) -> str:
        return self._record("set_text", args, kwargs)

    def click(self, *args: Any, **kwargs: Any) -> str:
        return self._record("click", args, kwargs)

    def drag(self, *args: Any, **kwargs: Any) -> str:
        return self._record("drag", args, kwargs)

    def popup_selection_dispatch(self, *args: Any, **kwargs: Any) -> str:
        return self._record("popup_selection_dispatch", args, kwargs)

    def _find_single(self, **kwargs: Any) -> object:
        self.entered.append(("_find_single", (), kwargs))
        return object()

    def _invoke_accessible_action(self, accessible: Any, *, preferred: tuple) -> str:
        self.entered.append(("_invoke_accessible_action", (), {"preferred": preferred}))
        return str(preferred[0])


@pytest.fixture()
def worker(monkeypatch: pytest.MonkeyPatch) -> _RecordingBackend:
    """The real ``a11y_worker`` boundary with a fresh ledger and a fake
    backend: refusals must happen at ingress, before any backend call."""
    backend = _RecordingBackend()
    monkeypatch.setattr(a11y_worker, "_BACKEND", None)
    monkeypatch.setattr(a11y_worker, "_EVENT_WATCHER", None)
    monkeypatch.setattr(a11y_worker, "_ensure_backend", lambda *a, **k: backend)
    monkeypatch.setattr(
        a11y_worker, "_LEDGER", authority.GrantLedger(a11y_worker._WORKER_INSTANCE_ID)
    )
    return backend


#: The worker's standard attachment: a complete native recipient - the frame
#: position the worker walks AND the frame identity it must still carry
#: (a position alone is incomplete and refuses).
_ADDRESS = {"bus_name": ":1.42", "object_path": "/org/a11y/atspi/accessible/7"}
RECIPIENT = {"pid": 4242, "atspi_root": 0, "atspi_path": [0], "atspi_title": "T", "atspi_address": _ADDRESS}


def _worker_grant(operation: str, request: Mapping[str, Any]) -> authority.OperationGrant:
    """Admit one best-effort operation bound to the live worker instance and
    to the worker's standard attachment (the session binds its attachment)."""
    decision = authority.admit(
        operation, request, admission_context(
            worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, target_identity=dict(RECIPIENT),
        )
    )
    assert decision.grant is not None, decision.denial
    return decision.grant


def _call_params(
    grant: authority.OperationGrant,
    *,
    method: str = "set_text",
    args: Optional[List[Any]] = None,
    kwargs: Optional[Dict[str, Any]] = None,
    rows: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """A mutating worker request: valid grant, fresh dispatch id (mirrors
    ``A11yClient._attach_operation_grant``), the worker's standard attachment."""
    params = worker_request_authority(
        {
            "method": method,
            **RECIPIENT,
            "window_id": None,
            "args": list(args or []),
            "kwargs": dict(kwargs or {}),
        },
        grant=grant,
    )
    if rows is not None:
        params["derived_material"] = rows
    return params


def _plan_call(
    grant: authority.OperationGrant,
    plan_index: Any,
    kwargs: Dict[str, Any],
    *,
    rows: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    params = _call_params(grant, kwargs=kwargs, rows=rows)
    params["plan_index"] = plan_index
    return params


def _read_params(grant: authority.OperationGrant, *, element: Mapping[str, Any],
                 plan_index: Optional[int] = None) -> Dict[str, Any]:
    """A read dispatch: the grant (+ step when planned), NEVER a dispatch_id
    - reads consume nothing and are retryable. It
    reads ONE element's state on the standard recipient (only
    that element's own content is provenance, and only for that element)."""
    params: Dict[str, Any] = {
        "method": "get_control_state",
        **RECIPIENT,
        "window_id": None,
        "args": [],
        "kwargs": dict(element),
        "operation_grant": grant.to_wire(),
    }
    if plan_index is not None:
        params["plan_index"] = plan_index
    return params


def _observe(
    worker: _RecordingBackend, grant: authority.OperationGrant, text: str, *,
    element: Mapping[str, Any], plan_index: Optional[int] = None,
) -> None:
    """Seed worker-owned observations the honest way: a real control-state
    read of ``element`` whose value is ``text``, recorded by the worker as
    that element's current content for this grant/step/recipient."""
    worker.read_answer = {"name": element.get("name"), "value": text}
    assert a11y_worker._op_backend_call(
        _read_params(grant, element=element, plan_index=plan_index)
    ) == {"value": worker.read_answer}


def _refused(
    worker: _RecordingBackend,
    params: Dict[str, Any],
    code: str,
    *,
    detail: Optional[str] = None,
) -> AuthorityRefusedError:
    """The dispatch refuses with ``code`` (and the spec-pinned receipt detail
    where one is pinned) and the backend recorded NO call: effect-free."""
    worker.entered.clear()
    with pytest.raises(AuthorityRefusedError) as info:
        a11y_worker._op_backend_call(params)
    assert info.value.code == code, info.value
    if detail is not None:
        assert info.value.receipt.get("detail") == detail, info.value
    assert worker.entered == [], worker.entered
    return info.value


# ---------------------------------------------------------------------------
# shared requests
# ---------------------------------------------------------------------------


def _enter_text_plan(*steps: Dict[str, Any]) -> Dict[str, Any]:
    return {"mode": "best_effort", "plan": {"steps": [{"action": step} for step in steps]}}


#: Two enter_text steps; step 0 admits ALPHA on Field A, step 1 BETA on Field B.
PLAN_REQUEST = _enter_text_plan(
    {"type": "enter_text", "name": "Field A", "role": "edit", "text": "ALPHA"},
    {"type": "enter_text", "name": "Field B", "role": "edit", "text": "BETA"},
)
_STEP_TEXTS = {
    0: {"name": "Field A", "role": "edit", "text": "ALPHA"},
    1: {"name": "Field B", "role": "edit", "text": "BETA"},
}

#: A fill_form whose first field fixes the EMPTY text: a blank write is a real
#: write, but an empty derivation source is refused even so.
FORM_EMPTY = {
    "mode": "best_effort",
    "fields": [
        {"query": {"name": "Field A", "role": "edit"}, "text": ""},
        {"query": {"name": "Field B", "role": "edit"}, "text": "REAL"},
    ],
    "submit": {"button": {"name": "Save", "role": "button"}},
}
FORM_REQUEST = {
    "mode": "best_effort",
    "fields": [
        {"query": {"name": "Field A", "role": "edit"}, "text": "ALPHA"},
        {"query": {"name": "Field B", "role": "edit"}, "text": "BETA"},
    ],
    "submit": {"button": {"name": "Save", "role": "button"}},
}

_OMIT = object()


# ---------------------------------------------------------------------------
# plan context is worker-owned
# ---------------------------------------------------------------------------


def test_missing_plan_index_never_binds_the_whole_plan(worker):
    """A planned grant dispatching without a step refuses: omission
    never widens authority to the whole plan and never bypasses the cursor."""
    grant = _worker_grant("perform", PLAN_REQUEST)
    _refused(worker, _call_params(grant, kwargs=_STEP_TEXTS[1]), authority.AUTHORITY_PLAN_VIOLATION)
    # Control: the same dispatch naming its step executes.
    assert a11y_worker._op_backend_call(_plan_call(grant, 1, _STEP_TEXTS[1])) == {"value": "atspi"}
    assert worker.entered == [("set_text", (), _STEP_TEXTS[1])]


def test_a_mistyped_or_out_of_range_plan_index_refuses(worker):
    """Rewind, past-the-end and non-integer steps all refuse; a repeat
    of the CURRENT step (a retry) executes; only a forward step the cursor
    permits executes."""
    grant = _worker_grant("perform", PLAN_REQUEST)
    assert a11y_worker._op_backend_call(_plan_call(grant, 0, _STEP_TEXTS[0])) == {"value": "atspi"}
    # Control: a SAME-step repeat is a retry, not a rewind — it executes.
    assert a11y_worker._op_backend_call(_plan_call(grant, 0, _STEP_TEXTS[0])) == {"value": "atspi"}
    assert worker.entered == [("set_text", (), _STEP_TEXTS[0]), ("set_text", (), _STEP_TEXTS[0])]
    _refused(worker, _plan_call(grant, 2, _STEP_TEXTS[1]), authority.AUTHORITY_PLAN_VIOLATION)
    for wrong in ("1", True, 1.0):
        _refused(worker, _plan_call(grant, wrong, _STEP_TEXTS[1]), authority.AUTHORITY_MALFORMED)
    # Control: the correct next step still executes after all of that.
    assert a11y_worker._op_backend_call(_plan_call(grant, 1, _STEP_TEXTS[1])) == {"value": "atspi"}
    # NOW the cursor has advanced past step 0: re-presenting it is a rewind.
    _refused(worker, _plan_call(grant, 0, _STEP_TEXTS[0]), authority.AUTHORITY_PLAN_VIOLATION)
    # Control: the current step still retries after all of that.
    assert a11y_worker._op_backend_call(_plan_call(grant, 1, _STEP_TEXTS[1])) == {"value": "atspi"}
    assert worker.entered == [("set_text", (), _STEP_TEXTS[1])]


def test_another_plans_same_numeric_step_binds_nothing(worker):
    """A numeric step namespaces nothing: grant B's step 1 binds B's
    own material only, and a row A's step 1 verified never validates under B
    (two grants, two executions, disjoint state)."""
    plan_b = _enter_text_plan(
        {"type": "enter_text", "name": "Field A", "role": "edit", "text": "LIVE-A"},
        {"type": "enter_text", "name": "Field B", "role": "edit", "text": "LIVE-B"},
    )
    grant_a = _worker_grant("perform", PLAN_REQUEST)
    grant_b = _worker_grant("perform", plan_b)
    step_b = {"name": "Field B", "role": "edit", "text": "LIVE-B"}
    _observe(worker, grant_a, "buffer-A", element={"name": "Field B", "role": "edit"}, plan_index=1)
    # A's step 1 admits its text through the exact derivation row.
    assert a11y_worker._op_backend_call(_plan_call(grant_a, 1, _STEP_TEXTS[1], rows=[
        {"key": "text", "value": "BETA", "basis": "exact", "source": "BETA"},
    ])) == {"value": "atspi"}
    exc = _refused(worker, _plan_call(grant_b, 1, _STEP_TEXTS[1]), authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert exc.receipt["mismatch"]["argument"] == "text"
    _refused(worker, _plan_call(grant_b, 1, step_b, rows=[
        {"key": "text", "value": "BETA", "basis": "exact", "source": "BETA"},
    ]), authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_source_unadmitted")
    # Control: B executes its own step 1 with its own material.
    assert a11y_worker._op_backend_call(_plan_call(grant_b, 1, step_b)) == {"value": "atspi"}
    assert worker.entered[-1] == ("set_text", (), step_b)


def test_the_plan_cursor_never_rewinds_and_retries_the_same_step(worker):
    """Repeating the CURRENT step (a retry) executes; once the cursor
    has advanced, replaying an earlier step refuses (rewind), and so does a
    dispatch that names no step at all."""
    grant = _worker_grant("perform", PLAN_REQUEST)
    assert a11y_worker._op_backend_call(_plan_call(grant, 0, _STEP_TEXTS[0])) == {"value": "atspi"}
    # Same-step repeat: a retry of the current step executes.
    assert a11y_worker._op_backend_call(_plan_call(grant, 0, _STEP_TEXTS[0])) == {"value": "atspi"}
    assert a11y_worker._op_backend_call(_plan_call(grant, 1, _STEP_TEXTS[1])) == {"value": "atspi"}
    # The cursor has advanced: step 0 is behind it — a replay refuses.
    _refused(worker, _plan_call(grant, 0, _STEP_TEXTS[0]), authority.AUTHORITY_PLAN_VIOLATION)
    _refused(worker, _call_params(grant, kwargs=_STEP_TEXTS[1]), authority.AUTHORITY_PLAN_VIOLATION)
    for _ in range(2):
        assert a11y_worker._op_backend_call(_plan_call(grant, 1, _STEP_TEXTS[1])) == {"value": "atspi"}
    assert worker.entered[-1] == ("set_text", (), _STEP_TEXTS[1])


# ---------------------------------------------------------------------------
# Derivation provenance is worker-owned
# ---------------------------------------------------------------------------


def test_a_step_zero_source_never_derives_on_step_one(worker):
    """A source only step 0 admits derives nothing on a step-1
    dispatch; the same row is admitted on the step that admits its source."""
    grant = _worker_grant("perform", PLAN_REQUEST)
    row = [{"key": "text", "value": "ALPHA", "basis": "exact", "source": "ALPHA"}]
    _observe(worker, grant, "buffer-0", element={"name": "Field A", "role": "edit"}, plan_index=0)
    assert a11y_worker._op_backend_call(_plan_call(grant, 0, _STEP_TEXTS[0], rows=row)) == {"value": "atspi"}
    _refused(worker, _plan_call(grant, 1, _STEP_TEXTS[1], rows=row),
             authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_source_unadmitted")


def test_a_step_zero_observation_never_serves_step_one(worker):
    """Even when both steps admit the same source, a ``before`` the
    worker returned at step 0 is no provenance at step 1; a fresh read at
    THIS step makes the identical composition admit."""
    shared = _enter_text_plan(
        {"type": "enter_text", "name": "Field One", "role": "edit", "text": "SHARED"},
        {"type": "enter_text", "name": "Field Two", "role": "edit", "text": "SHARED"},
    )
    grant = _worker_grant("perform", shared)
    step0 = {"name": "Field One", "role": "edit", "text": "SHARED"}
    step1 = {"name": "Field Two", "role": "edit", "text": "SHARED"}
    _observe(worker, grant, "step-zero buffer", element={"name": "Field One", "role": "edit"}, plan_index=0)
    assert a11y_worker._op_backend_call(_plan_call(grant, 0, step0)) == {"value": "atspi"}
    _refused(worker, _plan_call(grant, 1, {**step1, "text": "step-zero bufferSHARED"}, rows=[
        {"key": "text", "value": "step-zero bufferSHARED", "basis": "append",
         "source": "SHARED", "before": "step-zero buffer"},
    ]), authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_before_unobserved")
    # Control: fresh read at step 1, same composition, executes.
    _observe(worker, grant, "step-one buffer", element={"name": "Field Two", "role": "edit"}, plan_index=1)
    fresh = _plan_call(grant, 1, {**step1, "text": "step-one bufferSHARED"}, rows=[
        {"key": "text", "value": "step-one bufferSHARED", "basis": "append",
         "source": "SHARED", "before": "step-one buffer"},
    ])
    assert a11y_worker._op_backend_call(fresh) == {"value": "atspi"}
    assert worker.entered[-1] == ("set_text", (), {**step1, "text": "step-one bufferSHARED"})


def test_a_forged_splice_refuses_and_a_read_one_executes(worker):
    """A splice row with no observed ``before`` (arbitrary text around
    an admitted fragment) and one with a real ``before`` but a wrong
    composition both refuse; the exact composition of a real read executes."""
    grant = _worker_grant("perform", PLAN_REQUEST)
    step1 = {"name": "Field B", "role": "edit", "text": "BETA"}
    _observe(worker, grant, "DRAFT BETA", element={"name": "Field B", "role": "edit"}, plan_index=1)
    _refused(worker, _plan_call(grant, 1, {**step1, "text": "ARBITRARY BETA"}, rows=[
        {"key": "text", "value": "ARBITRARY BETA", "basis": "splice", "source": "BETA"},
    ]), authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_before_unobserved")
    _refused(worker, _plan_call(grant, 1, {**step1, "text": "TOTALLY DIFFERENT"}, rows=[
        {"key": "text", "value": "TOTALLY DIFFERENT", "basis": "splice",
         "source": "BETA", "before": "DRAFT BETA", "match": "DRAFT"},
    ]), authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_relation_invalid")
    real = _plan_call(grant, 1, {**step1, "text": "BETA BETA"}, rows=[
        {"key": "text", "value": "BETA BETA", "basis": "splice",
         "source": "BETA", "before": "DRAFT BETA", "match": "DRAFT"},
    ])
    assert a11y_worker._op_backend_call(real) == {"value": "atspi"}
    assert worker.entered[-1] == ("set_text", (), {**step1, "text": "BETA BETA"})


def test_a_forged_append_refuses_and_a_read_one_executes(worker):
    """Ending with the admitted fragment is not an append: the value
    must be exactly before+source with a ``before`` this worker returned."""
    grant = _worker_grant("perform", PLAN_REQUEST)
    step1 = {"name": "Field B", "role": "edit", "text": "BETA"}
    _observe(worker, grant, "buffer BETA", element={"name": "Field B", "role": "edit"}, plan_index=1)
    _refused(worker, _plan_call(grant, 1, {**step1, "text": "XBETA"}, rows=[
        {"key": "text", "value": "XBETA", "basis": "append",
         "source": "BETA", "before": "buffer BETA"},
    ]), authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_relation_invalid")
    _refused(worker, _plan_call(grant, 1, {**step1, "text": "never returnedBETA"}, rows=[
        {"key": "text", "value": "never returnedBETA", "basis": "append",
         "source": "BETA", "before": "never returned"},
    ]), authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_before_unobserved")
    real = _plan_call(grant, 1, {**step1, "text": "buffer BETABETA"}, rows=[
        {"key": "text", "value": "buffer BETABETA", "basis": "append",
         "source": "BETA", "before": "buffer BETA"},
    ])
    assert a11y_worker._op_backend_call(real) == {"value": "atspi"}
    assert worker.entered[-1] == ("set_text", (), {**step1, "text": "buffer BETABETA"})


def test_a_derived_value_is_never_a_source(worker):
    """No chaining: a value this worker's earlier dispatch composed is
    still not an admitted source, even when the claimed before is real."""
    grant = _worker_grant("perform", PLAN_REQUEST)
    step1 = {"name": "Field B", "role": "edit", "text": "BETA"}
    _observe(worker, grant, "buf", element={"name": "Field B", "role": "edit"}, plan_index=1)
    first = _plan_call(grant, 1, {**step1, "text": "bufBETA"}, rows=[
        {"key": "text", "value": "bufBETA", "basis": "append",
         "source": "BETA", "before": "buf"},
    ])
    assert a11y_worker._op_backend_call(first) == {"value": "atspi"}
    # The first composed write retired the earlier read (an
    # observation is current only until content can change); re-read so the
    # chained row below is refused for chaining alone.
    _observe(worker, grant, "buf", element={"name": "Field B", "role": "edit"}, plan_index=1)
    _refused(worker, _plan_call(grant, 1, {**step1, "text": "bufbufBETA"}, rows=[
        {"key": "text", "value": "bufbufBETA", "basis": "append",
         "source": "bufBETA", "before": "buf"},
    ]), authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_source_unadmitted")
    # Control: the direct admitted source still admits on a fresh dispatch
    # (the refused dispatch changed nothing, so the read is still current).
    direct = _plan_call(grant, 1, {**step1, "text": "bufBETA"}, rows=[
        {"key": "text", "value": "bufBETA", "basis": "append",
         "source": "BETA", "before": "buf"},
    ])
    assert a11y_worker._op_backend_call(direct) == {"value": "atspi"}
    assert worker.entered[-1] == ("set_text", (), {**step1, "text": "bufBETA"})


def test_an_empty_source_derivation_refuses_even_when_admitted(worker):
    """An empty source refuses even though the admitted request fixes
    "" ; under the same grant a non-empty derivation admits, and the admitted
    empty write itself is a real write (kept as a presented value)."""
    grant = _worker_grant("fill_form", FORM_EMPTY)
    _observe(worker, grant, "form buffer", element={"name": "Field B", "role": "edit"})
    _refused(worker, _call_params(grant, kwargs={
        "name": "Field B", "role": "edit", "text": "form bufferREAL"}, rows=[
        {"key": "text", "value": "form bufferREAL", "basis": "splice",
         "source": "", "before": "form buffer", "match": "REAL"},
    ]), authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_source_empty")
    real = _call_params(grant, kwargs={"name": "Field B", "role": "edit", "text": "REAL"}, rows=[
        {"key": "text", "value": "REAL", "basis": "exact", "source": "REAL"},
    ])
    assert a11y_worker._op_backend_call(real) == {"value": "atspi"}
    empty = _call_params(grant, kwargs={"name": "Field A", "role": "edit", "text": ""})
    assert a11y_worker._op_backend_call(empty) == {"value": "atspi"}
    assert worker.entered[-1] == ("set_text", (), {"name": "Field A", "role": "edit", "text": ""})


def test_a_forged_row_poisons_no_later_dispatch(worker):
    """A forged row refuses its own dispatch, authorizes nothing at
    the next one, and never lands in the worker execution's derived store;
    a legitimate row sent WITH its dispatch admits in that dispatch."""
    grant = _worker_grant("perform", PLAN_REQUEST)
    step1 = {"name": "Field B", "role": "edit", "text": "BETA"}
    _observe(worker, grant, "buf", element={"name": "Field B", "role": "edit"}, plan_index=1)
    _refused(worker, _plan_call(grant, 1, {**step1, "text": "EVIL"}, rows=[
        {"key": "text", "value": "EVIL", "basis": "exact", "source": "BETA"},
    ]), authority.AUTHORITY_ARGUMENT_MISMATCH, detail="derivation_relation_invalid")
    _refused(worker, _plan_call(grant, 1, {**step1, "text": "EVIL"}),
             authority.AUTHORITY_ARGUMENT_MISMATCH)
    execution = a11y_worker._LEDGER.execution_for(grant.grant_id)
    assert execution is not None and execution.derived == []
    legit = _plan_call(grant, 1, {**step1, "text": "bufBETA"}, rows=[
        {"key": "text", "value": "bufBETA", "basis": "append",
         "source": "BETA", "before": "buf"},
    ])
    assert a11y_worker._op_backend_call(legit) == {"value": "atspi"}
    # Even the legitimate dispatch-scoped adoption leaves the store empty.
    assert a11y_worker._LEDGER.execution_for(grant.grant_id).derived == []


@pytest.mark.parametrize("rows", [
    # An unbound row confers nothing and is never legitimate on the wire.
    [{"unbound": True, "key": "text", "value": "EVIL", "basis": "exact", "source": "BETA"}],
    # A row that is not an object.
    ["text"],
    # A key outside the bound material vocabulary.
    [{"key": "page_count", "value": "EVIL", "basis": "exact", "source": "BETA"}],
])
def test_malformed_derivation_rows_confer_nothing(worker, rows):
    """Shape-garbage rows refuse the whole dispatch as malformed,
    before any relation is even considered, and the backend never runs."""
    grant = _worker_grant("perform", PLAN_REQUEST)
    params = _plan_call(grant, 1, {"name": "Field B", "role": "edit", "text": "EVIL"}, rows=rows)
    _refused(worker, params, authority.AUTHORITY_MALFORMED)


# ---------------------------------------------------------------------------
# Complete positional + named material binding
# ---------------------------------------------------------------------------


def test_a_drag_binds_its_corners_and_delta(worker):
    """A drag grant normalized from coords/to (and from an offset)
    binds all four corners and the origin-invariant delta at the worker."""
    grant = _worker_grant("act", {"mode": "best_effort", "action": {
        "type": "drag", "coords": [10, 10], "to": [20, 20]}})
    assert a11y_worker._op_backend_call(
        _call_params(grant, method="drag", args=[10, 10, 20, 20])) == {"value": "atspi"}
    assert worker.entered[-1] == ("drag", (10, 10, 20, 20), {})
    exc = _refused(worker, _call_params(grant, method="drag", args=[999, 999, 999, 999]),
                   authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert exc.receipt["mismatch"]["argument"] == "x1"
    offset = _worker_grant("act", {"mode": "best_effort", "action": {
        "type": "drag", "coords": [10, 10], "offset": {"x": 5, "y": 5}}})
    exc = _refused(worker, _call_params(offset, method="drag", args=[10, 10, 20, 20]),
                   authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert exc.receipt["mismatch"]["argument"] == "drag_delta"
    # Control: the offset form admits its own delta.
    assert a11y_worker._op_backend_call(
        _call_params(offset, method="drag", args=[10, 10, 15, 15])) == {"value": "atspi"}
    assert worker.entered[-1] == ("drag", (10, 10, 15, 15), {})


def test_popup_dispatch_binds_the_admitted_pixels(worker):
    """The popup dispatch's pixels are the click admission's coords:
    changed x or y refuses; the exact pair passes ingress. The token is a
    worker-minted slot handle, owned by the worker's live slot:
    only a grant that names a popup capture authority may present one."""
    plain = _worker_grant("act", {"mode": "best_effort", "action": {
        "type": "click", "coords": [77, 33]}})
    exc = _refused(worker, _call_params(plain, method="popup_selection_dispatch", args=[77, 33, "token-A"]),
                   authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert exc.receipt["mismatch"]["argument"] == "token"
    popup = {"mode": "best_effort", "action": {
        "type": "click", "coords": [77, 33], "popup_capture_id": "popup_capture_A"}}
    unpinned = _worker_grant("act", popup)
    exc = _refused(worker, _call_params(unpinned, method="popup_selection_dispatch", args=[77, 33, "token-A"]),
                   authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert exc.receipt["mismatch"]["detail"] == "popup_token_unbound"
    # The session pins the live capture's armed slot token at admission.
    decision = authority.admit("act", popup, admission_context(
        worker_instance_id=a11y_worker._WORKER_INSTANCE_ID, target_identity=dict(RECIPIENT),
        anchor_context={"popup_worker_token": "token-A"}))
    grant = decision.grant
    assert grant is not None
    exc = _refused(worker, _call_params(grant, method="popup_selection_dispatch", args=[77, 33, "token-B"]),
                   authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert exc.receipt["mismatch"]["argument"] == "token"
    assert a11y_worker._op_backend_call(
        _call_params(grant, method="popup_selection_dispatch", args=[77, 33, "token-A"])
    ) == {"value": "atspi"}
    assert worker.entered[-1] == ("popup_selection_dispatch", (77, 33, "token-A"), {})
    exc = _refused(worker, _call_params(grant, method="popup_selection_dispatch", args=[78, 33, "token-A"]),
                   authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert exc.receipt["mismatch"]["argument"] == "x"
    exc = _refused(worker, _call_params(grant, method="popup_selection_dispatch", args=[77, 34, "token-A"]),
                   authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert exc.receipt["mismatch"]["argument"] == "y"


@pytest.mark.parametrize("action, key, admitted, mutated", [
    ({"type": "click", "region": [0, 0, 50, 50]}, "region", [0, 0, 50, 50], [0, 0, 51, 50]),
    ({"type": "click", "bbox": [10, 20, 30, 40]}, "bbox", [10, 20, 30, 40], [10, 20, 31, 40]),
    ({"type": "click", "atspi_index_path": [3, 1]}, "atspi_index_path", [3, 1], [3, 2]),
])
def test_click_addressing_material_is_bound(worker, action, key, admitted, mutated):
    """Click addressing the grant fixed (region, bbox, atspi_index_path)
    binds at the worker: the exact value executes, a mutated one refuses."""
    grant = _worker_grant("act", {"mode": "best_effort", "action": action})
    assert a11y_worker._op_backend_call(
        _call_params(grant, method="click", kwargs={key: admitted})) == {"value": "atspi"}
    assert worker.entered[-1] == ("click", (), {key: admitted})
    exc = _refused(worker, _call_params(grant, method="click", kwargs={key: mutated}),
                   authority.AUTHORITY_ARGUMENT_MISMATCH)
    assert exc.receipt["mismatch"]["argument"] == key


def test_omitting_a_fixed_selector_refuses_as_omitted(worker):
    """A fixed selector absent from the wire is a different operation:
    the mismatch names it with presented None and omitted True."""
    grant = _worker_grant("act", {"mode": "best_effort", "action": {
        "type": "click", "name": "Save", "role": "button"}})
    assert a11y_worker._op_backend_call(
        _call_params(grant, method="click", kwargs={"name": "Save", "role": "button"})
    ) == {"value": "atspi"}
    exc = _refused(worker, _call_params(grant, method="click", kwargs={"role": "button"}),
                   authority.AUTHORITY_ARGUMENT_MISMATCH)
    mismatch = exc.receipt["mismatch"]
    assert mismatch["argument"] == "name"
    assert mismatch["presented"] is None
    assert mismatch["omitted"] is True


def test_blanking_a_fixed_action_name_refuses(worker):
    """A do_action dispatch whose action_name the grant fixed is
    blanked on the wire refuses at ingress, before even the target lookup."""
    grant = _worker_grant("act", {"mode": "best_effort", "action": {
        "type": "click", "name": "OK", "role": "button", "action_name": "press"}})

    def _do_action(action_name: str) -> Dict[str, Any]:
        return worker_request_authority({
            "automation_id": "", "name": "OK", "role": "button", "action_name": action_name,
            **RECIPIENT, "window_id": None,
        }, grant=grant)

    with pytest.raises(AuthorityRefusedError) as info:
        a11y_worker._op_do_action(_do_action(""))
    assert info.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH, info.value
    assert info.value.receipt["mismatch"]["argument"] == "action_name"
    assert worker.entered == [], worker.entered
    # Control: the admitted action name executes end to end.
    assert a11y_worker._op_do_action(_do_action("press")) == {"ok": True, "method": "press"}
    assert worker.entered[-1][0] == "_invoke_accessible_action"


# ---------------------------------------------------------------------------
# recipient attachment binding
# ---------------------------------------------------------------------------


def test_attachment_binding_refuses_a_mutated_or_missing_target(worker):
    """A grant whose intended target identity fixes the attachment
    refuses a dispatch that mutates or omits any fixed field; the matching
    attachment executes."""
    context = admission_context(
        worker_instance_id=a11y_worker._WORKER_INSTANCE_ID,
        target_identity={"window_id": "0x400001", "pid": 4242, "atspi_root": 0,
                         "atspi_path": [0, 1], "atspi_title": "T", "atspi_address": _ADDRESS},
    )
    decision = authority.admit(
        "act", {"mode": "best_effort", "action": {"type": "click", "name": "Save", "role": "button"}},
        context,
    )
    assert decision.grant is not None
    grant = decision.grant

    def _attached(**overrides: Any) -> Dict[str, Any]:
        params: Dict[str, Any] = {
            "method": "click", "pid": 4242, "window_id": "0x400001", "atspi_root": 0,
            "atspi_path": [0, 1], "atspi_title": "T", "atspi_address": dict(_ADDRESS), "args": [],
            "kwargs": {"name": "Save", "role": "button"},
        }
        for key, value in overrides.items():
            if value is _OMIT:
                params.pop(key, None)
            else:
                params[key] = value
        return worker_request_authority(params, grant=grant)

    assert a11y_worker._op_backend_call(_attached()) == {"value": "atspi"}
    assert worker.entered[-1] == ("click", (), {"name": "Save", "role": "button"})
    _refused(worker, _attached(window_id="0x400002"), authority.AUTHORITY_TARGET_MISMATCH)
    _refused(worker, _attached(window_id=_OMIT), authority.AUTHORITY_TARGET_MISMATCH)
    _refused(worker, _attached(pid=9999), authority.AUTHORITY_TARGET_MISMATCH)
    # The frame address is part of the recipient, not an
    # optional hint - omitting or forging it refuses like any other field.
    _refused(worker, _attached(atspi_address=_OMIT), authority.AUTHORITY_TARGET_MISMATCH)
    _refused(worker, _attached(atspi_address={"bus_name": ":1.99", "object_path": "/other"}),
             authority.AUTHORITY_TARGET_MISMATCH)


# ---------------------------------------------------------------------------
# Session-boundary additions (issuer side, no worker)
# ---------------------------------------------------------------------------


def test_derive_material_refuses_an_empty_source_it_admitted():
    """An empty source refuses with ``derivation_source_empty`` even
    when the admitted request fixes ""; a normal non-empty source admits."""
    o = admit_standalone("fill_form", FORM_EMPTY, authority.GrantLedger())
    assert o.context is not None, o.refusal
    with authority.executing(o.context):
        row = authority.derive_material("text", "REAL", basis="exact", source="REAL")
        assert row["tuples"] == [1] and row["plan_index"] is None
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.derive_material("text", "anything", basis="splice",
                                      source="", before="REAL", match="REAL")
        assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
        assert refused.value.receipt.get("detail") == "derivation_source_empty"


def test_derive_material_never_chains_and_checks_the_relation():
    """No chaining (a derived value is never a source), and append /
    splice relations are exact: a wrong composition or a non-unique match
    refuses with ``derivation_relation_invalid``; exact relations admit."""
    o = admit_standalone("fill_form", FORM_REQUEST, authority.GrantLedger())
    assert o.context is not None, o.refusal
    with authority.executing(o.context):
        row = authority.derive_material("text", "!BETA", basis="append",
                                        source="BETA", before="!")
        assert row["tuples"] == [1]
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.derive_material("text", "!BETA!", basis="append",
                                      source="!BETA", before="!")
        assert refused.value.code == authority.AUTHORITY_ARGUMENT_MISMATCH
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.derive_material("text", "XXBETA", basis="append",
                                      source="BETA", before="X")
        assert refused.value.receipt.get("detail") == "derivation_relation_invalid"
        with pytest.raises(AuthorityRefusedError) as refused:
            authority.derive_material("text", "whatever", basis="splice",
                                      source="BETA", before="aXaX", match="X")
        assert refused.value.receipt.get("detail") == "derivation_relation_invalid"
        spliced = authority.derive_material("text", "aBETAa", basis="splice",
                                            source="BETA", before="aXa", match="X")
        assert spliced["tuples"] == [1]


def test_bound_material_never_returns_a_whole_plan():
    """A planned grant with no active step (or an out-of-range one)
    never falls back to the whole-plan material set; a plan-less grant keeps
    its request-level material."""
    planned = authority.admit("perform", PLAN_REQUEST, admission_context()).grant
    assert planned is not None and planned.plan is not None
    assert planned.bound_material(0) == planned.plan[0]
    for missing in (None, -1, 2):
        with pytest.raises(AuthorityRefusedError) as refused:
            planned.bound_material(missing)
        assert refused.value.code == authority.AUTHORITY_PLAN_VIOLATION
    single = authority.admit(
        "act", {"mode": "best_effort", "action": {"type": "click", "name": "Save", "role": "button"}},
        admission_context(),
    ).grant
    assert single is not None
    assert single.bound_material(None) == single.effect_relevant_arguments


class _AttachedWorker:
    """Just enough worker process for the client's pre-flight checks."""

    def poll(self):
        return None


class _StubWorkerClient(A11yClient):
    """An A11yClient whose worker is a stub that reports the given instance."""

    def __init__(self, instance: str) -> None:
        super().__init__()
        self._proc = _AttachedWorker()
        self._worker_instance_id = instance


def test_the_client_sends_only_current_step_rows_with_their_transformation():
    """The send filter carries only the CURRENT step's rows and only
    with their transformation inputs (before/match when present); earlier
    steps' rows and None inputs never cross."""
    client = _StubWorkerClient(a11y_worker._WORKER_INSTANCE_ID)
    # A grant a worker may receive binds THAT worker: admit through the
    # session flow with the live worker instance in the admission facts
    # (a standalone grant binds no worker and never crosses to one).
    with best_effort_operation(
        "perform", PLAN_REQUEST,
        context=admission_context(worker_instance_id=a11y_worker._WORKER_INSTANCE_ID),
    ) as o:
        with authority.plan_step(0):
            authority.derive_material("text", "ALPHA", basis="exact", source="ALPHA")
            authority.derive_material("text", "ALPHA ALPHA", basis="splice",
                                      source="ALPHA", before="PRE ALPHA", match="PRE")
        with authority.plan_step(1):
            authority.derive_material("text", "BETA", basis="exact", source="BETA")
            authority.derive_material("text", "bufBETA", basis="append",
                                      source="BETA", before="buf")
            payload: Dict[str, Any] = {}
            client._attach_operation_grant(payload)
            assert payload["plan_index"] == 1
            assert payload["derived_material"] == [
                {"key": "text", "value": "BETA", "basis": "exact", "source": "BETA"},
                {"key": "text", "value": "bufBETA", "basis": "append",
                 "source": "BETA", "before": "buf"},
            ]
