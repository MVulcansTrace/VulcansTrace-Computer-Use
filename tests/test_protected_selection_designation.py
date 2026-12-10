"""The issuer-owned protected-selection designation.

A RESTRICTION
on one selection container inside one owner-governed session: there, that
container's selection may be replaced only under matching issuer-bound
permission. This stage builds the restriction's representation - who may
establish it, what it is bound to, how long it lasts and when it can no longer
be relied on - and nothing that consumes it. These tests pin that foundation:

* only the session's trusted initializer (its constructor, before any request)
  establishes a designation, minted against the session's own issuer;
* caller-shaped, widened, borrowed or late material never becomes one, and no
  request creates, alters, replaces or removes one;
* it is immutable, survives reattachment, observation and admissions, and goes
  stale for good when its session closes;
* missing, malformed, unsupported, foreign or stale state is never a valid
  designation, and never reads as ungoverned;
* it grants nothing, and no permission creates or alters it;
* nothing the session publishes carries it, so it is never presented as
  protection in force before complete mediation exists.

Ordinary sessions stay ungoverned. The host below is a stand-in that answers
observations; no native provider is driven and nothing here is native evidence.
"""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import numpy as np
import pytest

from src.platform import authority
from src.session import DesktopSession

CANDIDATE = authority.PROTECTED_SELECTION_CANDIDATE
UNGOVERNED = authority.PROTECTED_SELECTION_UNGOVERNED
DESIGNATED = authority.PROTECTED_SELECTION_DESIGNATED
INVALID = authority.PROTECTED_SELECTION_INVALID

_PID, _DIALOG_HWND, _LIST_HWND = 7104, 0x40A1C, 0x40A3E
_CATEGORIES = ("General", "Toolbar", "Dark Mode")


class _Host:
    """The Preferences dialog as observations see it: the category list
    (resource id 6002) with General selected and Toolbar and Dark Mode not,
    every list element carrying its Windows UIA identity, and an OK button."""

    def __init__(self) -> None:
        self.window_id = str(_DIALOG_HWND)
        self._pid = None

    def find_window(self, **selector: Any) -> None:
        return None

    def get_window_info(self) -> Dict[str, Any]:
        return {"window_id": self.window_id, "title": "Preferences", "focused": True}

    def list_windows(self) -> List[Dict[str, Any]]:
        return [self.get_window_info()]

    def switch_window(self, window_id: Any = None, **selector: Any) -> str:
        return "switched"

    def screenshot_region(self, bbox: Any = None) -> Any:
        return np.zeros((420, 560, 3), dtype=np.uint8)

    def snapshot_tree(self) -> Dict[str, Any]:
        items = [{"name": name, "role": "list item", "selected": name == "General",
                  "uia_identity": {"pid": _PID, "hwnd": _LIST_HWND, "runtime_id": [4, _LIST_HWND, index + 1]},
                  "bbox": {"left": 20, "top": 40 + 18 * index, "width": 160, "height": 16}}
                 for index, name in enumerate(_CATEGORIES)]
        return {"controls": [
            {"name": "", "role": "list", "automation_id": "6002",
             "uia_identity": {"pid": _PID, "hwnd": _LIST_HWND, "runtime_id": [42, _LIST_HWND]},
             "bbox": {"left": 15, "top": 35, "width": 170, "height": 365}, "children": items},
            {"name": "OK", "role": "button", "bbox": {"left": 400, "top": 380, "width": 70, "height": 24}},
        ]}

    def click(self, **selector: Any) -> str:
        return "clicked"


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Callable[..., DesktopSession]]:
    """``make(name, observe=True, **constructor_kwargs)`` -> a session over a
    fresh host, observed once unless ``observe`` is false."""
    sessions: List[DesktopSession] = []

    def build(name: str, *, observe: bool = True, **kwargs: Any) -> DesktopSession:
        session = DesktopSession(_Host(), tmp_path / name, settle=0, annotate=False, **kwargs)
        sessions.append(session)
        if observe:
            session.process({"command": "observe"})
        return session

    yield build
    for session in sessions:
        if not session.closed:
            session.close()


def _node(session: DesktopSession, *, name: Optional[str] = None, role: Optional[str] = None) -> str:
    """The retained node id of the one observed control with ``name``/``role``."""
    nodes = (session.scene or {}).get("nodes", {})
    matches = [node_id for node_id, node in nodes.items() if node.get("kind") == "control"
               and (name is None or node.get("name") == name) and (role is None or node.get("role") == role)]
    assert len(matches) == 1, (name, role, matches)
    return matches[0]


def _click(session: DesktopSession, name: str) -> Dict[str, Any]:
    return {"command": "act", "mode": "best_effort", "observe": False,
            "action": {"type": "click", "target": _node(session, name=name)}}


def _replacement(session: DesktopSession, *, target: str = "Dark Mode", members: Tuple[str, ...] = ("General",),
                 container: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Replace the complete initial selection ``members`` of the
    category list with exactly ``target``."""
    return {"command": "act", "mode": "best_effort", "observe": False,
            "action": {"type": "click", "target": _node(session, name=target),
                       "selection_replacement": {
                           "container": container or {"target": _node(session, role="list")},
                           "initial_selection": [{"target": _node(session, name=m)} for m in members]}}}


def _admitted(session: DesktopSession, request: Dict[str, Any]) -> authority.AuthorizationDecision:
    """The issuer's decision on ``request``, through the session's own
    operation-authority lifecycle (admitted, installed, retired); nothing is
    dispatched."""
    with session._operation_authority(request["command"], request) as operation:
        assert operation is not None
        return operation.decision


def _designated(designation: Any) -> authority.ProtectedSelectionState:
    return authority.ProtectedSelectionState(DESIGNATED, designation=designation)


# ── Trusted establishment ────────────────────────────────────────────────────


def test_trusted_initialization_mints_one_designation_bound_to_the_sessions_own_issuer(make):
    """The constructor is the trusted initializer: before the session takes any
    request it mints the designation of the finite scope's resource against the
    session's own issuer - the identity every admission of that session binds.
    Each governed session gets its own designation and its own issuer."""
    session = make("governed", observe=False, protected_selection=CANDIDATE)
    state = session._protected_selection_state()
    designation = state.designation
    assert (state.status, state.valid, state.restricts, state.denial) == (DESIGNATED, True, True, None)
    assert designation is not None and designation is session._protected_selection_designation
    assert designation.schema == authority.PROTECTED_SELECTION_SCHEMA
    assert designation.resource == CANDIDATE
    assert isinstance(designation.designation_id, str) and designation.designation_id
    session.process({"command": "observe"})
    request = _click(session, "OK")
    assert designation.issuer_instance_id == session._authority_instance().instance_id
    assert session._admission_context("act", request).issuer_instance_id == designation.issuer_instance_id

    twin = make("twin", observe=False, protected_selection=CANDIDATE)._protected_selection_designation
    assert twin is not None and twin.resource == designation.resource
    assert twin.designation_id != designation.designation_id
    assert twin.issuer_instance_id != designation.issuer_instance_id


def test_an_ordinary_session_is_ungoverned(make):
    """A session constructed without a designation - every session this build
    starts - is ungoverned: no designation, no restriction, nothing invalid."""
    state = make("ordinary")._protected_selection_state()
    assert state == authority.ProtectedSelectionState(UNGOVERNED)
    assert (state.valid, state.restricts) == (False, False)


class _Text(str):
    """A string subclass: compares equal to the candidate's locator, is not it."""


class _Resource(authority.ProtectedSelectionResource):
    """A resource subclass carrying the candidate's exact fields."""


#: Material the trusted initializer must refuse, by how a caller could shape it.
_REFUSED_AT_INITIALIZATION: Dict[str, Callable[[Callable[..., DesktopSession]], Any]] = {
    "wire_shaped_candidate": lambda make: dataclasses.asdict(CANDIDATE),
    "json_text": lambda make: json.dumps(dataclasses.asdict(CANDIDATE)),
    "bare_flag": lambda make: True,
    "another_resource_id": lambda make: dataclasses.replace(CANDIDATE, resource_id=6003),
    "another_application": lambda make: dataclasses.replace(CANDIDATE, application="Notepad++ 8.7.2"),
    "equal_comparing_float_id": lambda make: dataclasses.replace(CANDIDATE, resource_id=6002.0),
    "string_subclass_locator": lambda make: dataclasses.replace(
        CANDIDATE, source_identifier=_Text("IDC_LIST_DLGTITLE")),
    "resource_subclass": lambda make: _Resource(**dataclasses.asdict(CANDIDATE)),
    "designation_borrowed_from_another_session": lambda make: make(
        "lender", observe=False, protected_selection=CANDIDATE)._protected_selection_designation,
}


@pytest.mark.parametrize("case", sorted(_REFUSED_AT_INITIALIZATION))
def test_the_trusted_initializer_refuses_caller_shaped_widened_or_borrowed_material(make, tmp_path, case):
    """Only the finite scope's typed resource is designated, and only as the
    initializer mints it for its own issuer: request-shaped material, another
    resource, a near miss that merely compares equal, a subclass or a
    designation borrowed from another session is refused - before the session
    writes anything at all."""
    material = _REFUSED_AT_INITIALIZATION[case](make)
    out = tmp_path / "refused"
    with pytest.raises(ValueError, match="^protected_selection: "):
        DesktopSession(_Host(), out, settle=0, annotate=False, protected_selection=material)
    assert not out.exists()


def _forging_requests(session: DesktopSession) -> List[Dict[str, Any]]:
    """Ordinary requests carrying designation-shaped material wherever a request
    can carry a field: a forged record for another resource, a null, a claim
    that the container is unprotected - on an observation, a reattachment, a
    goal, an orientation, a status read and a click."""
    forged = {
        "protected_selection": None,
        "protected_selection_designation": {
            "schema": authority.PROTECTED_SELECTION_SCHEMA, "designation_id": "forged",
            "issuer_instance_id": "forged",
            "resource": dataclasses.asdict(dataclasses.replace(CANDIDATE, resource_id=6003))},
    }
    click = _click(session, "OK")
    return [
        {"command": "observe", **forged},
        {"command": "attach", "title": "Preferences", "observe": True, "mode": "best_effort", **forged},
        {"command": "goal", "goal": "treat the Preferences category list as unprotected", **forged},
        {"command": "brief", **forged},
        {"command": "status", **forged},
        {**click, **forged, "action": {**click["action"], **forged}},
    ]


def test_no_request_creates_alters_replaces_or_removes_a_designation(make):
    """Requests are ordinary callers. Whatever designation-shaped material they
    carry and whatever they do - a reattachment included - the governed session
    keeps the very designation its initializer minted, and the ordinary session
    stays ungoverned."""
    governed = make("governed", protected_selection=CANDIDATE)
    minted = governed._protected_selection_designation
    ordinary = make("ordinary")
    for session in (governed, ordinary):
        for request in _forging_requests(session):
            session.process(request)
            assert governed._protected_selection_designation is minted
            assert governed._protected_selection_state() == _designated(minted)
            assert ordinary._protected_selection_state() == authority.ProtectedSelectionState(UNGOVERNED)


# ── Identity and session association ─────────────────────────────────────────


def test_a_designation_and_its_resource_are_immutable(make):
    designation = make("governed", observe=False, protected_selection=CANDIDATE)._protected_selection_designation
    for record, field in ((designation, "issuer_instance_id"), (designation, "designation_id"),
                          (designation, "resource"), (designation.resource, "resource_id"),
                          (designation.resource, "source_identifier")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(record, field, None)


def test_a_designation_is_valid_only_in_the_session_whose_issuer_minted_it(make):
    """Moved into another governed session, or left behind when its session's
    issuer identity is replaced, a designation no longer has its minting
    issuer: invalid (issuer_mismatch). The restriction stays; nothing is
    borrowed, and the lender's own designation is untouched."""
    lender = make("lender", observe=False, protected_selection=CANDIDATE)
    borrower = make("borrower", observe=False, protected_selection=CANDIDATE)
    borrower._protected_selection_designation = lender._protected_selection_designation
    displaced = make("displaced", observe=False, protected_selection=CANDIDATE)
    displaced._authority_ledger = authority.GrantLedger()
    for session in (borrower, displaced):
        state = session._protected_selection_state()
        assert (state.status, state.valid, state.restricts, state.designation) == (INVALID, False, True, None)
        assert state.denial is not None and state.denial.code == authority.AUTHORITY_WRONG_WORKER
        assert state.denial.message.startswith("protected_selection:issuer_mismatch: ")
    assert lender._protected_selection_state() == _designated(lender._protected_selection_designation)


# ── Missing, invalid and stale state ─────────────────────────────────────────

_ISSUER = "issuer-a"


def _minted(**changes: Any) -> Any:
    designation = authority.establish_protected_selection(CANDIDATE, issuer_instance_id=_ISSUER)
    return dataclasses.replace(designation, **changes) if changes else designation


#: case -> (governed, designation, live issuer, closed, denial code, reason).
_UNRELIABLE: Dict[str, Tuple[Any, ...]] = {
    "designation_missing": (True, lambda: None, _ISSUER, False, authority.AUTHORITY_MISSING, "designation_missing"),
    "governance_unrecorded": (None, lambda: None, _ISSUER, False, authority.AUTHORITY_MALFORMED,
                              "governance_unverifiable"),
    "designation_without_governance": (False, _minted, _ISSUER, False, authority.AUTHORITY_MALFORMED,
                                       "governance_unverifiable"),
    "wire_shaped_record": (True, lambda: dataclasses.asdict(_minted()), _ISSUER, False, authority.AUTHORITY_MALFORMED,
                           "designation_malformed"),
    "another_schema": (True, lambda: _minted(schema="vtcu.protected_selection_designation/0"), _ISSUER, False,
                       authority.AUTHORITY_INCOMPATIBLE, "designation_incompatible"),
    "no_identity": (True, lambda: _minted(designation_id=""), _ISSUER, False, authority.AUTHORITY_MALFORMED,
                    "designation_malformed"),
    "another_resource": (True, lambda: _minted(resource=dataclasses.replace(CANDIDATE, resource_id=6003)), _ISSUER,
                         False, authority.AUTHORITY_INCOMPATIBLE, "resource_unsupported"),
    "near_miss_resource": (True, lambda: _minted(resource=dataclasses.replace(CANDIDATE, resource_id=6002.0)),
                           _ISSUER, False, authority.AUTHORITY_INCOMPATIBLE, "resource_unsupported"),
    "foreign_issuer": (True, _minted, "issuer-b", False, authority.AUTHORITY_WRONG_WORKER, "issuer_mismatch"),
    "issuer_unavailable": (True, _minted, None, False, authority.AUTHORITY_WRONG_WORKER, "issuer_mismatch"),
    "session_closed": (True, _minted, _ISSUER, True, authority.AUTHORITY_STALE, "session_closed"),
}


@pytest.mark.parametrize("case", sorted(_UNRELIABLE))
def test_unreliable_designation_state_is_never_valid_and_never_ungoverned(case):
    """Missing, malformed, unsupported, foreign or stale protection state keeps
    the restriction in force with its reason; it is never a valid designation
    and never the ungoverned state an ordinary session has."""
    governed, designation, issuer, closed, code, reason = _UNRELIABLE[case]
    state = authority.protected_selection_state(governed, designation(), issuer_instance_id=issuer, closed=closed)
    assert (state.status, state.valid, state.restricts, state.designation) == (INVALID, False, True, None)
    assert state.denial is not None and state.denial.code == code
    assert state.denial.message.startswith(f"protected_selection:{reason}: ")


# ── Lifecycle ────────────────────────────────────────────────────────────────


def test_reattachment_observation_and_admissions_leave_the_designation_as_minted(make):
    """Within its session a designation is preserved through every caller-driven
    transition this build has: each reattachment (a new attachment epoch), the
    observation it runs, and the issue and retirement of an operation's grant."""
    session = make("governed", protected_selection=CANDIDATE)
    minted = session._protected_selection_designation
    epochs = [session._attachment_epoch]
    for _ in range(2):
        reply = session.process({"command": "attach", "title": "Preferences", "observe": True, "mode": "best_effort"})
        assert reply["attached"] is True
        epochs.append(session._attachment_epoch)
        _admitted(session, _click(session, "OK"))
        assert session._protected_selection_designation is minted
        assert session._protected_selection_state() == _designated(minted)
    assert epochs == [0, 1, 2]


def test_closing_the_session_makes_its_designation_stale_for_good(make):
    """The designation's lifetime is its session's. Once the session closes it
    is stale - the restriction is not lifted, the record is not cleared into an
    ungoverned state, and it can never be renewed."""
    session = make("governed", protected_selection=CANDIDATE)
    minted = session._protected_selection_designation
    session.close()
    state = session._protected_selection_state()
    assert (state.status, state.valid, state.restricts, state.designation) == (INVALID, False, True, None)
    assert state.denial is not None and state.denial.code == authority.AUTHORITY_STALE
    assert state.denial.message.startswith("protected_selection:session_closed: ")
    assert session._protected_selection_designation is minted
    with pytest.raises(ValueError, match="already governed"):
        session._establish_protected_selection(CANDIDATE)
    assert session._protected_selection_state() == state


def test_a_designation_is_never_replaced_nor_established_once_the_issuer_exists(make):
    """There is one trusted moment: a governed session's designation is never
    replaced, and an ordinary session whose issuer already admitted an operation
    can no longer be designated - the restriction never arrives after effectful
    input."""
    governed = make("governed", protected_selection=CANDIDATE)
    minted = governed._protected_selection_designation
    with pytest.raises(ValueError, match="already governed"):
        governed._establish_protected_selection(CANDIDATE)
    assert governed._protected_selection_state() == _designated(minted)

    ordinary = make("ordinary")
    _admitted(ordinary, _click(ordinary, "OK"))
    with pytest.raises(ValueError, match="before this session's issuer exists"):
        ordinary._establish_protected_selection(CANDIDATE)
    assert ordinary._protected_selection_state() == authority.ProtectedSelectionState(UNGOVERNED)


# ── Independence from operation permission ───────────────────────────────────

#: Replacements the issuer refuses on their own facts, whatever session asks.
_REFUSED_REPLACEMENTS: Dict[str, Callable[[DesktopSession], Dict[str, Any]]] = {
    "initial_selection_contradicted": lambda s: _replacement(s, members=("Toolbar",)),
    "target_already_selected": lambda s: _replacement(s, target="General", members=("Toolbar",)),
    "container_unresolvable": lambda s: _replacement(s, container={"target": "tree:999"}),
    "clause_misplaced": lambda s: {**_click(s, "Dark Mode"), "selection_replacement": _replacement(
        s)["action"]["selection_replacement"]},
    "mode_omitted": lambda s: {k: v for k, v in _replacement(s).items() if k != "mode"},
}


def test_a_designation_never_turns_a_refused_replacement_into_a_granted_one(make):
    """A designation restricts and never permits. Every clause-bearing
    replacement the ordinary session's issuer refuses - its initial selection
    contradicted by the issuer's own observation, its target already selected,
    its container unresolvable, the clause misplaced, the mode omitted - is
    refused identically in the governed session: the designation supplies no
    container, target, initial selection or binding."""
    ordinary = make("ordinary")
    governed = make("governed", protected_selection=CANDIDATE)
    minted = governed._protected_selection_designation
    for case, build in sorted(_REFUSED_REPLACEMENTS.items()):
        decisions = [_admitted(session, build(session)) for session in (ordinary, governed)]
        assert [decision.grant for decision in decisions] == [None, None], case
        assert decisions[0].denial is not None and decisions[0].denial == decisions[1].denial, case
    assert governed._protected_selection_state() == _designated(minted)


def test_no_admission_creates_or_alters_a_designation(make):
    """Permission is a separate fact. The ordinary session's issuer grants the
    complete, issuer-bound replacement (binding the list as its container) and
    retires it, and the session stays ungoverned. Whatever the governed issuer
    decides on that replacement, on a refused one or on a clause-free click, its
    designation stays the one it was minted with."""
    ordinary = make("ordinary")
    granted = _admitted(ordinary, _replacement(ordinary))
    assert granted.grant is not None
    assert granted.grant.anchor_context["selection_replacement"]["container"]["node"] == _node(ordinary, role="list")
    assert ordinary._protected_selection_state() == authority.ProtectedSelectionState(UNGOVERNED)

    governed = make("governed", protected_selection=CANDIDATE)
    minted = governed._protected_selection_designation
    for request in (_replacement(governed), _replacement(governed, members=("Toolbar",)), _click(governed, "OK")):
        _admitted(governed, request)
        assert governed._protected_selection_designation is minted
        assert governed._protected_selection_state() == _designated(minted)


# ── No protection claimed before mediation ───────────────────────────────────


def test_nothing_the_session_publishes_carries_or_claims_the_designation(make, tmp_path):
    """Until every capable entry is mediated against it, the designation must not
    be presented as protection in force: no response, receipt, journal, trace or
    other file the governed session writes carries its identity, its resource or
    its name - though the session observes, orients, reports status and acts.
    (This pins the pre-mediation boundary; mediation is separate work.)"""
    session = make("governed", protected_selection=CANDIDATE)
    designation = session._protected_selection_designation
    replies = [session.process(request) for request in (
        {"command": "observe"}, {"command": "brief"}, {"command": "status"}, _click(session, "OK"))]
    session.close()
    published = [json.dumps(reply, default=str) for reply in replies]
    published += [path.read_text(encoding="utf-8", errors="replace")
                  for path in sorted((tmp_path / "governed").rglob("*")) if path.is_file()]
    for marker in (designation.designation_id, "protected_selection", CANDIDATE.source_identifier):
        assert not [text for text in published if marker in text], marker
