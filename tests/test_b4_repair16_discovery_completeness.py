"""A combo option is chosen only from a COMPLETE discovery.

The Selection-child tier and the popup-option tier used to be pooled and
refused two distinct exact-label objects, but each tier treated a read error
as "no candidates": one unreadable Selection child emptied the whole tier,
discarding a child already read, and the pooled set then looked unique. A
falsifier (Selection child A ``Large``, an unrelated child
whose name read raises, popup option B ``Large``) invoked B.

The rule now: a tier that could not be read completely is never read as a
tier with no further option, and what it did read is never discarded.
Discovery that is incomplete refuses; two distinct exact-label objects
already read stay an ambiguity whatever else failed. Before any input the
refusal is ``not_applied`` and retry-safe; after the combo's own expansion
click it is ``unknown``, never a clean ``not_applied``. No Selection or
Table index write is reachable on any path.

Real end to end: admission, worker ingress,
``LinuxBackend``, the REAL ``_xdotool`` parse and ledger (only the
subprocess is faked), the DoAction sink, the receipt, the public response
and the journal.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List

import pytest

from src.platform.contracts import AuthorityRefusedError
from tests.test_b4_repair7_recipient_instance import _Acc
from tests.test_b4_repair8_outcome_monotonic import (
    EXPAND,
    _assert_nothing,
    _assert_partial,
    _LedgerDesktop,
    _run,
    _SelCombo,
    desk,  # noqa: F401 - the ledger desktop fixture
)
from tests.test_b4_repair15_recipient_uniqueness import DIRECT, REQUESTS, SIZE, _no_selection_write, _size


class _UnreadableName(_Acc):
    """A live accessible whose name read fails, as a dying provider child may."""

    def get_name(self) -> str:
        raise RuntimeError("GLib.Error: the accessible's name could not be read")


class _UnreadableRole(_Acc):
    def get_role_name(self) -> str:
        raise RuntimeError("GLib.Error: the accessible's role could not be read")


class _UnreadableSelection(_SelCombo):
    """A combo whose Selection interface read raises (not: answers None)."""

    def get_selection(self) -> Any:
        raise RuntimeError("GLib.Error: org.a11y.atspi.Selection could not be read")


class _UnreadableChildCount(_SelCombo):
    def get_child_count(self) -> int:
        raise RuntimeError("GLib.Error: the child count could not be read")


class _VanishedChild(_SelCombo):
    """A child leaves between the combo's count and its read: the first count
    names one more child than the combo then hands out (that read answers
    None, as a child gone from the cache does); later counts agree."""

    counted = False

    def get_child_count(self) -> int:
        extra = 0 if self.counted else 1
        self.counted = True
        return len(self.kids) + extra


def _a(desk: _LedgerDesktop) -> _Acc:
    return desk.acc("size-A", "Large", "menu item", x=10, y=230)


def _b(desk: _LedgerDesktop) -> _Acc:
    return desk.acc("size-B", "Large", "list item", x=10, y=250)


def _z(desk: _LedgerDesktop) -> _Acc:
    """An unrelated Selection child whose name cannot be read."""
    return _UnreadableName(desk.effects, "size-Z", "Z", "menu item", x=10, y=270)


def _group(desk: _LedgerDesktop, *kids: _Acc) -> _Acc:
    return desk.acc("size-group", "Options", "panel", actions=(), kids=list(kids))


def _nothing_ran(row: Dict[str, Any]) -> None:
    _assert_nothing(row)
    _no_selection_write(row)
    # Not the withheld index route: that refusal asserts ONE recipient.
    assert not isinstance(row["error"], AuthorityRefusedError)


def _incomplete(row: Dict[str, Any]) -> None:
    """The refusal says discovery was incomplete, and is not the no-match."""
    assert "discovery was incomplete" in str(row["error"])
    assert "Could not select" not in str(row["error"])


# -- 1-3: what was read is never erased by a later read failure --------------------------------


@REQUESTS
def test_a_later_unreadable_selection_child_never_erases_a_read_recipient(desk, request_, kwargs):
    """Earlier, this expanded the combo
    and invoked B (``applied`` at every layer). Now: A and B were both read,
    so the ambiguity stands; nothing is dispatched."""
    _size(desk, [_a(desk), _z(desk), _group(desk, _b(desk))])
    row = _run(desk, SIZE, request_, "select_combo", kwargs)
    _nothing_ran(row)
    assert "ambiguous" in str(row["error"])


def test_a_read_candidate_behind_an_unreadable_child_is_not_proven_unique(desk):
    """A was read as a Selection child; the next child could not be read and
    no popup option exists. A is not proven to be the one recipient, so the
    route is neither the withheld index write (which would assert one
    recipient) nor an expansion. Earlier it expanded the combo and
    ended ``unknown``."""
    _size(desk, [_a(desk), _z(desk)])
    row = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    _nothing_ran(row)
    _incomplete(row)


@REQUESTS
def test_an_established_ambiguity_survives_a_later_read_failure(desk, request_, kwargs):
    """A (Selection child) and B (a Selection child that is also a popup
    option) were both read before an unrelated read failed. Earlier it
    discarded A and invoked B."""
    _size(desk, [_a(desk), _b(desk), _z(desk)])
    row = _run(desk, SIZE, request_, "select_combo", kwargs)
    _nothing_ran(row)
    assert "ambiguous" in str(row["error"])


# -- 4: a failure before any candidate was read ------------------------------------------------


def _selection_interface_raises(desk: _LedgerDesktop) -> None:
    desk.live([_UnreadableSelection(desk.effects, "size", "Size", "combo box", x=10, y=200, actions=("press",),
                                    mode="ok", kids=[_a(desk), _group(desk, _b(desk))])])


def _first_selection_child_unreadable(desk: _LedgerDesktop) -> None:
    _size(desk, [_z(desk), _group(desk, _b(desk))])


def _child_count_unreadable(desk: _LedgerDesktop) -> None:
    desk.live([_UnreadableChildCount(desk.effects, "size", "Size", "combo box", x=10, y=200, actions=("press",),
                                     mode="ok", kids=[_group(desk, _b(desk))])])


def _selection_child_vanished(desk: _LedgerDesktop) -> None:
    desk.live([_VanishedChild(desk.effects, "size", "Size", "combo box", x=10, y=200, actions=("press",),
                              mode="ok", kids=[_group(desk, _b(desk))])])


def _popup_role_unreadable(desk: _LedgerDesktop) -> None:
    """No Selection interface; an option-group node whose role cannot be
    read might be a second ``Large`` option."""
    unreadable = _UnreadableRole(desk.effects, "size-R", "Large", "list item", x=10, y=290)
    _size(desk, [_group(desk, unreadable, _b(desk))], selection=False)


def _popup_walk_truncated(desk: _LedgerDesktop) -> None:
    """No Selection interface; B is read first, but the subtree walk stops at
    its node limit with nodes unread."""
    fillers = [desk.acc(f"filler-{i}", f"row {i}", "panel", actions=()) for i in range(600)]
    _size(desk, [_b(desk), _group(desk, *fillers)], selection=False)


@pytest.mark.parametrize("build", [
    _selection_interface_raises,
    _first_selection_child_unreadable,
    _child_count_unreadable,
    _selection_child_vanished,
    _popup_role_unreadable,
    _popup_walk_truncated,
], ids=["selection-interface-raises", "first-selection-child-unreadable", "child-count-unreadable",
        "selection-child-vanished", "popup-role-unreadable", "popup-walk-truncated"])
def test_a_discovery_failure_fails_closed_before_any_input(desk, build: Callable[[_LedgerDesktop], None]):
    """Earlier it read each unread part as "no candidate" and expanded
    the combo: it invoked B wherever B was readable, and ended ``unknown``
    after an expansion where nothing was read (``child-count-unreadable``)."""
    build(desk)
    row = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    _nothing_ran(row)
    _incomplete(row)


# -- 5: after the combo's own expansion ----------------------------------------------------------


@pytest.mark.parametrize("tier", ["selection", "popup"])
def test_a_read_failure_on_a_post_expansion_poll_is_partial_never_a_selection(desk, tier):
    """Preflight read one recipient, so the combo was expanded; the poll after
    the expansion could not be read completely. The option is not invoked,
    and the outcome is partial because the expansion ran - never a clean
    ``not_applied`` over an applied click. Earlier it invoked B."""
    group = _group(desk, _b(desk))
    combo = _size(desk, [group], selection=(tier == "selection"))
    if tier == "selection":
        desk.on_click = lambda: combo.kids.insert(0, _z(desk))
    else:
        desk.on_click = lambda: group.kids.append(
            _UnreadableRole(desk.effects, "size-R", "Large", "list item", x=10, y=290))
    row = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    assert row["sink"] == EXPAND  # the expansion, nothing else
    _assert_partial(row)
    _no_selection_write(row)
    _incomplete(row)
    assert "popup may be open" in str(row["error"])


def test_the_incomplete_refusal_is_retry_safe_once_discovery_completes(desk):
    """Nothing ran and nothing latched: once the unreadable child reads, the
    same request is admitted afresh and selects B by its own action."""
    _first_selection_child_unreadable(desk)
    first = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    _nothing_ran(first)
    _size(desk, [desk.acc("size-Z", "Z", "menu item", x=10, y=270), _group(desk, _b(desk))])
    retry = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    assert retry["error"] is None and retry["public"] == "applied"
    assert retry["sink"] == [*EXPAND, ("do_action", "size-B")]
    _no_selection_write(retry)


# -- 6-9: only a node that could BE a candidate makes discovery incomplete -----------------------


def _benign(desk: _LedgerDesktop) -> _Acc:
    """A grandchild of the combo that cannot be an option (a ``panel``, and
    not a Selection child) whose name cannot be read: not a gap."""
    return _UnreadableName(desk.effects, "size-note", "note", "panel", actions=())


def _distinct_a_b(desk: _LedgerDesktop) -> None:
    _size(desk, [_a(desk), _group(desk, _b(desk), _benign(desk))])


def _one_object_both_tiers(desk: _LedgerDesktop) -> None:
    large = desk.acc("size-Large", "Large", "list item", x=10, y=250)
    _size(desk, [large, _group(desk, large, _benign(desk))])


def _unique_object(desk: _LedgerDesktop) -> None:
    small = desk.acc("size-Small", "Small", "menu item", x=10, y=230)
    _size(desk, [small, _group(desk, desk.acc("size-Large", "Large", "list item", x=10, y=250), _benign(desk))])


def _selection_only(desk: _LedgerDesktop) -> None:
    _size(desk, [desk.acc("size-Large", "Large", "menu item", x=10, y=250), _group(desk, _benign(desk))])


def _refused_ambiguous(row: Dict[str, Any]) -> None:
    _nothing_ran(row)
    assert "ambiguous" in str(row["error"]) and "incomplete" not in str(row["error"])


def _selected_once(row: Dict[str, Any]) -> None:
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [*EXPAND, ("do_action", "size-Large")]
    _no_selection_write(row)


def _index_route_withheld(row: Dict[str, Any]) -> None:
    _assert_nothing(row)
    _no_selection_write(row)
    assert isinstance(row["error"], AuthorityRefusedError)
    assert row["error"].receipt["reason"] == "index_addressed_recipient_unbound"


@pytest.mark.parametrize(("build", "verdict"), [
    (_distinct_a_b, _refused_ambiguous),
    (_one_object_both_tiers, _selected_once),
    (_unique_object, _selected_once),
    (_selection_only, _index_route_withheld),
], ids=["distinct-A-B-still-refuses", "same-object-still-deduplicates", "unique-object-route-still-selects",
        "selection-only-still-withheld-never-index-written"])
def test_a_node_that_cannot_be_an_option_never_makes_discovery_incomplete(
        desk, build: Callable[[_LedgerDesktop], None], verdict: Callable[[Dict[str, Any]], None]):
    """Controls: the earlier verdicts stand on a combo that also holds an
    unreadable node which cannot be a candidate. Fail-closed discovery must
    not turn a readable, complete discovery into a refusal."""
    build(desk)
    verdict(_run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1]))


def test_an_option_whose_label_is_re_read_and_fails_is_a_gap(desk, monkeypatch):
    """The popup walk read B's role and name, but the tier's own label read
    of B then fails: B is not silently dropped as "no match" (earlier
    this read it as the empty label and so as no option)."""
    b = _b(desk)
    reads: List[int] = []

    def flaky_name() -> str:
        reads.append(1)
        if len(reads) > 1:
            raise RuntimeError("GLib.Error: the accessible's name could not be read")
        return "Large"

    monkeypatch.setattr(b, "get_name", flaky_name)
    _size(desk, [_group(desk, b)], selection=False)
    row = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    _nothing_ran(row)
    _incomplete(row)
