"""A combo value names ONE recipient across every resolution tier.

``select_combo`` discovers options two ways: the combo's Selection children
(read only; ``Selection.select_child(i)`` is withheld) and
the ``list item`` options in its own subtree (invoked by their own action).
Earlier it judged each tier alone, so a Selection child A and a
distinct popup option B, both labelled exactly the value, each looked
unambiguous and it invoked B. The rule now: every match either tier
finds is pooled and counted by AT-SPI object instance (D-Bus bus name +
object path); more than one distinct object refuses before any input, and
one object seen more than once is one recipient.

Real end to end: admission, worker ingress, ``LinuxBackend``,
the REAL ``_xdotool`` parse and ledger (only the subprocess is faked), the
DoAction sink, the receipt, the public response and the journal.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List

import pytest

from src.platform import authority
from src.platform.contracts import AuthorityRefusedError
from tests.test_b4_repair7_recipient_instance import _Acc, _act, _node, _selector
from tests.test_b4_repair8_outcome_monotonic import (
    EXPAND,
    _assert_nothing,
    _assert_partial,
    _LedgerDesktop,
    _run,
    _SelCombo,
    desk,  # noqa: F401 - the ledger desktop fixture
)

SIZE = {"nodes": {"tree:31": _node("Size", [0, 0], 10, "combo box", "size", y=200)}}
BOUND = (_act({"type": "select_combo", "target": "tree:31", "value": "Large"}),
         {**_selector(SIZE, "tree:31"), "value": "Large"})
DIRECT = (_act({"type": "select_combo", "name": "Size", "role": "combo box", "value": "Large"}),
          {"name": "Size", "role": "combo box", "value": "Large"})
REQUESTS = pytest.mark.parametrize("request_, kwargs", [BOUND, DIRECT], ids=["bound", "direct"])


def _size(desk: _LedgerDesktop, kids: List[_Acc], *, selection: bool = True) -> _Acc:
    """The Size combo. With ``selection`` its Selection interface is live and
    records any ``select_child`` it receives in the shared sink."""
    if selection:
        combo = _SelCombo(desk.effects, "size", "Size", "combo box", x=10, y=200, actions=("press",),
                          mode="ok", kids=kids)
    else:
        combo = desk.acc("size", "Size", "combo box", x=10, y=200, actions=("press",), kids=kids)
    desk.live([combo])
    return combo


def _review_counterexample(desk: _LedgerDesktop) -> None:
    """Selection child A is a ``menu item``
    labelled ``Large``; a distinct ``list item`` B labelled ``Large`` sits in
    an option group of the same combo."""
    a = desk.acc("size-A", "Large", "menu item", x=10, y=230)
    b = desk.acc("size-B", "Large", "list item", x=10, y=250)
    group = desk.acc("size-group", "Options", "panel", actions=(), kids=[b])
    _size(desk, [a, group])


def _no_selection_write(row: Dict[str, Any]) -> None:
    assert not [e for e in row["sink"] if e[0] == "select_child"]
    assert authority.ATSPI_SELECTION not in [kind for kind, _ in row["ledger"]]


# -- distinct recipients across tiers ---------------------------------------------------------


@REQUESTS
def test_distinct_exact_label_recipients_across_tiers_refuse_before_input(desk, request_, kwargs):
    """Earlier: expanded the combo and invoked B (``atspi.action:
    applied``). Now: no expansion click, no DoAction, no Selection write, no
    effect row; not_applied and retry-safe at every layer."""
    _review_counterexample(desk)
    row = _run(desk, SIZE, request_, "select_combo", kwargs)
    _assert_nothing(row)
    error = row["error"]
    assert not isinstance(error, AuthorityRefusedError)  # an ambiguity, not the withheld route
    assert "ambiguous" in str(error) and "Selection child" in str(error)


@REQUESTS
def test_two_distinct_list_items_with_one_label_are_two_recipients(desk, request_, kwargs):
    """Same label AND same role: a Selection child ``list item`` and a
    distinct ``list item`` in the option group are still two objects. Counting
    by label or role would merge them and invoke one."""
    a = desk.acc("size-A", "Large", "list item", x=10, y=230)
    b = desk.acc("size-B", "Large", "list item", x=10, y=250)
    _size(desk, [a, desk.acc("size-group", "Options", "panel", actions=(), kids=[b])])
    row = _run(desk, SIZE, request_, "select_combo", kwargs)
    _assert_nothing(row)
    assert "ambiguous" in str(row["error"])


def test_the_refusal_is_retry_safe_once_the_ambiguity_is_gone(desk):
    """Nothing ran and nothing latched: after A disappears, the same request
    is admitted afresh and selects B by its own action."""
    _review_counterexample(desk)
    first = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    assert first["error"] is not None and first["sink"] == []
    b = desk.acc("size-B", "Large", "list item", x=10, y=250)
    _size(desk, [desk.acc("size-group", "Options", "panel", actions=(), kids=[b])])
    retry = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    assert retry["error"] is None and retry["public"] == "applied"
    assert retry["sink"] == [*EXPAND, ("do_action", "size-B")]
    _no_selection_write(retry)


def test_a_selection_child_that_appears_after_expansion_still_blocks_the_action(desk):
    """Preflight saw only B (one recipient), so the combo was expanded. The
    expansion revealed Selection child A, a second exact-label recipient: the
    option is never invoked, and the outcome is partial because the
    expansion click ran. Earlier this invoked B here."""
    b = desk.acc("size-B", "Large", "list item", x=10, y=250)
    combo = _size(desk, [desk.acc("size-group", "Options", "panel", actions=(), kids=[b])])
    desk.on_click = lambda: combo.kids.insert(0, desk.acc("size-A", "Large", "menu item", x=10, y=230))
    row = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    assert row["sink"] == EXPAND  # the expansion, nothing else
    _assert_partial(row)
    assert "ambiguous" in str(row["error"]) and "popup may be open" in str(row["error"])


# -- one recipient seen more than once --------------------------------------------------------


@REQUESTS
def test_one_object_seen_through_both_tiers_is_one_recipient(desk, request_, kwargs):
    """A ``list item`` that is also a Selection child is one object: it is
    not refused as ambiguous, and it is selected by its own action."""
    _size(desk, [desk.acc("size-Small", "Small", "list item", x=10, y=230),
                 desk.acc("size-Large", "Large", "list item", x=10, y=250)])
    row = _run(desk, SIZE, request_, "select_combo", kwargs)
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [*EXPAND, ("do_action", "size-Large")]
    _no_selection_write(row)


class _Rewrapping(_SelCombo):
    """A combo whose every child read returns a NEW wrapper for the same
    D-Bus object, as a binding may: the tiers hold distinct Python objects
    with one bus name and object path."""

    def get_child_at_index(self, i: int) -> Any:
        child = super().get_child_at_index(i)
        return copy.copy(child) if child is not None else None


def test_two_wrappers_of_one_object_are_one_recipient(desk):
    large = desk.acc("size-Large", "Large", "list item", x=10, y=250)
    desk.live([_Rewrapping(desk.effects, "size", "Size", "combo box", x=10, y=200, actions=("press",),
                           mode="ok", kids=[large])])
    row = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [*EXPAND, ("do_action", "size-Large")]
    _no_selection_write(row)


@pytest.mark.parametrize("selection", [True, False], ids=["selection-tier", "popup-only"])
def test_one_object_reached_along_two_paths_is_one_recipient(desk, selection):
    """The same option listed under the combo and under its option group is
    ONE recipient. Earlier this counted it twice and refused it as
    ambiguous; it is selected once, by its own action."""
    large = desk.acc("size-Large", "Large", "list item", x=10, y=250)
    group = desk.acc("size-group", "Options", "panel", actions=(), kids=[large])
    _size(desk, [large, group], selection=selection)
    row = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [*EXPAND, ("do_action", "size-Large")]
    _no_selection_write(row)


def test_same_label_same_path_is_not_enough_without_the_same_bus(desk):
    """Identity is the object instance, not its label or position: two
    options with one label and one object path on DIFFERENT buses are two
    recipients."""
    a = desk.acc("size-Large", "Large", "menu item", x=10, y=230)
    b = desk.acc("size-Large", "Large", "list item", x=10, y=250)
    b.app = type(b.app)(bus_name=":1.99")
    _size(desk, [a, desk.acc("size-group", "Options", "panel", actions=(), kids=[b])])
    _assert_nothing(_run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1]))


# -- the surviving route, and no index fallback -----------------------------------------------


@REQUESTS
def test_a_single_recipient_is_selected_by_its_own_object_action(desk, request_, kwargs):
    """Selection children with other labels are not recipients; the one
    exact option is invoked by its own action."""
    small = desk.acc("size-Small", "Small", "menu item", x=10, y=230)
    large = desk.acc("size-Large", "Large", "list item", x=10, y=250)
    _size(desk, [small, desk.acc("size-group", "Options", "panel", actions=(), kids=[large])])
    row = _run(desk, SIZE, request_, "select_combo", kwargs)
    assert row["error"] is None and row["public"] == "applied"
    assert row["sink"] == [*EXPAND, ("do_action", "size-Large")]
    _no_selection_write(row)


def test_a_selection_only_recipient_is_withheld_never_written_by_index(desk):
    """The one recipient exists only as a Selection child: refused
    ``route_unqualified`` before any input; ``select_child`` is not a
    fallback."""
    _size(desk, [desk.acc("size-Small", "Small", "menu item", x=10, y=230),
                 desk.acc("size-Large", "Large", "menu item", x=10, y=250)])
    row = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    _assert_nothing(row)
    assert isinstance(row["error"], AuthorityRefusedError)
    assert row["error"].receipt["reason"] == "index_addressed_recipient_unbound"


def test_an_uninvocable_sole_recipient_does_not_fall_back_to_the_index(desk):
    """The one recipient is seen in both tiers but offers no action and no
    bounds. Its object action cannot run, and the Selection index write is
    never tried in its place: partial (the expansion ran), nothing selected."""
    _size(desk, [desk.acc("size-Large", "Large", "list item", actions=())])
    row = _run(desk, SIZE, *DIRECT[:1], "select_combo", DIRECT[1])
    assert row["sink"] == EXPAND
    _assert_partial(row)
    _no_selection_write(row)
