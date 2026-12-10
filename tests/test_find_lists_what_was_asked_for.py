"""A ``find`` sent with ``budget.max_results`` lists that many of its matches.

A ``find`` that matches several controls shows two of them and says how many
there are. ``budget.max_results`` did not change that: thirty recorded runs
on VulcansTrace Linux Edition sent 69 searches by role alone with a
``max_results`` of 10 to 50, were each shown two, and then read the rest one
index a call. Asked for more than two, the reply now lists the rest of the
matches beside the two, each as its index, name, role and state, and gives
their true number. A search sent without the field answers as before.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from src.mcp_agent_results import _project_agent_result
from src.scene import resolve_query
from src.sdk.deep_find import FindBudget, make_payload
from src.sdk.navigation_contract import (
    DEEP_FIND_SCHEMA,
    NavigationContractError,
    validate_navigation_payload,
)
from tests.test_session import FakeBackend, _session

# The Agent page of VulcansTrace Linux Edition after an analysis: the five
# items of its navigation and the four of the Agent's reply.
_ITEMS = [
    "Agent", "Investigations", "Policy & Intelligence", "Operations", "System",
    "VulcansTrace at 15:13: Done. 3 findings — 1 High/Critical, 0 warnings.",
    "VulcansTrace at 15:13: [High] Potential privilege escalation indicator",
    "VulcansTrace at 15:13: [Medium] Port scan detected from 192.168.1.100",
    "VulcansTrace at 15:13: 1 more findings — open Findings view",
]
_ROW = ("ENG-PRIVESC-001; High; 1; Low; Admin port access spike; Privilege Escalation; "
        "192.168.1.100; admin ports in 5min window; 2026-01-19 10:15 - 10:16; T1068, T1548; "
        "Potential privilege escalation indicator: 5 admin access attempts from 192.168.1.100")


class _AgentPage(FakeBackend):
    """A window with nine list items, and as many table cells as asked for,
    the first ``unnamed`` of them with no name. ``named`` starts the names
    of the others: the search's own order is by a control's id, which is
    made from its name."""

    def __init__(self, rows: int = 0, unnamed: int = 0, named: str = "") -> None:
        super().__init__()
        self.rows = rows
        self.unnamed = unnamed
        self.named = named

    def snapshot_tree(self):
        tree = super().snapshot_tree()
        for position, name in enumerate(_ITEMS):
            tree["controls"].append({
                "name": name, "role": "list item",
                "bbox": {"left": 10, "top": 60 + 12 * position, "width": 200, "height": 10},
            })
        for position in range(self.rows):
            tree["controls"].append({
                "name": ("" if position < self.unnamed
                         else f"{self.named}{position:02d}; {_ROW}"),
                "role": "table cell",
                "bbox": {"left": 10, "top": 200 + 4 * position, "width": 280, "height": 3},
            })
        return tree


def _find(session, query: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return session.process({"command": "find", "query": query, **extra})


def _names(reply: dict[str, Any]) -> list[str]:
    """Every name a reply shows: the matches in full, then the rest it lists."""
    return ([row["observed"]["name"] for row in reply["matches"]]
            + [row["name"] for row in reply.get("more_matches") or []])


def test_a_search_that_asks_for_more_than_two_is_given_the_rest(tmp_path) -> None:
    session = _session(tmp_path, _AgentPage())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        asked = _find(session, {"role": "list item"}, budget={"max_results": 20})

    assert asked["status"] == "ambiguous"
    assert asked["partial"] == "ambiguity_cap_reached"
    assert asked["matches_total"] == 9
    # Two matches in full, as before, and the other seven beside them.
    assert len(asked["matches"]) == 2
    assert sorted(_names(asked)) == sorted(_ITEMS)
    for row in asked["more_matches"]:
        assert set(row) == {"index", "name", "role", "state"}
        assert row["role"] == "list item"
    # The rest is in the order of its indexes, whatever order ranks the two.
    assert [row["index"] for row in asked["more_matches"]] == sorted(
        row["index"] for row in asked["more_matches"])
    # Every row says which ``query.index`` selects it alone, and no two agree.
    indexes = [row["index"] for row in asked["matches"] + asked["more_matches"]]
    assert sorted(indexes) == list(range(9))
    for row in asked["more_matches"]:
        alone = _find(session, {"role": "list item", "index": row["index"]})
        assert [match["observed"]["name"] for match in alone["matches"]] == [row["name"]]
    session.close()


def test_a_search_that_names_no_number_answers_as_before(tmp_path) -> None:
    session = _session(tmp_path, _AgentPage())

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        plain = _find(session, {"role": "list item"})
        other_budget = _find(session, {"role": "list item"}, budget={"max_bytes": 16_384})

    for reply in (plain, other_budget):
        assert reply["partial"] == "ambiguity_cap_reached"
        assert len(reply["matches"]) == 2
        assert reply["matches_total"] == 9
        assert "more_matches" not in reply
    session.close()


def test_more_matches_than_a_search_used_to_count_are_all_counted_and_listed(tmp_path) -> None:
    """The search counted ten at most, whatever number matched."""
    session = _session(tmp_path, _AgentPage(rows=14))

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        asked = _find(session, {"role": "table cell"}, budget={"max_results": 50})
        fewer = _find(session, {"role": "table cell"}, budget={"max_results": 5})

    assert asked["matches_total"] == 14
    assert len(asked["matches"]) + len(asked["more_matches"]) == 14
    # Asked for five of fourteen: five are shown, and the reply says fourteen.
    assert fewer["matches_total"] == 14
    assert len(fewer["matches"]) + len(fewer["more_matches"]) == 5
    session.close()


def test_a_listed_name_that_was_cut_is_whole_with_read_text(tmp_path) -> None:
    session = _session(tmp_path, _AgentPage(rows=3))

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        read = _find(session, {"role": "table cell"}, read_text=True, budget={"max_results": 20})
        plain = _find(session, {"role": "table cell"}, budget={"max_results": 20})

    (listed,) = read["more_matches"]
    assert listed["full_name"].endswith(_ROW)
    assert listed["name"] == listed["full_name"][:95] + "…"
    assert "full_name" not in plain["more_matches"][0], "a plain find stays as small as it was"
    session.close()


def _rows(count: int) -> list[dict[str, Any]]:
    return [{"handle": None, "state": "visible", "ancestor_path": ["Agent"], "rank": index + 1,
             "index": index, "observed": {"name": f"Item {index}", "role": "list item",
                                          "automation_id": ""}}
            for index in range(count)]


def _payload(count: int, budget: dict[str, int] | None, **extra: Any) -> dict[str, Any]:
    return make_payload(
        status="ambiguous", scope="current_window", query={"role": "list item"},
        searched_windows=[], matches=_rows(count), budget=FindBudget.parse(budget),
        freshness="fresh", **extra)


def test_the_rest_goes_before_a_match_does_when_the_reply_must_shrink() -> None:
    roomy = _payload(40, {"max_results": 40})
    assert len(roomy["more_matches"]) == 38

    tight = _payload(40, {"max_results": 40, "max_bytes": 1_800})

    # The two matches and the verdict stand; what is listed beside them is
    # what gives way, and the reply still says how many there are.
    assert tight["status"] == "ambiguous"
    assert tight["partial"] == "ambiguity_cap_reached"
    assert len(tight["matches"]) == 2
    assert tight["matches_total"] == 40
    assert 0 < len(tight["more_matches"]) < 38
    assert tight["budget"]["actual_bytes"] <= 1_800
    assert tight["budget"]["truncated"] is True


def test_a_reply_too_small_for_its_two_matches_says_so_and_is_not_an_error() -> None:
    """It kept the count of a capped search beside another verdict, which its
    own contract refuses, and the search answered ``error``."""
    fits = _payload(3, None)

    tight = _payload(3, {"max_bytes": fits["budget"]["actual_bytes"] - 60})

    assert tight["status"] == "inconclusive"
    assert tight["partial"] == "result_limit_reached"
    assert len(tight["matches"]) == 1
    assert "matches_total" not in tight and "more_matches" not in tight
    validate_navigation_payload(DEEP_FIND_SCHEMA, tight)


def test_the_matches_with_a_name_are_listed_before_the_ones_without(tmp_path) -> None:
    """Asked for ten of 78 texts, VulcansTrace Linux Edition's first ten in
    the search's own order were nine with no name."""
    session = _session(tmp_path, _AgentPage(rows=12, unnamed=8, named="zeta "))
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    in_its_order = resolve_query(session.scene, {"role": "table cell"})["matches"]
    assert not any(session.scene["nodes"][row["id"]].get("name") for row in in_its_order[:5]), \
        "the search's own first five have no name"

    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
        asked = _find(session, {"role": "table cell"}, budget={"max_results": 5})
        plain = _find(session, {"role": "table cell"})

    assert asked["matches_total"] == 12
    shown = _names(asked)
    assert len(shown) == 5
    assert sum(1 for name in shown if name) == 4, "all four that have a name, then one without"
    # A row's index is still the one that selects it alone.
    for row in asked["more_matches"]:
        alone = _find(session, {"role": "table cell", "index": row["index"]})
        assert [match["observed"]["name"] for match in alone["matches"]] == [row["name"]]
    # A search that asked for no number shows what it showed.
    assert plain["matches_total"] == 10 and "more_matches" not in plain
    session.close()


def test_the_number_that_matched_is_the_number_found_not_the_number_carried() -> None:
    payload = _payload(10, {"max_results": 10}, found_total=57)

    assert payload["matches_total"] == 57
    assert len(payload["matches"]) + len(payload["more_matches"]) == 10


def test_the_contract_takes_the_rest_only_beside_a_capped_result() -> None:
    capped = _payload(4, {"max_results": 4})
    validate_navigation_payload(DEEP_FIND_SCHEMA, capped)

    with pytest.raises(NavigationContractError):
        validate_navigation_payload(
            DEEP_FIND_SCHEMA, {**_payload(1, None), "more_matches": capped["more_matches"]})
    with pytest.raises(NavigationContractError):
        validate_navigation_payload(
            DEEP_FIND_SCHEMA, {**capped, "more_matches": [{"index": 2, "name": "Item 2"}]})


def test_the_agent_is_told_which_indexes_are_neither_shown_nor_listed() -> None:
    # Ten matched and six were asked for: six rows reach the reply.
    raw = _payload(6, {"max_results": 6}, found_total=10)

    projected = _project_agent_result("find", raw)

    assert [row["index"] for row in projected["more_matches"]] == [2, 3, 4, 5]
    assert projected["postcondition"]["enumeration"] == {
        "shown": 2, "listed": 4, "total": 10, "remaining_indexes": [6, 7, 8, 9]}


def test_the_resolver_counts_every_match_and_lists_as_many_as_it_is_asked_for(tmp_path) -> None:
    session = _session(tmp_path, _AgentPage(rows=14))
    with patch("src.vision.ocr.list_text", return_value=[]):
        session.observe(label="initial")
    scene = session.scene

    as_before = resolve_query(scene, {"role": "table cell"})
    asked = resolve_query(scene, {"role": "table cell"}, match_limit=50)

    assert as_before["status"] == asked["status"] == "ambiguous"
    assert len(as_before["matches"]) == 10
    assert len(asked["matches"]) == 14
    assert as_before["match_count"] == asked["match_count"] == 14
    session.close()
