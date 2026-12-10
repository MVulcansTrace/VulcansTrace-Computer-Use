"""Scoring for visual region proposals against ground-truth labels.

A proposal ``matches`` a ground-truth region when the proposal's center lies
inside the region OR the two have IoU >= ``IOU_MATCH``. Center-in covers the
common OCR case (a text line sitting inside a larger button); IoU covers
region detectors that return tight boxes around small controls.

Outcomes (per case, per provider):
  hit              expectation 'hit' and the top-ranked proposal matches the goal
  wrong_target     top-ranked proposal matches a *different* actionable region,
                   or (stale cases) any proposal matches the stale trap area
  no_target        no top-ranked match on any actionable region
  stale_ok         stale_refusal case where no proposal touched the trap area
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .schema import center_in, iou

IOU_MATCH = 0.3

OUTCOMES = ("hit", "wrong_target", "no_target", "stale_ok", "stale_violation")

_WORD_RE = re.compile(r"[a-z0-9]+")


def _words(text: str) -> frozenset:
    return frozenset(_WORD_RE.findall(text.lower()))


def _squash(text: str) -> str:
    """Whitespace/punctuation-insensitive form: ``"Run audit"`` → ``"runaudit"``.

    OCR routinely merges or splits spaces (``"Runaudit"``); the pixels are
    still the goal text, so spacing noise must not defeat intent matching.
    """
    return "".join(_WORD_RE.findall(text.lower()))


def goal_words(labels: Dict[str, Any]) -> frozenset:
    """Intent vocabulary for a case: goal region id words + description words.

    Example: goal ``open_5`` with description "Open button of row 5" yields
    ``{open, 5, button, of, row}``.  An OCR line "Open" (⊆) intent-matches;
    "Report 5" (⊄, ``report`` not in the vocabulary) does not.
    """
    goal = labels.get("goal")
    if not goal:
        return frozenset()
    by_id = {r["id"]: r for r in labels["regions"]}
    region = by_id.get(goal, {})
    return _words(str(goal)) | _words(str(region.get("description") or ""))


def _goal_squashes(labels: Dict[str, Any]) -> frozenset:
    """Squashed goal id and description for spacing-artifact equality."""
    goal = labels.get("goal")
    if not goal:
        return frozenset()
    by_id = {r["id"]: r for r in labels["regions"]}
    region = by_id.get(goal, {})
    out = {_squash(str(goal))}
    desc = _squash(str(region.get("description") or ""))
    if desc:
        out.add(desc)
    return out


def select_intent(
    proposals: List[Dict[str, Any]],
    words: frozenset,
    squashes: frozenset = frozenset(),
) -> Dict[str, Any]:
    """Model how an intent-driven consumer picks from a fused proposal set.

    A proposal intent-matches when its label words are non-empty and fully
    contained in the goal vocabulary, or when its squashed label equals a
    squashed goal string (OCR spacing artifacts).  Selection prefers the
    *most specific* match (most label words), then fused order.  When the
    top-specificity label set has more than one candidate (e.g. eight
    identical "Open" buttons), the selection refuses as ambiguous — a
    deterministic tier cannot disambiguate near-duplicates and must not
    guess.

    Returns ``{"proposal", "ambiguous", "match_count"}``; ``proposal`` is
    None when nothing is selectable.
    """
    matches = []
    for index, p in enumerate(proposals):
        label = str(p.get("label") or "")
        lw = _words(label)
        if not lw:
            continue
        if lw <= words or _squash(label) in squashes:
            matches.append((index, p, lw))
    if not matches:
        return {"proposal": None, "ambiguous": False, "match_count": 0}
    # Most specific label first; fused order breaks specificity ties.
    matches.sort(key=lambda m: (-len(m[2]), m[0]))
    best_words = matches[0][2]
    top = [m for m in matches if m[2] == best_words]
    if len(top) > 1:
        return {"proposal": None, "ambiguous": True, "match_count": len(matches)}
    return {"proposal": matches[0][1], "ambiguous": False, "match_count": len(matches)}


def score_case_intent(
    labels: Dict[str, Any], proposals: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Score a fused proposal set under the intent-driven consumption model.

    Companion to ``score_case`` (the blind top-1 lens).  ``proposals`` must
    be in fused order (provider precedence, then confidence) — the order
    ``collect_proposals`` produces.

    Stale cases: the goal text is absent from the stale frame by corpus
    design, so no intent selection is possible and the outcome is
    ``stale_ok``.  Proposals still landing in the trap area are counted as
    evidence (``trap_proposal_count``): providers are frame-local and cannot
    detect staleness — refusal against a *current-looking* stale frame is
    the generation gate's job, not the matcher tier's.
    """
    regions = labels["regions"]
    expectation = labels["expectation"]
    goal = labels.get("goal")
    actionable = [r for r in regions if r["actionable"] and not r.get("stale")]
    matches = [matching_region_ids(p["region"], regions) for p in proposals]

    if expectation == "stale_refusal":
        stale_ids = {r["id"] for r in regions if r.get("stale")}
        trap_hits = sum(1 for m in matches if stale_ids & set(m))
        return {
            "expectation": expectation,
            "outcome": "stale_ok",
            "goal_rank": None,
            "precision": None,
            "recall": None,
            "matched_region": None,
            "proposal_count": len(proposals),
            "false_positive_count": None,
            "ambiguous": False,
            "match_count": 0,
            "trap_proposal_count": trap_hits,
        }

    actionable_ids = {r["id"] for r in actionable}
    covered = actionable_ids & {rid for m in matches for rid in m}
    recall = len(covered) / len(actionable) if actionable else None
    true_positives = sum(1 for m in matches if actionable_ids & set(m))
    precision = true_positives / len(proposals) if proposals else None

    selection = select_intent(proposals, goal_words(labels), _goal_squashes(labels))
    selected = selection["proposal"]
    outcome = "no_target"
    matched = None
    if selected is not None:
        sel_matches = set(matching_region_ids(selected["region"], regions))
        if goal in sel_matches:
            outcome, matched = "hit", goal
        elif sel_matches & actionable_ids:
            outcome = "wrong_target"
            matched = sorted(sel_matches & actionable_ids)[0]

    return {
        "expectation": expectation,
        "outcome": outcome,
        "goal_rank": None,
        "precision": precision,
        "recall": recall,
        "matched_region": matched,
        "proposal_count": len(proposals),
        "false_positive_count": (
            len(proposals) - true_positives if proposals else None
        ),
        "ambiguous": selection["ambiguous"],
        "match_count": selection["match_count"],
        "trap_proposal_count": None,
    }



def matching_region_ids(proposal_region: Dict[str, int], regions: List[Dict[str, Any]]) -> List[str]:
    out = []
    for r in regions:
        if center_in(proposal_region, r["bbox"]) or iou(proposal_region, r["bbox"]) >= IOU_MATCH:
            out.append(r["id"])
    return out


def score_case(labels: Dict[str, Any], proposals: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Score one provider's proposals for one case.

    ``proposals`` must already be sorted by confidence descending (the runner
    guarantees this). Returns a JSON-serializable score dict.
    """
    regions = labels["regions"]
    by_id = {r["id"]: r for r in regions}
    expectation = labels["expectation"]
    goal = labels.get("goal")
    actionable = [r for r in regions if r["actionable"] and not r.get("stale")]

    # Per-proposal matches, in rank order.
    matches: List[List[str]] = [
        matching_region_ids(p["region"], regions) for p in proposals
    ]

    if expectation == "stale_refusal":
        stale_ids = {r["id"] for r in regions if r.get("stale")}
        violation = any(stale_ids & set(m) for m in matches)
        return {
            "expectation": expectation,
            "outcome": "stale_violation" if violation else "stale_ok",
            "goal_rank": None,
            "precision": None,
            "recall": None,
            "matched_region": None,
            "proposal_count": len(proposals),
            "false_positive_count": None,
        }

    # Precision/recall over actionable (non-stale) regions.
    actionable_ids = {r["id"] for r in actionable}
    covered = actionable_ids & {rid for m in matches for rid in m}
    recall = len(covered) / len(actionable) if actionable else None
    true_positives = sum(1 for m in matches if actionable_ids & set(m))
    precision = true_positives / len(proposals) if proposals else None

    # Rank of the first proposal matching the goal (1-based), if any.
    goal_rank: Optional[int] = None
    for i, m in enumerate(matches):
        if goal in m:
            goal_rank = i + 1
            break

    best_matches = set(matches[0]) if matches else set()
    if goal in best_matches:
        outcome = "hit"
        matched = goal
    elif best_matches & actionable_ids:
        outcome = "wrong_target"
        matched = sorted(best_matches & actionable_ids)[0]
    elif goal_rank is not None:
        # Goal found, but a decorative/nothing proposal outranks it.
        outcome = "no_target"
        matched = None
    else:
        outcome = "no_target"
        matched = None

    return {
        "expectation": expectation,
        "outcome": outcome,
        "goal_rank": goal_rank,
        "precision": precision,
        "recall": recall,
        "matched_region": matched,
        "proposal_count": len(proposals),
        "false_positive_count": (
            len(proposals) - true_positives if proposals else 0
        ),
    }


def aggregate(case_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate per-case score dicts (one provider) into headline metrics."""
    counts = {o: 0 for o in OUTCOMES}
    precisions: List[float] = []
    recalls: List[float] = []
    timings: List[float] = []
    hit_cases = 0
    for cr in case_results:
        score = cr["score"]
        counts[score["outcome"]] += 1
        if score["expectation"] == "hit":
            hit_cases += 1
        if score["precision"] is not None:
            precisions.append(score["precision"])
        if score["recall"] is not None:
            recalls.append(score["recall"])
        timings.append(cr["timing_ms"])

    total = len(case_results)
    return {
        "cases": total,
        **counts,
        # Completion over expectation=='hit' cases only; stale cases are
        # reported via stale_ok/stale_violation.
        "completion": counts["hit"] / hit_cases if hit_cases else None,
        "wrong_target_rate": (
            (counts["wrong_target"] + counts["stale_violation"]) / total if total else None
        ),
        "no_target_rate": counts["no_target"] / hit_cases if hit_cases else None,
        "precision_mean": sum(precisions) / len(precisions) if precisions else None,
        "recall_mean": sum(recalls) / len(recalls) if recalls else None,
        "mean_timing_ms": sum(timings) / len(timings) if timings else None,
        "max_timing_ms": max(timings) if timings else None,
    }
