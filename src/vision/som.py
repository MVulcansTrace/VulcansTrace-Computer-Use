"""Set-of-Mark rendering for region proposals.

A ``ProposalSet`` becomes numbered boxes on ``screenshot_annotated.png`` plus
a capped markdown section in ``AGENT_BRIEF.md`` so an agent can ground "the
third proposal" without parsing coordinates.  SOM numbers are *frame-scoped
grounding*, never identity: number N is valid only for the frame whose hash
the ``ProposalSet`` carries, resolves to an entry in ``proposals.json``, and
is never a durable selector ("``vision:*`` is provenance,
not identity").  Selector durability stays with ``SemanticLocator``.

Pure formatting/numbering lives here so it is unit-testable without the
capture pipeline; cv2 drawing delegates to ``src.record.overlay``.
"""

from __future__ import annotations

from typing import Any, Dict, List

from .contracts import ProposalSet

#: Maximum proposals rendered into the brief section and annotated overlay.
#: Keeps the compact observe within its token size class; the full set is
#: always in ``proposals.json``.
SOM_CAP = 25

#: BGR box color per proposal source.  ``template`` reuses the magenta of the
#: pre-existing "visual" match box so registered-template hits look the same
#: as ad-hoc ``--visual`` hits always have.
SOURCE_COLORS: Dict[str, tuple] = {
    "template": (255, 0, 255),  # magenta
    "ocr": (0, 255, 255),  # yellow
    "contours": (0, 165, 255),  # orange
    "learned": (255, 255, 0),  # cyan
    "coordinate_fallback": (0, 0, 255),  # red
}

_FALLBACK_COLOR = (128, 128, 128)  # grey, unknown source


def som_entries(proposal_set: ProposalSet) -> List[Dict[str, Any]]:
    """Number a proposal set 1..N in ``ProposalSet`` order.

    The order is the contract's fused order (provider precedence, then
    confidence descending), so numbers are deterministic for a given set.
    Each entry carries everything the brief line and the overlay box need.
    """
    entries: List[Dict[str, Any]] = []
    for number, proposal in enumerate(proposal_set.proposals, start=1):
        entries.append(
            {
                "number": number,
                "source": proposal.source,
                "provider_id": proposal.provider_id,
                "label": proposal.label,
                "kind": proposal.kind,
                "confidence": proposal.confidence,
                "region": dict(proposal.region),
            }
        )
    return entries


def draw_som_boxes(frame: Any, entries: List[Dict[str, Any]], *, cap: int = SOM_CAP) -> None:
    """Draw numbered SOM boxes for the first ``cap`` entries. In-place.

    Numbers match the brief section exactly: both render the same capped
    prefix of :func:`som_entries`.
    """
    from ..record.overlay import draw_match_box

    for entry in entries[:cap]:
        draw_match_box(
            frame,
            entry["region"],
            color=SOURCE_COLORS.get(entry["source"], _FALLBACK_COLOR),
            label=f"#{entry['number']}",
            thickness=1,
        )


def render_som_section(proposal_set: ProposalSet, *, cap: int = SOM_CAP) -> List[str]:
    """Render the AGENT_BRIEF.md proposals section (compact mode only).

    One line per capped proposal: number, source, label/kind, confidence —
    the fields an agent needs to refer to a box.  The header states the
    frame-scope rule so the section can never be misread as a selector list.
    """
    entries = som_entries(proposal_set)
    if not entries:
        return []
    shown = entries[:cap]
    lines = [
        "## Visual Proposals (SOM)",
        (
            f"{len(entries)} region proposal(s) numbered on "
            f"`screenshot_annotated.png` — frame "
            f"`{proposal_set.frame_sha256[:12]}…`, display generation "
            f"{proposal_set.display_generation}."
        ),
        (
            "SOM numbers are valid for this frame only: they resolve to "
            "`proposals.json` entries, never to durable selectors — "
            "re-observe after any view change."
        ),
    ]
    for entry in shown:
        label = entry["label"] or "(unlabeled)"
        if len(label) > 80:
            label = label[:77] + "..."
        lines.append(
            f"- #{entry['number']} [{entry['source']}] `{label}` "
            f"kind={entry['kind']} conf={entry['confidence']:.2f}"
        )
    overflow = len(entries) - len(shown)
    if overflow > 0:
        lines.append(f"- +{overflow} more in `proposals.json`")
    lines.append("")
    return lines
