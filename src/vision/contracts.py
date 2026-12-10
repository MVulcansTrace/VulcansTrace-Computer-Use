"""Visual region-proposal contracts.

Typed contracts for the visual tier: one ``RegionProposal`` per candidate
actionable region, a ``RegionProposalProvider`` protocol, and ``ProposalSet``
— the provider-ordered, deduplicated result of one proposal pass over one
frame.

Like ``src/platform/contracts.py``, these dataclasses carry no behaviour
beyond validation and serialization and import no heavy dependencies (no
cv2, no numpy at module level), so they are safe to import anywhere.

Two invariants guard the staleness rules:

* ``frame_sha256`` and ``display_generation`` are mandatory — a proposal that
  cannot name the frame and topology generation it was computed from is not
  constructible.  Stale candidates must refuse, never dispatch.
* ``model_version`` is mandatory for ``learned`` proposals and empty for
  deterministic ones — model provenance is never implicit.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, runtime_checkable

VISION_CONTRACTS_VERSION = 1


def hash_frame(frame: Any) -> str:
    """Content hash convention for proposal frames.

    SHA-256 of the raw BGR array bytes — the identity a ``RegionProposal``
    stamps into ``frame_sha256``.  This is deliberately *not* the PNG file
    hash used for corpus artifacts: at runtime there is no PNG, only the
    array, and the staleness gate compares what the provider actually read.
    Duck-typed (``frame.tobytes()``) so this module stays numpy-free.
    """
    return hashlib.sha256(frame.tobytes()).hexdigest()


class ProposalSource(str, Enum):
    """Where a region proposal came from.

    String values are journal-persistent; do not rename without a schema bump.
    The declaration order is
    the provider precedence — ``SOURCE_ORDER`` derives from
    it, and ``collect_proposals`` always evaluates providers in this order,
    regardless of registration order.
    """

    TEMPLATE = "template"
    OCR = "ocr"
    CONTOURS = "contours"
    COMPOSITE = "composite"
    LEARNED = "learned"
    COORDINATE_FALLBACK = "coordinate_fallback"


#: Provider order: registered deterministic templates, then
#: OCR/text regions, then classical contours, then optional learned
#: proposals, then final coordinate fallback.
SOURCE_ORDER: tuple[ProposalSource, ...] = tuple(ProposalSource)

_DETERMINISTIC = (
    ProposalSource.TEMPLATE.value,
    ProposalSource.OCR.value,
    ProposalSource.CONTOURS.value,
    ProposalSource.COORDINATE_FALLBACK.value,
)


def _validate_region(region: Dict[str, Any]) -> Dict[str, int]:
    if not isinstance(region, dict):
        raise ValueError(f"region must be a dict, got {type(region).__name__}")
    out = {}
    for key in ("left", "top", "width", "height"):
        v = region.get(key)
        if not isinstance(v, int) or isinstance(v, bool):
            raise ValueError(f"region.{key} must be an int, got {v!r}")
        out[key] = v
    if out["width"] <= 0 or out["height"] <= 0:
        raise ValueError("region must have positive width/height")
    return out


@dataclass
class RegionProposal:
    """One candidate actionable region on one frame.

    ``confidence`` is the provider's own score in [0, 1]; cross-provider
    comparison is the ranker's concern, not the contract's.  ``kind`` is a
    control-type hint (``"button"``, ``"icon"``, ``"text"``, …) — free-form,
    never a selector identity.  ``also_proposed_by`` records lower-precedence
    providers whose proposals were merged into this one during dedupe.
    """

    region: Dict[str, int]
    source: str  # ProposalSource value
    provider_id: str
    frame_sha256: str
    display_generation: int
    label: str = ""
    kind: str = ""
    confidence: float = 0.0
    model_version: str = ""
    timing_ms: float = 0.0
    also_proposed_by: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.region = _validate_region(self.region)
        known = {s.value for s in ProposalSource}
        if self.source not in known:
            raise ValueError(f"source must be one of {sorted(known)}, got {self.source!r}")
        if not self.provider_id:
            raise ValueError("provider_id is required")
        if not self.frame_sha256 or len(self.frame_sha256) != 64:
            raise ValueError("frame_sha256 must be a 64-char hex string")
        if not isinstance(self.display_generation, int) or isinstance(
            self.display_generation, bool
        ):
            raise ValueError("display_generation must be an int")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be in [0, 1], got {self.confidence}")
        if self.source == ProposalSource.LEARNED.value and not self.model_version:
            raise ValueError("learned proposals require model_version")
        if self.source in _DETERMINISTIC and self.model_version:
            raise ValueError(
                f"{self.source} is deterministic; model_version must be empty"
            )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RegionProposal":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class ProviderReceipt:
    """Evidence of one provider's participation in one proposal pass."""

    provider_id: str
    source: str  # ProposalSource value
    proposal_count: int
    latency_ms: float
    error: str = ""  # provider raised; proposals from it are absent, not fatal

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProviderReceipt":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class ProposalSet:
    """The provider-ordered, deduplicated result of one proposal pass.

    ``proposals`` is ordered by provider precedence (``SOURCE_ORDER``), then
    confidence descending.  Every provider that ran has a ``ProviderReceipt``
    — including providers that errored, so absence of proposals is auditable
    as provider failure rather than an empty screen.
    """

    frame_sha256: str
    display_generation: int
    proposals: List[RegionProposal] = field(default_factory=list)
    provider_receipts: List[ProviderReceipt] = field(default_factory=list)
    capture: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.frame_sha256 or len(self.frame_sha256) != 64:
            raise ValueError("frame_sha256 must be a 64-char hex string")
        if not isinstance(self.display_generation, int) or isinstance(
            self.display_generation, bool
        ):
            raise ValueError("display_generation must be an int")
        for p in self.proposals:
            if p.frame_sha256 != self.frame_sha256:
                raise ValueError(
                    f"proposal from {p.provider_id} names a different frame — "
                    "a ProposalSet is single-frame by construction"
                )
            if p.display_generation != self.display_generation:
                raise ValueError(
                    f"proposal from {p.provider_id} names generation "
                    f"{p.display_generation}, set is {self.display_generation}"
                )

    def to_dict(self) -> Dict[str, Any]:
        value: Dict[str, Any] = {
            "frame_sha256": self.frame_sha256,
            "display_generation": self.display_generation,
            "proposals": [p.to_dict() for p in self.proposals],
            "provider_receipts": [r.to_dict() for r in self.provider_receipts],
        }
        if self.capture:
            value["capture"] = dict(self.capture)
        return value

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProposalSet":
        return cls(
            frame_sha256=data["frame_sha256"],
            display_generation=data["display_generation"],
            proposals=[RegionProposal.from_dict(p) for p in data.get("proposals", [])],
            provider_receipts=[
                ProviderReceipt.from_dict(r) for r in data.get("provider_receipts", [])
            ],
            capture=dict(data.get("capture") or {}),
        )


@runtime_checkable
class RegionProposalProvider(Protocol):
    """One pluggable proposal source.

    Providers are optional and composable: absence of any provider (model not
    installed, template registry empty) simply removes its proposals from the
    set — it never fails the pass.  ``frame`` is typed ``Any`` to keep numpy
    out of the contract; providers receive the BGR frame array.
    """

    provider_id: str
    source: str  # ProposalSource value

    def propose(
        self, frame: Any, *, display_generation: int
    ) -> List[RegionProposal]:
        ...


def _iou(a: Dict[str, int], b: Dict[str, int]) -> float:
    ax2, ay2 = a["left"] + a["width"], a["top"] + a["height"]
    bx2, by2 = b["left"] + b["width"], b["top"] + b["height"]
    ix = max(0, min(ax2, bx2) - max(a["left"], b["left"]))
    iy = max(0, min(ay2, by2) - max(a["top"], b["top"]))
    inter = ix * iy
    if inter <= 0:
        return 0.0
    union = a["width"] * a["height"] + b["width"] * b["height"] - inter
    return inter / union if union > 0 else 0.0


def dedupe_proposals(
    proposals: Sequence[RegionProposal], *, iou_threshold: float = 0.5
) -> List[RegionProposal]:
    """Merge cross-provider duplicates, highest precedence first.

    ``proposals`` must already be precedence-ordered (provider order, then
    confidence).  A later proposal whose region overlaps a kept proposal at
    IoU >= ``iou_threshold`` is dropped and recorded on the survivor's
    ``also_proposed_by``.  Deterministic: same input, same output.
    """
    kept: List[RegionProposal] = []
    for p in proposals:
        survivor = next(
            (k for k in kept if _iou(k.region, p.region) >= iou_threshold), None
        )
        if survivor is None:
            kept.append(p)
        else:
            survivor.also_proposed_by.append(p.provider_id)
    return kept


def collect_proposals(
    frame: Any,
    providers: Sequence[RegionProposalProvider],
    *,
    frame_sha256: str,
    display_generation: int,
    clock: Callable[[], float] = time.perf_counter,
) -> ProposalSet:
    """Run providers in precedence order over one frame.

    Provider exceptions are captured as ``ProviderReceipt.error`` — a failed
    provider removes its proposals from the set but never fails the pass
    (absence or load failure degrades to the remaining providers).
    The ``clock`` seam keeps latency measurement testable.
    """
    ordered = sorted(
        providers,
        key=lambda p: SOURCE_ORDER.index(ProposalSource(p.source)),
    )
    all_proposals: List[RegionProposal] = []
    receipts: List[ProviderReceipt] = []
    for provider in ordered:
        t0 = clock()
        error = ""
        produced: List[RegionProposal] = []
        try:
            produced = list(provider.propose(frame, display_generation=display_generation))
        except Exception as exc:  # degrade, never fail the pass
            error = f"{type(exc).__name__}: {exc}"
        latency_ms = (clock() - t0) * 1000.0
        for p in produced:
            if p.frame_sha256 != frame_sha256:
                raise ValueError(
                    f"provider {provider.provider_id} returned a proposal for a "
                    "different frame — providers must stamp the frame they read"
                )
            if p.display_generation != display_generation:
                raise ValueError(
                    f"provider {provider.provider_id} returned generation "
                    f"{p.display_generation}, expected {display_generation}"
                )
        # Confidence-descending within a provider, stable across ties.
        produced.sort(key=lambda p: -p.confidence)
        all_proposals.extend(produced)
        receipts.append(
            ProviderReceipt(
                provider_id=provider.provider_id,
                source=provider.source,
                proposal_count=len(produced),
                latency_ms=latency_ms,
                error=error,
        )
    )
    # Fusion tail: after cross-provider dedupe, ground compact graphics
    # named by adjacent text, then label unlabeled contour glyphs (L5
    # provider work). Lazy imports — both modules import this one.
    from .composite import anchor_adjacent_graphics
    from .glyphs import label_glyph_regions

    fused = label_glyph_regions(anchor_adjacent_graphics(dedupe_proposals(all_proposals)), frame)
    return ProposalSet(
        frame_sha256=frame_sha256,
        display_generation=display_generation,
        proposals=fused,
        provider_receipts=receipts,
    )
