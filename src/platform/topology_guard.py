"""Stale topology detection and coordinate invalidation.

When the physical display topology changes (hotplug, resolution change,
rotation), all previously computed coordinates are potentially wrong.
This module provides :class:`TopologyGuard` to detect topology changes
and invalidate stale coordinate candidates.

The guard is designed to be testable in isolation: feed it DisplayModels
from :func:`~src.platform.display_providers.probe_display_model` and it
tracks generation changes and stale state.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .display_contracts import DisplayModel


@dataclass
class TopologyGuard:
    """Tracks display topology generation and stale-coordinate state.

    Usage::

        guard = TopologyGuard()
        model = probe_display_model()
        changed = guard.update(model)
        if guard.stale:
            # Invalidate cached visual candidates, OCR regions, etc.
            ...
            guard.clear_stale()

        # Check if a coordinate receipt is still valid:
        if guard.check_coordinate(receipt.display_generation):
            # Safe to use the coordinate
            ...
        else:
            # Coordinate is stale — re-observe
            ...
    """

    _generation: int = 0
    _stale: bool = False
    _change_count: int = 0
    _last_source: str = ""
    _last_signature: Optional[tuple[Any, ...]] = None
    _change_reasons: List[str] = field(default_factory=list)
    _model: Optional[DisplayModel] = None

    def update(self, model: DisplayModel) -> bool:
        """Update with a new display model.

        Returns True if the topology generation changed (i.e., coordinates
        from before this update are now stale).
        """
        signature = self._signature(model)
        changed = (
            self._last_signature is None
            or model.topology_generation != self._generation
            or signature != self._last_signature
        )
        if changed:
            previous = self._generation
            next_generation = model.topology_generation
            if self._last_signature is not None and next_generation <= previous:
                # A provider that failed to increment its generation is not
                # allowed to preserve stale coordinates. Synthesize the next
                # local generation from the observed geometry change.
                next_generation = previous + 1
            self._stale = True
            self._change_count += 1
            reason = (
                f"topology generation {previous} → "
                f"{next_generation} (source: {model.source})"
            )
            self._change_reasons.append(reason)
            self._generation = next_generation
            self._last_source = model.source
            self._last_signature = signature
            self._model = model
            return True
        # Even if generation did not change, retain current provider facts.
        self._last_source = model.source
        self._model = model
        return False

    @staticmethod
    def _signature(model: DisplayModel) -> tuple[Any, ...]:
        return (
            tuple(
                (
                    out.provider_id,
                    out.logical_x, out.logical_y,
                    out.logical_width, out.logical_height,
                    out.physical_x, out.physical_y,
                    out.physical_width, out.physical_height,
                    round(float(out.scale), 6), out.rotation,
                    bool(out.primary), bool(out.enabled),
                    out.effective_dpi_x, out.effective_dpi_y,
                    tuple(sorted(out.work_area.items())),
                )
                for out in model.outputs
            ),
            tuple(sorted(model.global_bounds.items())),
            model.topology_fingerprint,
            model.provider_status,
            model.layout,
            tuple(sorted(model.dpi_awareness.items())),
        )

    def clear_stale(self) -> None:
        """Mark stale state as resolved (e.g., after a fresh observation)."""
        self._stale = False

    @property
    def stale(self) -> bool:
        """True if topology changed since the last clear_stale()."""
        return self._stale

    def check_coordinate(self, coordinate_generation: int) -> bool:
        """Check if a coordinate from ``coordinate_generation`` is still valid.

        Returns True only if the coordinate's generation exactly matches the
        current topology generation. A future generation means the guard is
        itself behind and is therefore also unsafe. The ``stale`` flag is a separate signal
        that the topology changed and a re-observation is advisable — it does
        not invalidate coordinates computed at the current generation.
        """
        return coordinate_generation == self._generation

    def check_authority(
        self,
        coordinate_generation: int,
        topology_fingerprint: str = "",
    ) -> tuple[bool, str]:
        """Validate a coordinate stamp against the current resolved model."""
        model = self._model
        if model is None or not model.outputs:
            return False, "coordinate_authority_unresolved"
        if model.provider_status and model.provider_status != "resolved":
            return False, "coordinate_authority_unresolved"
        if coordinate_generation != self._generation:
            return False, "stale_topology"
        if topology_fingerprint and (
            not model.topology_fingerprint
            or topology_fingerprint != model.topology_fingerprint
        ):
            return False, "stale_topology"
        return True, ""

    @property
    def model(self) -> Optional[DisplayModel]:
        """Most recently consumed provider model."""
        return self._model

    @property
    def generation(self) -> int:
        """Current topology generation."""
        return self._generation

    @property
    def change_count(self) -> int:
        """Number of topology changes detected."""
        return self._change_count

    @property
    def change_reasons(self) -> List[str]:
        """Human-readable reasons for each topology change."""
        return list(self._change_reasons)


    def status(self) -> Dict[str, Any]:
        """Return a status dict for inclusion in session status output."""
        model = self._model
        return {
            "generation": self._generation,
            "fingerprint": model.topology_fingerprint if model is not None else "",
            "provider_status": model.provider_status if model is not None else "",
            "resolved": bool(
                model is not None
                and model.outputs
                and (not model.provider_status or model.provider_status == "resolved")
            ),
            "global_bounds": dict(model.global_bounds) if model is not None else {},
            "outputs": [output.to_dict() for output in model.outputs] if model is not None else [],
            "dpi_awareness": dict(model.dpi_awareness) if model is not None else {},
            "stale": self._stale,
            "change_count": self._change_count,
            "last_source": self._last_source,
            "change_reasons": list(self._change_reasons[-5:]),
        }
