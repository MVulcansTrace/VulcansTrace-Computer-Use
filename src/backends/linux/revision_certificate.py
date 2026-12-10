"""Gap-free revision certificate for AT-SPI snapshot reuse.

A ``RevisionCertificate`` is the immutable attestation one completed walk
carries: proof that the snapshot was bracketed by a *live, pumped* event
authority, that no event fired during the walk, and that the authority's
GLib main-context pump accounting stayed inside bounds. It replaces the
blanket ``cache_reusable: False`` the production worker returned when its
only freshness mechanism was pausing (deregistering) the listener — a gap
that was honest but unprovable.

Two moments use the certificate:

- **Store time** (worker → parent): ``gap_free()`` decides whether the
  fresh snapshot may be stored for later reuse at all.
- **Reuse time** (parent, per lookup): ``attest_against(...)`` compares the
  certificate with the worker's *current* state (queried synchronously —
  never the parent's polled, up-to-20 ms-stale counters). Any event,
  re-arm, restart, or listener death since issuance fails attestation and
  the caller walks fresh.

Timeout alone is never a certificate. Silence is never a certificate
(AT-SPI exposes no overflow signal, so anything unproven
fails closed).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

SCHEMA = "vt.atspi.revision_certificate/1"


@dataclass(frozen=True)
class RevisionCertificate:
    """Immutable per-walk attestation record.

    Carries only authority-asserted fields. Event-authority and snapshot
    process identities bind through the scene-cache key, so either worker
    restarting misses the key before attestation ever runs.
    """

    watcher_epoch: int  # in-worker watcher arm counter (increments per re-arm)
    armed_before_walk: bool  # listener was registered before the walk began
    pre_event_count: int  # in-worker event count before the walk
    post_event_count: int  # in-worker event count after the walk + final pump
    pumps: int  # accounted pump calls during the attended walk
    pump_iterations: int  # total dispatched main-context iterations
    pump_cap_exhausted: bool  # any pump hit max_iterations with work pending
    pending_at_end: bool  # main context still pending after the final pump
    suspends: int  # listener suspends during the window (attended read: 0)
    walked_nodes: int  # nodes walked (context for diagnostics)

    def gap_free(self) -> bool:
        """Store-time validity: the walk window is provably event-free."""
        return (
            self.armed_before_walk
            and self.pre_event_count == self.post_event_count
            and not self.pump_cap_exhausted
            and not self.pending_at_end
            and self.suspends == 0
            and self.pumps >= 2
        )

    def attest_against(
        self,
        *,
        watcher_epoch: int,
        current_event_count: int,
        listener_active: bool,
    ) -> bool:
        """Reuse-time attestation against the worker's current state.

        Every identity field must match and no event may have fired since
        issuance. A re-armed listener (epoch), dead listener (inactive),
        or any observed event (count) fails attestation.
        """
        return (
            self.gap_free()
            and listener_active
            and watcher_epoch == self.watcher_epoch
            and current_event_count == self.post_event_count
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": SCHEMA,
            "watcher_epoch": self.watcher_epoch,
            "armed_before_walk": self.armed_before_walk,
            "pre_event_count": self.pre_event_count,
            "post_event_count": self.post_event_count,
            "pumps": self.pumps,
            "pump_iterations": self.pump_iterations,
            "pump_cap_exhausted": self.pump_cap_exhausted,
            "pending_at_end": self.pending_at_end,
            "suspends": self.suspends,
            "walked_nodes": self.walked_nodes,
        }

    @classmethod
    def from_dict(cls, payload: Any) -> Optional["RevisionCertificate"]:
        """Parse a transported certificate; malformed input returns None.

        Never raises: a forged or truncated certificate is simply not a
        certificate, and the caller fails closed.
        """
        if not isinstance(payload, dict) or payload.get("schema") != SCHEMA:
            return None

        def _strict_bool(field: str) -> bool:
            value = payload[field]
            if type(value) is not bool:
                raise TypeError(f"{field} must be a boolean")
            return value

        def _nonnegative_int(field: str) -> int:
            value = payload[field]
            if type(value) is not int or value < 0:
                raise TypeError(f"{field} must be a non-negative integer")
            return value

        try:
            return cls(
                watcher_epoch=_nonnegative_int("watcher_epoch"),
                armed_before_walk=_strict_bool("armed_before_walk"),
                pre_event_count=_nonnegative_int("pre_event_count"),
                post_event_count=_nonnegative_int("post_event_count"),
                pumps=_nonnegative_int("pumps"),
                pump_iterations=_nonnegative_int("pump_iterations"),
                pump_cap_exhausted=_strict_bool("pump_cap_exhausted"),
                pending_at_end=_strict_bool("pending_at_end"),
                suspends=_nonnegative_int("suspends"),
                walked_nodes=_nonnegative_int("walked_nodes"),
            )
        except (KeyError, TypeError, ValueError):
            return None
