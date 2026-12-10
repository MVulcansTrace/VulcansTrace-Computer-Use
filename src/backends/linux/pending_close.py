"""Custody of unresolved native close attempts.

Every ``close_window`` attempt becomes one :class:`CloseRecord`, armed before
the sender runs and kept for as long as the attempt's effect is unresolved.
The record — not the sender's receipt — is the fence a session reads through
``WindowMixin.pending_close_records()``: the wire recipient and the selection
the attempt was made from.

What a record does not claim
----------------------------
* Its watch is the record's **own** :class:`x11_native.AnchorWatch`, armed
  before the request is sent and held for the record's life. The attachment's
  anchor watch is another object with another lifetime: reattaching,
  re-watching an anchor or losing that watch proves nothing about this
  record, and nothing here reads it. No two records share a watch either, so
  one attempt's evidence never stands in for another's.
* Only a genuine, direct, non-synthetic ``DestroyNotify`` for the monitored
  original retires it (``AnchorWatch.witness``). Time passing, an inventory
  that no longer lists the window, a title match, a synthetic event, a
  notification about another window and an interrupted read never retire it.
* A synthetic notification is another client's claim and is evidence of
  nothing: it does not retire the record, and it does not end the record's
  watch either, so the original's own destruction still retires it
  afterwards. What ends a watch is an actual gap - a read that was
  interrupted, a lost or unarmed connection, a server notification that
  names the window without proving it - and none of those is ever repaired.
* An in-flight record (the sender has not returned yet) is never retired by
  observation: the sender's own accounting owns that interval.
* A later watch cannot re-prove an earlier record's continuity; retiring one
  record never touches another record for the same recipient.
* Nothing here resumes a surviving document. A record whose window was not
  destroyed stays for the backend's life: no application decision, elapsed
  time or caller statement removes it.

Resource bounds
---------------
One record owns one X connection, so the record bound *is* the descriptor
bound: :data:`MAX_RECORDS` unresolved closes at most, and an attempt beyond it
is refused before dispatch (:class:`CloseCustodyLimit`) rather than sent
untracked. A record's watch is closed and released when the record is dropped
- on the sender's confirmed removal, on a proven pre-send refusal, on its own
witnessed destruction, and at backend close - so a session that closes windows
in sequence holds one watch at a time. A watch that cannot be armed is closed
at once; its record is kept (the fence never disappears) but is never retired
by observation.

Nothing in this module sends, presses, focuses, maps or destroys anything: it
holds destruction watches and removes its own records.
"""

from __future__ import annotations

import secrets
from typing import Any, Callable, Dict, List, Optional

from . import x11_native

#: Unresolved closes one backend may hold; each owns one X connection.
MAX_RECORDS = 8


class CloseCustodyLimit(RuntimeError):
    """The backend cannot take custody of another unresolved close."""


class CloseRecord:
    """One ``WM_DELETE_WINDOW`` attempt whose effect is unresolved.

    ``record_id`` is unguessable and is the record's key in the backend's
    mapping; a caller holding a record identifies exactly that attempt.
    ``origin`` is the selection the attempt was made from (the exact anchor,
    else the grant's intended window, else the recipient) and is never
    rewritten, so a fence survives failed observations and later visits.
    """

    __slots__ = (
        "record_id", "recipient", "origin", "inflight", "watch", "continuity", "retired",
    )

    def __init__(self, record_id: str, recipient: int, origin: int) -> None:
        self.record_id = record_id
        self.recipient = int(recipient)
        self.origin = int(origin)
        #: True until the sender has returned for this attempt.
        self.inflight = True
        #: This record's own destruction watch, armed before the send (None
        #: when none could be held).
        self.watch: Optional[Any] = None
        #: The watch's verdict at the arm, before the request was sent. Only
        #: ``continuous`` can ever be retired by observation: a watch that
        #: was already unproven, destroyed or unreadable then is never
        #: re-read into continuity later.
        self.continuity: str = "unarmed"
        self.retired = False

    def __repr__(self) -> str:
        return (
            f"CloseRecord({self.record_id!r}, recipient=0x{self.recipient:x}, "
            f"origin=0x{self.origin:x}, inflight={self.inflight}, "
            f"continuity={self.continuity!r}, retired={self.retired})"
        )


class PendingCloseTable:
    """The backend's unresolved close records and the watches behind them."""

    def __init__(self, mapping: Dict[str, CloseRecord], *,
                 watch_factory: Optional[Callable[[], Any]] = None) -> None:
        #: The backend's ``_pending_native_closes`` itself (``record_id ->
        #: record``), so every reader of that attribute sees current records.
        self._records = mapping
        self._watch_factory = watch_factory or x11_native.AnchorWatch

    # -- records -----------------------------------------------------------

    def new_record(self, recipient: int, origin: int) -> CloseRecord:
        """Register a new attempt before anything is sent.

        At :data:`MAX_RECORDS` the caller is refused before dispatch: a close
        this backend cannot watch must not be sent at all."""
        if len(self._records) >= MAX_RECORDS:
            raise CloseCustodyLimit(
                f"{MAX_RECORDS} unresolved native closes are already held; "
                f"no further close can be watched"
            )
        record = CloseRecord(secrets.token_hex(16), int(recipient), int(origin))
        self._records[record.record_id] = record
        return record

    def arm_watch(self, record: CloseRecord) -> bool:
        """Hold a passive destruction watch on ``record.recipient``.

        Called before the request is sent. The verdict taken here is the
        record's ``continuity`` for good: only a watch that was already
        continuous before the send can ever retire the record, and a watch
        that was unproven, destroyed or unreadable at the arm is never
        re-read into continuity later. False leaves the record in place with
        no proven continuity, which fails closed at every later read."""
        watch = self._watch_factory()
        try:
            armed = bool(watch.watch(record.recipient))
        except Exception:
            armed = False
        if not armed:
            record.continuity = "unknown"
            watch.close()
            return False
        record.watch = watch
        record.continuity = self._watch_state(watch, record.recipient)
        return record.continuity == "continuous"

    def records(self) -> List[CloseRecord]:
        """Retire what a genuine witness retired, then return what is left.

        Observation only: no request, no focus, no map or unmap. A record
        whose watch was lost, interrupted, never armed, or that reports only
        an unproven notification stays where it is."""
        for record in tuple(self._records.values()):
            if record.inflight or record.watch is None or record.continuity != "continuous":
                continue
            try:
                witness = record.watch.witness(record.recipient)
            except Exception:
                record.continuity = "unknown"
                continue
            except BaseException:
                record.continuity = "unknown"
                raise
            if witness == "destroyed":
                self.drop(record)
            elif witness != "continuous":
                # Even a future genuine event cannot connect two lifetimes
                # across an observation gap.
                record.continuity = "unknown"
        return list(self._records.values())

    def drop(self, record: Optional[CloseRecord]) -> bool:
        """Remove exactly this record, releasing its watch first.

        The record keeps ownership of its watch until the release has
        returned: an interrupted release leaves the record held (and fenced)
        so a later call finishes it."""
        if not self._holds(record):
            return False
        self._release(record)
        del self._records[record.record_id]
        record.retired = True
        return True

    # -- disposal ----------------------------------------------------------

    def close(self) -> None:
        """Release every record and watch this table holds. Repeatable.

        The fence is backend-local, so ending the backend ends its records;
        a release that is interrupted leaves the rest for the next call."""
        for record in tuple(self._records.values()):
            self._release(record)
            del self._records[record.record_id]
            record.retired = True

    # -- internals ---------------------------------------------------------

    def _holds(self, record: Any) -> bool:
        """Is this object the record currently held under that id?

        A foreign object (a stale tuple from an older caller, another
        session's record) is never this table's, so every read of it refuses
        instead of raising."""
        record_id = getattr(record, "record_id", None)
        if not isinstance(record_id, str):
            return False
        return self._records.get(record_id) is record

    @staticmethod
    def _release(record: CloseRecord) -> None:
        """Close and forget the record's own watch.

        The record keeps naming the watch until the close has returned, so a
        release that is interrupted leaves the record holding it: the fence
        stays and the next call finishes the release."""
        watch = record.watch
        if watch is None:
            return
        watch.close()
        record.watch = None

    @staticmethod
    def _watch_state(watch: Any, recipient: int) -> str:
        """The watch's own witness for ``recipient``: ``continuous`` only
        while it still holds the window and nothing unproven was delivered."""
        try:
            return str(watch.witness(int(recipient)))
        except Exception:
            return "unknown"
