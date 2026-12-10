"""Descriptor custody: every descriptor an operation acquires stays accountable.

A descriptor is in *custody* from the instant the kernel hands it out until
its close is verified, or until an uncertain outcome is retained as such.
Custody never depends on a Python handler running.  On CPython 3.14 a
``KeyboardInterrupt`` can surface at any eval-breaker check: after a call
returns, at a function's ``RESUME``, at a loop back-edge whose
``JUMP_BACKWARD`` lies outside its ``try`` range (gh-130279, which skips the
``except``/``finally``/``__exit__`` that should have run), and on the success
path of ``os.fstat``, which checks for signals while converting timestamps.
A descriptor held only by a local variable or a return value is lost at
every one of those points.

The model:

* A :class:`CustodyRoot` is created by the owner *before* anything is
  acquired, in a frame that does not unwind with the acquisition, and stays
  reachable from that owner.
* Each descriptor gets a :class:`CustodyEntry`, registered in the root before
  its producing syscall runs.  An entry keeps append-only records: ``rec``
  (the number), ``right`` (the close right: the number, held exactly once),
  ``res`` (the close attempt and its result), ``ids`` (identity
  observations), ``lock`` (a successful ``flock``) and ``err`` (diagnostics).
* Acquisition, locking and closing are each one C-level call whose iterator
  pipeline holds only C constituents, so no Python frame — and therefore no
  check point — separates a syscall's success from its record:

  - open: ``rec.extend(chain(A, filter(None, map(right.append, B)),
    filter(None, map(ids.append, map(fstat, C)))))`` with
    ``A, B, C = tee(map(open, ...), 3)``: the number and the right are
    recorded before the identity is observed through the new descriptor;
  - pipe: ``map(pipe2, ...)`` teed to six consumers, and one
    ``rec.extend(chain(...))`` of the read end's entry records the read
    end's number, then the write end's number and right, then the read
    end's right, and only then each end's identity (``fstat``): both ends
    of a new pipe are held before either is observed;
  - duplicate: ``zip(map(fstat, source), map(fcntl, source, F_DUPFD_CLOEXEC))``
    split the same way: the source's identity is observed *before* the
    duplicate exists, and the duplicate is recorded together with it;
  - lock: ``lock.extend(map(flock, right, (operation,)))``;
  - close: ``P, Q = tee(map(list.pop, (right,)), 2)`` and then
    ``res.extend(chain(P, map(close, Q)))``.  The right is taken, and the
    attempt recorded, before ``close(2)`` runs, so an attempted number is
    never closed twice — not by a retry, not by a second owner, not by a
    racing thread.

* Identity (``(st_dev, st_ino)`` from ``fstat``) is established by the
  acquiring call itself, never later.  ``fstat`` checks for signals after its
  syscall (timestamp conversion), so a signal that arrived during an
  ``open`` surfaces inside the identity observation of the fresh
  descriptor; ``capture_open`` then observes it once more before the
  interruption leaves the call (``capture_pipe`` likewise observes each end
  still unobserved).  Only a second interruption there (or a failed
  observation) leaves the descriptor recorded with its identity *pending*.
  A duplicate cannot end up pending — its source is observed before it
  exists.  A lock is only ever taken through an identified entry.

Reading an entry (:attr:`CustodyEntry.state`):

* ``not_acquired``: nothing is recorded, so no descriptor exists for it;
* ``registered``: the right is held (the identity is pending only if the
  acquisition's own identity observation was interrupted);
* ``closed``: the identity was established at acquisition, the number still
  named that inode immediately before the attempt, the right was taken, and
  ``close(2)`` returned success;
* ``uncertain``: the right was taken and no success is recorded — the close
  failed, is still running in another thread, or was never attempted
  because the number no longer named this descriptor or its identity was
  never established — or the records are inconsistent.  An uncertain number
  is never a retry capability.

Custody never closes a descriptor it does not hold.  It never retries an
attempted number, never infers ownership from whatever occupies a number
now, and never claims a closure without the recorded result.  It closes a
number only when the inode it names immediately before the attempt is the
one established at acquisition: a number that is vacant (``EBADF``), names
another inode, cannot be observed, or whose acquisition identity is pending
is given up without a close, and reads ``uncertain``.  Inode equality is
necessary evidence, not proof of the same open file description: a
foreign close followed by a reopen of the *same* inode at the same number
(contract violation A3) is indistinguishable by ``fstat``, so a closure
rests on custody's continuing right — that no other component closed the
number — which custody cannot verify.  (An open-file-description
comparison needs ``kcmp(2)`` and a retained reference; this module uses
neither.)
"""

from __future__ import annotations

import errno
import fcntl
import functools
import itertools
import operator
import os
import posix
import types
import weakref
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from .host_admission import require_cpython as _require_cpython

# Under another implementation the bindings below fail on whichever attribute is missing first; the
# refusal is the interpreter's, and is given by name before any of them is touched.
_require_cpython("descriptor custody (src.workers)")

__all__ = [
    "Admission",
    "CLOSED",
    "Contest",
    "CustodyEntry",
    "CustodyError",
    "CustodyRoot",
    "NOT_ACQUIRED",
    "REGISTERED",
    "STDIO_LIMIT",
    "UNCERTAIN",
    "capture_dup",
    "capture_lock",
    "capture_open",
    "capture_pidfd",
    "capture_pipe",
    "identify",
    "outranks",
    "release",
    "release_all",
    "uncertain_error",
]

# Composite constituents, bound once from the C modules.  A test that
# replaces ``os.close`` or ``os.open`` does not reach these; one that wants to
# model a failure inside a composite patches the bindings here.
_tee = itertools.tee
_chain = itertools.chain
_map = map
_filter = filter
_zip = zip
_first = operator.itemgetter(0)
_second = operator.itemgetter(1)
_pop = list.pop
_partial = functools.partial
_open = posix.open
_close = posix.close
_fstat = posix.fstat
_fcntl = fcntl.fcntl
_flock = fcntl.flock
_F_DUPFD_CLOEXEC = fcntl.F_DUPFD_CLOEXEC
#: ``pidfd_open`` where the platform offers it (Linux); ``capture_pidfd`` refuses without it.
_pidfd_open = getattr(posix, "pidfd_open", None)
#: ``pipe2`` where the platform offers it (Linux); ``capture_pipe`` refuses without it.
_pipe2 = getattr(posix, "pipe2", None)

#: Command and duplicate descriptors never land on 0, 1 or 2, where a
#: launcher's own stdio setup (``Popen(stdout=PIPE)`` among them) would
#: replace them in the child.
STDIO_LIMIT = 3

NOT_ACQUIRED = "not_acquired"
REGISTERED = "registered"
CLOSED = "closed"
UNCERTAIN = "uncertain"

#: The second ``res`` record of a right given up without a close attempt.
_RELINQUISHED = "relinquished"


def _require_c_constituents() -> None:
    """Refuse to run on a build whose composite constituents are not C callables.

    A composite is atomic only while every callable inside it is C code:
    a Python constituent would open a frame, and every frame is a check point.
    """
    builtin = types.BuiltinFunctionType
    for name, value in (
        ("posix.open", _open), ("posix.close", _close), ("posix.fstat", _fstat),
        ("fcntl.fcntl", _fcntl), ("fcntl.flock", _flock), ("itertools.tee", _tee),
    ):
        if type(value) is not builtin:
            raise ImportError(f"descriptor custody needs the C {name}, not {type(value).__name__}")
    if _pipe2 is not None and type(_pipe2) is not builtin:
        raise ImportError(f"descriptor custody needs the C posix.pipe2, not {type(_pipe2).__name__}")
    if type(_pop) is not types.MethodDescriptorType:
        raise ImportError("descriptor custody needs the C list.pop")
    for name, value, module in (
        ("itertools.chain", _chain, "itertools"), ("map", _map, "builtins"),
        ("filter", _filter, "builtins"), ("zip", _zip, "builtins"),
        ("functools.partial", _partial, "functools"),
        ("operator.itemgetter", type(_first), "operator"),
    ):
        # A C type's namespace holds slot wrappers only; a Python stand-in has functions.
        if type(value) is not type or value.__module__ != module or any(
            isinstance(member, types.FunctionType) for member in vars(value).values()
        ):
            raise ImportError(f"descriptor custody needs the C {name}")


_require_c_constituents()


class CustodyError(RuntimeError):
    """A custody operation was asked to act without the right it needs."""


class CustodyEntry:
    """One descriptor's custody records, registered before its syscall runs."""

    __slots__ = ("token", "role", "parent", "custody", "rec", "right", "res", "ids", "lock", "err")

    def __init__(self, token: str, role: str, parent: Optional["CustodyEntry"],
                 custody: Optional["CustodyRoot"] = None) -> None:
        self.token = token
        self.role = role
        #: The entry this descriptor was duplicated from, if any.  A duplicate
        #: shares its source's open file description, and with it any lock.
        self.parent = parent
        #: The root this entry is registered in: its settlement lets go of the
        #: contests that root keeps for nothing owed any more (``CustodyRoot``).
        self.custody = custody
        self.rec: List[int] = []
        self.right: List[int] = []
        self.res: List[Any] = []
        self.ids: List[os.stat_result] = []
        self.lock: List[None] = []
        self.err: List[Tuple[str, Any]] = []

    @property
    def number(self) -> Optional[int]:
        """The descriptor number the kernel returned (a view, never a capability)."""
        rec = self.rec
        return rec[0] if rec else None

    @property
    def fd(self) -> int:
        """The captured number, borrowed for use while the owner holds the right.

        A user never closes it: only :func:`release` takes the right.
        """
        rec = self.rec
        if not rec:
            raise CustodyError(f"{self.token} holds no descriptor")
        return rec[0]

    @property
    def identity(self) -> Optional[Tuple[int, int]]:
        """``(st_dev, st_ino)`` established at acquisition; ``None`` while it is pending."""
        ids = self.ids
        return (ids[0].st_dev, ids[0].st_ino) if ids else None

    @property
    def held(self) -> bool:
        """Whether the close right is still held: the descriptor is this owner's to use."""
        return bool(self.right)

    @property
    def bears_lock(self) -> bool:
        """Whether closing this descriptor may matter to a ``flock``: its own or its source's."""
        if self.lock:
            return True
        parent = self.parent
        return parent is not None and parent.bears_lock

    @property
    def state(self) -> str:
        rec, right, res = self.rec, self.right, self.res
        if not rec:
            return NOT_ACQUIRED if not right and not res else UNCERTAIN
        number = rec[0]
        if right:
            return REGISTERED if not res and right == [number] else UNCERTAIN
        if len(res) == 2 and res[0] == number and res[1] is None and self.ids:
            return CLOSED
        return UNCERTAIN

    @property
    def settled(self) -> bool:
        """Nothing is left to do or to retain: never acquired, or verified closed."""
        return self.state in (NOT_ACQUIRED, CLOSED)

    @property
    def attempted(self) -> bool:
        """Whether a close of this number was attempted (a relinquished right was not)."""
        res = self.res
        return bool(res) and not (len(res) == 2 and res[1] == _RELINQUISHED)

    @property
    def closing(self) -> bool:
        """A close of this number is under way in another thread: the right is taken, no outcome recorded yet.

        Such an entry reads ``uncertain`` until its releaser records the
        result; that reading is not a settled doubt.  A failed close is
        recorded (``err``) before any interruption can surface, so a taken
        right with no result and no failure record means a close in flight.
        """
        rec, res = self.rec, self.res
        return (
            bool(rec) and not self.right and len(res) == 1 and res[0] == rec[0]
            and not any(what == "close" for what, _ in self.err)
        )

    def evidence(self) -> Dict[str, Any]:
        return {
            "token": self.token,
            "role": self.role,
            "parent": self.parent.token if self.parent is not None else None,
            "state": self.state,
            "fd": self.number,
            "identity": list(self.identity) if self.identity is not None else None,
            "locked": bool(self.lock),
            "bears_lock": self.bears_lock,
            "attempted": self.attempted,
            "errors": [list(item) for item in self.err],
        }

    def __repr__(self) -> str:
        return f"<CustodyEntry {self.token} fd={self.number} {self.state}>"


#: A contest record's states: blank in the admission of the one
#: construction it was made for, keeping a contest in a custody root, let go of.
_SPARE = "spare"
_KEPT = "kept"
_RELEASED = "released"


class Contest:
    """Two exceptions that met at one failed construction's cleanup, kept by the custody it released.

    ``failure`` is what the construction was raising when its cleanup began;
    ``cleanup`` is what that cleanup raised in turn; ``prevailed`` is the one
    of them that propagated (``outranks``; ``None`` only when a third
    exception kept the selection from being recorded).  The other one was not
    delivered: it is kept here, beside the one that was, as the very object it
    is - nothing here touches either exception's cause, context, suppression,
    notes or traceback, and nothing is raised again from here.  ``entries``
    are the descriptors the cleanup was given; what it left registered or
    uncertain (``unresolved``) is the obligation still owed in this custody.
    ``residue`` is the name a cleanup by name (a removal) was to remove and may
    have left behind: an obligation no descriptor's settlement discharges.  The
    contest is kept for as long as anything it names is owed (``owes``), and
    let go of when nothing is (``CustodyRoot``).

    A record is made blank, before any contest, by the admission of the one
    construction it may serve (``CustodyRoot.admit``); a contest is written
    into it and linked into the root by attribute stores alone.
    """

    __slots__ = ("failure", "cleanup", "prevailed", "entries", "residue", "_state", "_prev", "_next")

    def __init__(self) -> None:
        self.failure: Optional[BaseException] = None
        self.cleanup: Optional[BaseException] = None
        self.prevailed: Optional[BaseException] = None
        self.entries: Tuple[CustodyEntry, ...] = ()
        self.residue: Optional[str] = None
        self._state = _SPARE
        #: Kept: the root's contests before and after this one.  Blank: ``_next``
        #: is the admission's next blank record.  Let go of: ``_next`` is still
        #: what followed it then, so a walk standing on it goes on.
        self._prev: Optional["Contest"] = None
        self._next: Optional["Contest"] = None

    @property
    def kept(self) -> bool:
        """Whether this record keeps a contest for its root."""
        return self._state is _KEPT

    @property
    def displaced(self) -> Optional[BaseException]:
        """The exception of the two that was not delivered (``None`` while no selection is recorded)."""
        prevailed = self.prevailed
        if prevailed is None:
            return None
        return self.failure if prevailed is self.cleanup else self.cleanup

    def unresolved(self) -> List[CustodyEntry]:
        """The entries the cleanup was given that are still not settled: registered, or uncertain."""
        return [entry for entry in self.entries if not entry.settled]

    def owes(self) -> bool:
        """Whether anything it names may still be owed: an entry not settled, or a residue."""
        if self.residue is not None:
            return True
        entries = self.entries
        index = 0
        while index < len(entries):
            if not entries[index].settled:
                return True
            index += 1
        return False

    def evidence(self) -> Dict[str, Any]:
        prevailed = self.prevailed
        return {
            "contest": True,
            "failure": f"{type(self.failure).__name__}: {self.failure}",
            "cleanup": f"{type(self.cleanup).__name__}: {self.cleanup}",
            "prevailed": None if prevailed is None else ("cleanup" if prevailed is self.cleanup else "failure"),
            "entries": [entry.token for entry in self.entries],
            "unresolved": [entry.token for entry in self.unresolved()],
            "residue": self.residue,
        }

    def __repr__(self) -> str:
        if self._state is not _KEPT:
            return f"<Contest {self._state}>"
        residue = "" if self.residue is None else f" residue={self.residue}"
        return (
            f"<Contest {type(self.failure).__name__} / {type(self.cleanup).__name__} "
            f"prevailed={type(self.prevailed).__name__} unresolved={len(self.unresolved())}{residue}>"
        )


class Admission:
    """One construction's admission to a custody root: the blank contest records its own cleanups may need,
    made before its first effect and held for it alone.

    ``CustodyRoot.admit`` makes it; the construction keeps it in its own frame
    and records each contest its cleanup handlers meet through it
    (``prevailing``).  No other construction can draw on its records, so the
    contests any number of overlapping constructions meet on one root -
    concurrent, nested, parked or re-entered - never compete for capacity:
    every admitted construction holds its own.  Nothing releases an
    admission: the records it did not use go with it, when the construction's
    frame - or a traceback that still holds that frame - lets it go.
    """

    __slots__ = ("custody", "_spare")

    def __init__(self, custody: "CustodyRoot", contests: int) -> None:
        self.custody = custody
        self._spare: Optional[Contest] = None
        for _ in range(contests):
            record = Contest()
            record._next = self._spare
            self._spare = record

    def prevailing(self, failure: BaseException, cleanup: BaseException, *entries: CustodyEntry,
                   residue: Optional[str] = None) -> BaseException:
        """Which of a failed construction's failure and its cleanup's exception propagates; both are kept.

        A site calls this from the handler of its own cleanup - ``failure``
        is what the construction was raising, ``cleanup`` what the cleanup of
        ``entries`` (its root's) raised in turn - and raises the cleanup's
        exception from that handler when this returns it, otherwise the
        failure by its bare ``raise`` once the handler has exited.  The rule
        is ``outranks``.  A cleanup by name passes the name it was to remove
        as ``residue``: the contest owes it, unless the removal itself
        reported it absent (``FileNotFoundError``).

        Both exceptions are written first, as one ``Contest`` with the entries
        and the residue, into a blank record of this admission, and the record
        is linked into the root as its newest contest, so the one not delivered
        is held by the custody that holds what its cleanup left, as the object
        it is: neither is wrapped, rewritten or raised again.  The record was
        made when the construction was admitted, for it alone, so the write
        and the link are a run of attribute stores - no call and no
        allocation: no check point, no thread switch, nothing to refuse, and
        nothing any other construction on the root, however many overlap
        with this one, could have used up.  Then the rule is applied and the
        selection recorded.  A third exception arriving at this call - an
        interruption at its entry, an allocation refused for its arguments or
        its frame - propagates in the selected one's place and the pair is not
        kept; one arriving after the write (in the selection's call, or in the
        settlement below) propagates in the selection's place with both kept,
        the selection unrecorded if it came first.  A contest owing nothing -
        its entries all settled, no residue - is let go of at once; that check
        reads entry states, which may allocate, and a failure of it leaves the
        contest kept for a later settlement.  A construction that records
        more contests than it was admitted for (no converted site does: each
        is admitted for every ``prevailing`` call its own frame can make) gets
        its record made here, at the cleanup - the one allocation this path
        can make - and a refusal of it propagates in place of the selection
        without the pair being kept.
        """
        custody = self.custody
        record = self._spare
        if record is None:
            record = Contest()  # recorded past its admission (see above)
        else:
            self._spare = record._next
        last = custody._last
        record._prev = last
        record._next = None
        record.failure = failure
        record.cleanup = cleanup
        record.entries = entries
        record.residue = residue
        record._state = _KEPT
        if last is None:
            custody._first = record
        else:
            last._next = record
        custody._last = record
        custody._contested = True
        prevailed = cleanup if outranks(cleanup, failure) else failure
        record.prevailed = prevailed
        try:
            if residue is not None and isinstance(cleanup, FileNotFoundError):
                record.residue = None
            if not record.owes():
                custody._let_go(record)
        except Exception:
            pass  # kept for now: let go of by a later settlement here, or with the root
        return prevailed


class CustodyRoot:
    """An owner's registry of the descriptors it acquires.

    The owner creates the root before acquiring anything and keeps it
    reachable for as long as an entry may still be held.  Entries are
    appended before their syscall runs.  Closed entries are pruned when the
    next entry is registered, and a child root detaches from its parent only
    once nothing in it is unsettled.

    Beside its entries a root keeps the contests met by the cleanups that
    released them: both exceptions of a failed construction and of
    its cleanup, the one delivered and the one not, with the entries that
    cleanup was given - every contest, however many constructions meet them
    on this root, at once or in turn.  A construction that may meet one
    is admitted first (``admit``): before its first effect it gets the blank
    records its own cleanups may need, for it alone, and each contest is
    written into one of those and linked in here by attribute stores, so no
    contest depends on capacity any other construction holds or uses.  An
    admission that cannot be made raises then (``MemoryError``), before the
    construction has acquired, created or locked anything: no obligation is
    accepted whose contest could not be recorded.  A contest is kept for as
    long as anything it names is owed (``Contest.owes``): an entry not
    settled, or a residue a cleanup by name may have left.  It is let go of -
    both exceptions released - by the settlement that discharges the last of
    it (``release``), or at once when it was made owing nothing, never by an
    unrelated registration.  A child that retires (every descriptor settled)
    while it still keeps a contest owing a residue is kept by its parent
    (``retired``): a detach never drops evidence still owed, and every
    contest goes with the tree that holds it.
    """

    __slots__ = (
        "owner", "entries", "children", "retired", "parent", "_holder", "_tokens",
        "_first", "_last", "_contested",
    )

    def __init__(self, owner: str, *, parent: Optional["CustodyRoot"] = None) -> None:
        self.owner = owner
        self.entries: List[CustodyEntry] = []
        self.children: List["CustodyRoot"] = []
        #: Children that retired - every descriptor settled - while a contest
        #: they keep still owes a residue: kept here for that evidence only,
        #: never walked, drained or read as holding anything.
        self.retired: List["CustodyRoot"] = []
        self.parent = parent
        self._holder: Optional[weakref.ReferenceType[Any]] = None
        self._tokens = itertools.count(1)
        #: The kept contests, oldest first, linked through ``Contest._prev`` and
        #: ``Contest._next``: a contest joins and leaves by attribute stores alone.
        self._first: Optional[Contest] = None
        self._last: Optional[Contest] = None
        #: Whether a contest was ever written here: only then does a settlement look for one to let go of.
        self._contested = False

    def claim(self, holder: object) -> None:
        """Record the object that took this root over (a command).

        The claim is a weak reference: it lapses when the holder is gone, even
        if an interruption kept the holder's own release from running, so an
        owner of the parent root can then tell this root is abandoned.
        """
        self._holder = weakref.ref(holder)

    def unclaim(self) -> None:
        """The holder is releasing this root itself; nobody claims it any more."""
        self._holder = None

    @property
    def claimed(self) -> bool:
        """Whether a live holder still owns this root."""
        holder = self._holder
        return holder is not None and holder() is not None

    def admit(self, contests: int = 1) -> Admission:
        """Admit one construction that may meet up to ``contests`` cleanup contests on this root.

        The construction calls this before its first effect - before it
        registers, opens, creates or locks anything its cleanups would undo -
        for the number of ``prevailing`` calls its own frame can make (a
        construction nested in it is admitted by its own frame).  Its blank
        records are made here and held by the returned admission alone, so no
        other construction can draw on them, however many overlap on this
        root.  If they cannot be made this raises (``MemoryError``) and the
        construction has not begun: no obligation exists whose contest could
        not be recorded.
        """
        if type(contests) is not int or contests < 1:
            raise ValueError(f"a construction is admitted for at least one contest, not {contests!r}")
        return Admission(self, contests)

    def entry(self, role: str, *, parent: Optional[CustodyEntry] = None) -> CustodyEntry:
        """Register a new entry; the caller performs its syscall only afterwards."""
        self._prune()
        entry = CustodyEntry(f"{self.owner}#{next(self._tokens)}", role, parent, self)
        self.entries.append(entry)
        return entry

    def child(self, owner: str) -> "CustodyRoot":
        """A root for one sub-owner, reachable from this one before it holds anything."""
        child = CustodyRoot(owner, parent=self)
        self.children.append(child)
        return child

    def walk(self) -> Iterator[CustodyEntry]:
        """Every entry of this root and of its children, depth first."""
        yield from tuple(self.entries)
        for child in tuple(self.children):
            yield from child.walk()

    def contested(self) -> List[Contest]:
        """Every contest kept by this root (in the order it met them), its children and its retired children."""
        found = []
        record = self._first
        while record is not None:
            if record._state is _KEPT:
                found.append(record)
            record = record._next
        for child in (*self.children, *self.retired):
            found.extend(child.contested())
        return found

    def held(self) -> List[CustodyEntry]:
        return [entry for entry in self.walk() if entry.state == REGISTERED]

    def uncertain(self) -> List[CustodyEntry]:
        return [entry for entry in self.walk() if entry.state == UNCERTAIN]

    def unsettled(self) -> List[CustodyEntry]:
        return [entry for entry in self.walk() if not entry.settled]

    def doubted(self) -> List[CustodyEntry]:
        """Settled uncertain entries whose descriptor may still matter to a ``flock`` (``bears_lock``).

        A close still under way in another thread (``closing``) is not doubt yet.
        """
        return [entry for entry in self.uncertain() if entry.bears_lock and not entry.closing]

    def drain(self) -> List[BaseException]:
        """Attempt every held entry, children included; see :func:`release_all`."""
        return release_all(self.walk())

    def retire(self) -> bool:
        """Detach from the parent once nothing here is unsettled; ``False`` keeps it reachable.

        A root that still keeps a contest owing a residue leaves its parent's
        descriptors but is kept by the parent (``retired``) for that evidence.
        """
        if self.unsettled():
            return False
        parent = self.parent
        if parent is not None:
            if self._owing() and self not in parent.retired:
                parent.retired.append(self)
            try:
                parent.children.remove(self)
            except ValueError:
                pass
        return True

    def evidence(self) -> List[Dict[str, Any]]:
        """What this root and its children account for: every entry, then every contest kept beside them (marked
        ``contest``), those of the children it keeps retired included."""
        found = [entry.evidence() for entry in self.walk()]
        found.extend(contest.evidence() for contest in self.contested())
        return found

    def _owing(self) -> bool:
        """Whether a contest this root, its children or its retired children keep still owes anything."""
        return any(contest.owes() for contest in self.contested())

    def _settle(self) -> None:
        """Let go of every contest kept here that owes nothing any more (each settlement of an entry asks)."""
        record = self._first
        while record is not None:
            if record._state is _KEPT and not record.owes():
                self._let_go(record)
            record = record._next  # one let go of still names what followed it

    def _let_go(self, record: Contest) -> None:
        """Release a kept contest that owes nothing: both exceptions go, and its record leaves this root.

        The state is taken and the record unlinked in one run of stores with
        nothing called and everything they drop still held here, so nothing
        is deallocated - no finalizer runs - inside it; what only they kept
        alive goes as this returns.  The record keeps naming what followed
        it, so a walk standing on it goes on.
        """
        if record._state is not _KEPT:
            return
        failure = record.failure
        cleanup = record.cleanup
        entries = record.entries
        before = record._prev
        after = record._next
        record._state = _RELEASED
        record.failure = None
        record.cleanup = None
        record.prevailed = None
        record.entries = ()
        record.residue = None
        record._prev = None
        if before is None:
            self._first = after
        else:
            before._next = after
        if after is None:
            self._last = before
        else:
            after._prev = before
        del failure, cleanup, entries, before, after

    def _prune(self) -> None:
        # Only verified closures and acquisitions that failed outright are
        # dropped; a fresh entry whose syscall has not run yet carries no
        # error and is kept.  Contests are let go of by the settlement that
        # discharges them; this only finishes one a settlement could not
        # (its own reading of an entry's state failed).
        for entry in tuple(self.entries):
            if entry.state == CLOSED or (entry.state == NOT_ACQUIRED and entry.err):
                try:
                    self.entries.remove(entry)
                except ValueError:
                    pass
        if self._contested:
            try:
                self._settle()
            except Exception:
                pass  # left for the next settlement, or the root

    def __repr__(self) -> str:
        return f"<CustodyRoot {self.owner} entries={len(self.entries)} children={len(self.children)}>"


def _require_fresh(entry: CustodyEntry) -> None:
    if entry.rec or entry.right or entry.res:
        raise CustodyError(f"custody entry {entry.token} already holds a record")


def _key(st: os.stat_result) -> Tuple[int, int]:
    return (st.st_dev, st.st_ino)


def capture_open(entry: CustodyEntry, path: Any, flags: int, mode: int = 0o777, *,
                 dir_fd: Optional[int] = None) -> int:
    """``open``/``openat`` whose result and identity are recorded in ``entry`` by the same C call.

    Raises the ``OSError`` of a failed open; nothing is then held.  The
    number and the right are recorded before ``fstat`` observes the new
    descriptor's identity.  ``fstat`` checks for signals after its syscall,
    so a signal that arrived during the open (or the ``fstat``) surfaces
    inside that observation: the identity is then observed once more, by this
    same acquisition, before the interruption propagates - no code but this
    call's own has run on this thread since the number was returned.  Only an
    interruption of that second observation too (or a failed observation,
    recorded as ``identity``) leaves the identity pending, and an entry whose
    identity is pending is never closed by its number.
    """
    _require_fresh(entry)
    if type(path) is not str and type(path) is not bytes:
        path = os.fspath(path)  # outside the composite: __fspath__ may be Python code
    producer = _open if dir_fd is None else _partial(_open, dir_fd=dir_fd)
    a, b, c = _tee(_map(producer, (path,), (flags,), (mode,)), 3)
    try:
        entry.rec.extend(_chain(
            a, _filter(None, _map(entry.right.append, b)),
            _filter(None, _map(entry.ids.append, _map(_fstat, c))),
        ))
    except OSError as exc:
        entry.err.append(("identity" if entry.rec else "acquire", exc.errno))
        raise
    except BaseException:
        if entry.rec and not entry.ids:
            try:
                entry.ids.extend(_map(_fstat, entry.right))
            except OSError as failed:
                entry.err.append(("identity", failed.errno))
        raise
    return entry.rec[0]


def capture_pipe(read_entry: CustodyEntry, write_entry: CustodyEntry, flags: int = os.O_CLOEXEC) -> Tuple[int, int]:
    """``pipe2(flags)`` whose two ends, their close rights and their identity are recorded by the same C call.

    Both entries are registered before the pipe exists, and no Python frame
    separates the syscall's return from the records: ``map`` produces the one
    ``(read, write)`` pair and ``tee`` hands it to the six consumers of one
    ``extend`` of the read end's numbers, which records, in this order, the
    read end's number, the write end's number and right, the read end's
    right, and only then each end's identity through ``fstat`` (both ends
    name the one pipe inode).  So both ends are held - each by its own right,
    closed only by its own ``release`` - before either is observed: a pipe
    never exists in this process outside custody, and a failure or an
    interruption at either end leaves the other end's release to custody,
    never to a local name.

    Raises the ``OSError`` of a failed ``pipe2``; nothing is then held.
    ``fstat`` checks for signals after its syscall, so a signal that arrived
    during the call surfaces inside an identity observation: every end still
    unobserved is then observed once more, by this same acquisition, before
    the interruption propagates (as in ``capture_open``).  Only an
    interruption of that second observation too (or a failed observation,
    recorded as ``identity``) leaves an end's identity pending, and such an
    end is never closed by its number.  Records are list stores: an
    allocation refused for one of them between the syscall and its record
    (memory exhausted) is outside this model, as for every capture.
    """
    _require_fresh(read_entry)
    _require_fresh(write_entry)
    if read_entry is write_entry:
        raise CustodyError(f"the two ends of a pipe need two entries, not {read_entry.token} twice")
    if _pipe2 is None:
        read_entry.err.append(("acquire", "pipe2 unavailable"))
        write_entry.err.append(("acquire", "pipe2 unavailable"))
        raise CustodyError("this platform offers no C pipe2")
    a, b, c, d, e, f = _tee(_map(_pipe2, (flags,)), 6)
    try:
        read_entry.rec.extend(_chain(
            _map(_first, a),
            _filter(None, _map(write_entry.rec.append, _map(_second, b))),
            _filter(None, _map(write_entry.right.append, _map(_second, c))),
            _filter(None, _map(read_entry.right.append, _map(_first, d))),
            _filter(None, _map(read_entry.ids.append, _map(_fstat, _map(_first, e)))),
            _filter(None, _map(write_entry.ids.append, _map(_fstat, _map(_second, f)))),
        ))
    except OSError as exc:
        if not read_entry.rec:
            read_entry.err.append(("acquire", exc.errno))
            write_entry.err.append(("acquire", exc.errno))
            raise
        # An identity observation failed (the ends are observed in order): the other end is observed once more.
        if not read_entry.ids:
            read_entry.err.append(("identity", exc.errno))
            if write_entry.rec and not write_entry.ids:
                try:
                    write_entry.ids.extend(_map(_fstat, write_entry.right))
                except OSError as failed:
                    write_entry.err.append(("identity", failed.errno))
        else:
            write_entry.err.append(("identity", exc.errno))
        raise
    except BaseException:
        if read_entry.rec and not read_entry.ids:
            try:
                read_entry.ids.extend(_map(_fstat, read_entry.right))
            except OSError as failed:
                read_entry.err.append(("identity", failed.errno))
        if write_entry.rec and not write_entry.ids:
            try:
                write_entry.ids.extend(_map(_fstat, write_entry.right))
            except OSError as failed:
                write_entry.err.append(("identity", failed.errno))
        raise
    return read_entry.rec[0], write_entry.rec[0]


def capture_dup(entry: CustodyEntry, source: CustodyEntry, minimum: int = STDIO_LIMIT) -> int:
    """A close-on-exec duplicate of ``source`` at ``minimum`` or above, recorded in ``entry``.

    The duplicate is taken through ``source``'s live right, and only from a
    source whose identity was established.  ``zip`` observes the source
    before it asks for the duplicate: an interruption inside that ``fstat``
    falls before anything exists, and the duplicate is recorded with that
    identity by the same C call (the right is iterated twice in step, so one
    right yields one pair, and a right taken in between yields none).  A
    source whose right is gone, whose identity is pending, or whose number no
    longer names the inode it was acquired as yields :class:`CustodyError`.
    In the last case the duplicate already exists: it is this entry's,
    released here (and, if that release is interrupted, still registered),
    never handed out.
    """
    _require_fresh(entry)
    if not source.ids:
        entry.err.append(("acquire", "source identity pending"))
        raise CustodyError(f"the source {source.token} of {entry.token} has no established identity")
    right = source.right
    a, b, c = _tee(_zip(_map(_fstat, right), _map(_fcntl, right, (_F_DUPFD_CLOEXEC,), (minimum,))), 3)
    try:
        entry.rec.extend(_chain(
            _map(_second, a), _filter(None, _map(entry.right.append, _map(_second, b))),
            _filter(None, _map(entry.ids.append, _map(_first, c))),
        ))
    except OSError as exc:
        entry.err.append(("acquire", exc.errno))
        raise
    if not entry.rec:
        entry.err.append(("acquire", "source released"))
        raise CustodyError(f"the source {source.token} of {entry.token} no longer holds its descriptor")
    if _key(entry.ids[0]) != _key(source.ids[0]):
        entry.err.append(("acquire", "source changed"))
        release(entry)
        raise CustodyError(
            f"the source {source.token} of {entry.token} no longer names the inode it was acquired as"
        )
    return entry.rec[0]


def capture_adopt(entry: CustodyEntry, fd: int) -> int:
    """Record an already-open descriptor into ``entry`` (one received via SCM_RIGHTS).

    The number and its close right are recorded before its identity is observed,
    as in :func:`capture_open`: a descriptor this process did not open itself is
    still accountable here, and an interruption of the identity observation
    leaves it registered (released by custody), never leaked. There is no
    acquisition syscall — the descriptor already exists — so the records are
    stored directly in that order. Ownership of ``fd`` transfers to the entry;
    the caller must not close it. A ``/proc/self/fd`` reopen is deliberately not
    used: it re-checks DAC against the adopting principal, which a per-slot
    content root (group the owner lacks) denies.
    """
    _require_fresh(entry)
    entry.rec.append(fd)
    entry.right.append(fd)
    try:
        entry.ids.append(_fstat(fd))
    except OSError as exc:
        entry.err.append(("identity", exc.errno))
        raise
    return fd


def capture_pidfd(entry: CustodyEntry, pid: int) -> int:
    """``pidfd_open(pid)`` whose result and identity are recorded in ``entry`` by the same C call.

    The same composite as :func:`capture_open`: the number and the right are
    recorded before ``fstat`` observes the new descriptor's identity (a
    pidfd's inode names the process on a pidfs kernel), and a signal that
    arrived during the call surfaces inside that observation, which is then
    made once more before the interruption propagates.  Raises the
    ``OSError`` of a failed open (``ProcessLookupError`` for a process that
    is gone); nothing is then held.
    """
    _require_fresh(entry)
    if type(_pidfd_open) is not types.BuiltinFunctionType:
        entry.err.append(("acquire", "pidfd_open unavailable"))
        raise CustodyError("this platform offers no C pidfd_open")
    a, b, c = _tee(_map(_pidfd_open, (pid,)), 3)
    try:
        entry.rec.extend(_chain(
            a, _filter(None, _map(entry.right.append, b)),
            _filter(None, _map(entry.ids.append, _map(_fstat, c))),
        ))
    except OSError as exc:
        entry.err.append(("identity" if entry.rec else "acquire", exc.errno))
        raise
    except BaseException:
        if entry.rec and not entry.ids:
            try:
                entry.ids.extend(_map(_fstat, entry.right))
            except OSError as failed:
                entry.err.append(("identity", failed.errno))
        raise
    return entry.rec[0]



def identify(entry: CustodyEntry) -> os.stat_result:
    """The ``fstat`` identity established when ``entry`` was acquired.

    Never observed later: a number observed after other code ran may already
    name another owner's descriptor.  An entry whose identity is pending
    (its acquisition's own observation was interrupted or failed) yields
    :class:`CustodyError`.
    """
    ids = entry.ids
    if ids:
        return ids[0]
    raise CustodyError(f"{entry.token} has no established identity; it is never observed late")


def capture_lock(entry: CustodyEntry, operation: int) -> None:
    """``flock`` through ``entry``'s held right; success is recorded by the same C call.

    Only an identified entry is locked, so a lock is never held through a
    descriptor custody might have to give up without closing.
    """
    if not entry.ids:
        raise CustodyError(f"{entry.token} has no established identity; it is not locked")
    taken = len(entry.lock)
    entry.lock.extend(_map(_flock, entry.right, (operation,)))
    if len(entry.lock) == taken:
        raise CustodyError(f"{entry.token} no longer holds its descriptor")


def _relinquish(entry: CustodyEntry) -> None:
    # Give up the right without a close attempt: the number no longer names
    # this descriptor, and closing it could close whatever owns it now.
    try:
        entry.res.extend(_chain(_map(_pop, (entry.right,)), (_RELINQUISHED,)))
    except IndexError:
        pass


def release(entry: CustodyEntry) -> str:
    """Close ``entry``'s descriptor at most once; return the state afterwards.

    The number is closed only when, observed through the held right just
    before the attempt, it still names the inode established at acquisition.
    An entry whose acquisition identity is pending, and a number that is
    vacant, names another inode or cannot be observed, is relinquished
    without a close attempt (``uncertain``): closing it could close another
    owner's descriptor.  A close that fails is recorded and reads as
    ``uncertain``.  An entry whose right is already gone — released before,
    or by a racing thread — is left alone.  Only an interruption (or another
    non-``OSError`` exception) propagates; an entry it interrupts before the
    close attempt is still registered.  After the attempt, the contests its
    root keeps that owe nothing any more are let go of (``CustodyRoot``): the
    settlement that discharges the last of one releases it, nothing later.
    """
    right = entry.right
    if not right:
        return entry.state
    ids = entry.ids
    if not ids:
        entry.err.append(("identity", "never established"))
        _relinquish(entry)
        return entry.state
    known = len(ids)
    try:
        ids.extend(_map(_fstat, right))
    except OSError as exc:
        entry.err.append(("identity", exc.errno))
        _relinquish(entry)
        return entry.state
    if len(ids) == known:
        return entry.state  # a racing releaser took the right first
    if _key(ids[0]) != _key(ids[-1]):
        entry.err.append(("identity", "changed"))
        _relinquish(entry)
        return entry.state
    p, q = _tee(_map(_pop, (right,)), 2)
    try:
        entry.res.extend(_chain(p, _map(_close, q)))
    except IndexError:
        pass
    except OSError as exc:
        entry.err.append(("close", exc.errno))
    custody = entry.custody
    if custody is not None and custody._contested:
        try:
            custody._settle()
        except Exception:
            pass  # let go of by the next settlement there, or with the root
    return entry.state


def release_all(entries: Iterable[CustodyEntry]) -> List[BaseException]:
    """Attempt every held entry once; an interruption inside one attempt does not stop the others.

    Returns the interruptions caught inside attempts, in order, for the
    caller to raise.  An entry an interruption reached before its close
    attempt stays registered, and a later release attempts it: it was never
    attempted, so that is not a retry.  The loop's own check points (its
    back-edge lies outside the handler, gh-130279) are not covered: an
    interruption delivered there propagates at once, the entries not yet
    reached stay registered for the owner's next release, and the
    interruptions collected so far are not raised.
    """
    interrupted: List[BaseException] = []
    for entry in tuple(entries):
        try:
            release(entry)
        except BaseException as exc:
            interrupted.append(exc)
    return interrupted


def outranks(cleanup: BaseException, failure: BaseException) -> bool:
    """Whether what a cleanup raised propagates in place of the failure it was cleaning up after.

    For a failed construction's own cleanup - what it acquired, released
    after it failed - one rule: an interruption outranks an ordinary failure,
    and within a class the failure already in flight keeps its precedence.
    So an original, already-propagating interruption outranks a later cleanup
    interruption, and only an interruption out of the cleanup of an
    ordinary failure takes its place.  The site calls the cleanup inside a
    ``try`` of its own - an interruption at the cleanup's entry is caught
    there too - and, through its admission's ``prevailing`` (``Admission``),
    re-raises the winner as it is: the cleanup's exception from its handler,
    the original by the site's bare ``raise`` once that handler has exited.
    Neither exception's cause, context, suppression or notes is rewritten (a
    cleanup exception keeps the failure it interrupted as its context, as the
    interpreter chained it).  The loser is not delivered: it is kept, with the
    winner, by the custody the cleanup released (a ``Contest``), and what the
    cleanup did not finish stays in that custody - registered, or uncertain -
    and is never read as released.
    """
    return issubclass(type(failure), Exception) and not issubclass(type(cleanup), Exception)


def uncertain_error(entry: CustodyEntry) -> OSError:
    """An ``OSError`` saying why ``entry`` reads as uncertain, for an existing failure report."""
    for what, code in reversed(entry.err):
        if isinstance(code, int):
            return OSError(code, f"{os.strerror(code)} ({what} of {entry.role})")
    if entry.err:
        what, code = entry.err[-1]
        return OSError(errno.EBADF, f"the close outcome of {entry.role} is uncertain ({what} {code})")
    return OSError(errno.EBADF, f"the close outcome of {entry.role} is uncertain")
