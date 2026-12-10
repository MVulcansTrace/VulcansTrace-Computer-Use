"""The agent's own frame of reference, carried on every response.

Every other projection in this package answers "what is on the screen".
None of them answered "what am I trying to do, and did my last action do
it" - so a driver reconstructed its own intent from a fresh scene dump on
every call.  The measured cost of that reconstruction was 32 of 45 calls
spent orienting while the model-free floor reached the same goal in 15.

The ledger is **opt-in**: it appears only once a caller declares a goal
with the ``goal`` command.  A session that never declares one pays zero
response bytes, which matters because a perfect drive already costs
4770 B/call and the round gates leave no slack.

Two disciplines make it trustworthy:

* ``established`` records only what *the tool itself* proved - an
  attachment whose native identity came back, or a mutation whose own
  receipt said ``applied``/``reconciled_applied``/``verified``.  A caller's
  claim never enters it, so the ledger can never become a place where an
  agent's belief is laundered into evidence.
* Reads establish nothing.  ``find`` resolving a target is not a change to
  the world, and recording it as one is how a ledger starts lying.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

# Outcomes whose own receipt asserts the mutation reached the application.
VERIFIED_OUTCOMES = frozenset({"applied", "reconciled_applied", "verified"})
# Outcomes that explicitly withhold certainty. These are the entries a
# driver most needs to see, because they are the ones it must not assume.
UNCERTAIN_OUTCOMES = frozenset({"unknown", "ambiguous"})

# Commands that can change the world. Anything else is a read and is
# recorded as the last command without ever appending an established fact.
_MUTATION_COMMANDS = frozenset(
    {
        "act",
        "type",
        "fill_form",
        "perform",
        "scroll_into_view",
        "recover",
        "activate",
        "launch",
    }
)

# Bounds. The ledger rides on every response once armed, so it is budgeted
# like any other projection rather than allowed to grow with the session.
GOAL_MAX_CHARS = 240
ENTRY_MAX_CHARS = 140
ESTABLISHED_CAP = 8
UNCERTAIN_CAP = 4
# Consecutive mutation attempts that neither changed the scene revision nor
# verified an outcome. Three is the point where a driver is demonstrably
# repeating itself rather than making slow progress.
STUCK_THRESHOLD = 3


def _clip(text: str, limit: int) -> str:
    """Bound one ledger string without hiding that it was bounded."""
    value = " ".join(str(text).split())
    if len(value) <= limit:
        return value
    return value[: limit - 1] + "…"


def _describe_target(command: str, request: Mapping[str, Any]) -> str:
    """Name what a command aimed at, in the caller's own vocabulary."""
    action = request.get("action")
    if isinstance(action, Mapping):
        kind = str(action.get("type") or "action")
        for key in ("name", "target", "text", "key"):
            value = action.get(key)
            if isinstance(value, str) and value:
                return f"{kind} {value!r}"
        query = action.get("query")
        if isinstance(query, Mapping):
            name = query.get("name")
            if isinstance(name, str) and name:
                return f"{kind} {name!r}"
        return kind
    target = request.get("target")
    if isinstance(target, str) and target:
        return target
    query = request.get("query")
    if isinstance(query, Mapping):
        name = query.get("name")
        if isinstance(name, str) and name:
            return repr(name)
    return command


def _window_identity(response: Mapping[str, Any]) -> Optional[str]:
    """Describe an attachment by the identity the provider actually returned."""
    window = response.get("window")
    if not isinstance(window, Mapping):
        return None
    title = window.get("title")
    native = window.get("window_id")
    if native is not None:
        return f"attached to {title or 'window'} (native {native})"
    # A native Wayland attachment legitimately has no X11 window id; say so
    # rather than implying an identity the provider never supplied.
    pid = window.get("pid")
    if title or pid:
        return f"attached to {title or 'window'} (no native window id, pid {pid})"
    return None


def _causal_event_count(response: Mapping[str, Any]) -> Optional[int]:
    effects = response.get("effects")
    if not isinstance(effects, Mapping):
        return None
    counts = effects.get("counts")
    if isinstance(counts, Mapping):
        total = 0
        for value in counts.values():
            if isinstance(value, bool):
                continue
            if isinstance(value, int):
                total += value
        return total
    return None


def _proof_of(response: Mapping[str, Any], outcome: Optional[str]) -> Optional[str]:
    """Name what the tool itself proved, or ``None`` if it proved nothing.

    Commands do not agree on where they publish verification, and a ledger
    that only read the top-level ``outcome`` would silently record nothing
    for the most reliable path in the whole tool: ``type`` proves itself by
    reading the text back and publishes that at ``enter.verified``
    (``src/session_act.py`` treats exactly that field as success), with no
    top-level outcome at all. Measured live: a successful transactional
    entry returned ``{"status": "ok"}`` and nothing else.
    """
    if outcome in VERIFIED_OUTCOMES:
        return outcome
    enter = response.get("enter")
    if isinstance(enter, Mapping) and enter.get("verified") is True:
        return "verified by readback"
    postcondition = response.get("postcondition")
    if isinstance(postcondition, Mapping) and postcondition.get("verified") is True:
        return "postcondition verified"
    return None


class TaskLedger:
    """Retain one session's declared goal and tool-proven progress."""

    __slots__ = (
        "goal",
        "_declared_at_revision",
        "_calls",
        "_established",
        "_uncertain",
        "_last_action",
        "_no_progress_streak",
    )

    def __init__(self) -> None:
        self.goal: Optional[str] = None
        self._declared_at_revision: int = 0
        self._calls: int = 0
        self._established: List[str] = []
        self._uncertain: List[str] = []
        self._last_action: Optional[Dict[str, Any]] = None
        self._no_progress_streak: int = 0

    @property
    def armed(self) -> bool:
        """Whether a goal is declared, and therefore whether to publish."""
        return self.goal is not None

    def declare(self, goal: str, *, revision: int) -> None:
        """Declare the goal and reset progress; a new goal is a new task."""
        self.goal = _clip(goal, GOAL_MAX_CHARS)
        self._declared_at_revision = int(revision)
        self._calls = 0
        self._established = []
        self._uncertain = []
        self._last_action = None
        self._no_progress_streak = 0

    def clear(self) -> None:
        """Drop the goal and every derived fact, silencing the ledger."""
        self.goal = None
        self._declared_at_revision = 0
        self._calls = 0
        self._established = []
        self._uncertain = []
        self._last_action = None
        self._no_progress_streak = 0

    def record(
        self,
        command: Any,
        request: Mapping[str, Any],
        response: Any,
        *,
        revision_before: int,
        revision_after: int,
    ) -> None:
        """Fold one completed command into the ledger.

        Called from the single dispatch choke point so every transport
        observes the same ledger, and called *after* the command's own
        receipt exists so nothing here has to predict an outcome.
        """
        if not self.armed or not isinstance(command, str):
            return
        if command == "goal":
            return
        if not isinstance(response, Mapping):
            return

        self._calls += 1
        changed = int(revision_after) != int(revision_before)
        outcome = response.get("outcome")
        outcome = outcome if isinstance(outcome, str) else None
        status = response.get("status")
        is_mutation = command in _MUTATION_COMMANDS

        action: Dict[str, Any] = {
            "command": command,
            "aimed_at": _clip(_describe_target(command, request), ENTRY_MAX_CHARS),
            "changed_scene": changed,
        }
        if isinstance(status, str):
            action["status"] = status
        if outcome is not None:
            action["outcome"] = outcome
        # Tri-state: None is the published UNKNOWN, not a missing value, so
        # the bool gate alone would silently drop the one state an agent most
        # needs to see before retrying.
        if "dispatched" in response:
            dispatched = response.get("dispatched")
            if dispatched is None or isinstance(dispatched, bool):
                action["dispatched"] = dispatched
        if changed:
            action["revision"] = f"{int(revision_before)}->{int(revision_after)}"
        events = _causal_event_count(response)
        if events is not None:
            action["causal_events"] = events
        self._last_action = action

        proof = _proof_of(response, outcome)
        verified = proof is not None
        if verified and "outcome" not in action:
            # A command that proves itself without a top-level outcome still
            # owes the driver the one fact it came for: it worked.
            action["proved"] = proof
        if is_mutation:
            # "applied" is a receipt, not progress. Measured live: an armed
            # lane ran four consecutive `act` calls with status `ok`,
            # outcome `applied`, `changed_scene: false` and
            # `causal_events: 0`, and the streak reset on every one of them,
            # so `stuck` never fired across 56 armed responses.
            # That is precisely the thrash this streak exists to name, so
            # progress now means the world moved: a revision change or at
            # least one causal event. When the event count is unknown the
            # tool's own proof is still accepted, because punishing silence
            # would invent thrash that did not happen.
            if events is None:
                progressed = changed or verified
            else:
                progressed = changed or events > 0
            self._no_progress_streak = 0 if progressed else self._no_progress_streak + 1

        if verified and status == "ok":
            self._append(
                self._established,
                f"{command} {action['aimed_at']}: {proof}",
                ESTABLISHED_CAP,
            )
        elif command == "attach" and status == "ok":
            identity = _window_identity(response)
            if identity:
                self._append(self._established, identity, ESTABLISHED_CAP)

        if outcome in UNCERTAIN_OUTCOMES:
            self._append(
                self._uncertain,
                f"{command} {action['aimed_at']}: {outcome}",
                UNCERTAIN_CAP,
            )

    @staticmethod
    def _append(entries: List[str], text: str, cap: int) -> None:
        """Append one bounded entry, keeping the most recent on overflow."""
        entry = _clip(text, ENTRY_MAX_CHARS)
        if entries and entries[-1] == entry:
            return
        entries.append(entry)
        if len(entries) > cap:
            del entries[0 : len(entries) - cap]

    def snapshot(self) -> Optional[Dict[str, Any]]:
        """Project the ledger, or ``None`` while no goal is declared."""
        if not self.armed:
            return None
        ledger: Dict[str, Any] = {
            "goal": self.goal,
            "calls_since_goal": self._calls,
        }
        if self._last_action is not None:
            ledger["last_action"] = dict(self._last_action)
        if self._established:
            ledger["established"] = list(self._established)
        if self._uncertain:
            ledger["unverified"] = list(self._uncertain)
        if self._no_progress_streak >= STUCK_THRESHOLD:
            # Naming this is the whole point: a driver cannot see its own
            # thrashing, and the session can. The advice is spent once, at
            # the call where the streak crosses the line: repeating ~230 B
            # of prose on every later call would buy nothing and the
            # payload budget has no slack for it.
            stuck: Dict[str, Any] = {
                "mutations_without_progress": self._no_progress_streak,
            }
            if self._no_progress_streak == STUCK_THRESHOLD:
                stuck["note"] = (
                    f"the last {self._no_progress_streak} mutations neither "
                    "changed the scene nor verified an outcome; re-observe, "
                    "or ask navigation_route for a route to the goal "
                    "instead of retrying this target"
                )
            ledger["stuck"] = stuck
        return ledger
