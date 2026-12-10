"""Observe/status/wait/find commands for the desktop session.

Methods here are mixed into ``DesktopSession`` (see ``src/session.py``);
all shared state lives on the session instance."""

from __future__ import annotations
import copy
import hashlib
import glob
import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from . import selector_memory
from .discover.linux import _common_ancestor_path
from .backends.linux.walk_index import WalkTreeIndex
from .events import apply_events_to_scene
from .observability import capture_state_bundle, load_targets
from .scene import (
    ancestor_path,
    appeared_nodes,
    build_scene_graph,
    check_expectations,
    collect_dialogs,
    route_choosers_through_their_attach,
    collect_popups,
    diff_scenes,
    resolve_query,
    scene_content,
    summarize_effects,
)
from .platform.contracts import AccessibilityInventoryError
from .script.schema import ScriptError
from .session_common import (
    _HISTORY_CAP,
    _CURRENT_WINDOW_UNAVAILABLE,
    _ownership_unproven,
    _current_window_ownership_gap,
    _empty_scene_delta,
    _expectation_effect_cap,
    _ownership_target_refusal_next,
    _project_response_events,
    _slug,
)
from .session_query import QueryMixin as _QueryMixin
from .sdk.deep_find import (
    DeepFindRefusal,
    FindBudget,
    RealizationPolicy,
    absent_relaxation_next,
    make_payload,
    merge_near_misses,
    near_misses,
    observed_identity,
    registered_population,
    registered_unrealized_state,
    OBSERVED_NAME_CAP,
    search_scene,
)
from .sdk.navigation_brief import (
    NavigationBriefError,
    NavigationBriefHistory,
    blocker_projection,
    current_page,
    owned_popup_read_scope,
    parse_navigation_brief_options,
    project_runtime_source,
    project_scene_landmarks,
    project_accessibility_blockers,
    project_transition,
    project_window,
    safe_label,
)
from .sdk.navigation_contract import LOCAL_NAVIGATION_SCOPES
from .sdk.navigation_target import (
    SemanticHandleRefusal,
    mint_semantic_handle,
    provider_scene_identity,
    portable_semantic_query,
    provider_snapshot_identity,
    revalidate_semantic_handle,
    router_source_identity,
    serving_runtime_sha256,
)
from .sdk.navigation_route import (
    NavigationRouteRefusal,
    propose_navigation_route,
)


# Event types a soft (states/bounds-only) splice span honestly reflects.
_SOFT_COVERED_TOKENS = ("selection-changed", "state-changed", "bounds-changed")
_COMPACT_WAIT_COLLECTION_CAP = 12
_COMPACT_CHANGED_TARGET_CAP = 4
# A wait that reads the window, where the application sends no events: how
# long what it shows must stand before it counts as still, however short a
# ``quiescence`` was asked for; the longest pause between two reads; and how
# many of the controls that appeared a reply names.
_WAIT_STILL_FLOOR = 0.5
_WAIT_READ_PAUSE_MAX = 2.0
_WAIT_APPEARED_SHOWN = 12


def _brief_attachment(
    windows: List[Dict[str, Any]], bound: Optional[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    """The window a brief names as the one the session is attached to.

    It is the bound window: its row among the known windows, else the bound
    window as the backend describes it. Only a session whose bound window
    has no identity to go by is given the known window that reads focused,
    else the first present one. That used to be the rule for every session,
    and where no window reads focused, as under Xvfb, a brief named a window
    a closed file dialog had left behind, and judged what blocks the window
    against that one.
    """
    if bound is not None:
        for window in windows:
            if window.get("identity") == bound.get("identity"):
                return copy.deepcopy(window)
        return copy.deepcopy(bound)
    for focused in (True, False):
        for window in windows:
            if window.get("present") and (window.get("focused") or not focused):
                return copy.deepcopy(window)
    return None


def _project_state_delta(
    state_delta: Dict[str, Any],
    verbosity: str,
) -> Dict[str, Any]:
    """Keep compact scene deltas bounded while preserving transition totals."""
    if verbosity == "full":
        return state_delta
    return {
        key: state_delta[key]
        for key in ("initial", "summary", "focus")
        if key in state_delta
    }


def _project_changed_targets(
    targets: Dict[str, Dict[str, Any]],
    changed_ids: set[str],
    emitted: Optional[Dict[str, str]] = None,
) -> tuple[Dict[str, Dict[str, Any]], int, bool, int]:
    """Return bounded action-ready target records for compact observations.

    A delta can mark a hundred targets changed while the cap affords four
    rows, and dict order hands those four slots to the same static window
    controls every time. When ``emitted`` is supplied, a row whose compact
    record is byte-identical to the one the agent already holds yields its
    slot to a row carrying new information; the count of such rows is
    reported so the delta total still adds up.
    """

    changed = [
        (target_id, target)
        for target_id, target in targets.items()
        if target_id in changed_ids
    ]
    eligible: list[tuple[str, Dict[str, Any], str]] = []
    unchanged = 0
    for target_id, target in changed:
        # ``parent_id`` is deliberately absent: an anonymous container's id
        # carries its walk ordinal (``tree:panel:450`` one capture,
        # ``tree:panel:128`` the next), so it is neither addressable nor
        # stable enough to compare. Structure comes from ancestor_path.
        compact = {
            key: target[key]
            for key in (
                "id",
                "label",
                "role",
                "bbox",
                "suggested_action",
                "refusal",
            )
            if key in target
        }
        state = target.get("state")
        if isinstance(state, dict):
            compact_state = {
                key: state[key]
                for key in (
                    "enabled",
                    "focused",
                    "selected",
                    "checked",
                    "expanded",
                    "offscreen",
                    "hidden",
                )
                if key in state
            }
            if compact_state:
                compact["state"] = compact_state
        digest = ""
        if emitted is not None:
            digest = hashlib.sha256(
                json.dumps(compact, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest()
            if emitted.get(target_id) == digest:
                unchanged += 1
                continue
        eligible.append((target_id, compact, digest))

    projected: Dict[str, Dict[str, Any]] = {}
    for target_id, compact, digest in eligible[:_COMPACT_CHANGED_TARGET_CAP]:
        projected[target_id] = compact
        if emitted is not None:
            emitted[target_id] = digest
    return (
        projected,
        len(changed),
        len(eligible) > _COMPACT_CHANGED_TARGET_CAP,
        unchanged,
    )


def _project_removed_targets(
    removed_ids: List[str],
) -> tuple[List[str], int, bool]:
    """Bound removed target ids in compact responses."""
    return (
        removed_ids[:_COMPACT_CHANGED_TARGET_CAP],
        len(removed_ids),
        len(removed_ids) > _COMPACT_CHANGED_TARGET_CAP,
    )


_COMPACT_OBSERVATION_FIELDS = (
    "status",
    "sequence",
    "timestamp",
    "window",
    "control_count",
    "ocr_count",
    "candidate_count",
    "proposal_count",
    "scene_summary",
    "dialogs",
    "popups",
    "state_delta",
    "modal_stack",
    "active_modal",
    "external_modals",
    "errors",
    "capture_refusal",
    "output",
    "screenshot",
    "screenshot_annotated",
    "brief",
    "candidates",
    "proposals",
    "scene",
    "state_delta_file",
    "popups",
    "popup_capture",
    "revision",
    "input_state",
    "observe_mode",
    "splice",
    "verbosity",
    "targets_total",
    "changed_targets",
    "changed_target_count",
    "changed_targets_truncated",
    "changed_targets_unchanged",
    "removed_targets",
    "removed_target_count",
    "removed_targets_truncated",
)


def _project_compact_observation(summary: Dict[str, Any]) -> Dict[str, Any]:
    """Return agent-facing state while retaining diagnostics in ``latest.json``.

    Compact observations carry transition truth, actionable target deltas, the
    exact active window, and artifact references.  Repeated window inventory,
    topology, capture diagnostics, timings, and event-journal
    health remain available through ``latest_state``, ``windows``,
    ``watch_status``, or a full observation instead of riding every response.
    """

    return {
        key: summary[key]
        for key in _COMPACT_OBSERVATION_FIELDS
        if key in summary
    }


def _project_wait_observation(
    observation: Dict[str, Any],
    verbosity: str,
) -> Dict[str, Any]:
    """Keep compact waits linked to artifacts without embedding a scene delta."""
    if verbosity == "full":
        return observation

    projected = {
        key: observation[key]
        for key in (
            "status",
            "sequence",
            "timestamp",
            "output",
            "screenshot",
            "scene",
            "state_delta_file",
            "revision",
            "snapshot_revision",
            "verbosity",
            "control_count",
            "ocr_count",
            "candidate_count",
            "proposal_count",
            "scene_summary",
            "dialogs",
            "popups",
            "capture_refusal",
        )
        if key in observation
    }
    state_delta = observation.get("state_delta")
    if isinstance(state_delta, dict):
        projected["state_delta"] = _project_state_delta(
            state_delta,
            verbosity,
        )
    incremental = observation.get("incremental")
    if isinstance(incremental, dict):
        projected["incremental"] = {
            key: incremental[key]
            for key in (
                "mode",
                "reason",
                "reasons",
                "since_revision",
                "splice",
                "splice_leftovers",
            )
            if key in incremental
        }
    return projected


def _project_wait_expectations(
    verdict: Optional[Dict[str, Any]],
    verbosity: str,
) -> Optional[Dict[str, Any]]:
    """Cap large control-id evidence lists in compact wait verdicts."""
    if verdict is None or verbosity == "full":
        return verdict

    projected = copy.deepcopy(verdict)
    for result in projected.get("results") or []:
        actual = result.get("actual")
        if isinstance(actual, list) and len(actual) > _COMPACT_WAIT_COLLECTION_CAP:
            result["actual"] = actual[:_COMPACT_WAIT_COLLECTION_CAP]
            result["actual_count"] = len(actual)
            result["actual_truncated"] = True
    return projected


# Clauses that read the scene as it stands. Every other clause asks whether
# something happened, which only a scene from before it can deny.
_STANDING_CLAUSES = ("focus", "state")


def _judged_from_a_later_scene(
    verdict: Dict[str, Any],
    expect: Dict[str, Any],
    *,
    since: int,
    held: int,
) -> Dict[str, Any]:
    """Withdraw the rows of ``verdict`` its scene was too new to settle.

    The wait asked what happened since revision ``since``, and the oldest
    scene the session still held stood at ``held``, after it: what happened
    in between is unseen. Seeing something of a kind happen settles its row
    either way, a clause naming it met and a ``null`` clause unmet. Seeing
    nothing settles neither, so such a row is answered as not judged.
    """
    results: List[Dict[str, Any]] = []
    for row in verdict.get("results") or []:
        key = str(row.get("expectation") or "").partition(": ")[0]
        seen = row.get("met") is (expect.get(key) is not None)
        if key not in expect or key in _STANDING_CLAUSES or row.get("met") is None or seen:
            results.append(row)
            continue
        results.append(
            {
                **row,
                "met": None,
                "unjudged": True,
                "reason": (
                    f"nothing of this kind since revision {held}, the oldest "
                    f"scene still held; between since_revision {since} and it, "
                    "not judged"
                ),
            }
        )
    if not any(row.get("unjudged") for row in results):
        return verdict
    return {
        **verdict,
        "expectations_met": (
            False if any(row.get("met") is False for row in results) else None
        ),
        "results": results,
        "note": (
            f"since_revision {since} is older than every scene this session "
            "still holds: a row marked unjudged was not settled; events lists "
            "what changed since"
        ),
    }


class ExportCompletion:
    """Filesystem completion probe for ``wait_for``'s ``export_completed`` key.

    A file counts as complete when it exists, its ``(path, size, mtime)``
    signature was identical on the last ``stable_polls`` consecutive probes,
    and its mtime is at least ``min_age`` seconds in the past. Filesystem
    writes emit no scene events, so completion is probed with one ``stat``
    per ``wait_for`` poll — no inotify, no new dependencies.

    The probe only trusts *correlated* candidates. By default the freshness
    cutoff is the most recent session action's start time; if there was no
    action, it is the time the wait was armed. A pre-existing stable file
    therefore cannot satisfy a new export wait, while a fast export that
    finished between ``act(observe=False)`` and ``wait_for`` still can.
    Explicit ``max_age`` replaces that cutoff for exports triggered outside
    the session (``max_age: 0`` means written after the wait was armed).

    ``spec`` is either a path string or a mapping with exactly one of
    ``path`` / ``glob`` plus optional ``stable_polls`` (default 2),
    ``min_age`` (default 0.5 s), and optional ``max_age``. The glob
    form tracks the newest matching file by mtime; a candidate switch
    resets the stability counter.
    """

    def __init__(self, spec: Any, *, not_before: Optional[float] = None) -> None:
        if isinstance(spec, str):
            spec = {"path": spec}
        if not isinstance(spec, dict):
            raise ScriptError(
                "export_completed requires a path string or an object"
            )
        self.path = str(spec.get("path") or "").strip() or None
        self.glob_pattern = str(spec.get("glob") or "").strip() or None
        if bool(self.path) == bool(self.glob_pattern):
            raise ScriptError(
                "export_completed requires exactly one of 'path' or 'glob'"
            )
        self.stable_polls = int(spec.get("stable_polls", 2))
        if self.stable_polls < 1:
            raise ScriptError("export_completed 'stable_polls' must be >= 1")
        self.min_age = float(spec.get("min_age", 0.5))
        if self.min_age < 0:
            raise ScriptError("export_completed 'min_age' must be >= 0")
        self.max_age: Optional[float] = None
        if "max_age" in spec:
            self.max_age = float(spec["max_age"])
            if self.max_age < 0:
                raise ScriptError("export_completed 'max_age' must be >= 0")
        self._armed_at_ns = time.time_ns()
        if self.max_age is not None:
            self._fresh_after_ns = self._armed_at_ns - int(
                self.max_age * 1_000_000_000
            )
            self.freshness_source = "max_age"
        elif not_before is not None:
            self._fresh_after_ns = int(float(not_before) * 1_000_000_000)
            self.freshness_source = "last_action"
        else:
            self._fresh_after_ns = self._armed_at_ns
            self.freshness_source = "wait_started"
        self._signature: Optional[tuple] = None  # (path, size, mtime)
        self._seen_stable = 0

    @property
    def spec_text(self) -> str:
        return self.path or self.glob_pattern or ""

    def _candidate(self) -> Optional[Path]:
        if self.path:
            candidate = Path(self.path).expanduser()
            return candidate if candidate.is_file() else None
        matches = [
            Path(match)
            for match in glob.glob(os.path.expanduser(self.glob_pattern))
            if Path(match).is_file()
        ]
        if not matches:
            return None
        return max(matches, key=lambda match: match.stat().st_mtime)

    def probe(self) -> Dict[str, Any]:
        """Stat the candidate once and report completion progress."""
        candidate = self._candidate()
        if candidate is None:
            self._signature = None
            self._seen_stable = 0
            return {
                "path": None,
                "size": None,
                "mtime_ns": None,
                "age": None,
                "seen_stable": 0,
                "stable_polls": self.stable_polls,
                "freshness_source": self.freshness_source,
                "satisfied": False,
            }
        try:
            stat = candidate.stat()
        except OSError:
            self._signature = None
            self._seen_stable = 0
            return {
                "path": str(candidate),
                "size": None,
                "mtime_ns": None,
                "age": None,
                "seen_stable": 0,
                "stable_polls": self.stable_polls,
                "freshness_source": self.freshness_source,
                "satisfied": False,
            }
        size = stat.st_size
        age = max(0.0, time.time() - stat.st_mtime)
        signature = (str(candidate), size, stat.st_mtime_ns)
        if signature == self._signature:
            self._seen_stable += 1
        else:
            self._signature = signature
            self._seen_stable = 1
        fresh = stat.st_mtime_ns >= self._fresh_after_ns
        if not fresh:
            # A leftover from before the wait: it proves nothing until it
            # is rewritten and its mtime moves past the freshness cutoff.
            self._seen_stable = 0
        return {
            "path": str(candidate),
            "size": size,
            "mtime_ns": stat.st_mtime_ns,
            "age": round(age, 3),
            "fresh": fresh,
            "freshness_source": self.freshness_source,
            "seen_stable": self._seen_stable,
            "stable_polls": self.stable_polls,
            "satisfied": bool(
                fresh
                and self._seen_stable >= self.stable_polls
                and age >= self.min_age
            ),
        }


def _bbox_within(inner: Dict[str, Any], outer: Dict[str, Any], tolerance: int = 4) -> bool:
    """True when ``inner`` sits inside ``outer`` (screen coords, px tolerance)."""
    try:
        return (
            int(inner.get("left", 0)) >= int(outer.get("left", 0)) - tolerance
            and int(inner.get("top", 0)) >= int(outer.get("top", 0)) - tolerance
            and int(inner.get("right", 0)) <= int(outer.get("right", 0)) + tolerance
            and int(inner.get("bottom", 0)) <= int(outer.get("bottom", 0)) + tolerance
        )
    except (TypeError, ValueError, AttributeError):
        return False


def _uncovered_events(
    events: List[Dict[str, Any]],
    spans: List[Dict[str, Any]],
    started_revision: int,
) -> List[Dict[str, Any]]:
    """Pending events not reflected by the splice spans.

    Hard spans reflect every event type for their area; soft spans reflect
    selection/state/bounds changes only. Events newer than the splice's
    start revision are never dropped — the walk may predate them.
    """
    leftovers: List[Dict[str, Any]] = []
    for event in events:
        if int(event.get("revision") or 0) > started_revision:
            leftovers.append(event)
            continue
        bbox = event.get("dirty_region") or (event.get("target") or {}).get("bbox")
        event_type = str(event.get("type") or "")
        covered = False
        if bbox:
            for span in spans:
                span_bbox = span.get("bbox")
                if not span_bbox or not _bbox_within(bbox, span_bbox):
                    continue
                if span.get("mode") == "hard" or any(
                    token in event_type for token in _SOFT_COVERED_TOKENS
                ):
                    covered = True
                    break
        if not covered:
            leftovers.append(event)
    return leftovers


#: Character cap on find's per-match full-text read (``read_text`` true):
#: the read answers "what does this document say", not "ship me the buffer".
FIND_TEXT_READ_CAP = 16_384


def _external_dialog_identity(modal: Mapping[str, Any]) -> tuple:
    """One external dialog's identity: its process and frame address."""
    attach = modal.get("attach") or {}
    return (modal.get("pid"), attach.get("atspi_root", 0), tuple(attach.get("atspi_path", [0])))


def _match_text_read(self: Any, node_id: Any, row: Mapping[str, Any]) -> Dict[str, Any]:
    """One match's full text through the provider's Text interface, capped.

    A read like any other: no grant, no focus, no input. It is addressed by
    the node's own selector, so a moved or replaced control reads nothing
    rather than a neighbour's text, and a match outside the attached window
    says so instead of reading a window this session does not hold."""
    node = ((getattr(self, "scene", None) or {}).get("nodes") or {}).get(str(node_id))
    if not isinstance(node, Mapping):
        return {"text_error": "match is not in the retained scene; re-observe"}
    window = row.get("window") if isinstance(row, Mapping) else None
    identity = window.get("identity") if isinstance(window, Mapping) else None
    if isinstance(identity, Mapping):
        current_raw = self._current_window()
        projected = project_window(
            current_raw, platform=self._navigation_brief_platform()
        )
        if projected is not None and identity != self._deep_find_window_identity(projected):
            return {"text_error": "match is in another window; attach that window to read its text"}
    selector: Dict[str, Any] = {}
    for key in ("automation_id", "role", "atspi_root_index", "atspi_index_path"):
        value = node.get(key)
        if value is not None and value != "":
            selector[key] = copy.deepcopy(value)
    if "atspi_index_path" not in selector:
        name = node.get("name")
        if isinstance(name, str) and name:
            selector["name"] = name
    if not selector:
        return {"text_error": "match carries no address a read can resolve"}
    try:
        state = self.backend.get_control_state(max_chars=FIND_TEXT_READ_CAP, **selector)
    except Exception as exc:
        return {"text_error": f"the provider refused the read: {exc}"}
    if not isinstance(state, Mapping):
        return {"text_error": "no control at the match's current address; re-observe"}
    if "text" not in state:
        return {"text": None, "text_error": "this control exposes no readable text"}
    read: Dict[str, Any] = {"text": state.get("text")}
    if state.get("text_total") is not None:
        read["text_total"] = state["text_total"]
    if state.get("text_truncated") is not None:
        read["text_truncated"] = bool(state["text_truncated"])
    return read


def _match_whole_name(self: Any, node_id: Any) -> Dict[str, Any]:
    """The match's name whole, where ``observed.name`` cut it.

    A row of a grid can carry its whole line as its name and no text of its
    own. VulcansTrace Linux Edition's finding rows run to 245 characters,
    and the cut fell before the severity in one grid and before the
    description in the other, so no call could read a finding whole."""
    node = ((getattr(self, "scene", None) or {}).get("nodes") or {}).get(str(node_id))
    name = node.get("name") if isinstance(node, Mapping) else None
    whole = safe_label(name, cap=FIND_TEXT_READ_CAP)
    if whole is None or whole == safe_label(name, cap=OBSERVED_NAME_CAP):
        return {}
    return {"full_name": whole}


def _edit_control_next(
    scene: Any,
    matches: List[Dict[str, Any]],
    query: Mapping[str, Any],
    scope: str,
    fresh: bool,
    read_text: bool,
    blocking: bool,
) -> Optional[Dict[str, Any]]:
    """Point a find that met only labels at the window's one edit control.

    Role ``text`` is static text, AT-SPI's ``label``; a document is an
    ``edit``, AT-SPI's own ``text``. In GNOME Text Editor
    ``find {role: "text", read_text: true}`` matched the header bar's labels,
    "Open" and the file name, never the document: 11 of 30 DeepSeek
    save-copy runs spent a call there and then guessed again. A plain
    ``find {role: "text"}`` met the same labels first in all fifteen DeepSeek
    dialog-recovery runs, and one reported the file-name label's ancestor
    chain as the text area's. When no match is an edit and the window holds
    exactly one on screen, that one is the control they wanted; a plain
    find's answer names its ``node_id``, which ``ancestor_path`` and a
    ``type`` target take. A plain find for anything but role ``text`` alone
    is a search for that control, label or not, and is not redirected; nor
    is one behind a blocking modal, whose labels are what it came to read.
    """
    if not isinstance(scene, Mapping) or query.get("role") == "edit":
        return None
    if any((row.get("observed") or {}).get("role") == "edit" for row in matches):
        return None
    if not read_text and (
        blocking
        or scope != "current_window"
        or set(query) - {"role", "index"}
        or str(query.get("role") or "").casefold() != "text"
        or not matches
        or any((row.get("observed") or {}).get("role") != "text" for row in matches)
    ):
        return None
    edits = search_scene(
        scene=scene,
        query={"role": "edit"},
        mint_handle=lambda _query, _node_id: None,
        return_handle=False,
        blocked=False,
        other_window=False,
    )
    rows = [row for row in edits.get("matches") or [] if not row.get("outranked")]
    if len(rows) != 1 or rows[0].get("state") != "visible":
        return None
    arguments: Dict[str, Any] = {
        "query": {"role": "edit"},
        "scope": scope,
        "fresh": fresh,
        "return_handle": True,
        "realization": {"enabled": False},
    }
    if read_text:
        return {
            "command": "find",
            "arguments": {**arguments, "read_text": True},
            "reason": "No match holds editable text; this window's one edit control does.",
        }
    return {
        "command": "find",
        "arguments": arguments,
        "reason": (
            "Every match is a label (role text is static text); this window's "
            f"editable text is its one edit control, node_id {rows[0]['node_id']}."
        ),
    }


class SessionObserveMixin(_QueryMixin):
    """Mixin for ``DesktopSession``; shared state lives on the session instance."""
    _navigation_runtime_source: Dict[str, Any]
    _navigation_brief_history: NavigationBriefHistory

    def observe(
        self,
        *,
        label: str = "observe",
        verbosity: Optional[str] = None,
        since_revision: Optional[int] = None,
        resync: bool = True,
        _controls_override: Optional[Dict[str, Any]] = None,
        visuals: Optional[List[str]] = None,
        skip_ocr: bool = False,
    ) -> Dict[str, Any]:
        """Capture a numbered state bundle and return its machine summary.

        ``verbosity`` overrides the session default for this response:
        ``compact`` replaces the full target map with delta-filtered views,
        ``full`` returns every target.
        """
        _pre_t0 = time.monotonic()
        self._ensure_event_stream()
        self.invalidate_external_modals_cache()
        _pre_t1 = time.monotonic()
        if visuals is not None:
            if not isinstance(visuals, list) or not all(
                isinstance(path, str) and path.strip() for path in visuals
            ):
                raise ScriptError(
                    "observe visuals must be an array of non-empty template paths"
                )
            self.visuals = [str(path) for path in visuals]
        active_visuals = list(self.visuals)
        if since_revision is not None and not active_visuals:
            return self._observe_since(
                int(since_revision),
                label=label,
                verbosity=verbosity,
                resync=bool(resync),
            )
        level = self._resolve_verbosity(verbosity)
        pre_capture_revision = self.event_journal.revision
        # List the window inventory once per observe: _sync_active_window,
        windows_inventory: Optional[List[Dict[str, Any]]] = None
        _pre_t2 = time.monotonic()
        _inv_ttl = float(os.environ.get("VTCU_WINDOWS_INVENTORY_TTL_S", "1.0"))
        _inv_fresh = (
            not getattr(self, "_windows_inventory_locked", False)
            and self._windows_inventory_cache is not None
            and (time.monotonic() - self._windows_inventory_ts) <= _inv_ttl
        )
        if _inv_fresh:
            windows_inventory = self._windows_inventory_cache
        else:
            list_windows_fn = getattr(self.backend, "list_windows", None)
            if callable(list_windows_fn):
                try:
                    listed = list_windows_fn()
                    if isinstance(listed, list):
                        windows_inventory = listed
                except Exception:
                    windows_inventory = None
            self._windows_inventory_cache = windows_inventory
            self._windows_inventory_ts = time.monotonic()
        _pre_t3 = time.monotonic()
        switched = self._sync_active_window(windows=windows_inventory)
        # Synchronization may observe; it never authorizes. Whatever surface
        # it left, the exact binding must be live and the surface proven its
        # own before a capture or accessibility read is attributed to it.
        require_exact = getattr(self, "_require_exact_surface", None)
        if callable(require_exact):
            require_exact()
        _pre_t4 = time.monotonic()
        if switched:
            # A switch means the inventory's focus flags are now stale for
            # our window; the next observe must not reuse this snapshot.
            self._windows_inventory_ts = 0.0
        # The attached window's inventory entry spares the bundle its own
        # get_window_info probe chain; after a switch the entry's focus
        # flags are stale, so the bundle describes it live instead.
        window_override: Optional[Dict[str, Any]] = None
        if not switched and windows_inventory is not None:
            handle = (
                getattr(self.backend, "_window_id", None)
                or getattr(self.backend, "window_id", None)
            )
            if handle is not None:
                window_override = next(
                    (
                        entry
                        for entry in windows_inventory
                        if str(entry.get("window_id")) == str(handle)
                    ),
                    None,
                )
        sequence = self.observation_count
        self.observation_count += 1
        out_dir = self.output / f"{sequence:04d}_{_slug(label)}"
        _pre_t5 = time.monotonic()
        # Probe topology before capture/tree reuse. If scale, rotation, output
        # placement, or generation changed, the guard clears coordinate caches
        # before this observation is constructed.
        self._update_topology_guard()
        _pre_t6 = time.monotonic()
        bundle = capture_state_bundle(
            self.backend,
            out_dir,
            windows_override=None if switched else windows_inventory,
            window_override=window_override,
            visuals=active_visuals,
            recent_actions=self.executor._recent_actions,
            previous_scene=self.scene,
            min_ocr_confidence=self.min_ocr_confidence,
            annotate=self.annotate,
            controls_override=_controls_override,
            skip_ocr=skip_ocr,
            verbosity=level,
        )
        # Windows capture performs its own fresh capture-bound probe. Consume
        # it only when it actually advanced beyond the pre-capture guard.
        broker = getattr(self.backend, "_capture_broker", None)
        captured_model = getattr(broker, "display_model", None)
        guarded_model = self._topology_guard.model
        if captured_model is not None and (
            guarded_model is None
            or captured_model.topology_generation
            != guarded_model.topology_generation
            or captured_model.topology_fingerprint
            != guarded_model.topology_fingerprint
        ):
            self._update_topology_guard()
        # Observe-tail instrumentation (batch 4 item O): attribute the
        # post-bundle stretch so outside-bundle cost is measured, not guessed.
        post0 = time.monotonic()
        # Remember the frame this observation's proposals were
        # computed from; proposal-driven actions are gated against it.
        _proposals = bundle.get("proposals") or {}
        if _proposals.get("frame_sha256"):
            self._last_frame_sha256 = _proposals["frame_sha256"]
        capture_authority = bundle.get("capture")
        self._last_capture_authority = (
            dict(capture_authority)
            if isinstance(capture_authority, dict)
            else None
        )
        # The next find states whether this lane's text search
        # reached the screen (OCR ran) or only the accessibility tree.
        if skip_ocr:
            self._last_ocr_error = "ocr_skipped"
        else:
            ocr_error = (bundle.get("errors") or {}).get("ocr")
            self._last_ocr_error = str(ocr_error) if ocr_error else None
        # The snapshot is synchronized at the *post*-capture revision: events
        # ingested during the (multi-second) capture are represented by this
        # scene and must never be re-applied on top of it.
        capture_revision = self.event_journal.revision
        self.scene = bundle.get("scene") or self.scene
        self._remember_published_shortcuts(self.scene)
        tree_status = bundle.get("tree_status")
        self._navigation_provider_status = (
            copy.deepcopy(tree_status)
            if isinstance(tree_status, dict)
            else {}
        )
        if bundle.get("controls"):
            # Retained baseline for subtree-splice resyncs.
            self._last_controls = bundle["controls"]
        self.latest_observation = out_dir
        self._remember_window(bundle.get("window") or {})
        self._reconcile_windows(bundle.get("windows") or [])

        targets: Dict[str, Dict[str, Any]] = {}
        try:
            targets = load_targets(out_dir)
        except Exception:
            pass
        post_targets_ms = round((time.monotonic() - post0) * 1000.0, 1)

        summary = {
            "status": "ok",
            "sequence": sequence,
            "timestamp": bundle.get("timestamp"),
            "window": bundle.get("window") or {},
            "windows": bundle.get("windows") or [],
            "control_count": bundle.get("control_count", 0),
            "ocr_count": bundle.get("ocr_count", 0),
            "candidate_count": bundle.get("candidate_count", 0),
            "proposal_count": bundle.get("proposal_count", 0),
            "targets": targets,
            "scene_summary": bundle.get("scene_summary") or {},
            "dialogs": self._collected_dialogs(),
            "popups": collect_popups(self.scene),
            "state_delta": bundle.get("state_delta") or {},
            "modal_stack": self.modal_stack(),
            "errors": bundle.get("errors") or {},
            "capture_timing": bundle.get("timing") or {},
            "tree_cache": bundle.get("tree_cache") or {},
            "capture": bundle.get("capture") or {},
            "topology": self._topology_guard.status(),
            "output": str(out_dir),
            "screenshot": str(out_dir / "screenshot.png"),
            "screenshot_annotated": str(out_dir / "screenshot_annotated.png"),
            "brief": str(out_dir / "AGENT_BRIEF.md"),
            "candidates": str(out_dir / "candidates.json"),
            "proposals": str(out_dir / "proposals.json"),
            "scene": str(out_dir / "scene.json"),
            "state_delta_file": str(out_dir / "state_delta.json"),
            "revision": capture_revision,
            "input_state": self._refresh_input_state(),
        }
        if bundle.get("capture_refusal"):
            summary["capture_refusal"] = bundle["capture_refusal"]
            summary.pop("screenshot", None)
            summary.pop("screenshot_annotated", None)
        popup_capture = self._capture_popup_evidence(
            out_dir,
            window=bundle.get("window") or {},
            popups=summary["popups"],
        )
        if popup_capture is not None:
            summary["popup_capture"] = popup_capture
        active_modal = self._active_external_modal()
        if active_modal is not None:
            summary["active_modal"] = active_modal
            summary["external_modals"] = [active_modal]
        if since_revision is not None and active_visuals:
            # Incremental observe cannot splice retained vision templates,
            # so the caller's revision tracking was bypassed for a full
            # capture — say so explicitly.
            summary["observe_mode"] = "full_for_visuals"
        if bundle.get("splice"):
            summary["splice"] = bundle["splice"]
        if level == "compact":
            delta = summary["state_delta"]
            changed_ids = set(delta.get("added") or []) | set(
                (delta.get("changed") or {}).keys()
            )
            (
                changed_targets,
                changed_target_count,
                changed_targets_truncated,
                changed_targets_unchanged,
            ) = _project_changed_targets(
                targets, changed_ids, self._emitted_compact_targets
            )
            summary.pop("targets")
            summary["verbosity"] = "compact"
            summary["targets_total"] = len(targets)
            summary["changed_targets"] = changed_targets
            summary["changed_target_count"] = changed_target_count
            summary["changed_targets_truncated"] = changed_targets_truncated
            if changed_targets_unchanged:
                summary["changed_targets_unchanged"] = changed_targets_unchanged
            removed_ids = [
                target_id
                for target_id in (delta.get("removed") or [])
                if target_id in self._previous_targets
            ]
            (
                summary["removed_targets"],
                summary["removed_target_count"],
                summary["removed_targets_truncated"],
            ) = _project_removed_targets(removed_ids)
            summary["state_delta"] = _project_state_delta(delta, level)
        else:
            summary["verbosity"] = "full"
        post_summary_ms = round((time.monotonic() - post0) * 1000.0, 1)
        self._previous_targets = targets
        self._scene_revision = capture_revision
        self._mutation_scene_dirty = False
        self._topology_guard.clear_stale()
        self.event_journal.mark_snapshot(capture_revision)
        if capture_revision > pre_capture_revision:
            # A structural event that landed mid-capture may post-date the
            # tree walk for its subtree; keep the honest resync signal for
            # those instead of silently clearing it via mark_snapshot.
            in_flight = self.event_journal.read(pre_capture_revision)
            for event in in_flight.get("events") or []:
                if event.get("structural"):
                    self.event_journal.require_resync(
                        f"structural event during capture: {event.get('type')}"
                    )
        summary["pre_timing"] = {
            "event_stream_ms": round((_pre_t1 - _pre_t0) * 1000.0, 1),
            "list_windows_ms": round((_pre_t3 - _pre_t2) * 1000.0, 1),
            "sync_active_ms": round((_pre_t4 - _pre_t3) * 1000.0, 1),
            "topology_ms": round((_pre_t6 - _pre_t5) * 1000.0, 1),
        }
        summary["post_timing"] = {
            "post_targets_ms": post_targets_ms,
            "post_summary_ms": post_summary_ms,
            "post_journal_ms": round((time.monotonic() - post0) * 1000.0, 1),
            "post_total_ms": round((time.monotonic() - post0) * 1000.0, 1),
        }
        summary["event_stream"] = self.event_journal.health()
        (self.output / "latest.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        self._latest_state_marker = {  # type: ignore[attr-defined]
            "output": str(out_dir.expanduser().resolve()),
            "revision": capture_revision,
        }
        return (
            _project_compact_observation(summary)
            if level == "compact"
            else summary
        )


    def _capture_popup_evidence(
        self,
        out_dir: Path,
        *,
        window: Dict[str, Any],
        popups: Any,
    ) -> Optional[Dict[str, Any]]:
        """Attempt receipt-gated popup pixels for this observation.

        No popups → ``None`` (no claim, no noise). Multiple simultaneous
        popups → an explicit ``popup_ambiguous`` refusal: capture targets
        one exact surface, and picking "first" would invent ownership.
        A single popup is captured only behind a strict native association
        receipt; every other refusal is recorded as
        ``popup_capture_refused`` truth instead of pixels.
        """
        from .session_popup_capture import (
            PopupCaptureRefusal,
            refusal_summary,
        )

        # Every new observation replaces the previous one: a retained
        # popup-selection authority (and its capture_id) from an older
        # observation is disposed here, before any early return.
        self._dispose_popup_selection("observation_replaced")

        if not isinstance(popups, list) or not popups:
            return None
        if len(popups) > 1:
            refusal = PopupCaptureRefusal(
                "popup_ambiguous",
                "multiple semantic popups are open; refusing to pick one "
                f"for capture ({len(popups)} candidates)",
            )
            return refusal_summary(
                refusal,
                node_id=", ".join(
                    str(row.get("node_id"))
                    for row in popups[:4]
                    if isinstance(row, dict) and row.get("node_id")
                ),
            )
        popup = popups[0]
        popup_node_id = (
            str(popup.get("node_id")) if isinstance(popup, dict) else None
        )
        parent_window_id = window.get("window_id")
        if parent_window_id in (None, "", "0"):
            refusal = PopupCaptureRefusal(
                "parent_identity_unavailable",
                "attached window has no native id; popup capture refused",
            )
            return refusal_summary(refusal, popup_node_id)
        from .session_popup_capture import capture_owned_popup

        outcome = capture_owned_popup(
            self.backend,
            parent_window_id=parent_window_id,
            popup_node_id=popup_node_id,
            binding_generation=getattr(self.backend, "window_generation", 0),
        )
        projection = outcome.to_summary()
        if outcome.ok and outcome.image is not None:
            try:
                import cv2

                image_path = out_dir / "popup.png"
                if not cv2.imwrite(str(image_path), outcome.image):
                    raise RuntimeError("cv2.imwrite returned False")
                projection["files"] = {"popup_image": str(image_path)}
            except Exception as exc:
                # Pixels exist but cannot be persisted: say so, never
                # substitute the parent screenshot for the popup image.
                projection["status"] = "refused"
                projection["limitations"] = [
                    {
                        "code": "popup_capture_refused",
                        "reason": "popup_image_write_failed",
                        "message": f"popup captured but not persisted: {exc}",
                    }
                ]
        if projection.get("status") == "ok" and projection.get("files"):
            # Pixels persisted: arm the native single-click authority so a
            # popup-local visual selection is possible. No token is
            # advertised when the native slice cannot safely arm — the
            # image stays read-only evidence.
            try:
                capture_id = self._install_popup_selection(
                    outcome,
                    parent_window_id=parent_window_id,
                    popup_node_id=popup_node_id,
                )
                projection["capture_id"] = capture_id
            except Exception as exc:
                projection.setdefault("limitations", []).append(
                    {
                        "code": "popup_selection_unavailable",
                        "reason": getattr(exc, "code", "arming_failed"),
                        "message": (
                            "popup pixels remain read-only; native click authority "
                            f"could not be armed: {exc}"
                        ),
                    }
                )
        return projection


    def _try_splice_controls(
        self, pending_events: List[Dict[str, Any]]
    ) -> Optional[Dict[str, Any]]:
        """Re-walk only event-named subtrees, spliced into the baseline.

        Returns ``{"override", "spans", "started_revision", "meta"}`` for a
        spliced resync, or ``None`` when any honesty check fails — the
        caller then performs a full observe exactly as before. Hard spans
        (``children-changed``/``window:``) replace their DFS span with a
        fresh subtree walk; soft spans (``selection-changed``) re-read
        states/bounds only and must match the baseline structure exactly.
        """
        if os.environ.get("VT_SPLICE", "1") == "0":
            return None
        if not self._last_controls:
            return None
        tree_status = getattr(self.backend, "_last_tree_status", None)
        if isinstance(tree_status, dict) and int(
            tree_status.get("registrations") or 1
        ) > 1:
            # Multiple AT-SPI registrations under one pid (e.g. Avalonia's
            # managed file chooser): event index paths are relative to
            # their own registration root and collide across roots, so no
            # splice can be addressed honestly — take a full walk.
            return None
        snapshot_subtree = getattr(self.backend, "snapshot_subtree", None)
        snapshot_refresh = getattr(self.backend, "snapshot_subtree_refresh", None)
        if snapshot_subtree is None:
            return None

        hard_paths: List[tuple] = []
        soft_paths: List[tuple] = []
        for event in pending_events:
            if not event.get("structural"):
                continue
            path = (event.get("payload") or {}).get("path")
            if not isinstance(path, list) or not path:
                # A structural event without a captured path cannot be
                # addressed; no splice can honestly cover it.
                return None
            event_type = str(event.get("type") or "").casefold()
            index_path = tuple(int(i) for i in path)
            if "selection-changed" in event_type:
                soft_paths.append(index_path)
            else:
                hard_paths.append(index_path)
        if not hard_paths and not soft_paths:
            return None

        controls = list(self._last_controls)
        spans: List[Dict[str, Any]] = []
        started_revision = self.event_journal.revision
        started = time.monotonic()
        walk_ms = 0.0

        def _controls_index(current: List[Dict[str, Any]]) -> Optional[WalkTreeIndex]:
            """Hierarchical span index over the DFS control list.

            Replaces the old depth-scanning span derivation. A scene list
            with multiple depth-0 roots cannot be addressed honestly (the
            legacy depth-scan collided their paths silently), so splice
            refuses and the caller falls back to a full observe.
            """
            built = WalkTreeIndex.from_depth_sequence(
                [
                    (
                        ctrl.get("depth"),
                        str(ctrl.get("role") or ""),
                        str(ctrl.get("name") or ""),
                        str(ctrl.get("automation_id") or ctrl.get("auto_id") or ""),
                    )
                    for ctrl in current
                ],
                generation=0,
                revision=int(getattr(self.event_journal, "revision", -1) or -1),
            )
            roots = built.roots()
            if len(roots) != 1:
                return None
            return built

        if hard_paths:
            ancestor = _common_ancestor_path(hard_paths)
            if not ancestor:
                return None
            controls_index = _controls_index(controls)
            if controls_index is None:
                return None
            root_path = controls_index.roots()[0].index_path
            start = controls_index.position_of_path(root_path + ancestor)
            if start is None:
                return None
            start, end = controls_index.subtree_span(start)
            if end - start > 0.7 * len(controls):
                return None
            phase = time.monotonic()
            try:
                new_span = snapshot_subtree(list(ancestor))
            except Exception:
                return None
            if not new_span:
                return None
            baseline_root = controls[start]
            if str(new_span[0].get("role") or "") != str(
                baseline_root.get("role") or ""
            ):
                return None
            baseline_name = str(baseline_root.get("name") or "")
            if baseline_name and str(new_span[0].get("name") or "") != baseline_name:
                return None
            new_span[0]["parent_id"] = baseline_root.get("parent_id")
            controls[start:end] = list(new_span)
            walk_ms += (time.monotonic() - phase) * 1000.0
            spans.append({
                "path": list(ancestor),
                "mode": "hard",
                "bbox": new_span[0].get("bbox") or None,
                "old_span": end - start,
                "new_span": len(new_span),
            })

        for path in dict.fromkeys(soft_paths):
            if any(
                span["mode"] == "hard"
                and path[: len(span["path"])] == tuple(span["path"])
                for span in spans
            ):
                continue  # already covered by the fresh hard walk
            if snapshot_refresh is None:
                # The backend cannot re-read states; a selection change
                # cannot be covered honestly.
                return None
            # Indices may have shifted under the hard splice.
            controls_index = _controls_index(controls)
            if controls_index is None:
                return None
            root_path = controls_index.roots()[0].index_path
            start = controls_index.position_of_path(root_path + path)
            if start is None:
                return None
            start, end = controls_index.subtree_span(start)
            phase = time.monotonic()
            try:
                updated = snapshot_refresh(
                    list(path), [dict(ctrl) for ctrl in controls[start:end]]
                )
            except Exception:
                return None
            if not updated:
                return None
            controls[start:end] = list(updated)
            walk_ms += (time.monotonic() - phase) * 1000.0
            spans.append({
                "path": list(path),
                "mode": "soft",
                "bbox": updated[0].get("bbox") or None,
                "old_span": end - start,
                "new_span": len(updated),
            })

        meta = {
            "spans": spans,
            "walk_ms": round(walk_ms, 1),
            "controls": len(controls),
            "elapsed_ms": round((time.monotonic() - started) * 1000.0, 1),
        }
        return {
            "override": {"controls": controls, "meta": meta},
            "spans": spans,
            "started_revision": started_revision,
            "meta": meta,
        }

    def _resync_observe(
        self,
        *,
        label: str,
        verbosity: Optional[str],
        pending_events: List[Dict[str, Any]],
        allow_splice: bool = True,
    ) -> Dict[str, Any]:
        """Full observe for a resync, splicing changed subtrees when honest.

        Without a usable splice this is exactly a plain full observe. With
        one, leftover events the spans do not cover are patched onto the
        fresh scene; a patch refusal raises ``require_resync`` so the next
        observe goes full instead of guessing.
        """
        splice = None
        if (
            allow_splice
            and any(e.get("structural") for e in pending_events)
            and not any(e.get("wake_only") for e in pending_events)
        ):
            splice = self._try_splice_controls(pending_events)
        if splice is None:
            return self.observe(label=label, verbosity=verbosity)
        pre_scene = copy.deepcopy(self.scene)
        full = self.observe(
            label=label,
            verbosity=verbosity,
            _controls_override=splice["override"],
        )
        leftovers = _uncovered_events(
            pending_events, splice["spans"], splice["started_revision"]
        )
        if leftovers:
            applied = apply_events_to_scene(
                self.scene, self._previous_targets, leftovers
            )
            if applied["resync_required"]:
                for reason in applied["reasons"]:
                    self.event_journal.require_resync(reason)
            else:
                self.scene = applied["scene"]
                self._previous_targets = applied["targets"]
                full["state_delta"] = diff_scenes(pre_scene, self.scene)
                full["scene_summary"] = self.scene.get("summary") or {}
        full["splice_leftovers"] = len(leftovers)
        return full

    def _observe_since(
        self,
        since_revision: int,
        *,
        label: str,
        verbosity: Optional[str],
        resync: bool,
    ) -> Dict[str, Any]:
        """Return a cheap semantic patch, or safely fall back to full observe."""
        started = time.monotonic()

        def _record(mode: str, **kwargs: Any) -> None:
            self.event_journal.record_incremental(
                mode,
                elapsed_ms=(time.monotonic() - started) * 1000.0,
                **kwargs,
            )

        level = self._resolve_verbosity(verbosity)
        if since_revision < 0:
            raise ScriptError("since_revision must be non-negative")
        current_revision = self.event_journal.revision
        if since_revision > current_revision:
            raise ScriptError(
                f"since_revision {since_revision} exceeds current revision "
                f"{current_revision}"
            )
        client_events = self.event_journal.read(since_revision)
        response_events, response_events_truncated = _project_response_events(
            client_events.get("events") or [],
            level,
        )
        pending = self.event_journal.read(self._scene_revision)
        current_revision = max(
            current_revision,
            int(client_events.get("revision", current_revision)),
            int(pending.get("revision", current_revision)),
        )
        if self.scene is None:
            if not resync:
                _record("resync", reasons=["session has no baseline scene"])
                return self._resync_required_result(
                    since_revision, ["session has no baseline scene"]
                )
            full = self.observe(label=label, verbosity=verbosity)
            full["incremental"] = {
                "mode": "resync",
                "reason": "session has no baseline scene",
                "since_revision": since_revision,
            }
            _record("resync", reasons=["session has no baseline scene"])
            return full

        reasons = list(pending.get("resync_reasons") or [])
        if pending.get("gap"):
            reasons.append("event journal gap")
        if pending.get("resync_required") and not reasons:
            reasons.append("event stream requested resynchronization")
        if reasons:
            if not resync:
                _record("resync", reasons=list(dict.fromkeys(reasons)))
                return self._resync_required_result(since_revision, reasons)
            full = self._resync_observe(
                label=label,
                verbosity=verbosity,
                pending_events=pending.get("events") or [],
                allow_splice=not pending.get("gap"),
            )
            full["incremental"] = {
                "mode": "resync",
                "reasons": list(dict.fromkeys(reasons)),
                "since_revision": since_revision,
                "events": response_events,
                "events_truncated": response_events_truncated,
            }
            if full.get("splice"):
                full["incremental"]["splice"] = full["splice"]
                full["incremental"]["splice_leftovers"] = full.get(
                    "splice_leftovers", 0
                )
            _record("resync", reasons=list(dict.fromkeys(reasons)))
            return full

        events = pending.get("events") or []
        if not events:
            if self._mutation_scene_dirty:
                # An applied input without a native event is not evidence of
                # stasis. Avalonia can omit events for navigation, command, and
                # virtualization transitions, so reconcile with a real walk.
                reason = "action produced no native accessibility event"
                if not resync:
                    _record("resync", reasons=[reason])
                    return self._resync_required_result(
                        since_revision, [reason]
                    )
                full = self.observe(label=label, verbosity=verbosity)
                full["incremental"] = {
                    "mode": "resync",
                    "reason": reason,
                    "since_revision": since_revision,
                }
                _record("resync", reasons=[reason])
                return full
            if not self.event_journal.health().get("active"):
                # Without a native event stream an empty journal proves
                # nothing: only report stasis after a real observation.
                if not resync:
                    _record(
                        "resync", reasons=["no native event stream available"]
                    )
                    return self._resync_required_result(
                        since_revision, ["no native event stream available"]
                    )
                full = self.observe(label=label, verbosity=verbosity)
                full["incremental"] = {
                    "mode": "resync",
                    "reason": "no native event stream available",
                    "since_revision": since_revision,
                }
                _record("resync", reasons=["no native event stream available"])
                return full
            _record("unchanged")
            return {
                "status": "unchanged",
                "incremental": {"mode": "unchanged"},
                "since_revision": since_revision,
                "revision": current_revision,
                "snapshot_revision": self._scene_revision,
                "events": response_events,
                "event_count": client_events.get("count", 0),
                "events_truncated": response_events_truncated,
                "scene_summary": (self.scene or {}).get("summary") or {},
                "state_delta": _empty_scene_delta(),
                "event_stream": self.event_journal.health(),
            }

        applied = apply_events_to_scene(
            self.scene, self._previous_targets, events
        )
        if applied["resync_required"]:
            for reason in applied["reasons"]:
                self.event_journal.require_resync(reason)
            if not resync:
                _record("resync", reasons=applied["reasons"])
                return self._resync_required_result(
                    since_revision, applied["reasons"]
                )
            full = self._resync_observe(
                label=label,
                verbosity=verbosity,
                pending_events=events,
            )
            full["incremental"] = {
                "mode": "resync",
                "reasons": applied["reasons"],
                "since_revision": since_revision,
                "events": response_events,
                "events_truncated": response_events_truncated,
            }
            if full.get("splice"):
                full["incremental"]["splice"] = full["splice"]
                full["incremental"]["splice_leftovers"] = full.get(
                    "splice_leftovers", 0
                )
            _record("resync", reasons=applied["reasons"])
            return full

        self.scene = applied["scene"]
        self._previous_targets = applied["targets"]
        self._scene_revision = current_revision
        self._mutation_scene_dirty = False
        self.event_journal.mark_snapshot(current_revision)
        changed_ids = set(applied["state_delta"].get("added") or []) | set(
            (applied["state_delta"].get("changed") or {}).keys()
        )
        result: Dict[str, Any] = {
            "status": "ok",
            "incremental": {
                "mode": "patch",
                "patches": applied["patches"],
            },
            "since_revision": since_revision,
            "revision": current_revision,
            "snapshot_revision": self._scene_revision,
            "events": response_events,
            "event_count": client_events.get("count", 0),
            "events_truncated": response_events_truncated,
            "scene_summary": self.scene.get("summary") or {},
            "state_delta": applied["state_delta"],
            "event_stream": self.event_journal.health(),
            "verbosity": level,
        }
        if level == "full":
            result["targets"] = self._previous_targets
        else:
            (
                changed_targets,
                changed_target_count,
                changed_targets_truncated,
                changed_targets_unchanged,
            ) = _project_changed_targets(
                self._previous_targets,
                changed_ids,
                self._emitted_compact_targets,
            )
            result["targets_total"] = len(self._previous_targets)
            result["changed_targets"] = changed_targets
            result["changed_target_count"] = changed_target_count
            result["changed_targets_truncated"] = changed_targets_truncated
            if changed_targets_unchanged:
                result["changed_targets_unchanged"] = changed_targets_unchanged
            (
                result["removed_targets"],
                result["removed_target_count"],
                result["removed_targets_truncated"],
            ) = _project_removed_targets(
                list(applied["state_delta"].get("removed", []))
            )
            result["state_delta"] = _project_state_delta(
                applied["state_delta"],
                level,
            )
        _record(
            "patch",
            patches=len(applied["patches"]),
            events=len(events),
        )
        return result


    def _resync_required_result(
        self, since_revision: int, reasons: List[str]
    ) -> Dict[str, Any]:
        return {
            "status": "resync_required",
            "since_revision": since_revision,
            "revision": self.event_journal.revision,
            "snapshot_revision": self._scene_revision,
            "reasons": list(dict.fromkeys(reasons)),
            "event_stream": self.event_journal.health(),
        }


    def events(
        self, *, since_revision: Optional[int] = None, limit: int = 500
    ) -> Dict[str, Any]:
        """Read the semantic event journal without touching the desktop."""
        self._ensure_event_stream()
        since = self._scene_revision if since_revision is None else since_revision
        return self.event_journal.read(int(since), limit=int(limit))


    def watch_status(self) -> Dict[str, Any]:
        """Return platform-neutral native and scene-synchronization health."""
        self._ensure_event_stream()
        health = self.event_journal.health()
        watcher = self._event_watcher
        native_watcher = None
        watcher_health = getattr(watcher, "health", None)
        if callable(watcher_health):
            try:
                candidate = watcher_health()
                if not isinstance(candidate, dict):
                    raise TypeError("health result is not an object")
                native_watcher = copy.deepcopy(candidate)
            except Exception as exc:
                native_watcher = {
                    "backend": type(self.backend).__name__,
                    "state": "failed",
                    "active": False,
                    "last_error": f"native watcher health failed: {exc}",
                }
            native_watcher["session_epoch"] = self._event_stream_epoch
            native_watcher["session_late_callbacks_ignored"] = (
                self._event_callbacks_ignored
            )
            native_watcher["session_binding"] = copy.deepcopy(
                self._event_stream_binding
            )
        result = {
            **health,
            "scene_revision": self._scene_revision,
            "scene_stale": (
                health["resync_required"]
                or self._scene_revision < health["revision"]
                or self._mutation_scene_dirty
            ),
            "journal": str(self.output / "events.jsonl"),
        }
        if native_watcher is not None:
            result["native_watcher"] = native_watcher
            if not native_watcher.get("active", False):
                result["active"] = False
        return result

    def _refresh_scene_if_stale(self) -> None:
        """Re-observe when the retained scene is behind the event journal.

        Cheap when the scene is current (one revision comparison); only calls
        ``observe()`` when events have landed since the last snapshot.
        """
        if self.scene is None:
            return
        health = self.event_journal.health()
        if (
            health.get("resync_required")
            or self._scene_revision < health["revision"]
            or self._mutation_scene_dirty
        ):
            self.observe(label="stale_refresh")

    def _scene_since(self, revision: int) -> Tuple[Dict[str, Any], int]:
        """The scene to judge a change since ``revision`` from, beside the
        revision it stood at.

        That is the newest scene the session holds that shows nothing after
        ``revision``. When every scene it still holds is newer, the oldest of
        them: what happened between ``revision`` and it is then unseen.
        """
        held = [*self._superseded_scenes, (self._scene_revision, self.scene)]
        for held_revision, scene in reversed(held):
            if held_revision <= revision:
                return scene, held_revision
        return held[0][1], held[0][0]

    def wait_delta(
        self,
        *,
        since_revision: Optional[int] = None,
        timeout: float = 10.0,
        quiescence: float = 0.12,
        event_types: Optional[List[str]] = None,
        expect: Optional[Dict[str, Any]] = None,
        resync: bool = True,
        verbosity: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Wait on native events, patch/resync the scene, and verify a delta.

        ``expect`` is judged from the scene that stood at ``since_revision``,
        which reads made since may have replaced; without ``since_revision``,
        from the scene held now. When no scene that old is still held, it is
        judged from the oldest one that is, and a clause that scene cannot
        settle is answered as not judged (``_judged_from_a_later_scene``); a
        wait left with only such clauses answers ``inconclusive``.

        Where the application sends no events there is nothing to wait on
        and no revision ever advances, so the window is read instead: until
        what it shows has changed since the last action and has then stood
        still for ``quiescence``, or until ``timeout``. ``polled`` says
        which, ``appeared`` what it shows that it did not; ``expect`` is
        judged from the same scene. A wait consumes that scene: the next one
        waits for something new.
        """
        if expect is not None and not isinstance(expect, dict):
            raise ScriptError("Session 'wait_delta' expect must be an object")
        if self.scene is None:
            raise ScriptError("Session 'wait_delta' requires an observation first")
        level = self._resolve_verbosity(verbosity)
        self._ensure_event_stream()
        cursor = (
            self._scene_revision
            if since_revision is None
            else max(0, int(since_revision))
        )
        since = cursor
        baseline, held = (
            (self.scene, cursor)
            if since_revision is None
            else self._scene_since(since)
        )
        # A source latched off before the wait starts (Avalonia on WSLg polls
        # only) can never deliver an event.
        stream_unavailable = not self.event_journal.health().get("active")
        judged_since = "wait_start"
        if stream_unavailable:
            held = since
            baseline = self.scene
            if self._scene_before_last_action is not None:
                # The call that ran a slow operation has usually returned
                # with its result already in the window: in thirty recorded
                # runs the analysis was over before the wait began, every
                # time. Judged from the scene held now such a wait could only
                # run out its time.
                baseline, judged_since = self._scene_before_last_action, "last_action"
        baseline = copy.deepcopy(baseline)

        def judged(wanted: Dict[str, Any]) -> Dict[str, Any]:
            effects = summarize_effects(
                baseline,
                self.scene,
                cap=_expectation_effect_cap(baseline, self.scene),
            )
            found = check_expectations(effects, wanted)
            if held <= since:
                return found
            return _judged_from_a_later_scene(found, wanted, since=since, held=held)

        started = time.monotonic()
        deadline = started + max(0.0, float(timeout))
        batches = 0
        all_events: List[Dict[str, Any]] = []
        observation: Dict[str, Any] = {}
        verdict: Optional[Dict[str, Any]] = None
        polled: Optional[Dict[str, Any]] = None
        if stream_unavailable:
            still_for = max(float(quiescence), _WAIT_STILL_FLOOR)
            pause = min(still_for, _WAIT_READ_PAUSE_MAX)
            content_before = scene_content(baseline)
            content, content_since = scene_content(self.scene), self._scene_read_at
            reads, changed, settled = 0, False, False
            while True:
                observation = self.observe(
                    label=f"wait_delta_read_{reads + 1}", verbosity=verbosity)
                reads += 1
                now = time.monotonic()
                if observation.get("status") != "ok":
                    break
                content_now = scene_content(self.scene)
                if content_now != content:
                    content, content_since = content_now, now
                changed = content != content_before
                settled = now - content_since >= still_for
                if expect is not None:
                    verdict = judged(expect)
                    if verdict.get("expectations_met") is True:
                        break
                elif changed and settled:
                    break
                if now >= deadline:
                    break
                time.sleep(min(pause, max(0.0, deadline - now)))
            polled = {
                "reads": reads, "changed": changed, "settled": settled, "since": judged_since,
            }
            self._scene_before_last_action = None
            deadline = started
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            batch = self.event_journal.wait(
                cursor,
                timeout=remaining,
                quiescence=quiescence,
                event_types=event_types,
            )
            if not batch.get("events"):
                break
            batches += 1
            all_events.extend(batch["events"])
            observation = self.observe(
                label=f"wait_delta_{batches}",
                verbosity=verbosity,
                since_revision=self._scene_revision,
                resync=resync,
            )
            cursor = int(batch.get("revision", cursor))
            if observation.get("status") == "resync_required":
                break
            if expect is None:
                verdict = None
                break
            verdict = judged(expect)
            if verdict.get("expectations_met") is True:
                break

        fallback_observation = polled is not None
        if polled is None and (
            resync
            and expect is not None
            and (verdict or {}).get("expectations_met") is not True
            and observation.get("status") != "resync_required"
        ):
            # Native event sources can omit or coalesce a notification. One
            # final full snapshot preserves wait_for's truthful timeout
            # contract without returning to continuous polling.
            observation = self.observe(
                label="wait_delta_timeout_resync",
                verbosity=verbosity,
            )
            fallback_observation = True
            if expect is not None:
                verdict = judged(expect)

        satisfied = (
            (verdict or {}).get("expectations_met") is True
            if expect is not None
            else bool(all_events) or bool(polled and polled["changed"])
        )
        unjudged = (verdict or {}).get("expectations_met") is None and any(
            row.get("unjudged") for row in (verdict or {}).get("results") or []
        )
        status = "ok" if satisfied else "inconclusive" if unjudged else "timeout"
        if observation.get("status") == "resync_required":
            status = "resync_required"
        response_events, events_truncated = _project_response_events(
            all_events,
            level,
        )
        response_observation = _project_wait_observation(observation, level)
        response_verdict = _project_wait_expectations(verdict, level)
        result = {
            "status": status,
            "satisfied": satisfied,
            "since_revision": since_revision,
            "revision": self.event_journal.revision,
            "events": response_events,
            "event_count": len(all_events),
            "events_truncated": events_truncated,
            "batches": batches,
            "elapsed": round(time.monotonic() - started, 3),
            "observation": response_observation,
            "expectations": response_verdict,
            "fallback_observation": fallback_observation,
            "event_stream": self.event_journal.health(),
        }
        if polled is not None:
            result["polled"] = polled
            rows = [
                {"role": str(node.get("role") or ""), "name": label}
                for node in appeared_nodes(baseline, self.scene)
                for label in (safe_label(node.get("name")),)
                if label is not None
            ]
            result["appeared"] = {"total": len(rows), "shown": rows[:_WAIT_APPEARED_SHOWN]}
        self._record_event(
            {
                "command": "wait_delta",
                "status": status,
                "satisfied": satisfied,
                "events": len(all_events),
            }
        )
        return result


    def wait_for(
        self,
        expect: Dict[str, Any],
        *,
        timeout: float = 10.0,
        poll: float = 0.5,
        verbosity: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Poll the scene until an expect-style condition holds or times out.

        Each poll re-observes, projects the transition from the scene at
        call time onto the fresh scene with
        :func:`src.scene.summarize_effects`, and checks it with
        :func:`src.scene.check_expectations` — the same vocabulary an
        ``act`` ``expect`` block uses. Conditions are transitions relative
        to the entry scene, so a condition that already holds at call time
        never fires; trigger the long action with ``observe=False`` (or a
        short settle) so the baseline pre-dates the result. ``poll`` is a
        floor between observations — each poll is a full observation, so
        the effective cadence is ``max(poll, observe duration)``.
        Expectations are checked against a scene-sized effects projection
        rather than the displayed buckets, so controls and unnamed OCR/text
        nodes are not ranked out before matching.

        One extra key is handled here, outside the scene vocabulary:
        ``export_completed`` waits for a file to finish writing — it must
        exist, keep an identical ``(path, size, mtime)`` signature across
        ``stable_polls`` consecutive polls (default 2), and have an mtime
        at least ``min_age`` seconds old (default 0.5). By default its mtime
        must be at or after the most recent session action began (or after
        this wait began when no action exists), so a pre-existing file cannot
        satisfy a new export. Optional ``max_age`` explicitly widens that
        freshness window for exports triggered outside the session. The value
        is a path string or a mapping with exactly one of ``path`` / ``glob``
        (glob tracks the newest match);
        see :class:`ExportCompletion`. The key ANDs with any scene keys in
        the same expect; used alone it is the only condition. Filesystem
        writes emit no scene events, so its presence forces the poll loop
        even when the event stream is active. In an ``act`` expect block
        the key is unsupported — use ``wait_for`` for exports. The last
        probe state is reported under ``export`` in the result, and each
        poll appends an ``export_completed`` entry to the verdict results.

        Returns ``status: ok`` once ``expectations_met`` is true, else
        ``status: timeout`` with the last verdict and final observation so
        the caller can recover in one step; a timeout is not an error.
        """
        if not isinstance(expect, dict):
            raise ScriptError("Session 'wait_for' requires an expect object")
        if self.scene is None:
            raise ScriptError("Session 'wait_for' requires an observation first")
        level = self._resolve_verbosity(verbosity)

        expect = dict(expect)
        export_spec = expect.pop("export_completed", None)
        export_watch = (
            ExportCompletion(
                export_spec,
                not_before=self._last_action_started_at,
            )
            if export_spec is not None
            else None
        )

        self._ensure_event_stream()
        # Filesystem writes emit no scene events — an export condition would
        # stall the event-driven path until timeout, so force the poll loop.
        if export_watch is None and self.event_journal.health()["active"]:
            result = self.wait_delta(
                since_revision=self._scene_revision,
                timeout=timeout,
                quiescence=min(max(float(poll), 0.0), 0.5),
                expect=expect,
                resync=True,
                verbosity=verbosity,
            )
            result["mode"] = "events"
            result["polls"] = result.pop("batches", 0)
            result["trace"] = str(self.trace_path)
            return result

        baseline = self.scene
        start = time.monotonic()
        timeout = max(0.0, float(timeout))
        poll = max(0.0, float(poll))
        polls = 0
        verdict: Dict[str, Any] = {"expectations_met": None, "results": []}
        observation: Dict[str, Any] = {}
        probe: Optional[Dict[str, Any]] = None
        while True:
            polls += 1
            observation = self.observe(
                label=f"wait_for_{polls}", verbosity=verbosity
            )
            if export_watch is not None and not expect:
                # The export key is the only condition: no scene expectation
                # to check, so the scene verdict is vacuously met.
                verdict = {"expectations_met": True, "results": []}
            else:
                effects = summarize_effects(
                    baseline,
                    self.scene,
                    cap=_expectation_effect_cap(baseline, self.scene),
                )
                verdict = check_expectations(effects, expect)
            if export_watch is not None:
                probe = export_watch.probe()
                verdict["results"].append(
                    {
                        "expectation": (
                            f"export_completed: {export_watch.spec_text}"
                        ),
                        "met": bool(probe["satisfied"]),
                        "actual": probe,
                    }
                )
                verdict["expectations_met"] = bool(
                    verdict["expectations_met"] is True
                    and probe["satisfied"]
                )
            if verdict["expectations_met"] is True:
                break
            remaining = timeout - (time.monotonic() - start)
            if remaining <= 0:
                break
            waker_enabled = os.environ.get("VTCU_EVENT_WAKER", "1") != "0"
            watcher = getattr(self, "_event_watcher", None)
            if (
                watcher is not None
                and getattr(watcher, "active", False)
                and waker_enabled
                and hasattr(watcher, "wait_transition_signal")
            ):
                watcher.clear_transition_signal()
                watcher.wait_transition_signal(timeout=min(poll, remaining))
            else:
                time.sleep(min(poll, remaining))

        satisfied = verdict["expectations_met"] is True
        self._record_event(
            {
                "command": "wait_for",
                "status": "ok" if satisfied else "timeout",
                "satisfied": satisfied,
                "polls": polls,
            }
        )
        result = {
            "status": "ok" if satisfied else "timeout",
            "satisfied": satisfied,
            "expectations": _project_wait_expectations(verdict, level),
            "polls": polls,
            "elapsed": round(time.monotonic() - start, 3),
            "observation": _project_wait_observation(observation, level),
            "mode": "poll",
            "event_stream": self.event_journal.health(),
            "trace": str(self.trace_path),
        }
        if export_watch is not None:
            result["export"] = probe
        return result

    def _orphan_windows(self) -> List[Dict[str, Any]]:
        """Live windows not represented in the current scene.

        Cheap inventory comparison — no screenshot, no tree walk. Flags
        surfaces that appeared after the last observe so callers can decide
        whether a fresh observe or recover is warranted.
        """
        list_windows = getattr(self.backend, "list_windows", None)
        if not list_windows:
            return []
        scene_window_ids = {
            str(node.get("window_id"))
            for node in (self.scene or {}).get("nodes", {}).values()
            if node.get("window_id") is not None
        }
        anchor = self._current_window()
        anchor_key = str(
            anchor.get("window_id") or anchor.get("handle") or ""
        )
        return [
            window
            for window in list_windows()
            if str(window.get("window_id") or window.get("handle") or "")
            not in scene_window_ids
            and str(window.get("window_id") or window.get("handle") or "")
            != anchor_key
        ]

    def status(self) -> Dict[str, Any]:
        """Return session identity and known-window state without a screenshot."""
        self._update_topology_guard()
        self.invalidate_external_modals_cache()
        from .platform.capability_registry import (
            build_capability_report,
            compact_capability_report,
        )

        capability_report = build_capability_report(
            self._platform.capabilities,
            self._topology_guard.model,
        )
        if self.verbosity != "full":
            capability_report = compact_capability_report(capability_report)
        window = self._current_window()
        input_state = self._refresh_input_state()
        result = {
            "protocol": self.PROTOCOL_VERSION,
            "session_generation": self._runjournal.run_id,
            "commands": list(self.COMMANDS),
            "verbosity": self.verbosity,
            "runtime_provenance": self.runtime_provenance(),
            "output": str(self.output),
            "trace": str(self.trace_path),
            "actions": self.action_count,
            "observations": self.observation_count,
            "window": window,
            "known_windows": list(self.known_windows.values()),
            "dialogs": self._collected_dialogs(),
            "popups": collect_popups(self.scene),
            "orphan_windows": self._orphan_windows(),
            "latest_observation": (
                str(self.latest_observation) if self.latest_observation else None
            ),
            "scene_summary": (self.scene or {}).get("summary") or {},
            "modal_stack": self.modal_stack(),
            "topology": self._topology_guard.status(),
            "capabilities": capability_report,
            "selector_count": len((self._selector_store() or {}).get("entries", {})),
            "event_stream": self.watch_status(),
            "input_state": input_state,
        }
        from .session_exact_binding import pending_close_records

        pending = pending_close_records(self)
        if pending:
            result["pending_closes"] = [
                {"pending_close_id": record.record_id, "window_id": record.recipient,
                 "origin_window_id": record.origin, "state": "in_flight" if record.inflight else "unresolved"}
                for record in pending
            ]
        exact_state = getattr(self, "exact_binding_state", None)
        exact = exact_state() if callable(exact_state) else None
        if exact is not None:
            probe = getattr(self, "_probe_exact_binding", None)
            if callable(probe):
                probe()
            result["exact_binding"] = exact_state()
        active_modal = self._active_external_modal()
        if active_modal is not None:
            result["active_modal"] = active_modal
            result["external_modals"] = [active_modal]
        return result


    def navigation_brief(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Return the W8.2 bounded orientation projection.

        Retained mode reads only in-process state.  Fresh mode may perform the
        explicitly receipted native-watcher and current-window inventory probes;
        neither path captures, walks, focuses, scrolls, recovers, switches
        platform, or dispatches desktop input.
        """
        probes: List[Dict[str, Any]] = []
        try:
            options = parse_navigation_brief_options(request)
            platform = self._navigation_brief_platform()
            deadline = time.monotonic() + (options.deadline_ms / 1000.0)
            limitations: List[Dict[str, Any]] = []
            native_watcher: Optional[Dict[str, Any]] = None

            def probe_allowed(name: str) -> bool:
                if not options.fresh:
                    return False
                if len(probes) >= options.max_fresh_probes:
                    limitations.append(
                        {
                            "code": "fresh_probe_budget_exhausted",
                            "probe": name,
                        }
                    )
                    return False
                if time.monotonic() >= deadline:
                    limitations.append(
                        {
                            "code": "fresh_probe_deadline_reached",
                            "probe": name,
                        }
                    )
                    return False
                return True

            if probe_allowed("native_watcher_health"):
                watcher = self._event_watcher
                watcher_health = getattr(watcher, "health", None)
                if callable(watcher_health):
                    try:
                        candidate = watcher_health()
                        if not isinstance(candidate, dict):
                            raise TypeError("watcher health is not an object")
                        native_watcher = copy.deepcopy(candidate)
                        probes.append(
                            {
                                "name": "native_watcher_health",
                                "status": "ok",
                                "generation": candidate.get("generation"),
                            }
                        )
                    except Exception as exc:
                        probes.append(
                            {
                                "name": "native_watcher_health",
                                "status": "failed",
                                "error": type(exc).__name__,
                            }
                        )
                        limitations.append(
                            {
                                "code": "fresh_probe_failed",
                                "probe": "native_watcher_health",
                            }
                        )
                else:
                    probes.append(
                        {
                            "name": "native_watcher_health",
                            "status": "unavailable",
                        }
                    )
                    limitations.append(
                        {
                            "code": "fresh_probe_unavailable",
                            "probe": "native_watcher_health",
                        }
                    )

            if probe_allowed("window_inventory"):
                list_windows = getattr(self.backend, "list_windows", None)
                if callable(list_windows):
                    try:
                        inventory = list_windows()
                        if not isinstance(inventory, list):
                            raise TypeError("window inventory is not an array")
                        self._reconcile_windows(inventory)
                        probes.append(
                            {
                                "name": "window_inventory",
                                "status": "ok",
                                "count": len(inventory),
                            }
                        )
                    except Exception as exc:
                        probes.append(
                            {
                                "name": "window_inventory",
                                "status": "failed",
                                "error": type(exc).__name__,
                            }
                        )
                        limitations.append(
                            {
                                "code": "fresh_probe_failed",
                                "probe": "window_inventory",
                            }
                        )
                else:
                    probes.append(
                        {
                            "name": "window_inventory",
                            "status": "unavailable",
                        }
                    )
                    limitations.append(
                        {
                            "code": "fresh_probe_unavailable",
                            "probe": "window_inventory",
                        }
                    )

            journal_health = self.event_journal.health()
            scene_revision = int(self._scene_revision)
            current_revision = int(journal_health.get("revision", 0))
            scene_stale = bool(
                journal_health.get("resync_required")
                or scene_revision < current_revision
                or self._mutation_scene_dirty
            )
            scene_status = (
                "no_scene"
                if self.scene is None
                else "stale"
                if scene_stale
                else "current"
            )
            if scene_status != "current":
                limitations.append(
                    {
                        "code": scene_status,
                        "section": "scene",
                    }
                )

            windows = [
                projected
                for projected in (
                    project_window(window, platform=platform)
                    for window in self.known_windows.values()
                    if isinstance(window, dict)
                )
                if projected is not None
            ]
            windows.sort(
                key=lambda row: (
                    str(row.get("platform") or ""),
                    str((row.get("identity") or {}).get("hwnd") or ""),
                    str((row.get("identity") or {}).get("window_id") or ""),
                )
            )
            current_raw = self._current_window()
            attachment = _brief_attachment(
                windows, project_window(current_raw, platform=platform)
            )

            source_cache = getattr(self, "_navigation_runtime_source", None)
            if not isinstance(source_cache, dict):
                source_cache = project_runtime_source(
                    self.runtime_provenance(),
                    protocol=self.PROTOCOL_VERSION,
                )
                self._navigation_runtime_source = source_cache
            source = copy.deepcopy(source_cache)

            if native_watcher is None:
                watcher = self._event_watcher
                native_watcher = {
                    "active": bool(getattr(watcher, "active", False)),
                    "generation": getattr(
                        watcher,
                        "generation",
                        self._event_stream_epoch,
                    ),
                    "state": getattr(watcher, "state", None),
                }
            watcher_snapshot = dict(native_watcher)
            watcher_generation = watcher_snapshot.get(
                "generation",
                self._event_stream_epoch,
            )
            watcher = {
                "active": bool(
                    watcher_snapshot.get(
                        "active",
                        journal_health.get("active", False),
                    )
                ),
                "generation": watcher_generation,
                "state": watcher_snapshot.get("state"),
                "revision": current_revision,
                "scene_revision": scene_revision,
                "scene_stale": scene_stale,
                "resync_required": bool(
                    journal_health.get("resync_required", False)
                ),
            }
            child = {
                "platform": platform,
                "status": "healthy" if not self.closed else "closed",
                "protocol": self.PROTOCOL_VERSION,
                "session_generation": self._runjournal.run_id,
                "serving_runtime": source,
                "watcher": watcher,
                "attachment": copy.deepcopy(attachment),
            }

            landmarks = project_scene_landmarks(self.scene)
            page = current_page(landmarks)
            selection = next(
                (
                    copy.deepcopy(row)
                    for row in landmarks
                    if row.get("group") == "selection"
                ),
                None,
            )
            dialogs = self._navigation_dialog_evidence()
            popups = collect_popups(self.scene)
            modal_windows = [
                window
                for window in windows
                if window.get("present") and window.get("modal")
            ]
            blocker = blocker_projection(
                platform=platform,
                scope={
                    "kind": "current_window",
                    "platform": platform,
                    "attachment": copy.deepcopy(attachment),
                },
                scene_status=scene_status,
                modal_windows=modal_windows,
                dialogs=dialogs,
                popups=popups,
                scene_revision=scene_revision,
                scene=self.scene,
                current_window=current_raw,
            )
            summary_value = (
                self.scene.get("summary")
                if isinstance(self.scene, dict)
                else None
            )
            summary = (
                dict(summary_value)
                if isinstance(summary_value, dict)
                else {}
            )
            scene = {
                "status": scene_status,
                "freshness": (
                    "unknown"
                    if self.scene is None
                    else "stale"
                    if scene_stale
                    else "retained_current"
                ),
                "scene_revision": scene_revision,
                "current_revision": current_revision,
                "source": safe_label((self.scene or {}).get("source"), cap=48),
                "counts": {
                    key: int(summary.get(key, 0))
                    for key in (
                        "nodes",
                        "actionable",
                        "fused",
                        "occluded",
                        "dialogs",
                        "popups",
                    )
                    if isinstance(summary.get(key, 0), int)
                },
                "truncated": bool(
                    summary.get("truncated")
                    or summary.get("controls_truncated")
                    or summary.get("ocr_truncated")
                ),
            }
            safe_next_reads: List[Dict[str, Any]] = []
            if scene_status != "current":
                safe_next_reads.append(
                    {
                        "command": "observe",
                        "verbosity": "compact",
                        "reason": (
                            "establish_scene"
                            if scene_status == "no_scene"
                            else "resynchronize_scene"
                        ),
                    }
                )
            else:
                safe_next_reads.append(
                    {
                        "command": "changed_since",
                        "since_revision": scene_revision,
                    }
                )
                if page is not None and isinstance(page.get("id"), str):
                    safe_next_reads.append(
                        {
                            "command": "get_node",
                            "node_id": page["id"],
                        }
                    )

            probes.sort(key=lambda row: str(row.get("name") or ""))
            fresh_probe_names = {
                probe.get("name")
                for probe in probes
                if probe.get("status") == "ok"
            }
            if (
                options.fresh
                and fresh_probe_names
                == {"native_watcher_health", "window_inventory"}
            ):
                freshness_class = "fresh"
            else:
                freshness_class = (
                    "stale" if scene_stale else "retained_current"
                )
            payload = {
                "router": {
                    "kind": "local",
                    "source": source,
                    "protocol": self.PROTOCOL_VERSION,
                    "active_platform": platform,
                    "attachment": copy.deepcopy(attachment),
                    "freshness": {
                        "requested": options.fresh,
                        "class": freshness_class,
                        "probes": probes,
                        "probe_count": len(probes),
                        "max_fresh_probes": options.max_fresh_probes,
                        "deadline_ms": options.deadline_ms,
                    },
                },
                "children": [child],
                "windows": {
                    "scope": "active_platform",
                    "known": windows,
                },
                "workspace": {
                    "active_platform": platform,
                    "attachment": copy.deepcopy(attachment),
                    "page": page,
                    "selection": selection,
                    "landmark_counts": {
                        group: sum(
                            1 for row in landmarks if row.get("group") == group
                        )
                        # ``data`` only where a window holds a grid: a
                        # brief of one that holds none is as it was.
                        for group in ("workspace", "page", "selection", "action", "data")
                        if group != "data"
                        or any(row.get("group") == "data" for row in landmarks)
                    },
                },
                "blocker": blocker,
                "transition": project_transition(
                    self._history,
                    revision=current_revision,
                ),
                "scene": scene,
                "landmarks": landmarks,
                "cleanup_liabilities": [],
                "safe_next_reads": safe_next_reads,
            }
            history = getattr(self, "_navigation_brief_history", None)
            if not isinstance(history, NavigationBriefHistory):
                history = NavigationBriefHistory()
                self._navigation_brief_history = history
            return history.issue(payload, options, limitations=limitations)
        except NavigationBriefError as exc:
            return {
                "status": "error",
                "error": exc.code,
                "message": exc.message,
                "refusal": exc.to_dict(),
                "fresh_probes": copy.deepcopy(probes),
            }

    def _navigation_brief_platform(self) -> str:
        """Map the exact child platform into W8's frozen namespace."""
        platform = str(self._platform.capabilities.platform or "").casefold()
        return "windows" if platform == "win32" else "wslg"


    def brief(self, *, acts: int = 5) -> Dict[str, Any]:
        """Cheap re-orientation without a screenshot.

        Answers a returning operator's first questions — which window is
        active, what is stacked on top of it, and what the last commands
        did — from session state alone: no screenshot, no tree walk.
        ``recent`` lists the last ``acts`` command outcomes (clamped to
        1..20): acts carry their status, ``expect`` verdict, and retry
        count; recover carries dismissal counts; wait_for carries its
        satisfied/timeout outcome. ``pending`` flags every dialog still on
        screen (including non-modal windows), open popups, and
        scene nodes occluded by other windows. Use it after reconnecting, or
        before planning the next move, and spend a full ``observe`` only
        when the brief says the world changed.
        """
        self.invalidate_external_modals_cache()
        stack = self.modal_stack()
        dialogs = self._collected_dialogs()
        popups = collect_popups(self.scene)
        count = max(1, min(int(acts), _HISTORY_CAP))
        brief_result = {
            "window": self._current_window(),
            "modal_stack": stack,
            "dialogs": dialogs,
            "popups": popups,
            "known_windows": len(self.known_windows),
            "actions": self.action_count,
            "observations": self.observation_count,
            "latest_observation": (
                str(self.latest_observation) if self.latest_observation else None
            ),
            "selector_count": len(
                (self._selector_store() or {}).get("entries", {})
            ),
            "recent": self._history[-count:],
            "pending": {
                "dialogs": len(dialogs),
                "popups": len(popups),
                "occluded": ((self.scene or {}).get("summary") or {}).get(
                    "occluded", 0
                ),
                "scene_stale": self.watch_status()["scene_stale"],
            },
            "revision": self.event_journal.revision,
            "input_state": self._refresh_input_state(),
        }
        active_modal = self._active_external_modal()
        if active_modal is not None:
            brief_result["active_modal"] = active_modal
            brief_result["external_modals"] = [active_modal]
        return brief_result

    def invalidate_external_modals_cache(self) -> None:
        """Clear the external modals cache so the next call queries fresh state."""
        self._external_modals_cache = None

    def _external_dialog_identities(self) -> set:
        """Identities of the external modal dialogs open right now."""
        return {_external_dialog_identity(modal) for modal in self._external_modals() if modal.get("modal")}

    def _external_dialogs_opened_since(self, before: set) -> List[Dict[str, Any]]:
        """External modal dialogs that were not open when ``before`` was taken.

        A dialog another process opens - a portal file chooser - is outside
        the attached window's scene, so its effects never list it; this is
        what lets ``expect: dialog_opened`` see it.
        """
        self.invalidate_external_modals_cache()
        return [
            {"id": modal.get("window_id"), "title": str(modal.get("title") or ""), "source": "external"}
            for modal in self._external_modals()
            if modal.get("modal") and _external_dialog_identity(modal) not in before
        ]

    def _external_modals(self) -> List[Dict[str, Any]]:
        """Return observed external top-level windows that are modal or focused (cached per capture scope)."""
        now = time.monotonic()
        cache = getattr(self, "_external_modals_cache", None)
        if cache is not None:
            cached_ts, cached_result = cache
            if now - cached_ts < 0.15:
                return cached_result

        external: List[Dict[str, Any]] = []
        backend = getattr(self, "backend", None)
        if backend is None:
            return external

        # Attached process / window identity
        attached_pid = (
            getattr(backend, "_pid", None)
            or getattr(backend, "_atspi_pid", None)
            or getattr(backend, "_native_window_pid", None)
        )
        attached_window_id = getattr(backend, "_window_id", None)
        attached_root = getattr(backend, "_atspi_root", None)
        attached_path = getattr(backend, "_atspi_path", None)

        # A registry read that fails is not "no external modal": the error is
        # kept for _active_external_modal to publish as unknown.
        # Neither is a read
        # that listed applications without their windows: a modal of one of
        # those was not looked at. What was read is still
        # reported below.
        apps: List[Dict[str, Any]] = []
        self._external_modals_unread = None
        client = getattr(backend, "_a11y_client", None)
        try:
            if client is not None and getattr(client, "alive", False):
                apps = list(client.list_apps())
            elif hasattr(backend, "_available_atspi_apps"):
                apps = list(backend._available_atspi_apps())
        except Exception as exc:
            self._external_modals_unread = f"{type(exc).__name__}: {exc}"
        else:
            incomplete = AccessibilityInventoryError.for_unread(apps)
            if incomplete is not None:
                self._external_modals_unread = (
                    f"{type(incomplete).__name__}: {incomplete}"
                )

        seen_identities: set[tuple[Any, int, tuple[int, ...]]] = set()
        for app in apps:
            app_pid = app.get("pid")
            app_name = app.get("name") or ""

            top_levels = app.get("top_levels") or []
            for tl in top_levels:
                atspi_root = int(tl.get("atspi_root", 0))
                atspi_path = tuple(tl.get("atspi_path") or [0])
                full_identity = (app_pid, atspi_root, atspi_path)

                # Dedup using full pid/root/path identity, not pid/title
                if full_identity in seen_identities:
                    continue
                seen_identities.add(full_identity)

                is_modal = bool(tl.get("modal", False))
                is_focused = bool(tl.get("focused", False))
                if not (is_modal or is_focused):
                    continue

                # Exclude only the actual attached top level:
                # - If attached via AT-SPI: exclude exact (pid, root, path)
                # - For X11: own normal frame is not modal (modal=False); do not blanket-exclude
                #   same PID, so sibling dialogs in a shared portal service are discovered
                is_attached_window = False
                if attached_root is not None and attached_path is not None:
                    if (
                        attached_pid is not None
                        and app_pid == attached_pid
                        and atspi_root == attached_root
                        and atspi_path == tuple(attached_path)
                    ):
                        is_attached_window = True
                elif attached_window_id is not None and attached_pid is not None and app_pid == attached_pid:
                    if not is_modal:
                        is_attached_window = True
                elif attached_pid is not None and app_pid == attached_pid and not is_modal:
                    is_attached_window = True

                if is_attached_window:
                    continue

                title = str(tl.get("title") or app_name).strip()
                attach_selector = {
                    "title": title,
                    "pid": app_pid,
                    "atspi_root": atspi_root,
                    "atspi_path": list(atspi_path),
                }

                external.append(
                    {
                        "title": title,
                        "role": tl.get("role", "dialog"),
                        "modal": is_modal,
                        "focused": is_focused,
                        "focused_provenance": tl.get("focused_provenance"),
                        "pid": app_pid,
                        "app_name": app_name,
                        "source": "atspi",
                        "window_id": None,
                        "owner": None,
                        "owner_window": None,
                        "owner_relationship": "unknown",
                        "attach": attach_selector,
                        "present": True,
                    }
                )

        self._external_modals_cache = (now, external)
        return external

    def _active_external_modal(self) -> Optional[Dict[str, Any]]:
        """Return unique observed focused external modal, or explicit ambiguity; never arbitrary pick."""
        external = self._external_modals()
        focused_modals = [
            m for m in external
            if m.get("modal") and m.get("focused")
        ]
        if len(focused_modals) == 1:
            return focused_modals[0]
        if len(focused_modals) > 1:
            return {
                "status": "ambiguous",
                "ambiguity": "multiple_focused_modals",
                "count": len(focused_modals),
                "candidates": focused_modals,
                "attach": None,  # no picked route
                "owner_relationship": "unknown",
            }
        unread = getattr(self, "_external_modals_unread", None)
        if unread is not None:
            return {
                "status": "unknown",
                "reason": "accessibility_inventory_failed",
                "error": unread,
                "attach": None,  # no modal was read, so none is offered
                "owner_relationship": "unknown",
            }
        return None

    def _collected_dialogs(self) -> List[Dict[str, Any]]:
        """Merge scene-graph dialogs with observed external modal dialogs without title dedup.

        On a binding that refuses every target (an ownership gap), each
        chooser's route starts with an attach
        (:func:`~src.scene.route_choosers_through_their_attach`). The
        ownership is read only when a chooser is listed.
        """
        dialogs = collect_dialogs(self.scene)
        if any("how" in entry or "name_field" in entry for entry in dialogs) and (
            _current_window_ownership_gap(self.backend) is not None
        ):
            route_choosers_through_their_attach(dialogs)
        seen_external_identities = set()
        for modal in self._external_modals():
            if modal.get("modal"):
                full_identity = _external_dialog_identity(modal)
                if full_identity not in seen_external_identities:
                    seen_external_identities.add(full_identity)
                    dialogs.append(
                        {
                            "title": str(modal.get("title") or ""),
                            "modal": True,
                            "source": modal.get("source", "atspi"),
                            "window_id": modal.get("window_id"),
                            "pid": modal.get("pid"),
                            "owner_window": modal.get("owner"),
                            "owner_relationship": modal.get("owner_relationship", "unknown"),
                            "focused": modal.get("focused", False),
                            "attach": modal.get("attach"),
                        }
                    )
        return dialogs

    def modal_stack(self) -> List[Dict[str, Any]]:
        """Modal windows in owner→top order, derived strictly from session known windows."""
        modals = [
            window
            for window in self.known_windows.values()
            if window.get("modal") and window.get("present", True)
        ]
        by_id = {
            str(window.get("window_id")): window
            for window in modals
            if window.get("window_id") is not None
        }

        def depth(window: Dict[str, Any]) -> int:
            level = 0
            seen = {str(window.get("window_id") or window.get("title"))}
            owner = window.get("transient_for") or window.get("owner_window")
            while (
                owner is not None
                and str(owner) in by_id
                and str(owner) not in seen
            ):
                seen.add(str(owner))
                level += 1
                owner = by_id[str(owner)].get("transient_for")
            return level

        entries = [
            {
                "window_id": window.get("window_id"),
                "title": window.get("title"),
                "transient_for": window.get("transient_for") or window.get("owner_window"),
                "focused": bool(window.get("focused")),
            }
            for window in modals
        ]
        entries.sort(key=depth)
        self._enrich_dialog_entries(entries)
        return entries

    def _dialog_index(self) -> Dict[str, Dict[str, Any]]:
        """window_id → dialog facts from the latest scene (sparse)."""
        index: Dict[str, Dict[str, Any]] = {}
        for entry in collect_dialogs(self.scene):
            window_id = entry.get("window_id")
            if window_id is not None:
                index[str(window_id)] = entry
        return index

    def _enrich_dialog_entries(
        self, entries: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Add purpose/buttons/message to window entries with a scene dialog.

        Sparse: windows without a matching descriptor stay exactly as the
        backend reported them, so fixtures and Windows-backend sessions
        (empty scene) are untouched.
        """
        dialogs = self._dialog_index()
        if not dialogs:
            return entries
        for entry in entries:
            facts = dialogs.get(str(entry.get("window_id")))
            if not facts:
                continue
            entry["purpose"] = facts.get("purpose")
            entry["buttons"] = facts.get("buttons")
            entry["message"] = facts.get("message")
        return entries


    def recall(self) -> Dict[str, Any]:
        """Verify remembered selectors against the latest scene.

        Each entry comes back ``confirmed`` (same node id), ``repaired``
        (node matched under a new id), ``rejected`` (no match; failure
        counted), or ``unchecked`` (no observation yet). Confirmed/repaired
        entries carry the current ``target`` id for immediate use.
        """
        store = self._selector_store()
        if store is None:
            return {"enabled": False, "app": None, "entries": [], "count": 0}
        results = selector_memory.verify_entries(store, self.scene, time.time())
        self._save_selectors()
        return {
            "enabled": True,
            "app": store.get("app"),
            "verified": self.scene is not None,
            "entries": results,
            "count": len(results),
        }


    def _semantic_scene_revision(self) -> int:
        """Combine snapshot, deep-read, and event generations monotonically."""

        snapshots = int(self.observation_count) + int(
            self._navigation_scene_generation
        )
        return (snapshots << 32) | (int(self._scene_revision) & 0xFFFFFFFF)

    @staticmethod
    def _semantic_native_window_identity(
        projected_window: Dict[str, Any],
    ) -> Optional[int]:
        identity = projected_window.get("identity")
        if not isinstance(identity, dict):
            return None
        value = identity.get("hwnd", identity.get("window_id"))
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value if value > 0 else None
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            normalized = int(value.strip(), 0)
        except ValueError:
            return None
        return normalized if normalized > 0 else None

    @staticmethod
    def _semantic_attachment(
        *,
        platform: str,
        projected_window: Dict[str, Any],
        native_identity: int,
    ) -> Dict[str, Any]:
        projected_identity = projected_window.get("identity")
        key = (
            "hwnd"
            if isinstance(projected_identity, dict)
            and "hwnd" in projected_identity
            else "window_id"
        )
        return {
            "platform": platform,
            "identity": {key: native_identity},
        }


    def _semantic_handle_authority(
        self, *, fresh: bool, refresh_scene: bool = True,
    ) -> Dict[str, Any]:
        """Read the minimum exact authority needed to mint or consume a handle."""

        if self.scene is None:
            raise SemanticHandleRefusal(
                "no_scene",
                "handle.authority.scene_revision",
                "semantic handle authority requires an observation",
            )
        if fresh:
            list_windows = getattr(self.backend, "list_windows", None)
            if callable(list_windows):
                try:
                    windows = list_windows()
                    if not isinstance(windows, list):
                        raise TypeError("window inventory is not an array")
                    self._reconcile_windows(windows)
                except Exception as exc:
                    raise SemanticHandleRefusal(
                        "provider_unavailable",
                        "handle.authority.window",
                        f"fresh native window inventory failed: {type(exc).__name__}",
                    ) from exc
            if refresh_scene:
                self._refresh_scene_if_stale()

        journal_health = self.event_journal.health()
        current_revision = int(journal_health.get("revision", self._scene_revision))
        if (
            journal_health.get("resync_required")
            or int(self._scene_revision) < current_revision
            or self._mutation_scene_dirty
        ):
            raise SemanticHandleRefusal(
                "stale_scene",
                "handle.authority.scene_revision",
                "semantic handle authority requires a current provider scene",
                {
                    "scene_revision": int(self._scene_revision),
                    "current_revision": current_revision,
                },
            )

        platform = self._navigation_brief_platform()
        current_window = self._current_window()
        projected_window = project_window(current_window, platform=platform)
        if projected_window is None:
            raise SemanticHandleRefusal(
                "no_attachment",
                "handle.authority.window",
                "semantic handle authority requires an exact native window attachment",
            )
        identity = self._semantic_native_window_identity(
            projected_window,
        )
        if identity is None:
            # "no authoritative identity" read as "you are not attached",
            # which attach had just denied: a native Wayland top-level is
            # attached and actionable, it simply has no compositor handle
            # to bind an opaque reference to. Name the route that works.
            raise SemanticHandleRefusal(
                "handle_authority_unavailable",
                "handle.authority.window.identity",
                "this attachment has no compositor window handle, so opaque "
                "handles cannot be issued for it: address controls by "
                "'target' with a node id, or by 'query', both of which work "
                "here",
            )

        source_cache = getattr(self, "_navigation_runtime_source", None)
        if not isinstance(source_cache, dict):
            source_cache = project_runtime_source(
                self.runtime_provenance(),
                protocol=self.PROTOCOL_VERSION,
            )
            self._navigation_runtime_source = source_cache
        source = copy.deepcopy(source_cache)

        watcher = self._event_watcher
        watcher_snapshot: Dict[str, Any] = {}
        watcher_health = getattr(watcher, "health", None)
        if fresh and callable(watcher_health):
            try:
                candidate = watcher_health()
                if isinstance(candidate, dict):
                    watcher_snapshot = candidate
            except Exception as exc:
                raise SemanticHandleRefusal(
                    "provider_unavailable",
                    "handle.authority.watcher_generation",
                    f"fresh native watcher read failed: {type(exc).__name__}",
                ) from exc
        watcher_generation = watcher_snapshot.get(
            "generation",
            getattr(watcher, "generation", self._event_stream_epoch),
        )
        try:
            watcher_generation = int(watcher_generation)
        except (TypeError, ValueError):
            watcher_generation = int(self._event_stream_epoch)

        return {
            "platform": platform,
            "router_source": router_source_identity(source),
            "child_protocol": int(self.PROTOCOL_VERSION),
            "serving_runtime_sha256": serving_runtime_sha256(source),
            "session_generation": str(self._runjournal.run_id),
            "watcher_generation": watcher_generation,
            "window": {
                "identity": identity,
                "generation": int(
                    current_window.get(
                        "generation",
                        getattr(self.backend, "window_generation", 0),
                    )
                    or 0
                ),
            },
            "attachment": self._semantic_attachment(
                platform=platform,
                projected_window=projected_window,
                native_identity=identity,
            ),
            "scene_revision": self._semantic_scene_revision(),
            "provider_snapshot": "provider:pending",
        }

    def _navigation_dialog_evidence(self) -> List[Dict[str, Any]]:
        """Merge native dialog descriptors with safe inline blocker evidence."""

        dialogs = self._collected_dialogs()
        known_ids = {
            str(row.get("node_id"))
            for row in dialogs
            if isinstance(row, dict) and row.get("node_id") is not None
        }
        dialogs.extend(
            row
            for row in project_accessibility_blockers(self.scene)
            if str(row.get("node_id")) not in known_ids
        )
        dialogs.sort(key=lambda row: str(row.get("node_id") or ""))
        return dialogs


    def _semantic_blocker_truth(self) -> Dict[str, Any]:
        """Return exact current-window blocker truth from retained authority."""

        platform = self._navigation_brief_platform()
        current_window = self._current_window()
        attachment = project_window(current_window, platform=platform)
        projected = [
            row
            for row in (
                project_window(window, platform=platform)
                for window in self.known_windows.values()
                if isinstance(window, dict)
            )
            if row is not None
        ]
        if attachment is not None and not any(
            row.get("identity") == attachment.get("identity")
            for row in projected
        ):
            projected.append(attachment)
        journal_health = self.event_journal.health()
        current_revision = int(journal_health.get("revision", self._scene_revision))
        stale = bool(
            journal_health.get("resync_required")
            or int(self._scene_revision) < current_revision
            or self._mutation_scene_dirty
        )
        backend = self.backend
        frame = (
            getattr(backend, "_atspi_pid", None),
            getattr(backend, "_atspi_root", None),
            getattr(backend, "_atspi_path", None),
        )
        # A paired binding's identity is its native window; the frame it
        # pins is the registration whose own subtree is the attached surface.
        paired_frame = (
            {"pid": frame[0], "atspi_root": frame[1], "atspi_path": list(frame[2])}
            if getattr(backend, "_window_id", None) is not None
            and None not in frame
            else None
        )
        return blocker_projection(
            platform=platform,
            scope={
                "kind": "current_window",
                "platform": platform,
                "attachment": copy.deepcopy(attachment),
                **({"paired_frame": paired_frame} if paired_frame else {}),
            },
            scene_status=(
                "no_scene"
                if self.scene is None
                else "stale"
                if stale
                else "current"
            ),
            modal_windows=[
                row
                for row in projected
                if row.get("present") and row.get("modal")
            ],
            dialogs=self._navigation_dialog_evidence(),
            popups=collect_popups(self.scene),
            scene_revision=self._semantic_scene_revision(),
            scene=self.scene,
            current_window=current_window,
        )

    def _ownership_handle_refusal(self) -> Optional[SemanticHandleRefusal]:
        """The shared ownership gap as a handle refusal, or ``None``.

        A semantic handle binds the native window, not an accessibility
        frame, and re-resolves its query over the retained scene. Under an
        unproven frame that scene holds every frame of the application, so a
        handle is neither minted nor honoured there.
        """
        ownership = _current_window_ownership_gap(self.backend)
        if ownership is None:
            return None
        return SemanticHandleRefusal(
            "unsupported_scope",
            "handle.authority.window",
            f"{_ownership_unproven(ownership)}; {_CURRENT_WINDOW_UNAVAILABLE}.",
            {
                "limitations": [
                    {
                        "code": "window_ownership_ambiguous",
                        "reason": str(ownership.get("reason") or "ownership_unknown"),
                        # The route out rides the limitation row, not a
                        # top-level `next`: on a refusal, `next` means a
                        # relocation the agent may replay exactly, and no
                        # relocation exists into the same ambiguity.
                        "next": _ownership_target_refusal_next(
                            self.backend, self.scene
                        ),
                    }
                ],
            },
        )

    def _revalidate_semantic_handle(
        self,
        handle: Dict[str, Any],
        *,
        for_mutation: bool = True,
    ) -> Dict[str, Any]:
        """Perform fresh authority probes and semantic revalidation."""

        authority = self._semantic_handle_authority(fresh=True)
        scene = self.scene
        ownership_refusal = self._ownership_handle_refusal()

        def resolve(query: Dict[str, Any]) -> Dict[str, Any]:
            # Every authority/generation/attachment check in
            # revalidate_semantic_handle runs first and wins, and after a
            # newer scene revision a refusal here is reported as that drift;
            # this runs at the one point where the handle's query would be
            # re-resolved against the scene - which, under an unproven frame,
            # walks every frame of the application.
            if ownership_refusal is not None:
                raise ownership_refusal
            if not isinstance(scene, dict):
                return {"status": "no_scene"}
            return resolve_query(scene, query, self._previous_targets)

        result = revalidate_semantic_handle(
            handle,
            authority=authority,
            scene=scene,
            resolve=resolve,
            ancestor_labels=lambda node_id: [
                str(entry.get("label") or "")
                for entry in ancestor_path(scene, node_id, max_depth=12)
                if isinstance(scene, dict) and isinstance(entry, dict)
            ],
            freshness="fresh",
        )
        blocker = self._semantic_blocker_truth()
        classification = blocker.get("classification")
        if classification == "blocking":
            recovery_targets = self._deep_find_recovery_targets(
                blocker,
                scene if isinstance(scene, dict) else {},
            )
            if str(result["node_id"]) not in recovery_targets:
                raise SemanticHandleRefusal(
                    "target_blocked",
                    "handle.authority.window",
                    "an exact owned blocker prevents safe target use",
                    {
                        "query": copy.deepcopy(handle.get("query")),
                        "blocker": blocker,
                    },
                )
        elif classification in {"ambiguous", "inconclusive"}:
            recovery_targets = self._deep_find_recovery_targets(
                blocker,
                scene if isinstance(scene, dict) else {},
            )
            target_id = str(result["node_id"])
            if target_id not in recovery_targets:
                owned_scope = owned_popup_read_scope(scene, self._current_window())
                node = ((scene or {}).get("nodes") or {}).get(target_id)
                named_inside_owned_popup = (
                    target_id in owned_scope.get("node_ids", set())
                    and isinstance(node, dict)
                    and bool(str(node.get("name") or "").strip())
                )
                if for_mutation and not named_inside_owned_popup:
                    # Popup evidence alone is `ambiguous`, so a handle mutation
                    # used to be refused unconditionally - even for an item the
                    # tool had just resolved BY NAME and reported readable. That
                    # made Save As unreachable in Notepad's WinUI flyout while
                    # the same click was allowed through a query
                    # (`_unreadable_popup_target` returns early for a labelled
                    # node), so the handle path was stricter than the route the
                    # qualified GTK chooser already uses.
                    #
                    # The risk this guard exists for is BLIND addressing: an
                    # index into blank-labelled menu items names a node, never
                    # its purpose, and a fresh agent clicked `{role: "menu
                    # item", index: 2}` in Text Editor's main menu - Save - and
                    # overwrote the file its task protected (editor-native round
                    # 2). A label carries intent; an index does not. So the
                    # refusal now needs both an unlabelled target and ownership
                    # it cannot prove, and an unnamed or unowned target is
                    # refused exactly as before.
                    raise SemanticHandleRefusal(
                        "target_blocked",
                        "handle.authority.window",
                        "an exact owned blocker prevents safe target use",
                        {
                            "query": copy.deepcopy(handle.get("query")),
                            "blocker": blocker,
                        },
                    )
                if not for_mutation and target_id not in owned_scope.get("node_ids", set()):
                    # Read-only revalidation: exempt only matches within a
                    # proven owned popup.
                    raise SemanticHandleRefusal(
                        "target_blocked",
                        "handle.authority.window",
                        "an exact owned blocker prevents safe target use",
                        {
                            "query": copy.deepcopy(handle.get("query")),
                            "blocker": blocker,
                        },
                    )
        result["blocker"] = blocker
        return result

    @staticmethod
    def _semantic_handle_refusal(
        exc: SemanticHandleRefusal,
        next_step: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """The reply of a refused handle. A relocation the refusal allows is
        its ``next``; otherwise ``next_step``, the call its caller found past
        what refused it, when there is one."""
        refusal = exc.to_dict()
        result: Dict[str, Any] = {
            "status": "refused",
            "outcome": "not_applied",
            "error": exc.code,
            "refusal": refusal,
        }
        if refusal.get("limitations"):
            result["limitations"] = refusal.pop("limitations")
        query = refusal.get("query")
        blocker = refusal.get("blocker")
        is_blocked = (
            exc.code == "target_blocked"
            or (
                isinstance(blocker, dict)
                and blocker.get("classification") in {"blocking", "ambiguous", "inconclusive"}
            )
        )
        has_continuation = isinstance(query, dict) and bool(query) and not is_blocked
        if has_continuation:
            result["next"] = {
                "command": "find",
                "arguments": {
                    "query": copy.deepcopy(query),
                    "scope": "current_window",
                    "fresh": True,
                    "return_handle": True,
                },
                "reason": "relocate after not_applied authority refusal",
            }
        elif next_step is not None:
            result["next"] = next_step
        result["postcondition"] = {
            "verified": False,
            "requires_additional_observation": False,
            "checks": [],
            "mutation_outcome": "not_applied",
            "retry_allowed": False,
            "continuation_available": has_continuation,
            "requires_exact_next_replay": has_continuation,
            "requires_fresh_target": True,
            "terminal": not has_continuation and next_step is None,
            "claim_blocker": exc.code,
        }
        return result

    @staticmethod
    def _deep_find_window_identity(
        projected: Dict[str, Any],
    ) -> str:
        identity = projected.get("identity")
        if not isinstance(identity, dict):
            return ""
        return str(identity.get("hwnd", identity.get("window_id", identity.get("atspi", ""))))

    def _deep_find_window_records(
        self,
        *,
        scope: str,
        budget: FindBudget,
    ) -> tuple[List[tuple[Dict[str, Any], Dict[str, Any], bool]], Optional[str]]:
        platform = self._navigation_brief_platform()
        current_raw = self._current_window()
        current = project_window(current_raw, platform=platform)
        if scope == "current_window":
            if current is None:
                # Nothing is attached. That is an ANSWER, not an outage: the
                # caller must attach, and no retry of this query can change
                # it. Reporting `provider_unavailable` here invented a broken
                # provider and let the caller publish a refusal beside a
                # partial.
                return [], None
            return [(dict(current_raw), current, True)], None

        inventory_partial: Optional[str] = None
        inventory: List[Dict[str, Any]] = []
        list_windows = getattr(self.backend, "list_desktop_windows", None)
        if not callable(list_windows):
            list_windows = getattr(self.backend, "list_windows", None)
        if callable(list_windows):
            try:
                windows = list_windows()
                if not isinstance(windows, list):
                    raise TypeError("window inventory is not an array")
                inventory = [
                    dict(window) for window in windows if isinstance(window, dict)
                ]
                self._reconcile_windows(inventory)
            except Exception as exc:
                inventory_partial = "provider_unavailable"
                # The X server's rows stay searchable; the partial says the
                # registry's were not read.
                inventory = [
                    dict(window)
                    for window in getattr(exc, "windows", None) or []
                    if isinstance(window, dict)
                ]
        candidates: Dict[
            str,
            tuple[Dict[str, Any], Dict[str, Any], bool],
        ] = {}
        current_identity = ""
        if current is not None:
            current_identity = self._deep_find_window_identity(current)
            candidates[current_identity] = (dict(current_raw), current, True)
        raw_candidates = [
            *inventory,
            *(
                dict(raw)
                for raw in self.known_windows.values()
                if isinstance(raw, dict)
            ),
        ]
        for raw in raw_candidates:
            if raw.get("kind") == "wslg_mirror":
                continue
            projected = project_window(raw, platform=platform)
            if projected is None or projected.get("present") is not True:
                continue
            identity = self._deep_find_window_identity(projected)
            if not identity:
                continue
            candidates[identity] = (
                dict(raw),
                projected,
                bool(current_identity and identity == current_identity),
            )
        ordered = sorted(
            candidates.values(),
            key=lambda row: (
                not row[2],
                self._deep_find_window_identity(row[1]),
            ),
        )
        # An inventory read that SUCCEEDED and named zero addressable windows
        # leaves `inventory_partial` None on purpose: that is the answer, not
        # an interruption, and the caller turns it into a refusal.
        if len(ordered) > budget.max_windows:
            ordered = ordered[: budget.max_windows]
            inventory_partial = "window_scope_truncated"
        return ordered, inventory_partial

    def _deep_find_current_window_matches(self, raw_window: Dict[str, Any]) -> bool:
        platform = self._navigation_brief_platform()
        expected = project_window(raw_window, platform=platform)
        actual_raw = self._current_window()
        actual = project_window(actual_raw, platform=platform)
        return bool(
            expected is not None
            and actual is not None
            and self._semantic_native_window_identity(expected)
            == self._semantic_native_window_identity(actual)
            and int(raw_window.get("generation") or 0)
            == int(actual_raw.get("generation") or 0)
        )

    def _deep_find_adopt_provider_generation(self, raw_window: Dict[str, Any]) -> None:
        """Stamp the live provider generation into *raw_window* when only the
        provider changed: same native identity, different worker lifetime."""
        platform = self._navigation_brief_platform()
        expected = project_window(raw_window, platform=platform)
        actual_raw = self._current_window()
        actual = project_window(actual_raw, platform=platform)
        if (
            expected is not None
            and actual is not None
            and self._semantic_native_window_identity(expected)
            == self._semantic_native_window_identity(actual)
        ):
            raw_window["generation"] = int(actual_raw.get("generation") or 0)

    def _deep_find_coverage(
        self,
        scene: Optional[Dict[str, Any]],
        freshness: str,
    ) -> Dict[str, Any]:
        """What this lane's text search reached.

        ``tree`` is always true for a searched window. ``ocr`` is true only
        when the searched scene carries OCR-sourced nodes, i.e. rendered text
        outside the accessibility tree could have matched; otherwise
        ``ocr_reason`` names why not: the last observation's OCR error, a
        fresh provider walk (never OCR'd), or a frame with no recognised
        text.
        """
        nodes = (scene or {}).get("nodes") if isinstance(scene, dict) else None
        has_ocr = isinstance(nodes, dict) and any(
            isinstance(node, dict) and "ocr" in (node.get("sources") or [])
            for node in nodes.values()
        )
        # A node whose text the provider read only a bounded prefix of was
        # not fully compared against the query, so `tree: true` alone would
        # overstate this lane: say which part of the tree was partial.
        truncated = isinstance(nodes, dict) and any(
            isinstance(node, dict) and node.get("text_truncated") is True
            for node in nodes.values()
        )
        partial = {"tree_text_truncated": True} if truncated else {}
        if has_ocr:
            return {"tree": True, "ocr": True, "ocr_reason": None, **partial}
        last_error = getattr(self, "_last_ocr_error", None)
        if last_error:
            reason = last_error
        elif freshness == "fresh":
            reason = "provider_walk_tree_only"
        else:
            reason = "no_text_recognized"
        return {"tree": True, "ocr": False, "ocr_reason": reason, **partial}

    def _deep_find_read_scene(
        self,
        *,
        raw_window: Dict[str, Any],
        current: bool,
        fresh: bool,
        deadline: float,
        max_provider_reads: int,
    ) -> tuple[Optional[Dict[str, Any]], Dict[str, Any], int, Optional[str]]:
        if not fresh and current and isinstance(self.scene, dict):
            scene_state = self._scene_query_state()
            if scene_state.get("status") == "ok":
                provider_status = getattr(
                    self,
                    "_navigation_provider_status",
                    getattr(self.backend, "_last_tree_status", {}),
                )
                status = (
                    copy.deepcopy(provider_status)
                    if isinstance(provider_status, dict)
                    else {}
                )
                partial = (
                    "stale_provider"
                    if status.get("truncated") is True
                    else None
                )
                return self.scene, status, 0, partial
        if max_provider_reads <= 0:
            return None, {}, 0, "provider_read_limit_reached"
        if time.monotonic() >= deadline:
            return None, {}, 0, "deadline_reached"

        read_window = getattr(self.backend, "read_window_scene", None)
        if (
            callable(read_window)
            and self._a11y_client is not None
            and not self._a11y_client.alive
        ):
            # A dead worker is provider churn, not window drift. Restart it
            # before the read and, when the window identity is unchanged,
            # adopt the new provider generation so the drift check below
            # compares application state rather than worker lifetimes.
            self._start_a11y_worker()
            if current:
                self._deep_find_adopt_provider_generation(raw_window)

        def current_snapshot_read() -> Dict[str, Any]:
            snapshot = getattr(self.backend, "snapshot_scene_tree", None)
            if not callable(snapshot):
                snapshot = getattr(self.backend, "snapshot_tree", None)
            if not callable(snapshot):
                raise RuntimeError("provider scene reader is unavailable")
            snapshot_value = snapshot()
            controls_value = (
                snapshot_value.get("controls")
                if isinstance(snapshot_value, dict)
                else snapshot_value
            )
            return {
                "controls": controls_value,
                "provider_status": copy.deepcopy(
                    getattr(self.backend, "_last_tree_status", {}) or {}
                ),
            }

        provider_reads = 0
        provider_status: Dict[str, Any] = {}
        while provider_reads < max_provider_reads:
            if time.monotonic() >= deadline:
                return None, provider_status, provider_reads, "deadline_reached"
            if current and not self._deep_find_current_window_matches(raw_window):
                return None, provider_status, provider_reads, "window_changed_during_search"
            pre_revision = int(self.event_journal.revision)
            try:
                provider_reads += 1
                if callable(read_window):
                    try:
                        read = read_window(
                            raw_window,
                            deadline_ms=int((deadline - time.monotonic()) * 1000),
                        )
                    except Exception:
                        if not current:
                            raise
                        if time.monotonic() >= deadline:
                            return None, {}, provider_reads, "deadline_reached"
                        if provider_reads >= max_provider_reads:
                            return None, {}, provider_reads, "provider_unavailable"
                        if not self._deep_find_current_window_matches(raw_window):
                            return None, {}, provider_reads, "window_changed_during_search"
                        provider_reads += 1
                        read = current_snapshot_read()
                elif current:
                    read = current_snapshot_read()
                else:
                    raise RuntimeError("provider cannot read a detached window")
            except Exception as exc:
                return (
                    None,
                    {"error": type(exc).__name__},
                    provider_reads,
                    "provider_unavailable",
                )
            if not isinstance(read, dict):
                return None, {}, provider_reads, "provider_unavailable"
            controls = read.get("controls")
            if not isinstance(controls, list):
                return None, {}, provider_reads, "provider_unavailable"
            raw_status = read.get("provider_status")
            provider_status = (
                copy.deepcopy(raw_status)
                if isinstance(raw_status, dict)
                else {}
            )
            if current and not self._deep_find_current_window_matches(raw_window):
                return None, provider_status, provider_reads, "window_changed_during_search"
            if time.monotonic() >= deadline:
                return None, provider_status, provider_reads, "deadline_reached"
            if current and pre_revision != int(self.event_journal.revision):
                # Only a new provider capture can recover a raced read. Never
                # search, commit, or mint authority from its discarded controls.
                continue
            scene = build_scene_graph(
                controls,
                [],
                window=raw_window,
                windows=[raw_window],
            )
            scene["source"] = "provider"
            post_revision = int(self.event_journal.revision)
            if time.monotonic() >= deadline:
                return None, provider_status, provider_reads, "deadline_reached"
            if current and pre_revision != post_revision:
                continue
            partial = (
                "stale_provider" if provider_status.get("truncated") is True else None
            )
            if current and partial is None:
                self.scene = scene
                # Built without the scene it replaces, so its ids continue
                # from none of the scenes kept: compared with it, a control
                # that only changed its id would read as removed and added.
                self._superseded_scenes.clear()
                self._remember_published_shortcuts(scene)
                self._last_controls = copy.deepcopy(controls)
                self._navigation_provider_status = copy.deepcopy(provider_status)
                self._navigation_scene_generation += 1
                self._scene_revision = post_revision
                self._mutation_scene_dirty = False
                self.event_journal.mark_snapshot(post_revision)
            return scene, provider_status, provider_reads, partial
        return None, provider_status, provider_reads, "scene_changed_during_search"

    def _detached_semantic_authority(
        self,
        *,
        raw_window: Dict[str, Any],
        projected_window: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Bind a detached provider read without claiming a current attachment."""

        source_cache = getattr(self, "_navigation_runtime_source", None)
        if not isinstance(source_cache, dict):
            source_cache = project_runtime_source(
                self.runtime_provenance(),
                protocol=self.PROTOCOL_VERSION,
            )
            self._navigation_runtime_source = source_cache
        watcher = self._event_watcher
        watcher_generation = getattr(
            watcher,
            "generation",
            self._event_stream_epoch,
        )
        try:
            watcher_generation = int(watcher_generation)
        except (TypeError, ValueError):
            watcher_generation = int(self._event_stream_epoch)
        platform = self._navigation_brief_platform()
        native_identity = self._semantic_native_window_identity(
            projected_window,
        )
        if native_identity is None:
            raise SemanticHandleRefusal(
                "no_attachment",
                "handle.authority.window.identity",
                "detached native window has no authoritative identity",
            )
        return {
            "platform": platform,
            "router_source": router_source_identity(source_cache),
            "child_protocol": int(self.PROTOCOL_VERSION),
            "serving_runtime_sha256": serving_runtime_sha256(source_cache),
            "session_generation": str(self._runjournal.run_id),
            "watcher_generation": watcher_generation,
            "window": {
                "identity": native_identity,
                "generation": int(raw_window.get("generation") or 0),
            },
            "attachment": self._semantic_attachment(
                platform=platform,
                projected_window=projected_window,
                native_identity=native_identity,
            ),
            "scene_revision": self._semantic_scene_revision(),
            "provider_snapshot": "provider:pending",
        }

    def _mint_deep_find_handle(
        self,
        *,
        scene: Dict[str, Any],
        raw_window: Dict[str, Any],
        projected_window: Dict[str, Any],
        current: bool,
        query: Dict[str, Any],
        node_id: str,
        freshness: str,
    ) -> Dict[str, Any]:
        ownership_refusal = self._ownership_handle_refusal()
        if ownership_refusal is not None:
            # The match stays as read-only evidence; search_scene withholds
            # the handle and names this code in `handle_unavailable`.
            raise ownership_refusal
        # The caller already captured under find's read/deadline budget. A
        # fresh=True authority probe here could silently observe again.
        try:
            authority = self._semantic_handle_authority(
                fresh=current and scene is self.scene and freshness == "fresh",
                refresh_scene=False,
            )
        except SemanticHandleRefusal as exc:
            if exc.code not in {"no_scene", "no_attachment"}:
                raise
            authority = self._detached_semantic_authority(
                raw_window=raw_window,
                projected_window=projected_window,
            )
        native_identity = self._semantic_native_window_identity(
            projected_window,
        )
        if native_identity is None:
            raise SemanticHandleRefusal(
                "no_attachment",
                "handle.authority.window.identity",
                "provider window has no authoritative native identity",
            )
        if current and authority["window"] != {
            "identity": native_identity,
            "generation": int(raw_window.get("generation") or 0),
        }:
            raise SemanticHandleRefusal(
                "window_identity_drift",
                "handle.authority.window",
                "deep-find attachment changed after its provider capture",
            )
        authority["window"] = {
            "identity": native_identity,
            "generation": int(raw_window.get("generation") or 0),
        }
        authority["attachment"] = self._semantic_attachment(
            platform=self._navigation_brief_platform(),
            projected_window=projected_window,
            native_identity=native_identity,
        )
        nodes = scene.get("nodes")
        node = nodes.get(node_id) if isinstance(nodes, dict) else None
        if not isinstance(node, dict):
            raise SemanticHandleRefusal(
                "target_inconclusive",
                "target",
                "deep-find target is absent from its provider scene",
            )
        authority["provider_snapshot"] = provider_snapshot_identity(
            scene,
            node_id,
            node,
        )
        ancestors = [
            str(row.get("label") or "")
            for row in ancestor_path(scene, node_id, max_depth=12)
            if isinstance(row, dict)
        ]
        return mint_semantic_handle(
            authority=authority,
            query=query,
            scene=scene,
            node_id=node_id,
            node=node,
            ancestor_labels=ancestors,
            freshness=freshness,
        )

    def _propose_popup_escape(
        self, all_limitations: List[Dict[str, Any]], *, reason: str
    ) -> Optional[Dict[str, Any]]:
        """The Escape that would close the current window's popup, or
        ``None`` with a ``popup_recovery_unsupported`` limitation naming
        what is missing.

        Escape is proposed (never executed) only when nothing else can
        receive it: exact focused current X11 identity, the retained scene
        is current, no external modal ambiguity, and the blocker evidence is
        popup-only — no native modal or dialog may be up. focused/pid_source
        authority is the enhanced windows-inventory observation row for
        this exact identity; get_window_info() omits pid_source entirely.
        """
        current_raw = self._current_window()
        current_owned_scope = owned_popup_read_scope(self.scene, current_raw)
        owner_identity = current_owned_scope.get("owner_identity")
        blocker_now = self._semantic_blocker_truth()
        scene_current = not any(
            lim.get("code") in {"no_scene", "stale"}
            for lim in blocker_now.get("limitations") or []
        )
        popup_only_evidence = bool(blocker_now.get("evidence")) and all(
            ev.get("source") == "retained_scene_popup"
            for ev in blocker_now.get("evidence") or []
        )
        no_external_modal = self._active_external_modal() is None
        inventory_row = None
        list_windows = getattr(self.backend, "list_windows", None)
        if callable(list_windows):
            try:
                inventory_rows = list_windows() or []
            except Exception:
                inventory_rows = []
            for row in inventory_rows:
                if (
                    isinstance(row, dict)
                    and str(row.get("window_id") or "")
                    == str(current_raw.get("window_id") or "")
                ):
                    inventory_row = row
                    break
        focus_source = inventory_row if inventory_row else current_raw
        focused = bool(focus_source.get("focused"))
        pid_source = (
            (inventory_row or {}).get("pid_source")
            if inventory_row is not None
            else current_raw.get("pid_source")
        )
        missing: List[str] = []
        if not current_owned_scope.get("popup_ids"):
            missing.append("owned_popup_scope")
        if owner_identity is None:
            missing.append("owner_identity")
        if not focused:
            missing.append("focused")
        if pid_source != "x11":
            missing.append("x11_pid_source")
        if not scene_current:
            missing.append("current_scene")
        if not popup_only_evidence:
            missing.append("popup_only_blocker_evidence")
        if not no_external_modal:
            missing.append("external_modal_clear")
        if missing:
            all_limitations.append({
                "code": "popup_recovery_unsupported",
                "missing_prerequisites": missing,
                "message": (
                    "Escape recovery prerequisites unmet: "
                    + ", ".join(missing)
                ),
            })
            return None
        return {
            "command": "act",
            "arguments": {
                "action": {
                    "type": "press_key",
                    "key": "Escape",
                }
            },
            "reason": reason,
        }

    @staticmethod
    def _deep_find_recovery_targets(
        blocker: Dict[str, Any],
        scene: Dict[str, Any],
    ) -> set[str]:
        targets: set[str] = set()
        for row in blocker.get("recovery") or []:
            if not isinstance(row, dict):
                continue
            request = row.get("request")
            action = (
                request.get("action")
                if isinstance(request, dict)
                else None
            )
            if not isinstance(action, dict):
                continue
            target = action.get("target")
            if isinstance(target, str) and target:
                targets.add(target)
            query = action.get("query")
            if not isinstance(query, dict):
                continue
            resolution = resolve_query(scene, query)
            if (
                resolution.get("status") == "resolved"
                and resolution.get("node_id")
            ):
                targets.add(str(resolution["node_id"]))
        return targets

    @staticmethod
    def _deep_find_recovery_request(
        blocker: Dict[str, Any],
        scene: Dict[str, Any],
        node_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Return the source-authored request for one exact recovery target."""

        for row in blocker.get("recovery") or []:
            if not isinstance(row, dict):
                continue
            request = row.get("request")
            action = (
                request.get("action")
                if isinstance(request, dict)
                else None
            )
            if not isinstance(action, dict):
                continue
            target = action.get("target")
            matches = isinstance(target, str) and target == node_id
            query = action.get("query")
            if not matches and isinstance(query, dict):
                resolution = resolve_query(scene, query)
                matches = (
                    resolution.get("status") == "resolved"
                    and str(resolution.get("node_id") or "") == node_id
                )
            if matches:
                return copy.deepcopy(request)
        return None

    def _deep_find_realize(
        self,
        *,
        query: Dict[str, Any],
        target: Dict[str, Any],
        policy: RealizationPolicy,
        raw_window: Dict[str, Any],
        projected_window: Dict[str, Any],
        deadline: float,
        return_handle: bool,
        max_provider_reads: int,
    ) -> tuple[
        Optional[Dict[str, Any]],
        Optional[Dict[str, Any]],
        int,
        Optional[str],
    ]:
        state = str(target.get("state") or "inconclusive")
        unrealized_partial = (
            "off_viewport_unrealized"
            if state == "off_viewport"
            else "virtualization_unresolved"
            if state == "virtualized"
            else "collapsed_unrealized"
        )
        if _current_window_ownership_gap(self.backend) is not None:
            # Realization scrolls or expands by selector through the same
            # application-wide walk a query mutation would; it stays
            # unrealized (the find already carries the ownership limitation).
            return None, None, 0, unrealized_partial
        mechanism: Optional[str] = None
        dispatch = None
        selector = {
            key: copy.deepcopy(query[key])
            for key in ("name", "role", "index")
            if key in query
        }
        if state in {"off_viewport", "virtualized"}:
            if (
                "provider_native" in policy.mechanisms
                and callable(getattr(self.backend, "scroll_into_view", None))
            ):
                mechanism = "provider_native"
                dispatch = lambda: self.backend.scroll_into_view(**selector)
            elif "scroll" in policy.mechanisms:
                mechanism = "scroll"
        elif (
            state == "collapsed"
            and "navigation_safe_expand" in policy.mechanisms
            and callable(getattr(self.backend, "set_expanded", None))
        ):
            mechanism = "navigation_safe_expand"
            dispatch = lambda: self.backend.set_expanded(True, **selector)
        if mechanism is None:
            return None, None, 0, unrealized_partial
        if time.monotonic() >= deadline:
            return None, None, 0, "deadline_reached"
        if max_provider_reads <= 0:
            return None, None, 0, "provider_read_limit_reached"

        pre_handle = target.get("handle")
        pre_handle_id = (
            pre_handle.get("handle_id")
            if isinstance(pre_handle, dict)
            else None
        )
        consumed_handle_id = target.get(
            "consumed_handle_id",
            pre_handle_id,
        )
        pre_revision = self._semantic_scene_revision()
        outcome = "not_applied"
        method = None
        error = None
        transitions = 0
        if mechanism == "scroll":
            resolution = {
                "status": "resolved",
                "node_id": str(target.get("node_id") or ""),
            }
            resolution, transitions = self._scroll_into_view(
                query,
                resolution,
                max_transitions=policy.max_view_transitions,
            )
            outcome = "applied" if transitions else "not_applied"
            method = "session_scroll"
            if resolution.get("status") != "resolved":
                error = str(
                    resolution.get("error")
                    or resolution.get("status")
                    or "scroll_failed"
                )
        else:
            try:
                if dispatch is None:
                    raise RuntimeError("realization dispatch is unavailable")
                method = dispatch()
                outcome = "applied"
                transitions = 1
            except Exception as exc:
                outcome = str(getattr(exc, "outcome", "unknown"))
                error = type(exc).__name__
                transitions = 1 if outcome != "not_applied" else 0
        if outcome != "not_applied":
            self._mutation_scene_dirty = True
            invalidate = getattr(self.backend, "invalidate_caches", None)
            if callable(invalidate):
                try:
                    invalidate()
                except Exception:
                    pass

        post_scene, provider_status, provider_reads, read_partial = (
            self._deep_find_read_scene(
                raw_window=raw_window,
                current=True,
                fresh=True,
                deadline=deadline,
                max_provider_reads=max_provider_reads,
            )
        )
        receipt: Dict[str, Any] = {
            "request": {
                "mechanism": mechanism,
                "handle_id": consumed_handle_id,
                "revalidated_handle_id": pre_handle_id,
            },
            "pre": {
                "scene_revision": pre_revision,
                "state": state,
            },
            "dispatch": {
                "outcome": outcome,
                "method": safe_label(str(method), cap=96) if method is not None else None,
                "error": error,
            },
            "post": {
                "scene_revision": self._semantic_scene_revision(),
                "provider_revision": (
                    provider_scene_identity(post_scene)
                    if isinstance(post_scene, dict)
                    else None
                ),
                "verified": False,
            },
            "changed_view": outcome != "not_applied",
            "view_transitions": transitions,
        }
        if not isinstance(post_scene, dict) or read_partial is not None:
            return None, receipt, provider_reads, read_partial or "provider_unavailable"
        blocker = self._semantic_blocker_truth()
        recovery_targets = self._deep_find_recovery_targets(
            blocker,
            post_scene,
        )
        try:
            searched = search_scene(
                scene=post_scene,
                query=query,
                mint_handle=lambda handle_query, node_id: self._mint_deep_find_handle(
                    scene=post_scene,
                    raw_window=raw_window,
                    projected_window=projected_window,
                    current=True,
                    query=handle_query,
                    node_id=node_id,
                    freshness="fresh",
                ),
                return_handle=True,
                blocked=lambda node_id: (
                    blocker.get("classification") == "blocking"
                    and node_id not in recovery_targets
                ),
                other_window=False,
            )
        except SemanticHandleRefusal as exc:
            partial = (
                "scene_changed_during_search"
                if exc.code == "stale_scene"
                else "window_changed_during_search"
                if exc.code in {"window_identity_drift", "window_generation_drift"}
                else "provider_unavailable"
            )
            return None, receipt, provider_reads, partial
        if not self._deep_find_current_window_matches(raw_window):
            return None, receipt, provider_reads, "window_changed_during_search"
        if self._scene_query_state().get("status") != "ok":
            return None, receipt, provider_reads, "scene_changed_during_search"
        if time.monotonic() >= deadline:
            return None, receipt, provider_reads, "deadline_reached"
        internal = searched.get("internal") or []
        if len(internal) != 1 or internal[0].get("state") != "visible":
            partial = read_partial or unrealized_partial
            return searched, receipt, provider_reads, partial
        post_handle = internal[0].get("handle")
        if isinstance(pre_handle, dict) and isinstance(post_handle, dict):
            if pre_handle.get("observed") != post_handle.get("observed"):
                receipt["post"]["identity_drift"] = True
                return None, receipt, provider_reads, "scene_changed_during_search"
        receipt["post"]["verified"] = True
        if not return_handle:
            for row in searched.get("matches") or []:
                if isinstance(row, dict):
                    row["handle"] = None
        return searched, receipt, provider_reads, read_partial

    @staticmethod
    def _deep_find_refusal(
        exc: DeepFindRefusal | SemanticHandleRefusal,
    ) -> Dict[str, Any]:
        refusal = exc.to_dict()
        result: Dict[str, Any] = {
            "status": "refused",
            "outcome": "not_applied",
            "error": exc.code,
            "refusal": refusal,
        }
        if refusal.get("limitations"):
            result["limitations"] = refusal.pop("limitations")
        return result

    @staticmethod
    def _deep_find_next_operation(
        *,
        node: Dict[str, Any],
        handle: Any,
        state: str,
        current: bool,
        recovery_request: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        if not current or not isinstance(handle, dict):
            return None
        if state in {"off_viewport", "virtualized"}:
            return {
                "command": "scroll_into_view",
                "arguments": {
                    "handle": copy.deepcopy(handle),
                },
                "reason": (
                    "one current target is outside the visible viewport; "
                    "realize it before input"
                ),
            }
        role = str(node.get("role") or "").strip().casefold()
        click_roles = {
            "button",
            "check box",
            "checkbox",
            "hyperlink",
            "push button",
            "radio button",
            "toggle button",
        }
        if (
            state != "visible"
            or node.get("actionable") is not True
            or role not in click_roles
        ):
            return None
        if recovery_request is not None:
            return {
                "command": "act",
                "arguments": copy.deepcopy(recovery_request),
                "reason": (
                    "one current visible source-labeled blocker recovery; "
                    "replay its exact action and postcondition"
                ),
            }
        query = handle.get("query")
        if not isinstance(query, dict):
            return None
        return {
            "command": "act",
            "arguments": {
                "action": {
                    "type": "click",
                    "query": copy.deepcopy(query),
                }
            },
            "reason": (
                "one current visible actionable semantic target; the exact "
                "query is re-resolved at dispatch and refuses ambiguity"
            ),
        }



    def _current_window_ownership_refusal(
        self,
        portable_query: Dict[str, Any],
        find_budget: FindBudget,
    ) -> Optional[Dict[str, Any]]:
        """Fail closed when the bound window's controls cannot be told apart.

        A native binding whose accessibility application shows several
        independent frames walks all of them; attributing that walk to the
        bound window would publish a sibling's controls as its own, and an
        empty answer would claim the exact window was searched. Neither is
        true, so the answer is `inconclusive` with a decision code. An
        attachment that binds an exact AT-SPI frame does not have the gap.
        """
        ownership = _current_window_ownership_gap(self.backend)
        if ownership is None:
            return None
        # The payload contract pins ``next`` to whole-request continuations,
        # so the ownership route rides beside the sentence that needs it -
        # on the limitation row, which the contract digest does not bind.
        return make_payload(
            status="inconclusive",
            scope="current_window",
            query=portable_query,
            searched_windows=[],
            matches=[],
            budget=find_budget,
            freshness="unknown",
            # The frozen refusal vocabulary already has the decision:
            # current_window is not a scope this binding can answer. The
            # stable reason rides a limitation, outside the contract digest.
            refusal={"code": "unsupported_scope", "path": "request.scope"},
            limitations=[
                {
                    "code": "window_ownership_ambiguous",
                    "reason": str(ownership.get("reason") or "ownership_unknown"),
                    "message": (
                        f"{_ownership_unproven(ownership)}; "
                        f"{_CURRENT_WINDOW_UNAVAILABLE}. To read or act on this "
                        "window's controls, take next. Scope active_platform "
                        "is a read-only search: its matches cannot be typed "
                        "into or clicked on this binding"
                    ),
                    "next": _ownership_target_refusal_next(self.backend, self.scene),
                }
            ],
        )


    def find(
        self,
        query: Optional[Dict[str, Any]] = None,
        *,
        handle: Optional[Dict[str, Any]] = None,
        scope: str = "current_window",
        fresh: bool = False,
        return_handle: bool = True,
        read_text: bool = False,
        realization: Optional[Dict[str, Any]] = None,
        budget: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Search exact window scope or freshly revalidate one semantic handle.

        ``read_text`` reads each returned match's full text through the
        provider's Text interface (a read, needing no mutation grant),
        capped at :data:`FIND_TEXT_READ_CAP` characters with
        ``text_truncated``/``text_total`` when longer."""

        if hasattr(self, "invalidate_external_modals_cache"):
            self.invalidate_external_modals_cache()
        if (query is None) == (handle is None):
            raise ScriptError("find requires exactly one of query or handle")
        if scope not in LOCAL_NAVIGATION_SCOPES:
            return self._deep_find_refusal(
                DeepFindRefusal(
                    "unsupported_scope",
                    "request.scope",
                    self._unfederated_scope_message("find"),
                )
            )
        try:
            find_budget = FindBudget.parse(budget)
            policy = RealizationPolicy.parse(realization, budget=find_budget)
        except DeepFindRefusal as exc:
            return self._deep_find_refusal(exc)
        deadline = time.monotonic() + (find_budget.deadline_ms / 1000.0)

        if handle is not None:
            if not isinstance(handle, dict):
                raise ScriptError("find handle must be an object")
            try:
                portable_query = portable_semantic_query(handle.get("query") or {})
                if scope == "current_window":
                    ambiguous = self._current_window_ownership_refusal(
                        portable_query, find_budget
                    )
                    if ambiguous is not None:
                        return ambiguous
                revalidated = self._revalidate_semantic_handle(handle, for_mutation=False)
            except SemanticHandleRefusal as exc:
                return self._deep_find_refusal(exc)
            scene = self.scene
            current_raw = self._current_window()
            projected = project_window(
                current_raw,
                platform=self._navigation_brief_platform(),
            )
            if not isinstance(scene, dict) or projected is None:
                return self._deep_find_refusal(
                    DeepFindRefusal(
                        "no_scene",
                        "handle.authority.scene_revision",
                        "semantic handle has no current provider scene",
                    )
                )
            owned_scope = owned_popup_read_scope(scene, current_raw)
            popup_read_nodes = set(owned_scope.get("node_ids") or ())
            node_id = str(revalidated["node_id"])
            node = (scene.get("nodes") or {}).get(node_id) or {}
            blocker = revalidated.get("blocker") or self._semantic_blocker_truth()
            recovery_targets = self._deep_find_recovery_targets(
                blocker,
                scene,
            )
            state = (
                "blocked"
                if blocker.get("classification") == "blocking"
                and node_id not in recovery_targets
                else "virtualized"
                if (node.get("state") or {}).get("virtualized") is True
                else "hidden"
                if (node.get("state") or {}).get("hidden") is True
                else "off_viewport"
                if (node.get("state") or {}).get("offscreen") is True
                else "collapsed"
                if (node.get("state") or {}).get("collapsed") is True
                else "visible"
            )
            match = {
                "handle": revalidated["handle"] if return_handle or policy.enabled else None,
                "state": state,
                "ancestor_path": list(
                    (revalidated["handle"].get("observed") or {}).get(
                        "ancestor_path"
                    )
                    or []
                ),
                "rank": 1,
                "observed": observed_identity(node),
            }
            searched_window = {
                "platform": self._navigation_brief_platform(),
                "identity": self._deep_find_window_identity(projected),
                "generation": int(current_raw.get("generation") or 0),
                "current": True,
                "provider_revision": provider_scene_identity(scene),
                "provider_reads": 0,
                "freshness": "fresh",
                "complete": True,
                "status": "searched",
                "match_count": 1,
                "realization": None,
                "limitations": list(owned_scope.get("limitations") or []),
            }
            next_operation = self._deep_find_next_operation(
                node=dict(node),
                handle=match.get("handle"),
                state=state,
                current=True,
                recovery_request=self._deep_find_recovery_request(
                    blocker,
                    scene,
                    node_id,
                ),
            )
            if node_id in popup_read_nodes and (
                next_operation is None
                or next_operation.get("command") == "act"
            ):
                # Read-only owned-popup matches grant no mutation authority:
                # the generic act-click continuation is withheld.
                next_operation = None
            if (
                policy.enabled
                and state in {
                    "off_viewport",
                    "virtualized",
                    "collapsed",
                }
                and node_id not in popup_read_nodes
            ):
                realized, receipt, realized_reads, partial = self._deep_find_realize(
                    query=portable_query,
                    target={
                        "node_id": node_id,
                        "state": state,
                        "handle": revalidated["handle"],
                        "consumed_handle_id": handle.get("handle_id"),
                    },
                    policy=policy,
                    raw_window=current_raw,
                    projected_window=projected,
                    deadline=deadline,
                    return_handle=return_handle,
                    max_provider_reads=find_budget.max_provider_reads,
                )
                searched_window["realization"] = receipt
                searched_window["provider_reads"] += realized_reads
                if realized is not None and len(realized.get("matches") or []) == 1:
                    match = realized["matches"][0]
                    state = str(match.get("state") or "inconclusive")
                if partial is not None:
                    state = "inconclusive"
                    searched_window["complete"] = False
                    searched_window["status"] = partial
                if receipt is not None:
                    searched_window["provider_revision"] = (
                        receipt["post"]["provider_revision"] if realized is not None else None
                    )
                    searched_window["freshness"] = "fresh" if realized is not None else "unknown"
                    searched_window["match_count"] = 1 if realized is not None else 0
                return make_payload(
                    status=state,
                    scope=scope,
                    query=portable_query,
                    searched_windows=[searched_window],
                    matches=[] if receipt is not None and realized is None else [match],
                    budget=find_budget,
                    freshness=searched_window["freshness"],
                    partial=partial,
                    next_operation=None,
                    limitations=list(owned_scope.get("limitations") or []) or None,
                )
            if read_text:
                match.update(_match_text_read(self, node_id, match))
                match.update(_match_whole_name(self, node_id))
            if not return_handle:
                match["handle"] = None
            return make_payload(
                status=state,
                scope=scope,
                query=portable_query,
                searched_windows=[searched_window],
                matches=[match],
                budget=find_budget,
                freshness="fresh",
                next_operation=next_operation,
                limitations=list(owned_scope.get("limitations") or []) or None,
            )

        if not isinstance(query, dict):
            raise ScriptError("find requires a query object")
        try:
            portable_query = portable_semantic_query(query)
        except SemanticHandleRefusal as exc:
            return self._deep_find_refusal(exc)
        if scope == "current_window":
            ambiguous = self._current_window_ownership_refusal(
                portable_query, find_budget
            )
            if ambiguous is not None:
                return ambiguous
        records, partial = self._deep_find_window_records(
            scope=scope,
            budget=find_budget,
        )
        if not records:
            # A refusal is an answer, a partial is an interruption - and this
            # payload used to carry both, which the contract checker rejects
            # (`reason_provenance_violations`). Say the one reason we have:
            # the provider failed mid-read, or there is nothing attached.
            if partial is not None:
                return make_payload(
                    status="inconclusive",
                    scope=scope,
                    query=portable_query,
                    searched_windows=[],
                    matches=[],
                    budget=find_budget,
                    freshness="unknown",
                    partial=partial,
                )
            return make_payload(
                status="inconclusive",
                scope=scope,
                query=portable_query,
                searched_windows=[],
                matches=[],
                budget=find_budget,
                freshness="unknown",
                refusal={"code": "no_attachment", "path": "request.scope"},
            )
        if scope == "current_window" and self.scene is None and not fresh:
            raw_window, projected_window, current = records[0]
            return make_payload(
                status="inconclusive",
                scope=scope,
                query=portable_query,
                searched_windows=[
                    {
                        "platform": self._navigation_brief_platform(),
                        "identity": self._deep_find_window_identity(
                            projected_window
                        ),
                        "generation": int(raw_window.get("generation") or 0),
                        "current": current,
                        "provider_revision": None,
                        "provider_reads": 0,
                        "freshness": "unknown",
                        "complete": False,
                        "status": "provider_read_required",
                        "match_count": 0,
                        "realization": None,
                    }
                ],
                matches=[],
                budget=find_budget,
                freshness="unknown",
                partial="provider_unavailable",
                next_operation={
                    "command": "observe",
                    "arguments": {"verbosity": "compact"},
                    "reason": (
                        "The retained scene is unavailable; take one complete "
                        "compact observation before repeating this semantic "
                        "query."
                    ),
                },
            )

        searched_windows: List[Dict[str, Any]] = []
        matches: List[Dict[str, Any]] = []
        internal: List[Dict[str, Any]] = []
        # How many controls matched, which can be more than the rows carried.
        found_total = 0
        provider_reads = 0
        registered_states: List[Dict[str, Any]] = []
        semantic_refusal: Optional[Dict[str, str]] = None
        searched_scenes: List[Dict[str, Any]] = []
        searched_scene_windows: List[Tuple[str, bool]] = []
        all_limitations: List[Dict[str, Any]] = []
        all_popup_read_nodes: set[str] = set()
        current_blocking = False
        for raw_window, projected_window, current in records:
            read_fresh = bool(fresh or not current)
            if read_fresh and provider_reads >= find_budget.max_provider_reads:
                partial = partial or "provider_read_limit_reached"
                searched_windows.append(
                    {
                        "platform": self._navigation_brief_platform(),
                        "identity": self._deep_find_window_identity(projected_window),
                        "generation": int(raw_window.get("generation") or 0),
                        "current": current,
                        "provider_revision": None,
                        "provider_reads": 0,
                        "freshness": "unknown",
                        "complete": False,
                        "status": "provider_read_limit_reached",
                        "match_count": 0,
                        "realization": None,
                    }
                )
                continue
            scene, provider_status, consumed, read_partial = (
                self._deep_find_read_scene(
                    raw_window=raw_window,
                    current=current,
                    fresh=read_fresh,
                    deadline=deadline,
                    max_provider_reads=find_budget.max_provider_reads - provider_reads,
                )
            )
            provider_reads += consumed
            window_freshness = (
                "fresh"
                if consumed > 0 and scene is not None
                else "retained_current"
            )
            if read_partial is not None:
                partial = partial or read_partial
            searched_window: Dict[str, Any] = {
                "platform": self._navigation_brief_platform(),
                "identity": self._deep_find_window_identity(projected_window),
                "generation": int(raw_window.get("generation") or 0),
                "current": current,
                "provider_revision": (
                    provider_scene_identity(scene)
                    if isinstance(scene, dict)
                    else None
                ),
                "provider_reads": consumed,
                "freshness": window_freshness if scene is not None else "unknown",
                "complete": bool(
                    isinstance(scene, dict)
                    and read_partial is None
                    and provider_status.get("truncated") is not True
                ),
                "status": (
                    "searched"
                    if isinstance(scene, dict) and read_partial is None
                    else read_partial or "provider_unavailable"
                ),
                "match_count": 0,
                "realization": None,
                "coverage": self._deep_find_coverage(scene, window_freshness),
            }
            searched_windows.append(searched_window)
            owned_scope = (
                owned_popup_read_scope(scene, raw_window)
                if current
                else {
                    "node_ids": set(),
                    "popup_ids": [],
                    "owner_identity": None,
                    "limitations": [],
                }
            )
            popup_read_nodes = set(owned_scope.get("node_ids") or ())
            all_popup_read_nodes.update(popup_read_nodes)
            window_limitations = list(owned_scope.get("limitations") or [])
            all_limitations.extend(window_limitations)
            searched_window["limitations"] = list(window_limitations)
            if not isinstance(scene, dict):
                continue
            blocker = (
                self._semantic_blocker_truth()
                if current
                else {"classification": "none", "recovery": []}
            )
            if current:
                current_blocking = blocker.get("classification") == "blocking"
            recovery_targets = self._deep_find_recovery_targets(
                blocker,
                scene,
            )
            try:
                searched = search_scene(
                    scene=scene,
                    query=portable_query,
                    mint_handle=lambda handle_query, node_id, s=scene, raw=raw_window, projected=projected_window, is_current=current, freshness=window_freshness: self._mint_deep_find_handle(
                        scene=s,
                        raw_window=raw,
                        projected_window=projected,
                        current=is_current,
                        query=handle_query,
                        node_id=node_id,
                        freshness=freshness,
                    ),
                    return_handle=return_handle or policy.enabled,
                    blocked=lambda node_id, b=blocker, recovery=recovery_targets: (
                        b.get("classification") == "blocking"
                        and node_id not in recovery
                    ),
                    other_window=not current,
                    match_limit=(
                        find_budget.max_results if find_budget.results_asked else None
                    ),
                )
            except SemanticHandleRefusal as exc:
                cause = (
                    "scene_changed_during_search"
                    if exc.code == "stale_scene"
                    else "window_changed_during_search"
                    if exc.code in {"window_identity_drift", "window_generation_drift"}
                    else "provider_unavailable"
                )
                partial = partial or cause
                searched_window["complete"] = False
                searched_window["status"] = cause
                searched_window["provider_revision"] = None
                searched_window["freshness"] = "unknown"
                continue
            search_partial = None
            if current and not self._deep_find_current_window_matches(raw_window):
                search_partial = "window_changed_during_search"
            elif current and self._scene_query_state().get("status") != "ok":
                search_partial = "scene_changed_during_search"
            elif time.monotonic() >= deadline:
                search_partial = "deadline_reached"
            if search_partial is not None:
                partial = partial or search_partial
                searched_window["complete"] = False
                searched_window["status"] = search_partial
                searched_window["provider_revision"] = None
                searched_window["freshness"] = "unknown"
                continue
            searched_scenes.append(scene)
            searched_scene_windows.append(
                (self._deep_find_window_identity(projected_window), current)
            )
            resolution_status = str(
                searched.get("resolution_status") or "unknown"
            )
            searched_window["resolution"] = resolution_status
            if resolution_status in {
                "scope_not_found",
                "anchor_not_found",
            }:
                searched_window["complete"] = False
                searched_window["status"] = "target_inconclusive"
                semantic_refusal = {
                    "code": "target_inconclusive",
                    "path": "request.query",
                }
            window_matches = searched.get("matches") or []
            found_total += max(
                int(searched.get("match_count") or 0), len(window_matches))
            read_as = (searched.get("resolution") or {}).get("role_read_as")
            if read_as and not any(
                row.get("code") == "role_read_as" for row in all_limitations
            ):
                # The role asked for is one no control here has; say which
                # role the matches do have, so the next call can name it.
                asked_role = " ".join(str(portable_query.get("role") or "").casefold().split())
                all_limitations.append({
                    "code": "role_read_as",
                    "role": asked_role,
                    "read_as": read_as,
                    "message": (
                        f"no control here has the role '{asked_role}'; "
                        f"it was read as '{read_as}'"
                    ),
                })
            window_internal = searched.get("internal") or []
            if blocker.get("classification") in {
                "ambiguous",
                "inconclusive",
            }:
                unresolved_blocker_target = not window_internal
                for index, row in enumerate(window_internal):
                    if not isinstance(row, dict):
                        continue
                    node_id_str = str(row.get("node_id") or "")
                    if node_id_str in recovery_targets:
                        continue
                    if node_id_str in popup_read_nodes:
                        # Exempt ONLY read-only within-popup matches from ambiguous blocker penalty
                        continue
                    unresolved_blocker_target = True
                    row["state"] = "inconclusive"
                    if (
                        index < len(window_matches)
                        and isinstance(window_matches[index], dict)
                    ):
                        window_matches[index]["state"] = "inconclusive"
                if unresolved_blocker_target:
                    partial = partial or "blocker_inconclusive"
            if any(
                isinstance(row, dict)
                and str(row.get("node_id") or "") in popup_read_nodes
                for row in window_internal
            ):
                all_limitations.append({
                    "code": "owned_popup_read_only",
                    "message": (
                        "match is read-only inside owned popup; "
                        "no mutation authorization"
                    ),
                })
            searched_window["match_count"] = len(window_matches)
            # A match names the window it lives in, so a
            # multi-window ambiguity never leaves the agent to guess the lane.
            match_window = {
                "platform": searched_window["platform"],
                "identity": searched_window["identity"],
            }
            for row in window_matches:
                if isinstance(row, dict):
                    row["window"] = dict(match_window)
                    matches.append(row)
            for row in window_internal:
                if not isinstance(row, dict):
                    continue
                internal.append(
                    {
                        **row,
                        "raw_window": raw_window,
                        "projected_window": projected_window,
                        "current": current,
                        "searched_window": searched_window,
                        "next": self._deep_find_next_operation(
                            node=dict(
                                (scene.get("nodes") or {}).get(
                                    str(row.get("node_id") or ""),
                                    {},
                                )
                            ),
                            handle=row.get("handle"),
                            state=str(
                                row.get("state") or "inconclusive"
                            ),
                            current=current,
                            recovery_request=self._deep_find_recovery_request(
                                blocker,
                                scene,
                                str(row.get("node_id") or ""),
                            ),
                        ),
                    }
                )
            if not window_matches:
                registered = registered_unrealized_state(scene, portable_query)
                if registered is not None:
                    searched_window["discovery"] = copy.deepcopy(registered)
                    registered_states.append(registered)
            else:
                # A role-only enumeration of a registered
                # filter-driven population names its filter control.
                population = registered_population(scene, portable_query)
                if population is not None:
                    searched_window["discovery"] = population

        if len(matches) > find_budget.max_results:
            matches = matches[: find_budget.max_results]
            internal = internal[: find_budget.max_results]
            partial = partial or "result_limit_reached"
        for rank, row in enumerate(matches, start=1):
            row["rank"] = rank
        if read_text:
            for row, secret in zip(matches, internal):
                row.update(_match_text_read(self, (secret or {}).get("node_id"), row))
                row.update(_match_whole_name(self, (secret or {}).get("node_id")))

        # Rows an exact winner outranked are listed, not counted: the query
        # still resolved to the winner.
        primary = [row for row in internal if not row.get("outranked")]
        if len(primary) > 1:
            status = "ambiguous"
            identities = {
                self._deep_find_window_identity(row["projected_window"])
                for row in primary
            }
            if len(identities) > 1:
                partial = partial or "multiple_windows_ambiguous"
        elif len(primary) == 1:
            status = str(primary[0].get("state") or "inconclusive")
            if partial in {
                "window_scope_truncated",
                "provider_read_limit_reached",
                "deadline_reached",
                "provider_unavailable",
                "scene_changed_during_search",
                "window_changed_during_search",
            }:
                status = "inconclusive"
        elif partial is not None and partial not in {
            "filter_required",
            "collapsed_unrealized",
        }:
            status = "inconclusive"
        elif registered_states:
            states = {str(row.get("state")) for row in registered_states}
            status = next(iter(states)) if len(states) == 1 else "inconclusive"
            registered_partial = str(registered_states[0].get("partial") or "")
            partial = registered_partial or partial
        elif semantic_refusal is not None:
            status = "inconclusive"
        else:
            status = "absent"
            partial = None
        if (
            status == "absent"
            and any(
                lim.get("code") in {"popup_content_unreadable", "popup_capture_unavailable"}
                for lim in all_limitations
            )
        ):
            # No named-match absence claim when menu names missing:
            # explicit popup_content_unreadable limitation and supported recovery.
            status = "inconclusive"
            partial = "blocker_inconclusive"
        next_operation: Optional[Dict[str, Any]] = None
        near: List[Dict[str, Any]] = []
        if status == "absent":
            next_operation = absent_relaxation_next(
                portable_query,
                searched_scenes,
                scope=scope,
                fresh=bool(fresh),
            )
            platform = self._navigation_brief_platform()
            near = merge_near_misses(
                [
                    (
                        current,
                        near_misses(
                            scene,
                            portable_query,
                            platform=platform,
                            identity=identity,
                            other_window=not current,
                        ),
                    )
                    for scene, (identity, current) in zip(searched_scenes, searched_scene_windows)
                ]
            )
        if (
            len(primary) == 1
            and primary[0].get("current") is True
            and status
            in {
                "visible",
                "off_viewport",
                "virtualized",
            }
            and isinstance(primary[0].get("next"), dict)
            and str(primary[0].get("node_id") or "") not in all_popup_read_nodes
        ):
            # Read-only owned-popup matches never carry the generic act-click
            # continuation: the read-scope result grants no mutation authority.
            next_operation = copy.deepcopy(primary[0]["next"])
        elif status == "other_window" and len(internal) == 1:
            attachment = primary[0]["raw_window"].get("attach")
            if isinstance(attachment, dict) and "atspi_root" in attachment:
                next_operation = {
                    "command": "attach",
                    "arguments": {
                        **attachment,
                        "platform": self._navigation_brief_platform(),
                    },
                    "reason": "The unique match is in this exact observed top level; attach before input.",
                }
        elif (
            status == "filter_required"
            and len(registered_states) == 1
            and isinstance(registered_states[0].get("next"), dict)
        ):
            next_operation = copy.deepcopy(registered_states[0]["next"])
        elif (
            status == "inconclusive"
            and partial == "provider_unavailable"
            and not isinstance(handle, Mapping)
        ):
            next_operation = {
                "command": "observe",
                "arguments": {"verbosity": "compact"},
                "reason": (
                    "The provider scene is unavailable; take one complete "
                    "compact observation before repeating this semantic query."
                ),
            }
        elif (
            status == "inconclusive"
            and not matches
            and next_operation is None
            and any(
                str(lim.get("code") or "").startswith("popup_")
                or lim.get("code") in {
                    "owner_missing_identity",
                    "scope_window_missing_identity",
                    "scope_window_stale",
                }
                for lim in all_limitations
            )
        ):
            next_operation = self._propose_popup_escape(
                all_limitations,
                reason=(
                    "dismiss unreadable current window popup with Escape; "
                    "re-search after popup is removed"
                ),
            )
        elif (
            status == "inconclusive"
            and partial == "blocker_inconclusive"
            and matches
            and next_operation is None
        ):
            # The name was found, behind a popup that takes input: say which
            # popup, and how to get it out of the way. A reply that named
            # neither sent an agent to the window's native catalog for a
            # control it had just been shown.
            blocking = [
                popup for popup in collect_popups(self.scene)
                if popup.get("type") != "tooltip"
            ]
            for popup in blocking:
                kind = str(popup.get("type") or "unknown")
                all_limitations.append({
                    "code": "popup_blocks_target",
                    "node_id": popup.get("node_id"),
                    "type": kind,
                    "label": popup.get("label"),
                    **({"items": list(popup["items"])[:8]} if popup.get("items") else {}),
                    "message": (
                        f"a {'popup' if kind == 'unknown' else kind} is open over this window; "
                        "input outside it closes it and may not reach the target. "
                        "Choose one of its items, or close it and find again"
                    ),
                })
            if blocking:
                kinds = {str(popup.get("type") or "unknown") for popup in blocking}
                kind = next(iter(kinds)) if len(kinds) == 1 and "unknown" not in kinds else "popup"
                next_operation = self._propose_popup_escape(
                    all_limitations,
                    reason=f"close the open {kind} with Escape, then find again",
                )

        if (
            policy.enabled
            and len(primary) == 1
            and primary[0].get("current") is True
            and status in {"off_viewport", "virtualized", "collapsed"}
            and str(primary[0].get("node_id") or "") not in all_popup_read_nodes
        ):
            target = primary[0]
            realized, receipt, realized_reads, realization_partial = (
                self._deep_find_realize(
                    query=dict(target["query"]),
                    target=target,
                    policy=policy,
                    raw_window=target["raw_window"],
                    projected_window=target["projected_window"],
                    deadline=deadline,
                    return_handle=return_handle,
                    max_provider_reads=find_budget.max_provider_reads - provider_reads,
                )
            )
            provider_reads += realized_reads
            target["searched_window"]["realization"] = receipt
            target["searched_window"]["provider_reads"] += realized_reads
            if realized is not None:
                matches = [
                    row
                    for row in realized.get("matches") or []
                    if isinstance(row, dict)
                ]
                status = (
                    str(matches[0].get("state") or "inconclusive")
                    if len(matches) == 1
                    else "inconclusive"
                )
            if realization_partial is not None:
                partial = realization_partial
                status = "inconclusive"
                target["searched_window"]["complete"] = False
                target["searched_window"]["status"] = realization_partial
            if receipt is not None:
                target["searched_window"]["provider_revision"] = (
                    receipt["post"]["provider_revision"] if realized is not None else None
                )
                target["searched_window"]["freshness"] = "fresh" if realized is not None else "unknown"
                if realized is None:
                    matches = []
                target["searched_window"]["match_count"] = len(matches)
            next_operation = None
        if not return_handle:
            for row in matches:
                row["handle"] = None
        freshness_values = [row["freshness"] for row in searched_windows]
        freshness = (
            "fresh"
            if freshness_values and set(freshness_values) == {"fresh"}
            else "retained_current"
            if freshness_values
            and set(freshness_values) <= {"fresh", "retained_current"}
            else "unknown"
        )
        active_modal = self._active_external_modal()
        if (
            not matches
            and next_operation is None
            and active_modal is not None
            and active_modal.get("status") != "ambiguous"
            and active_modal.get("attach")
        ):
            next_operation = {
                "command": "attach",
                "arguments": {
                    **active_modal["attach"],
                    "platform": self._navigation_brief_platform(),
                },
                "reason": (
                    f"Observed focused external modal {active_modal.get('title')!r}; "
                    "its parent relationship is unknown. Inspect this exact dialog."
                ),
            }
        if next_operation is None and status in (
            {"ambiguous", "absent"} if read_text else {"visible", "ambiguous"}
        ):
            current_scene = next(
                (
                    scene
                    for scene, (_identity, is_current) in zip(searched_scenes, searched_scene_windows)
                    if is_current
                ),
                None,
            )
            next_operation = _edit_control_next(
                current_scene, matches, portable_query, scope, bool(fresh), bool(read_text),
                current_blocking,
            )
        if scope != "current_window" and any(row[2] for row in records):
            if _current_window_ownership_gap(self.backend) is not None:
                # The bound window's row was read from an application-wide
                # walk: its matches may belong to a sibling frame. Say so,
                # and advise no input on the strength of that attribution.
                # The match rows still advise addressing them by query, and a
                # type with that query is refused for this same gap: the
                # limitation names that refusal and the route past it.
                all_limitations.append({
                    "code": "window_ownership_ambiguous",
                    "message": (
                        "matches listed under the bound window were read from "
                        "every independent frame of its application; "
                        "accessibility ownership of the bound window cannot be "
                        "proven, so they are not attributed to it and are not "
                        "input targets: a type or click addressed by their "
                        "query is refused on this binding until next binds "
                        "the window's frame"
                    ),
                    "next": _ownership_target_refusal_next(self.backend, self.scene),
                })
                next_operation = None
        payload = make_payload(
            status=status,
            scope=scope,
            query=portable_query,
            searched_windows=searched_windows,
            matches=matches,
            budget=find_budget,
            freshness=freshness,
            partial=partial,
            refusal=semantic_refusal,
            next_operation=next_operation,
            near_misses=near,
            limitations=all_limitations if all_limitations else None,
            found_total=found_total if find_budget.results_asked else None,
        )
        return payload

    @staticmethod
    def _navigation_route_refusal(
        exc: NavigationRouteRefusal,
    ) -> Dict[str, Any]:
        return {
            "status": "refused",
            "outcome": "not_applied",
            "error": exc.code,
            "refusal": exc.to_dict(),
        }

    @staticmethod
    def _unfederated_scope_message(subject: str) -> str:
        """Say why 'workspace' is absent and what already covers it.

        A single-lane session has no second lane to merge, so 'workspace' is
        not a capability it is withholding: 'active_platform' already spans
        every window this session can reach. Listing the supported scopes
        without that left a fresh agent to guess whether it had lost
        desktop-wide search.
        """
        return (
            f"this session serves one platform, so local {subject} scopes "
            "are limited to "
            "current_window and active_platform; 'workspace' needs a "
            "federated session with a second lane to merge, and "
            "'active_platform' already covers every window reachable here"
        )

    def navigation_route(
        self,
        *,
        goal: Dict[str, Any],
        scope: str,
        source_brief_revision: Optional[int],
        budget: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Propose an inert route from exact retained/read-only authority."""

        if scope not in LOCAL_NAVIGATION_SCOPES:
            return self._navigation_route_refusal(
                NavigationRouteRefusal(
                    "unsupported_scope",
                    "request.scope",
                    self._unfederated_scope_message("navigation route"),
                )
            )
        brief = self.navigation_brief(
            {
                "navigation": {
                    "fresh": False,
                    "since_revision": None,
                    "max_bytes": 16_384,
                    "max_items": 64,
                    "max_fresh_probes": 0,
                    "deadline_ms": 2_000,
                }
            }
        )
        if brief.get("schema") != "vtcu.agent_navigation_brief/1":
            refusal = brief.get("refusal")
            if isinstance(refusal, dict):
                return {
                    "status": "refused",
                    "outcome": "not_applied",
                    "error": str(refusal.get("code") or "schema_mismatch"),
                    "refusal": copy.deepcopy(refusal),
                }
            return self._navigation_route_refusal(
                NavigationRouteRefusal(
                    "schema_mismatch",
                    "source.brief",
                    "navigation brief authority is unavailable",
                )
            )
        if (
            source_brief_revision is not None
            and int(source_brief_revision) != int(brief["revision"])
        ):
            return self._navigation_route_refusal(
                NavigationRouteRefusal(
                    "route_invalidated",
                    "request.source_brief_revision",
                    "source brief revision changed before route search",
                )
            )
        found = self.find(
            dict(goal),
            scope=scope,
            fresh=True,
            return_handle=True,
            realization={"enabled": False},
            budget={
                "max_bytes": 32_768,
                "max_results": 50,
                "max_windows": 32,
                "max_provider_reads": 8,
                "max_view_transitions": 0,
                "deadline_ms": 5_000,
            },
        )
        if found.get("schema") != "vtcu.deep_find/1":
            refusal = found.get("refusal")
            if isinstance(refusal, dict):
                return {
                    "status": "refused",
                    "outcome": "not_applied",
                    "error": str(refusal.get("code") or "schema_mismatch"),
                    "refusal": copy.deepcopy(refusal),
                }
            return self._navigation_route_refusal(
                NavigationRouteRefusal(
                    "schema_mismatch",
                    "source.find",
                    "deep-find authority is unavailable",
                )
            )
        inventory_dispatch = getattr(self, "_dispatch_command", None)
        inventory = (
            inventory_dispatch(
                "windows",
                {
                    "command": "windows",
                    "desktop": scope == "active_platform",
                },
            )
            if callable(inventory_dispatch)
            else {}
        )
        try:
            return propose_navigation_route(
                goal=goal,
                scope=scope,
                source_brief_revision=source_brief_revision,
                budget=budget,
                brief=brief,
                find_result=found,
                inventory=inventory if isinstance(inventory, dict) else {},
                federated=False,
            )
        except NavigationRouteRefusal as exc:
            return self._navigation_route_refusal(exc)
