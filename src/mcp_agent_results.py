"""Agent-facing MCP result projection and failure classification."""

from __future__ import annotations

import re
import copy
import functools
import hashlib
import json
from collections.abc import Mapping
from typing import Any

from .continuation_contract import (
    RUNNER_REQUEST_KEYS,
    ToolSchemas,
    continuation_facts,
    runner_gaps,
    step_gaps,
)
from .sdk.navigation_contract import NavigationContractError
from .sdk.navigation_route import NavigationRouteRefusal, seal_route_projection


_HOST_ARTIFACT_KEYS = frozenset(
    {
        "output",
        "scene",
        "screenshot",
        "screenshot_annotated",
        "state_delta_file",
        "brief",
        "candidates",
        "proposals",
        "trace",
        "targets_file",
        "failure_bundle",
        "popup_image",
        "path",
        "image_path",
    }
)
_HOST_ARTIFACT_TOOLS = frozenset(
    {
        "attach",
        "observe",
        "act",
        "type",
        "fill_form",
        "perform",
        "recover",
        "scroll_into_view",
        "wait_for",
        "wait_delta",
        "reset",
        "watch_status",
        "close",
        "compositor_capture",
        "compositor_click",
        "compositor_focus",
        "compositor_key",
    }
)
HOST_ARTIFACTS_NOTE = (
    "Capture artifacts are retained in the host session output directory "
    "and are not readable through this surface; read content with brief, "
    "find, observe, or ancestor_path."
)

_HOST_PATH_RE = re.compile(r"^(?:/|[A-Za-z]:[\\/]|\\\\)")


def _is_host_path(value: Any) -> bool:
    return isinstance(value, str) and bool(_HOST_PATH_RE.match(value))


def _strip_host_artifacts(projected: dict[str, Any]) -> dict[str, Any]:
    """Drop host filesystem paths an agent cannot open, at any depth.

    The full surface keeps them; on the agent surface they are noise that
    invites reads of unreachable files and retain the operator's home path
    in every transcript.
    """

    def strip(node: Any) -> bool:
        stripped = False
        if isinstance(node, dict):
            for key in list(node):
                value = node[key]
                if key in _HOST_ARTIFACT_KEYS and _is_host_path(value):
                    del node[key]
                    stripped = True
                elif isinstance(value, (dict, list)):
                    stripped = strip(value) or stripped
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stripped = strip(item) or stripped
        return stripped

    if strip(projected):
        projected["host_artifacts"] = HOST_ARTIFACTS_NOTE
    return projected


def _mark_native_actions_unsearched(
    projected: dict[str, Any],
    *,
    tools: ToolSchemas | None = None,
) -> None:
    """Say that a failed named find never read the window's native catalog.

    Opt-in compositor surface only. ``find`` walks the accessibility tree;
    a GTK window root's own actions (``win.open``) live in a separate
    catalog that ``compositor_actions`` reads. Two fresh agents took a named ``absent``/``inconclusive``
    as "no such command" and spent their budgets in blank-labelled menus.
    Mirrors ``screen_text_unsearched``: a coverage statement, not a claim
    that the catalog advertises the name. The route rides in ``next`` too:
    two fresh lanes met this exact reply
    with ``next: null``; one recalled the initialize paragraph and
    reached the catalog in two calls, the other followed a near-miss into
    menus for its whole budget. The reply names the route at the moment
    it is needed.
    """
    if projected.get("status") not in {"absent", "inconclusive"}:
        return
    query = projected.get("query")
    if not (isinstance(query, Mapping) and query.get("name")):
        return
    if projected.get("matches"):
        # The name was found; what stands in its way is in the limitations.
        return
    postcondition = projected.get("postcondition")
    if isinstance(postcondition, dict):
        postcondition["native_actions_unsearched"] = True
    if projected.get("next") is None:
        # The catalog route is not universal: it needs the window to publish
        # an exact AT-SPI root to the compositor. GTK does; Qt announces none,
        # so `compositor_actions` there refuses
        # `a11y_binding_unavailable`. Advising it unconditionally sent a
        # deep-scroll-modal lane to a dead end
        # whose refusal then named the menus.
        # The inventory the agent is already being sent to carries the
        # answer, so name the precondition rather than guess the toolkit.
        projected["next"] = {
            "command": "compositor_windows",
            "arguments": {},
            "reason": (
                "native catalog unsearched: compositor_windows first, and read "
                "its a11y_address - with a bus_name and object_path, "
                "compositor_actions reads this window's catalog; when either "
                "is null the toolkit publishes no root and the same commands "
                "are reached through its menus: find role 'menu item' by "
                "name, then act click"
            ),
        }
        if isinstance(postcondition, dict):
            # Written after the find branch set the flags for `next: null`;
            # the request it now carries earns them like any other `next`.
            postcondition.update(_next_facts(projected["next"], tools))


def _compact_authorization(projected: dict[str, Any]) -> None:
    """Project the ``authorization`` receipt for the bounded agent
    surface: the decision, mode, route, outcomes and retry safety stay
    verbatim; grant plumbing - request and grant ids, the qualification
    certificate, the resolved target echo, applied prefixes, completion
    bookkeeping - is dropped, and the per-effect rows - one per admitted
    primitive, a dozen on a drag - become counts per kind and outcome. The
    full ordered rows stay on the session journal and the full tool
    surface; nothing here changes an outcome, and a ``may_have_applied``
    row always survives as its count.
    """
    receipt = projected.get("authorization")
    if not isinstance(receipt, Mapping):
        return
    effects = receipt.get("effects")
    if not isinstance(effects, list):
        return
    summary: dict[str, dict[str, int]] = {}
    for row in effects:
        if not isinstance(row, Mapping):
            continue
        kind = str(row.get("kind"))
        outcome = str(row.get("outcome"))
        summary.setdefault(kind, {})[outcome] = summary.setdefault(kind, {}).get(outcome, 0) + 1
    compact = {
        key: copy.deepcopy(receipt[key])
        for key in (
            "decision",
            "denial",
            "requested_mode",
            "route_id",
            "primary_outcome",
        )
        if receipt.get(key) is not None
    }
    compact["effects"] = {"count": len(effects), "by_kind": summary}
    for key in ("uncertainty", "plan_cursor", "derived_material"):
        if receipt.get(key):
            compact[key] = copy.deepcopy(receipt[key])
    certificate = receipt.get("helper_domain")
    if isinstance(certificate, Mapping):
        # The helper-domain closure certificate keeps its verdict, why, and
        # whether a helper was killed mid-command - cut short by the closure
        # (``interrupted``) or by its own timeout (``timed_out``) - in which
        # case input it pressed may still be down (``held_input``); its
        # kernel identities stay on the journal and the full surface.
        members = certificate.get("members")
        counts = members if isinstance(members, Mapping) else {}
        interrupted, timed_out = counts.get("interrupted"), counts.get("timed_out")
        compact["helper_domain"] = {
            "status": certificate.get("status"),
            "members": counts.get("count") if isinstance(members, Mapping) else None,
            **({"interrupted": interrupted} if interrupted else {}),
            **({"timed_out": timed_out} if timed_out else {}),
            **({"held_input": certificate.get("held_input")} if certificate.get("held_input") else {}),
            **({"reasons": certificate.get("reasons")} if certificate.get("reasons") else {}),
        }
    projected["authorization"] = compact


def _repeats_seen(repeats: dict[str, Any] | None, key: str, value: Any) -> bool:
    """Report whether ``value`` is byte-identical to the last value sent
    under ``key`` on this agent surface, and remember it when it is new.

    ``repeats`` is the serving server's per-session cache; ``None`` (direct
    module use, one-shot projections) never dedupes. A value that changed
    is always sent in full, so no fact is ever stale - an identical one is
    already in the model's context from the reply that first carried it.
    """
    if repeats is None or value is None:
        return False
    fingerprint = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    if repeats.get(key) == fingerprint:
        return True
    repeats[key] = fingerprint
    return False


#: How many distinct values per key ``_repeats_sent_before`` remembers.
_REPEATS_SET_CAP = 16


def _repeats_sent_before(repeats: dict[str, Any] | None, key: str, value: Any) -> bool:
    """Report whether ``value`` was already sent under ``key`` this session,
    at any earlier point, and remember it when it is new.

    ``_repeats_seen`` remembers only the last value, so a fact that
    alternates - the OCR note while bound to the editor, the capture refusal
    while bound to its dialog - was resent at every switch. This is for
    standing facts about the host or a window, which the model holds once
    sent; anything that must say "this is current" uses ``_repeats_seen``.
    """
    if repeats is None or value is None:
        return False
    fingerprint = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    sent = repeats.setdefault(f"{key}.sent_set", [])
    if fingerprint in sent:
        return True
    sent.append(fingerprint)
    del sent[:-_REPEATS_SET_CAP]
    return False


def _compact_agent_window_identity(window: Any) -> Any:
    """Trim a window block's identity record to its decision facts.

    ``window_id``/``title``/pids already sit on the block itself; the
    identity record's unique facts are which pid is authoritative and the
    two pid readings. Provenance prose, relation notes and warnings are
    session diagnostics that stay on the journal.
    """
    if not isinstance(window, Mapping):
        return window
    identity = window.get("identity")
    if not isinstance(identity, Mapping):
        return window
    compact_identity = {
        key: copy.deepcopy(identity[key])
        for key in ("window_id", "window_pid", "atspi_pid", "authoritative")
        if key in identity
    }
    window = dict(window)
    window["identity"] = compact_identity
    return window


def _drop_duplicate_active_modal(projected: dict[str, Any]) -> None:
    """Drop ``active_modal`` when the same reply already carries it.

    A modal at hand is named up to three times in one reply - the active
    block, the external-modal row, the dialog row - byte for byte. The
    lists keep the fact and the attach route; the third copy goes. A
    dialog row that already absorbed its external twin (``external:
    true``, same identity) counts as the carried copy too.
    """
    active = projected.get("active_modal")
    if not isinstance(active, Mapping):
        return
    active_key = _external_dialog_key(active)
    for key in ("external_modals", "dialogs"):
        rows = projected.get(key)
        if (
            isinstance(rows, list)
            and rows
            and isinstance(rows[0], Mapping)
            and (
                rows[0] == active
                or (key == "dialogs" and _external_dialog_key(rows[0]) == active_key)
            )
        ):
            projected.pop("active_modal")
            return


#: The window block's decision facts. A change in any of these resends the
#: whole block; everything else (the attach-time ``generation``, the
#: observation-time ``pid_source``) is provenance that differs between the
#: block's two projection sites and must not defeat the pointer.
_WINDOW_DECISION_KEYS = (
    "window_id",
    "title",
    "focused",
    "modal",
    "transient_for",
    "window_type",
    "geometry",
    "pid",
    "identity",
)

#: How the whole window block is recovered, named once per session beside
#: the first unchanged-identity pointer (safeguard: a deduplicated field
#: names its whole-read route).
_WINDOW_FULL_ROUTE = "observe {verbosity: full} returns the whole window"


def _window_decision_facts(window: Any) -> Any:
    """Project a window block onto the facts a change must resend."""
    if not isinstance(window, Mapping):
        return window
    return {key: window[key] for key in _WINDOW_DECISION_KEYS if key in window}


def _compact_agent_window(
    value: Mapping[str, Any],
    repeats: dict[str, Any] | None,
    *,
    allow_pointer: bool = True,
) -> Any:
    """Send a window's identity once; afterwards a pointer that says so.

    The window block rides on every observe and on every nested observation
    with the same fields. Once the model has it, repeating it verbatim buys
    nothing: the pointer names the unchanged identity explicitly instead of
    going silent, so an absent block can never be misread as an unattached
    or unknown window. Any change of a decision fact - focus, geometry,
    title, identity - sends the full block again. A full-verbosity read
    (the whole-state route) is never pointed: it returns the block whole.
    """
    window = _compact_agent_window_identity(value)
    fingerprint = _window_decision_facts(window)
    if (
        allow_pointer
        and isinstance(fingerprint, Mapping)
        and _repeats_seen(repeats, "window", fingerprint)
    ):
        pointer: dict[str, Any] = {"identity_unchanged": True}
        window_id = value.get("window_id") if isinstance(value, Mapping) else None
        if window_id is not None:
            pointer["window_id"] = window_id
        if repeats is not None and "window.full_route" not in repeats:
            pointer["full_in"] = _WINDOW_FULL_ROUTE
            repeats["window.full_route"] = True
        return pointer
    if repeats is not None and isinstance(fingerprint, Mapping):
        # Record the block even when it was sent unpointed (a first send,
        # or a full-verbosity read), so the next compact read can point.
        _repeats_seen(repeats, "window", fingerprint)
    return window


def _compact_agent_capture_facts(projected: dict[str, Any], repeats: dict[str, Any] | None) -> None:
    """Drop a capture refusal and its error echo once the model has them.

    A window whose pixels cannot be captured refuses identically on every
    read; repeating the same 700 B of prose per observation says nothing
    new. The first refusal is sent in full; an unchanged one is dropped; a
    changed one (a new code, a different message) is sent immediately.
    ``errors`` carries the same refusal text per artifact key, so it
    follows the same rule, and an empty map is never a fact.
    """
    refusal = projected.get("capture_refusal")
    if isinstance(refusal, Mapping):
        if not refusal:
            projected.pop("capture_refusal", None)
        elif _repeats_sent_before(repeats, "capture_refusal", refusal):
            projected.pop("capture_refusal")
    elif "capture_refusal" in projected and refusal is None:
        projected.pop("capture_refusal")
    errors = projected.get("errors")
    if isinstance(errors, Mapping):
        if not errors:
            projected.pop("errors", None)
        else:
            # Each error is a standing fact (RapidOCR missing; this window's
            # pixels uncapturable): sent once, whatever was sent between.
            fresh = {
                key: copy.deepcopy(item)
                for key, item in errors.items()
                if not _repeats_sent_before(repeats, f"errors.{key}", item)
            }
            if fresh:
                projected["errors"] = fresh
            else:
                projected.pop("errors")
    elif errors is None:
        projected.pop("errors", None)


def _informative_target_state(state: Mapping[str, Any]) -> dict[str, Any]:
    """A target's state flags that differ from how a control reads by
    default: ``enabled`` rides only when false, every other flag (focused,
    selected, checked, expanded, offscreen, ...) only when true. A disabled
    control still says so; a row of six default flags says nothing."""
    return {
        key: copy.deepcopy(item)
        for key, item in state.items()
        if not (item is True if key == "enabled" else item is False)
    }


def _compact_agent_changed_target(value: Any, *, key: Any = None, full: bool = False) -> Any:
    """Trim one changed-target row to what it does not already say.

    The suggested action's geometry repeats the row's ``bbox``; its name
    and role repeat the row's label and role; the row's ``id`` repeats the
    key it is listed under; ``right``/``bottom`` are ``left + width`` and
    ``top + height``; and default state flags say nothing. The address
    (``atspi_root_index``/``atspi_index_path``) drivers and agents bind
    frames with stays. A full-verbosity read is the whole-state route and
    keeps every field but the action's duplicate geometry.
    """
    if not isinstance(value, Mapping):
        return copy.deepcopy(value)
    compact = copy.deepcopy(dict(value))
    action = compact.get("suggested_action")
    if isinstance(action, Mapping):
        compact["suggested_action"] = {
            name: copy.deepcopy(item)
            for name, item in action.items()
            if name != "bbox"
            and not (
                not full
                and name in ("name", "role")
                and item == compact.get("label" if name == "name" else "role")
            )
        }
    if full:
        return compact
    if key is not None and compact.get("id") == key:
        compact.pop("id")
    bbox = compact.get("bbox")
    if (
        isinstance(bbox, Mapping)
        and all(isinstance(bbox.get(edge), int) for edge in ("left", "top", "width", "height"))
        and bbox.get("right") == bbox["left"] + bbox["width"]
        and bbox.get("bottom") == bbox["top"] + bbox["height"]
    ):
        compact["bbox"] = {edge: bbox[edge] for edge in ("left", "top", "width", "height")}
    state = compact.get("state")
    if isinstance(state, Mapping):
        compact["state"] = _informative_target_state(state)
    return compact


def _dialog_list_verbosity(entry: Mapping[str, Any]) -> Any:
    """The verbosity this reply's dialog lists were served at.

    ``observe``'s own reply is the observation (``verbosity`` at top
    level); every other reply that nests one carries it under
    ``observation``. ``None`` when the reply names no verbosity: dedupes
    and trims stay on, exactly as before verbosity was consulted.
    """
    level = entry.get("verbosity")
    if isinstance(level, str):
        return level
    observation = entry.get("observation")
    if isinstance(observation, Mapping):
        return observation.get("verbosity")
    return None


def _compact_agent_read_result(projected: dict[str, Any], repeats: dict[str, Any] | None) -> None:
    """Compact a read reply's observation facts in place.

    Used for ``observe``'s own reply and for the nested observation of a
    wait. Scene deltas, scene summaries, wall-clock timing, input state and
    timestamps are session diagnostics: the decision facts they support -
    what changed, whether the scene is current - ride ``changed_targets``,
    ``removed_targets`` and ``revision``, which stay. The window identity
    and the capture refusal follow the once-per-session rule, except on a
    full-verbosity read, which is the whole-state route and is never
    pointed.
    """
    full_read = projected.get("verbosity") == "full"
    for key in ("state_delta", "scene_summary", "session_timing", "timestamp", "input_state"):
        projected.pop(key, None)
    window = projected.get("window")
    if window is not None:
        projected["window"] = _compact_agent_window(
            window, repeats, allow_pointer=not full_read
        )
    _compact_agent_capture_facts(projected, repeats)
    changed_targets = projected.get("changed_targets")
    if isinstance(changed_targets, Mapping):
        projected["changed_targets"] = {
            str(key): _compact_agent_changed_target(item, key=key, full=full_read)
            for key, item in changed_targets.items()
        }
    elif isinstance(changed_targets, list):
        projected["changed_targets"] = [
            _compact_agent_changed_target(item, full=full_read) for item in changed_targets
        ]
    removed = projected.get("removed_targets")
    if isinstance(removed, list):
        projected["removed_targets"] = [
            _compact_agent_changed_target(item, full=full_read) for item in removed
        ]


#: How the whole ledger is recovered, named once per session beside the
#: first delta (safeguard: a field sent as a delta names its whole-read
#: route, and the goal read really returns it).
_LEDGER_FULL_ROUTE = (
    "lists carry entries new since your last reply; goal {} returns the "
    "whole ledger"
)

#: How many already-sent entries the session cache retains. The riding
#: ledger caps ``established`` at 8 and ``unverified`` at 4, so a cache of
#: the last 64 sent entries can never miss a still-listed entry.
_LEDGER_SENT_CACHE_CAP = 64


#: ``last_action`` fields that echo the call this reply answers.
_LAST_ACTION_ECHO = ("command", "aimed_at", "status", "outcome", "dispatched")


def _trim_ledger_last_action(ledger: dict[str, Any]) -> None:
    """Drop ``last_action``'s echo of the call the reply itself answers.

    The ledger rides on the reply to the very call it calls last: its
    command and target are the request, its status, outcome and dispatch
    are the reply's own top-level fields. What it adds - whether the scene
    changed, the revision step, causal events - stays.
    """
    last = ledger.get("last_action")
    if not isinstance(last, Mapping):
        return
    kept = {key: copy.deepcopy(item) for key, item in last.items() if key not in _LAST_ACTION_ECHO}
    if kept:
        ledger["last_action"] = kept
    else:
        ledger.pop("last_action")


def _compact_agent_ledger(projected: dict[str, Any], repeats: dict[str, Any] | None) -> None:
    """Send the ledger's constant facts once, and its lists as deltas.

    The declared goal text is identical on every armed reply and is already
    in the model's context from the task itself. The ``established`` and
    ``unverified`` lists only carry entries the model has not seen yet: the
    entries already delivered rode in the replies that earned them, so a
    grown list sends ``established_new``/``unverified_new`` with the rest.
    The first delta names the whole-ledger route - ``goal {}`` returns the
    full snapshot, uncompacted. ``last_action``, ``calls_since_goal`` and
    ``stuck`` change per call and always ride.
    """
    ledger = projected.get("ledger")
    if isinstance(ledger, dict):
        _trim_ledger_last_action(ledger)
    if not isinstance(ledger, Mapping) or repeats is None:
        return
    if isinstance(ledger.get("goal"), str):
        if "ledger.goal" in repeats:
            ledger.pop("goal")
        else:
            repeats["ledger.goal"] = True
    named_route = False
    for key in ("established", "unverified"):
        value = ledger.get(key)
        if not isinstance(value, list) or not value:
            continue
        sent_key = f"ledger.{key}.sent"
        sent = repeats.get(sent_key)
        sent_list = [entry for entry in sent if isinstance(entry, str)] if isinstance(sent, list) else []
        seen = set(sent_list)
        fresh = [entry for entry in value if entry not in seen]
        if not fresh:
            # Nothing the model has not already seen: the whole fact is
            # its context already.
            ledger.pop(key)
            continue
        if sent_list:
            ledger[f"{key}_new"] = fresh
            ledger.pop(key)
            if not named_route and "ledger.full_route" not in repeats:
                ledger["delta_note"] = _LEDGER_FULL_ROUTE
                repeats["ledger.full_route"] = True
                named_route = True
        sent_list.extend(entry for entry in fresh if entry not in seen)
        repeats[sent_key] = sent_list[-_LEDGER_SENT_CACHE_CAP:]


def _compact_agent_input(value: Mapping[str, Any]) -> dict[str, Any]:
    """Compact an input receipt to its delivery facts.

    The request echo (``requested``), screen resolution, per-send rows,
    applied prefixes and timing are diagnostics; what an agent decides on -
    which primitive ran, whether delivery was confirmed, and a coordinate
    receipt's generation checks - stays.
    """
    compact = {
        key: copy.deepcopy(value[key])
        for key in ("driver", "action", "method", "outcome", "delivery_confirmed", "dispatched")
        if key in value
    }
    if value.get("coordinate_receipt"):
        compact["coordinate_receipt"] = copy.deepcopy(value["coordinate_receipt"])
    for key in ("focus_verified", "readback_verified"):
        if value.get(key) is True:
            compact[key] = True
    detail = value.get("detail")
    if isinstance(detail, str):
        # Every input notes that the router pressed and released no
        # modifier it did not own; that note is in each receipt and says
        # nothing the next call depends on. Any other detail stays.
        detail = "|".join(part for part in detail.split("|") if part not in _ROUTINE_INPUT_DETAIL)
    if detail:
        compact["detail"] = detail
    return compact


#: The parts of an input receipt's ``detail`` that every input carries.
_ROUTINE_INPUT_DETAIL = frozenset({
    "modifier_preparation_withheld",
    "modifier_release_withheld:no_owned_modifiers",
})

#: What a find's per-window record repeats on every search: a hash of the
#: provider scene, read counters, the window's generation and the freshness
#: the reply itself states.
_SEARCHED_WINDOW_NOISE = ("provider_revision", "provider_reads", "generation", "freshness")


def _compact_searched_windows(rows: list[Any], repeats: dict[str, Any] | None) -> list[Any]:
    """A find's per-window records without what every search repeats.

    Each search carried ~470 bytes per window that no next call reads: the
    fields in :data:`_SEARCHED_WINDOW_NOISE`, a null realization, an empty
    limitations list, and the reason OCR is unavailable, which is a standing
    fact sent once a session, as observe sends it. Coverage, completeness,
    the match count, any realization, limitation or discovery stay.
    """
    compact: list[Any] = []
    for row in rows:
        if not isinstance(row, Mapping):
            compact.append(copy.deepcopy(row))
            continue
        record = {
            str(key): copy.deepcopy(item)
            for key, item in row.items()
            if key not in _SEARCHED_WINDOW_NOISE
            and not (key in ("realization", "limitations") and not item)
        }
        coverage = record.get("coverage")
        if isinstance(coverage, dict) and "ocr_reason" in coverage:
            reason = coverage["ocr_reason"]
            if reason is None or _repeats_sent_before(repeats, "errors.ocr", reason):
                record["coverage"] = {key: item for key, item in coverage.items() if key != "ocr_reason"}
        compact.append(record)
    return compact


def _compact_agent_event_wait(value: Mapping[str, Any]) -> dict[str, Any]:
    """Compact an event-wait receipt to its settlement facts.

    Event totals and per-type histograms are diagnostics; the revision the
    wait settled on, whether a resync was needed and why, and whether any
    events were dropped or a gap remains, are the facts a retry decision
    reads.
    """
    compact = {
        key: copy.deepcopy(value[key])
        for key in ("status", "revision", "resync_required", "resync_reasons")
        if key in value
    }
    for key in ("gap", "dropped"):
        if value.get(key):
            compact[key] = copy.deepcopy(value[key])
    if compact.get("resync_required") is False:
        compact.pop("resync_required")
        compact.pop("resync_reasons", None)
    return compact


#: The list an unmet window, dialog or popup check names, by its clause.
_UNMET_ACCOUNT = {
    "window_opened": "opened",
    "window_closed": "closed",
    "dialog_opened": "opened",
    "popup_opened": "opened",
    "popup_closed": "closed",
}

#: The list an unmet text check names: the text of the controls of its kind.
_UNMET_TEXT_ACCOUNT = {"text_added": "added", "text_removed": "removed"}


def _unmet_text_account(row: Mapping[str, Any], listed: str) -> dict[str, Any]:
    """What did change, for an unmet text check.

    Five work-order approvals expected ``text_added: "approved"`` while the
    status went from review to processing, and each reply said only
    ``met: false``. The row names the text of the controls of its kind
    that appeared or vanished, and the changes of a control's own text,
    when there are any."""
    account: dict[str, Any] = {}
    texts = [
        str(entry.get("text"))
        for entry in row.get("actual") or []
        if isinstance(entry, Mapping) and entry.get("text")
    ]
    if texts:
        account[listed] = texts
    if changed := row.get("changed"):
        account["changed"] = copy.deepcopy(list(changed))
    return account


def _unmet_account(row: Mapping[str, Any]) -> dict[str, Any]:
    """What did happen, for an unmet window, dialog, popup or text check.

    A check's actual is left out of the agent reply, which points at
    ``effects`` instead - and ``effects`` lists only the attached window's
    own windows. The portal's "Save a File" belongs to another process, so
    a model that expected "Save As" read "unmet, see effects", found no
    dialog there, took the dialog for absent and spent a ``windows`` call
    and seven ``find``s. The verdict stays unmet; the row names what of its
    kind opened or closed (``[]`` when nothing did). A ``null`` check, which
    expects none, says that ``{}`` expects one, or some text for a text
    check: models wrote ``window_closed: null`` after Ctrl+W and
    ``text_added: null`` after a KCalc key press, and met an error over the
    window that closed and the digit that showed. A ``window_opened`` check
    names the dialogs other windows opened and the clause that reads them:
    Mousepad's Save As, a window of its own, left ``window_opened: "Save"``
    unmet naming only its chooser. A check that nothing of its kind met,
    while text appeared in the window, names ``text_added: {}``: work-order
    runs expected a window or dialog of Open, which changes the view in
    place.
    """
    key, _, value = str(row.get("expectation") or "").partition(": ")
    if row.get("met") is False and key in _UNMET_TEXT_ACCOUNT:
        account = _unmet_text_account(row, _UNMET_TEXT_ACCOUNT[key])
        if value == "null":
            account["note"] = "null expects none of this kind; {} expects some, or name the text"
        return account
    listed = _UNMET_ACCOUNT.get(key)
    if row.get("met") is not False or listed is None:
        return {}
    account: dict[str, Any] = {listed: [
        str(entry.get("title") or entry.get("label") or entry.get("id"))
        for entry in row.get("actual") or []
        if isinstance(entry, Mapping) and (entry.get("title") or entry.get("label") or entry.get("id"))
    ]}
    if value == "null":
        account["note"] = "null expects none of this kind; {} expects one"
    elif dialogs := [str(title) for title in row.get("dialogs_opened") or ()]:
        account["dialogs_opened"] = dialogs
        account["note"] = (
            f'dialog_opened reads the dialogs other windows opened: dialog_opened: "{dialogs[0]}"'
        )
    elif row.get("window_text_added") is True:
        account["note"] = "none opened; text appeared in the window, which text_added: {} reads"
    return account


def _project_agent_result(
    name: str,
    value: dict[str, Any],
    *,
    tools: ToolSchemas | None = None,
    repeats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Make a proved postcondition prominent without dropping authority.

    ``tools`` is the serving surface's exposed tool schemas; ``None`` reads
    the default agent surface. A `next` is advertised as an exact replay
    only when it is a whole request on that surface. ``repeats`` is the
    serving server's per-session cache of already-sent facts; ``None``
    projects statelessly (nothing is deduped against an earlier reply)."""

    projected = copy.deepcopy(value)
    if name == "goal":
        # The whole-ledger read: every delta on the riding ledger names
        # this route for the full snapshot, so it must really return one.
        # No once-per-session rule applies to anything here.
        return projected
    if name in _HOST_ARTIFACT_TOOLS:
        projected = _strip_host_artifacts(projected)
    # Every tool that speaks about dialogs does it here: the per-tool
    # branches below return early, so a read tool's chooser dump would
    # otherwise never be bounded at all. A full-verbosity reply is the
    # whole-state route: its lists ride untouched.
    _bound_agent_dialog_lists(
        projected,
        prefix="",
        repeats=repeats,
        full=_dialog_list_verbosity(projected) == "full",
    )
    _compact_authorization(projected)
    if isinstance(projected.get("host_artifacts"), str) and _repeats_seen(
        repeats, "host_artifacts", projected["host_artifacts"]
    ):
        # The retained-artifacts note is a constant; the reply that first
        # carried it is still in the model's context.
        projected.pop("host_artifacts")
    _compact_agent_ledger(projected, repeats)
    if name == "observe":
        _compact_agent_read_result(projected, repeats)
    if name == "wait_delta":
        # The wait's answer is its event rows and whether the wait was
        # satisfied; the watcher's transport internals, wall-clock timing
        # and per-batch bookkeeping are diagnostics, and the nested
        # observation follows the same rules as an observe's.
        observation = projected.get("observation")
        if isinstance(observation, Mapping):
            _compact_agent_read_result(observation, repeats)
        projected.pop("elapsed", None)
        projected.pop("batches", None)
        projected.pop("since_revision", None)
        if not projected.get("fallback_observation"):
            projected.pop("fallback_observation", None)
        event_stream = projected.get("event_stream")
        if isinstance(event_stream, Mapping):
            compact_stream = {
                key: copy.deepcopy(event_stream[key])
                for key in ("revision",)
                if key in event_stream
            }
            for key in ("dropped", "resync_required", "resync_reasons"):
                if event_stream.get(key):
                    compact_stream[key] = copy.deepcopy(event_stream[key])
            projected["event_stream"] = compact_stream
        events = projected.get("events")
        if isinstance(events, list):
            projected["events"] = [
                {
                    key: copy.deepcopy(event[key])
                    for key in ("revision", "type", "structural", "target")
                    if isinstance(event, Mapping) and key in event
                }
                if isinstance(event, Mapping)
                else copy.deepcopy(event)
                for event in events
            ]
    if name == "find":
        # The find's own budget receipt: how the host spent its bytes.
        projected.pop("budget", None)
    _drop_duplicate_active_modal(projected)
    if name == "attach":
        window = projected.get("window")
        identity = projected.get("identity")
        if (
            isinstance(window, Mapping)
            and identity is not None
            and window.get("identity") == identity
        ):
            # The same identity record rode at both depths on every attach.
            projected.pop("identity")
            projected["identity_in"] = "window.identity"
        notice_limits = projected.get("limitations")
        notice_next = projected.get("next")
        limits = notice_limits if isinstance(notice_limits, list) else []
        ownership = [
            row for row in limits
            if isinstance(row, Mapping) and row.get("code") == "window_ownership_ambiguous"
        ]
        # The pointer limitation is said on one attach only, so it leads
        # whatever reply carries it, and it never enters the fingerprint of
        # the target-refusal notice below.
        lead_reply = any(
            isinstance(row, Mapping)
            and row.get("code") in {"pointer_input_not_delivered", "no_pointer_route"}
            for row in limits
        )
        if (
            ownership
            and isinstance(notice_next, Mapping)
            and notice_next.get("command") == "attach"
        ):
            # The target-refusal notice: identical on every native attach
            # to the same window. The first one carries it in full; an
            # unchanged repeat is one honest marker instead of ~450 B of
            # prose the model already holds - including the `next`, whose
            # suggested arguments do not change between attaches.
            notice_fingerprint = json.dumps(
                {"limitations": ownership, "next": notice_next},
                sort_keys=True, separators=(",", ":"),
            )
            if repeats is not None and repeats.get("attach.notice") == notice_fingerprint:
                rest = [row for row in limits if row not in ownership]
                if rest:
                    projected["limitations"] = rest
                else:
                    projected.pop("limitations")
                projected.pop("next")
                projected["target_refusal_notice_unchanged"] = True
            else:
                if repeats is not None:
                    repeats["attach.notice"] = notice_fingerprint
                lead_reply = True
        if isinstance(projected.get("next"), Mapping):
            # A proposal at attach (a save chooser's one-call save) is read
            # before the observation, as the notices are.
            lead_reply = True
        if lead_reply:
            # The notice leads the reply. Behind a 2.5 KB observation,
            # after `status: ok`, models read past it in three of four
            # runs and spent a find learning what it said.
            lead = {
                key: projected.pop(key)
                for key in ("status", "attached", "next", "limitations")
                if key in projected
            }
            rest_of_reply = dict(projected)
            projected.clear()
            projected.update(lead)
            projected.update(rest_of_reply)
        if isinstance(window, Mapping):
            # The attached window is the answer of the call: its block,
            # trimmed of the identity record's provenance prose, always
            # rides in full. Recording its decision facts lets the next
            # observe of the same window answer with the
            # unchanged-identity pointer even though the observation's
            # copy carries different provenance fields.
            projected["window"] = _compact_agent_window(
                window, repeats, allow_pointer=False
            )
        observation = projected.get("observation")
        if isinstance(observation, Mapping):
            # The observation repeats the window block it observed; the
            # attached block above is the same identity, so the copy goes.
            # Scene deltas, summaries and timing are session diagnostics
            # here exactly as on observe; changed targets keep their
            # addresses. A capture refusal follows the once-per-session
            # rule via the same cache.
            observation = copy.deepcopy(dict(observation))
            observation.pop("window", None)
            for key in (
                "state_delta",
                "scene_summary",
                "session_timing",
                "timestamp",
                "input_state",
            ):
                observation.pop(key, None)
            _compact_agent_capture_facts(observation, repeats)
            # The attach observation's dialog lists follow the same rules
            # as every other surface's: external twins merged, chooser
            # path bars trimmed, and nothing condensed at all on a
            # full-verbosity read.
            _bound_agent_dialog_lists(
                observation,
                prefix="observation.",
                repeats=repeats,
                full=observation.get("verbosity") == "full",
            )
            changed_targets = observation.get("changed_targets")
            if isinstance(changed_targets, Mapping):
                observation["changed_targets"] = {
                    str(key): _compact_agent_changed_target(item, key=key, full=observation.get("verbosity") == "full")
                    for key, item in changed_targets.items()
                }
            elif isinstance(changed_targets, list):
                observation["changed_targets"] = [
                    _compact_agent_changed_target(item, full=observation.get("verbosity") == "full") for item in changed_targets
                ]
            removed = observation.get("removed_targets")
            if isinstance(removed, list):
                observation["removed_targets"] = [
                    _compact_agent_changed_target(item, full=observation.get("verbosity") == "full") for item in removed
                ]
            projected["observation"] = observation
        # The selector is the request the caller just sent.
        projected.pop("selector", None)
    if name in {
        "mission_run",
        "mission_status",
        "mission_resume",
    }:
        mission_outcome = projected.get("mission_outcome")
        task_effect_step_count = sum(
            1
            for step in projected.get("task_steps") or []
            if isinstance(step, dict)
            and step.get("mutation") is True
            and step.get("command") not in {"attach", "attach_correlated"}
        )
        mission_verified = mission_outcome == "verified"
        mission_terminal = mission_outcome in {
            "failed",
            "unknown",
            "ambiguous",
        }
        claim_success_allowed = mission_verified and task_effect_step_count > 0
        projected["postcondition"] = {
            "verified": mission_verified,
            "claim_success_allowed": claim_success_allowed,
            "claim_blocker": (
                None
                if claim_success_allowed
                else "mission_not_verified"
                if not mission_verified
                else "no_verified_task_effect"
            ),
            "task_effect_step_count": task_effect_step_count,
            "terminal": mission_terminal,
            "retry_allowed": (
                False
                if mission_terminal or claim_success_allowed
                else None
            ),
            "mission_outcome": mission_outcome,
            "task_outcome": projected.get("task_outcome"),
            "cleanup_outcome": projected.get("cleanup_outcome"),
        }
        if mission_terminal:
            runner_status = projected.get("status")
            projected = {
                "status": "error",
                "postcondition": projected["postcondition"],
                **({"runner_status": runner_status} if runner_status is not None else {}),
                **{key: item for key, item in projected.items() if key not in {"status", "postcondition"}},
            }
        return projected
    if name == "windows":
        selection_guidance = projected.get("next")
        arguments = (
            selection_guidance.get("arguments")
            if isinstance(selection_guidance, Mapping)
            else None
        )
        if (
            isinstance(selection_guidance, Mapping)
            and not isinstance(arguments, Mapping)
        ):
            windows = projected.get("windows")
            exact_attach_candidate_count = sum(
                1
                for row in windows or []
                if isinstance(row, Mapping)
                and isinstance(row.get("attach"), Mapping)
                and row.get("selection") != "excluded"
            )
            return {
                "postcondition": {
                    "inventory_complete": projected.get("status") == "ok",
                    "continuation_available": False,
                    "requires_task_bound_selection": True,
                    "exact_attach_candidate_count": (
                        exact_attach_candidate_count
                    ),
                },
                "selection_guidance": copy.deepcopy(
                    dict(selection_guidance)
                ),
                **{
                    key: item
                    for key, item in projected.items()
                    if key not in {"next", "postcondition"}
                },
            }
        return projected
    if name == "close":
        # The session is over: a capability matrix, module digests and a
        # live scene are things nothing can act on, and this was the
        # single largest call of a measured round (17.2 KB of 90.5 KB,
        # 9.5 KB of it static capabilities). What survives is the count
        # of what was captured; the host keeps the rest, as everywhere.
        status = projected.get("status")
        if isinstance(status, Mapping):
            kept = {
                key: copy.deepcopy(status[key])
                for key in ("observations", "selector_count", "session_generation")
                if key in status
            }
            dropped = sorted(set(status) - set(kept))
            if dropped:
                # ``host_artifacts`` already carries the note at top level.
                kept["omitted_fields"] = dropped
            projected["status"] = kept
        return projected
    if name == "brief":
        router = projected.get("router")
        target_selection_gate = router.get("target_selection_gate") if isinstance(router, dict) else None
        active_platform = router.get("active_platform") if isinstance(router, dict) else None
        next_operation = (
            target_selection_gate.get("default_next")
            if isinstance(target_selection_gate, dict) and active_platform is None
            else None
        )
        # Build digests, package versions and watcher internals are provider
        # plumbing a workspace brief carries per child; whether the serving
        # runtime is installed and verified is the fact a trust decision
        # reads, and it stays. The attachment statement - which window the
        # workspace is bound to - is carried once, in ``workspace``; the
        # router and each child repeat it byte for byte.
        workspace = projected.get("workspace")
        attachment = workspace.get("attachment") if isinstance(workspace, dict) else None
        if isinstance(attachment, Mapping):
            router = projected.get("router")
            if isinstance(router, dict) and router.get("attachment") == attachment:
                router.pop("attachment")
            for child in projected.get("children") or []:
                if isinstance(child, dict) and child.get("attachment") == attachment:
                    child.pop("attachment")
        if isinstance(router, dict):
            source = router.get("source")
            if isinstance(source, dict):
                router["source"] = {
                    key: copy.deepcopy(source[key])
                    for key in ("installed", "verified")
                    if key in source
                }
            freshness = router.get("freshness")
            if isinstance(freshness, dict):
                # The currency class is the fact; the per-probe rows are
                # the watcher's own diagnostics.
                router["freshness"] = {
                    key: copy.deepcopy(freshness[key])
                    for key in ("requested", "class")
                    if key in freshness
                }
        for child in projected.get("children") or []:
            if not isinstance(child, dict):
                continue
            runtime = child.get("serving_runtime")
            if isinstance(runtime, dict):
                child["serving_runtime"] = {
                    key: copy.deepcopy(runtime[key])
                    for key in ("installed", "verified")
                    if key in runtime
                }
            child.pop("session_generation", None)
            watcher = child.get("watcher")
            if isinstance(watcher, dict):
                child["watcher"] = {
                    key: copy.deepcopy(watcher[key])
                    for key in ("active",)
                    if key in watcher
                }
        scene = projected.get("scene")
        if isinstance(scene, dict):
            scene.pop("counts", None)
        blocker = projected.get("blocker")
        if (
            isinstance(blocker, dict)
            and blocker.get("classification") == "none"
            and not blocker.get("evidence")
            and not blocker.get("recovery")
        ):
            # A proved no-blocker carries no recovery to read; the verdict
            # and its evidence quality are the facts.
            projected["blocker"] = {
                key: blocker[key]
                for key in ("classification", "evidence_quality")
                if key in blocker
            }
        # The brief's own budget receipt: how the host spent its bytes.
        projected.pop("budget", None)
        if isinstance(next_operation, dict) and _next_facts(next_operation, tools)["requires_exact_next_replay"]:
            # Promoted only when it is a whole request: a cold `{command:
            # "find", scope}` names no query, and stays where it was.
            projected = {
                "next": copy.deepcopy(next_operation),
                "postcondition": {
                    "continuation_available": True,
                    "requires_exact_next_replay": True,
                },
                **{key: item for key, item in projected.items() if key not in {"next", "postcondition"}},
            }
        return projected
    if name == "attach":
        next_operation = projected.get("next")
        observation = projected.get("observation")
        next_facts = _next_facts(next_operation, tools) if isinstance(next_operation, Mapping) else None
        if next_facts is not None and next_facts["requires_exact_next_replay"]:
            # This shape drops the observation in favour of the proposed
            # continuation, so it cannot claim to carry one.
            return {
                "next": copy.deepcopy(next_operation),
                "postcondition": {
                    "continuation_available": True,
                    "requires_exact_next_replay": True,
                    "observation_included": False,
                    "requires_observe": True,
                },
                **{key: item for key, item in projected.items() if key not in {"next", "observation", "postcondition"}},
            }
        # A successful attach observes the window it switched to, so an
        # immediate ``observe`` buys nothing - agents spent that call because
        # nothing in the response said the bundle was already here.
        included = (
            isinstance(observation, Mapping) and observation.get("status") == "ok"
        )
        refusal = projected.get("refusal")
        code = refusal.get("code") if isinstance(refusal, Mapping) else None
        terminal = code == "exact_binding_stale" or (
            code in ("exact_binding_inconclusive", "pending_close_state_unavailable")
            and projected.get("attached") is False
            and isinstance(next_operation, Mapping) and next_operation.get("command") is None
        )
        postcondition: dict[str, Any] = {
            "observation_included": included,
            # Observing the retained binding cannot complete this refused selection.
            "requires_observe": not included and not terminal,
        }
        if included:
            for key in ("revision", "targets_total"):
                if observation.get(key) is not None:
                    postcondition[f"observation_{key}"] = observation[key]
        existing = projected.get("postcondition")
        if isinstance(existing, Mapping):
            postcondition = {**dict(existing), **postcondition}
        if next_facts is not None:
            # Guidance (an admission refusal's `{"command": null}`, a window
            # to choose, a proposal that names no mode or no query): advice
            # to read, never an exact replay; a proposal says what it lacks.
            postcondition.update(next_facts)
        projected["postcondition"] = postcondition
        return projected
    if name == "find":
        if isinstance(projected.get("searched_windows"), list):
            projected["searched_windows"] = _compact_searched_windows(projected["searched_windows"], repeats)
        status = projected.get("status")
        next_operation = projected.get("next")
        next_facts = _next_facts(next_operation, tools) if isinstance(next_operation, dict) else None
        if next_facts is not None and _names_a_request(next_facts):
            # The Candidate-B shape for a returned request: `next` leads and
            # the match handles are withheld so the request is what is used.
            # Whether it is a request the caller can make UNCHANGED is the
            # predicate's answer: an `act`/`attach`/`type` proposal names no
            # mode, so its flags are false and `next_requires` says so.
            matches = projected.get("matches")
            if isinstance(matches, list):
                projected["matches"] = [
                    {
                        **match,
                        "handle": None,
                    }
                    if isinstance(match, dict)
                    else match
                    for match in matches
                ]
            follow_up = next_operation.get("then")
            query_complete = status in {"visible", "resolved"}
            projected = {
                "next": copy.deepcopy(next_operation),
                "postcondition": {
                    "query_complete": query_complete,
                    "query_outcome": status,
                    "verified": query_complete,
                    **next_facts,
                    "additional_find_required": (
                        isinstance(follow_up, Mapping)
                        and follow_up.get("command") == "find"
                    ),
                },
                **{
                    key: item
                    for key, item in projected.items()
                    if key not in {"next", "postcondition"}
                },
            }
            return projected

        if status in {"visible", "resolved", "absent", "ambiguous"}:
            find_postcondition: dict[str, object] = {
                "query_complete": True,
                "query_outcome": status,
                "verified": True,
                "continuation_available": False,
                "requires_exact_next_replay": False,
                "additional_find_required": False,
            }
            if status == "absent":
                # A searched window whose tree text was read only as a
                # bounded prefix has not been fully compared against the
                # query. Saying `verified_absent` there tells the agent the
                # tool looked everywhere, which for any control holding more
                # text than the provider cap is false. Keep the verdict,
                # drop the verification, and name what was not read - the
                # same voice as `screen_text_unsearched` below.
                truncated_tree = any(
                    isinstance(row, Mapping)
                    and isinstance(row.get("coverage"), Mapping)
                    and row["coverage"].get("tree_text_truncated") is True
                    for row in (projected.get("searched_windows") or [])
                )
                if truncated_tree:
                    find_postcondition.update(
                        {
                            "verified": False,
                            "verified_absent": False,
                            "search_complete": False,
                            "tree_text_truncated_unsearched": True,
                        }
                    )
                else:
                    find_postcondition.update(
                        {
                            "verified_absent": True,
                            "search_complete": True,
                        }
                    )
                near = projected.get("near_misses")
                if isinstance(near, list) and len(near) == 1 and isinstance(near[0], Mapping):
                    observed = near[0].get("observed")
                    if isinstance(observed, Mapping) and observed.get("name"):
                        exact: dict[str, object] = {"name": observed["name"]}
                        if observed.get("role"):
                            exact["role"] = observed["role"]
                        find_postcondition["near_miss_exact_query"] = exact
                # Absent for a name query is a tree verdict when no
                # searched lane read screen text; say so rather than let the
                # agent take it for a screen verdict.
                query = projected.get("query")
                searched = [
                    row
                    for row in (projected.get("searched_windows") or [])
                    if isinstance(row, Mapping) and row.get("status") == "searched"
                ]
                if (
                    isinstance(query, Mapping)
                    and query.get("name")
                    and searched
                    and not any(
                        isinstance(row.get("coverage"), Mapping)
                        and row["coverage"].get("ocr") is True
                        for row in searched
                    )
                ):
                    find_postcondition["screen_text_unsearched"] = True
            elif status == "ambiguous":
                find_postcondition.update(
                    {
                        "ambiguity_preserved": True,
                        "dispatch_performed": False,
                        "selection_required": True,
                    }
                )
                # The ambiguity cap says how many it hid and
                # lists the query.index values left. The list is explicit
                # because rank is 1-based and index is 0-based (
                # two agents resumed at 3 after seeing ranks 1-2).
                matches_total = projected.get("matches_total")
                if projected.get("partial") == "ambiguity_cap_reached" and isinstance(matches_total, int):
                    shown_rows = projected.get("matches") or []
                    shown = len(shown_rows)
                    projected["matches_truncated"] = matches_total > shown
                    # The cap cuts ranked order, so the rows an agent sees are
                    # no longer addressing indexes 0..shown-1 and the withheld
                    # values are not a contiguous tail. Subtract what was shown
                    # from the addressable range instead of assuming a suffix.
                    seen = {
                        row.get("index", 0) for row in shown_rows
                        if isinstance(row, Mapping)
                    }
                    # A search that asked for a number of results is given
                    # the rest of that many beside the matches; an index
                    # listed there is not one left to ask for.
                    listed_rows = [
                        row for row in projected.get("more_matches") or []
                        if isinstance(row, Mapping)
                    ]
                    seen |= {row.get("index", 0) for row in listed_rows}
                    find_postcondition["enumeration"] = {
                        "shown": shown,
                        **({"listed": len(listed_rows)} if listed_rows else {}),
                        "total": matches_total,
                        "remaining_indexes": [
                            index for index in range(matches_total)
                            if index not in seen
                        ],
                    }
                # A capped enumeration inside a registered
                # filter-driven population names its filter control.
                if projected.get("partial") in {"result_limit_reached", "ambiguity_cap_reached"}:
                    for window in projected.get("searched_windows") or []:
                        discovery = window.get("discovery") if isinstance(window, Mapping) else None
                        if isinstance(discovery, Mapping) and isinstance(discovery.get("filter_query"), Mapping):
                            find_postcondition["population_registration"] = discovery.get("registration")
                            find_postcondition["population_filter_query"] = copy.deepcopy(dict(discovery["filter_query"]))
                            break
        elif isinstance(status, str):
            find_postcondition = {
                "query_complete": False,
                "query_outcome": status,
                "verified": False,
                "continuation_available": False,
                "requires_exact_next_replay": False,
                "completion_blocker": f"find_{status}",
            }
        else:
            return projected

        return {
            # Only guidance can be left here (a continuation returned above):
            # kept to be read, never projected as a request to replay.
            "next": copy.deepcopy(dict(next_operation)) if isinstance(next_operation, Mapping) else None,
            "postcondition": find_postcondition,
            **{
                key: item
                for key, item in projected.items()
                if key not in {"next", "postcondition"}
            },
        }
    if name not in {
        "act",
        "type",
        "fill_form",
        "perform",
        "recover",
        "scroll_into_view",
    }:
        return projected
    observation = projected.get("observation")
    fresh_post_action_state = (
        name == "act" and isinstance(observation, dict) and observation.get("status") not in {"error", "timeout"}
    )
    post_action_observation_failed = (
        name == "act"
        and isinstance(observation, dict)
        and observation.get("status") in {"error", "timeout"}
    )
    expectations = projected.get("expectations")
    if not isinstance(expectations, dict):
        if fresh_post_action_state:
            projected["postcondition"] = {
                "verified": False,
                "requires_additional_observation": False,
                "fresh_post_action_state_returned": True,
                "claim_blocker": "no_named_expectation",
                "checks": [],
            }
        elif (
            post_action_observation_failed
            and projected.get("outcome") == "applied"
        ):
            runner_status = projected.get("status")
            projected = {
                "next": {
                    "command": "observe",
                    "arguments": {"verbosity": "compact"},
                    "reason": (
                        "mutation was applied but its post-action observation "
                        "failed; do not replay the mutation"
                    ),
                },
                "status": "error",
                "postcondition": {
                    "verified": False,
                    "requires_additional_observation": True,
                    "mutation_outcome": "applied",
                    "retry_allowed": False,
                    "claim_blocker": "post_action_observation_failed",
                    "checks": [],
                },
                **(
                    {"runner_status": runner_status}
                    if runner_status is not None
                    else {}
                ),
                **{
                    key: item
                    for key, item in projected.items()
                    if key not in {"status", "postcondition"}
                },
            }
        return _project_agent_mutation_result(
            _finalize_agent_mutation_result(name, projected, tools=tools),
            tools=tools,
            repeats=repeats,
        )
    expectations_met = expectations.get("expectations_met")
    rows = expectations.get("results")
    checks = [
        {
            **{key: copy.deepcopy(row[key]) for key in ("expectation", "met", "unsupported", "reason", "scope") if key in row},
            **_unmet_account(row),
        }
        for row in rows or []
        if isinstance(row, dict)
    ]
    projected["postcondition"] = {
        "verified": expectations_met is True,
        "requires_additional_observation": (expectations_met is not True and not fresh_post_action_state),
        "checks": checks,
        **({"fresh_post_action_state_returned": True} if fresh_post_action_state else {}),
    }
    # A route refusal dispatched nothing, so its named expectation is
    # trivially unmet; relabelling it "error" hid the refusal's certainty
    # (`refused` without `expect`, `error`
    # with it, same call).
    if expectations_met is False and checks and projected.get("status") != "refused":
        runner_status = projected.get("status")
        postcondition: dict[str, Any] = projected["postcondition"]
        if projected.get("outcome") == "applied":
            postcondition["mutation_outcome"] = "applied"
            postcondition["retry_allowed"] = False
        if postcondition["requires_additional_observation"] is True:
            projected = {
                "next": {
                    "command": "observe",
                    "arguments": {"verbosity": "compact"},
                    "reason": (
                        "mutation was applied but its named postcondition "
                        "requires one fresh verification read"
                    ),
                },
                "status": "error",
                "postcondition": postcondition,
                **({"runner_status": runner_status} if runner_status is not None else {}),
                **{key: item for key, item in projected.items() if key not in {"status", "postcondition"}},
            }
        else:
            projected = {
                "status": "error",
                "postcondition": postcondition,
                **({"runner_status": runner_status} if runner_status is not None else {}),
                **{key: item for key, item in projected.items() if key not in {"status", "postcondition"}},
            }
    if isinstance(rows, list):
        # Each check's actual repeats the effects block beside it; say where
        # to read it rather than only that it was left out.
        projected["expectations"] = {
            **expectations,
            "results": checks,
            "actuals_in": "effects" if isinstance(projected.get("effects"), Mapping) else "session trace",
        }
    return _project_agent_mutation_result(
        _finalize_agent_mutation_result(name, projected, tools=tools),
        tools=tools,
        repeats=repeats,
    )


_NO_REPLAY_OUTCOMES = frozenset(
    {"applied", "reconciled_applied", "verified", "unknown", "ambiguous"}
)
_TERMINAL_MUTATION_OUTCOMES = frozenset({"unknown", "ambiguous"})

_AGENT_DIAGNOSTIC_ITEM_LIMIT = 8
_AGENT_MUTATION_STEP_LIMIT = 16
_AGENT_DIALOG_BUTTON_LIMIT = 6
_AGENT_INLINE_TEXT_LIMIT = 512
_AGENT_TARGET_STATE_KEYS = (
    "enabled",
    "focused",
    "selected",
    "checked",
    "expanded",
    "editable",
    "read_only",
    "visible",
    "offscreen",
    "hidden",
)


_PRE_DISPATCH_ERROR_TYPES = frozenset(
    {
        # Raised while validating the request, before the executor is handed
        # an action.
        "ScriptError",
        # Federated guards that refuse before any child dispatch exists.
        # Audited across all eight raise sites in
        # `federated_client.py` (`_target`, `_transfer_file`,
        # `_deliver_clipboard`, `_restore_clipboard`, `_correlate_window`,
        # `_register_shared_artifact`, `_verify_shared_artifact_open`): no
        # `_dispatch` call precedes any of them. Keying this set on
        # `ScriptError` alone is what let an undispatched
        # `ActivePlatformRequired` be journalled `unknown` and latch a
        # terminal stop, which then refused the very `attach` the next
        # `find` advertised. The dispatch-evidence guard below still decides if
        # one of these is ever raised later in a call.
        "ActivePlatformRequired",
        "SemanticHandleRefused",
    }
)
_DISPATCH_EVIDENCE_KEYS = ("trace_entry", "input", "effects", "causal_events")


def _never_dispatched(value: Mapping[str, Any]) -> bool:
    """Report whether a failed mutation provably never reached the desktop.

    MEASURED evidence answers first. The exception-name list below is a
    heuristic from before the request carried its own facts, and it decides
    the wrong way round when it does not recognise the name: a `ValueError`
    raised while validating `attach` arguments never reaches a primitive,
    yet the heuristic called that `unknown` and so terminal - over a
    request whose own evidence said `primary: NO`. Where the payload
    measured something, the heuristic is not consulted at all.

    ``ScriptError`` is raised while validating the request, before the
    executor is handed an action. The dispatch-evidence guard keeps the claim
    honest if such an error is ever raised later in the call.
    """
    from .platform.dispatch_scope import ExecutionEvidence

    evidence = ExecutionEvidence.from_dict(value.get("execution"))
    if evidence is not None:
        # A known NO on both scopes is proof, not a guess; anything else
        # measured (a YES, an UNKNOWN, an unresolved effect) refutes the
        # claim outright.
        return (
            evidence.primary is False
            and evidence.auxiliary is False
            and not evidence.unresolved_effects
        )
    dispatched = value.get("dispatched", False)
    if dispatched is True or dispatched is None:
        return False

    error_type = value.get("error_type") or value.get("type")
    if not isinstance(error_type, str) or error_type not in _PRE_DISPATCH_ERROR_TYPES:
        return False
    return not any(key in value for key in _DISPATCH_EVIDENCE_KEYS)


def _result_outcomes(name: str, value: Mapping[str, Any]) -> list[str]:
    outcomes: list[str] = []
    status = value.get("status")
    if not isinstance(status, str):
        status = None

    def append_outcome(candidate: Any) -> None:
        if isinstance(candidate, str) and candidate:
            outcomes.append(candidate)

    append_outcome(value.get("outcome"))
    if name == "type":
        enter = value.get("enter")
        if isinstance(enter, Mapping):
            append_outcome(enter.get("outcome"))
        submit = value.get("submit")
        submit_result = submit.get("result") if isinstance(submit, Mapping) else None
        if isinstance(submit_result, Mapping):
            append_outcome(submit_result.get("outcome"))
    elif name == "fill_form":
        # Each field is a stage with its own effect, read by name as `type`
        # reads `enter`: a field whose write was lost is `unknown` whatever
        # the fields before it applied.
        for row in value.get("field_results") or []:
            if isinstance(row, Mapping):
                append_outcome(row.get("outcome"))
        submit = value.get("submit")
        submit_result = submit.get("result") if isinstance(submit, Mapping) else None
        if isinstance(submit_result, Mapping):
            append_outcome(submit_result.get("outcome"))
        if isinstance(value.get("fields_filled"), int) and value["fields_filled"] > 0:
            outcomes.append("applied")
    elif name == "perform":
        for row in value.get("steps") or []:
            if isinstance(row, Mapping):
                append_outcome(row.get("outcome"))
        if status in {"unknown", "ambiguous"}:
            append_outcome(status)
        elif value.get("completed_steps"):
            outcomes.append(
                "verified" if status == "verified" else "applied"
            )
    elif name == "recover":
        if isinstance(value.get("dismissed"), int) and value["dismissed"] > 0:
            outcomes.append("verified" if value.get("recovered") is True else "applied")
    elif name == "scroll_into_view":
        if isinstance(value.get("scrolled"), int) and value["scrolled"] > 0:
            outcomes.append(
                "verified"
                # The explicit full-containment receipt, not the looser
                # offscreen flag: a scrolled call only verifies when the
                # target's original bounds ended fully inside every known
                # enclosing viewport.
                if status == "ok" and value.get("fully_visible") is True
                else "applied"
            )
    if not outcomes:
        if status in {
            "not_applied",
            "refused",
            "resource_policy_blocked",
            "risk_policy_blocked",
            "unsupported",
        }:
            outcomes.append("not_applied")
        elif status in {"error", "failed"}:
            # An unclassified failure of a mutating tool may have reached the
            # desktop, so "unknown" is the conservative reading. Argument
            # validation is the exception: it raises before the executor runs,
            # so the call provably never dispatched. Calling that "unknown"
            # made a caller's typo terminal and unretryable, which stops a
            # budgeted run on a mistake the caller could simply correct.
            outcomes.append(
                "not_applied" if _never_dispatched(value) else "unknown"
            )
    return outcomes


def _strongest_mutation_outcome(outcomes: list[str]) -> str | None:
    for outcome in ("unknown", "ambiguous"):
        if outcome in outcomes:
            return outcome
    for outcome in ("reconciled_applied", "verified", "applied"):
        if outcome in outcomes:
            return outcome
    if "not_applied" in outcomes:
        return "not_applied"
    return outcomes[0] if outcomes else None


def _result_verified(
    name: str,
    value: Mapping[str, Any],
    postcondition: Mapping[str, Any],
) -> bool:
    if postcondition.get("verified") is True:
        return True
    expectations = value.get("expectations")
    if isinstance(expectations, Mapping):
        return expectations.get("expectations_met") is True
    if name == "type":
        if isinstance(value.get("submit"), Mapping):
            return False
        enter = value.get("enter")
        return isinstance(enter, Mapping) and enter.get("verified") is True
    if name == "fill_form":
        return (
            not isinstance(value.get("submit"), Mapping)
            and isinstance(value.get("fields_total"), int)
            and value.get("fields_total") == value.get("fields_filled")
        )
    if name == "perform":
        return value.get("status") == "verified"
    if name == "recover":
        return value.get("recovered") is True and bool(value.get("dismissed"))
    if name == "scroll_into_view":
        return (
            value.get("status") in {"ok", "noop"}
            and value.get("fully_visible") is True
        )
    return False


def _world_unchanged(value: Mapping[str, Any]) -> bool:
    """Report whether the payload's own evidence proves nothing happened.

    Conservative by construction: absent evidence is never read as proof.
    A revision that held steady across the call *and* zero causal events is
    positive evidence of an untouched desktop, which is the one thing that
    can contradict an `unknown` outcome.
    """

    before = value.get("revision_before")
    after = value.get("revision_after")
    events = value.get("causal_event_count")
    if not isinstance(before, int) or not isinstance(after, int):
        return False
    if not isinstance(events, int):
        return False
    return before == after and events == 0


def _execution_facts(value: Mapping[str, Any]) -> tuple[Any, bool]:
    """Read a payload's scoped execution evidence.

    Returns ``(evidence, measured)``. ``measured`` says whether the payload
    carried a real ``execution`` object; without one, the request-wide
    ``dispatched`` value is the only fact available, and it is read into the
    PRIMARY scope. That reading is the conservative one: it keeps a YES or an
    UNKNOWN blocking a blind retry rather than granting permission a
    pre-scoped producer never gave.
    """
    from .platform.dispatch_scope import ExecutionEvidence

    evidence = ExecutionEvidence.from_dict(value.get("execution"))
    if evidence is not None:
        return evidence, True
    raw = value.get("dispatched", False)
    primary = True if raw is True else (None if raw is None else False)
    return (
        ExecutionEvidence(primary=primary, unresolved_effects=raw is None),
        False,
    )


def _retry_safety(evidence: Any) -> tuple[bool, list[str]]:
    """Whether the measured evidence permits replaying the same operation."""
    from .platform.dispatch_scope import retry_safety

    return retry_safety(evidence)


def terminality_violations(
    value: Mapping[str, Any],
    postcondition: Mapping[str, Any],
) -> list[str]:
    """Report every self-contradiction in the published certainty fields.

    One principle, stated once: **terminality is about the world, not the
    request.** It reached the wrong answer through three separate mechanisms
    (the correctable-request set, ``_target_reference_refusal``, and the
    finalizer's omitted-``dispatched`` default), each time because the rule
    lived only in whichever branch happened to run. This function is the
    rule itself, evaluated on the payload that is actually about to ship, so
    a fourth mechanism cannot reach a fourth wrong answer.

    Every violation names a contradiction an agent would have to resolve by
    guessing, which is what made the historical ones expensive: a stop sign
    over an untouched desktop ended runs that had budget left.
    """

    # Scoped execution evidence (src/platform/dispatch_scope.py). Four facts,
    # not one: whether the REQUESTED mutation's primitive was invoked,
    # whether any auxiliary primitive was, what the requested mutation's
    # effect was, and whether anything is unresolved. Each is tri-state where
    # it needs to be, and the third state is load-bearing: the key present
    # and null is UNKNOWN, a transport or process loss that left the
    # invocation unconfirmed. Reading "not YES" as "NO" is what made a real
    # handoff publishable only as a lie or a raise.
    evidence, measured = _execution_facts(value)
    raw_dispatched = value.get("dispatched", False)
    dispatched = evidence.dispatched is True
    dispatch_unknown = evidence.dispatched is None
    known_not_dispatched = not dispatched and not dispatch_unknown
    primary_invoked = evidence.primary is True
    primary_unknown = evidence.primary is None
    primary_known_no = not primary_invoked and not primary_unknown
    outcome = postcondition.get("mutation_outcome")
    terminal = postcondition.get("terminal")
    retry_allowed = postcondition.get("retry_allowed")
    verified = postcondition.get("verified")
    violations: list[str] = []

    if terminal is True and known_not_dispatched and outcome not in _TERMINAL_MUTATION_OUTCOMES:
        violations.append(
            "terminal is True while nothing dispatched and the outcome "
            f"({outcome!r}) is not world-uncertain; terminality is about the "
            "world, not the request"
        )
    # The carve-out above trusts `unknown`/`ambiguous` as uncertainty about
    # the world. A fourth mechanism exploited exactly that: a missing-target
    # validation error was labelled `unknown` by the executor, so an
    # untouched desktop published `terminal: true`, the harness's task-stop
    # gate latched, and every later input call - `recover` and `close`
    # included - refused `task_stopped`. So the label is not
    # enough: when the payload's own world evidence is present and says
    # nothing changed, there is no uncertainty to be terminal about.
    #
    # Both world gates key on known_not_dispatched, never on "not True".
    # A dispatch that is UNKNOWN is genuine uncertainty about the world -
    # the primitive may have run - so a steady revision and zero causal
    # events are exactly what an unconfirmed invocation looks like from
    # here, and stopping on it is correct rather than contradictory. Only a
    # payload that KNOWS nothing was dispatched is claiming a stop over a
    # desktop it also says is untouched, which remains the violation.
    if terminal is True and known_not_dispatched and _world_unchanged(value):
        violations.append(
            f"terminal is True for outcome {outcome!r} while the payload's "
            "own evidence shows the world unchanged (revision steady, no "
            "causal events); an unknown label is not uncertainty"
        )
    # Admission, invocation and effect are three independent facts, and
    # invocation itself has two scopes. The assumptions this rule used to
    # encode are all removed, because each of them was false in a shape the
    # tool really produces:
    #
    #   * `not_applied` does NOT imply no invocation. A primitive can be
    #     invoked and be known to have had zero effect; that is YES plus
    #     `not_applied`, and it must stay publishable.
    #   * A primary `not_applied` does NOT imply the desktop was untouched.
    #     A recovery Escape or a preparation scroll runs on the request's
    #     behalf and really moves the world.
    #   * Auxiliary activity does NOT invalidate a primary refusal.
    #   * A request-wide YES does NOT resolve uncertainty in another leg.
    #
    # What survives is the narrow, true claim: an ADMISSION refusal says the
    # REQUESTED mutation was turned away before it reached a primitive. That
    # is a claim about the primary scope, so it is checked against the
    # primary scope - and it is false exactly when the requested mutation's
    # own primitive was invoked, or may have been.
    pre_dispatch_claim = None
    if value.get("status") == "refused" or value.get("refusal"):
        pre_dispatch_claim = "a refusal"
    if pre_dispatch_claim and not primary_known_no:
        violations.append(
            f"{pre_dispatch_claim} - a claim that the requested mutation was "
            "turned away before reaching a primitive - while the requested "
            f"mutation's own invocation fact is {evidence.primary!r}; a "
            "post-dispatch result must not wear a pre-dispatch refusal label"
        )
    # Duplicated representations of one scoped fact must agree. The
    # request-wide value is the existential join of the scopes, so a payload
    # publishing both and disagreeing is telling an agent two things.
    if measured and "dispatched" in value and raw_dispatched is not evidence.dispatched:
        violations.append(
            f"top-level dispatched is {raw_dispatched!r} while the scoped "
            f"evidence joins to {evidence.dispatched!r}; one request cannot "
            "have two invocation facts"
        )
    # A claim of no request activity must be covered by evidence about the
    # WHOLE request, not only about the requested mutation.
    if raw_dispatched is False and (evidence.auxiliary is not False):
        violations.append(
            "dispatched is False - a claim that nothing in this request "
            f"touched the desktop - while auxiliary activity is "
            f"{evidence.auxiliary!r}"
        )
    # Unresolved relevant effects prohibit a blind retry, whichever leg
    # holds them, and a known-invoked primary whose effect is unknown is the
    # canonical case.
    if retry_allowed is True and measured:
        safe, blockers = _retry_safety(evidence)
        if not safe and blockers != ["revalidate_target_after_auxiliary_activity"]:
            violations.append(
                "retry_allowed is True while the measured evidence forbids a "
                f"blind retry ({', '.join(blockers)})"
            )
    if terminal is True and verified is True:
        violations.append("terminal is True beside verified True")
    if terminal is True and retry_allowed is True:
        violations.append("terminal is True beside retry_allowed True")
    if retry_allowed is True and outcome is not None and outcome != "not_applied":
        violations.append(
            f"retry_allowed is True for outcome {outcome!r}; replaying a call "
            "that may have landed is never invited"
        )
    if outcome in _NO_REPLAY_OUTCOMES and retry_allowed is not False:
        violations.append(
            f"outcome {outcome!r} forbids replay but retry_allowed is "
            f"{retry_allowed!r}"
        )
    return violations


@functools.cache
def _default_agent_tool_schemas() -> ToolSchemas:
    """The default agent surface's own input schemas, by tool name: what a
    caller without a server-supplied table can actually call. Built once,
    lazily (the server module imports this one)."""
    from .mcp_server import TOOL_DEFS
    from .mcp_surface import agent_tool_definitions

    return {
        str(tool["name"]): copy.deepcopy(tool.get("inputSchema") or {})
        for tool in agent_tool_definitions(TOOL_DEFS)
    }


def _next_facts(next_value: Mapping[str, Any], tools: ToolSchemas | None) -> dict[str, Any]:
    """Both replay flags for a `next`, and what a proposal still lacks.

    A `next` is a continuation only when calling `next.command` with
    `next.arguments` unchanged is that whole request on this surface
    (:func:`continuation_contract.continuation_gaps`). An effectful proposal
    names no mode, a cold `find` proposal no query: both stay in the result
    as guidance, flags false, with `next_requires` naming what the caller
    must supply. Authoritative - no producer's preset can advertise an exact
    replay the predicate refuses."""
    return continuation_facts(
        next_value,
        tools=tools if tools is not None else _default_agent_tool_schemas(),
    )


def _names_a_request(facts: Mapping[str, Any]) -> bool:
    """A continuation, or a proposal that names a command but lacks
    something only the caller can supply - not shape guidance."""
    return bool(facts.get("requires_exact_next_replay")) or "next_requires" in facts


def _serve_route_execution(
    value: dict[str, Any],
    *,
    tools: ToolSchemas | None = None,
) -> dict[str, Any]:
    """What of a route this surface can submit, sealed over what it serves.

    ``navigation_route`` derives ``source.execution`` from the route alone:
    a runner (``perform`` for an act-only route, the mission runner for a
    cross-platform one) and whether its ordered steps are themselves a way
    to submit it (``direct_steps``). Either is a request only where this
    surface serves it (:func:`continuation_contract.runner_gaps` and
    :func:`continuation_contract.step_gaps` against ``tools``, the default
    agent surface when ``None``; the bounded agent surface exposes neither
    runner). An unserved runner is withdrawn - ``compatible: false``,
    ``runner: null``, no embedded request and no ``caller_mode``. The steps
    take its place only when the route itself offers them and every one is
    a request served here: a mission's never are - its return to the
    starting lane is the mission's own cleanup - so where its runner is
    withdrawn this surface offers no request that executes the route, and
    says so. ``steps`` and ``conditional_next`` stay as produced.

    A changed route is sealed again over the served bytes
    (:func:`navigation_route.seal_route_projection`: a new ``route_id`` and
    byte receipt, ``projected_from`` naming the producer's route), so it
    passes the same validators the produced route does; one the route's own
    byte budget cannot hold is refused, as the producer refuses it."""
    source = value.get("source")
    execution = source.get("execution") if isinstance(source, Mapping) else None
    if not isinstance(execution, Mapping):
        return value
    serving = tools if tools is not None else _default_agent_tool_schemas()
    runner_missing = (
        runner_gaps(execution, tools=serving)
        if execution.get("compatible") is True
        else []
    )
    steps_missing = (
        step_gaps(value.get("steps"), tools=serving)
        if execution.get("direct_steps") is True
        else []
    )
    if not runner_missing and not steps_missing:
        return value
    projected = copy.deepcopy(value)
    served = projected["source"]["execution"]
    unserved: list[str] = []
    if runner_missing:
        runner = served.get("runner")
        for key in (*RUNNER_REQUEST_KEYS, "caller_mode"):
            served.pop(key, None)
        served["compatible"] = False
        served["runner"] = None
        unserved.append(
            f"the {runner} runner is not a request this surface serves "
            f"({', '.join(runner_missing)})"
        )
        if execution.get("direct_steps") is not True:
            unserved.append(
                "its steps are no substitute (direct_steps false: a "
                "mission's cleanup, the return to the starting lane, is the "
                "mission's own)"
            )
    if steps_missing:
        served["direct_steps"] = False
        unserved.append(
            f"its steps are not requests this surface serves ({', '.join(steps_missing)})"
        )
    if served["compatible"] is True:
        served["reason"] = "; ".join(unserved) + "; submit the runner request"
    elif served.get("direct_steps") is True:
        served["reason"] = (
            "; ".join(unserved)
            + "; submit steps[i].request in order, adding your own explicit "
            "mode to each effectful step"
        )
        served["certainty"] = "submit exact requests in order and replan after any invalidation"
    else:
        served["reason"] = (
            "; ".join(unserved)
            + "; this surface offers no request that executes this route"
        )
        served["certainty"] = "no request of this route executes on this surface"
    try:
        return dict(seal_route_projection(value, projected))
    except (NavigationRouteRefusal, NavigationContractError) as exc:
        return {
            "status": "refused",
            "outcome": "not_applied",
            "error": exc.code,
            "refusal": exc.to_dict(),
        }


def _finalize_agent_mutation_result(
    name: str,
    value: dict[str, Any],
    *,
    tools: ToolSchemas | None = None,
) -> dict[str, Any]:
    """Apply one retry/terminal vocabulary to every projected mutation.

    ``tools`` is the surface's exposed tool schemas (the default agent
    surface when ``None``): a `next` is a continuation only if it is a
    whole request on it."""

    projected = copy.deepcopy(value)
    existing = projected.get("postcondition")
    postcondition = (
        copy.deepcopy(dict(existing))
        if isinstance(existing, Mapping)
        else {}
    )
    outcomes = _result_outcomes(name, projected)
    mutation_outcome = _strongest_mutation_outcome(outcomes)
    verified = _result_verified(name, projected, postcondition)
    postcondition.setdefault("verified", verified)
    postcondition.setdefault(
        "requires_additional_observation",
        bool(
            mutation_outcome in _TERMINAL_MUTATION_OUTCOMES
            and not isinstance(projected.get("observation"), Mapping)
        ),
    )
    postcondition.setdefault("checks", [])
    next_value = projected.get("next")
    has_next = isinstance(next_value, Mapping)
    is_refusal = projected.get("status") == "refused" or isinstance(
        projected.get("refusal"), Mapping
    )
    if has_next:
        # Guidance - a `next` that names no command, or a proposal an
        # unchanged replay cannot make (an effectful one names no mode) - is
        # advice to read, never an exact replay; a proposal says what it
        # lacks. Authoritative in both directions: no producer's preset can
        # advertise an exact replay the predicate refuses.
        postcondition.update(_next_facts(next_value, tools))
    elif is_refusal:
        postcondition.setdefault("continuation_available", False)
        postcondition.setdefault("requires_exact_next_replay", False)
    error_code = projected.get("error")
    refusal_payload = projected.get("refusal")
    refusal_code = (
        refusal_payload.get("code")
        if isinstance(refusal_payload, Mapping)
        else error_code
    )
    is_stale_target_refusal = is_refusal and str(refusal_code or "") in {
        "scene_revision_drift",
        "stale_scene",
        "target_blocked",
        "target_inconclusive",
        "window_identity_drift",
        "ancestor_context_drift",
        "handle_invalid",
        "provider_snapshot_drift",
        "target_ambiguous",
    }
    # A refusal that names a bad request field and invoked no primitive for
    # the requested mutation is correctable by the caller: drop the
    # conflicting key, move a node id to the right field, or ask for a scope
    # this session has. Reporting it non-retryable told a fresh agent to
    # abandon a one-field mistake. The fact consulted is the PRIMARY one: auxiliary
    # recovery on this request's behalf does not make the caller's field
    # mistake uncorrectable.
    request_evidence, _request_measured = _execution_facts(projected)
    is_correctable_request = (
        is_refusal
        and str(refusal_code or "")
        in {"invalid_request", "unsupported_scope", "target_reference_invalid"}
        and request_evidence.primary is not True
    )
    # Terminality is about the world, not the request: a call that never
    # dispatched left the desktop untouched, so there is always something
    # else to try. `retry_allowed` still says whether replaying *this*
    # call can work - a drifted target needs a fresh one, not a replay.
    #
    # A refusal invokes no primitive FOR THE REQUESTED MUTATION by
    # construction, and most refusal builders simply omit the key rather
    # than writing False. Demanding a literal False left handle-authority
    # refusals terminal, and a fresh agent that was told the route it should
    # take instead obeyed the "stop" and burned its remaining budget on
    # empty waits. The scope read
    # here is PRIMARY: auxiliary recovery is real activity, but it is not
    # the requested mutation and cannot make this refusal terminal.
    never_dispatched_refusal = (
        is_refusal and request_evidence.primary is not True
    )
    if is_stale_target_refusal:
        postcondition.setdefault("requires_fresh_target", True)
    if mutation_outcome is not None:
        postcondition["mutation_outcome"] = mutation_outcome
        if mutation_outcome in _NO_REPLAY_OUTCOMES:
            postcondition["retry_allowed"] = False
        elif mutation_outcome == "not_applied":
            # Retry permission is NEVER derived from the request-wide fact.
            # A safely unapplied requested mutation may still sit beside a
            # recovery Escape that moved the desktop, or beside a leg whose
            # side effect could not be resolved; the first needs the target
            # revalidated, the second forbids a blind replay outright.
            safe, blockers = _retry_safety(request_evidence)
            revalidate_only = blockers == [
                "revalidate_target_after_auxiliary_activity"
            ]
            if (
                projected.get("retry_allowed") is False
                or postcondition.get("retry_allowed") is False
                or (is_refusal and not is_correctable_request)
                or not (safe or revalidate_only)
            ):
                postcondition["retry_allowed"] = False
            else:
                postcondition["retry_allowed"] = True
                if revalidate_only:
                    postcondition["requires_fresh_target"] = True
        else:
            postcondition.setdefault("retry_allowed", None)
        if mutation_outcome in _TERMINAL_MUTATION_OUTCOMES and not verified:
            # Uncertainty about the world, not about the request: the call
            # may have changed the desktop and nobody can say how.
            postcondition["terminal"] = True
        elif never_dispatched_refusal:
            # Authoritative, not a default. A builder that hardcodes
            # `terminal: True` beside `dispatched: False` is stating a
            # contradiction, and deferring to it is how
            # `_target_reference_refusal` stayed wrong through two rounds.
            # One place decides this now.
            #
            # `is_correctable_request` is deliberately absent here: it
            # implies `never_dispatched_refusal`, so naming it would
            # suggest the refusal *code* affects terminality. It does not -
            # it affects only `retry_allowed` above.
            postcondition["terminal"] = False
        elif "terminal" not in postcondition:
            postcondition["terminal"] = bool(is_refusal and not has_next)
    if not verified and "claim_blocker" not in postcondition:
        if mutation_outcome in _TERMINAL_MUTATION_OUTCOMES:
            postcondition["claim_blocker"] = "mutation_outcome_unknown"
        elif mutation_outcome in _NO_REPLAY_OUTCOMES:
            postcondition["claim_blocker"] = "mutation_not_verified"
        elif is_refusal:
            claim_code = error_code or refusal_code
            if isinstance(claim_code, str) and claim_code:
                postcondition["claim_blocker"] = claim_code
    projected["postcondition"] = postcondition
    violations = terminality_violations(projected, postcondition)
    if violations:
        # Reachable by design, and the older "unreachable by construction -
        # this function owns every certainty field it validates" reading was
        # wrong: it validates `dispatched` and the revision/causal-event
        # fields but authors neither. A builder that presets a certainty
        # field this function would not have chosen raises here, and so does
        # a producer whose dispatch fact contradicts its own label. Fail
        # loudly rather than ship a payload that tells an agent to stop and
        # to retry.
        raise NavigationContractError(
            "postcondition",
            "; ".join(violations),
            code="contract_self_violation",
        )
    return projected


def _bounded_agent_list(
    value: Any,
    *,
    path: str,
    limit: int,
    bounded: dict[str, dict[str, int]],
) -> Any:
    if not isinstance(value, list):
        return copy.deepcopy(value)
    if len(value) > limit:
        bounded[path] = {"returned": limit, "total": len(value)}
    return copy.deepcopy(value[:limit])


def _omit_large_agent_text(
    value: dict[str, Any],
    *,
    key: str,
) -> None:
    text = value.get(key)
    if not isinstance(text, str):
        return
    encoded = text.encode("utf-8")
    if len(encoded) <= _AGENT_INLINE_TEXT_LIMIT:
        return
    value.pop(key)
    value[f"{key}_bytes"] = len(encoded)
    value[f"{key}_sha256"] = hashlib.sha256(encoded).hexdigest()


def _compact_agent_target(value: Any, *, key: Any = None) -> Any:
    if not isinstance(value, Mapping):
        return copy.deepcopy(value)
    compact = {
        key: copy.deepcopy(value[key])
        for key in (
            "id",
            "node_id",
            "label",
            "name",
            "role",
            "source",
            "handle",
            "index",
            "suggested_query",
            "window",
        )
        if key in value
    }
    state = value.get("state")
    if isinstance(state, Mapping):
        compact["state"] = _informative_target_state({
            name: state[name]
            for name in _AGENT_TARGET_STATE_KEYS
            if name in state
        })
    if key is not None and compact.get("id") == key:
        # Listed under its own id: the key already says it.
        compact.pop("id")
    return compact


def _compact_agent_resolution(
    value: Mapping[str, Any],
    *,
    path: str,
    bounded: dict[str, dict[str, int]],
) -> dict[str, Any]:
    result = copy.deepcopy(dict(value))
    matches = value.get("matches")
    if isinstance(matches, list):
        selected = matches[:_AGENT_DIAGNOSTIC_ITEM_LIMIT]
        result["matches"] = [_compact_agent_target(item) for item in selected]
        result["matches_total"] = len(matches)
        result["matches_truncated"] = len(matches) > len(selected)
        if len(matches) > len(selected):
            bounded[f"{path}.matches"] = {
                "returned": len(selected),
                "total": len(matches),
            }
    return result


def _compact_agent_dialog(
    value: Mapping[str, Any],
    *,
    path: str,
    bounded: dict[str, dict[str, int]],
) -> dict[str, Any]:
    """Bound a dialog's button dump without hiding that it was bounded.

    A file chooser's subtree contributes every breadcrumb, bookmark and
    sidebar row to ``buttons``. The host keeps the full descriptor — it is
    how dismissal picks a control — but an agent reading a whole chooser
    tree on every action pays for it twice: once in payload, and once in
    mistaking a sidebar label for the current folder.
    """

    result = copy.deepcopy(dict(value))
    buttons = value.get("buttons")
    if isinstance(buttons, list) and len(buttons) > _AGENT_DIALOG_BUTTON_LIMIT:
        def rank(index: int) -> tuple[bool, bool, int]:
            entry = buttons[index] if isinstance(buttons[index], Mapping) else {}
            # A checked control is the state that disambiguates: every segment
            # of a chooser's path bar is on screen and only the checked one is
            # the folder in view, so it must not fall outside the bound.
            return (
                not bool(entry.get("checked")),
                not bool(entry.get("enabled")),
                index,
            )

        enabled_first = sorted(range(len(buttons)), key=rank)
        selected = sorted(enabled_first[:_AGENT_DIALOG_BUTTON_LIMIT])
        result["buttons"] = [copy.deepcopy(buttons[index]) for index in selected]
        result["buttons_total"] = len(buttons)
        result["buttons_truncated"] = True
        bounded[f"{path}.buttons"] = {
            "returned": len(selected),
            "total": len(buttons),
        }
    return result


def _external_dialog_key(row: Mapping[str, Any]) -> tuple:
    """One dialog's identity across both list shapes: process and frame.

    The scene's dialog rows carry ``pid``/``atspi_root_index``/
    ``atspi_index_path``; the external-modal rows carry the same facts
    under ``attach``. Two rows that agree here are the same dialog.
    """
    attach = row.get("attach")
    attach = attach if isinstance(attach, Mapping) else {}
    root = attach.get("atspi_root", row.get("atspi_root_index", 0))
    path = attach.get("atspi_path", row.get("atspi_index_path", [0]))
    root = root if isinstance(root, int) and not isinstance(root, bool) else 0
    path = tuple(path) if isinstance(path, list) else (0,)
    return (row.get("pid"), root, path)


def _merge_external_modal_duplicates(entry: dict[str, Any]) -> int:
    """Fold external-modal rows ``dialogs`` already lists; return the count.

    A portal chooser is listed twice in one reply - once in
    ``observation.dialogs`` and once in ``observation.external_modals``.
    The dialogs row is the one an agent acts on (purpose, ``how`` hint,
    buttons), so it stays and absorbs the external row's unique facts plus
    an ``external: true`` marker - the field that says it is external -
    and the duplicate external row goes. External rows with no dialogs
    twin (a modal the scene walk cannot see) stay listed. Every dropped
    fact survives on the kept row; ``observe {verbosity: full}`` returns
    both lists untouched.
    """
    external = entry.get("external_modals")
    dialogs = entry.get("dialogs")
    if not (isinstance(external, list) and isinstance(dialogs, list)):
        return 0
    by_key: dict[tuple, Mapping[str, Any]] = {}
    for row in external:
        if isinstance(row, Mapping):
            key = _external_dialog_key(row)
            by_key.setdefault(key, row)
    if not by_key:
        return 0
    kept: list[Any] = []
    merged_keys: set[tuple] = set()
    for row in dialogs:
        key = _external_dialog_key(row) if isinstance(row, Mapping) else None
        twin = by_key.get(key) if key is not None else None
        if not isinstance(twin, Mapping):
            kept.append(row)
            continue
        enriched = {str(k): copy.deepcopy(v) for k, v in row.items()}
        for k, v in twin.items():
            if k not in enriched:
                enriched[str(k)] = copy.deepcopy(v)
        enriched["external"] = True
        kept.append(enriched)
        merged_keys.add(key)
    if not merged_keys:
        return 0
    entry["dialogs"] = kept
    remaining = [
        row
        for row in external
        if not (
            isinstance(row, Mapping) and _external_dialog_key(row) in merged_keys
        )
    ]
    if remaining:
        entry["external_modals"] = remaining
    else:
        entry.pop("external_modals")
    return len(merged_keys)


def _trim_chooser_path_bar_buttons(entry: dict[str, Any]) -> int:
    """Drop a chooser row's path-bar buttons; return how many were cut.

    A chooser's path bar contributes every folder segment to ``buttons``
    (about half of a ~2 KB row), and a segment is a location shortcut, not
    a step an agent needs: the file rows, the name field and the
    Open/Save/Cancel buttons are the working route, and the row's ``how``
    hint already says so. The cut is declared inline per row;
    ``observe {verbosity: full}`` returns the buttons whole.
    """
    trimmed = 0
    dialogs = entry.get("dialogs")
    if not isinstance(dialogs, list):
        return 0
    for index, row in enumerate(dialogs):
        if not (
            isinstance(row, Mapping) and row.get("purpose") == "file_chooser"
        ):
            continue
        buttons = row.get("buttons")
        if not isinstance(buttons, list):
            continue
        kept = [
            button
            for button in buttons
            if not (isinstance(button, Mapping) and button.get("toggle") is True)
        ]
        dropped = len(buttons) - len(kept)
        if dropped <= 0:
            continue
        trimmed += dropped
        replacement = dict(row)
        replacement["buttons"] = kept
        replacement["path_bar_buttons_omitted"] = dropped
        dialogs[index] = replacement
    return trimmed


#: How whole dialog lists are recovered, named once per session beside the
#: first condensed list (safeguard: a shortened field names its whole-read
#: route).
_DIALOG_FULL_ROUTE = (
    "chooser path bars are omitted and dialogs already listed as external "
    "modals are merged into dialogs; observe {verbosity: full} returns "
    "every dialog list whole"
)


def _note_dialog_full_route(
    entry: dict[str, Any], repeats: dict[str, Any] | None
) -> None:
    if repeats is None or "dialog.full_route" in repeats:
        return
    entry["dialog_note"] = _DIALOG_FULL_ROUTE
    repeats["dialog.full_route"] = True


def _bound_agent_dialog_lists(
    result: dict[str, Any],
    *,
    prefix: str,
    bounded: dict[str, dict[str, int]] | None = None,
    repeats: dict[str, Any] | None = None,
    full: bool = False,
) -> None:
    """Bound every dialog-ish list in place, wherever it is projected.

    ``observe`` answers with the observation itself while ``act`` nests one,
    and only the nested copy used to be bounded: a live chooser handed a
    direct ``observe`` twelve buttons and an ``act`` six. One authority, both depths.

    ``bounded`` records what was cut, for callers that declare bounds.
    Dropping list entries is only allowed when the cut is declared — the
    inline ``..._truncated`` marker set here, or a dialog's own
    ``buttons_total``/``buttons_truncated`` — so a bound is never silent.

    On a full-verbosity reply nothing here runs: that read is the
    whole-state route and returns the lists exactly as the session saw
    them. On a compact reply the external-modal merge and the chooser
    path-bar trim run first, so the declared bounds rank what is left.
    """
    if full:
        _drop_duplicate_active_modal(result)
        return
    merged = _merge_external_modal_duplicates(result)
    trimmed = _trim_chooser_path_bar_buttons(result)
    if merged or trimmed:
        _note_dialog_full_route(result, repeats)
    receipt = bounded if bounded is not None else {}
    if bounded is not None:
        for key in (
            "dialogs",
            "popups",
            "modal_stack",
            "removed_targets",
            "windows",
            "external_modals",
        ):
            if key in result:
                bounded_before = (
                    len(result[key]) if isinstance(result[key], list) else 0
                )
                result[key] = _bounded_agent_list(
                    result[key],
                    path=f"{prefix}{key}",
                    limit=_AGENT_DIAGNOSTIC_ITEM_LIMIT,
                    bounded=bounded,
                )
                if isinstance(result[key], list) and len(result[key]) < bounded_before:
                    result[f"{key}_truncated"] = True
    _trim_dialog_entries(result, repeats)
    for key in ("dialogs", "popups", "modal_stack", "external_modals"):
        entries = result.get(key)
        if isinstance(entries, list):
            result[key] = [
                _compact_agent_dialog(
                    entry,
                    path=f"{prefix}{key}",
                    bounded=receipt,
                )
                if isinstance(entry, Mapping)
                else entry
                for entry in entries
            ]


#: Dialog-entry fields that are constant whenever the entry is listed.
_DIALOG_CONSTANT_FIELDS = {"present": True}


def _trim_dialog_entries(result: dict[str, Any], repeats: dict[str, Any] | None) -> None:
    """Drop what a compact dialog entry repeats or leaves empty.

    A null field (no window id, no owner) is no fact; ``present: true`` is
    true of every listed entry; and a chooser's ``how`` hint is the same
    paragraph on every reply - sent once per session, beside the first
    dialog that needs it. The full-verbosity read keeps every field.
    """
    for key in ("dialogs", "modal_stack", "external_modals"):
        entries = result.get(key)
        if not isinstance(entries, list):
            continue
        trimmed = []
        for entry in entries:
            if not isinstance(entry, Mapping):
                trimmed.append(entry)
                continue
            row = {
                name: item
                for name, item in entry.items()
                if item is not None and _DIALOG_CONSTANT_FIELDS.get(name, object()) != item
            }
            how = row.get("how")
            if isinstance(how, str) and _repeats_sent_before(repeats, "dialog.how", how):
                row.pop("how")
            trimmed.append(row)
        result[key] = trimmed
    active = result.get("active_modal")
    if isinstance(active, Mapping):
        result["active_modal"] = {
            name: item
            for name, item in active.items()
            if item is not None and _DIALOG_CONSTANT_FIELDS.get(name, object()) != item
        }


def _compact_agent_observation(
    value: Mapping[str, Any],
    *,
    bounded: dict[str, dict[str, int]],
    repeats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result = copy.deepcopy(dict(value))
    full_read = result.get("verbosity") == "full"
    for key in (
        "brief",
        "candidates",
        "incremental",
        "input_state",
        "proposals",
        "screenshot_annotated",
        "session_timing",
        "splice",
        "splice_leftovers",
        "timestamp",
        # The same diagnostics the observe surface drops: the scene delta
        # and summary are counted noise beside changed_targets, and the
        # nested screenshot/error echoes follow the capture-refusal rule.
        "state_delta",
        "scene_summary",
    ):
        result.pop(key, None)

    if "window" in result:
        result["window"] = _compact_agent_window(
            result["window"], repeats, allow_pointer=not full_read
        )
    _compact_agent_capture_facts(result, repeats)

    popup_capture = result.get("popup_capture")
    if isinstance(popup_capture, Mapping):
        # Receipt truth in the text payload; popup pixels travel as MCP
        # image content (attached by the server layer), so no host paths
        # are embedded here. Read-only evidence: the capture_id — when
        # present — is the single opaque token authorizing one popup-local
        # click; it grants no other authority.
        compact_popup = {
            key: copy.deepcopy(popup_capture[key])
            for key in ("status", "capture_id", "receipt", "capture", "limitations")
            if key in popup_capture
        }
        if compact_popup.get("status") == "refused":
            # A refused capture authorizes nothing: what was refused and why,
            # by code, is the fact; the worker's error text stays in the
            # session trace.
            for key in ("receipt", "capture"):
                if not compact_popup.get(key):
                    compact_popup.pop(key, None)
            if isinstance(compact_popup.get("limitations"), list):
                compact_popup["limitations"] = [
                    {key: item for key, item in row.items() if key != "message"}
                    if isinstance(row, Mapping) else row
                    for row in compact_popup["limitations"]
                ]
        result["popup_capture"] = compact_popup

    _bound_agent_dialog_lists(
        result,
        prefix="observation.",
        bounded=bounded,
        repeats=repeats,
        full=full_read,
    )

    changed_targets = value.get("changed_targets")
    if isinstance(changed_targets, Mapping):
        selected = list(changed_targets.items())[:_AGENT_DIAGNOSTIC_ITEM_LIMIT]
        result["changed_targets"] = {
            str(key): _compact_agent_target(item, key=key)
            for key, item in selected
        }
        reported_total = value.get("changed_target_count")
        total = (
            reported_total
            if isinstance(reported_total, int) and reported_total >= len(changed_targets)
            else len(changed_targets)
        )
        if total > len(selected):
            result["changed_targets_truncated"] = True
            bounded["observation.changed_targets"] = {
                "returned": len(selected),
                "total": total,
            }
    elif isinstance(changed_targets, list):
        selected = changed_targets[:_AGENT_DIAGNOSTIC_ITEM_LIMIT]
        result["changed_targets"] = [
            _compact_agent_target(item)
            for item in selected
        ]
        if len(changed_targets) > len(selected):
            result["changed_targets_truncated"] = True
            bounded["observation.changed_targets"] = {
                "returned": len(selected),
                "total": len(changed_targets),
            }
    return result


def _compact_agent_effects(
    value: Mapping[str, Any],
    *,
    bounded: dict[str, dict[str, int]],
) -> dict[str, Any]:
    result = dict(value)
    # Changed pixel regions are the capture subsystem's diagnostics; what
    # changed, and where in the target model, is said by the counts, the
    # focus shift and the opened/closed rows, which stay.
    result.pop("changed_regions", None)
    counts = result.get("counts")
    if isinstance(counts, Mapping):
        # Ten counters, nine of them usually zero: only what changed rides.
        result["counts"] = {key: item for key, item in counts.items() if item}
    for key in (
        "windows_opened",
        "windows_closed",
        "popups_opened",
        "popups_closed",
    ):
        if key not in result:
            continue
        bounded_before = len(result[key]) if isinstance(result[key], list) else 0
        result[key] = _bounded_agent_list(
            result[key],
            path=f"effects.{key}",
            limit=_AGENT_DIAGNOSTIC_ITEM_LIMIT,
            bounded=bounded,
        )
        if isinstance(result[key], list) and len(result[key]) < bounded_before:
            result[f"{key}_truncated"] = True
        if key in ("windows_closed", "popups_closed"):
            # A closed surface's button dump and message text describe
            # controls that no longer exist; which surface closed, and of
            # what kind, is the fact that updates the agent's map.
            result[key] = [
                {
                    subkey: copy.deepcopy(row[subkey])
                    for subkey in ("id", "title", "modal", "purpose")
                    if isinstance(row, Mapping) and subkey in row
                }
                if isinstance(row, Mapping)
                else copy.deepcopy(row)
                for row in result[key]
            ]
    return result


def _project_agent_mutation_result(
    value: dict[str, Any],
    *,
    tools: ToolSchemas | None = None,
    repeats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return decision facts plus bounded, explicitly identified diagnostics.

    Duplicates of top-level facts and diagnostics an agent never acts on
    stay off the agent surface: the session trace and run journal keep the
    full record. Every bound is declared inline next to the bound list
    (``..._truncated``, a ``..._total`` count), so no receipt separate from
    the facts is needed."""

    projected = copy.deepcopy(value)
    bounded: dict[str, dict[str, int]] = {}

    for key in ("input_state", "timing"):
        projected.pop(key, None)
    # The action echo restates the request the caller just sent; the input
    # receipt below names the primitive that actually ran.
    projected.pop("action", None)

    # A handle revalidation that resolved cleanly proved only what the
    # model already assumed (the handle still names its target): its
    # ~1.4 KB match dump is dispatch provenance, and the session trace
    # keeps it whole. One that failed or was invalidated mid-flight - or
    # one whose recovery superseded the caller's expectation - stays on
    # the surface whole, because it changed what the action did. A scene
    # revision the action itself moved on is not such an invalidation: the
    # handle is re-proven on the newer scene at its next use, so it rode
    # every action through a handle and told the next call nothing. The
    # first successful drop names where the receipt lives.
    revalidation = projected.get("handle_revalidation")
    if (
        isinstance(revalidation, Mapping)
        and revalidation.get("revalidated") is True
        and revalidation.get("invalidated_by") in (None, "scene_revision_drift")
        and "expectation_authority" not in projected
    ):
        projected.pop("handle_revalidation")
        reproven = revalidation.get("reproven")
        if isinstance(reproven, Mapping):
            # A handle read on an older scene and re-proven on this one is
            # news every time it happens: the caller acted through a handle
            # it may have expected to be refused.
            projected["handle_revalidation"] = {
                "resolved": True,
                "reproven": copy.deepcopy(dict(reproven)),
            }
        elif repeats is not None and "handle_revalidation.trace" not in repeats:
            projected["handle_revalidation"] = {
                "resolved": True,
                "receipt_in": "session trace",
            }
            repeats["handle_revalidation.trace"] = True

    enter = projected.get("enter")
    if isinstance(enter, Mapping):
        compact_enter = copy.deepcopy(dict(enter))
        # The input receipt inside the enter receipt duplicates the enter
        # frame's own outcome, method and delivery facts.
        compact_enter.pop("input", None)
        _omit_large_agent_text(
            compact_enter,
            key="readback",
        )
        projected["enter"] = compact_enter

    submit = projected.get("submit")
    if isinstance(submit, Mapping):
        submit_result = submit.get("result")
        if isinstance(submit_result, Mapping):
            compact_submit: dict[str, Any] = {
                str(key): copy.deepcopy(item)
                for key, item in submit.items()
            }
            stage = _project_agent_result(
                "act",
                copy.deepcopy(dict(submit_result)),
                tools=tools,
                repeats=repeats,
            )
            # One verdict per reply: the call's own postcondition already
            # judges both stages, so the stage's restated copy goes.
            stage.pop("postcondition", None)
            compact_submit["result"] = stage
            projected["submit"] = compact_submit

    observation = projected.get("observation")
    if isinstance(observation, Mapping):
        projected["observation"] = _compact_agent_observation(
            observation,
            bounded=bounded,
            repeats=repeats,
        )
        if projected.get("bound_window_closed") is True and "window" in projected["observation"]:
            # The block described the window as it was bound; it closed with
            # this action, so "unchanged" would be false. ``next`` says where
            # to go from here.
            projected["observation"]["window"] = {"closed": True}

    resolution = projected.get("resolution")
    if isinstance(resolution, Mapping):
        projected["resolution"] = _compact_agent_resolution(
            resolution,
            path="resolution",
            bounded=bounded,
        )

    # The trace entry restate the top-level refusal, input receipt and
    # error verbatim beside the resolution the agent already has; one copy
    # of each fact is kept, and it is the top-level one.
    projected.pop("trace_entry", None)
    # The causal event stream is the watcher's diagnostics: revision,
    # effects and changed targets say what happened; the count - the one
    # fact that proves an untouched scene - stays.
    projected.pop("causal_events", None)
    projected.pop("causal_events_truncated", None)

    input_receipt = projected.get("input")
    if isinstance(input_receipt, Mapping):
        projected["input"] = _compact_agent_input(input_receipt)

    event_wait = projected.get("event_wait")
    if isinstance(event_wait, Mapping):
        projected["event_wait"] = _compact_agent_event_wait(event_wait)

    effects = projected.get("effects")
    if isinstance(effects, Mapping):
        projected["effects"] = _compact_agent_effects(
            effects,
            bounded=bounded,
        )

    postcondition = projected.get("postcondition")
    if isinstance(postcondition, Mapping):
        compact_postcondition = copy.deepcopy(dict(postcondition))
        checks = compact_postcondition.get("checks")
        if isinstance(checks, list):
            ordered_checks = sorted(
                enumerate(checks),
                key=lambda pair: (
                    isinstance(pair[1], Mapping)
                    and pair[1].get("met") is not False,
                    pair[0],
                ),
            )
            selected_checks = [
                copy.deepcopy(check)
                for _, check in ordered_checks[:_AGENT_MUTATION_STEP_LIMIT]
            ]
            compact_postcondition["checks"] = selected_checks
            if len(checks) > len(selected_checks):
                compact_postcondition["check_count"] = len(checks)
                compact_postcondition["checks_truncated"] = True
                bounded["postcondition.checks"] = {
                    "returned": len(selected_checks),
                    "total": len(checks),
                }
        projected["postcondition"] = compact_postcondition

    expectations = projected.get("expectations")
    if isinstance(expectations, Mapping):
        compact_expectations = copy.deepcopy(dict(expectations))
        results = compact_expectations.get("results")
        if isinstance(results, list):
            bounded_before = len(results)
            compact_expectations["results"] = _bounded_agent_list(
                results,
                path="expectations.results",
                limit=_AGENT_MUTATION_STEP_LIMIT,
                bounded=bounded,
            )
            if len(compact_expectations["results"]) < bounded_before:
                compact_expectations["results_truncated"] = True
        projected["expectations"] = compact_expectations

    for key in (
        "field_results",
        "steps",
        "completed_steps",
        "verified_steps",
        "applied_steps",
        "attempts",
        "dialogs",
        "external_modals",
        "remaining",
    ):
        if key in projected:
            bounded_before = (
                len(projected[key]) if isinstance(projected[key], list) else 0
            )
            projected[key] = _bounded_agent_list(
                projected[key],
                path=key,
                limit=_AGENT_MUTATION_STEP_LIMIT,
                bounded=bounded,
            )
            if isinstance(projected[key], list) and len(projected[key]) < bounded_before:
                projected[f"{key}_truncated"] = True

    ordered: dict[str, Any] = {}
    # The ledger leads: a driver's first question after a mutation is "did
    # that do what I intended", which is answered by its own frame of
    # reference, not by the scene that happens to be on screen now.
    for key in ("ledger", "next", "postcondition", "status", "runner_status", "outcome"):
        if key in projected:
            ordered[key] = projected.pop(key)
    ordered.update(projected)
    return ordered

def _project_agent_follow_up(
    value: dict[str, Any],
    next_operation: Mapping[str, Any],
    *,
    tools: ToolSchemas | None = None,
) -> dict[str, Any]:
    """Promote the follow-up of an exactly replayed compound continuation.

    The promoted request earns the replay flags the way every `next` does:
    only when it is a whole request on this surface."""

    projected = copy.deepcopy(value)
    postcondition = projected.get("postcondition")
    retained_postcondition = (
        copy.deepcopy(dict(postcondition))
        if isinstance(postcondition, Mapping)
        else {}
    )
    # What the parent's own `next` lacked says nothing about this one.
    retained_postcondition.pop("next_requires", None)
    command = next_operation.get("command")
    return {
        "next": copy.deepcopy(dict(next_operation)),
        "postcondition": {
            **retained_postcondition,
            **_next_facts(next_operation, tools),
            "additional_find_required": command == "find",
            "prior_continuation_completed": True,
        },
        **{
            key: item
            for key, item in projected.items()
            if key not in {"next", "postcondition"}
        },
    }


#: ``attach`` statuses that mean no window was attached; the typed client
#: treats them as ``ok`` (they are not in its error-status set).
_ATTACH_FAILURE_STATUSES = frozenset(
    {"unattached", "resource_policy_blocked", "risk_policy_blocked"}
)

def _agent_failed_result(
    name: str,
    value: Mapping[str, Any],
) -> bool:
    if (
        name == "attach"
        and value.get("attached") is not True
        and value.get("status") in _ATTACH_FAILURE_STATUSES
    ):
        # Nothing was attached: an attach with no target, a switch that
        # yielded no readable window, or a policy block. The session result
        # is not an error status the typed client knows, so without this the
        # agent surface reported it as a successful tool call.
        return True
    postcondition = value.get("postcondition")
    if not isinstance(postcondition, Mapping):
        return False
    if name in {"mission_run", "mission_resume"}:
        return postcondition.get("claim_success_allowed") is False
    if postcondition.get("terminal") is True and postcondition.get("verified") is not True:
        return True
    if name in {
        "act",
        "type",
        "fill_form",
        "perform",
        "recover",
        "scroll_into_view",
        "compositor_click",
        "compositor_invoke",
        "compositor_focus",
        "compositor_key",
    }:
        if (
            value.get("status")
            in {
                "error",
                "unknown",
                "failed",
                "ambiguous",
                "budget_exhausted",
                "not_applied",
                "refused",
                "resource_policy_blocked",
                "risk_policy_blocked",
                "unsupported",
            }
            and postcondition.get("verified") is not True
        ):
            return True
        checks = postcondition.get("checks")
        return (
            postcondition.get("verified") is False
            and isinstance(checks, list)
            and bool(checks)
        )
    return False
