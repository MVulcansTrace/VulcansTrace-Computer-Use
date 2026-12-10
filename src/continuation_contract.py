"""When a ``next`` is a request the caller can make as it stands.

A result's ``next`` is published either as a continuation - call the tool
named by ``next.command`` with ``next.arguments`` unchanged, and that call
IS the proposed request - or as guidance to read. The two replay flags
(``continuation_available``, ``requires_exact_next_replay``) may only say
the first. A string command beside an object ``arguments`` is not enough:
an effectful proposal carries no ``mode`` (a producer cannot choose it and
nothing may default it), a cold ``find`` proposal carries no
query, and a field placed beside ``command`` is dropped by the replay.

:func:`continuation_gaps` is the one answer every producer that presets the
flags and every projection that publishes them asks: what keeps this
``next`` from being that whole request. An empty list is the only
executable answer. Nothing here completes a proposal - it never adds a
mode, a query, a locator or a scope - it only says what is missing.

"On the serving surface" includes what that surface serves: a scope a
single-platform session refuses is not part of a request it can make, so
the served schema's ``scope`` enum decides it. Some prerequisites of the
serving surface are not in any schema - the federated router's
task-bound window selection, for one - so the producer that knows them
names them in ``next.requires`` and each is a gap here. :func:`runner_gaps`
asks the same question of a route's existing-runner projection and
:func:`step_gaps` of its ordered steps.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .platform import authority

#: An exposed tool name -> its MCP ``inputSchema``.
ToolSchemas = Mapping[str, Mapping[str, Any]]

#: The commands whose runtime refuses anything but exactly one locator. The
#: published schemas drop ``oneOf`` for provider compatibility
#: (``mcp_surface``), so this rule is not in their ``required`` lists:
#: ``find`` (``session_observe.find``, the federated router's
#: ``invalid_request``), ``type`` and ``scroll_into_view``.
EXACTLY_ONE_LOCATOR: Mapping[str, tuple[str, ...]] = {
    "find": ("query", "handle"),
    "type": ("query", "target", "handle"),
    "scroll_into_view": ("query", "target", "handle"),
}

#: Keys of a ``next`` that describe it rather than carry request material.
_METADATA_KEYS = frozenset({"command", "arguments", "reason", "then", "choose", "requires"})

#: Gaps that make a ``next`` guidance by shape: it names no request at all
#: (no command, a choice left to make, arguments that are not an object).
SHAPE_GAPS = frozenset({"command", "choice", "arguments"})

#: Arguments whose admissible values depend on the serving session, which
#: each surface publishes as the served schema's ``enum``: a single-platform
#: session serves ``scope`` current_window and active_platform, only a
#: federated one workspace (``mcp_surface.serve_scopes``).
SERVED_VALUE_ARGUMENTS = ("scope",)

#: The keys of a route's ``source.execution`` that embed an existing-runner
#: request in route form (``command`` beside its own fields): ``perform``'s
#: ``request``, a mission's ``validate_request`` and ``run_request``
#: (``sdk.navigation_route``).
RUNNER_REQUEST_KEYS = ("request", "validate_request", "run_request")


def continuation_gaps(
    next_value: Mapping[str, Any],
    *,
    tools: ToolSchemas | None = None,
) -> list[str]:
    """What keeps replaying ``next`` unchanged from being its whole request.

    ``tools`` maps each exposed tool name to its ``inputSchema`` (the MCP
    surface's own); without it only the rules every surface shares are
    checked. Gaps, in order:

    * ``command`` / ``choice`` / ``arguments`` - guidance by shape (no string
      command, a ``choose``, non-object ``arguments``); reported alone.
    * ``available_tool`` - the command is not a tool this surface exposes.
    * ``mode`` - the command is effectful and its arguments name no valid
      mode (:func:`authority.requires_mode`, :func:`authority.parse_mode`:
      the admission rule itself).
    * ``query|handle`` (``find``) or ``query|target|handle`` - not exactly
      one locator.
    * each other schema-required argument that is absent.
    * ``<key>=<served values>`` - a value this surface does not serve for an
      argument whose admissible values depend on the serving session
      (:data:`SERVED_VALUE_ARGUMENTS`), e.g. ``scope=current_window|active_platform``.
    * ``arguments.<key>`` - request material placed beside ``command``,
      which a replay of ``arguments`` drops.
    * each entry of ``next.requires`` - a prerequisite of the serving surface
      the producer knows and no schema encodes (the federated router's
      ``task_bound_selection``); ``requires`` itself when it is not a list
      of names, since an unreadable declaration is not a whole request.
    """
    command = next_value.get("command")
    if not isinstance(command, str) or not command.strip():
        return ["command"]
    if "choose" in next_value:
        return ["choice"]
    arguments = next_value.get("arguments", {})
    if not isinstance(arguments, Mapping):
        return ["arguments"]
    gaps: list[str] = []
    schema: Mapping[str, Any] | None = None
    if tools is not None:
        candidate = tools.get(command)
        if isinstance(candidate, Mapping):
            schema = candidate
        else:
            gaps.append("available_tool")
    if authority.requires_mode(command, arguments) and authority.parse_mode(arguments)[1] is not None:
        gaps.append(authority.MODE_FIELD)
    locators = EXACTLY_ONE_LOCATOR.get(command)
    if locators is not None and sum(arguments.get(key) is not None for key in locators) != 1:
        gaps.append("|".join(locators))
    if schema is not None:
        for key in schema.get("required") or ():
            if key != authority.MODE_FIELD and key not in arguments:
                gaps.append(str(key))
        properties = schema.get("properties")
        if isinstance(properties, Mapping):
            for key in SERVED_VALUE_ARGUMENTS:
                served = properties.get(key)
                values = served.get("enum") if isinstance(served, Mapping) else None
                if key in arguments and isinstance(values, list) and arguments[key] not in values:
                    gaps.append(f"{key}=" + "|".join(str(value) for value in values))
            gaps.extend(
                f"arguments.{key}"
                for key in next_value
                if key not in _METADATA_KEYS and key in properties
            )
    declared = next_value.get("requires")
    if declared is not None:
        if isinstance(declared, list) and all(isinstance(item, str) and item for item in declared):
            gaps.extend(declared)
        else:
            gaps.append("requires")
    return gaps


def _route_request_gaps(request: Mapping[str, Any], tools: ToolSchemas | None) -> list[str]:
    """The gaps of one request in route form (``command`` beside its own
    fields, as a route step or an embedded runner request carries it),
    read as the proposal a caller would submit."""
    proposal = {
        "command": request.get("command"),
        "arguments": {field: value for field, value in request.items() if field != "command"},
    }
    return continuation_gaps(proposal, tools=tools)


def is_executable_continuation(
    next_value: Any,
    *,
    tools: ToolSchemas | None = None,
) -> bool:
    """Whether ``next_value`` is a continuation: a mapping with no gaps."""
    return isinstance(next_value, Mapping) and not continuation_gaps(next_value, tools=tools)


def continuation_facts(
    next_value: Mapping[str, Any],
    *,
    tools: ToolSchemas | None = None,
) -> dict[str, Any]:
    """The postcondition facts a ``next`` earns: both replay flags, true only
    for a continuation, and - for a proposal that names a command but is not
    yet a request - ``next_requires``, what the caller must still supply.
    Shape guidance gets no ``next_requires``: there is no request to finish."""
    gaps = continuation_gaps(next_value, tools=tools)
    executable = not gaps
    facts: dict[str, Any] = {
        "continuation_available": executable,
        "requires_exact_next_replay": executable,
    }
    if gaps and gaps[0] not in SHAPE_GAPS:
        facts["next_requires"] = gaps
    return facts


def runner_gaps(
    execution: Mapping[str, Any],
    *,
    tools: ToolSchemas | None = None,
) -> list[str]:
    """What keeps a route's existing-runner projection from being requests
    the caller can make on this surface.

    A route cannot carry the caller's mode - its runner request is completed,
    like an effectful ``next``, with the caller's own - so ``mode`` is the
    one gap a compatible runner may have. Every other gap of every embedded
    request (:data:`RUNNER_REQUEST_KEYS`) is reported as ``<command>:<gap>``:
    ``perform:available_tool`` when the serving surface does not expose
    ``perform``. An empty list is the only compatible answer."""
    gaps: list[str] = []
    for key in RUNNER_REQUEST_KEYS:
        request = execution.get(key)
        if not isinstance(request, Mapping):
            continue
        command = request.get("command")
        gaps.extend(
            f"{command}:{gap}"
            for gap in _route_request_gaps(request, tools)
            if gap != authority.MODE_FIELD
        )
    return gaps


def step_gaps(
    steps: Any,
    *,
    tools: ToolSchemas | None = None,
) -> list[str]:
    """What keeps a route's ordered steps from being requests the caller can
    submit, in order, on this surface.

    Each ``steps[i].request`` is in route form. Like a runner request, an
    effectful step cannot carry the caller's mode - the caller adds its own -
    so ``mode`` is the one gap a step may have. Every other gap is reported
    as ``<step_id>:<gap>`` (``<step_id>:available_tool`` when the surface
    does not expose the step's command). An empty list is the only answer
    under which the steps are a way to submit the route here; whether the
    route's own workflow permits that is the route's (``direct_steps``)."""
    if not isinstance(steps, list):
        return ["steps"]
    gaps: list[str] = []
    for index, step in enumerate(steps):
        row = step if isinstance(step, Mapping) else {}
        label = str(row.get("step_id") or f"steps[{index}]")
        request = row.get("request")
        if not isinstance(request, Mapping):
            gaps.append(f"{label}:request")
            continue
        gaps.extend(
            f"{label}:{gap}"
            for gap in _route_request_gaps(request, tools)
            if gap != authority.MODE_FIELD
        )
    return gaps


__all__ = [
    "EXACTLY_ONE_LOCATOR",
    "RUNNER_REQUEST_KEYS",
    "SERVED_VALUE_ARGUMENTS",
    "SHAPE_GAPS",
    "ToolSchemas",
    "continuation_facts",
    "continuation_gaps",
    "is_executable_continuation",
    "runner_gaps",
    "step_gaps",
]
