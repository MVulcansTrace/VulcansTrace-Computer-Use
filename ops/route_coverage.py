"""Does a task's model-free control lane walk the route its prompt demands?

`control_lane_clears` is the gate that alone owns the question *is the tool
complete for this task*, and it is computed solely from the control driver's
own verdict (`fresh_pair_round.py::evaluate_task_exit`, gate 1). Nothing
compares the driver against the prompt. So a control that quietly skips a
prompt-demanded step certifies a route it never drove, and does so
indefinitely.

That is not hypothetical. windows-native's control reopened the file while the
window was still alive for seven rounds - it never exercised the close the task
asks agents to perform - and it was caught by a human reading the driver, not
by a gate. `save-copy`, the task carrying the flagship qualification, still has
it: the prompt demands *"reopen the saved copy through the editor and report
its full contents as observed"*, and the control's last steps reattach to the
window id it captured before saving, then observe. It never closes and never
opens the copy.

A `RouteStep` names one prompt-demanded step and carries a matcher over the
control lane's own recorded calls. The matcher reads artifacts, never the
driver's claims - the same rule the lane scorers follow.

## Scope, stated rather than implied

`TaskDefinition.required_steps` only reaches the three registry tasks
(`save-copy`, `work-order`, `dialog-recovery`). The case that MOTIVATED this
module - windows-native's control skipping the demanded close for seven
rounds - is driven by a per-program control driver that is not
in `TASKS` and never passes through `evaluate_task_exit`. So the registry
gate alone would certify exactly the tasks that already have a scorer and
miss the one where the gap was found.

`verify_route_coverage` therefore takes any step tuple and any lane
directory, so a per-program driver can invoke it directly without joining
the registry. Until windows-native does, its route fidelity remains
hand-audited, and that is a known limit rather than a covered case.

A registry task scores its own lanes:

    python -m ops.route_coverage <lane-dir> --task save-copy

and a per-program driver points `--steps` at its own tuple, which is how a
non-registry program uses this without joining `TASKS`:

    python -m ops.route_coverage <lane-dir> \
        --steps mydriver.route:MY_DRIVER_ROUTE

Pointing `--task save-copy` at a windows-native lane would score a Notepad
lane against `SAVE_COPY_ROUTE` - whose `save_a_copy` matcher requires the
literal `revised-note.txt` - and exit 1 as though that were a finding. The
two flags are mutually exclusive for that reason.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

Calls = Sequence[Mapping[str, Any]]

#: xdotool reads the `control` modifier, either side, as `ctrl`; the
#: matchers spell a chord one way only.
_CONTROL_MODIFIER = re.compile(r"\bcontrol(?:_[lr])?\+")


@dataclass(frozen=True)
class RouteStep:
    """One step a task's prompt demands of the agent.

    ``matches`` receives the control lane's recorded calls and answers
    whether the lane actually performed this step. It must read the calls,
    not a verdict: a lane that reports success without the step is exactly
    what this exists to catch.
    """

    id: str
    demanded_by: str
    matches: Callable[[Calls], bool]


def call_name(call: Mapping[str, Any]) -> str:
    """The tool name of a recorded call, across both log shapes."""
    for key in ("name", "tool", "command"):
        value = call.get(key)
        if isinstance(value, str) and value:
            return value
    request = call.get("request")
    if isinstance(request, Mapping):
        return call_name(request)
    return ""


def call_blob(call: Mapping[str, Any]) -> str:
    """The REQUEST only, lowercased, for substring matching.

    Never the response. An armed lane's every response echoes the session
    ledger, whose `goal` repeats the prompt ("...save copy as
    revised-note.txt, then reopen and report contents") and whose
    `established` list replays prior actions ("act press_key 'ctrl+w':
    applied"). Blobbing the whole call made `"save"`, `"open"` and
    `"reopen"` true for 38 of 38 calls in one lane - so a
    matcher over the full call measures whether the lane HAS a ledger, not
    what it did. That produced a 3/3 "full coverage" reading that was
    entirely echo.

    A chord reads in one spelling: `Control+w` is `ctrl+w`. 13:36:42
    pressed `Control+w`, the window's title fell to "Text Editor", then
    `Control+o` reopened the copy, and the matchers, knowing only `ctrl+`,
    credited neither.
    """
    request: Any = call.get("request")
    if not isinstance(request, Mapping):
        request = {
            key: value
            for key, value in call.items()
            if key in {"name", "tool", "command", "args", "arguments", "action", "query"}
        }
    try:
        blob = call_name(call) + " " + json.dumps(request, default=str)
    except (TypeError, ValueError):
        blob = call_name(call) + " " + str(request)
    return _CONTROL_MODIFIER.sub("ctrl+", blob.lower())


def call_response(call: Mapping[str, Any]) -> Mapping[str, Any]:
    """The RESPONSE body of a recorded call, as the round proxy logs it
    (`{"request": ..., "response": {...}}`).

    Every scorer reads responses through this one accessor. Returns an
    empty mapping when there is no response to read, so callers can size
    it, index it, or test it without guarding every use.
    """
    response = call.get("response")
    return response if isinstance(response, Mapping) else {}


def applied(call: Mapping[str, Any]) -> bool:
    """Did this call's mutation actually land, by its own receipt?

    Requires an explicit `applied` mutation outcome. The earlier version
    also accepted `status in {"ok", "visible"}`, which made a read-only
    `find` count as a step performed - and crashed outright when `status`
    was a dict. A lane scored on attempts and reads is exactly how a route
    gets certified without being walked.
    """
    body = call_response(call) or call

    if body.get("outcome") == "applied":
        return True
    post = body.get("postcondition")
    if isinstance(post, Mapping):
        if post.get("mutation_outcome") == "applied":
            return True
        if post.get("verified") is True and post.get("fresh_post_action_state_returned"):
            return True
    return False


def evaluate_route_coverage(
    steps: Sequence[RouteStep], calls: Calls
) -> dict[str, Any]:
    """Which prompt-demanded steps the control lane actually performed."""
    results = []
    for step in steps:
        try:
            covered = bool(step.matches(calls))
        except Exception as exc:  # a broken matcher must not read as covered
            results.append(
                {
                    "id": step.id,
                    "covered": False,
                    "demanded_by": step.demanded_by,
                    "matcher_error": f"{type(exc).__name__}: {exc}",
                }
            )
            continue
        results.append(
            {"id": step.id, "covered": covered, "demanded_by": step.demanded_by}
        )
    missing = [row["id"] for row in results if not row["covered"]]
    return {
        "schema": "vtcu.route_coverage/1",
        "declared": len(results),
        "covered": len(results) - len(missing),
        "missing": missing,
        "steps": results,
        # An undeclared route is not a covered one. A task with no declared
        # steps gets `complete: None` - unknown, not pass - so adding the
        # field cannot silently bless every existing task.
        "complete": None if not results else not missing,
    }


def verify_route_coverage(
    steps: Sequence[RouteStep], lane_root: Path
) -> dict[str, Any]:
    """Coverage for one lane directory, for drivers outside the registry."""
    report = evaluate_route_coverage(steps, read_lane_calls(lane_root))
    report["lane"] = str(lane_root)
    return report


def read_lane_calls(lane_root: Path) -> list[dict[str, Any]]:
    """Read a lane's recorded calls from the round proxy's `tool-exchange.jsonl`."""
    calls: list[dict[str, Any]] = []
    log = lane_root / "tool-exchange.jsonl"
    if not log.exists():
        return calls
    for line in log.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            calls.append(json.loads(line))
        except ValueError:
            continue
    return calls


def _main(argv: Sequence[str]) -> int:
    import argparse

    from ops.fresh_pair_tasks import TASKS

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane_root", type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--task", choices=sorted(TASKS))
    source.add_argument(
        "--steps",
        metavar="module:ATTR",
        help=(
            "import path to a RouteStep tuple, for drivers outside the task "
            "registry (windows-native's control is one)"
        ),
    )
    args = parser.parse_args(list(argv))
    if args.task:
        steps = TASKS[args.task].required_steps
    else:
        import importlib

        module_name, _, attribute = args.steps.partition(":")
        if not attribute:
            parser.error("--steps must be 'module:ATTR'")
        steps = getattr(importlib.import_module(module_name), attribute)
    report = verify_route_coverage(steps, args.lane_root)
    print(json.dumps(report, indent=2))
    # Three outcomes, three codes. Returning 0 for `complete is not False`
    # made `--task work-order` and `--task dialog-recovery` - both with no
    # declared steps - exit 0 having checked nothing, a vacuous green a CI
    # consumer cannot tell from a covered route.
    if report["complete"] is True:
        return 0
    if report["complete"] is None:
        return 2  # nothing declared: unknown, not verified
    return 1


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
