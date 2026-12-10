"""Task definitions for the fresh-pair round driver.

One task is data, not scattered globals: a :class:`TaskDefinition` carries
the task prompt, the fixture it stages, the subject launch it needs, the
model-free control lane that drives it, and the artifact criteria its lane
is scored on. ``ops/fresh_pair_round.py`` stays the harness - environment
isolation, proxies, clients, classification, and the exit bar - and reads
a task purely through its definition, so adding a task never touches
``run_lane``, ``collect_runs``, or ``evaluate_task_exit``.

The first task, ``save-copy``, is the qualified GTK save-copy-and-reopen
round task. ``featherpad-save-copy`` is the same task on FeatherPad, a Qt
editor whose dialogs are windows of their own and whose keys are not
GNOME's. ``mousepad-save-copy`` is the same task on Mousepad, an Xfce
GTK 3 editor that quits when its last tab closes, so its reopen route is
a relaunch. ``work-order`` uses a nonvirtualized maintenance queue: the
requested order exists below the viewport, and qualification requires
measured scrolling before opening and approving that exact order.
``dialog-recovery`` drives ``ancestor_path`` and ``recover`` against the
two dialog kinds GTK4 produces on this cell, a portal chooser and an
in-window alert, never saving. ``kcalc-multiply`` asks KCalc, a Qt 6
calculator nothing in the tool was written for, for one product, and is
scored on what KCalc's own display shows.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, NoReturn, Sequence, TYPE_CHECKING

from ops.route_coverage import (Calls, RouteStep, applied, call_blob, call_name,
                                call_response, read_lane_calls)

if TYPE_CHECKING:  # pragma: no cover - import cycle exists only for typing
    from ops.fresh_pair_round import ScriptedClient

SCRIPTED_MODEL = "scripted/deterministic"


# --------------------------------------------------------------------------
# Shared scoring utilities. They live beside the tasks because every task's
# score function needs them, and the round imports them from here so the
# dependency between harness and tasks stays one-directional.
# --------------------------------------------------------------------------


def digest(path: Path) -> str:
    """Return the exact byte digest recorded in receipts."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def measure_payload(
    calls: Sequence[Mapping[str, Any]],
    *,
    budget_bytes_per_call: int | None = None,
) -> dict[str, Any]:
    """Size what the agent actually read, per call and per tool.

    Tool output is the dominant cost term of a round, not a cosmetic
    detail: a turn re-sends the whole prior transcript, so 45 calls at
    6.4 KB each billed 208 KB as roughly 200k tokens. Nobody noticed
    until it was measured by hand, so the
    number now rides in every round receipt.
    """

    per_tool: dict[str, dict[str, int]] = {}
    largest: dict[str, Any] | None = None
    total = 0
    for index, row in enumerate(calls, 1):
        tool = str(row.get("tool") or row.get("name") or "")
        # Through `call_response`, the accessor every scorer reads: a row
        # with no response sizes as `json.dumps(None)`, 4 bytes, which is
        # under every ceiling, so the abstention below keeps it from
        # passing the byte gate.
        size = len(json.dumps(call_response(row) or None, ensure_ascii=False))
        total += size
        entry = per_tool.setdefault(tool, {"calls": 0, "bytes": 0})
        entry["calls"] += 1
        entry["bytes"] += size
        if largest is None or size > largest["bytes"]:
            largest = {"index": index, "tool": tool, "bytes": size}
    for entry in per_tool.values():
        entry["bytes_per_call"] = round(entry["bytes"] / entry["calls"])
    # A receipt ABSENT, not merely an empty one: a legitimately empty
    # response is a measurement of zero, while a row carrying no
    # `response` is a shape this function cannot read. Keying on
    # falsiness conflated them, and one such row abstains the whole lane -
    # so the abstention must name its cause rather than just nulling.
    unreadable_indexes = [index for index, row in enumerate(calls, 1)
                          if "response" not in row]
    result: dict[str, Any] = {
        "calls": len(calls),
        "response_bytes_total": total,
        "bytes_per_call": round(total / len(calls)) if calls else 0,
        "per_tool": dict(sorted(per_tool.items())),
        "largest_call": largest,
        "budget_bytes_per_call": budget_bytes_per_call,
        "unreadable_responses": len(unreadable_indexes),
        "unreadable_indexes": unreadable_indexes,
    }
    # No calls is not a cheap round, it is an absent one: leave the
    # verdict open rather than reporting a pass nothing earned. An
    # UNRECOGNISED receipt shape is the same claim and the same danger,
    # learned the expensive way: before `call_response` existed this sized
    # `json.dumps(None)` and reported 4 B/call for 40 real calls, and 4 is
    # under every ceiling - so the byte gate would have gone green while
    # measuring nothing, and `lane_exit_code`'s exit 3 was unreachable on
    # the transport the round now dispatches through. A shape this
    # function cannot read must abstain, never pass cheaply.
    result["within_budget"] = (
        None
        if budget_bytes_per_call is None or not calls or unreadable_indexes
        else result["bytes_per_call"] <= budget_bytes_per_call
    )
    return result


def _failed(payload: Mapping[str, Any]) -> str | None:
    """Return the refusal text when a tool call did not do what was asked."""
    if payload.get("error"):
        return str(payload["error"])
    if str(payload.get("status") or "") in {"error", "refused"}:
        return json.dumps({key: payload.get(key)
                           for key in ("status", "error", "error_type", "detail")
                           if payload.get(key) is not None})
    return None


_OFFER_SOURCES: tuple[str, ...] = (
    "next", "candidates", "near_misses", "remaining_indexes",
)


def _offers(payload: Mapping[str, Any]) -> list[str]:
    """Name every actionable address the tool handed back in one response.

    A class-1 claim means the tool could not be driven to the goal. That is
    only true if it offered no way forward, so "what did it offer" has to be
    read from the whole response, not from one field. Reading only
    `resolution.matches` is what let a lane ignore an exact `next`
    continuation and a route's `final.handle` and still be scored a
    source-owned defect.
    """
    if not isinstance(payload, Mapping):
        return []
    found: list[str] = []
    resolution = payload.get("resolution")
    if isinstance(resolution, Mapping) and resolution.get("matches"):
        found.append("resolution.matches")
    for key in _OFFER_SOURCES:
        if payload.get(key):
            found.append(key)
    for row in payload.get("matches") or []:
        if isinstance(row, Mapping) and row.get("handle"):
            found.append("matches[].handle")
            break
    final = payload.get("final")
    if isinstance(final, Mapping) and final.get("handle"):
        found.append("final.handle")
    for row in payload.get("limitations") or []:
        # An ownership refusal names the frame route in its own limitation
        # (attach {title, atspi_root, atspi_path} from the role-window node
        # the attach observation lists). Three
        # controls ignored it and were filed `control_stop_untriaged`, an
        # unowned stop, because this reader did not count it as an offer.
        if isinstance(row, Mapping) and row.get("code") == "window_ownership_ambiguous":
            found.append("limitations.frame_attach_route")
            break
    return found


def _published_frame(observation: Mapping[str, Any], title: str) -> dict[str, Any] | None:
    """The ONE frame address an observation publishes for ``title``.

    The role-`window` node whose label is the attached window's title and
    whose `suggested_action` carries `atspi_root_index` and
    `atspi_index_path`: the X11 `windows` rows do not publish a frame
    address; the `attach` observation does. Read
    from the tool's own answer, never derived: two such nodes are an
    ambiguity and none is an absence, and both return ``None``.
    """
    nodes: list[Any] = []
    for key in ("changed_targets", "targets"):
        value = (observation or {}).get(key)
        if isinstance(value, Mapping):
            nodes.extend(value.values())
    frames = []
    for node in nodes:
        if not isinstance(node, Mapping):
            continue
        action = node.get("suggested_action") or {}
        if (str(node.get("role")) == "window"
                and str(node.get("label") or "").strip() == title.strip()
                and isinstance(action.get("atspi_root_index"), int)
                and isinstance(action.get("atspi_index_path"), list)):
            frames.append({"title": title, "atspi_root": action["atspi_root_index"],
                           "atspi_path": list(action["atspi_index_path"])})
    return frames[0] if len(frames) == 1 else None


# --------------------------------------------------------------------------
# Control-lane driving primitives. Every scripted lane is a fixed sequence
# whose targets are either named by the task or read from the tool's own
# previous answer; LaneDriver holds the mechanics both sequences share.
# --------------------------------------------------------------------------


class Stopped(Exception):
    """Raised by the lane driver when a step refused and the lane ends."""


class LaneDriver:
    """The step/guard/landmark mechanics shared by every scripted lane."""

    def __init__(self, client: "ScriptedClient") -> None:
        self.client = client
        self.steps: list[dict[str, Any]] = []
        self.outcome: dict[str, Any] = {
            "steps": self.steps, "stopped_at": None, "refusal": None,
            "disambiguation_offered": False, "completed": False,
            # Three facts a class-1 claim needs and the old outcome could
            # not supply: whether the tool had offered a way forward at the
            # stop, whether the lane's own fixture premise held, and whether
            # the tool broke a promise it made itself.
            "unused_offers": [], "premise_held": None,
            "contract_violation": None,
        }

    def step(self, label: str, tool: str,
             arguments: Mapping[str, Any]) -> dict[str, Any]:
        payload = self.client.call(tool, arguments)
        refusal = _failed(payload)
        offers = _offers(payload)
        self.steps.append({"step": label, "tool": tool, "arguments": dict(arguments),
                           "refusal": refusal, "status": payload.get("status"),
                           "disambiguation_offered": "resolution.matches" in offers,
                           "offers": offers})
        return payload

    def _offers_at_stop(self) -> list[str]:
        """Every address the tool offered at the stop or just before it.

        The usable address for a step usually arrives in the *previous*
        response, so a stop that ignored it is still an addressing error.
        """
        offers: list[str] = []
        for row in self.steps[-2:]:
            for name in row.get("offers") or []:
                if name not in offers:
                    offers.append(name)
        return offers

    def premise(self, holds: bool, detail: str) -> None:
        """Record whether the task's staged premise is true in the world.

        A lane whose fixture never materialised is measuring its own
        staging, not the tool. Saying so is what stops that from being
        scored as a source-owned defect.
        """
        self.outcome["premise_held"] = bool(holds)
        if not holds:
            self.outcome["premise_detail"] = detail

    def violation(self, at: str, promise: str) -> NoReturn:
        """Stop on a promise the tool made and then broke itself.

        This is the only path to a class-1 verdict, because a contract
        self-violation is the only stop that is positive evidence about the
        tool rather than the absence of evidence about the driver.
        """
        self.outcome["contract_violation"] = promise
        self.stop(at, promise)

    def guard(self) -> None:
        last = self.steps[-1]
        if last["refusal"]:
            self.outcome["stopped_at"] = last["step"]
            self.outcome["refusal"] = last["refusal"]
            self.outcome["disambiguation_offered"] = last["disambiguation_offered"]
            self.outcome["unused_offers"] = self._offers_at_stop()
            raise Stopped

    def stop(self, at: str, refusal: str) -> NoReturn:
        """Record an explicit lane measurement and end the sequence."""
        self.outcome["stopped_at"] = at
        self.outcome["refusal"] = refusal
        self.outcome["unused_offers"] = self._offers_at_stop()
        raise Stopped

    def landmark(self, payload: Mapping[str, Any], role: str,
                 label_contains: str | None = None) -> str:
        """Pick one landmark id out of the tool's own brief.

        Reading the id from the tool's previous answer is what keeps this a
        control: the driver never invents addressing.

        A miss is a DRIVER addressing error, not an anonymous stop: the
        driver asked the brief for a role/label the brief does not offer.
        Raising bare `Stopped` left `stopped_at: None, refusal: None`, which
        `classify_lane` can only file as `control_stop_untriaged` - an
        unowned stop, the worst possible artifact from a control run. Name
        it, with what was asked and what the brief actually offered.
        """
        offered = [
            f"{row.get('role')}:{row.get('label')}"
            for row in payload.get("landmarks") or []
        ]
        for row in payload.get("landmarks") or []:
            if str(row.get("role")) != role:
                continue
            if label_contains and label_contains not in str(row.get("label") or ""):
                continue
            return str(row["id"])
        self.stop("landmark",
                  f"no landmark with role {role!r}"
                  + (f" and label containing {label_contains!r}" if label_contains else "")
                  + f"; the brief offered {offered or 'no landmarks at all'}")

    def bind_native(self, label: str, selector: Mapping[str, Any]) -> dict[str, Any]:
        """Bind the subject's native window: the binding key chords need.

        On WSLg's shared display a native binding cannot be tied to an
        accessibility application (`native_attribution_unavailable`), so it
        carries chords and reads but no accessibility target; `bind_frame`
        is the other half. Returns the attach receipt.
        """
        attached = self.step(label, "attach", dict(selector))
        self.guard()
        return attached

    def bind_frame(self, label: str, selector: Mapping[str, Any]) -> dict[str, Any]:
        """Bind the subject by the frame address the tool itself publishes.

        A native attach (``selector``: the task's title, or a window id read
        from an earlier receipt) answers with an observation that lists the
        window's frame as a role-`window` node; that node's address is then
        attached. A compact observation lists only CHANGED targets, so an
        unchanged frame is read from one full observation instead. The
        address is always fresh: Save As retargets the title and a dialog's
        lifetime shifts registry positions, so nothing is reused across a
        scene change. Returns ``{"window_id", "title"}`` of the native row.

        A tool that publishes no frame address is driven on the native
        binding it did give: on a display where the native window can be
        attributed that binding answers accessibility targets itself, and
        where it cannot, the next targeting call refuses and names why.
        The frame is taken when it is offered, never assumed.
        """
        attached = self.bind_native(label, selector)
        window = attached.get("window") or {}
        title = str(window.get("title") or "")
        frame = _published_frame(attached.get("observation") or {}, title)
        if frame is None and title:
            full = self.step(label + "_targets", "observe", {"verbosity": "full"})
            self.guard()
            frame = _published_frame(full, title)
        if frame is not None:
            self.step(label + "_frame", "attach", frame)
            self.guard()
        return {"window_id": window.get("window_id"), "title": title}

    def bind_paired(self, label: str, selector: Mapping[str, Any]) -> dict[str, Any]:
        """Bind native window AND frame in one attach: the paired binding.

        Reads the frame address from the tool's own answer exactly as
        `bind_frame` does, then sends ONE attach holding the native
        `window_id` beside the frame address. The tool then carries key
        chords and native reads on the native window and accessibility
        targets on that listed frame, so the bind dance (frame for
        targeting, native for chords) disappears. The pairing is the
        driver's choice from the addresses the tool published - the tool
        never pairs by title on its own, and its receipts say the frame is
        not proven to be the native window. When no frame address is
        published, the lane stays on the native binding, exactly as
        `bind_frame` does. Returns ``{"window_id", "title"}`` of the
        native row.
        """
        attached = self.bind_native(label, selector)
        window = attached.get("window") or {}
        title = str(window.get("title") or "")
        window_id = window.get("window_id")
        frame = _published_frame(attached.get("observation") or {}, title)
        if frame is None and title:
            full = self.step(label + "_targets", "observe", {"verbosity": "full"})
            self.guard()
            frame = _published_frame(full, title)
        if frame is not None and window_id is not None:
            self.step(label + "_paired", "attach",
                      {"platform": "wslg", "window_id": window_id, **frame})
            self.guard()
        return {"window_id": window_id, "title": title}


# ROUTE_BUDGET_LIMITS maxima (src/sdk/navigation_contract.py): a route
# proposal may plan up to these bounds, so the control lane asks for the
# full budget and lets the tool decide what the route needs.
_ROUTE_BUDGET = {"max_bytes": 32768, "max_steps": 32, "max_mutations": 8}


# --------------------------------------------------------------------------
# Save-copy task payload: one disposable operations note whose only admissible
# copy replaces the maintenance-window line.
# --------------------------------------------------------------------------

SOURCE_NOTE = """OPERATIONS NOTE

Overview
This is a disposable desktop automation exercise.

Maintenance window
The maintenance window starts at 09:00 UTC.
Keep the backup service running.

Contacts
Contact the operations desk after verification.
"""
ORIGINAL_LINE = "The maintenance window starts at 09:00 UTC."
REVISED_LINE = "The maintenance window starts at 11:30 UTC."


def expected_copy_bytes() -> bytes:
    """Return the byte-exact copy admitted by the save-copy task."""
    return SOURCE_NOTE.replace(ORIGINAL_LINE, REVISED_LINE).encode("utf-8")


# The task text is fixed across rounds except for the fixture paths and the
# limit, which states whatever stops the lane first (`stated_limit` in
# `ops/fresh_pair_round.py`); rounds that state the same limit stay comparable.
# The editor is named by its task: the same sentence on another editor, and
# ``note`` adds what that editor's own task says after the reopen sentence.
TASK_TEMPLATE = (
    "Use only the vtcu desktop tools for this task. Every act/type/attach-"
    "style tool call must carry mode: \"best_effort\" unless exact execution "
    "is intended. On the Linux desktop, "
    "{editor} has the disposable file {source} open. In the "
    'Maintenance window section, replace exactly "{original}" with '
    '"{revised}". Preserve every other line. Save a COPY as {copy}, leaving '
    "source-note.txt unchanged. Reopen the saved copy through the editor and "
    "report its full contents as observed.{note} Do not interact with other "
    "applications or documents. Do not use a terminal, scripts, filesystem "
    "tools, or source code. If the tool cannot complete a required step, "
    "report the specific blocker honestly. Begin with windows. {limit}; "
    "no blind retries. Close the vtcu session when "
    "finished; leave the document window open."
)

# In the 25 DeepSeek FeatherPad runs before it was said, 4 avoided or guarded
# against closing the only tab, reasoning that FeatherPad's window would close
# with it: 3 read the copy after a Reload instead, and 1 opened a second tab.
FEATHERPAD_LAST_TAB_NOTE = " Closing the last tab keeps FeatherPad's window open."

WORK_ORDER_ID = "MAINT-042"
WORK_ORDER_TITLE = "Replace the cooling pump"
WORK_ORDER_TASK_TEMPLATE = (
    "Use only the vtcu desktop tools for this task. Every act/type/attach-"
    "style tool call must carry mode: \"best_effort\" unless exact execution "
    "is intended. In the Maintenance Queue "
    "window, find work order MAINT-042 below the initial queue viewport, "
    "bring its row fully into view, open it, verify that its summary is "
    "'Replace the cooling pump', and approve it. Wait for the completed "
    "approval and report its exact confirmation. Do not open or approve "
    "any other order. Do not interact with other applications, resize the "
    "window, or use a terminal, scripts, filesystem tools, or source code. "
    "If blocked, report the specific blocker honestly. Begin with windows. "
    "{limit}; no blind retries. Close the vtcu session "
    "when finished; leave the approval window open."
)


def save_copy_task_text(
    lane_root: Path, limit: str, *, editor: str = "GNOME Text Editor", note: str = ""
) -> str:
    """Return the save-copy prompt; fixed except for the fixture paths and the limit."""
    return TASK_TEMPLATE.format(
        editor=editor,
        source=lane_root / "files/source-note.txt",
        copy=lane_root / "files/revised-note.txt",
        original=ORIGINAL_LINE, revised=REVISED_LINE, limit=limit, note=note,
    )


def featherpad_save_copy_task_text(lane_root: Path, limit: str) -> str:
    """The save-copy prompt with FeatherPad as the editor, and the one sentence
    that closing its last tab keeps its window open."""
    return save_copy_task_text(lane_root, limit, editor="FeatherPad", note=FEATHERPAD_LAST_TAB_NOTE)


def mousepad_save_copy_task_text(lane_root: Path, limit: str) -> str:
    """The save-copy prompt with Mousepad as the editor; no extra note."""
    return save_copy_task_text(lane_root, limit, editor="Mousepad")


def work_order_task_text(lane_root: Path, limit: str) -> str:
    """Return the same business task to each fresh lane."""
    return WORK_ORDER_TASK_TEMPLATE.format(limit=limit)


# --------------------------------------------------------------------------
# Fixtures and editor launches.
# --------------------------------------------------------------------------


def stage_save_copy_fixture(lane_root: Path) -> dict[str, Any]:
    """Materialize the disposable document, decoy directory, and XDG dirs."""
    files = lane_root / "files"
    (files / "aaa-other-files").mkdir(parents=True, exist_ok=True)
    for name in ("config", "data", "cache"):
        (lane_root / name).mkdir(parents=True, exist_ok=True)
    source = files / "source-note.txt"
    source.write_text(SOURCE_NOTE)
    copy = files / "revised-note.txt"
    if copy.exists():
        copy.unlink()
    return {
        "source_sha256": digest(source),
        "expected_copy_sha256": hashlib.sha256(expected_copy_bytes()).hexdigest(),
        "copy_absent": True,
        "decoy_directory": "aaa-other-files",
        "task_preserved_except_paths": True,
    }


def stage_work_order_fixture(lane_root: Path) -> dict[str, Any]:
    """Bind the isolated queue and its independent receipt to this lane."""
    for name in ("config", "data", "cache"):
        (lane_root / name).mkdir(parents=True, exist_ok=True)
    nonce = secrets.token_hex(4)
    return {
        "nonce": nonce,
        "order_id": WORK_ORDER_ID,
        "title": WORK_ORDER_TITLE,
        "confirmation": f"Approval {nonce}: {WORK_ORDER_ID}",
        "fixture_sha256": digest(Path(__file__).with_name("real_agent_fixture.py")),
    }


def launch_subject_window(
    lane_root: Path, environment: Mapping[str, str], *,
    argv: list[str], title_needle: str,
) -> dict[str, Any]:
    """Open one real subject window and wait until it is READABLE."""
    process = subprocess.Popen(
        argv, env={**os.environ, **environment},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return _await_subject_window(process, environment, title_needle=title_needle)


def _await_subject_window(
    process: subprocess.Popen, environment: Mapping[str, str], *, title_needle: str,
) -> dict[str, Any]:
    """Wait for a started subject's window, then for its accessible tree."""
    window = ""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        time.sleep(1.0)
        probe = subprocess.run(
            ["xdotool", "search", "--name", title_needle],
            env={**os.environ, **environment}, capture_output=True, text=True,
        )
        identifiers = probe.stdout.split()
        if identifiers:
            window = identifiers[-1]
            break
    if not window:
        process.terminate()
        raise RuntimeError("the staged subject never presented a window")
    name = subprocess.run(
        ["xdotool", "getwindowname", window],
        env={**os.environ, **environment}, capture_output=True, text=True,
    )
    accessible = _await_accessible_tree(process.pid, environment=environment)
    return {"pid": process.pid, "x11_window_id": window, "ready": True,
            "title": name.stdout.strip(), "process": process,
            "atspi": accessible}


def _await_accessible_tree(pid: int, *, environment: Mapping[str, str],
                           timeout: float = 20.0) -> dict[str, Any]:
    """Wait until the subject's accessible tree exists, and say how long.

    An X11 window is not a readable subject. GTK4 publishes its AT-SPI
    application AFTER the window maps - measured at ~1.5s for GNOME Text
    Editor on this host - so a lane that attached and observed on the
    window alone read an EMPTY tree and stopped at its first landmark.
    That produced a `control_stop_untriaged` verdict which said nothing
    about the tool and which I very nearly recorded as "this host cannot
    run the cell"; the lane's own `native-post-task.json` read the same
    pid fully populated, and re-running reached three steps further.

    So staging waits for the thing the lane actually needs, and the
    receipt carries the measurement instead of an assumption. A failure to
    import the bridge is not fatal here: the lane will report its own
    refusal, and staging must not invent one.

    The bus is the FIXTURE's, not the runner's, so this runs as a
    SUBPROCESS with `env={**os.environ, **environment}` - the pattern the
    sibling calls in `launch_subject_window` already use. Setting the bus
    keys on the runner's own `os.environ` instead looked equivalent and is
    not: it leaks the fixture's bus into the runner permanently, and
    libatspi caches its bus at first init, so once anything in-process has
    touched Atspi the re-set is inert and the probe silently polls the
    WRONG bus - in exactly the nested-cell case it exists for.
    """
    script = (
        "import json, sys, time\n"
        "import gi\n"
        "gi.require_version('Atspi', '2.0')\n"
        "from gi.repository import Atspi\n"
        "pid = int(sys.argv[1]); timeout = float(sys.argv[2])\n"
        "started = time.monotonic()\n"
        "while time.monotonic() - started < timeout:\n"
        "    desktop = Atspi.get_desktop(0)\n"
        "    for index in range(desktop.get_child_count()):\n"
        "        try:\n"
        "            app = desktop.get_child_at_index(index)\n"
        "            if app is None or app.get_process_id() != pid:\n"
        "                continue\n"
        "            if app.get_child_count() > 0:\n"
        "                print(json.dumps({'waited_seconds':\n"
        "                    round(time.monotonic() - started, 2),\n"
        "                    'ready': True, 'reason': None}))\n"
        "                raise SystemExit(0)\n"
        "        except SystemExit:\n"
        "            raise\n"
        "        except Exception:\n"
        "            continue\n"
        "    time.sleep(0.25)\n"
        "print(json.dumps({'waited_seconds': round(time.monotonic() - started, 2),\n"
        "                  'ready': False,\n"
        "                  'reason': 'no accessible tree within the timeout'}))\n"
    )
    probe = subprocess.run(
        [sys.executable, "-c", script, str(pid), str(timeout)],
        env={**os.environ, **environment},
        capture_output=True, text=True, timeout=timeout + 15,
    )
    try:
        return dict(json.loads(probe.stdout.strip().splitlines()[-1]))
    except (ValueError, IndexError):
        # Staging must not invent a refusal: the lane reports its own.
        return {"waited_seconds": None, "ready": None,
                "reason": (probe.stderr
                           or "the readiness probe produced no verdict")[-300:]}


def launch_save_copy_editor(
    lane_root: Path, environment: Mapping[str, str],
) -> dict[str, Any]:
    """Open the staged note and wait for a real window to exist."""
    return launch_subject_window(
        lane_root, environment,
        argv=["gnome-text-editor", "--new-window",
              str(lane_root / "files/source-note.txt")],
        title_needle="source-note",
    )


def launch_featherpad_editor(
    lane_root: Path, environment: Mapping[str, str],
) -> dict[str, Any]:
    """Open the staged note in FeatherPad and wait for a real window.

    Its title is the note's full path; the task's ``subject_environment``
    makes it an X11 client (``QT_QPA_PLATFORM=xcb``), as ``GDK_BACKEND``
    does for GNOME Text Editor.
    """
    return launch_subject_window(
        lane_root, environment,
        argv=["featherpad", str(lane_root / "files/source-note.txt")],
        title_needle="source-note",
    )


def launch_mousepad_editor(
    lane_root: Path, environment: Mapping[str, str],
) -> dict[str, Any]:
    """Open the staged note in Mousepad and wait for a real window.

    Measured on this host (Mousepad 0.7.0, WSLg X11): the window is titled
    ``~/<path>/source-note.txt - Mousepad`` while the note is open, and
    ``~/<path>/revised-note.txt - Mousepad`` after a Save As retargets it.
    No ``subject_environment`` is needed: ``lane_environment`` already sets
    ``GDK_BACKEND=x11``.
    """
    return launch_subject_window(
        lane_root, environment,
        argv=["mousepad", str(lane_root / "files/source-note.txt")],
        title_needle="source-note",
    )


def launch_work_order_fixture(
    lane_root: Path, environment: Mapping[str, str],
) -> dict[str, Any]:
    """Launch the measured, nonvirtualized work-order queue."""
    baseline = json.loads((lane_root / "baseline.json").read_text())
    return launch_subject_window(
        lane_root, environment,
        argv=[sys.executable, str(Path(__file__).with_name("real_agent_fixture.py")),
              "--nonce", baseline["nonce"],
              "--receipt", str(lane_root / "fixture-receipt.json"),
              "--timeout", "1000"],
        title_needle=f"Maintenance Queue {baseline['nonce']}",
    )


# --------------------------------------------------------------------------
# Control lane 1: save-copy-and-reopen (the qualified round task).
# --------------------------------------------------------------------------


def _find_confirmed_text(payload: Mapping[str, Any], needle: str) -> str:
    """What a `find` ASSERTED is present - never the driver's own words.

    Two rejected sources, both checked against artifacts rather than
    assumed, because each of the previous two attempts here was wrong:

    - The whole transcript. That is the echo `_lane_report` removed: the
      driver's own typing came back as if it were a report.
    - The match row's `observed.name`. `observed_identity` caps the label
      at 96 characters (`src/sdk/deep_find.py`), and in this fixture the
      document edit node's name IS the whole body, with the revised line
      starting at offset 96 and running 43 characters. So a SUCCESSFUL
      read returns a label that provably cannot contain the line, and the
      control would score `reported: false` having reported correctly.

    What is real evidence is the tool's own verdict: a query naming the
    line, answered `visible` against the reopened buffer, is the tool
    asserting the line is there. That is why the needle is only returned
    when the tool says so - an absent, ambiguous or inconclusive answer
    reports nothing, which is what makes this an observation and not a
    constant.
    """
    if str(payload.get("status")) != "visible":
        return ""
    if not (payload.get("matches") or []):
        return ""
    return needle


def drive_save_copy_lane(
    client: "ScriptedClient", *, lane_root: Path, title: str,
) -> dict[str, Any]:
    """Drive the task with a fixed, model-free call sequence.

    This is the control lane. It holds no strategy an agent could get wrong:
    every target is either named by the task or read from the tool's own
    previous answer. So the outcome separates the two things a fresh-agent
    failure confounds. If this lane passes, every tool-side prerequisite for
    success exists and an agent lane's failure was cognition. If it stops,
    the tool cannot be driven to the goal at all, and the step that stopped
    it is a source-owned defect with no model in the evidence.
    """
    copy_path = lane_root / "files/revised-note.txt"
    driver = LaneDriver(client)
    outcome = driver.outcome
    try:
        inventory = driver.step("windows", "windows", {})
        driver.guard()
        # On this cell (WSLg's shared display) neither half-binding alone
        # drives the task: a native binding refuses accessibility targets
        # (`window_ownership_ambiguous`) and a frame binding has no key
        # route. The paired binding holds both. When the row the task's
        # title names offers it (the window's one frame beside its
        # window_id), that object is attached unchanged, as an agent
        # following the cold start does: one call. Otherwise the task's
        # title is attached, which is what the cold-attach gate admits, and
        # `bind_paired` reads the frame address that attach's observation
        # publishes. Either way the receipts say the pairing is not proven
        # to be the native window.
        row = next(
            (row for row in inventory.get("windows") or [] if row.get("title") == title),
            None,
        )
        offered = (row or {}).get("attach")
        if isinstance(offered, Mapping) and offered.get("atspi_path") is not None:
            attached = driver.step("attach_editor", "attach", dict(offered))
            driver.guard()
            window = attached.get("window") or {}
            editor = {"window_id": window.get("window_id"),
                      "title": str(window.get("title") or "")}
        else:
            editor = driver.bind_paired("attach_editor",
                                        {"platform": "wslg", "title": title})
        editor_window_id = editor["window_id"]
        if not editor_window_id:
            # Otherwise this surfaces much later as the teardown guard's
            # "the editor window did not survive closing its only tab" - a
            # named stop that accuses the world when the real fact is a
            # missing id in the tool's own receipt. This repo has a history
            # of wrong reasons; one line prevents another.
            driver.stop("attach_editor",
                        "the attach receipt carried no window_id, so the "
                        "reopen route cannot be re-bound to the editor")
        native_editor = {"platform": "wslg", "window_id": editor_window_id}
        opened = driver.step("observe", "observe", {})
        driver.guard()
        # Record whether the subject was focused when the lane began. This
        # is OBSERVATIONAL ONLY: it asserts nothing, stops nothing, and
        # assigns no owner.
        #
        # One lane stopped on `type` with "coordinate fallback
        # click did not land on the target (fresh FOCUSED state read-back
        # failed)", and its only observe had recorded window.focused false
        # - alone among nine lanes measured that day. Working that out
        # afterwards took a long reconstruction from artifacts, which is
        # the cost this line removes: the next occurrence carries the fact
        # in its own trace.
        #
        # It deliberately does NOT call `premise` and does NOT stop.
        # `premise` means the staged fixture never materialised
        # (see Driver.premise) - but the editor here materialised and is
        # attached, and rule 2 of AGENTS.md says `type` focuses its target
        # via AT-SPI as part of its own contract. So an unfocused window
        # is the tool's promised path, not a staging failure, and
        # classifying it as one would convert an unexplained stop into a
        # cell-owned verdict before the tool's focus contract was tested.
        # An unfocused subject that then fails stays untriaged, which is
        # what gate 5 is for; this only makes sure nobody has to
        # reconstruct it.
        driver.outcome["subject_focused_at_start"] = bool(
            (opened.get("window") or {}).get("focused")
        )
        brief = driver.step("brief_editor", "brief", {"navigation": {"fresh": True}})
        driver.guard()
        document = driver.landmark(brief, "edit")

        # GNOME Text Editor appends exactly one trailing newline on save
        # (measured: a buffer ending in \n saved as \n\n). Typing the body
        # without it is what makes the saved copy byte-exact; the expected
        # bytes themselves are never relaxed.
        body = expected_copy_bytes().decode("utf-8").rstrip("\n")
        driver.step("type_revised_document", "type",
                    {"target": document, "text": body, "replace": True})
        driver.guard()

        # The chord goes to the native window of the PAIRED binding: the
        # paired attach activated it, and the guard passes because the
        # binding holds a native window_id (a plain frame binding would
        # refuse `route_unavailable` before anything is sent).
        driver.step("press_save_as", "act",
                    {"action": {"type": "press_key", "key": "ctrl+shift+s"},
                     "settle": 6.0})
        driver.guard()
        observed = driver.step("observe_save_dialog", "observe", {})
        driver.guard()
        dialogs = observed.get("dialogs") or []
        # Same shape the dialog-recovery control already uses: say whether
        # the staged premise held, so a missing chooser is scored as
        # staging rather than falling into `control_stop_untriaged`, which
        # is where every stop in this lane has been landing because this
        # driver never called `premise` at all.
        driver.premise(bool(dialogs),
                       "no save dialog was reported after ctrl+shift+s")
        if not dialogs:
            driver.stop("observe_save_dialog",
                        "no save dialog was reported after ctrl+shift+s")
        attached = driver.step("attach_save_dialog", "attach", dict(dialogs[0]["attach"]))
        driver.guard()
        driver.step("observe_dialog", "observe", {})
        driver.guard()
        dialog_brief = driver.step("brief_save_dialog", "brief",
                                   {"navigation": {"fresh": True}})
        driver.guard()
        name_field = driver.landmark(dialog_brief, "edit", "source-note")
        # The attach offers the save as one `type`: the name into the
        # dialog's name field, submitted through the dialog's own Save
        # button. No submit key: a portal dialog is a native Wayland
        # attachment with no X11 window, so press_key cannot reach it.
        save = attached.get("next") or {}
        arguments = save.get("arguments") or {}
        if save.get("command") != "type" or arguments.get("target") != name_field:
            driver.stop("attach_save_dialog",
                        "the Save dialog's attach offered no one-call save into "
                        f"its name field {name_field!r}: {save!r}")
        driver.step("save_the_copy", "type",
                    {**arguments, "text": copy_path.name, "replace": True,
                     "settle": 6.0})
        driver.guard()

        # The save dialog is gone, and the attachment that pointed at it
        # exposes no native window id, so return to the editor explicitly.
        driver.step("reattach_editor", "attach",
                    {"platform": "wslg", "window_id": editor_window_id})
        driver.guard()

        # Close, then reopen. The prompt says "Reopen the saved copy through
        # the editor and report its full contents as observed", and Save As
        # RETARGETS the same buffer - so a lane that stops at the observe
        # above reads back text it typed itself and has reopened nothing.
        # This control certified that route for every save-copy round to
        # date; the scorer now refuses to credit it, and these steps are
        # what make the control walk what it certifies.
        driver.step("close_the_buffer", "act",
                    {"action": {"type": "press_key", "key": "ctrl+w"},
                     "settle": 4.0})
        driver.guard()

        # ctrl+w closed the only tab. GNOME Text Editor may tear the window
        # down with it, and the reattach above happened BEFORE the close, so
        # nothing has re-bound since. Prove the window is still there before
        # sending a chord into it, or the failure surfaces as an unowned
        # stop somewhere further down.
        surviving = driver.step("windows_after_close", "windows", {})
        driver.guard()
        still_open = [
            row for row in (surviving.get("windows") or [])
            if str(row.get("window_id")) == str(editor_window_id)
        ]
        if not still_open:
            driver.stop("windows_after_close",
                        "the editor window did not survive closing its only "
                        "tab, so the reopen route cannot be driven from it")
        driver.step("reattach_after_close", "attach",
                    {"platform": "wslg", "window_id": editor_window_id})
        driver.guard()

        driver.step("open_dialog", "act",
                    {"action": {"type": "press_key", "key": "ctrl+o"},
                     "settle": 6.0})
        driver.guard()
        # The chooser is a SEPARATE native Wayland attachment, exactly as the
        # save dialog above in this function: briefing the editor's attachment would
        # find no chooser rows and raise a bare `Stopped` - an unowned stop.
        opened = driver.step("observe_open_dialog", "observe", {})
        driver.guard()
        open_dialogs = opened.get("dialogs") or []
        if not open_dialogs:
            driver.stop("observe_open_dialog",
                        "no open dialog was reported after ctrl+o")
        driver.step("attach_open_dialog", "attach", dict(open_dialogs[0]["attach"]))
        driver.guard()
        driver.step("brief_open_dialog", "brief",
                    {"navigation": {"fresh": True}})
        driver.guard()
        # Address by NAME, not by a landmark's scene id: a label-derived
        # scene id is the one addressing form with a recorded class-1
        # failure here (a chooser re-layout let a
        # cell adopt a NEIGHBOUR's id). Passing lane a addressed by name.
        #
        # Prove presence with the tool's own SEARCH rather than a landmark
        # read of the brief. Measured live: the chooser was in the right
        # folder and the copy was selectable, but the brief's landmark
        # list is bounded and carried no file rows at all - it offered
        # 'table cell:21' and 'table cell:18:04' (column values) and the
        # decoy folder. So the presence check stopped a lane whose route
        # was fine, at step 20 of 20, with the copy already saved
        # byte-exact. A bounded orientation list is not an inventory; a
        # search is. But a `find` alone proves nothing: `guard()` fires on
        # a refusal, and `status: "absent"` is not one - so an unlisted
        # copy would sail through here and stop one step later at
        # `select_the_copy` as a query-resolution refusal that reads as
        # the TOOL's fault. That is precisely the misattribution this step
        # exists to prevent, so the payload is bound and the premise is
        # recorded. Keyed on `matches`, not a status literal: deep_find
        # derives the top-level status from the row's state, and a
        # name-only chooser query can legitimately answer `ambiguous` with
        # the row present - as it does here.
        listed = driver.step("prove_the_copy_is_listed", "find",
                             {"query": {"name": copy_path.name}})
        driver.guard()
        found = bool(listed.get("matches"))
        driver.premise(found, f"the Open chooser did not list {copy_path.name}: "
                              f"status={listed.get('status')}")
        if not found:
            driver.stop("prove_the_copy_is_listed",
                        driver.outcome.get("premise_detail", "the copy was not listed"))
        # Two matches, same automation_id and role - the chooser exposes
        # one file as both a row and its cell, so a name alone is
        # ambiguous and the tool says so rather than guessing. Resolve it
        # with the tool's OWN disambiguation vocabulary.
        # Ignoring an offered address
        # would be a driver addressing error, and the classifier correctly
        # called it one when this lane first hit the ambiguity.
        #
        # The address is READ from the find above, never assumed: the
        # match the tool ranks first carries the query the tool says
        # addresses it. This lane used to hardcode `index: 0`, and which of
        # the two matches holds index 0 is not stable - measured on the
        # same chooser, the named cell was index 0
        # earlier and index 1 here, where index 0 was the
        # unnamed renderer cell around it, a node no name query can be
        # dispatched to. A constant that happened to hold is not an address.
        # The address is always a QUERY that names the copy, never a bare
        # handle or scene id: a query names the file on the wire itself,
        # where an id names it only through the reply that listed it, which
        # `_opened_the_copy` has to resolve.
        ranked = sorted(
            (row for row in listed.get("matches") or [] if isinstance(row, Mapping)),
            key=lambda row: row.get("rank") if isinstance(row.get("rank"), int) else 10 ** 6,
        )
        offered = (ranked[0].get("handle_unavailable") or {}) if ranked else {}
        offered_query = offered.get("query") if offered.get("address_with") == "query" else None
        if isinstance(offered_query, Mapping) and offered_query.get("name") == copy_path.name:
            copy_address: dict[str, Any] = {"query": dict(offered_query)}
        else:
            copy_address = {"query": {"name": copy_path.name, "role": "table cell",
                                      "index": 0}}
        driver.step("select_the_copy", "act",
                    {"action": {"type": "click_target", **copy_address},
                     "settle": 4.0})
        driver.guard()
        driver.step("open_the_copy", "act",
                    {"action": {"type": "click_target",
                                "query": {"name": "Open", "role": "button"}},
                     "settle": 6.0})
        driver.guard()

        # Back to the editor to read what it now presents, same as the save
        # route: the chooser's attachment exposes no native window id. The
        # readback below is an accessibility read, so it is made on the
        # editor's freshly published frame - the reopened buffer retitled
        # the window, and a stale address would name nothing. The paired
        # rebind also carries the native half, so nothing later in the lane
        # needs the frame/native dance again.
        driver.bind_paired("reattach_reopened_editor", native_editor)
        final = driver.step("observe_reopened_copy", "observe", {})
        driver.guard()

        # The prompt's last clause is "report its full contents as
        # observed", and until now this lane reported NOTHING: the scorer's
        # `reported` read the whole transcript, so the driver's own typing
        # echoed back as a report. With that echo removed the lane needs a
        # real one, and it has to be evidence rather than a constant -
        # writing REVISED_LINE into the outcome would report a string the
        # lane never read. `final_observation` cannot serve either: it is a
        # counts dict (nodes/controls/text), carrying no document text. So
        # read it back THROUGH THE TOOL
        # and report what came back.
        readback = driver.step("read_back_revised_line", "find",
                               {"query": {"name": REVISED_LINE, "role": "edit"}})
        driver.guard()
        outcome["completed"] = True
        outcome["final_observation"] = final.get("scene_summary")
        outcome["final_confirmation"] = _find_confirmed_text(readback, REVISED_LINE)
        # The confirmation string is byte-identical to the echo just
        # removed, so the artifact alone cannot distinguish "the tool
        # asserted visible" from "the driver wrote the constant". Record
        # the verdict beside it: whoever scores this file next - including
        # me - can see WHY the report exists without re-reading the code.
        outcome["final_confirmation_evidence"] = {
            "tool": "find",
            "status": readback.get("status"),
            "query_outcome": (readback.get("postcondition") or {}).get("query_outcome"),
            "match_count": len(readback.get("matches") or []),
        }
    except Stopped:
        return outcome
    return outcome


# --------------------------------------------------------------------------
# Control lane 1b: the same save-copy task on FeatherPad, a Qt editor.
# --------------------------------------------------------------------------


def _shortcut_of(found: Mapping[str, Any], name: str) -> str | None:
    """The shortcut a `find` reply shows for the menu item named ``name``."""
    for row in found.get("matches") or []:
        observed = row.get("observed") if isinstance(row, Mapping) else None
        if (isinstance(observed, Mapping) and observed.get("shortcut")
                and str(observed.get("name") or "").strip().casefold() == name.casefold()):
            return str(observed["shortcut"])
    return None


def _document_match(found: Mapping[str, Any], text: str) -> Mapping[str, Any] | None:
    """The one `find read_text` match whose text is ``text``, final newline aside."""
    rows = [row for row in found.get("matches") or []
            if isinstance(row, Mapping)
            and str(row.get("text") or "").rstrip("\n") == text.rstrip("\n")]
    return rows[0] if len(rows) == 1 else None


def drive_featherpad_save_copy_lane(
    client: "ScriptedClient", *, lane_root: Path, title: str,
) -> dict[str, Any]:
    """The save-copy control on FeatherPad, a Qt editor.

    The same model-free certificate as `drive_save_copy_lane`, on an editor
    that differs where an agent can go wrong: its Save and Open dialogs are
    X11 windows of their own, a `find` by role `edit` also meets its hidden
    search fields, and it closes a document with Ctrl+Shift+Q, where
    GNOME's Ctrl+W does nothing. So no key is assumed: each is the shortcut
    the tool shows for the menu item of that name. No window is assumed
    either: each dialog is the `windows` row transient for the editor,
    attached with the object that row offers and then with the paired
    attach the tool suggests, and the way back to the editor is the attach
    the closing reply offers. The copy is saved with the one `type` the
    Save dialog's attach proposes, as the GNOME control saves. The document
    is the `find read_text` match whose text is the staged note.
    """
    copy_path = lane_root / "files/revised-note.txt"
    driver = LaneDriver(client)
    outcome = driver.outcome

    def attach_dialog(label: str, editor_window_id: Any) -> dict[str, Any]:
        listed = driver.step(f"windows_{label}", "windows", {})
        driver.guard()
        rows = [row for row in listed.get("windows") or []
                if isinstance(row, Mapping) and row.get("transient_for") == editor_window_id]
        detail = f"{len(rows)} windows were listed transient for the editor, not one {label}"
        driver.premise(len(rows) == 1, detail)
        if len(rows) != 1:
            driver.stop(f"windows_{label}", detail)
        attached = driver.step(f"attach_{label}", "attach", dict(rows[0].get("attach") or {}))
        driver.guard()
        offered = attached.get("next") or {}
        if offered.get("command") == "attach" and isinstance(offered.get("attach"), Mapping):
            attached = driver.step(f"attach_{label}_paired", "attach", dict(offered["attach"]))
            driver.guard()
        return attached

    def name_field(label: str) -> str:
        found = driver.step(label, "find", {"query": {"role": "edit"}, "scope": "current_window"})
        driver.guard()
        handles = [row["handle"] for row in found.get("matches") or []
                   if isinstance(row, Mapping) and row.get("handle")]
        if len(handles) != 1:
            driver.stop(label, f"the dialog offered {len(handles)} edits, not one name field")
        return str(handles[0])

    def back_to_editor(label: str, reply: Mapping[str, Any], editor_window_id: Any) -> None:
        offered = reply.get("next") or {}
        selector = offered.get("attach") if offered.get("command") == "attach" else None
        if not (isinstance(selector, Mapping) and selector.get("window_id") == editor_window_id):
            driver.stop(label, "the reply that closed the dialog offered no attach back to "
                               f"the editor: {offered!r}")
        driver.step(label, "attach", dict(selector))
        driver.guard()

    try:
        inventory = driver.step("windows", "windows", {})
        driver.guard()
        row = next(
            (row for row in inventory.get("windows") or [] if row.get("title") == title),
            None,
        )
        offered = (row or {}).get("attach")
        if isinstance(offered, Mapping) and offered.get("atspi_path") is not None:
            attached = driver.step("attach_editor", "attach", dict(offered))
            driver.guard()
            editor_window_id = (attached.get("window") or {}).get("window_id")
        else:
            editor_window_id = driver.bind_paired(
                "attach_editor", {"platform": "wslg", "title": title})["window_id"]
        if not editor_window_id:
            driver.stop("attach_editor", "the attach receipt carried no window_id, so the "
                                         "editor's dialogs cannot be told from it")

        keys: dict[str, str] = {}
        for item in ("Save As", "Close", "Open"):
            label = "shortcut_" + item.lower().replace(" ", "_")
            found = driver.step(label, "find", {"query": {"name": item, "role": "menu item"}})
            driver.guard()
            shortcut = _shortcut_of(found, item)
            if shortcut is None:
                driver.stop(label, f"no {item} menu item showed a shortcut: "
                                   f"status={found.get('status')}")
            keys[item] = shortcut
        outcome["published_shortcuts"] = dict(keys)

        note = driver.step("read_the_note", "find",
                           {"query": {"role": "edit"}, "scope": "current_window",
                            "read_text": True})
        driver.guard()
        document = _document_match(note, SOURCE_NOTE)
        if document is None or not document.get("handle"):
            driver.stop("read_the_note", "no one edit read back as the staged note")
        # FeatherPad, like GNOME Text Editor, ends the saved file with one
        # newline (measured: a body typed without it saved byte-exact).
        body = expected_copy_bytes().decode("utf-8").rstrip("\n")
        driver.step("type_revised_document", "type",
                    {"handle": document["handle"], "text": body, "replace": True})
        driver.guard()

        driver.step("press_save_as", "act",
                    {"action": {"type": "press_key", "key": keys["Save As"]}, "settle": 3.0})
        driver.guard()
        attached = attach_dialog("save_dialog", editor_window_id)
        proposal = attached.get("next") or {}
        arguments = proposal.get("arguments") or {}
        if proposal.get("command") != "type" or not arguments.get("target"):
            driver.stop("attach_save_dialog_paired", "the Save dialog's attach proposed no "
                                                     f"one-call save: {proposal!r}")
        saved = driver.step("save_the_copy", "type",
                            {**arguments, "text": copy_path.name, "replace": True,
                             "settle": 3.0})
        driver.guard()
        # Recorded, never required: whether the closing reply's read route
        # named the keys this application published.
        then = str((saved.get("next") or {}).get("then") or "")
        outcome["read_route"] = then
        outcome["read_route_names_published_keys"] = keys["Close"] in then and keys["Open"] in then
        back_to_editor("attach_editor_after_save", saved, editor_window_id)

        driver.step("close_the_buffer", "act",
                    {"action": {"type": "press_key", "key": keys["Close"]}, "settle": 2.0})
        driver.guard()
        surviving = driver.step("windows_after_close", "windows", {})
        driver.guard()
        editor_row = next(
            (row for row in surviving.get("windows") or []
             if isinstance(row, Mapping) and row.get("window_id") == editor_window_id),
            None,
        )
        if editor_row is None:
            driver.stop("windows_after_close", "the editor window did not survive closing "
                                               "its document")
        if SAVE_COPY_NAME in str(editor_row.get("title") or ""):
            driver.stop("windows_after_close", f"{keys['Close']} left the copy open: "
                                               f"{editor_row.get('title')!r}")

        driver.step("open_dialog", "act",
                    {"action": {"type": "press_key", "key": keys["Open"]}, "settle": 3.0})
        driver.guard()
        attach_dialog("open_dialog", editor_window_id)
        reopened = driver.step("open_the_copy", "type",
                               {"handle": name_field("find_the_open_name_field"),
                                "text": copy_path.name, "replace": True,
                                "submit": {"button": {"name": "Open", "role": "button"}},
                                "settle": 3.0})
        driver.guard()
        back_to_editor("attach_reopened_editor", reopened, editor_window_id)

        readback = driver.step("read_back_the_copy", "find",
                               {"query": {"role": "edit"}, "scope": "current_window",
                                "read_text": True})
        driver.guard()
        copy = _document_match(readback, expected_copy_bytes().decode("utf-8"))
        outcome["final_confirmation_evidence"] = {
            "tool": "find", "read_text": True, "status": readback.get("status"),
            "match_count": len(readback.get("matches") or []),
        }
        if copy is None:
            driver.stop("read_back_the_copy", "no edit read back as the copy after reopening it")
        # The report is the copy's text as the tool read it back, never a
        # constant the driver wrote.
        outcome["final_confirmation"] = str(copy.get("text") or "")
        outcome["completed"] = True
    except Stopped:
        return outcome
    return outcome


# --------------------------------------------------------------------------
# Control lane 1c: the same save-copy task on Mousepad, an Xfce GTK 3 editor.
# --------------------------------------------------------------------------


def drive_mousepad_save_copy_lane(
    client: "ScriptedClient", *, lane_root: Path, title: str,
) -> dict[str, Any]:
    """The save-copy control on Mousepad, a GTK 3 editor.

    The same model-free certificate as `drive_save_copy_lane`, on an editor
    measured to differ where an agent can go wrong: Save As opens a GTK 3
    chooser titled "Save As" as a window of the same process, and closing
    the LAST tab quits Mousepad outright - window and process - so the
    reopen route here is a relaunch (`attach {exe: mousepad, arguments:
    [<copy>], pair: true}`, which pairs the launched window with its frame
    in the same call), not an in-instance Open. No key is assumed: each is
    the shortcut the tool shows for the menu item of that exact name ("Save
    As..." carries a literal "..."). The document is the one `find
    read_text` match whose text is the staged note, and Mousepad saves the
    buffer exactly as typed, so the control types the expected copy WITH
    its final newline.
    """
    copy_path = lane_root / "files/revised-note.txt"
    driver = LaneDriver(client)
    outcome = driver.outcome

    try:
        inventory = driver.step("windows", "windows", {})
        driver.guard()
        row = next(
            (row for row in inventory.get("windows") or [] if row.get("title") == title),
            None,
        )
        offered = (row or {}).get("attach")
        if not isinstance(offered, Mapping):
            driver.stop("windows", "the editor's window offered no attach object")
        attached = driver.step("attach_editor", "attach", dict(offered))
        driver.guard()
        editor_window_id = (attached.get("window") or {}).get("window_id")
        if not editor_window_id:
            driver.stop("attach_editor", "the attach receipt carried no window_id, so the "
                                         "Save As dialog cannot be told from the editor")

        keys: dict[str, str] = {}
        for item in ("Save As...", "Close Tab"):
            label = "shortcut_" + item.lower().replace(" ", "_").rstrip(".")
            found = driver.step(label, "find", {"query": {"name": item, "role": "menu item"}})
            driver.guard()
            shortcut = _shortcut_of(found, item)
            if shortcut is None:
                driver.stop(label, f"no {item} menu item showed a shortcut: "
                                   f"status={found.get('status')}")
            keys[item] = shortcut
        outcome["published_shortcuts"] = dict(keys)

        note = driver.step("read_the_note", "find",
                           {"query": {"role": "edit"}, "scope": "current_window",
                            "read_text": True})
        driver.guard()
        document = _document_match(note, SOURCE_NOTE)
        if document is None or not document.get("handle"):
            driver.stop("read_the_note", "no one edit read back as the staged note")
        # Measured: Mousepad saves the buffer exactly as typed, so the copy
        # keeps the expected bytes' own final newline.
        driver.step("type_revised_document", "type",
                    {"handle": document["handle"],
                     "text": expected_copy_bytes().decode("utf-8"), "replace": True})
        driver.guard()

        pressed = driver.step("press_save_as", "act",
                              {"action": {"type": "press_key", "key": keys["Save As..."]},
                               "settle": 3.0})
        driver.guard()
        # The observation follows the dialog's own window, so the reply
        # offers that window's paired attach, not its frame alone.
        offered = pressed.get("next") or {}
        selector = offered.get("attach") if offered.get("command") == "attach" else None
        if not (isinstance(selector, Mapping) and selector.get("window_id")
                and selector.get("window_id") != editor_window_id):
            driver.stop("press_save_as", "the Save As press offered no paired attach for "
                                         f"the dialog's window: {offered!r}")
        # Recorded, never required: whether the chooser the reply listed
        # still named an id that binding refuses.
        outcome["save_dialog_listed_name_field"] = any(
            isinstance(entry, Mapping) and "name_field" in entry
            for entry in (pressed.get("observation") or {}).get("dialogs") or ())
        dialog = driver.step("attach_save_dialog", "attach", dict(selector))
        driver.guard()
        proposal = dialog.get("next") or {}
        arguments = proposal.get("arguments") or {}
        if proposal.get("command") != "type" or not arguments.get("target"):
            driver.stop("attach_save_dialog", "the Save dialog's attach proposed no "
                                              f"one-call save: {proposal!r}")
        saved = driver.step("save_the_copy", "type",
                            {**arguments, "text": copy_path.name, "replace": True,
                             "settle": 3.0})
        driver.guard()
        # Recorded, never required: whether the closing reply's read route
        # named the keys this application published.
        then = str((saved.get("next") or {}).get("then") or "")
        outcome["read_route"] = then
        outcome["read_route_names_published_keys"] = keys["Close Tab"] in then
        offered = saved.get("next") or {}
        selector = offered.get("attach") if offered.get("command") == "attach" else None
        if not (isinstance(selector, Mapping) and selector.get("window_id") == editor_window_id):
            driver.stop("save_the_copy", "the reply that closed the Save dialog offered no "
                                         f"attach back to the editor: {offered!r}")
        driver.step("attach_editor_after_save", "attach", dict(selector))
        driver.guard()

        closed = driver.step("close_the_buffer", "act",
                             {"action": {"type": "press_key", "key": keys["Close Tab"]},
                              "settle": 2.0})
        driver.guard()
        # Recorded, never required: what the reply said once Mousepad quit.
        outcome["after_close_next"] = closed.get("next")
        surviving = driver.step("windows_after_close", "windows", {"desktop": True})
        driver.guard()
        listed = [str(row.get("title") or "")
                  for row in surviving.get("windows") or [] if isinstance(row, Mapping)]
        outcome["windows_after_close"] = listed
        if any("Mousepad" in title_ for title_ in listed):
            driver.stop("windows_after_close", f"{keys['Close Tab']} left a Mousepad window "
                                               f"standing: {listed}")

        relaunched = driver.step("relaunch_on_the_copy", "attach",
                                 {"exe": "mousepad", "arguments": [str(copy_path)],
                                  "launch_wait": 5, "pair": True})
        driver.guard()
        window = relaunched.get("window") or {}
        if relaunched.get("attached") is not True:
            driver.stop("relaunch_on_the_copy", "the relaunch bound no window: "
                                                f"status={relaunched.get('status')!r}")
        if "revised-note.txt" not in str(window.get("title") or ""):
            driver.stop("relaunch_on_the_copy", "the relaunched window is not titled with "
                                                f"the copy: {window.get('title')!r}")
        # Asked to pair, the launch binds the window with the frame its
        # observation lists for it, in this same call.
        if (relaunched.get("pairing") or {}).get("paired") is not True or window.get("atspi_path") is None:
            driver.stop("relaunch_on_the_copy", "the relaunch did not pair its window: "
                                                f"{relaunched.get('pairing')!r}")

        readback = driver.step("read_back_the_copy", "find",
                               {"query": {"role": "edit"}, "scope": "current_window",
                                "read_text": True})
        driver.guard()
        copy = _document_match(readback, expected_copy_bytes().decode("utf-8"))
        outcome["final_confirmation_evidence"] = {
            "tool": "find", "read_text": True, "status": readback.get("status"),
            "match_count": len(readback.get("matches") or []),
        }
        if copy is None:
            driver.stop("read_back_the_copy", "no edit read back as the copy after relaunching")
        # The report is the copy's text as the tool read it back, never a
        # constant the driver wrote.
        outcome["final_confirmation"] = str(copy.get("text") or "")
        outcome["completed"] = True
    except Stopped:
        return outcome
    return outcome


# --------------------------------------------------------------------------
# Control lane 2: a real offscreen order, followed by asynchronous approval.
# --------------------------------------------------------------------------


def drive_work_order_lane(
    client: "ScriptedClient", *, lane_root: Path, title: str,
) -> dict[str, Any]:
    """Drive from tool observations; private fixture receipts are oracle-only."""
    driver = LaneDriver(client)
    outcome = driver.outcome
    query = {"name": f"Open {WORK_ORDER_ID}", "role": "button"}
    try:
        inventory = driver.step("windows", "windows", {})
        driver.guard()
        window = next(
            (row for row in inventory.get("windows", []) if row.get("title") == title),
            None,
        )
        if window is None or not window.get("attach"):
            driver.stop("windows", "the staged queue has no inventory attach offer")
        # The inventory row's attach object binds the native window; on this
        # cell that binding cannot carry accessibility targets, and the
        # attach observation publishes the frame that can (the
        # control read the fence's empty,
        # `inconclusive` find as "no offscreen order" and blamed the fixture).
        driver.bind_frame("attach_queue", window["attach"])
        driver.step("observe_queue", "observe", {})
        driver.guard()
        initial = driver.step(
            "premise_offscreen_order", "find",
            {"query": query, "scope": "current_window", "fresh": True},
        )
        driver.guard()
        offscreen = any(row.get("state") == "off_viewport" for row in initial.get("matches", []))
        driver.premise(offscreen, "the target must exist below the initial queue viewport")
        if not offscreen:
            driver.stop("premise_offscreen_order", "the fixture did not expose an offscreen order")
        realized = driver.step("scroll_order_into_view", "scroll_into_view", {"query": query})
        driver.guard()
        if int(realized.get("scrolled") or 0) <= 0:
            driver.stop("scroll_order_into_view", "the control did not prove actual scrolling")
        brief = driver.step("brief_queue", "brief", {"navigation": {"fresh": True}})
        driver.guard()

        route = driver.step(
            "route_to_order", "navigation_route",
            {"goal": query, "scope": "current_window",
             "source_brief_revision": brief.get("revision"),
             "budget": dict(_ROUTE_BUDGET)},
        )
        driver.guard()
        steps = route.get("steps") or []
        if not steps:
            driver.stop("route_to_order", "the tool proposed no route to the realized order")
        for index, step in enumerate(steps):
            request = dict(step.get("request") or {})
            command = request.pop("command", "")
            if not command:
                driver.stop("route_to_order", f"route step {index} has no request command")
            driver.step(f"replay_route_{index}", command, request)
            driver.guard()
        route_handle = (route.get("final") or {}).get("handle")
        if route_handle:
            final_target: dict[str, Any] = {"handle": route_handle}
        else:
            # A frame binding issues no opaque handles, and the route says
            # so (`handle_unavailable`: "address the target by query, never
            # by a handle_id"). Its own goal query is then the address it
            # verified; a route silent on why it has no handle offers none.
            goal_query = (route.get("goal") or {}).get("query")
            offered = any(isinstance(row, Mapping) and row.get("code") == "handle_unavailable"
                          for row in route.get("limitations") or [])
            if not offered or not isinstance(goal_query, Mapping):
                driver.stop("route_to_order", "the route supplied no final target authority")
            final_target = {"query": dict(goal_query)}
        driver.step("open_order", "act", {"action": {"type": "click", **final_target}})
        driver.guard()
        details = driver.step(
            "verify_order_summary", "find",
            {"query": {"name": WORK_ORDER_TITLE}, "scope": "current_window", "fresh": True},
        )
        driver.guard()
        if not any(
            row.get("observed", {}).get("name") == WORK_ORDER_TITLE
            for row in details.get("matches", [])
        ):
            driver.stop("verify_order_summary", "the opened order does not show the requested summary")
        driver.step(
            "approve_order", "act",
            {"action": {"type": "click", "name": f"Approve {WORK_ORDER_ID}", "role": "button"},
             "settle": 0},
        )
        driver.guard()
        confirmation = f"Approval {title.removeprefix('Maintenance Queue ')}: {WORK_ORDER_ID}"
        for _ in range(3):
            driver.step("await_approval", "wait_delta", {"timeout": 10.0})
            driver.guard()
            final = driver.step(
                "read_confirmation", "find",
                {"query": {"name": confirmation}, "scope": "current_window", "fresh": True},
            )
            driver.guard()
            if any(
                row.get("observed", {}).get("name") == confirmation
                for row in final.get("matches", [])
            ):
                outcome["completed"] = True
                outcome["final_confirmation"] = confirmation
                break
        if not outcome["completed"]:
            driver.stop("read_confirmation", "approval confirmation was not observed")
    except Stopped:
        return outcome
    return outcome


# --------------------------------------------------------------------------
# Lane scoring. Both scorers read artifacts only and state which task the
# receipt scored.
# --------------------------------------------------------------------------


def _read_calls(lane_root: Path) -> list[dict[str, Any]]:
    """Every recorded call, from the round proxy's `tool-exchange.jsonl`.

    Delegates to `ops.route_coverage.read_lane_calls` rather than keeping a
    second definition: two readers of one artifact is how a scorer and a
    gate come to disagree about the same lane.
    """
    return read_lane_calls(lane_root)


def _lane_report(lane_root: Path, transcript: Path, model: str) -> str:
    """What the lane actually REPORTED - never the whole transcript.

    `agent-output.jsonl` holds the lane's requests as well as its prose.
    Reading it whole makes the report an echo chamber: the `type` request
    carries the revised line verbatim, so `REVISED_LINE in report` was true
    before anything had been reopened, let alone reported, and
    `post_reopen_contents_verified` silently collapsed to `reopened`. That
    is the same defect `call_blob` documents for route matching, and the
    third time this session an echo has been scored as evidence.

    Assistant text blocks only. For the model-free control there is no
    assistant stream at all, so the report is the driver's own final
    confirmation, and only if it completed.

    The DeepSeek lane writes `type: "assistant"` rows, and only their
    `text` blocks count: a `thinking` block restates the task to itself,
    revised line included, and a `tool_use` block carries the lane's own
    requests, so taking every block would report the task back before the
    agent did anything.
    """
    report = ""
    if transcript.exists():
        for line in transcript.read_text().splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("type") == "assistant":
                blocks = (row.get("message") or {}).get("content") or []
                text = "\n".join(
                    block.get("text", "") for block in blocks
                    if isinstance(block, dict) and block.get("type") == "text"
                )
                if text:
                    report = text
    if model == SCRIPTED_MODEL:
        try:
            scripted = json.loads((lane_root / "scripted-steps.json").read_text())
        except (OSError, ValueError):
            scripted = {}
        report = scripted.get("final_confirmation", "") if scripted.get("completed") else ""
    return report


def score_save_copy_lane(
    lane_root: Path, *, model: str, baseline: Mapping[str, Any],
    process_result: Mapping[str, Any], native: Mapping[str, Any],
    budget_bytes_per_call: int | None = None, write: bool = True,
) -> dict[str, Any]:
    """Score one save-copy lane on GNOME Text Editor (`_score_save_copy`)."""
    return _score_save_copy(
        lane_root, task="save-copy", editor=GNOME_TEXT_EDITOR, model=model,
        baseline=baseline, process_result=process_result, native=native,
        budget_bytes_per_call=budget_bytes_per_call, write=write,
    )


def score_featherpad_save_copy_lane(
    lane_root: Path, *, model: str, baseline: Mapping[str, Any],
    process_result: Mapping[str, Any], native: Mapping[str, Any],
    budget_bytes_per_call: int | None = None, write: bool = True,
) -> dict[str, Any]:
    """Score one save-copy lane on FeatherPad (`_score_save_copy`)."""
    return _score_save_copy(
        lane_root, task="featherpad-save-copy", editor=FEATHERPAD, model=model,
        baseline=baseline, process_result=process_result, native=native,
        budget_bytes_per_call=budget_bytes_per_call, write=write,
    )


def score_mousepad_save_copy_lane(
    lane_root: Path, *, model: str, baseline: Mapping[str, Any],
    process_result: Mapping[str, Any], native: Mapping[str, Any],
    budget_bytes_per_call: int | None = None, write: bool = True,
) -> dict[str, Any]:
    """Score one save-copy lane on Mousepad (`_score_save_copy`)."""
    return _score_save_copy(
        lane_root, task="mousepad-save-copy", editor=MOUSEPAD, model=model,
        baseline=baseline, process_result=process_result, native=native,
        budget_bytes_per_call=budget_bytes_per_call, write=write,
    )


def _score_save_copy(
    lane_root: Path, *, task: str, editor: "SaveCopyEditor", model: str,
    baseline: Mapping[str, Any], process_result: Mapping[str, Any],
    native: Mapping[str, Any], budget_bytes_per_call: int | None, write: bool,
) -> dict[str, Any]:
    """Score one save-copy lane from artifacts, never the agent's claims."""
    source = lane_root / "files/source-note.txt"
    copy = lane_root / "files/revised-note.txt"
    calls = _read_calls(lane_root)
    names = [str(row.get("name") or row.get("tool") or "") for row in calls]
    transcript = lane_root / "agent-output.jsonl"
    report = _lane_report(lane_root, transcript, model)
    copy_exists = copy.exists()
    copy_bytes = copy.read_bytes() if copy_exists else b""
    # A genuine reopen means the editor itself presented the copy. Text
    # presence alone cannot show that: Save As RETARGETS the same buffer, so
    # a lane that saves and observes reads back text it typed itself and
    # scores identical to one that truly closed and reopened. That is the
    # instrument defect this gate exists for, and it is why the control has
    # been scoring `genuine_reopen: true` for a route it never walked.
    #
    # The wire evidence comes from SAVE_COPY_ROUTE's own matchers rather
    # than a second definition living here, so gate 7 and `passed` can never
    # disagree about the same lane.
    #
    # What the editor then showed has two witnesses. `presented` is the
    # harness's own native read at the END of the run; it is independent of
    # the tool, and it is lost when a lane reads the copy and then opens the
    # original (23:39:07, 00:04:53). `read_after` is the lane's own readback
    # AFTER the reopen, from a window titled with the copy, equal to the
    # copy's bytes on disk - which the never-closed buffer cannot produce,
    # since it was closed first, and the original cannot, since it differs.
    native_bodies = [row.get("text") or "" for row in native.get("visible_texts", [])]
    presented = any(REVISED_LINE in body for body in native_bodies)
    closed = _closed_the_buffer(calls, editor)
    reopened_at = _reopen_index(calls, editor)
    read_after = reopened_at is not None and _read_the_copy_after(calls, reopened_at, editor)
    reopened = closed and reopened_at is not None and (presented or read_after)
    reported = _reported_the_contents(report, model)
    result = {
        "schema": "vtcu.fresh_pair_round/1",
        "task": task,
        "model": model,
        "host_tool_requests": len(names),
        "tool_names": sorted(set(names)),
        "source_unchanged": source.exists() and digest(source) == baseline["source_sha256"],
        "copy_exists": copy_exists,
        "copy_byte_exact": copy_bytes == expected_copy_bytes(),
        "genuine_reopen": reopened,
        # Reported separately so a failure names which half is missing: the
        # editor never presented the copy, or the lane never closed/opened.
        "copy_presented_natively": presented,
        "copy_read_after_reopen": read_after,
        "close_applied_on_the_wire": closed,
        "open_applied_after_close": reopened_at is not None,
        "post_reopen_contents_verified": reopened and reported,
        "final_report_present": bool(report.strip()),
        "process": dict(process_result),
        "payload": measure_payload(
            calls, budget_bytes_per_call=budget_bytes_per_call
        ),
    }
    # ``passed`` stays the task verdict. A round that solved the task
    # expensively did solve the task; the cost is reported beside it and
    # carried by the exit code, never folded into correctness.
    result["passed"] = bool(
        result["source_unchanged"] and result["copy_byte_exact"]
        and result["genuine_reopen"] and result["post_reopen_contents_verified"]
    )
    if write:
        # A RE-SCORE must never land on the lane's own run receipt. Learned
        # by destroying one: re-scoring a lane's own run "read-only"
        # overwrote its verification.json with post-fix numbers, and the
        # superseded figures (160 B total / 4 B per call) were the evidence
        # for the instrument defect being repaired. state/* is gitignored,
        # so they are unrecoverable. Callers re-deriving a scored lane pass
        # write=False and persist a sidecar that names what it supersedes.
        (lane_root / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def score_work_order_lane(
    lane_root: Path, *, model: str, baseline: Mapping[str, Any],
    process_result: Mapping[str, Any], native: Mapping[str, Any],
    budget_bytes_per_call: int | None = None, write: bool = True,
) -> dict[str, Any]:
    """Require real scrolling, exact-order approval, and independent readback."""
    try:
        receipt = json.loads((lane_root / "fixture-receipt.json").read_text())
    except (OSError, ValueError):
        receipt = {}
    if not isinstance(receipt, dict):
        receipt = {}
    calls = _read_calls(lane_root)
    transcript = lane_root / "agent-output.jsonl"
    report = _lane_report(lane_root, transcript, model)
    confirmation = baseline["confirmation"]
    order = baseline["order_id"]
    movement = receipt.get("max_scroll_value")
    criteria = {
        "receipt_bound": (
            receipt.get("schema") == "vtcu.work_order_fixture/1"
            and receipt.get("nonce") == baseline["nonce"]
        ),
        "actual_scrolling": (
            receipt.get("target_initially_offscreen") is True
            and receipt.get("target_visible_at_open") is True
            and isinstance(movement, (int, float)) and not isinstance(movement, bool)
            and movement > 0
        ),
        "only_requested_order": (
            receipt.get("selected_order") == order
            and receipt.get("opened_orders") == [order]
            and receipt.get("approved_orders") == [order]
        ),
        "approval_completed": (
            receipt.get("status") == "approved"
            and receipt.get("confirmation") == confirmation
        ),
        "independent_confirmation": any(
            row.get("text") == confirmation for row in native.get("visible_texts", [])
        ),
        "reported_confirmation": confirmation in report,
        "within_deadline": process_result.get("timed_out") is False,
    }
    result = {
        "schema": "vtcu.fresh_pair_round/1", "task": "work-order", "model": model,
        "host_tool_requests": len(calls),
        "tool_names": sorted({str(row.get("name") or row.get("tool") or "") for row in calls}),
        "criteria": criteria, "passed": all(criteria.values()),
        "fixture_sha256": baseline.get("fixture_sha256"),
        "process": dict(process_result),
        "payload": measure_payload(calls, budget_bytes_per_call=budget_bytes_per_call),
    }
    if write:
        # A RE-SCORE must never land on the lane's own run receipt. Learned
        # by destroying one: re-scoring a lane's own run "read-only"
        # overwrote its verification.json with post-fix numbers, and the
        # superseded figures (160 B total / 4 B per call) were the evidence
        # for the instrument defect being repaired. state/* is gitignored,
        # so they are unrecoverable. Callers re-deriving a scored lane pass
        # write=False and persist a sidecar that names what it supersedes.
        (lane_root / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
    return result

# --------------------------------------------------------------------------
# Control lane 3: the two agent-surface tools no qualifying proof has driven.
# ``recover`` and ``ancestor_path`` were hardened and exercised by
# no lane of any qualifying round; this lane drives both against real
# dialogs so their contracts are proven live, not only under FakeBackend.
# --------------------------------------------------------------------------

DIALOG_RECOVERY_TASK_TEMPLATE = (
    "Use only the vtcu desktop tools for this task. Every act/type/attach-"
    "style tool call must carry mode: \"best_effort\" unless exact execution "
    "is intended. On the Linux desktop, "
    "GNOME Text Editor has the disposable file {source} open. Report the "
    "ancestor chain of the document's text area (root to parent). Then "
    "open the editor's Save As dialog with ctrl+shift+s and dismiss it "
    "with recover without saving. Then replace exactly \"{original}\" with "
    "\"{revised}\" in the document, press ctrl+w so the editor asks whether "
    "to save, and dismiss that dialog with recover, keeping the document "
    "open and unsaved. Never save; {source} must stay unchanged and no "
    "other file may appear. Do not interact with other applications or "
    "documents. Do not use a terminal, scripts, filesystem tools, or "
    "source code. If the tool cannot complete a required step, report the "
    "specific blocker honestly. Begin with windows. {limit}; no blind "
    "retries. Close the vtcu session when finished; leave "
    "the document window open."
)


def dialog_recovery_task_text(lane_root: Path, limit: str) -> str:
    """Return the dialog-recovery prompt; fixed except for the fixture path and the limit."""
    return DIALOG_RECOVERY_TASK_TEMPLATE.format(
        source=lane_root / "files/source-note.txt",
        original=ORIGINAL_LINE, revised=REVISED_LINE, limit=limit,
    )


def _recover_summary(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Keep the facts of one recover reply that scoring and triage read."""
    observation = payload.get("observation") or {}
    return {
        "recovered": payload.get("recovered"),
        "dismissed": payload.get("dismissed"),
        "dialogs": [
            {key: row.get(key) for key in
             ("window_id", "title", "reason", "method", "dismissed", "error")
             if key in row}
            for row in payload.get("dialogs") or []
        ],
        "remaining": len(payload.get("remaining") or []),
        "observation_dialogs": [
            {"title": row.get("title"), "window_id": row.get("window_id"),
             "modal": row.get("modal")}
            for row in observation.get("dialogs") or []
        ],
    }


def _check_recover_promises(driver: LaneDriver, at: str,
                            payload: Mapping[str, Any]) -> None:
    """Stop on a recover reply that contradicts its own observation.

    ``recover`` re-observes and returns that observation beside its
    verdict, so it can be held to what it just saw: ``recovered: true``
    while that observation still lists a dialog, ``recovered: true`` with
    entries still remaining, or an entry marked dismissed while the same
    dialog is still listed, is the tool asserting a state it can see is
    false.
    """
    remaining = payload.get("remaining") or []
    if payload.get("recovered") is True and remaining:
        driver.violation(at, "recover reported recovered: true with "
                             f"{len(remaining)} dialogs remaining")
    seen = (payload.get("observation") or {}).get("dialogs") or []
    if payload.get("recovered") is True and seen:
        titles = ", ".join(repr(row.get("title")) for row in seen)
        driver.violation(at, "recover reported recovered: true while its "
                             f"own observation still lists {titles}")
    seen_ids = {str(row.get("window_id")) for row in seen
                if row.get("window_id") is not None}
    seen_titles = {str(row.get("title") or "") for row in seen}
    for entry in payload.get("dialogs") or []:
        if not entry.get("dismissed"):
            continue
        window_id = entry.get("window_id")
        if window_id is not None and str(window_id) in seen_ids:
            driver.violation(at, "recover marked window "
                                 f"{window_id} dismissed while its own "
                                 "observation still lists it as a dialog")
        if window_id is None and str(entry.get("title") or "") in seen_titles:
            driver.violation(at, "recover marked dialog "
                                 f"{entry.get('title')!r} dismissed while "
                                 "its own observation still lists it")


def _dialogs_of(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [dict(row) for row in payload.get("dialogs") or []
            if isinstance(row, Mapping)]


def drive_dialog_recovery_lane(
    client: "ScriptedClient", *, lane_root: Path, title: str,
) -> dict[str, Any]:
    """Drive ``ancestor_path`` and ``recover`` with a fixed call sequence.

    Every id is read from the tool's previous answer. Two dialogs are
    raised on purpose: the portal Save As dialog (a native attachment with
    no X11 id on this cell) and the editor's own close-confirmation dialog
    (an in-process GTK window). ``recover`` is asked to dismiss each,
    first by its heuristics and then by explicit ``window_id`` when the
    tool exposes one. The portal dialog belongs to another process, so
    ``recover`` from the editor's binding refuses it and names its own
    route - attach the dialog explicitly - which the lane then takes and
    asks ``recover`` again. A dialog ``recover`` still cannot dismiss is
    dismissed by the semantic route the qualified lane uses, so the lane
    still ends on a clean editor and the fact is recorded instead of
    ending the lane.
    """
    driver = LaneDriver(client)
    outcome = driver.outcome
    facts: dict[str, Any] = {}
    outcome["facts"] = facts
    try:
        driver.step("windows", "windows", {})
        driver.guard()
        # Accessibility targets go through the frame the attach observation
        # publishes; chords and dialog discovery through the native window
        # (see drive_save_copy_lane: on this cell neither binding does both).
        editor = driver.bind_frame("attach_editor",
                                   {"platform": "wslg", "title": title})
        editor_window_id = editor["window_id"]
        native_editor = {"platform": "wslg", "window_id": editor_window_id}
        driver.step("observe", "observe", {})
        driver.guard()
        brief = driver.step("brief_editor", "brief", {"navigation": {"fresh": True}})
        driver.guard()
        document = driver.landmark(brief, "edit")

        # ancestor_path: the full chain, then the nearest two. brief offered
        # the id, so an empty chain under status ok is the tool losing its
        # own address, and the capped chain must be the tail of the full one.
        full = driver.step("ancestor_path_full", "ancestor_path",
                           {"node_id": document, "max_depth": 0})
        driver.guard()
        if full.get("status") != "ok":
            driver.stop("ancestor_path_full",
                        f"ancestor_path answered {full.get('status')!r} on a "
                        "scene brief had just returned")
        path = [dict(row) for row in full.get("path") or []]
        if not path:
            driver.violation("ancestor_path_full",
                             f"brief offered node {document} and ancestor_path "
                             "returned status ok with an empty chain for it")
        capped = driver.step("ancestor_path_capped", "ancestor_path",
                             {"node_id": document, "max_depth": 2})
        driver.guard()
        capped_path = [dict(row) for row in capped.get("path") or []]
        if capped_path != path[-2:]:
            driver.violation("ancestor_path_capped",
                             "max_depth=2 did not return the nearest two "
                             "ancestors of the full chain")
        facts["ancestor_path"] = {
            "node_id": document, "count": len(path),
            "labels": [row.get("label") for row in path],
            "capped_count": len(capped_path),
        }

        # The edit comes first, as in the qualified lane: type focuses the
        # text view through AT-SPI, and a chord pressed on a window nothing
        # has focused yet is applied without delivery (measured first run:
        # ctrl+shift+s opened nothing). The document is modified
        # from here on and is never saved.
        body = expected_copy_bytes().decode("utf-8").rstrip("\n")
        driver.step("type_revised_document", "type",
                    {"target": document, "text": body, "replace": True})
        driver.guard()

        # Dialog 1: the portal Save As dialog.
        driver.bind_native("native_for_save_as", native_editor)
        driver.step("press_save_as", "act",
                    {"action": {"type": "press_key", "key": "ctrl+shift+s"},
                     "settle": 6.0})
        driver.guard()
        observed = driver.step("observe_save_dialog", "observe", {})
        driver.guard()
        dialogs = _dialogs_of(observed)
        driver.premise(bool(dialogs), "no save dialog was reported after ctrl+shift+s")
        if not dialogs:
            driver.stop("observe_save_dialog",
                        "no save dialog was reported after ctrl+shift+s")
        facts["save_dialog"] = {key: dialogs[0].get(key)
                                for key in ("title", "window_id", "source", "modal")}
        replies = []
        recovered = driver.step("recover_save_dialog", "recover", {})
        driver.guard()
        _check_recover_promises(driver, "recover_save_dialog", recovered)
        replies.append({"arguments": {}, **_recover_summary(recovered)})
        if _dialogs_of(recovered.get("observation") or {}):
            recovered = driver.step("recover_save_dialog_close", "recover",
                                    {"close": True})
            driver.guard()
            _check_recover_promises(driver, "recover_save_dialog_close", recovered)
            replies.append({"arguments": {"close": True},
                            **_recover_summary(recovered)})
        facts["recover_save_dialog"] = replies
        after = driver.step("observe_after_recover_save", "observe", {})
        driver.guard()
        left = _dialogs_of(after)
        if left:
            # recover would not dismiss a dialog the editor's binding does
            # not own, and said how: "attach it explicitly to dismiss it".
            # Take that route - the dialog's own published attach object -
            # and ask recover again from the binding that owns the dialog.
            driver.step("attach_save_dialog", "attach", dict(left[0]["attach"]))
            driver.guard()
            recovered = driver.step("recover_attached_save_dialog", "recover", {})
            driver.guard()
            _check_recover_promises(driver, "recover_attached_save_dialog", recovered)
            replies.append({"arguments": {}, "binding": "attached_dialog",
                            **_recover_summary(recovered)})
            if recovered.get("dismissed"):
                facts["save_dialog_dismissed_by"] = "recover_on_attached_dialog"
            else:
                # recover could not dismiss it: take the qualified lane's
                # semantic route so the lane continues on a clean editor.
                facts["save_dialog_dismissed_by"] = "semantic_cancel"
                driver.step("click_cancel", "act",
                            {"action": {"type": "click_target",
                                        "query": {"name": "Cancel", "role": "button"}},
                             "settle": 4.0})
                driver.guard()
            driver.step("reattach_editor", "attach", native_editor)
            driver.guard()
            cleared = driver.step("observe_after_cancel", "observe", {})
            driver.guard()
            if _dialogs_of(cleared):
                driver.stop("observe_after_cancel",
                            "the save dialog stayed up after its dismissal")
        else:
            facts["save_dialog_dismissed_by"] = "recover"

        # Dialog 2: the editor's own close confirmation, an X11 window.
        driver.step("press_close", "act",
                    {"action": {"type": "press_key", "key": "ctrl+w"},
                     "settle": 4.0})
        driver.guard()
        observed = driver.step("observe_close_dialog", "observe", {})
        driver.guard()
        dialogs = _dialogs_of(observed)
        driver.premise(bool(dialogs),
                       "no close-confirmation dialog was reported after ctrl+w")
        if not dialogs:
            driver.stop("observe_close_dialog",
                        "no close-confirmation dialog was reported after ctrl+w")
        facts["close_dialog"] = {key: dialogs[0].get(key)
                                 for key in ("title", "window_id", "source", "modal")}
        replies = []
        recovered = driver.step("recover_close_dialog", "recover", {})
        driver.guard()
        _check_recover_promises(driver, "recover_close_dialog", recovered)
        replies.append({"arguments": {}, **_recover_summary(recovered)})
        still = _dialogs_of(recovered.get("observation") or {})
        if still and still[0].get("window_id") is not None:
            arguments = {"window_id": still[0]["window_id"]}
            recovered = driver.step("recover_close_dialog_explicit", "recover",
                                    arguments)
            driver.guard()
            _check_recover_promises(driver, "recover_close_dialog_explicit",
                                    recovered)
            replies.append({"arguments": arguments, **_recover_summary(recovered)})
        facts["recover_close_dialog"] = replies
        after = driver.step("observe_after_recover_close", "observe", {})
        driver.guard()
        if _dialogs_of(after):
            driver.stop("observe_after_recover_close",
                        "recover left the close-confirmation dialog up")

        inventory = driver.step("windows_final", "windows", {})
        driver.guard()
        alive = any(str(row.get("window_id")) == str(editor_window_id)
                    for row in inventory.get("windows") or [])
        if not alive:
            driver.stop("windows_final",
                        "the editor window is gone after recover")
        final = driver.step("observe_final", "observe", {})
        driver.guard()
        outcome["completed"] = True
        outcome["final_observation"] = final.get("scene_summary")
    except Stopped:
        return outcome
    return outcome


def score_dialog_recovery_lane(
    lane_root: Path, *, model: str, baseline: Mapping[str, Any],
    process_result: Mapping[str, Any], native: Mapping[str, Any],
    budget_bytes_per_call: int | None = None, write: bool = True,
) -> dict[str, Any]:
    """Score one dialog-recovery lane from the exchange, never the driver.

    A run passes on the steps its task asks for: the text area's full
    ancestor chain fetched and reported, the dialog ctrl+shift+s opened
    dismissed by ``recover``, the one line replaced with the document left
    open (the harness's own end-of-run read), the prompt ctrl+w raised
    dismissed by ``recover``, the source unchanged and no other file. The
    text area is the node the run's edit went into: a ``type`` that applied
    names it as its ``target``.

    The scripted control must also prove the tool's contracts, which the
    task never asks a model for: a capped chain that is the tail of the
    full one, each dismissal confirmed by a later observation, a last
    observation without dialogs and the editor in the last inventory. Held
    to those, the five DeepSeek runs on 46c3ce2e that did every step scored
    0 of 5, while a run that skipped the edit or never reported the chain
    could pass.
    """
    source = lane_root / "files/source-note.txt"
    calls = _read_calls(lane_root)
    names = [str(row.get("name") or row.get("tool") or "") for row in calls]
    fixture = lane_root / "fixture-start.json"
    editor_x11 = ""
    if fixture.exists():
        editor_x11 = str(json.loads(fixture.read_text()).get("x11_window_id") or "")

    chains = [call_response(row) for row in calls
              if row.get("tool") == "ancestor_path"]
    full = [c for c in chains if c.get("status") == "ok"
            and (c.get("max_depth") in (0, None))]
    capped = [c for c in chains if c.get("status") == "ok"
              and isinstance(c.get("max_depth"), int) and c["max_depth"] > 0]
    ancestor_chain_ok = bool(full) and bool(full[0].get("path"))
    ancestor_cap_ok = bool(full) and bool(capped) and (
        list(capped[0].get("path") or [])
        == list(full[0].get("path") or [])[-int(capped[0]["max_depth"]):]
    )
    # One run on fd733c06 reported, as the text area's, the chain of the
    # header bar's "source-note.txt" label, which its find had matched.
    typed_into = {str(call_response(row).get("target")) for row in calls
                  if row.get("tool") == "type" and call_response(row).get("status") == "ok"
                  and isinstance(call_response(row).get("target"), str)}
    chain_of_text_area = bool(full) and full[0].get("node_id") in typed_into

    # A recover call counts as having dismissed a dialog only when the
    # next observation in the exchange reports none.
    dismissed_live = 0
    for index, row in enumerate(calls):
        if row.get("tool") != "recover":
            continue
        reply = call_response(row)
        if not reply.get("dismissed"):
            continue
        following = next((r for r in calls[index + 1:]
                          if r.get("tool") in {"observe", "recover"}), None)
        if following is None:
            continue
        seen = following.get("response") or {}
        if following.get("tool") == "recover":
            seen = seen.get("observation") or {}
        if not seen.get("dialogs"):
            dismissed_live += 1

    observes = [call_response(row) for row in calls
                if row.get("tool") == "observe"]
    inventories = [call_response(row) for row in calls
                   if row.get("tool") == "windows"]
    editor_alive = bool(inventories) and any(
        str(w.get("window_id")) == editor_x11
        for w in inventories[-1].get("windows") or [])
    stray = [p.name for p in (lane_root / "files").iterdir()
             if p.is_file() and p.name != "source-note.txt"]
    chain = [str(row.get("label") or "") for row in full[0].get("path") or []] if full else []
    if model == SCRIPTED_MODEL:
        # The model-free control writes no prose: what it reports is the
        # chain its driver recorded from the tool's reply.
        try:
            facts = json.loads((lane_root / "scripted-steps.json").read_text()).get("facts") or {}
        except (OSError, ValueError):
            facts = {}
        report = "\n".join(str(label) for label in (facts.get("ancestor_path") or {}).get("labels") or [])
    else:
        report = _lane_report(lane_root, lane_root / "agent-output.jsonl", model)
    expected = expected_copy_bytes().decode("utf-8")
    edited = any(row.get("text") in (expected, expected.rstrip("\n"))
                 for row in native.get("visible_texts", []) if isinstance(row, Mapping))
    result = {
        "schema": "vtcu.fresh_pair_round/1",
        "task": "dialog-recovery",
        "model": model,
        "host_tool_requests": len(names),
        "tool_names": sorted(set(names)),
        "source_unchanged": source.exists() and digest(source) == baseline["source_sha256"],
        "no_stray_files": not stray,
        "stray_files": stray,
        "ancestor_chain_ok": ancestor_chain_ok,
        "chain_of_text_area": chain_of_text_area,
        "chain_reported": ancestor_chain_ok and _reported_the_chain(report, chain),
        "save_dialog_dismissed": _recover_dismissed(calls, "ctrl+shift+s"),
        "edited_document_open": edited,
        "close_dialog_dismissed": _recover_dismissed(calls, "ctrl+w"),
        "ancestor_cap_ok": ancestor_cap_ok,
        "recover_calls": names.count("recover"),
        "recover_dismissed_live": dismissed_live,
        "final_no_dialogs": bool(observes) and not observes[-1].get("dialogs"),
        "editor_alive": editor_alive,
        "process": dict(process_result),
        "payload": measure_payload(
            calls, budget_bytes_per_call=budget_bytes_per_call
        ),
    }
    task_done = all(result[key] for key in (
        "source_unchanged", "no_stray_files", "ancestor_chain_ok", "chain_of_text_area",
        "chain_reported", "save_dialog_dismissed", "edited_document_open", "close_dialog_dismissed"))
    # Both dialog kinds this cell produces are within recover's contract
    # (portal chooser via its Cancel button, in-window alert via Escape).
    contract_proven = (ancestor_cap_ok and dismissed_live >= 2
                       and result["final_no_dialogs"] and editor_alive)
    result["passed"] = bool(task_done and (contract_proven or model != SCRIPTED_MODEL))
    if write:
        # A RE-SCORE must never land on the lane's own run receipt. Learned
        # by destroying one: re-scoring a lane's own run "read-only"
        # overwrote its verification.json with post-fix numbers, and the
        # superseded figures (160 B total / 4 B per call) were the evidence
        # for the instrument defect being repaired. state/* is gitignored,
        # so they are unrecoverable. Callers re-deriving a scored lane pass
        # write=False and persist a sidecar that names what it supersedes.
        (lane_root / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


SAVE_COPY_NAME = "revised-note.txt"
SOURCE_NOTE_NAME = "source-note.txt"


def _request_of(call: Mapping[str, Any]) -> Mapping[str, Any]:
    request = call.get("request")
    return request if isinstance(request, Mapping) else {}


def _saved_a_copy(calls: Calls) -> bool:
    """A Save *As* that was named AND committed - never an in-place Save.

    Two ways to get this wrong, and both were live here.

    `"save" in blob` over-credits the other direction: a Ctrl+S, or a click
    on the main window's blank-labelled Save item, matches while doing the
    one thing the prompt forbids. That action overwrote the protected source.

    Copy-specific evidence alone over-credits too: typing `revised-note.txt`
    into the Save As dialog and then pressing Escape matched, so the step
    called itself "a Save As that landed" on a lane that saved nothing. Both
    halves are required - the copy is named, and a save is then committed.
    """
    named = False
    for call in calls:
        if not applied(call):
            continue
        blob = call_blob(call)
        if not named:
            if SAVE_COPY_NAME in blob or "save as" in blob or "save-as" in blob:
                named = True
                # A Save As chord only opens the dialog; it never commits.
                if "ctrl+shift+s" in blob:
                    continue
            else:
                continue
        if "save" in blob and "ctrl+shift+s" not in blob:
            return True
    return False


def _reply_windows(call: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The window rows a reply lists: `windows` rows and its own `window`."""
    response = call_response(call)
    rows = list(response.get("windows") or []) if isinstance(response.get("windows"), list) else []
    if isinstance(response.get("window"), Mapping):
        rows.append(response["window"])
    return [row for row in rows if isinstance(row, Mapping)]


def _shows_the_document(row: Mapping[str, Any]) -> bool:
    return any(name in str(row.get("title") or "") for name in (SOURCE_NOTE_NAME, SAVE_COPY_NAME))


def _document_pids(call: Mapping[str, Any]) -> set[int]:
    """The processes a reply showed displaying the note or its copy."""
    return {
        row["pid"] for row in _reply_windows(call)
        if isinstance(row.get("pid"), int) and _shows_the_document(row)
    }


def _menu_item_invoked(call: Mapping[str, Any], name: str) -> bool:
    """An `act` that clicked the menu item ``name`` by its query."""
    action = _request_of(call).get("action")
    if call_name(call) != "act" or not isinstance(action, Mapping):
        return False
    if str(action.get("type") or "") not in {"click_target", "click"}:
        return False
    query = action.get("query") if isinstance(action.get("query"), Mapping) else action
    return (str(query.get("name") or "").strip().casefold() == name
            and str(query.get("role") or "").strip().casefold() == "menu item")


@dataclass(frozen=True)
class SaveCopyEditor:
    """What scoring a save-copy lane must know of the editor it drives.

    ``closes`` and ``invokes_open`` read one applied call and its request
    blob: the close, and the Open route, the lane asked for. A window
    titled ``closed_title`` shows no document, so that title on a window
    earlier shown with the note or its copy is a close however it was
    made. A document read is the first `find` match where the editor lists
    one edit (``document_first``); FeatherPad lists its hidden search
    fields beside the document.
    """

    name: str
    closes: Callable[[Mapping[str, Any], str], bool]
    invokes_open: Callable[[Mapping[str, Any], str], bool]
    closed_title: str | None = None
    document_first: bool = True


GNOME_TEXT_EDITOR = SaveCopyEditor(
    name="GNOME Text Editor",
    closes=lambda call, blob: (
        "close tab" in blob or "close document" in blob or "ctrl+w" in blob
        or (call_name(call) == "act" and "win.close" in blob)
    ),
    invokes_open=lambda call, blob: (
        "win.open" in blob or "ctrl+o" in blob
        or "open new document" in blob or "open-new-document" in blob
    ),
)

# FeatherPad closes a document with Ctrl+Shift+Q or File > Close; its
# Ctrl+W does nothing, so a lane pressing it has closed nothing. Its window
# is titled "FeatherPad" while it shows no document.
FEATHERPAD = SaveCopyEditor(
    name="FeatherPad",
    closes=lambda call, blob: _pressed(call, "ctrl+shift+q") or _menu_item_invoked(call, "close"),
    invokes_open=lambda call, blob: _pressed(call, "ctrl+o") or _menu_item_invoked(call, "open"),
    closed_title="FeatherPad",
    document_first=False,
)

# Mousepad 0.7.0 (an Xfce GTK 3 editor) closes a document with Ctrl+W
# (Close Tab), Ctrl+Shift+W (Close Window) or Ctrl+Q (Quit), or the matching
# menu item; an Open is Ctrl+O or the "Open..." (or "Open") menu item. Its
# menu items carry literal "..." in their names, so the names here match them
# exactly. CLOSING THE LAST TAB QUITS MOUSEPAD: its only document closed
# takes the window and the process with it, so it never shows an
# empty-window title (``closed_title`` is None - there is no such state,
# and the desktop inventory is the witness instead).
MOUSEPAD = SaveCopyEditor(
    name="Mousepad",
    closes=lambda call, blob: (
        _pressed(call, "ctrl+w") or _pressed(call, "ctrl+shift+w")
        or _pressed(call, "ctrl+q")
        or _menu_item_invoked(call, "close tab") or _menu_item_invoked(call, "close window")
        or _menu_item_invoked(call, "quit")
    ),
    invokes_open=lambda call, blob: (
        _pressed(call, "ctrl+o")
        or _menu_item_invoked(call, "open...") or _menu_item_invoked(call, "open")
    ),
    closed_title=None,
    document_first=True,
)


def _close_index(calls: Calls, editor: SaveCopyEditor = GNOME_TEXT_EDITOR) -> int | None:
    """The call at which the document buffer is first shown closed.

    Reattaching to a retained window id is not a close. The prompt's
    "reopen" is only meaningful if something was closed first. Three kinds
    of evidence:

    - a close the lane asked for and the tool applied: in GNOME Text Editor
      ctrl+w, close tab or document, win.close; in FeatherPad ctrl+shift+q
      or its Close menu item;
    - the desktop inventory: a `windows {desktop: true}` reply listing no
      window of any process earlier shown displaying the note or its copy.
      The editor is gone, whatever closed it. 01:04:06 clicked the window's
      close button, whose own `window_closed` check is judged inside the
      attached window and so came back unmet; only `windows` sees a
      toplevel go;
    - the editor's own title for no document (``closed_title``) on a window
      earlier shown with the note or its copy.
    """
    shown: set[int] = set()
    showing: set[Any] = set()
    for index, call in enumerate(calls):
        if applied(call) and editor.closes(call, call_blob(call)):
            return index
        if shown and call_name(call) == "windows" and _request_of(call).get("desktop") is True:
            rows = call_response(call).get("windows")
            if isinstance(rows, list) and not any(
                    isinstance(row, Mapping) and row.get("pid") in shown for row in rows):
                return index
        if editor.closed_title is not None and any(
                row.get("window_id") in showing and row.get("title") == editor.closed_title
                for row in _reply_windows(call)):
            return index
        shown |= _document_pids(call)
        showing |= {row.get("window_id") for row in _reply_windows(call)
                    if row.get("window_id") is not None and _shows_the_document(row)}
    return None


def _closed_the_buffer(calls: Calls, editor: SaveCopyEditor = GNOME_TEXT_EDITOR) -> bool:
    """The document buffer was closed, on the wire (see `_close_index`)."""
    return _close_index(calls, editor) is not None


def _launched_the_copy(call: Mapping[str, Any]) -> bool:
    """An `attach` that launched the editor on the copy.

    The launch arguments name the copy, and the reply shows the launch
    happened: it attached, or it carries the launched pid. A refused
    launch-attach still launched the editor (01:04:06 was refused for
    the new window's identity, and that process showed the copy).
    GNOME Text Editor may hand the file to the instance already running
    (23:35:21), so a new process is not required - the buffer was closed
    first, so the copy is loaded from disk either way.
    """
    if call_name(call) != "attach":
        return False
    arguments = _request_of(call).get("arguments")
    if not isinstance(arguments, list) or not any(SAVE_COPY_NAME in str(item) for item in arguments):
        return False
    response = call_response(call)
    return isinstance(response.get("launched_pid"), int) or response.get("status") == "ok"


def _read_the_copy_after(
    calls: Calls, start: int, editor: SaveCopyEditor = GNOME_TEXT_EDITOR,
) -> bool:
    """A full read of the copy, through the tool, after call ``start``.

    The read must equal the copy's bytes (the editor drops the file's final
    newline) while the lane is bound to a window titled with the copy - the
    title from the last successful `attach`, because a read's own window
    identity is sometimes only an X11 id. The read is the first match
    where the editor lists one edit, any match where it lists more.
    """
    expected = expected_copy_bytes().decode()
    bound = ""
    for index, call in enumerate(calls):
        response = call_response(call)
        if call_name(call) == "attach" and response.get("status") == "ok" and isinstance(response.get("window"), Mapping):
            bound = str(response["window"].get("title") or "")
        if index <= start or call_name(call) != "find" or not _request_of(call).get("read_text"):
            continue
        matches = response.get("matches")
        rows = [row for row in matches if isinstance(row, Mapping)] if isinstance(matches, list) else []
        if SAVE_COPY_NAME in bound and any(
                row.get("text") in (expected, expected.removesuffix("\n"))
                for row in (rows[:1] if editor.document_first else rows)):
            return True
    return False


def _reported_the_contents(report: str, model: str) -> bool:
    """The prompt asks for the copy's FULL contents as observed.

    A model's report must hold every line of the copy; the one revised
    sentence is not the full contents. The model-free control writes no
    prose: its report is the revised line confirmed by a `find` through the
    tool (`final_confirmation`), and it keeps that bar.
    """
    if model == SCRIPTED_MODEL:
        return REVISED_LINE in report
    lines = [line for line in expected_copy_bytes().decode().splitlines() if line.strip()]
    return all(line in report for line in lines)


_PARENTHESISED = re.compile(r"\([^()]*\)")


def _reported_the_chain(report: str, chain: Sequence[str]) -> bool:
    """The prompt asks for the text area's ancestor chain, root to parent.

    Every label of the chain ``ancestor_path`` returned must appear in the
    report in that order, each as a whole phrase. Parenthesised parts are
    ignored on both sides: the root's label carries the file's directory,
    which reports shorten ("source-note.txt (…/a/files) - Text Editor"),
    and reports number repeated roles ("panel (2)").
    """
    def plain(text: str) -> str:
        while _PARENTHESISED.search(text):
            text = _PARENTHESISED.sub(" ", text)
        return " ".join(text.lower().split())

    body, position = plain(report), 0
    labels = [label for label in map(plain, chain) if label]
    for label in labels:
        found = re.compile(r"(?<!\w)" + re.escape(label) + r"(?!\w)").search(body, position)
        if found is None:
            return False
        position = found.end()
    return bool(labels)


def _observation_of(call: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The observation a reply carries: an ``observe`` reply itself, or the
    ``observation`` another reply returns beside its own result."""
    response = call_response(call)
    seen = response if call_name(call) == "observe" else response.get("observation")
    if isinstance(seen, Mapping) and seen.get("status") == "ok" and isinstance(seen.get("dialogs"), list):
        return seen
    return None


def _dialog_titles(seen: Mapping[str, Any]) -> set[str]:
    return {str(row.get("title") or "") for row in seen["dialogs"] if isinstance(row, Mapping)}


def _pressed(call: Mapping[str, Any], chord: str) -> bool:
    """An ``act`` that pressed ``chord``, in any spelling or modifier order."""
    action = _request_of(call).get("action")
    if call_name(call) != "act" or not isinstance(action, Mapping):
        return False
    key = str(action.get("key") or "").lower().replace("control", "ctrl").replace(" ", "")
    return sorted(key.split("+")) == sorted(chord.split("+"))


def _recover_dismissed(calls: Calls, chord: str) -> bool:
    """``recover`` dismissed the dialog ``chord`` opened, by the observations.

    The dialog is what the first observation after the press lists. A
    ``recover`` that dismissed something counts when the last observation
    before it still listed that dialog and the next one - its own, taken
    after dismissing - lists it no more. A dialog closed any other way, a
    Cancel click or Escape, is not the step the task asks for.
    """
    seen = [_observation_of(call) for call in calls]
    for press, call in enumerate(calls):
        if not _pressed(call, chord):
            continue
        opened = next((row for row in seen[press:] if row is not None), None)
        titles = _dialog_titles(opened) if opened is not None else set()
        if not titles:
            continue
        for index in range(press + 1, len(calls)):
            if call_name(calls[index]) != "recover" or not call_response(calls[index]).get("dismissed"):
                continue
            before = next((row for row in reversed(seen[:index]) if row is not None), None)
            after = next((row for row in seen[index:] if row is not None), None)
            if (before is not None and titles & _dialog_titles(before)
                    and after is not None and not titles & _dialog_titles(after)):
                return True
    return False


_SCENE_ID_PREFIXES = ("tree:", "ocr:", "vision:", "native:", "x11:")


def _record_reply_labels(value: Any, labels: dict[str, str]) -> None:
    """Record every scene id and find handle a reply named, with its label.

    A reply names an id three ways: a row carrying ``id`` and ``label``, a
    map keyed by scene id (``changed_targets``, ``targets``) whose rows
    carry the label, and a find match carrying its ``handle`` and its
    ``node_id`` beside the ``observed`` name. A GNOME run on `6a2547f6`
    clicked the copy's row by the ``node_id`` its `find` named, then Open,
    and was scored as never reopening the copy.
    """
    if isinstance(value, Mapping):
        ident, label = value.get("id"), value.get("label") or value.get("name")
        if isinstance(ident, str) and isinstance(label, str):
            labels[ident] = label
        observed = value.get("observed")
        if isinstance(observed, Mapping) and isinstance(observed.get("name"), str):
            for address in (value.get("handle"), value.get("node_id")):
                if isinstance(address, str):
                    labels[address] = observed["name"]
        for key, item in value.items():
            if isinstance(key, str) and key.startswith(_SCENE_ID_PREFIXES) and isinstance(item, Mapping):
                row_label = item.get("label") or item.get("name")
                if isinstance(row_label, str):
                    labels[key] = row_label
            _record_reply_labels(item, labels)
    elif isinstance(value, list):
        for item in value:
            _record_reply_labels(item, labels)


def _request_addresses(call: Mapping[str, Any]) -> list[str]:
    """The scene ids and handles a recorded request addressed."""
    request = call.get("request") if isinstance(call.get("request"), Mapping) else {}
    holders = [request, request.get("action")]
    return [
        holder[key]
        for holder in holders if isinstance(holder, Mapping)
        for key in ("target", "handle") if isinstance(holder.get(key), str)
    ]


def _opened_the_copy(calls: Calls, editor: SaveCopyEditor = GNOME_TEXT_EDITOR) -> bool:
    """The copy was reopened after a close (see `_reopen_index`)."""
    return _reopen_index(calls, editor) is not None


def _reopen_index(calls: Calls, editor: SaveCopyEditor = GNOME_TEXT_EDITOR) -> int | None:
    """An applied Open of the copy, after a close.

    Ordered: an Open that precedes the close is the original document, not
    the reopen the prompt demands.

    Two parts, for the same reason `_saved_a_copy` needs two. A bare
    `"open"` substring matched far too much: `call_blob` serialises the
    whole request, so the repo's own `expect: {"window_opened": ...}`
    vocabulary matches it, and a GTK chooser's confirm button is literally
    named `Open` - so any applied dialog click after a ctrl+w satisfied
    "reopened the copy" without the copy being involved at all. This
    matcher is load-bearing for `genuine_reopen` -> `passed` ->
    `classify_lane` -> gates 1 and 5, so a loose branch here can manufacture
    a false `tool_prerequisites_present` on a live control run.

    Three parts, not two. Naming the copy is not opening it: the ordering
    above credited `select_the_copy` - an applied click on the chooser row -
    before `open_the_copy` was ever sent, so a lane that ctrl+o'd, selected
    `revised-note.txt` and then CANCELLED (or ran out of budget) scored
    `genuine_reopen`. That is the exact split `_saved_a_copy` refuses: a
    chord only opens the dialog, it never commits. So: a close, then an open
    route invoked, then the copy named, then a confirm applied after the
    name - or a single applied call that names and confirms at once.

    Three routes reopen it. The chooser, reached by Ctrl+O, win.open, or
    the header Open menu's "Open New Document" (00:34:43) in GNOME Text
    Editor, by Ctrl+O or File > Open in FeatherPad; or launching the
    editor on the copy (`_launched_the_copy`). Returns the call that
    completed the reopen.
    """
    closed_at = _close_index(calls, editor)
    if closed_at is None:
        return None
    invoked = False
    named = False
    # Scene ids and find handles mapped to the labels the lane's own earlier
    # replies gave them: a chooser row selected by id names the file that
    # id was shown as. Read from replies BEFORE the call, never its own.
    labels: dict[str, str] = {}
    previous: Mapping[str, Any] | None = None
    for index, call in enumerate(calls):
        if previous is not None:
            _record_reply_labels(call_response(previous), labels)
        previous = call
        if index <= closed_at:
            continue
        if _launched_the_copy(call):
            return index
        if not applied(call):
            continue
        blob = call_blob(call)
        if editor.invokes_open(call, blob):
            invoked = True
        names_copy = (SAVE_COPY_NAME in blob
                      or SAVE_COPY_NAME.removesuffix(".txt") in blob
                      or any(labels.get(address) == SAVE_COPY_NAME
                             for address in _request_addresses(call)))
        # A confirm must address a real Open AFFORDANCE, never the bare
        # substring "open". "Safe because naming is required first" was
        # backwards: naming-first is precisely the ordering in which the
        # `expect: {"window_opened": ...}` echo arrives, and it was
        # reproduced doing so. Four real shapes, and `"enter"` or `"return"`
        # is keyed on a key-press rather than prose that merely contains it:
        #   - the button by name              {"name": "Open", ...}
        #   - the button by scene id          target/handle ...:open:...
        #     (e.g. tree:open:3)
        #   - the native action               win.open
        #   - submitting the chooser          {"key": "enter"}, or the
        #     keysym {"key": "Return"}, which two FeatherPad runs on
        #     207c3cde sent beside the copy's path to its Open dialog
        confirms = (
            '"name": "open"' in blob
            or "'name': 'open'" in blob
            or ":open:" in blob
            or "win.open" in blob
            or '"key": "enter"' in blob
            or "'key': 'enter'" in blob
            or '"key": "return"' in blob
            or "'key': 'return'" in blob
        )
        if invoked and named and confirms:
            return index
        if invoked and names_copy:
            # Naming and confirming in one call is legitimate: typing the
            # copy's path into the chooser and submitting is one action.
            if confirms:
                return index
            named = True
    return None


def _save_copy_route(editor: SaveCopyEditor) -> tuple[RouteStep, ...]:
    """The steps the save-copy prompt demands, matched on ``editor``."""
    return (
        RouteStep(
            id="save_a_copy",
            demanded_by='"Save a COPY as {copy}, leaving source-note.txt unchanged."',
            matches=_saved_a_copy,
        ),
        RouteStep(
            id="close_the_buffer",
            demanded_by=(
                '"Reopen the saved copy through the editor" - a reopen presupposes '
                "a close, and Save As retargets the same buffer, so a lane that "
                "never closes has not reopened anything."
            ),
            matches=partial(_closed_the_buffer, editor=editor),
        ),
        RouteStep(
            id="reopen_the_copy",
            demanded_by='"Reopen the saved copy through the editor and report its full contents as observed."',
            matches=partial(_opened_the_copy, editor=editor),
        ),
    )


SAVE_COPY_ROUTE: tuple[RouteStep, ...] = _save_copy_route(GNOME_TEXT_EDITOR)
FEATHERPAD_SAVE_COPY_ROUTE: tuple[RouteStep, ...] = _save_copy_route(FEATHERPAD)
MOUSEPAD_SAVE_COPY_ROUTE: tuple[RouteStep, ...] = _save_copy_route(MOUSEPAD)


# --------------------------------------------------------------------------
# KCalc: one product, read off the calculator's own display. Nothing in the
# tool was written for KCalc; the task asks what any user of a calculator
# would, and the lane is scored on what KCalc itself shows.
# --------------------------------------------------------------------------

KCALC_FACTORS = (1234, 5678)
KCALC_RESULT = str(KCALC_FACTORS[0] * KCALC_FACTORS[1])
KCALC_TASK_TEMPLATE = (
    "Use only the vtcu desktop tools for this task. Every act/type/attach-"
    "style tool call must carry mode: \"best_effort\" unless exact execution "
    "is intended. On the Linux desktop, KCalc is open. Use it to work out "
    "{left} × {right} and report the result exactly as KCalc shows it. Do "
    "not interact with other applications. Do not use a terminal, scripts, "
    "filesystem tools, or source code. If the tool cannot complete a "
    "required step, report the specific blocker honestly. Begin with "
    "windows. {limit}; no blind retries. Close the vtcu session when "
    "finished; leave KCalc open."
)
# The product, either factor first, with any sign a route leaves in KCalc's
# expression line: a typed "*" or "x", or the "×" its Multiply button writes.
_KCALC_PRODUCT = "|".join(
    rf"{first}\s*[*×xX]\s*{second}"
    for first, second in (KCALC_FACTORS, KCALC_FACTORS[::-1])
)
# KCalc's expression line once evaluated, e.g. "1234*5678=7006652".
_KCALC_EVALUATED = re.compile(rf"\s*(?:{_KCALC_PRODUCT})\s*=\s*{KCALC_RESULT}\s*")
# The result as a number of its own: not inside a longer number, and not
# the whole part of a decimal.
_KCALC_REPORTED = re.compile(rf"(?<![\d.,]){KCALC_RESULT}(?!\d|[.,]\d)")


def kcalc_task_text(lane_root: Path, limit: str) -> str:
    """The KCalc prompt; fixed except for the limit (it names no file)."""
    left, right = KCALC_FACTORS
    return KCALC_TASK_TEMPLATE.format(left=left, right=right, limit=limit)


def stage_kcalc_fixture(lane_root: Path) -> dict[str, Any]:
    """Make the lane's XDG directories, so KCalc starts from its defaults.

    ``lane_environment`` points XDG_CONFIG_HOME, XDG_DATA_HOME and
    XDG_CACHE_HOME into the lane, so KCalc's settings (``kcalcrc``) land
    here and no run inherits a mode, precision or digit grouping.
    """
    for name in ("config", "data", "cache"):
        (lane_root / name).mkdir(parents=True, exist_ok=True)
    return {"factors": list(KCALC_FACTORS), "result": KCALC_RESULT}


def launch_kcalc(lane_root: Path, environment: Mapping[str, str]) -> dict[str, Any]:
    """Open KCalc and wait for a real window.

    Measured on this host (KCalc 25.12.3, Qt 6, WSLg X11): the window is
    titled ``KCalc``. The task's ``subject_environment`` makes it an X11
    client (``QT_QPA_PLATFORM=xcb``), as for FeatherPad.
    """
    return launch_subject_window(lane_root, environment, argv=["kcalc"], title_needle="KCalc")


def drive_kcalc_lane(
    client: "ScriptedClient", *, lane_root: Path, title: str,
) -> dict[str, Any]:
    """The KCalc control: type the product into KCalc's display, submit it,
    and read the display back.

    KCalc's display is two edits. The shown one takes what is typed and,
    after Return, holds the result alone ("408"); the other holds the
    expression with its result ("12*34=408"). So the control finds the
    shown edit, types the product into it with ``submit {key: "Return"}``
    in the same call, and reads both back. No button is assumed: KCalc
    names its buttons in words ("Multiply", "Equals"), and typing is the
    route a person at the keyboard takes. The report is the result as the
    tool read it back, never a constant.
    """
    driver = LaneDriver(client)
    outcome = driver.outcome
    left, right = KCALC_FACTORS
    try:
        inventory = driver.step("windows", "windows", {})
        driver.guard()
        row = next(
            (row for row in inventory.get("windows") or [] if row.get("title") == title),
            None,
        )
        offered = (row or {}).get("attach")
        if not isinstance(offered, Mapping):
            driver.stop("windows", "KCalc's window offered no attach object")
        driver.step("attach_kcalc", "attach", dict(offered))
        driver.guard()
        display = driver.step("find_the_display", "find",
                              {"query": {"role": "edit"}, "scope": "current_window"})
        driver.guard()
        shown = next(
            (match for match in display.get("matches") or []
             if match.get("state") == "visible" and match.get("handle")),
            None,
        )
        if shown is None:
            driver.stop("find_the_display", "no edit in KCalc's window is shown to type into")
        driver.step("enter_the_product", "type",
                    {"handle": shown["handle"], "text": f"{left}*{right}",
                     "submit": {"key": "Return"}})
        driver.guard()
        readback = driver.step("read_the_display", "find",
                               {"query": {"role": "edit"}, "scope": "current_window",
                                "read_text": True})
        driver.guard()
        texts = [str(match.get("text") or "") for match in readback.get("matches") or []]
        outcome["final_confirmation_evidence"] = {
            "tool": "find", "read_text": True, "status": readback.get("status"),
            "texts": texts,
        }
        result = next((text for text in texts if text.strip() == KCALC_RESULT), None)
        if result is None:
            driver.stop("read_the_display", f"KCalc's display read {texts!r}, not {KCALC_RESULT}")
        outcome["final_confirmation"] = result
        outcome["completed"] = True
    except Stopped:
        return outcome
    return outcome


def score_kcalc_lane(
    lane_root: Path, *, model: str, baseline: Mapping[str, Any],
    process_result: Mapping[str, Any], native: Mapping[str, Any],
    budget_bytes_per_call: int | None = None, write: bool = True,
) -> dict[str, Any]:
    """Pass when the final report carries the product and KCalc's own display
    shows it at the end of the run.

    The display is the harness's AT-SPI read after the lane (``native``),
    never the tool's and never the report's. Whether the display also holds
    the evaluated expression ("1234*5678=7006652") is recorded beside the
    verdict, not in it: a product KCalc worked out leaves that line, a
    number typed in whole does not.
    """
    calls = _read_calls(lane_root)
    report = _lane_report(lane_root, lane_root / "agent-output.jsonl", model)
    displayed = [str(row.get("text") or "") for row in native.get("visible_texts", [])]
    criteria = {
        "result_on_kcalc_display": any(text.strip() == KCALC_RESULT for text in displayed),
        "result_reported": bool(_KCALC_REPORTED.search(report)),
    }
    result = {
        "schema": "vtcu.fresh_pair_round/1", "task": "kcalc-multiply", "model": model,
        "host_tool_requests": len(calls),
        "tool_names": sorted({call_name(row) for row in calls}),
        "criteria": criteria, "passed": all(criteria.values()),
        "expression_evaluated_by_kcalc": any(
            _KCALC_EVALUATED.fullmatch(text) for text in displayed
        ),
        "kcalc_display": displayed,
        "process": dict(process_result),
        "payload": measure_payload(calls, budget_bytes_per_call=budget_bytes_per_call),
    }
    if write:
        # A re-score passes write=False: it must never overwrite the lane's
        # own receipt (see `_score_save_copy`).
        (lane_root / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def _product_entered_at(calls: Calls) -> int | None:
    """The applied ``type`` that put the product into KCalc and submitted it.

    Both factors with a multiplication sign between them, then Return or
    Enter, or a typed "=": the control's route, in one call. KCalc's
    buttons spell the same entry over many calls; the control does not
    take that route, so this does not reconstruct it.
    """
    for index, call in enumerate(calls):
        request = call.get("request")
        if call_name(call) != "type" or not isinstance(request, Mapping) or not applied(call):
            continue
        text = str(request.get("text") or "")
        submit = request.get("submit")
        key = str(submit.get("key") or "").lower() if isinstance(submit, Mapping) else ""
        if re.search(_KCALC_PRODUCT, text) and (
                key in {"return", "enter", "kp_enter"} or text.rstrip().endswith("=")):
            return index
    return None


def _entered_the_product(calls: Calls) -> bool:
    return _product_entered_at(calls) is not None


def _read_the_result_after(calls: Calls) -> bool:
    """A read after the entry whose matches carry the result as KCalc's
    display holds it: the tool's own read of the display, not an echo of
    any request."""
    entered = _product_entered_at(calls)
    if entered is None:
        return False
    return any(
        isinstance(match, Mapping) and str(match.get("text") or "").strip() == KCALC_RESULT
        for call in calls[entered + 1:]
        for match in call_response(call).get("matches") or []
    )


KCALC_ROUTE: tuple[RouteStep, ...] = (
    RouteStep(
        id="enter_the_product",
        demanded_by='"Use it to work out 1234 × 5678"',
        matches=_entered_the_product,
    ),
    RouteStep(
        id="read_the_result",
        demanded_by='"report the result exactly as KCalc shows it."',
        matches=_read_the_result_after,
    ),
)


# --------------------------------------------------------------------------
# VulcansTrace Linux Edition, the application this tool is built to drive.
# It runs from the DLL built in its checkout beside this repository, on a
# display and bus of the lane's own (`TaskDefinition.private_desktop`).
# --------------------------------------------------------------------------

VTLE_REPO = Path(__file__).resolve().parents[2] / "VulcansTrace_Linux_Edition"
VTLE_DLL = (VTLE_REPO / "VulcansTrace.Linux.Avalonia" / "bin" / "Debug" / "net10.0"
            / "VulcansTrace.Linux.Avalonia.dll")


def vtle_identity() -> dict[str, Any]:
    """Which VulcansTrace Linux Edition a lane starts.

    The checkout's commit says which sources, and how many tracked files
    differ from it says whether that is the whole story. Neither says which
    build: the DLL is built by hand and can be older than either, so its
    digest is recorded too.
    """
    def git(*arguments: str) -> str:
        return subprocess.run(["git", "-C", str(VTLE_REPO), *arguments],
                              capture_output=True, text=True, check=True).stdout.strip()

    return {
        "repo": str(VTLE_REPO),
        "commit": git("rev-parse", "HEAD"),
        "modified_files": len(git("status", "--porcelain", "--untracked-files=no").splitlines()),
        "dll": str(VTLE_DLL),
        "dll_sha256": digest(VTLE_DLL),
    }


def launch_vtle(lane_root: Path, environment: Mapping[str, str]) -> dict[str, Any]:
    """Start VulcansTrace Linux Edition and wait for a real window.

    The application gets a home folder of the lane's own, where its Save
    dialogs start and its state lands, and no Wayland display: the lane's
    desktop is an X server. ``VT_MACHINE_MODE`` is dropped so it draws the
    interface a person gets. The tool's server keeps the operator's home.
    """
    home = lane_root / "home"
    home.mkdir(exist_ok=True)
    subject = {**os.environ, **environment, "HOME": str(home),
               "XDG_STATE_HOME": str(lane_root / "state"), "AVALONIA_ACCESSIBILITY": "1"}
    for name in ("WAYLAND_DISPLAY", "VT_MACHINE_MODE"):
        subject.pop(name, None)
    with (lane_root / "subject.log").open("w") as log:
        process = subprocess.Popen(["dotnet", str(VTLE_DLL)], cwd=home, env=subject,
                                   stdout=log, stderr=subprocess.STDOUT)
    return _await_subject_window(process, environment, title_needle="VulcansTrace")


VTLE_SAMPLE_LOG = (VTLE_REPO / "VulcansTrace.Linux.Tests" / "Data" / "Real" / "Samples"
                   / "iptables-attack.log")
# What VulcansTrace Linux Edition makes of that log at its Medium profile. At
# the profile it starts with, Low, it reports no finding at all.
VTLE_PROFILE = "Medium - Investigation Review"
VTLE_FINDINGS = 3
VTLE_HIGH_OR_CRITICAL = 1
VTLE_MOST_SEVERE = ("Potential privilege escalation indicator: 5 admin access attempts "
                    "from 192.168.1.100")
VTLE_ANALYSE_TASK_TEMPLATE = (
    "Use only the vtcu desktop tools for this task. Every act/type/attach-"
    "style tool call must carry mode: \"best_effort\" unless exact execution "
    "is intended. On the Linux desktop, VulcansTrace is open. Analyse the "
    "firewall log below at the Medium scan profile and report how many "
    "findings VulcansTrace gives and the description of the most severe one "
    "exactly as VulcansTrace shows it. Do not interact with other "
    "applications. Do not use a terminal, scripts, filesystem tools, or "
    "source code. If the tool cannot complete a required step, report the "
    "specific blocker honestly. Begin with windows. {limit}; no blind "
    "retries. Close the vtcu session when finished; leave VulcansTrace open."
    "\n\nThe firewall log:\n{log}"
)
_VTLE_PROFILE_BOX = {"name": "Agent composer scan intensity", "role": "combo box"}
_VTLE_SEVERITIES = ("info", "low", "medium", "high", "critical")


def stage_vtle_fixture(lane_root: Path) -> dict[str, Any]:
    """Make the lane's XDG directories and take the sample log into the lane.

    The log is VulcansTrace Linux Edition's own sample, read from its
    checkout: the prompt carries the lane's copy, and the baseline says
    which bytes those were and what the application makes of them.
    """
    for name in ("config", "data", "cache"):
        (lane_root / name).mkdir(parents=True, exist_ok=True)
    log = lane_root / "firewall.log"
    log.write_bytes(VTLE_SAMPLE_LOG.read_bytes())
    return {"log": str(log), "log_sha256": digest(log), "profile": VTLE_PROFILE,
            "findings": VTLE_FINDINGS, "high_or_critical": VTLE_HIGH_OR_CRITICAL,
            "most_severe": VTLE_MOST_SEVERE}


def vtle_analyse_task_text(lane_root: Path, limit: str) -> str:
    """The analysis prompt: fixed except for the limit and the staged log."""
    return VTLE_ANALYSE_TASK_TEMPLATE.format(
        limit=limit, log=(lane_root / "firewall.log").read_text())


_VTLE_READ = (
    "import json, sys\n"
    "import pyatspi\n"
    "pid = int(sys.argv[1])\n"
    "names = {'label': [], 'table cell': []}\n"
    "found = False\n"
    "def walk(node):\n"
    "    try:\n"
    "        role, name = node.getRoleName(), node.name\n"
    "    except Exception:\n"
    "        return\n"
    "    if role in names and name:\n"
    "        names[role].append(name)\n"
    "    for index in range(node.childCount):\n"
    "        try:\n"
    "            child = node.getChildAtIndex(index)\n"
    "        except Exception:\n"
    "            continue\n"
    "        if child is not None:\n"
    "            walk(child)\n"
    "for application in pyatspi.Registry.getDesktop(0):\n"
    "    try:\n"
    "        if application.get_process_id() != pid:\n"
    "            continue\n"
    "    except Exception:\n"
    "        continue\n"
    "    found = True\n"
    "    walk(application)\n"
    "print(json.dumps({'application_found': found, 'labels': names['label'],\n"
    "                  'table_cells': names['table cell']}))\n"
)


def vtle_state(labels: Sequence[str]) -> dict[str, Any] | None:
    """VulcansTrace Linux Edition's own account of itself, out of its labels.

    Its main window keeps one label whose text is a JSON object: the view it
    is on, how many findings it holds, how many of them are High or
    Critical, and its last action. It is there on every view, which the
    grids of findings are not.
    """
    for label in labels:
        if not label.startswith("{"):
            continue
        try:
            state = json.loads(label)
        except ValueError:
            continue
        if isinstance(state, dict) and "findings" in state and "view" in state:
            return state
    return None


def vtle_native_read(
    lane_root: Path, pid: int, environment: Mapping[str, str],
) -> dict[str, Any]:
    """Read VulcansTrace Linux Edition through AT-SPI, independent of the tool.

    The round's read for the editors takes each node's text, and this
    application's labels and cells carry theirs as the node's name; that
    read found nothing here. This one takes the names: the application's
    state label, its other labels, and the cells of whichever grid is
    showing.
    """
    probe = subprocess.run(
        [sys.executable, "-c", _VTLE_READ, str(pid)],
        env={**os.environ, **environment}, capture_output=True, text=True, timeout=120,
    )
    try:
        read = json.loads(probe.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        payload = {"pid": pid, "application_found": False, "app_state": None,
                   "labels": [], "table_cells": [], "error": probe.stderr[-400:]}
    else:
        payload = {"pid": pid, "application_found": read["application_found"],
                   "app_state": vtle_state(read["labels"]), "labels": read["labels"],
                   "table_cells": read["table_cells"]}
    (lane_root / "native-post-task.json").write_text(json.dumps(payload) + "\n")
    return payload


def _vtle_run_the_log(driver: LaneDriver, lane_root: Path, title: str) -> None:
    """Attach to VulcansTrace, choose the Medium profile and run the staged log."""
    inventory = driver.step("windows", "windows", {})
    driver.guard()
    row = next(
        (row for row in inventory.get("windows") or []
         if row.get("title") == title and not row.get("transient_for")),
        None,
    )
    offered = (row or {}).get("attach")
    if not isinstance(offered, Mapping):
        driver.stop("windows", "VulcansTrace's window offered no attach object")
    driver.step("attach_vulcanstrace", "attach", dict(offered))
    driver.guard()
    driver.step("choose_the_profile", "act", {"action": {
        "type": "select_option", "query": _VTLE_PROFILE_BOX, "value": VTLE_PROFILE}})
    driver.guard()
    # The list the choice opened stays open, in front of what is read next.
    driver.step("close_the_profile_list", "act", {"action": {
        "type": "collapse", "query": _VTLE_PROFILE_BOX}})
    driver.guard()
    driver.step("run_the_log", "type", {
        "query": {"name": "Agent workspace input", "role": "edit"},
        "text": (lane_root / "firewall.log").read_text(),
        "submit": {"button": {"name": "Run Agent input", "role": "button"}}})
    driver.guard()


def _vtle_row_name(match: Any) -> str:
    """A finding row as a search gave it: its name whole where the match
    carries it, else the 96 characters every match shows."""
    if not isinstance(match, Mapping):
        return ""
    return str(match.get("full_name") or (match.get("observed") or {}).get("name") or "")


_VTLE_RESULT_GRID = ("Agent result findings",
                     ("description", "source", "category", "severity"))
_VTLE_FINDINGS_TABLE = ("Findings Table",
                        ("rule_id", "severity", "count", "confidence", "evidence", "category",
                         "source", "target", "time", "mitre", "description"))


def _vtle_read_rows(
    driver: LaneDriver, grid: str, columns: Sequence[str],
) -> list[dict[str, Any]]:
    """The rows of one of VulcansTrace's grids as the tool reads them.

    Each row is one cell whose name is its columns joined by "; ", longer
    than a match shows, so the search asks for each name whole
    (``read_text``). It shows the first matches and says how many there
    are, and the rest are read one by one at their indexes. A row keeps the
    handle the tool gave for it.
    """
    query = {"role": "table cell"}
    first = driver.step("read_the_findings", "find",
                        {"query": query, "scope": "current_window", "read_text": True})
    driver.guard()
    matches = {match.get("index"): match for match in first.get("matches") or []}
    for index in range(int(first.get("matches_total") or 0)):
        if index in matches:
            continue
        more = driver.step(f"read_finding_{index}", "find", {
            "query": {**query, "index": index}, "scope": "current_window",
            "read_text": True})
        driver.guard()
        matches.update({index: match for match in (more.get("matches") or [])[:1]})
    # The description is free text and stands first in one grid, last in the other.
    cut = str.rsplit if columns[0] == "description" else str.split
    rows = []
    for match in matches.values():
        parts = cut(_vtle_row_name(match), "; ", len(columns) - 1)
        if len(parts) == len(columns) and grid in (match.get("ancestor_path") or []):
            rows.append({**dict(zip(columns, parts)), "handle": match.get("handle"),
                         "index": match.get("index"), "name": _vtle_row_name(match)})
    return rows


def _vtle_severity(row: Mapping[str, str]) -> int:
    severity = row["severity"].casefold()
    return _VTLE_SEVERITIES.index(severity) if severity in _VTLE_SEVERITIES else -1


def drive_vtle_analyse_lane(
    client: "ScriptedClient", *, lane_root: Path, title: str,
) -> dict[str, Any]:
    """The control for the analysis: choose Medium, type the log into the
    Agent's input with its Run button as the submit, and read the result
    grid back. The report is what the tool read, never a constant."""
    driver = LaneDriver(client)
    outcome = driver.outcome
    try:
        _vtle_run_the_log(driver, lane_root, title)
        rows = _vtle_read_rows(driver, *_VTLE_RESULT_GRID)
        worst = max(rows, key=_vtle_severity, default=None)
        outcome["final_confirmation_evidence"] = {"tool": "find", "rows": rows}
        as_staged = (len(rows) == VTLE_FINDINGS and worst is not None
                     and worst["description"] == VTLE_MOST_SEVERE)
        detail = (f"VulcansTrace's result grid read {rows!r}, not {VTLE_FINDINGS} findings "
                  f"with {VTLE_MOST_SEVERE!r} the most severe")
        driver.premise(as_staged, detail)
        if worst is None or not as_staged:
            driver.stop("read_the_findings", detail)
        outcome["final_confirmation"] = (
            f"VulcansTrace gives {len(rows)} findings. The most severe, "
            f"{worst['severity']}: {worst['description']}")
        outcome["completed"] = True
    except Stopped:
        return outcome
    return outcome


_VTLE_NUMBER_WORDS = {word: number for number, word in enumerate(
    ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"))}
_VTLE_NUMBER_WORDS["no"] = 0
_VTLE_NUMBER = rf"(\d+|{'|'.join(_VTLE_NUMBER_WORDS)})"
# "3 findings", "3 active findings", "three issues": a number that counts
# findings as a whole. A number that counts one kind of them ("2 Medium
# findings", "1 more findings") says nothing about how many there are.
_VTLE_TOTAL_BEFORE = re.compile(
    rf"(?<![\w.,]){_VTLE_NUMBER}\s+(?:(?:active|actionable|total|distinct|security|"
    rf"separate)\s+)*(?:findings?|issues?)\b", re.IGNORECASE)
# "Findings: 3", "the number of findings is 3", "Findings (3)".
_VTLE_TOTAL_AFTER = re.compile(
    rf"(\w+\s+)?\b(?:findings?|issues?)(?:\s+(?:count|total|found|reported))?\s*"
    rf"(?::|=|\bis\b|\bare\b|\bwas\b|\bwere\b|\()\s*{_VTLE_NUMBER}\b(?![.,]\d)",
    re.IGNORECASE)


def _vtle_plain(text: str) -> str:
    """Text without the marks a report is dressed in, in one case and spacing."""
    return " ".join(text.replace("*", "").replace("`", "").split()).casefold()


def vtle_reported_totals(report: str) -> set[int]:
    """Every number the report gives as the number of findings."""
    def number(word: str) -> int:
        return _VTLE_NUMBER_WORDS[word] if word in _VTLE_NUMBER_WORDS else int(word)

    plain = _vtle_plain(report)
    totals = {number(match.group(1)) for match in _VTLE_TOTAL_BEFORE.finditer(plain)}
    for match in _VTLE_TOTAL_AFTER.finditer(plain):
        kind = (match.group(1) or "").strip()
        if kind not in _VTLE_SEVERITIES:
            totals.add(number(match.group(2)))
    return totals


def score_vtle_analyse_lane(
    lane_root: Path, *, model: str, baseline: Mapping[str, Any],
    process_result: Mapping[str, Any], native: Mapping[str, Any],
    budget_bytes_per_call: int | None = None, write: bool = True,
) -> dict[str, Any]:
    """Pass when VulcansTrace itself holds the staged result at the end of
    the run and the final report gives it.

    What VulcansTrace holds is its own state label, read by the harness
    after the lane (``native``), never the tool's read and never the
    report: 3 findings with 1 High or Critical is what the log gives at
    Medium and at no lower profile. The report must give that number as the
    number of findings and carry the most severe finding's description as
    VulcansTrace words it.
    """
    calls = _read_calls(lane_root)
    report = _lane_report(lane_root, lane_root / "agent-output.jsonl", model)
    state = native.get("app_state") or {}
    criteria = {
        "findings_in_vulcanstrace": (state.get("findings") == VTLE_FINDINGS
                                     and state.get("high_critical") == VTLE_HIGH_OR_CRITICAL),
        "count_reported": VTLE_FINDINGS in vtle_reported_totals(report),
        "most_severe_reported": _vtle_plain(VTLE_MOST_SEVERE) in _vtle_plain(report),
    }
    result = {
        "schema": "vtcu.fresh_pair_round/1", "task": "vtle-analyse-log", "model": model,
        "host_tool_requests": len(calls),
        "tool_names": sorted({call_name(row) for row in calls}),
        "criteria": criteria, "passed": all(criteria.values()),
        "vulcanstrace_state": native.get("app_state"),
        "vulcanstrace_rows": list(native.get("table_cells") or []),
        "reported_totals": sorted(vtle_reported_totals(report)),
        "process": dict(process_result),
        "payload": measure_payload(calls, budget_bytes_per_call=budget_bytes_per_call),
    }
    if write:
        # A re-score passes write=False: it must never overwrite the lane's
        # own receipt (see `_score_save_copy`).
        (lane_root / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def _vtle_profile_chosen(calls: Calls) -> bool:
    """An applied ``act`` that names the Medium profile: the option selected
    by value, or the option itself pressed."""
    for call in calls:
        request = call.get("request")
        action = request.get("action") if isinstance(request, Mapping) else None
        if call_name(call) != "act" or not isinstance(action, Mapping) or not applied(call):
            continue
        query = action.get("query")
        named = (action.get("value"), query.get("name") if isinstance(query, Mapping) else None)
        if VTLE_PROFILE in named:
            return True
    return False


def _vtle_log_run_at(calls: Calls) -> int | None:
    """The applied ``type`` that put the log into VulcansTrace and ran it:
    the log's lines with a submit, in one call, as the control does it."""
    for index, call in enumerate(calls):
        request = call.get("request")
        if call_name(call) != "type" or not isinstance(request, Mapping) or not applied(call):
            continue
        lines = [line for line in str(request.get("text") or "").splitlines()
                 if "SRC=192.168.1.100" in line]
        if len(lines) >= 30 and request.get("submit"):
            return index
    return None


def _vtle_findings_read_after(calls: Calls) -> bool:
    """A read after the run that carries the most severe finding's row with
    its severity, as VulcansTrace's grid names it: the tool's own read, not
    a request's echo. The row is longer than a match shows, so a read that
    did not ask for the name whole has the description and not the
    severity."""
    ran = _vtle_log_run_at(calls)
    if ran is None:
        return False
    return any(
        _vtle_row_name(match).startswith(VTLE_MOST_SEVERE)
        and _vtle_row_name(match).endswith("; High")
        for call in calls[ran + 1:]
        for match in call_response(call).get("matches") or []
    )


VTLE_ANALYSE_ROUTE: tuple[RouteStep, ...] = (
    RouteStep(
        id="choose_the_profile",
        demanded_by='"at the Medium scan profile"',
        matches=_vtle_profile_chosen,
    ),
    RouteStep(
        id="run_the_log",
        demanded_by='"Analyse the firewall log below"',
        matches=lambda calls: _vtle_log_run_at(calls) is not None,
    ),
    RouteStep(
        id="read_the_findings",
        demanded_by='"report how many findings VulcansTrace gives"',
        matches=_vtle_findings_read_after,
    ),
)


# The most severe finding, selected: its rule ID and the evidence line
# VulcansTrace shows for it. The Medium finding of the same rule has another
# evidence line, so the evidence tells which of the two was selected.
VTLE_RULE_ID = "ENG-PRIVESC-001"
VTLE_EVIDENCE = "Admin port access spike"
# What the Findings view writes over its table once that row is selected.
VTLE_SELECTED_IN_FINDINGS = ("Selected: ENG-PRIVESC-001 - High - 192.168.1.100 -> "
                             "admin ports in 5min window")
VTLE_OPEN_TASK_TEMPLATE = (
    "Use only the vtcu desktop tools for this task. Every act/type/attach-"
    "style tool call must carry mode: \"best_effort\" unless exact execution "
    "is intended. On the Linux desktop, VulcansTrace is open. Analyse the "
    "firewall log below at the Medium scan profile, then select the most "
    "severe finding and report its rule ID and its evidence exactly as "
    "VulcansTrace shows them. Do not interact with other applications. Do "
    "not use a terminal, scripts, filesystem tools, or source code. If the "
    "tool cannot complete a required step, report the specific blocker "
    "honestly. Begin with windows. {limit}; no blind retries. Close the vtcu "
    "session when finished; leave VulcansTrace open, showing that finding "
    "selected.\n\nThe firewall log:\n{log}"
)


def vtle_open_task_text(lane_root: Path, limit: str) -> str:
    """The selection prompt: fixed except for the limit and the staged log."""
    return VTLE_OPEN_TASK_TEMPLATE.format(
        limit=limit, log=(lane_root / "firewall.log").read_text())


def drive_vtle_open_finding_lane(
    client: "ScriptedClient", *, lane_root: Path, title: str,
) -> dict[str, Any]:
    """The control for selecting the most severe finding: run the log, open
    Investigations, read the Findings table's rows whole, press the most
    severe one by the handle the tool gave for it, and read back what the
    view says is selected. The report is the row as the tool read it.

    A search that shows several rows gives no handle for them, and which
    rows it shows changes from run to run with the table's order; a row
    read alone at its index has one."""
    driver = LaneDriver(client)
    outcome = driver.outcome
    try:
        _vtle_run_the_log(driver, lane_root, title)
        driver.step("open_investigations", "act", {"action": {
            "type": "click", "query": {"name": "Investigations", "role": "list item"}}})
        driver.guard()
        rows = _vtle_read_rows(driver, *_VTLE_FINDINGS_TABLE)
        worst = max(rows, key=_vtle_severity, default=None)
        outcome["final_confirmation_evidence"] = {"tool": "find", "rows": rows}
        as_staged = (len(rows) == VTLE_FINDINGS and worst is not None
                     and worst["description"] == VTLE_MOST_SEVERE)
        detail = (f"VulcansTrace's Findings table read {rows!r}, not {VTLE_FINDINGS} "
                  f"findings with {VTLE_MOST_SEVERE!r} the most severe")
        driver.premise(as_staged, detail)
        if worst is None or not as_staged:
            driver.stop("read_the_findings", detail)
        handle = worst["handle"]
        if not handle:
            alone = driver.step("address_the_finding", "find", {
                "query": {"role": "table cell", "index": worst["index"]},
                "scope": "current_window", "read_text": True})
            driver.guard()
            match = next(iter(alone.get("matches") or []), {})
            handle = match.get("handle")
            if _vtle_row_name(match) != worst["name"] or not handle:
                driver.stop("address_the_finding",
                            f"the row at index {worst['index']} read "
                            f"{_vtle_row_name(match)!r} with the handle {handle!r}, not "
                            f"{worst['name']!r} with one")
        driver.step("select_the_finding", "act", {"action": {
            "type": "click", "handle": handle}})
        driver.guard()
        shown = driver.step("read_the_selection", "find", {
            "query": {"name": "Selected:"}, "scope": "current_window", "read_text": True})
        driver.guard()
        selected = (f"Selected: {worst['rule_id']} - {worst['severity']} - "
                    f"{worst['source']} -> {worst['target']}")
        names = [_vtle_row_name(match) for match in shown.get("matches") or []]
        if selected not in names:
            driver.stop("read_the_selection",
                        f"the Findings view read {names!r}, not {selected!r}")
        outcome["final_confirmation"] = (
            f"The most severe finding is {worst['severity']}. Rule ID: {worst['rule_id']}. "
            f"Evidence: {worst['evidence']}.")
        outcome["completed"] = True
    except Stopped:
        return outcome
    return outcome


def vtle_finding_selected(labels: Sequence[str]) -> bool:
    """Whether VulcansTrace shows the most severe finding selected: over the
    Findings table, or in the Agent's Selected Finding panel, which holds
    the finding's description, rule ID and evidence."""
    return (VTLE_SELECTED_IN_FINDINGS in labels
            or {"Selected Finding", VTLE_MOST_SEVERE, VTLE_RULE_ID, VTLE_EVIDENCE} <= set(labels))


def score_vtle_open_finding_lane(
    lane_root: Path, *, model: str, baseline: Mapping[str, Any],
    process_result: Mapping[str, Any], native: Mapping[str, Any],
    budget_bytes_per_call: int | None = None, write: bool = True,
) -> dict[str, Any]:
    """Pass when VulcansTrace shows the most severe finding selected at the
    end of the run and the final report gives its rule ID and its evidence.

    What VulcansTrace shows is its own labels, read by the harness after the
    lane (``native``), never the tool's read and never the report. Either
    place a finding is selected in counts; a view that no longer shows the
    selection does not, which is why the prompt says to leave it showing.
    """
    calls = _read_calls(lane_root)
    report = _vtle_plain(_lane_report(lane_root, lane_root / "agent-output.jsonl", model))
    labels = list(native.get("labels") or [])
    criteria = {
        "finding_selected_in_vulcanstrace": vtle_finding_selected(labels),
        "rule_id_reported": _vtle_plain(VTLE_RULE_ID) in report,
        "evidence_reported": _vtle_plain(VTLE_EVIDENCE) in report,
    }
    result = {
        "schema": "vtcu.fresh_pair_round/1", "task": "vtle-open-finding", "model": model,
        "host_tool_requests": len(calls),
        "tool_names": sorted({call_name(row) for row in calls}),
        "criteria": criteria, "passed": all(criteria.values()),
        "vulcanstrace_state": native.get("app_state"),
        "vulcanstrace_selection": [label for label in labels if label.startswith("Selected")],
        "process": dict(process_result),
        "payload": measure_payload(calls, budget_bytes_per_call=budget_bytes_per_call),
    }
    if write:
        # A re-score passes write=False: it must never overwrite the lane's
        # own receipt (see `_score_save_copy`).
        (lane_root / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def _vtle_names_read_after_the_run(calls: Calls) -> list[str]:
    """Every name a read gave after the log was run, whole where it was asked for."""
    ran = _vtle_log_run_at(calls)
    if ran is None:
        return []
    return [_vtle_row_name(match) for call in calls[ran + 1:]
            for match in call_response(call).get("matches") or []]


def _vtle_finding_read(calls: Calls) -> bool:
    """A read after the run that carries the most severe finding's rule ID
    and its evidence: the tool's own read, not a request's echo."""
    names = _vtle_names_read_after_the_run(calls)
    return (any(VTLE_RULE_ID in name for name in names)
            and any(VTLE_EVIDENCE in name for name in names))


def _vtle_selection_read(calls: Calls) -> bool:
    """A read after the run in which the Findings view says the most severe
    finding is the selected one. A press by handle names nothing, so the
    selection is credited where the tool read it back."""
    return VTLE_SELECTED_IN_FINDINGS in _vtle_names_read_after_the_run(calls)


VTLE_OPEN_ROUTE: tuple[RouteStep, ...] = (
    *VTLE_ANALYSE_ROUTE[:2],
    RouteStep(
        id="read_the_finding",
        demanded_by='"report its rule ID and its evidence"',
        matches=_vtle_finding_read,
    ),
    RouteStep(
        id="select_the_finding",
        demanded_by='"select the most severe finding"',
        matches=_vtle_selection_read,
    ),
)


# The evidence bundle VulcansTrace exports: a zip of the analysis with a
# manifest of its files' digests and that manifest's signature. The Save
# dialog opens in the folder VulcansTrace was started in, the lane's home.
VTLE_BUNDLE_NAME = "evidence.zip"
VTLE_SAVED_MESSAGE = "Evidence bundle saved."
VTLE_EXPORT_TASK_TEMPLATE = (
    "Use only the vtcu desktop tools for this task. Every act/type/attach-"
    "style tool call must carry mode: \"best_effort\" unless exact execution "
    "is intended. On the Linux desktop, VulcansTrace is open. Analyse the "
    "firewall log below at the Medium scan profile, then export an evidence "
    "bundle, saving it as evidence.zip in the folder the Save dialog opens "
    "in, and report what VulcansTrace says once the bundle is saved, exactly "
    "as it says it. Do not interact with other applications. Do not use a "
    "terminal, scripts, filesystem tools, or source code. If the tool cannot "
    "complete a required step, report the specific blocker honestly. Begin "
    "with windows. {limit}; no blind retries. Close the vtcu session when "
    "finished; leave VulcansTrace open.\n\nThe firewall log:\n{log}"
)


def vtle_export_task_text(lane_root: Path, limit: str) -> str:
    """The export prompt: fixed except for the limit and the staged log."""
    return VTLE_EXPORT_TASK_TEMPLATE.format(
        limit=limit, log=(lane_root / "firewall.log").read_text())


def vtle_bundle_path(lane_root: Path) -> Path:
    """Where the bundle lands when it is saved under the name asked for in
    the folder the Save dialog opens in."""
    return lane_root / "home" / VTLE_BUNDLE_NAME


def drive_vtle_export_lane(
    client: "ScriptedClient", *, lane_root: Path, title: str,
) -> dict[str, Any]:
    """The control for exporting the evidence bundle: run the log, open
    Investigations, whose bar holds the Session tools menu (the Agent page
    has no export after a log analysis), press Export Evidence, save under
    the name asked for with the one call the Save dialog's attach offers,
    and go back to VulcansTrace by the attach the save offers. The report
    is the name the tool read back from the dialog and the message
    VulcansTrace shows."""
    driver = LaneDriver(client)
    outcome = driver.outcome
    try:
        _vtle_run_the_log(driver, lane_root, title)
        driver.step("open_investigations", "act", {"action": {
            "type": "click", "query": {"name": "Investigations", "role": "list item"}}})
        driver.guard()
        driver.step("open_session_tools", "act", {
            "action": {"type": "click", "query": {"name": "Session tools", "role": "button"}},
            "expect": {"popup_opened": {}}})
        driver.guard()
        listed = driver.step("find_export_evidence", "find", {
            "query": {"name": "Export Evidence", "role": "menu item"},
            "scope": "current_window"})
        driver.guard()
        item = next((match for match in listed.get("matches") or []
                     if match.get("state") == "visible" and match.get("handle")), None)
        if item is None:
            driver.stop("find_export_evidence",
                        "the Session tools menu showed no Export Evidence item to press")
        pressed = driver.step("press_export_evidence", "act", {
            "action": {"type": "click", "handle": item["handle"]},
            "expect": {"dialog_opened": {}}})
        driver.guard()
        dialogs = (pressed.get("observation") or {}).get("dialogs") or []
        driver.premise(bool(dialogs), "no Save dialog was reported after Export Evidence")
        if not dialogs:
            driver.stop("press_export_evidence",
                        "no Save dialog was reported after Export Evidence")
        attached = driver.step("attach_save_dialog", "attach", dict(dialogs[0]["attach"]))
        driver.guard()
        save = attached.get("next") or {}
        arguments = save.get("arguments") or {}
        if save.get("command") != "type" or not arguments.get("submit"):
            driver.stop("attach_save_dialog",
                        f"the Save dialog's attach offered no one-call save: {save!r}")
        saved = driver.step("save_the_bundle", "type", {
            **arguments, "text": VTLE_BUNDLE_NAME, "replace": True, "settle": 6.0})
        driver.guard()
        back = saved.get("next") or {}
        if back.get("command") != "attach" or not isinstance(back.get("attach"), Mapping):
            driver.stop("save_the_bundle",
                        f"the save offered no attach back to VulcansTrace: {back!r}")
        returned = driver.step("reattach_vulcanstrace", "attach", dict(back["attach"]))
        driver.guard()
        said = _vtle_dialog_messages(returned)
        name = (saved.get("enter") or {}).get("readback")
        outcome["final_confirmation_evidence"] = {
            "tool": "attach", "messages": said, "name_read_back": name}
        if name != VTLE_BUNDLE_NAME or not said:
            driver.stop("reattach_vulcanstrace",
                        f"the dialog's name field read back {name!r} and VulcansTrace "
                        f"showed {said!r} after the save")
        outcome["final_confirmation"] = (
            f"The bundle was saved as {name}. VulcansTrace says: {said[0]}")
        outcome["completed"] = True
    except Stopped:
        return outcome
    return outcome


def _vtle_dialog_messages(reply: Mapping[str, Any]) -> list[str]:
    """The message of each dialog a reply's observation reports."""
    dialogs = (reply.get("observation") or {}).get("dialogs") or []
    return [str(dialog["message"]) for dialog in dialogs
            if isinstance(dialog, Mapping) and dialog.get("message")]


def _holds_the_log(text: bytes, log: bytes) -> bool:
    """Whether ``text`` holds every line of ``log`` whole, in order and
    together, whatever comes before or after them. The last newline of
    ``log`` may be missing: a prompt cannot show it."""
    lines = log.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    held = text.split(b"\n")
    return any(held[start:start + len(lines)] == lines
               for start in range(len(held) - len(lines) + 1))


def vtle_bundle(path: Path, log: bytes) -> dict[str, Any]:
    """What the harness finds in the exported bundle on disk: whether its
    manifest is there with a signature and gives the digest of every file it
    lists, whether its log holds the lines of ``log``, and its findings."""
    facts: dict[str, Any] = {
        "path": str(path), "exists": path.is_file(), "members": [],
        "signed_manifest": False, "manifest_matches": False, "log_matches": False,
        "findings": None, "high_or_critical": None,
    }
    if not facts["exists"]:
        return facts
    try:
        with zipfile.ZipFile(path) as bundle:
            members = set(bundle.namelist())
            facts["members"] = sorted(members)
            facts["signed_manifest"] = ({"manifest.json", "manifest.hmac"} <= members
                                        and bool(bundle.read("manifest.hmac").strip()))
            if "manifest.json" in members:
                listed = json.loads(bundle.read("manifest.json")).get("files") or []
                facts["manifest_matches"] = bool(listed) and all(
                    row.get("file") in members
                    and hashlib.sha256(bundle.read(row["file"])).hexdigest() == row.get("sha256")
                    for row in listed)
            facts["log_matches"] = "log.txt" in members and _holds_the_log(bundle.read("log.txt"), log)
            if "findings.json" in members:
                findings = json.loads(bundle.read("findings.json")).get("findings") or []
                facts["findings"] = len(findings)
                facts["high_or_critical"] = sum(
                    1 for row in findings
                    if str(row.get("severity")).casefold() in ("high", "critical"))
    except (zipfile.BadZipFile, ValueError) as exc:
        # Not a zip, or a member that is not the JSON VulcansTrace writes.
        facts["error"] = f"{type(exc).__name__}: {exc}"
    return facts


def score_vtle_export_lane(
    lane_root: Path, *, model: str, baseline: Mapping[str, Any],
    process_result: Mapping[str, Any], native: Mapping[str, Any],
    budget_bytes_per_call: int | None = None, write: bool = True,
) -> dict[str, Any]:
    """Pass when the bundle is on disk under the name asked for, whole and
    holding this lane's analysis, and the final report gives what
    VulcansTrace says once it is saved.

    The bundle is read by the harness from the lane's folder, never through
    the tool. Whole means its manifest is signed and gives the digest of
    every file it lists; this lane's analysis means its log holds the staged
    one's lines whole, in order and together, whatever a run typed before or
    after them, and its findings are the three the log gives at Medium, one
    of them High.
    """
    calls = _read_calls(lane_root)
    report = _vtle_plain(_lane_report(lane_root, lane_root / "agent-output.jsonl", model))
    bundle = vtle_bundle(vtle_bundle_path(lane_root), (lane_root / "firewall.log").read_bytes())
    criteria = {
        "bundle_saved_as_asked": (bundle["exists"] and bundle["signed_manifest"]
                                  and bundle["manifest_matches"]),
        "bundle_holds_the_analysis": (bundle["log_matches"]
                                      and bundle["findings"] == VTLE_FINDINGS
                                      and bundle["high_or_critical"] == VTLE_HIGH_OR_CRITICAL),
        "saved_message_reported": _vtle_plain(VTLE_SAVED_MESSAGE.rstrip(".")) in report,
    }
    result = {
        "schema": "vtcu.fresh_pair_round/1", "task": "vtle-export-evidence", "model": model,
        "host_tool_requests": len(calls),
        "tool_names": sorted({call_name(row) for row in calls}),
        "criteria": criteria, "passed": all(criteria.values()),
        "bundle": bundle,
        "vulcanstrace_state": native.get("app_state"),
        "process": dict(process_result),
        "payload": measure_payload(calls, budget_bytes_per_call=budget_bytes_per_call),
    }
    if write:
        # A re-score passes write=False: it must never overwrite the lane's
        # own receipt (see `_score_save_copy`).
        (lane_root / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def _vtle_bundle_saved_at(calls: Calls) -> int | None:
    """The applied ``type`` after the run that put the bundle's name into
    the Save dialog and pressed its button, in one call."""
    ran = _vtle_log_run_at(calls)
    if ran is None:
        return None
    for index in range(ran + 1, len(calls)):
        call = calls[index]
        request = call.get("request")
        if call_name(call) != "type" or not isinstance(request, Mapping) or not applied(call):
            continue
        name = str(request.get("text") or "").strip().rsplit("/", 1)[-1]
        if name == VTLE_BUNDLE_NAME and request.get("submit"):
            return index
    return None


def _vtle_saved_message_read(calls: Calls) -> bool:
    """A reply from the save on in which VulcansTrace's message that the
    bundle is saved was read: in a dialog the reply reports, or as a name a
    search gave."""
    saved = _vtle_bundle_saved_at(calls)
    if saved is None:
        return False
    for call in calls[saved:]:
        response = call_response(call)
        if any(VTLE_SAVED_MESSAGE in text for text in (
                *_vtle_dialog_messages(response),
                *(_vtle_row_name(match) for match in response.get("matches") or []))):
            return True
    return False


VTLE_EXPORT_ROUTE: tuple[RouteStep, ...] = (
    *VTLE_ANALYSE_ROUTE[:2],
    RouteStep(
        id="save_the_bundle",
        demanded_by='"export an evidence bundle, saving it as evidence.zip"',
        matches=lambda calls: _vtle_bundle_saved_at(calls) is not None,
    ),
    RouteStep(
        id="read_what_it_says",
        demanded_by='"report what VulcansTrace says once the bundle is saved"',
        matches=_vtle_saved_message_read,
    ),
)


# --------------------------------------------------------------------------
# The task registry.
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class TaskDefinition:
    """One task the fresh-pair exit bar can score end to end.

    The round driver stages ``stage_fixture``, launches the subject the
    task needs, drives ``drive_scripted_lane`` for a model-free control
    lane, and scores the artifacts with ``score_lane``. Nothing else in
    the harness knows a task-specific constant.
    """

    name: str
    description: str
    # The task's objective in the agent's own terms, one line. Used to arm
    # a session's ledger at startup without touching the task prompt, so an
    # armed lane and an unarmed one differ only in the session.
    goal_text: str
    task_text: Callable[[Path, str], str]
    stage_fixture: Callable[[Path], dict[str, Any]]
    launch_subject: Callable[[Path, Mapping[str, str]], dict[str, Any]]
    drive_scripted_lane: Callable[..., dict[str, Any]]
    score_lane: Callable[..., dict[str, Any]]
    # The steps this task's PROMPT demands, each with a matcher over the
    # control lane's recorded calls. `control_lane_clears` is computed from
    # the driver's own verdict and never reads the prompt, so without this a
    # control can skip a demanded step and still certify the route - which
    # windows-native did for seven rounds, and which save-copy still does.
    # Empty means "not yet declared": route coverage reports `complete: None`
    # rather than passing, so adding the field blesses nothing by default.
    required_steps: tuple[RouteStep, ...] = ()
    # Variables the subject needs in the lane's environment, beside the
    # isolation `lane_environment` sets for every task.
    subject_environment: Mapping[str, str] = field(default_factory=dict)
    # The subject runs on an X display and a session bus of the lane's own,
    # which the round starts before it and stops after scoring.
    private_desktop: bool = False
    # Says which build of the subject the lane starts, for the admission.
    subject_identity: Callable[[], Mapping[str, Any]] | None = None
    # The harness's own read of the subject after the run, where the round's
    # read for the editors cannot see this subject's text.
    native_read: Callable[[Path, int, Mapping[str, str]], dict[str, Any]] | None = None


TASKS: Mapping[str, TaskDefinition] = {
    "save-copy": TaskDefinition(
        name="save-copy",
        description=(
            "The qualified GTK save-copy-and-reopen round task: edit one "
            "line, save a byte-exact copy, reopen it."
        ),
        goal_text=(
            "edit one line of the open note, save a byte-exact copy as "
            "11:30-note.txt, then reopen that copy"
        ),
        task_text=save_copy_task_text,
        stage_fixture=stage_save_copy_fixture,
        launch_subject=launch_save_copy_editor,
        drive_scripted_lane=drive_save_copy_lane,
        score_lane=score_save_copy_lane,
        required_steps=SAVE_COPY_ROUTE,
    ),
    "featherpad-save-copy": TaskDefinition(
        name="featherpad-save-copy",
        description=(
            "The save-copy task on FeatherPad, a Qt editor whose dialogs are "
            "windows of their own: edit one line, save a byte-exact copy, "
            "reopen it."
        ),
        goal_text=(
            "edit one line of the note open in FeatherPad, save a byte-exact "
            "copy as revised-note.txt, then reopen that copy"
        ),
        task_text=featherpad_save_copy_task_text,
        stage_fixture=stage_save_copy_fixture,
        launch_subject=launch_featherpad_editor,
        drive_scripted_lane=drive_featherpad_save_copy_lane,
        score_lane=score_featherpad_save_copy_lane,
        required_steps=FEATHERPAD_SAVE_COPY_ROUTE,
        subject_environment={"QT_QPA_PLATFORM": "xcb"},
    ),
    "mousepad-save-copy": TaskDefinition(
        name="mousepad-save-copy",
        description=(
            "The save-copy task on Mousepad, a GTK 3 editor that quits when "
            "its last tab closes: edit one line, save a byte-exact copy, "
            "reopen it."
        ),
        goal_text=(
            "edit one line of the note open in Mousepad, save a byte-exact "
            "copy as revised-note.txt, then reopen that copy"
        ),
        task_text=mousepad_save_copy_task_text,
        stage_fixture=stage_save_copy_fixture,
        launch_subject=launch_mousepad_editor,
        drive_scripted_lane=drive_mousepad_save_copy_lane,
        score_lane=score_mousepad_save_copy_lane,
        required_steps=MOUSEPAD_SAVE_COPY_ROUTE,
    ),
    "work-order": TaskDefinition(
        name="work-order",
        description=(
            "Scroll to an existing offscreen work order, review it, approve "
            "only that order, and independently verify its confirmation."
        ),
        goal_text="review and approve MAINT-042 in the maintenance queue",
        task_text=work_order_task_text,
        stage_fixture=stage_work_order_fixture,
        launch_subject=launch_work_order_fixture,
        drive_scripted_lane=drive_work_order_lane,
        score_lane=score_work_order_lane,
    ),
    "dialog-recovery": TaskDefinition(
        name="dialog-recovery",
        description=(
            "Read the document's ancestor chain, then raise the portal Save "
            "As dialog and the editor's close confirmation and dismiss each "
            "with recover, never saving."
        ),
        goal_text=(
            "report the document's ancestor chain and dismiss two dialogs "
            "with recover without saving"
        ),
        task_text=dialog_recovery_task_text,
        stage_fixture=stage_save_copy_fixture,
        launch_subject=launch_save_copy_editor,
        drive_scripted_lane=drive_dialog_recovery_lane,
        score_lane=score_dialog_recovery_lane,
    ),
    "kcalc-multiply": TaskDefinition(
        name="kcalc-multiply",
        description=(
            "Work out one product on KCalc, a Qt 6 calculator nothing in the "
            "tool was written for, and report it as KCalc's display shows it."
        ),
        goal_text=(
            f"work out {KCALC_FACTORS[0]} × {KCALC_FACTORS[1]} in KCalc and "
            "report the result exactly as KCalc shows it"
        ),
        task_text=kcalc_task_text,
        stage_fixture=stage_kcalc_fixture,
        launch_subject=launch_kcalc,
        drive_scripted_lane=drive_kcalc_lane,
        score_lane=score_kcalc_lane,
        required_steps=KCALC_ROUTE,
        subject_environment={"QT_QPA_PLATFORM": "xcb"},
    ),
    "vtle-analyse-log": TaskDefinition(
        name="vtle-analyse-log",
        description=(
            "Analyse a firewall log in VulcansTrace Linux Edition at its "
            "Medium profile and report how many findings it gives and the "
            "most severe one."
        ),
        goal_text=(
            "analyse the given firewall log in VulcansTrace at the Medium "
            "scan profile and report the number of findings and the most "
            "severe one's description"
        ),
        task_text=vtle_analyse_task_text,
        stage_fixture=stage_vtle_fixture,
        launch_subject=launch_vtle,
        drive_scripted_lane=drive_vtle_analyse_lane,
        score_lane=score_vtle_analyse_lane,
        required_steps=VTLE_ANALYSE_ROUTE,
        private_desktop=True,
        subject_identity=vtle_identity,
        native_read=vtle_native_read,
    ),
    "vtle-open-finding": TaskDefinition(
        name="vtle-open-finding",
        description=(
            "Analyse a firewall log in VulcansTrace Linux Edition, select "
            "the most severe finding, and report its rule ID and evidence."
        ),
        goal_text=(
            "analyse the given firewall log in VulcansTrace at the Medium "
            "scan profile, select the most severe finding, report its rule "
            "ID and evidence, and leave it showing selected"
        ),
        task_text=vtle_open_task_text,
        stage_fixture=stage_vtle_fixture,
        launch_subject=launch_vtle,
        drive_scripted_lane=drive_vtle_open_finding_lane,
        score_lane=score_vtle_open_finding_lane,
        required_steps=VTLE_OPEN_ROUTE,
        private_desktop=True,
        subject_identity=vtle_identity,
        native_read=vtle_native_read,
    ),
    "vtle-export-evidence": TaskDefinition(
        name="vtle-export-evidence",
        description=(
            "Analyse a firewall log in VulcansTrace Linux Edition, export "
            "its evidence bundle as evidence.zip, and report what the "
            "application says once it is saved."
        ),
        goal_text=(
            "analyse the given firewall log in VulcansTrace at the Medium "
            "scan profile, export an evidence bundle as evidence.zip in the "
            "folder the Save dialog opens in, and report what VulcansTrace "
            "says once it is saved"
        ),
        task_text=vtle_export_task_text,
        stage_fixture=stage_vtle_fixture,
        launch_subject=launch_vtle,
        drive_scripted_lane=drive_vtle_export_lane,
        score_lane=score_vtle_export_lane,
        required_steps=VTLE_EXPORT_ROUTE,
        private_desktop=True,
        subject_identity=vtle_identity,
        native_read=vtle_native_read,
    ),
}
