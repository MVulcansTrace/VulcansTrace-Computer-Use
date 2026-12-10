#!/usr/bin/env python3
"""Run one fresh-agent lane of a task qualification round.

The round asks a cold agent, holding only the bounded agent MCP projection,
to edit one line of a disposable note, save a copy, reopen it, and report
what it observed; or, with ``--task work-order``, to scroll to, review,
and approve exactly one order in a controlled maintenance queue.
Nothing coaches it and no source changes during a round.

One invocation serves one lane, because a lane must start on a clean
desktop. Qualification combines a model-free control with a passing model
lane on one recorded build.

A real model runs as ``--model deepseek/deepseek-v4-flash --token-cap N``,
called directly from this process (``ops/deepseek_lane.py``) under a total
token cap checked before every request and stated in the task. This module
also keeps the staged fixtures, the model-free controls and the evaluator.

Usage::

    python ops/fresh_pair_round.py --output state/<round> --lane a \\
        --model scripted/deterministic --wheel <whl> --companion <zip> [--task save-copy]
        [--risk-policy FILE]

Receipts land in ``<output>/<lane>/``: ``admission.json`` (preconditions),
``tool-exchange.jsonl`` (every dispatched request), ``budget-proxy-receipt``
``.json`` (dispatch accounting), ``native-post-task.json`` (an independent
AT-SPI read of the subject), and ``verification.json`` (the scored result).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import select
import shutil
import signal
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Collection, Iterator, Mapping, Sequence

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from ops.dispatch_budget_proxy import ManagedBudgetProxy  # noqa: E402
from ops.fresh_pair_tasks import SCRIPTED_MODEL, TASKS, digest  # noqa: E402
from ops import deepseek_lane  # noqa: E402

SCHEMA = "vtcu.fresh_pair_round/1"
AGENT_TOOLS = (
    # The shipped default surface, so a lane is never denied a tool the
    # product gives a real agent. `goal` joined it; an armed
    # lane has it pre-declared and an unarmed lane may still choose to
    # declare one, which is itself worth measuring.
    "windows", "attach", "brief", "find", "navigation_route", "observe",
    "act", "type", "recover", "scroll_into_view", "wait_delta",
    "ancestor_path", "goal", "close",
)
#: Commands the session refuses without an explicit operation mode.
MODE_COMMANDS = frozenset({
    "act", "type", "fill_form", "perform", "recover", "scroll_into_view",
    "attach", "activate", "launch", "close_launch", "close_activation",
    "compositor_click", "compositor_key", "compositor_invoke", "compositor_focus",
})

SYSTEM_PROMPT = (
    "You are a desktop user. Complete the given task using only the provided "
    "vtcu MCP tools. Tool-returned screenshots and accessibility evidence "
    "ground your actions. Never claim a save without observing it. Every "
    "act/type/attach-style tool call must carry mode: \"best_effort\" unless "
    "exact execution is intended."
)


def stated_limit(max_calls: int, token_cap: int | None = None) -> str:
    """The limit the task states: whichever stops the lane first.

    The proxy admits ``max_calls`` tool calls, but a capped lane's token
    budget runs out long before: at 500,000 tokens save-copy runs got 22
    to 26 requests while the task said "Maximum 45 tool calls", and they
    planned against the 45 ("The remaining budget is fine (used 18
    calls)"). A capped lane states its budget instead, with the tool calls
    it holds, keeping back one request for the report and one spare.
    """
    if token_cap:
        calls = deepseek_lane.requests_within(token_cap) - 2
        if calls < max_calls:
            return (f"Your budget is {token_cap:,} tokens in total, enough for about "
                    f"{calls} tool calls, and the run stops when it is spent")
    return f"Maximum {max_calls} tool calls"


def desktop_is_clean() -> tuple[bool, list[str]]:
    """Report whether any subject from a previous round is still running.

    A round starts on a clean desktop or not at all: a leftover window lets
    an agent attach to a document the round never staged.
    """
    found: list[str] = []
    for name in ("gnome-text-editor", "gedit", "ops/real_agent_fixture.py",
                 "(^|/)featherpad( |$)", "(^|/)mousepad( |$)", "(^|/)kcalc( |$)",
                 r"VulcansTrace\.Linux\.Avalonia\.dll"):
        probe = subprocess.run(
            ["pgrep", "-f", name], capture_output=True, text=True,
        )
        if probe.returncode == 0 and probe.stdout.strip():
            found.append(name)
    return not found, found


def lane_environment(lane_root: Path) -> dict[str, str]:
    """Return the isolated editor/agent environment for one lane."""
    return {
        "DISPLAY": ":0",
        "WAYLAND_DISPLAY": "wayland-0",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
        "GDK_BACKEND": "x11",
        "GTK_A11Y": "atspi",
        "GSETTINGS_BACKEND": "memory",
        "XDG_CONFIG_HOME": str(lane_root / "config"),
        "XDG_DATA_HOME": str(lane_root / "data"),
        "XDG_CACHE_HOME": str(lane_root / "cache"),
    }


def _spawn_announcing(
    command: Callable[[int], list[str]], *, environment: Mapping[str, str], log: Path,
    timeout: float = 20.0,
) -> tuple[subprocess.Popen, str]:
    """Start a server that writes one line to a descriptor once it is ready."""
    read_end, write_end = os.pipe()
    try:
        with log.open("w") as stderr:
            process = subprocess.Popen(
                command(write_end), pass_fds=(write_end,), env=dict(environment),
                stdout=subprocess.DEVNULL, stderr=stderr,
            )
    except BaseException:
        os.close(read_end)
        raise
    finally:
        os.close(write_end)
    with os.fdopen(read_end) as announced:
        ready, _, _ = select.select([announced], [], [], timeout)
        line = announced.readline().strip() if ready else ""
    if not line:
        process.kill()
        process.wait()
        raise RuntimeError(f"{command(0)[0]} did not come up; see {log}")
    return process, line


def _x_display_answers(number: int) -> bool:
    """Whether an X server listens on this display number.

    WSLg mounts ``/tmp/.X11-unix`` read-only, so a server started on this
    host listens on the abstract socket alone and no file shows it.
    """
    for address in (f"\0/tmp/.X11-unix/X{number}", f"/tmp/.X11-unix/X{number}"):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            try:
                probe.connect(address)
            except OSError:
                continue
            return True
    return False


class PrivateDesktop:
    """An X display and a session bus that one lane owns.

    VulcansTrace Linux Edition has only been driven under an Xvfb of its own
    with its own session bus. A lane for it gets the same, so nothing it
    opens reaches the operator's desktop or that desktop's accessibility
    bus. The display is the first free number from ``:220``: Xvfb cannot
    pick one itself here (``-displayfd`` gives up where it cannot make the
    socket's file, and WSLg's ``/tmp/.X11-unix`` is read-only).
    """

    SCHEMA = "vtcu.private_desktop/1"
    SCREEN = "2048x1280x24"

    def __init__(self, lane_root: Path) -> None:
        self.lane_root = lane_root
        self.runtime: Path | None = None
        self.display: subprocess.Popen | None = None
        self.bus: subprocess.Popen | None = None
        self.environment: dict[str, str] = {}

    def start(self) -> dict[str, str]:
        """Start the display, then the bus; return the variables that reach
        them. ``stop`` is owed even when this raises half way."""
        # A socket's path holds 107 bytes and a lane root is longer, so the
        # bus's socket lives in a short folder of its own.
        self.runtime = Path(tempfile.mkdtemp(prefix="vtcu-desktop-"))
        shown = {"DISPLAY": self._start_display(), "XDG_RUNTIME_DIR": str(self.runtime)}
        address = f"unix:path={self.runtime / 'bus'}"
        self.bus, _announced = _spawn_announcing(
            lambda fd: ["dbus-daemon", "--session", f"--address={address}",
                        "--nofork", f"--print-address={fd}"],
            environment={**os.environ, **shown}, log=self.lane_root / "private-bus.log",
        )
        self.environment = {**shown, "DBUS_SESSION_BUS_ADDRESS": address}
        self._record(stopped=None)
        return dict(self.environment)

    def _start_display(self) -> str:
        """Start Xvfb on the first display number nothing answers on."""
        log = self.lane_root / "private-display.log"
        for number in range(220, 260):
            if _x_display_answers(number):
                continue
            with log.open("w") as stderr:
                process = subprocess.Popen(
                    ["Xvfb", f":{number}", "-screen", "0", self.SCREEN, "-nolisten", "tcp"],
                    stdout=subprocess.DEVNULL, stderr=stderr)
            deadline = time.monotonic() + 20
            while process.poll() is None and time.monotonic() < deadline:
                if _x_display_answers(number):
                    self.display = process
                    return f":{number}"
                time.sleep(0.05)
            if process.poll() is None:
                process.kill()
                process.wait()
        raise RuntimeError(f"Xvfb did not come up on a display from :220 to :259; see {log}")

    def stop(self) -> dict[str, Any]:
        """Stop whatever still runs on this desktop, then its bus, then its
        display, and say what was stopped in that order."""
        stopped: list[dict[str, Any]] = []
        if self.runtime is not None:
            # Everything started on this desktop carries its runtime folder:
            # the subject, the tool's server, and the services the bus
            # started (the accessibility bus and registry among them).
            own = [process.pid for process in (self.bus, self.display) if process is not None]
            stopped += [
                {"what": "leftover", **row}
                for row in reap_lane_leftovers(
                    {"XDG_RUNTIME_DIR": str(self.runtime)}, names=None,
                    variable="XDG_RUNTIME_DIR", spare=own)
            ]
        for what, process in (("bus", self.bus), ("display", self.display)):
            if process is None:
                continue
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            stopped.append({"what": what, "pid": process.pid, "exit": process.returncode})
        if self.runtime is not None:
            shutil.rmtree(self.runtime, ignore_errors=True)
        return self._record(stopped=stopped)

    def _record(self, *, stopped: list[dict[str, Any]] | None) -> dict[str, Any]:
        """Write what this desktop is, as it starts and again as it ends: a
        record that only appears at teardown is absent when a lane has to be
        stopped from outside."""
        record = {
            "schema": self.SCHEMA,
            "environment": dict(self.environment),
            "pids": {name: process.pid for name, process in
                     (("display", self.display), ("bus", self.bus)) if process is not None},
            "stopped": stopped,
        }
        (self.lane_root / "private-desktop.json").write_text(json.dumps(record, indent=2) + "\n")
        return record


_CANCEL_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def _interrupt(signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt(f"round_driver_signal_{signum}")


@contextlib.contextmanager
def lane_desktop(lane_root: Path, *, private: bool) -> Iterator[dict[str, str]]:
    """Yield the variables of the desktop a lane's subject runs on.

    None for a task on the operator's desktop. For a task with a desktop of
    its own, the display and bus start here and stop when the lane leaves,
    however it leaves: the signals a round is cancelled with are an
    exception for as long as the desktop is up.
    """
    if not private:
        yield {}
        return
    desktop = PrivateDesktop(lane_root)
    installed = {number: signal.signal(number, _interrupt) for number in _CANCEL_SIGNALS}
    try:
        yield desktop.start()
    finally:
        desktop.stop()
        for number, previous in installed.items():
            signal.signal(number, previous)


def build_budget_config(
    lane_root: Path, *, lane: str, environment: Mapping[str, str],
    mcp_python: Path, windows_python: str | None, windows_repo: str | None,
    max_calls: int, deadline_monotonic: float, started_monotonic: float,
    arm_goal: str | None = None,
    risk_policy: Path | None = None,
) -> dict[str, Any]:
    """Return the budget-proxy MCP config wrapping the recording proxy.

    Three layers: the agent speaks to the budget proxy, which admits a
    bounded number of calls and forwards to the recording proxy, which logs
    every dispatched request and forwards to the installed server.

    ``arm_goal`` declares the session's goal at startup. It is the only
    honest way to compare an armed lane with an unarmed one: both lanes get
    byte-identical task text, so the difference measured is the ledger in
    the responses and not a better-instructed agent.

    ``risk_policy`` is the operator's file the lane's session starts under
    (``mcp --risk-policy``), as an absolute path: the recorder starts the
    server from another working directory.
    """
    underlying = [
        str(mcp_python), "-I", "-m", "src", "mcp",
    ]
    if windows_python and windows_repo:
        underlying += ["--federate-windows", "--windows-python", windows_python,
                       "--windows-repo", windows_repo]
    else:
        # One surface for every lane of a linux cell: 21 tools admitted,
        # the 14 defaults plus 7 compositor opt-ins. Every control and
        # DeepSeek lane recorded so far ran on it, and gate 4
        # `shared_build` compares wheel digests only, so a lane on the
        # 14-tool surface would compose with them unnoticed. Same wheel,
        # same surface, or the round is not one round.
        underlying += ["--compositor-tools"]
    underlying += ["--output", str(lane_root / "session"), "--no-initial-observe",
                   "--verbosity", "compact", "--no-selector-memory"]
    if arm_goal:
        underlying += ["--goal", arm_goal]
    if risk_policy:
        underlying += ["--risk-policy", str(risk_policy)]
    recorder = [
        str(REPO / "ops/tool_exchange_recorder.py"),
        "--log", str(lane_root / "tool-exchange.jsonl"),
        "--underlying-command-json", json.dumps(underlying),
        "--strip-pythonpath",
    ]
    budget = [
        str(REPO / "ops/dispatch_budget_proxy.py"),
        "--max-requests", str(max_calls),
        "--max-mutations", str(max_calls),
        "--deadline-monotonic", repr(deadline_monotonic),
        "--started-monotonic", repr(started_monotonic),
        "--collection-id", f"target-address-fresh-{lane}",
        "--log", str(lane_root / "budget-events.jsonl"),
        "--receipt", str(lane_root / "budget-proxy-receipt.json"),
        "--", sys.executable, *recorder,
    ]
    return {"mcpServers": {"vtcu": {
        "command": sys.executable, "args": budget,
        "env": {"PYTHONPATH": str(REPO), **dict(environment)},
    }}}


class ScriptedClient:
    """One bounded JSON-RPC connection for the model-free lane.

    It speaks to the same budget proxy the agent lanes use, so the scripted
    lane is accounted, recorded, and bounded identically. The only
    difference is what decides the next call.
    """

    def __init__(self, config: Mapping[str, Any], *, lane_root: Path,
                 environment: Mapping[str, str], deadline: float) -> None:
        server = config["mcpServers"]["vtcu"]
        self.deadline = deadline
        self.serial = 0
        self.pending = bytearray()
        self.calls: list[dict[str, Any]] = []
        #: The text block of the last tool reply, exactly as the server sent it.
        self.last_text: str | None = None
        self.log = (lane_root / "scripted-stderr.log").open("w")
        self.proc = subprocess.Popen(
            [server["command"], *server["args"]], cwd=lane_root,
            env={**os.environ, **dict(environment), **dict(server.get("env") or {})},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
        )

    def _rpc(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.serial += 1
        request = {"jsonrpc": "2.0", "id": self.serial, "method": method,
                   "params": dict(params)}
        self.proc.stdin.write((json.dumps(request) + "\n").encode())
        self.proc.stdin.flush()
        while True:
            while b"\n" in self.pending:
                line, _, rest = self.pending.partition(b"\n")
                self.pending = bytearray(rest)
                if not line.strip():
                    continue
                message = json.loads(line)
                if message.get("id") == self.serial:
                    return message
            if time.monotonic() >= self.deadline:
                raise TimeoutError("scripted lane deadline before response")
            data = os.read(self.proc.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError("scripted lane EOF before response")
            self.pending.extend(data)

    def call(self, name: str, arguments: Mapping[str, Any] | None = None, *,
             default_mode: bool = True) -> dict[str, Any]:
        """Dispatch one tool call and return its parsed payload.

        A transport-level or tool-level error is returned as a payload, never
        raised: where the sequence stops is the measurement. ``default_mode``
        fills in ``best_effort`` for the scripted control; a model lane passes
        False so the model's own arguments reach the tool unchanged.
        """
        wire_arguments = dict(arguments or {})
        if default_mode and name in MODE_COMMANDS:
            # The lane is the caller: default best_effort, keep any mode a
            # server-authored request (e.g. a navigation_route step) carried.
            wire_arguments.setdefault("mode", "best_effort")
        message = self._rpc("tools/call",
                            {"name": name, "arguments": wire_arguments})
        self.last_text = None
        if "error" in message:
            payload: dict[str, Any] = {"error": str(message["error"]), "status": "error"}
        else:
            result = message.get("result") or {}
            text = next((block.get("text") for block in result.get("content") or []
                         if block.get("type") == "text"), None)
            self.last_text = text
            try:
                payload = json.loads(text) if text else {}
            except ValueError:
                payload = {"error": "unparsable tool payload", "text": text}
            if result.get("isError"):
                payload.setdefault("status", "error")
        self.calls.append({"tool": name, "arguments": wire_arguments,
                           "payload": payload})
        return payload

    def close(self) -> None:
        try:
            self.call("close")
        except Exception:
            pass
        for stream in (self.proc.stdin, self.proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()


def reap_lane_leftovers(
    environment: Mapping[str, str],
    *,
    names: Sequence[str] | None = ("gnome-text-editor", "featherpad", "mousepad", "kcalc",
                                   "dotnet"),
    grace: float = 10.0,
    variable: str = "XDG_CONFIG_HOME",
    spare: Collection[int] = (),
) -> list[dict[str, Any]]:
    """Stop subject processes started from this lane's environment that outlived it.

    The lane ends the editor it launched, and only that one. A model that
    closed it and relaunched it through ``attach {exe, arguments}`` left a
    second editor running after the run, and the next two lanes refused a
    dirty desktop. Such a process is the lane's own: it carries the lane's
    private ``XDG_CONFIG_HOME``, which nothing outside the lane uses. Only a
    process with one of ``names`` AND that exact value is stopped; every
    stop is returned so the lane records it.

    ``variable`` names another value of the lane's own to go by, ``names``
    of ``None`` stops whatever carries it, and ``spare`` lists processes
    the caller ends itself.
    """
    marker = f"{variable}={environment.get(variable, '')}".encode()
    if marker.endswith(b"="):
        return []
    reaped: list[dict[str, Any]] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) in (os.getpid(), *spare):
            continue
        try:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
            env = (entry / "environ").read_bytes().split(b"\0")
        except OSError:
            continue
        if not argv[0]:
            continue
        if names is not None and os.path.basename(argv[0].decode(errors="replace")) not in names:
            continue
        if marker not in env:
            continue
        pid = int(entry.name)
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + grace
        while _process_alive(entry) and time.monotonic() < deadline:
            time.sleep(0.1)
        signal_used = "SIGTERM"
        if _process_alive(entry):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
            signal_used = "SIGKILL"
        reaped.append({
            "pid": pid,
            "argv": [part.decode(errors="replace") for part in argv if part],
            "signal": signal_used,
        })
    return reaped


def _process_alive(entry: Path) -> bool:
    """Whether ``/proc/<pid>`` is a running process: a zombie's empty
    ``cmdline`` (ended, not yet reaped) is not."""
    try:
        return bool((entry / "cmdline").read_bytes())
    except OSError:
        return False


def write_teardown_manifest(
    lane_root: Path, **children: subprocess.Popen | int | None
) -> Path:
    """Record every pid this lane owns, so cancelling it needs no guesswork.

    A lane was cancelled with `pkill -f ops.fresh_pair_round` and
    `pkill -f gnome-text-editor`. Neither pattern matches the budget proxy or
    the `-I` interpreter, so the survivors kept writing into the lane root;
    the relaunch then refused a non-empty `--output` and the round had to be
    assembled across two roots.
    A pattern guess is the wrong
    instrument - the pids are known here, at the only place that knows them.

    Written as the children start and refreshed as they end, because a
    manifest that only appears at teardown is absent exactly when a lane
    has to be killed from outside. Accepts a bare pid as well as a handle,
    because the two children that most need recording - the budget proxy
    and its server - are spawned `start_new_session=True` and are reported
    as numbers, not as this process's children.
    """
    recorded: dict[str, Any] = {}
    for name, child in children.items():
        if child is None:
            continue
        if isinstance(child, int):
            # Not our child: `poll()` does not exist and `waitpid` would be
            # a lie. Liveness for these is the caller's signal 0, not ours.
            recorded[name] = {"pid": child, "running": None, "own_session": True}
        else:
            recorded[name] = {"pid": child.pid, "running": child.poll() is None,
                              "own_session": False}
    manifest = {
        "schema": "vtcu.lane_teardown/1",
        "lane_root": str(lane_root),
        "round_driver_pid": os.getpid(),
        "children": recorded,
        "note": ("kill the round driver pid last; own_session children "
                 "survive the round driver and must be signalled directly"),
    }
    path = lane_root / "teardown.json"
    path.write_text(json.dumps(manifest, indent=2) + "\n")
    return path


def classify_lane(
    *, scripted: Mapping[str, Any], result: Mapping[str, Any],
) -> dict[str, Any]:
    """Say what the scripted lane's outcome licenses us to conclude.

    The pair alone cannot separate a tool defect from a model's limits, so
    this verdict is the discriminator: it holds no model.

    It used to default to a class-1 tool defect whenever a stop offered no
    candidate list, which made *absence of evidence about the driver* read
    as *evidence about the tool*. Five model-free runs of `picker-reopen`
    were all scored `tool_owned_certain` and all five were bugs in the
    instrument - two addressing errors and a fixture that never staged.
    The default is now inverted: a
    class-1 claim must be earned by a contract self-violation the lane
    names, and everything else that stops short is untriaged.
    """
    if scripted.get("completed") and result.get("passed"):
        verdict = "tool_prerequisites_present"
        licenses = (
            "A model-free sequence reached the goal on these artifacts, so an "
            "agent lane's failure on the same artifacts is agent cognition, "
            "not a missing tool capability. Message and shape complaints stay "
            "judgment calls needing explicit sign-off."
        )
    elif scripted.get("contract_violation"):
        verdict = "tool_owned_certain"
        licenses = (
            "The lane names a promise the tool made and then broke, so the "
            "stop is positive evidence about the source with no model in it. "
            "This licenses a source change."
        )
    elif scripted.get("completed"):
        verdict = "control_stop_untriaged"
        licenses = (
            "The driver declared completion but independent scoring rejected "
            "it. The driver's completion check may be wrong; successful tool "
            "calls alone do not prove a broken promise. This licenses nothing "
            "until the discrepancy is triaged."
        )
    elif scripted.get("premise_held") is False:
        verdict = "fixture_premise_absent"
        licenses = (
            "The task's staged premise is not true in the world, so this run "
            "measured the lane's own fixture and not the tool. It licenses "
            "nothing; repair the staging and re-run."
        )
    elif scripted.get("disambiguation_offered") or scripted.get("unused_offers"):
        # The tool answered with a way forward and the lane did not take it.
        # Calling that a tool defect is the overfitting the control lane
        # exists to prevent.
        verdict = "control_lane_addressing_error"
        licenses = (
            "The tool offered an address that resolves the stop and the lane "
            "did not use it, so the driver's addressing was wrong. This "
            "licenses nothing about the tool; fix the driver and re-run."
        )
    else:
        verdict = "control_stop_untriaged"
        licenses = (
            "A model-free sequence stopped short and nothing in the evidence "
            "says whose fault that is: the tool offered no way forward, and "
            "the lane proved neither its premise nor a broken promise. This "
            "licenses nothing until it is triaged - it is a question, not a "
            "verdict."
        )
    return {
        "schema": "vtcu.fresh_pair_classification/2",
        "verdict": verdict,
        "stopped_at": scripted.get("stopped_at"),
        "refusal": scripted.get("refusal"),
        "steps_completed": sum(1 for row in scripted.get("steps") or []
                               if not row.get("refusal")),
        "steps_total": len(scripted.get("steps") or []),
        "passed": bool(result.get("passed")),
        # The evidence the verdict was read from, so a reader can disagree
        # with the classification without re-running the lane.
        "evidence": {
            "unused_offers": list(scripted.get("unused_offers") or []),
            "premise_held": scripted.get("premise_held"),
            "contract_violation": scripted.get("contract_violation"),
        },
        "licenses": licenses,
    }


def native_document_read(
    lane_root: Path, pid: int, environment: Mapping[str, str],
) -> dict[str, Any]:
    """Read the editor's own text through AT-SPI, independent of the tool.

    The agent's report is scored against this, never against itself.
    """
    script = (
        "import json, sys\n"
        "import pyatspi\n"
        "pid = int(sys.argv[1])\n"
        "rows = []\n"
        "def walk(node, path):\n"
        "    try:\n"
        "        role = node.getRoleName()\n"
        "    except Exception:\n"
        "        return\n"
        "    if role in {'text', 'label', 'document text', 'document frame'}:\n"
        "        try:\n"
        "            text = node.queryText()\n"
        "            body = text.getText(0, text.characterCount)\n"
        "        except Exception:\n"
        "            body = None\n"
        "        if body:\n"
        "            rows.append({'path': path, 'role': role, 'text': body})\n"
        "    for index in range(node.childCount):\n"
        "        try:\n"
        "            child = node.getChildAtIndex(index)\n"
        "        except Exception:\n"
        "            continue\n"
        "        if child is not None:\n"
        "            walk(child, path + [index])\n"
        "for application in pyatspi.Registry.getDesktop(0):\n"
        "    try:\n"
        "        if application.get_process_id() != pid:\n"
        "            continue\n"
        "    except Exception:\n"
        "        continue\n"
        "    for index in range(application.childCount):\n"
        "        walk(application.getChildAtIndex(index), [index])\n"
        "print(json.dumps({'pid': pid, 'visible_texts': rows}))\n"
    )
    probe = subprocess.run(
        [sys.executable, "-c", script, str(pid)],
        env={**os.environ, **environment}, capture_output=True, text=True,
        timeout=120,
    )
    try:
        payload = json.loads(probe.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        payload = {"pid": pid, "visible_texts": [], "error": probe.stderr[-400:]}
    (lane_root / "native-post-task.json").write_text(json.dumps(payload) + "\n")
    return payload


def lane_exit_code(result: Mapping[str, Any]) -> int:
    """0 pass, 1 task failure, 3 over budget, 4 budget asked and unmeasured,
    5 not scoreable because the lane was taken away from the model.

    Correctness and cost are separate answers. Folding an expensive pass
    into ``passed`` would lose the task verdict; ignoring it would let
    verbosity drift back unnoticed, which is how 6.4 KB/call happened.

    ``within_budget`` is None for two different reasons and they are not
    the same answer. No ceiling was passed: nothing was asked, so exit 0.
    A ceiling WAS passed and the payload could not be measured: the
    question was asked and went unanswered, so it must not read as a met
    one. Before ``call_response`` existed this exact path reported a
    fabricated 4 B/call and passed every ceiling; making the field abstain
    fixed the number but left the verdict reachable only through a visible
    null, which is a cost gate that still cannot fail.

    Exit 5 is the same principle applied to ownership: a lane the provider
    refused did not fail the task, and returning 1 for it told every
    caller - the round driver, a shell loop, a future reader - that the
    model had. It is checked before the budget codes because a lane that
    never got to drive has no cost verdict worth reporting. It reads the
    recorded stop owner rather than a separate scoreable flag, so there
    is exactly one place a lane's ownership is stated and no second field
    that could disagree with it.
    """

    if not result.get("passed"):
        if (result.get("stop") or {}).get("owner") in ("provider", "harness"):
            return 5
        return 1
    payload = result.get("payload") or {}
    within = payload.get("within_budget")
    if within is False:
        return 3
    if within is None and payload.get("budget_bytes_per_call") is not None:
        return 4
    return 0


# Model names are provider-tagged by prefix rather than enumerated, so a new
# model from a known vendor reads as that vendor.
_PROVIDER_PREFIXES: tuple[tuple[str, str], ...] = (
    ("minimax", "MiniMax"),
    ("glm", "Z.ai"),
    ("zai/", "Z.ai"),
    ("gemini", "Google"),
    ("claude", "Anthropic"),
    ("qwen", "Alibaba"),
    ("deepseek", "DeepSeek"),
)


def provider_of(model: str) -> str:
    """Name the vendor behind a lane's model.

    The admission records it, the exit bar reports the providers whose
    lanes passed, and a lane served by another vendor than the one it
    requested reads `model_substituted`.
    """
    if model == SCRIPTED_MODEL:
        return "scripted"
    lowered = model.lower()
    for prefix, provider in _PROVIDER_PREFIXES:
        if prefix in lowered:
            return provider
    return f"unknown:{model}"


_TOOL_OWNED_VERDICTS = frozenset({"tool_owned_certain", "tool_drivable_but_goal_unmet"})
# Stops with no owner in the evidence. Not tool defects - and not nothing,
# either, which is why they get a gate of their own.
_UNTRIAGED_VERDICTS = frozenset({"control_stop_untriaged", "fixture_premise_absent"})


def evaluate_task_exit(
    *,
    control: Mapping[str, Any] | None,
    runs: Sequence[Mapping[str, Any]],
    task: str | None = None,
    route_coverage: Mapping[str, Any] | None = None,
    route_coverage_blocking: bool = True,
) -> dict[str, Any]:
    """Decide whether a task's fresh-agent evidence clears the exit bar.

    The bar this replaces was "two consecutive rounds, one per model, every
    task >= 4/5, on unchanged artifacts", with both lanes of a pair required
    to pass together (``admission.repeat_only_if_both_pass``). Five rounds
    scored 0/2, 0/2, 1/2, 0/2, 1/2 and it never closed - not because the
    tool could not do the task, but because a simultaneity requirement makes
    the bar depend on the weakest model in the pair. The measured floor is
    15 model-free calls with zero refusals; lane b of the last round used 32
    of its 45 on orientation and no tool defect was found. Two providers
    have each completed the task (MiniMax-M3, GLM-5.3-Flash) - never inside
    one round.

    So the two questions are separated, because they have different owners:

    * **Is the tool complete for this task?** The model-free control lane
      answers it. Nothing else can, and no agent lane is needed.
    * **Can agents navigate it?** A passing model lane on the same build,
      with every failure triaged.

    Gates, all required:

    1. ``control_lane_clears`` - the control lane reached the goal, so no
       prerequisite is missing and no step is unreachable.
    2. ``no_open_tool_defect`` - no run is owned by the tool. One
       tool-owned lane blocks regardless of how many others passed.
    3. ``agent_lane_passes`` - at least one model lane passed. The scripted
       control never counts: it answers the first question, not this one.
    4. ``shared_build`` - every passing run cites the same build digest.
       Passes on different builds are not a joint claim, and a run that
       recorded no digest cannot be counted into one.
    5. ``no_untriaged_stop`` - no run stopped short for a reason nobody has
       assigned an owner. This gate exists because the alternative is
       worse: the classifier used to resolve that ignorance *towards* a
       source-owned defect, which would license fixing code that is not
       broken. An untriaged stop blocks the bar without accusing the tool.
    6. ``verified_providers`` - every passing agent lane names the model
       that actually answered it. A requested `--model` is a request an
       endpoint may ignore: five lanes once asked for `zai/glm-5.3-flash`
       and were served `MiniMax-M3` throughout. Passing providers are read
       from the served models, and a lane with no served-model receipt is
       refused rather than credited to the model it asked for.
    7. ``control_covers_required_route`` - the control lane actually walked
       every step its task's prompt demands, checked against
       ``TaskDefinition.required_steps`` rather than the driver's own
       verdict. Gate 1 never reads the prompt, so without this a control
       that skips a demanded step certifies a route it never drove;
       windows-native did that for seven rounds. **Blocking**
       (bar ``/5``): the stated precondition - save-copy's
       scorer telling a genuine reopen from a Save-As retarget - is met,
       and the extended control clears the real route model-free at 27
       calls / 26 steps, coverage 3/3. Pass ``route_coverage_blocking=False``
       to report without failing. An UNDECLARED route is still only
       reported: blocking a task nobody has analysed is an accusation.

    Deliberately absent: consecutive rounds, both lanes of a pair passing
    together, and (since ``/6``) passes from two providers. None of them
    measures the tool, and the real-model lane is DeepSeek alone. A run's
    build is what makes its pass composable; when it happened is not. The
    optional ``task`` is a receipt label only: it names which task the
    verdict scored and never touches a gate.
    """

    control_verdict = (control or {}).get("verdict")
    passing = [run for run in runs if run.get("passed") is True]
    tool_owned = [
        {
            "model": run.get("model"),
            "reason": run.get("classification") or run.get("owner"),
        }
        for run in runs
        if run.get("owner") == "tool"
        or run.get("classification") in _TOOL_OWNED_VERDICTS
    ]
    # Passing providers are read from the models that *answered*, never
    # from a requested name the endpoint may have ignored.
    providers = sorted({
        provider_of(name)
        for run in passing
        for name in (run.get("served_models") or [run.get("model") or ""])
        if provider_of(str(name)) != "scripted"
    })
    unverified_provider = [
        {"lane": run.get("lane"), "requested": run.get("model")}
        for run in passing
        if provider_of(str(run.get("model") or "")) != "scripted"
        and not run.get("served_models")
    ]
    builds = {run.get("build") for run in passing}
    shared_build = len(builds) == 1 and None not in builds
    untriaged = [
        {"model": run.get("model"), "lane": run.get("lane")}
        for run in runs
        # A membership test alone made this gate unfailable for the case it
        # exists to catch. Two lanes both FAILED and both carried
        # `classification: null`, so `None in _UNTRIAGED_VERDICTS` was False
        # and two never-classified stops read as fully triaged. The whole
        # point of the gate (AGENTS.md) is that "a stop with no owner in the
        # evidence blocks the bar without accusing the tool" - and no owner
        # is exactly what an absent classification means. A lane that did
        # not pass and was never classified is untriaged BY DEFINITION;
        # only a passing lane needs no owner for its stop, because it has
        # no stop.
        #
        # This WIDENS RETROACTIVELY: every previously scored
        # failing lane that carries neither `owner` nor `classification`
        # now reads untriaged when its round is re-evaluated. Written
        # assessments are never re-derived, so those records stand exactly
        # as recorded (the rule, "no prior verdict
        # changes") - but a reader re-running the bar on an old round will
        # see a gate flip, and it is not a new failure in that round. It is
        # this gate becoming able to fail at all. Recording ownership in
        # the machine field, not only in an assessment's prose, is what
        # clears it: prose is invisible to every downstream reader.
        if run.get("classification") in _UNTRIAGED_VERDICTS
        or (run.get("passed") is not True
            and not run.get("classification") and not run.get("owner"))
    ]
    if (control or {}).get("verdict") in _UNTRIAGED_VERDICTS:
        untriaged.append({"model": SCRIPTED_MODEL, "lane": "control"})

    # Gate 7, PROMOTED TO BLOCKING (bar /5).
    #
    # `control_lane_clears` is computed from the control driver's own verdict
    # and never reads the task prompt, so a control that skips a
    # prompt-demanded step certifies a route it never drove. windows-native
    # did exactly that for seven rounds and it was caught by a human reading
    # the driver, not by a gate.
    #
    # The stated precondition - "promote it once the scorer can distinguish
    # a genuine reopen from a Save-As retarget" - is met. `_saved_a_copy`
    # and `_opened_the_copy` now require a named AND committed save, and a
    # close followed by an open route, the copy named, and a confirm on an
    # Open affordance. The save-copy control was extended to walk that
    # route and clears it model-free on a wheel built from the source that
    # contains this gate: 27 calls, 26/26,
    # coverage 3/3, verified installed from a neutral
    # cwd.
    # The earlier clears were on a wheel built BEFORE the
    # bar id moved to /5, so they proved the driver and not this build.
    #
    # Effect on the earlier qualification: written
    # assessments are never re-derived, so that record stands as recorded
    # (the rule, "no prior verdict changes"). A NEW
    # evaluation of those lanes reports the control short, which is true -
    # it covered 1 of 3, missing close_the_buffer and reopen_the_copy.
    # That is MEASURED, not asserted: a route-coverage rescore replays each lane's recorded calls through
    # evaluate_route_coverage read-only. It matters that it is written
    # down, because that round's own control/verification.json still says
    # genuine_reopen true and post_reopen_contents_verified true - the
    # very false positive being withdrawn - and nothing supersedes it.
    # Both provider lanes re-score 3/3 and remain standing evidence;
    # re-qualification needs a fresh round on a current wheel.
    # The bar id moved to /5 with this change so two different bars never
    # share one name in a durable record.
    #
    # An UNDECLARED route is reported, never failed: blocking a task nobody
    # has analysed would be an accusation, not evidence.
    coverage = dict(route_coverage or {})
    route_complete = coverage.get("complete") if coverage else None
    route_short = route_complete is False

    gates = {
        "control_lane_clears": control_verdict == "tool_prerequisites_present",
        "no_open_tool_defect": not tool_owned,
        "agent_lane_passes": bool(providers),
        "shared_build": shared_build,
        "no_untriaged_stop": not untriaged,
        "verified_providers": not unverified_provider,
        "control_covers_required_route": (
            not route_short if route_coverage_blocking else True
        ),
    }
    blocked_on = [name for name, met in gates.items() if not met]
    return {
        "schema": "vtcu.task_exit_bar/6",
        "task": task,
        "qualified": not blocked_on,
        "gates": gates,
        "blocked_on": blocked_on,
        "control_verdict": control_verdict,
        "passing_providers": providers,
        "tool_owned_runs": tool_owned,
        "untriaged_runs": untriaged,
        "unverified_provider_runs": unverified_provider,
        "passing_builds": sorted(str(build) for build in builds if build),
        "run_count": len(runs),
        "route_coverage": coverage or None,
        "route_coverage_declared": bool(coverage.get("declared")),
        "route_coverage_blocking": bool(route_coverage_blocking),
        # Visible even when the gate is advisory, so a short control cannot
        # be silently carried by a qualification.
        "control_route_short": route_short,
    }


def collect_runs(round_roots: Sequence[Path]) -> list[dict[str, Any]]:
    """Read one run record per scored lane under the given round roots.

    Scoring is never re-derived here: ``verification.json`` already holds
    the artifact-only verdict, and ``admission.json`` holds the build it ran
    against. A lane whose admission was pruned yields ``build: None``, which
    the ``shared_build`` gate refuses to count rather than assume.
    """
    runs: list[dict[str, Any]] = []
    for root in round_roots:
        for verification in sorted(Path(root).glob("*/verification.json")):
            lane = verification.parent
            result = json.loads(verification.read_text())
            admission_path = lane / "admission.json"
            admission = (
                json.loads(admission_path.read_text())
                if admission_path.exists()
                else {}
            )
            # A scripted lane records its whole classification object; an
            # agent lane records nothing here. The gates compare verdicts,
            # so read the verdict out rather than making every caller
            # handle both shapes.
            classification = result.get("classification")
            if isinstance(classification, Mapping):
                classification = classification.get("verdict")
            runs.append({
                "round": Path(root).name,
                "lane": lane.name,
                "model": result.get("model"),
                # What answered, as distinct from what was asked for.
                "served_models": result.get("served_models") or [],
                "passed": result.get("passed"),
                "build": admission.get("wheel_sha256"),
                # `lane_stop_owner` IS NOW A SCORER THAT EMITS `owner`
                # and this comment used to open by saying no
                # scorer ever would. The reason it said so still holds and
                # is the reason the new one is narrow: `owner` is the field
                # `no_untriaged_stop` keys on, so a gate that was just made
                # failable would otherwise be clearable by typing a string
                # into a JSON file with nothing checking it. That is how I
                # cleared it once, an hour before withdrawing it as
                # contradicted by the same round's own recorded fact.
                #
                # So the rule is unchanged - an ownership claim must carry
                # `owner_evidence` naming why, or it does not count as
                # triage here - and the new emitter obeys it rather than
                # bypassing it: it may only say `provider` or `harness`,
                # only for a lane that did not pass, and only by quoting
                # the launcher's own recorded status back as evidence. It
                # cannot say `tool`, which stays hand-recorded, because no
                # artifact can establish that the tool was at fault. This
                # validates the claim's SHAPE, never its correctness -
                # which is a human judgment - but it stops a bare token
                # from silently clearing a blocking gate.
                "owner": (result.get("owner")
                          if result.get("owner_evidence") else None),
                # Carried, not merely validated: a reader asking WHY a lane
                # counts as triaged would otherwise have to open the lane
                # tree by hand.
                "owner_evidence": result.get("owner_evidence"),
                "classification": classification,
                # A receipt that was RE-DERIVED after its run says so here or
                # nowhere: this whitelist is the whole run record, so a
                # provenance block stamped into verification.json was
                # invisible to every reader downstream of it. None for a
                # receipt its own lane wrote, which is the normal case.
                "rescore_provenance": result.get("rescore_provenance"),
            })
    return runs


def served_models(lane_root: Path) -> list[str]:
    """Name every model that actually answered in this lane, from the stream.

    The agent stream reports the serving model on each assistant message.
    That is the only place the truth appears: `--model` is a request the
    endpoint may quietly ignore. The DeepSeek lane writes `agent-output.jsonl`
    with `assistant` rows carrying `message.model`.
    """
    names: list[str] = []
    transcript = lane_root / "agent-output.jsonl"
    if transcript.exists():
        for line in transcript.read_text().splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict) or row.get("type") != "assistant":
                continue
            message = row.get("message")
            name = message.get("model") if isinstance(message, dict) else None
            if isinstance(name, str) and name and name not in names:
                names.append(name)
    return names


# Who ended a lane, as its driver already recorded it in
# `agent/process-result.json` (the DeepSeek lane writes one for every lane
# it runs). The round scorer used to read none of it and stamp a bare
# `passed: false`, which is indistinguishable from the model failing the
# task. One lane is the measured case: a terminal HTTP 429
# (`insufficient_quota`) nine calls in, return code 1, scored as a
# failure, and kept out of the round only by a hand-written paragraph in
# the assessment. Prose is invisible to every downstream reader, so the
# ownership has to be in the machine field.
#
# `deadline_exceeded` is DELIBERATELY ABSENT. Running out of the harness
# clock is an agent-owned stop here and always has been,
# so mapping it would retroactively excuse a whole class of
# real failures. Only a transport that refused and a harness that broke
# take the lane away from the model.
_STOP_OWNERS: dict[str, str] = {
    "provider_refused": "provider",
    "provider_transport_error": "provider",
    "harness_refused": "harness",
    "harness_error": "harness",
    "interrupted": "harness",
    # Admitted, then never asked a single model turn: there is no drive to
    # score, whatever else the tree contains.
    "preflight_admitted_no_model_request": "harness",
}


def lane_stop_owner(lane_root: Path) -> dict[str, Any]:
    """Read the lane driver's own receipt and say who ended this lane.

    Returns ``owner: None`` for a lane that ran to its own conclusion -
    including one that exhausted its budget or its clock, which the model
    owns. A lane with no receipt is unowned too; this reads evidence and
    never guesses.
    """
    receipt: Mapping[str, Any] = {}
    # The driver's own receipt is authoritative. `lane_root/process-result
    # .json` is the ROUND's record of the child process and carries no
    # status vocabulary, so it is not a fallback for this question.
    path = lane_root / "agent" / "process-result.json"
    if path.exists():
        try:
            loaded = json.loads(path.read_text())
        except (ValueError, OSError):
            loaded = None
        if isinstance(loaded, Mapping):
            receipt = loaded
    status = receipt.get("status")
    owner = _STOP_OWNERS.get(str(status)) if status else None
    if owner is None:
        return {"owner": None, "launcher_status": status, "evidence": None}
    admission = receipt.get("admission")
    dispatched = (admission.get("dispatched_requests")
                  if isinstance(admission, Mapping) else None)
    return {
        "owner": owner,
        "launcher_status": status,
        "dispatched_requests": dispatched,
        "evidence": (
            f"{lane_root.name}/agent/process-result.json status={status!r}, "
            f"return_code={receipt.get('return_code')!r}, "
            f"dispatched_requests={dispatched!r}"
        ),
    }


# The capture providers import these lazily, so a missing one is invisible
# until an agent asks for a popup and gets a provider failure mid-lane.
_CAPTURE_DEPENDENCIES = ("numpy", "gi")


def missing_capture_dependencies(interpreter: Path) -> dict[str, Any]:
    """Which capture dependencies the LANE's interpreter cannot import.

    `src/selftest.py` and `src/cli.py` already probe these - but against
    whichever Python is running them, which during a round is the repo
    venv and never `--installed-python`. Asking the right interpreter is
    the whole point: the two differed silently for a full paid round.
    """
    probe = ("import importlib.util, json, sys; "
             "print(json.dumps([name for name in sys.argv[1:] "
             "if importlib.util.find_spec(name) is None]))")
    # `unreachable` is reported separately from `missing`, because the two
    # refusals mean opposite things and their payloads were identical. A
    # bare `missing: [numpy, gi]` is what BOTH an absent interpreter and a
    # `--no-deps` venv produce - and `--mcp-python` DEFAULTS to
    # `/tmp/vtcu-strict-binding/bin/python`, which does not exist on this
    # host, so the ambiguous shape is the one a default invocation hits.
    # This is the `venv -q` confusion exactly: that day a fail-closed
    # refusal on a path that was never created got announced as a
    # bare-venv proof, because the artifact could not tell them apart.
    try:
        found = subprocess.run([str(interpreter), "-c", probe, *_CAPTURE_DEPENDENCIES],
                               capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        # An interpreter that cannot be asked is not an interpreter that
        # passed: refuse rather than assume.
        return {"missing": list(_CAPTURE_DEPENDENCIES), "unreachable": str(exc)}
    try:
        return {"missing": list(json.loads(found.stdout.strip().splitlines()[-1])),
                "unreachable": None}
    except (ValueError, IndexError):
        return {"missing": list(_CAPTURE_DEPENDENCIES),
                "unreachable": f"probe produced no verdict: {(found.stderr or '')[-200:]}"}


def lane_risk_policy(arguments: argparse.Namespace) -> Path | None:
    """The operator's risk policy file for this lane, as an absolute path."""
    given = getattr(arguments, "risk_policy", None)
    return Path(given).expanduser().resolve() if given else None


def risk_policy_fault(interpreter: Path, policy: Path) -> dict[str, str] | None:
    """Why the LANE's interpreter cannot start a session under this file.

    None when it can. The interpreter that serves the tools is asked, as
    for the capture dependencies: a wheel from before `--risk-policy` has
    no reader for the file, and a file the server refuses would end the
    lane at its first call, after the subject was staged and launched.
    """
    probe = (
        "import json, sys\n"
        "try:\n"
        "    from src.safety.operator_policy import load_operator_policy\n"
        "    load_operator_policy(sys.argv[1])\n"
        "    fault = None\n"
        "except ImportError as exc:\n"
        "    fault = {'reason': 'risk_policy_unsupported', 'detail': str(exc)}\n"
        "except ValueError as exc:\n"
        "    fault = {'reason': 'risk_policy_invalid', 'detail': str(exc)}\n"
        "print(json.dumps(fault))\n"
    )
    try:
        found = subprocess.run([str(interpreter), "-I", "-c", probe, str(policy)],
                               capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"reason": "risk_policy_unchecked", "detail": str(exc)}
    try:
        return json.loads(found.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        # An interpreter that gave no verdict has not accepted the file.
        return {"reason": "risk_policy_unchecked", "detail": (found.stderr or "")[-200:]}


def build_admission(arguments: argparse.Namespace, task_definition: Any,
                    clean: bool, capture: Mapping[str, Any],
                    scripted_lane: bool) -> dict[str, Any]:
    """The admission record, pure so its FIELDS can be pinned.

    Inlined in `run_lane`, the only way to test it was to drive a real
    lane against a capture-capable venv in /tmp - which made the pin
    skip when that venv vanished. Extracted, deleting `mcp_python` or
    hardcoding `capture_ready` fails a test that needs no desktop.
    """
    policy = lane_risk_policy(arguments)
    identity = getattr(task_definition, "subject_identity", None)
    return {
        "schema": SCHEMA, "lane": arguments.lane, "model": arguments.model,
        "task": task_definition.name,
        "clean_editor_desktop": clean, "max_tool_calls": arguments.max_calls,
        "max_agent_turns": arguments.max_calls,
        "wall_deadline_seconds": arguments.deadline,
        "no_coaching": True, "no_source_changes": True,
        # The old bar required both lanes of a pair to pass together, which
        # made it depend on the weakest model in the pair and never closed
        # in five rounds. A lane now stands on its own and composes by build
        # through `evaluate_task_exit`. Version 2 adds the
        # `no_untriaged_stop` gate: a stop with no owner in the evidence
        # blocks the bar instead of being read as a tool defect. Version 4
        # added `control_covers_required_route`; version 5 promotes it to
        # blocking - see that gate's note in `evaluate_task_exit`. Version 6
        # retires the two-provider breadth gate: one passing model lane is
        # enough.
        "exit_bar": "vtcu.task_exit_bar/6",
        "provider": provider_of(arguments.model),
        "wheel_sha256": digest(Path(arguments.wheel)) if arguments.wheel else None,
        "companion_sha256": digest(Path(arguments.companion)) if arguments.companion else None,
        "federated": bool(arguments.windows_python and arguments.windows_repo),
        "lane_kind": "scripted_control" if scripted_lane else "fresh_agent",
        # WHICH INTERPRETER SERVED THE TOOLS, and whether it could import
        # the capture stack. COUNTING RULE, because an earlier version of
        # this comment asserted "88 lanes" and could not be reproduced,
        # and a replacement then counted 207 by PATH SHAPE, mixing two
        # writers. Counted by SCHEMA, which is the population this field
        # belongs to: 70 files are `vtcu.fresh_pair_round/1` and zero name
        # an interpreter. (The other 137 are not this writer's: 121
        # `vtcu.omp_http_admission/1` proxy receipts, 13
        # `vtcu.native_chooser_milestone/1`, 2 unschema'd, 1 capture
        # admission.) So when a
        # `--no-deps` verify venv blinded
        # both requal5 lanes - every observation failing to capture, 23/23
        # and 27/27, ocr_count 0 throughout - the only way to bound the
        # damage was to grep error strings out of raw tool results. A
        # wheel digest answers "which files"; it says nothing about the
        # dependency closure of the process that imports them, and I
        # quoted 155/156 file hashes as "verified installed" for a runtime
        # that could not take a screenshot. `capture_ready` is the field a
        # reader needs to decide whether a round measured anything.
        "mcp_python": str(arguments.mcp_python),
        # POSITIVE-ONLY RECEIPT, and it must never be quoted as proof a
        # capture succeeded. It records that `find_spec` found the imports
        # on this interpreter - nothing more. The preflight refuses before
        # admission is written, so this field can only ever be `true` in a
        # file that exists. "155/156 file hashes" was quoted as "verified
        # installed" for a runtime that could not screenshot; this field is
        # one scope narrower and carries the same risk.
        "capture_ready": not capture["missing"],
        "capture_missing": capture["missing"],
        # The operator's risk policy the lane's session started under, by
        # path and by digest: the file can change between two lanes, and a
        # lane held by it is not the same measurement as one without.
        "risk_policy": str(policy) if policy else None,
        "risk_policy_sha256": digest(policy) if policy else None,
        # Whether the subject ran on a display and bus of the lane's own,
        # and which build of the subject it was, where the task can say.
        "private_desktop": bool(getattr(task_definition, "private_desktop", False)),
        "subject": dict(identity()) if identity else None,
    }


def run_lane(arguments: argparse.Namespace) -> int:
    """Stage, run, and score exactly one lane of the pair."""
    lane_root = Path(arguments.output).resolve() / arguments.lane
    lane_root.mkdir(parents=True, exist_ok=True)
    task_definition = TASKS[arguments.task]
    clean, leftovers = desktop_is_clean()
    if not clean and not arguments.allow_dirty_desktop:
        print(json.dumps({"status": "refused", "reason": "dirty_desktop",
                          "running": leftovers}), flush=True)
        return 2
    scripted_lane = arguments.model == SCRIPTED_MODEL
    model_lane = arguments.model == deepseek_lane.MODEL
    if model_lane and not arguments.token_cap:
        # A paid lane with no ceiling is never started.
        print(json.dumps({"status": "refused", "reason": "token_cap_absent"}), flush=True)
        return 2
    if not (scripted_lane or model_lane):
        # Two lanes exist: the model-free control and DeepSeek. Any other
        # model has no transport here, so it is refused before anything is
        # staged rather than burning a lane no model could drive.
        print(json.dumps({"status": "refused", "reason": "model_unsupported",
                          "supported": [SCRIPTED_MODEL, deepseek_lane.MODEL]}),
              flush=True)
        return 2
    capture = missing_capture_dependencies(Path(arguments.mcp_python))
    if capture["missing"]:
        # Refused before staging, like the checks above. Learned when the
        # requal5 round scored two paid lanes on a verify venv built with
        # `pip install --no-deps`, so `numpy` - declared in pyproject - was
        # absent from the interpreter serving `-m src mcp`. The capture
        # providers import it lazily, so nothing failed at startup.
        #
        # RE-DERIVED from the artifacts after the first version of this
        # comment repeated a causal story that was partly wrong. What the
        # rows actually show, read per call:
        #   - EVERY screenshot failed: `errors.screenshot: "all capture
        #     providers failed: xwd: Need opencv-python + numpy for xwd
        #     fallback"`. Counted per call against a measured denominator,
        #     not by grep: of lane a's 40 calls, 23 carried an observation
        #     and all 23 errored; of lane b's 41, 27 carried one and all 27
        #     errored. `ocr_count` is 0 on every observation in both lanes.
        #     Neither agent saw a pixel for the whole round.
        #   - The popup route died with it: 5 events in lane b and 1 in
        #     lane a - SIX, not the twelve an earlier version of this
        #     comment claimed, which was `grep -o` counting two string
        #     occurrences per event. All six are `popup_capture_refused` /
        #     reason `popup_capture_provider_failed`, each row naming
        #     numpy, none returning a `capture_id`. That is the QUALIFIED
        #     route for a blank-labelled item in an owned popup.
        #   - NOT this: `find` answering `inconclusive` inside an owned
        #     popup. A model-free probe reproduces that identically with
        #     and without numpy, because it is the designed behaviour of
        #     that same repaired row, whose remedy is Escape.
        #   - Also not this: the two `capture_transport_error` rows, which
        #     are `compositor_windows` calls meeting an absent
        #     `org.vtcu.NativeCapture` broker - a different tool and a
        #     separate cell fact.
        # Admission had verified 155/156 wheel FILE hashes and I quoted
        # that as "verified installed" - a scope it never covered. A round
        # that cannot take a screenshot is not a measurement of whether
        # agents can navigate anything.
        print(json.dumps({"status": "refused", "reason": "capture_dependency_absent",
                          "interpreter": str(arguments.mcp_python),
                          "missing": capture["missing"],
                          # Which of the two failures this is. Absent means
                          # the interpreter answered and lacks the imports.
                          "interpreter_exists": capture["unreachable"] is None,
                          "unreachable": capture["unreachable"]}), flush=True)
        return 2
    policy = lane_risk_policy(arguments)
    if policy is not None:
        fault = risk_policy_fault(Path(arguments.mcp_python), policy)
        if fault:
            # Refused before staging, like the checks above.
            print(json.dumps({"status": "refused", **fault, "risk_policy": str(policy),
                              "interpreter": str(arguments.mcp_python)}), flush=True)
            return 2
    baseline = task_definition.stage_fixture(lane_root)
    (lane_root / "baseline.json").write_text(json.dumps(baseline, indent=2) + "\n")
    admission = build_admission(arguments, task_definition, clean, capture,
                                scripted_lane)
    (lane_root / "admission.json").write_text(json.dumps(admission, indent=2) + "\n")

    environment = {**lane_environment(lane_root), **task_definition.subject_environment}
    with lane_desktop(lane_root, private=task_definition.private_desktop) as desktop:
        environment.update(desktop)
        (lane_root / "environment.json").write_text(json.dumps(environment, indent=2) + "\n")
        return _run_staged_lane(
            arguments, lane_root, task_definition, environment, baseline=baseline,
            policy=policy, scripted_lane=scripted_lane, model_lane=model_lane)


def _run_staged_lane(
    arguments: argparse.Namespace, lane_root: Path, task_definition: Any,
    environment: Mapping[str, str], *, baseline: Mapping[str, Any],
    policy: Path | None, scripted_lane: bool, model_lane: bool,
) -> int:
    """Launch the subject, drive the lane, score it, and end what it owns."""
    # Ownership starts BEFORE the first child, not after the last. These
    # handlers used to be installed further down, past `launch_subject`,
    # which left a window where a signal orphaned an editor that had just
    # been spawned - the exact residue that made a cancelled lane root
    # unusable for its relaunch.
    editor: subprocess.Popen | None = None
    client: ScriptedClient | None = None
    proxy: ManagedBudgetProxy | None = None

    installed = {number: signal.signal(number, _interrupt) for number in _CANCEL_SIGNALS}

    def _teardown() -> None:
        """End everything this lane owns, in dependency order, once."""
        if client is not None:
            # The scripted lane's MCP server is a child too, and nothing
            # closed it on the exception path: a cancelled control left it
            # holding the lane's socket.
            with contextlib.suppress(Exception):
                client.close()
        if proxy is not None:
            with contextlib.suppress(Exception):
                proxy.close()
        if editor is not None and editor.poll() is None:
            editor.terminate()
            try:
                editor.wait(timeout=20)
            except subprocess.TimeoutExpired:
                editor.kill()
        reap_lane_leftovers(environment)

    try:
        fixture = task_definition.launch_subject(lane_root, environment)
        editor = fixture.pop("process")
        (lane_root / "fixture-start.json").write_text(json.dumps(fixture, indent=2) + "\n")
        # A pid list is a DIAGNOSTIC, never the cancellation mechanism: it
        # goes stale and pids are reused. `_teardown` is the mechanism; this
        # file exists so an operator inspecting a wedged lane can see what
        # it owned without guessing `pkill` patterns.
        write_teardown_manifest(lane_root, editor=editor)
    except BaseException:
        _teardown()
        for number, previous in installed.items():
            signal.signal(number, previous)
        raise

    started = time.monotonic()
    deadline = started + arguments.deadline
    config = build_budget_config(
        lane_root, lane=arguments.lane, environment=environment,
        mcp_python=Path(arguments.mcp_python),
        windows_python=arguments.windows_python,
        windows_repo=arguments.windows_repo,
        max_calls=arguments.max_calls, deadline_monotonic=deadline,
        started_monotonic=started,
        arm_goal=(task_definition.goal_text
                  if getattr(arguments, "arm_ledger", False) else None),
        risk_policy=policy,
    )
    (lane_root / "base-mcp.json").write_text(json.dumps(config, indent=2) + "\n")
    proxy = ManagedBudgetProxy(
        config=config, work_root=lane_root, environment=environment,
        deadline_monotonic=deadline,
    )
    task = task_definition.task_text(
        lane_root, stated_limit(arguments.max_calls, arguments.token_cap if model_lane else None))
    (lane_root / "task.txt").write_text(task + "\n")
    process_result: dict[str, Any] = {}
    scripted: dict[str, Any] = {}
    try:
        proxy.start()
        mcp_config = lane_root / "mcp.json"
        mcp_config.write_text(json.dumps(proxy.config, indent=2) + "\n")
        began = time.monotonic()
        if scripted_lane:
            (lane_root / "command.json").write_text(json.dumps(
                {"lane_kind": "scripted_control", "task": task_definition.name,
                 "driver": (f"{task_definition.drive_scripted_lane.__module__}"
                            f"::{task_definition.drive_scripted_lane.__qualname__}")},
                indent=2) + "\n")
            client = ScriptedClient(
                proxy.config, lane_root=lane_root, environment=environment,
                deadline=deadline,
            )
            try:
                scripted = task_definition.drive_scripted_lane(
                    client, lane_root=lane_root, title=fixture["title"],
                )
            finally:
                client.close()
                # Shared scoring reads the lane's report from this file; for
                # the control lane the report is exactly what the tool
                # returned, never a claim the driver composed.
                with (lane_root / "agent-output.jsonl").open("w") as out:
                    for row in client.calls:
                        out.write(json.dumps(row) + "\n")
                (lane_root / "scripted-steps.json").write_text(
                    json.dumps(scripted, indent=2) + "\n")
            process_result = {"timed_out": False, "pid": client.proc.pid,
                              "return_code": 0 if scripted.get("completed") else 1,
                              "elapsed_seconds": time.monotonic() - began}
        else:
            (lane_root / "command.json").write_text(json.dumps(
                {"lane_kind": "direct_model", "task": task_definition.name,
                 "model": deepseek_lane.MODEL, "token_cap": arguments.token_cap,
                 "preflight": arguments.preflight},
                indent=2) + "\n")
            client = ScriptedClient(
                proxy.config, lane_root=lane_root, environment=environment,
                deadline=deadline,
            )
            try:
                lane_outcome = deepseek_lane.drive(
                    client, task=task, system_prompt=SYSTEM_PROMPT,
                    allowed_tools=AGENT_TOOLS, lane_root=lane_root,
                    token_cap=arguments.token_cap,
                    # One request per tool call the proxy admits, plus the answer.
                    max_requests=arguments.max_calls + 1, deadline=deadline,
                    preflight=arguments.preflight,
                )
            finally:
                client.close()
            process_result = {"timed_out": lane_outcome["status"] == "deadline_exceeded",
                              "pid": client.proc.pid,
                              "return_code": 0 if lane_outcome["status"] == "completed" else 1,
                              "elapsed_seconds": time.monotonic() - began,
                              "model_lane": lane_outcome}
    finally:
        # One teardown, used by every exit path and by the signal handlers
        # above: scripted client, proxy session, subject.
        # On the clean path the subject is torn down here too rather than
        # after scoring, so there is exactly one place that ends a lane.
        interrupted = sys.exc_info()[0] is not None
        if client is not None:
            with contextlib.suppress(Exception):
                client.close()
        proxy.close()
        if interrupted and editor is not None and editor.poll() is None:
            editor.terminate()
            try:
                editor.wait(timeout=20)
            except subprocess.TimeoutExpired:
                editor.kill()
        if interrupted:
            # The subject stays up for scoring on the clean path, so the
            # sweep - which matches it too - runs there only after scoring.
            reap_lane_leftovers(environment)
        for number, previous in installed.items():
            signal.signal(number, previous)
        write_teardown_manifest(lane_root, editor=editor, **proxy.pids)
        (lane_root / "process-result.json").write_text(
            json.dumps(process_result, indent=2) + "\n")

    read = getattr(task_definition, "native_read", None) or native_document_read
    native = read(lane_root, fixture["pid"], environment)
    result = task_definition.score_lane(
        lane_root, model=arguments.model, baseline=baseline,
        process_result=process_result, native=native,
        budget_bytes_per_call=arguments.max_bytes_per_call,
    )
    served = served_models(lane_root)
    result["served_models"] = served
    # A requested model name is a request, not a fact. The lane's endpoint
    # may serve something else entirely and say so only in the stream:
    # five lanes asked for `zai/glm-5.3-flash` and every assistant message
    # came back `MiniMax-M3`, because routing came from a MiniMax endpoint
    # that ignored the name. Provider breadth read off the
    # requested label would have counted one provider as two.
    result["model_substituted"] = bool(served) and any(
        provider_of(name) != provider_of(arguments.model) for name in served
    )
    # Who ended the lane, read from the lane driver's own receipt rather
    # than left to an assessment's prose. A failing lane with a provider-owned
    # stop is NOT a model failure, and `owner`/`owner_evidence` is the
    # machine field `collect_runs` validates and `no_untriaged_stop` keys
    # on - so an evidenced provider stop triages itself, instead of
    # blocking the bar as an unowned one or being excused by hand.
    # A PASSING lane is left alone: it reached the goal, so whatever ended
    # the transport afterwards decides nothing.
    stop = lane_stop_owner(lane_root)
    result["stop"] = stop
    if stop["owner"] and not result.get("passed"):
        result["owner"] = stop["owner"]
        result["owner_evidence"] = stop["evidence"]
    if scripted_lane:
        verdict = classify_lane(scripted=scripted, result=result)
        (lane_root / "classification.json").write_text(
            json.dumps(verdict, indent=2) + "\n")
        result["classification"] = verdict
    (lane_root / "verification.json").write_text(
        json.dumps(result, indent=2) + "\n")
    if editor.poll() is None:
        editor.terminate()
        try:
            editor.wait(timeout=20)
        except subprocess.TimeoutExpired:
            editor.kill()
    reaped = reap_lane_leftovers(environment)
    if reaped:
        result["reaped_after_run"] = reaped
        (lane_root / "verification.json").write_text(
            json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2), flush=True)
    return lane_exit_code(result)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Round directory")
    parser.add_argument("--lane", required=True, help="Lane name, e.g. a or b")
    parser.add_argument(
        "--task", default="save-copy", choices=sorted(TASKS),
        help=(
            "Task the round stages, drives, and scores; save-copy is the "
            "qualified editor task; featherpad-save-copy is the same task "
            "on FeatherPad, a Qt editor; mousepad-save-copy is the same "
            "task on Mousepad, a GTK 3 editor that quits when its last "
            "tab closes; work-order exercises a nonvirtualized "
            "offscreen queue and independently verified approval; "
            "dialog-recovery drives recover and ancestor_path against a "
            "portal chooser and an in-window alert; kcalc-multiply asks "
            "KCalc, a Qt calculator, for one product; vtle-analyse-log "
            "has VulcansTrace Linux Edition analyse a firewall log, on a "
            "display and bus of the lane's own; vtle-open-finding adds "
            "selecting the most severe finding, and vtle-export-evidence "
            "exporting the evidence bundle through the Save dialog"
        ),
    )
    parser.add_argument(
        "--model", required=True,
        help=(f"{deepseek_lane.MODEL!r} for the real-model lane, or "
              f"{SCRIPTED_MODEL!r} for the model-free control lane that "
              "classifies what a lane's failure means"),
    )
    parser.add_argument("--mcp-python", default="/tmp/vtcu-strict-binding/bin/python",
                        help="Installed interpreter serving `-m src mcp`")
    parser.add_argument("--windows-python", default=None)
    parser.add_argument("--windows-repo", default=None)
    parser.add_argument("--wheel", default=None, help="Wheel bound by digest")
    parser.add_argument("--companion", default=None, help="Companion bound by digest")
    parser.add_argument("--max-calls", type=int, default=45)
    parser.add_argument("--deadline", type=float, default=900.0)
    parser.add_argument(
        "--max-bytes-per-call", type=int, default=None,
        help=(
            "Mean response bytes per tool call a passing round may read. "
            "Exceeding it exits 3 - the task verdict is unaffected. The "
            "measured baseline was 6.4 KB/call before the payload diet"
        ),
    )
    parser.add_argument("--allow-dirty-desktop", action="store_true",
                        help="Skip the clean-desktop refusal (diagnostics only)")
    parser.add_argument(
        "--token-cap", type=int, default=None,
        help=(f"Total tokens the {deepseek_lane.MODEL} lane may be billed, cached "
              "input and reasoning included; checked before every request, "
              "stated in the task, and required for that lane"),
    )
    parser.add_argument(
        "--preflight", action="store_true",
        help=(f"For the {deepseek_lane.MODEL} lane: stage, connect and build the "
              "first request, then stop before any model request"),
    )
    parser.add_argument(
        "--arm-ledger", action="store_true",
        help=(
            "Declare the task's goal at session start so the task ledger "
            "rides every response. The task prompt is unchanged, so an "
            "armed lane and an unarmed one are comparable: the difference "
            "is the session, not the instructions."
        ),
    )
    parser.add_argument(
        "--risk-policy", default=None, metavar="FILE",
        help=(
            "The operator's risk policy file the lane's session starts "
            "under (`mcp --risk-policy`). The lane's interpreter reads it "
            "before anything is staged, and admission records its path and "
            "digest"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    return run_lane(build_parser().parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
