"""D4/C1 D6 analyzer (adapted copy of
ir_env_analyze.py; see inputs/d6-provenance.json).

Analyze one witness cell: every exec's full environment vs the D6 contract.

Inputs: <cell>/trace.<pid> (strace), <cell>/controller.json (or
<cell>/adversarial.json), <cell>/hostile.json, <cell>/decoys.log, the
in-sandbox payload/leaf/service dumps referenced by the controller record, and
optionally a purpose-bound transport map (--transport-map).

Output: <out>/analysis.json, <out>/summary.json and <out>/ANALYSIS.md.

Checks (all computed from raw records, nothing asserted):
  H  hostile exposure: any env value of any exec other than the controller's
     own exec that equals a hostile value or contains the token "ir-hostile".
  U  allowed-universe: every env NAME of every non-controller exec is in the
     contract's allowed set OR is declared, for that exact role, in the
     purpose-bound transport map; every value satisfies the contract predicate
     for that name (fixed constants, own-slot paths, own display, own bus,
     bwrap-generated PWD = workspace root, exact qualified inputs) or the
     declared transport predicate.
  D  tool discovery: decoy executions (host PATH consulted) and failed execve
     attempts against decoy paths.
  X  cross-channel agreement: strace exec env of each payload/service pid ==
     the process's own /proc/self/environ dump; /proc/<pid>/environ host-view
     rows of keepers/daemons pass H and U too.
  R  per-role key-set inventory (union/intersection) for the report.
  F  command-owned descriptor handoff (D4/C1): for every observed launch, the
     command object's own ``pass_fds``, the descriptors actually handed to the
     launch, and the identity of those descriptors while open; after each
     production dispatch/start, the descriptors that dispatch opened and that
     are still open (leaks).  argv-referenced descriptor numbers must be a
     subset of the launch's ``pass_fds``.  A runtime-level "latest command"
     view is never consulted.  Nothing here is an exemption from H/U.
  C  the runtime's own declared payload key set (names + digest) versus the
     names actually observed, so an injected or dropped name is visible, plus
     the pool listing versus the slots the producer actually staged (pool-local
     identity metadata must stay outside the mounted slot and must never be
     mistaken for one).

v2.  The only change: four
supervisor-side waivers, each of which is a conjunct of (exact variable name,
exact role, exact value predicate, exact exec-record signature).  A waiver is
consulted only for an exec record whose argv is present; /proc-view rows and
cross-channel dumps carry no argv and are never waived.  Anything not matched
by all conjuncts stays a violation exactly as in v1.

  R1 VTCU_HOLD_ANNOUNCE, roles bwrap-outer:sh / sh-unknown.  Name and value
     are the product's hold protocol: _sandbox_launcher.py:139 defines the
     name, :509-510 writes str(hold[1])/str(hold[2]) from os.pipe2 into the
     child environment just before os.execvp, :150-159 is the /bin/sh hold
     script that reads them, requires both to be all digits, unsets both and
     execs the daemon.  Value predicate: decimal fd number 3..1023.  Record
     signature: bwrap whose argv after ``--`` is exactly [/bin/sh, -c,
     <HOLD_SCRIPT>, vtcu-hold, ...]; or /bin/sh whose argv is [-c,
     <HOLD_SCRIPT>, vtcu-hold, ...].
  R2 VTCU_HOLD_RELEASE: same name/role/value/signature facts (:140, :152,
     :509-510).  This also stops the H test's value collision: the fd value
     "7" equals the synthetic hostile SHLVL "7" (hostile.json), and only this
     name/role/value/signature combination is waived; the token "ir-hostile"
     is not a digit and is never waived.
  R3 VTCU_HOLD_OWNER_KEY, roles keeper / python-c-unknown.  The name is
     defined at _sandbox_launcher.py:145; the namespace init pops it before
     forking its program (:458) and requires an integer descriptor >= 3
     (:459-465).  Value predicate: decimal fd number 3..1023.  Record
     signature: (a) a python whose argv names the product launcher
     ``_sandbox_launcher.py`` followed by its mode word ``arm`` or ``daemon``
     (the launcher embeds the child's argv, so v1's classify() reads the
     embedded ``-c`` script); or (b) the keeper process, python -c whose
     script is the product keeper (runtime.py:377-568, launched at :2294:
     "pidfd_open(owner)" and "vtcu_keeper_report").
  R4 PWD=/ on role sh-unknown.  Not a hold fact and not a shell-maintained
     variable: the value is inside the execve envp.  It is the host-admission
     canary bubblewrap: host_admission.py:575-577 builds ``--overlay-src ...
     --ro-overlay /run/overlay --chdir / -- <shell> -c "test -d /run/overlay
     && exit 43"`` and starts it with ``env={}`` (line 580), so bubblewrap
     execs that shell with an environment of exactly PWD="/" (the canary's
     own exit status, _CANARY_EXIT=43, is at :544; the docstring at :548-556
     says it "runs nothing a caller named").  Value predicate: exact "/",
     record signature: /bin/sh argv exactly [-c, "test -d /run/overlay &&
     exit 43"].  No other role or argv shape is waived.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

_HARNESS = os.environ.get("D6_HARNESS")
if not _HARNESS:
    raise SystemExit("ir_env_analyze.v2.py: set D6_HARNESS to the directory holding ir_strace_parse.py")
sys.path.insert(0, _HARNESS)
from ir_strace_parse import parse_trace_dir  # noqa: E402
from ir_env_controller import FD_ARG_FLAGS, fd_flags_in_argv  # noqa: E402

TOKEN = "ir-hostile"
EIGHT = {
    "DOTNET_ROOT": "/usr/lib/dotnet",
    "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
    "DOTNET_NOLOGO": "1",
    "VT_MACHINE_MODE": "1",
    "VTCU_L6_APP_EXE": "dotnet",
    "VTCU_L6_APP_TITLE": "VulcansTrace",
    "VTCU_L6_APP_LAUNCH_WAIT": "35.0",
}
ENVELOPE_KEYS = {
    "PATH", "LANG", "LC_ALL", "TMPDIR", "XDG_DATA_DIRS", "DISPLAY", "XAUTHORITY", "XDG_SESSION_TYPE",
    "AVALONIA_ACCESSIBILITY", "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
}
GENERATED_KEYS = {"PWD", "DBUS_SESSION_BUS_ADDRESS", "DBUS_SESSION_BUS_PID", "DBUS_STARTER_ADDRESS", "DBUS_STARTER_BUS_TYPE", "FONTCONFIG_FILE"}
ALLOWED_KEYS = ENVELOPE_KEYS | GENERATED_KEYS | set(EIGHT) | {"VTCU_L6_APP_ARGS"}

# --- v2 supervisor-side waivers -------------------------------------------------
# Every rule is a conjunct of (name, role, value predicate, exec-record
# signature); the docstring at the top of this file carries the justification
# and the product-source line numbers for each one.  These are the only
# differences from v1: an empty/false conjunct means the flag stands.
_HOLD_SCRIPT_PREFIX = "a=${VTCU_HOLD_ANNOUNCE-}; r=${VTCU_HOLD_RELEASE-};"
_HOLD_SCRIPT_SUFFIX = 'exec "$@"'
_CANARY_ARGV = ["/bin/sh", "-c", "test -d /run/overlay && exit 43"]


def _fd_number(value: str) -> bool:
    """A descriptor number the product itself validated (>=3, integer)."""
    return value.isdigit() and 3 <= int(value) <= 1023


def _sig_hold_sh(rec: dict) -> bool:
    a = rec.get("argv") or []
    return (os.path.basename(rec.get("path") or "") == "sh" and len(a) >= 5 and a[1] == "-c"
            and a[2].startswith(_HOLD_SCRIPT_PREFIX) and a[2].rstrip().endswith(_HOLD_SCRIPT_SUFFIX)
            and a[3] == "vtcu-hold")


def _sig_bwrap_hold(rec: dict) -> bool:
    a = rec.get("argv") or []
    if os.path.basename(rec.get("path") or "") != "bwrap" or "--" not in a:
        return False
    inner = a[a.index("--") + 1:]
    return (len(inner) >= 5 and os.path.basename(inner[0]) == "sh" and inner[1] == "-c"
            and inner[2].startswith(_HOLD_SCRIPT_PREFIX) and inner[2].rstrip().endswith(_HOLD_SCRIPT_SUFFIX)
            and inner[3] == "vtcu-hold")


def _sig_launcher(rec: dict) -> bool:
    a = rec.get("argv") or []
    return any(os.path.basename(item) == "_sandbox_launcher.py" and a[i + 1] in ("arm", "daemon")
               for i, item in enumerate(a[:-1]))


def _sig_keeper(rec: dict) -> bool:
    a = rec.get("argv") or []
    if "-c" not in a:
        return False
    index = a.index("-c")
    script = a[index + 1] if index + 1 < len(a) else ""
    return "pidfd_open(owner)" in script and "vtcu_keeper_report" in script


def _sig_canary_shell(rec: dict) -> bool:
    return os.path.basename(rec.get("path") or "") == "sh" and list(rec.get("argv") or []) == _CANARY_ARGV


SUPERVISOR_WAIVERS = (
    {"rule": "R1-hold-announce", "name": "VTCU_HOLD_ANNOUNCE",
     "roles": ("bwrap-outer:sh", "sh-unknown"), "value": _fd_number,
     "signatures": {"bwrap-outer:sh": (_sig_bwrap_hold,), "sh-unknown": (_sig_hold_sh,)}},
    {"rule": "R2-hold-release", "name": "VTCU_HOLD_RELEASE",
     "roles": ("bwrap-outer:sh", "sh-unknown"), "value": _fd_number,
     "signatures": {"bwrap-outer:sh": (_sig_bwrap_hold,), "sh-unknown": (_sig_hold_sh,)}},
    {"rule": "R3-hold-owner-key", "name": "VTCU_HOLD_OWNER_KEY",
     "roles": ("keeper", "python-c-unknown"), "value": _fd_number,
     "signatures": {"keeper": (_sig_keeper, _sig_launcher), "python-c-unknown": (_sig_launcher,)}},
    {"rule": "R4-admission-canary-pwd", "name": "PWD",
     "roles": ("sh-unknown",), "value": lambda v: v == "/",
     "signatures": {"sh-unknown": (_sig_canary_shell,)}},
)


def supervisor_waiver(name: str, value: str, role: str, rec: dict | None) -> str | None:
    """The rule that clears this exact flag, or None.

    No record, no waiver (the rules are facts about exec records).  A record
    must match its role's signature exactly; there is no name-only path.
    """
    if rec is None:
        return None
    for rule in SUPERVISOR_WAIVERS:
        if name != rule["name"] or role not in rule["roles"]:
            continue
        if not rule["value"](value):
            continue
        if not any(sig(rec) for sig in rule["signatures"].get(role, ())):
            continue
        return rule["rule"]
    return None



def classify(rec: dict, cell: Path, controller_pid: int) -> str:
    path, argv = rec["path"], rec["argv"]
    base = os.path.basename(path)
    joined = " ".join(argv)
    if rec["pid"] == controller_pid and base.startswith("python"):
        return "controller"
    if path.startswith(str(cell / "decoys") + "/"):
        return f"decoy:{base}"
    if base == "bwrap":
        inner = argv[argv.index("--") + 1:] if "--" in argv else []
        ib = os.path.basename(inner[0]) if inner else "?"
        if ib.startswith("python"):
            script = " ".join(inner)
            if "/payload.py" in script:
                return "bwrap-outer:payload"
            if "fc-cache" in script and "spec = json.loads" in script:
                return "bwrap-outer:warm"
            if "probe_spec" in script or "proven" in script:
                return "bwrap-outer:probe"
            return "bwrap-outer:python-unknown"
        return f"bwrap-outer:{ib}"
    if base.startswith("python"):
        if "/payload.py" in joined:
            return "payload"
        if "/service.py" in joined:
            return "activated-service"
        if "-c" in argv:
            script = argv[argv.index("-c") + 1] if argv.index("-c") + 1 < len(argv) else ""
            if "pidfd_open(owner)" in script or "REVOKE" in script:
                return "keeper"
            if "fc-cache" in script and "spec = json.loads" in script:
                return "warm"
            if "proven" in script or "failures" in script:
                return "probe"
            return "python-c-unknown"
        return "python-unknown"
    if base == "sh":
        if "xkbcomp" in joined:
            return "xvfb-keyboard-shell"
        if "/proc/self/environ" in joined:
            return "leaf"
        return "sh-unknown"
    if base in ("Xvfb", "xset", "xauth", "pgrep", "dbus-daemon", "dbus-run-session", "fc-cache", "xkbcomp", "dbus-send", "date"):
        if base == "xset" and rec["env"].get("XAUTHORITY") == "/dev/null":
            return "xset-negative-credential"
        return base
    return f"other:{base}"


def load_transport_map(path: str | None, arm: str) -> dict:
    """The arm's declared transport facts: new env names, roles, fd handoff.

    An absent or empty map declares nothing: the D6 allowed universe is then
    exactly ALLOWED_KEYS and no role-specific exemption exists.  A declared
    name is only accepted for the roles its entry names, only through the
    predicate its entry specifies, and only with its stated purpose.
    """
    empty = {"env": {}, "roles": {}, "fd_transport": {"expected": False, "flags": list(FD_ARG_FLAGS),
                                                      "require_pass_fds_match": True, "workspace_root": None},
             "source": None}
    if not path:
        return empty
    raw = json.load(open(path, encoding="utf-8"))
    arm_spec = (raw.get("arms") or {}).get(arm) or {}
    common = raw.get("common") or {}
    out = {
        "env": dict(common.get("env") or {}),
        "roles": dict(common.get("roles") or {}),
        "fd_transport": {"expected": False, "flags": list(FD_ARG_FLAGS),
                         "require_pass_fds_match": True, "workspace_root": None},
        "source": path,
    }
    out["env"].update(arm_spec.get("env") or {})
    out["roles"].update(arm_spec.get("roles") or {})
    out["fd_transport"].update(arm_spec.get("fd_transport") or {})
    return out


def transport_names_for(role: str, tmap: dict) -> dict:
    """The map entries that apply to exactly this role (fnmatch, no wildcard)."""
    used = {}
    for name, spec in (tmap.get("env") or {}).items():
        roles = spec.get("roles") or []
        if any(fnmatch.fnmatchcase(role, pattern) for pattern in roles):
            used[name] = spec
    return used


def build_transport_predicate(spec: dict, slots: list[Path], workspace_roots: set[str]):
    pred = spec.get("predicate") or {}
    kind = pred.get("kind")
    suffix = pred.get("suffix") or ""

    def own(root_name: str) -> set[str]:
        return {str(slot / root_name) + suffix for slot in slots}

    if kind == "fixed":
        value = pred.get("value")
        return lambda v: v == value
    if kind == "own-slot-path":
        allowed = own(pred.get("root") or "")
        return lambda v: v in allowed
    if kind == "own-runtime-path":
        return lambda v: v in own("runtime_dir")
    if kind == "workspace-path":
        return lambda v: v in workspace_roots
    if kind == "digit":
        return lambda v: v.isdigit()
    if kind in ("bool-0-1", "zero-one"):
        return lambda v: v in ("0", "1")
    if kind == "fd-number":
        return lambda v: v.isdigit()
    if kind == "regex":
        pattern = re.compile(pred.get("pattern") or r"$^")
        return lambda v: bool(pattern.fullmatch(v))
    raise ValueError(f"unknown transport predicate kind {kind!r}")


def value_predicates(cell: Path, tree: Path, displays: list[str], tmap: dict, slot_ids: list[str]):
    pool = cell / "pool"

    def looks_like_slot(path: Path) -> bool:
        # A slot is the directory the producer staged: it carries the app or
        # at least one declared XDG root.  C1 pool-local identity metadata
        # lives beside the slots, must stay outside the mounted slot, and must
        # never be mistaken for one.
        return any((path / name).is_dir() for name in
                   ("app", "artifacts", "home_dir", "runtime_dir", "config_dir", "data_dir", "cache_dir"))

    pool_listing = sorted(p.name for p in pool.iterdir()) if pool.is_dir() else []
    declared = [pool / slot_id for slot_id in slot_ids]
    slots = [p for p in declared if p.is_dir()]
    slots_missing = [p.name for p in declared if not p.is_dir()]
    if not declared:
        slots = sorted(p for p in pool.iterdir() if p.is_dir() and looks_like_slot(p))
    slot_names = {p.name for p in slots}
    pool_non_slot = [name for name in pool_listing if name not in slot_names]

    def own(root: str, suffix: str = "") -> set[str]:
        return {str(s / root) + suffix for s in slots}

    bus_paths = own("runtime_dir", "/session-bus")
    workspace_roots = {str(tree)}
    declared_workspace = (tmap.get("fd_transport") or {}).get("workspace_root")
    if declared_workspace:
        workspace_roots.add(str(declared_workspace))

    def is_bus(v: str) -> bool:
        if v.startswith("unix:path=") and any(v.startswith(f"unix:path={p},guid=") or v == f"unix:path={p}" for p in bus_paths):
            return True
        return bool(re.match(r"^unix:(abstract|path)=/tmp/dbus-[A-Za-z0-9]+,guid=[0-9a-f]{32}$", v))

    app_paths = {str(s / "app" / "VulcansTrace.Linux.Avalonia.dll") for s in slots}

    def is_app_args(v: str) -> bool:
        # the contract admits any JSON whitespace; the carried string must be the exact own-slot path
        try:
            parsed = json.loads(v)
        except ValueError:
            return False
        return isinstance(parsed, list) and len(parsed) == 1 and parsed[0] in app_paths
    preds = {
        "PATH": lambda v: v == "/usr/bin:/bin",
        "LANG": lambda v: v == "C.UTF-8",
        "LC_ALL": lambda v: v == "C.UTF-8",
        "TMPDIR": lambda v: v == "/tmp",
        "XDG_DATA_DIRS": lambda v: v == "/usr/local/share:/usr/share",
        "DISPLAY": lambda v: v in displays,
        "XAUTHORITY": lambda v: v in own("runtime_dir", "/Xauthority") or v == "/dev/null",
        "XDG_SESSION_TYPE": lambda v: v == "x11",
        "AVALONIA_ACCESSIBILITY": lambda v: v == "1",
        "HOME": lambda v: v in own("home_dir"),
        "XDG_CONFIG_HOME": lambda v: v in own("config_dir"),
        "XDG_DATA_HOME": lambda v: v in own("data_dir"),
        "XDG_CACHE_HOME": lambda v: v in own("cache_dir"),
        "XDG_RUNTIME_DIR": lambda v: v in own("runtime_dir"),
        "FONTCONFIG_FILE": lambda v: v in own("cache_dir", "/vtcu-fontconfig/fonts.conf"),
        "DBUS_SESSION_BUS_ADDRESS": is_bus,
        "DBUS_STARTER_ADDRESS": is_bus,
        "DBUS_STARTER_BUS_TYPE": lambda v: v == "session",
        "DBUS_SESSION_BUS_PID": lambda v: v.isdigit(),
        "PWD": lambda v: v in workspace_roots,
        "VTCU_L6_APP_ARGS": is_app_args,
    }
    for k, val in EIGHT.items():
        preds[k] = (lambda expected: (lambda v: v == expected))(val)
    return preds, slots, workspace_roots, pool_listing, pool_non_slot, slots_missing


def check_env(env: dict, hostile: dict, preds: dict, role: str = "", tmap: dict | None = None,
              slots: list[Path] | None = None, workspace_roots: set[str] | None = None,
              rec: dict | None = None) -> dict:
    hostile_values = set(hostile.values())
    waived = []

    def keep(rows: list[dict]) -> list[dict]:
        kept = []
        for row in rows:
            rule = supervisor_waiver(row["name"], row["value"], role, rec)
            if rule is None:
                kept.append(row)
            else:
                waived.append({"rule": rule, "name": row["name"], "value": row["value"]})
        return kept

    hits = keep([{"name": k, "value": v} for k, v in env.items() if v in hostile_values or TOKEN in v])
    tmap = tmap or {"env": {}}
    declared = transport_names_for(role, tmap)
    unknown = keep([{"name": k, "value": env[k]} for k in sorted(env)
                    if k not in ALLOWED_KEYS and k not in declared])
    bad_values = keep([{"name": k, "value": v} for k, v in env.items() if k in preds and not preds[k](v)])
    # An entry may explicitly replace the contract predicate for its name
    # (e.g. an authorized location change); that is stated in the map, never
    # implied, and the declared predicate still has to hold.
    replaced = {name for name, spec in declared.items() if spec.get("replaces_contract")}
    if replaced:
        bad_values = [row for row in bad_values if row["name"] not in replaced]
    unknown = sorted(row["name"] for row in unknown)
    transport_bad = []
    transport_used = []
    for name, spec in declared.items():
        if name not in env:
            continue
        predicate = build_transport_predicate(spec, slots or [], workspace_roots or set())
        if predicate(env[name]):
            transport_used.append(name)
        else:
            transport_bad.append({"name": name, "value": env[name], "purpose": spec.get("purpose"),
                                  "predicate": spec.get("predicate")})
    return {"hostile_hits": hits, "unknown_names": unknown, "bad_values": bad_values,
            "transport_names_used": sorted(transport_used), "transport_bad_values": transport_bad,
            "waived": waived,
            "violations": len(hits) + len(unknown) + len(bad_values) + len(transport_bad)}


def _warm_state(phase) -> dict:
    """The warm outcome a phase's start receipt recorded, verbatim."""
    if not isinstance(phase, dict):
        return {"available": False, "reason": "phase record absent"}
    result = phase.get("result")
    start = result.get("start") if isinstance(result, dict) else None
    font_cache = start.get("font_cache") if isinstance(start, dict) else None
    if isinstance(font_cache, dict):
        return {"available": True, "state": font_cache.get("state"), "detail": font_cache.get("detail")}
    return {"available": False, "reason": "start receipt has no font_cache record"}


def fd_handoff_summary(controller: dict, parsed: dict) -> dict:
    """Command-owned descriptor handoff evidence.

    Per launch: the command's own ``pass_fds`` versus what the subprocess
    received, the descriptors' identity while open, and the post-dispatch
    descriptor table for closure.  Descriptor flags in traced argv are
    counted separately so a launch that references a descriptor is never
    invisible.
    """
    events = controller.get("transport_events") or []
    declarations = controller.get("fd_transport_declarations") or []
    mismatches = []
    fd_flag_events = 0
    for event in events:
        flags = event.get("fd_flags") or []
        if not flags:
            continue
        fd_flag_events += 1
        pass_fds = event.get("pass_fds")
        numbers = sorted({item["fd"] for item in flags if item.get("fd") is not None})
        if pass_fds is None:
            mismatches.append({"label": event.get("label"), "referenced": numbers, "pass_fds": None,
                               "reason": "argv references descriptors but the launch received no pass_fds"})
            continue
        missing = [n for n in numbers if n not in pass_fds]
        if missing:
            mismatches.append({"label": event.get("label"), "referenced": numbers, "pass_fds": pass_fds,
                               "reason": f"descriptor(s) {missing} referenced but not handed over"})
    declared_fds = {}
    for entry in declarations:
        if entry.get("present") and isinstance(entry.get("value"), list):
            declared_fds[entry.get("label")] = entry["value"]
    # every descriptor the tree declares must have been handed to the launches
    # that reference it (matched on the union of observed pass_fds), and its
    # identity must be recorded
    pass_fds_union = sorted({fd for event in events for fd in (event.get("pass_fds") or [])})
    declared_union = sorted({fd for value in declared_fds.values() for fd in value})
    declarations_without_fstat = [entry.get("label") for entry in declarations
                                  if entry.get("present") and entry.get("value") and not entry.get("fstat")]
    # Command-owned descriptor evidence (corrected D4/C1 transport): the
    # command object's own pass_fds, whether the launch received exactly that
    # tuple, and whether the descriptors the dispatch itself opened were gone
    # again once the subprocess completed.
    command_mismatches = []
    command_events = 0
    for event in events:
        command_pass = event.get("command_pass_fds")
        if not isinstance(command_pass, list):
            continue
        command_events += 1
        if event.get("pass_fds") != command_pass:
            command_mismatches.append({"label": event.get("label"), "command_pass_fds": command_pass,
                                       "launch_pass_fds": event.get("pass_fds")})
    duplicate_leaks = [{"label": event.get("label"), "pass_fds": event.get("pass_fds"),
                        "fds_opened_by_call_still_open": event.get("fds_opened_by_call_still_open")}
                       for event in events if event.get("fds_opened_by_call_still_open")]
    still_open = [{"label": event.get("label"), "pass_fds": event.get("pass_fds"),
                   "fds_still_open_after_call": event.get("fds_still_open_after_call")}
                  for event in events if event.get("fds_still_open_after_call")]
    fstat_events = [event for event in events if event.get("pass_fds")]
    fstat_errors = [{"label": event.get("label"), "fd": row.get("fd"), "error": row.get("error__")}
                    for event in fstat_events for row in (event.get("pass_fds_fstat") or []) if row.get("error__")]
    trace_fd_flags = defaultdict(lambda: {"count": 0, "success": 0, "failed": 0, "fds": set()})
    for rec in parsed["records"]:
        flags = fd_flags_in_argv(rec["argv"])
        if not flags:
            continue
        for flag in flags:
            row = trace_fd_flags[flag["flag"]]
            row["count"] += 1
            if rec["result"] == 0:
                row["success"] += 1
            else:
                row["failed"] += 1
            if flag.get("fd") is not None:
                row["fds"].add(flag["fd"])
    in_sandbox = []
    for pr in controller.get("payload_records") or []:
        fds = pr.get("fds")
        if fds is None:
            in_sandbox.append({"tag": pr.get("tag"), "missing": True})
            continue
        non_stdio = [row for row in fds if isinstance(row.get("fd"), int) and row["fd"] > 2]
        in_sandbox.append({
            "tag": pr.get("tag"), "fd_count": len(fds),
            "non_stdio": non_stdio,
            "has_sync_like": any(str(row.get("target", "")).startswith("pipe:[") for row in non_stdio),
        })
    return {
        "launch_events": len(events),
        "launch_events_with_fd_flags": fd_flag_events,
        "launch_events_with_pass_fds": sum(1 for e in events if e.get("pass_fds") is not None),
        "launch_events_with_command_pass_fds": command_events,
        "command_pass_fds_mismatches": command_mismatches,
        "command_handoff_ok": not command_mismatches and command_events > 0,
        "duplicate_fd_leaks": duplicate_leaks,
        "pass_fds_still_open_after_call": still_open,
        "pass_fds_events_with_fstat": len(fstat_events),
        "pass_fds_fstat_errors": fstat_errors,
        "dispatch_audits": controller.get("dispatch_audits") or [],
        "handoff_mismatches": mismatches,
        "handoff_ok": not mismatches,
        "declarations": declarations,
        "declared_fds": declared_fds,
        "declared_fds_missing_from_pass_fds": [fd for fd in declared_union if fd not in pass_fds_union],
        "declarations_without_fstat": declarations_without_fstat,
        "trace_fd_flags": {flag: dict(row, fds=sorted(row["fds"])) for flag, row in sorted(trace_fd_flags.items())},
        "in_sandbox_fds": in_sandbox,
    }


def main() -> int:
    argv = sys.argv[1:]
    transport_map_path = None
    workspace_root = None
    positional = []
    index = 0
    while index < len(argv):
        if argv[index] == "--transport-map":
            transport_map_path = argv[index + 1]
            index += 2
            continue
        if argv[index] == "--workspace-root":
            workspace_root = argv[index + 1]
            index += 2
            continue
        positional.append(argv[index])
        index += 1
    if len(positional) != 2:
        print("usage: ir_env_analyze.py CELL OUT [--transport-map MAP.json] [--workspace-root DIR]", file=sys.stderr)
        return 64
    cell = Path(positional[0]).resolve()
    out = Path(positional[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    run = json.load(open(cell / "witness-run.json", encoding="utf-8"))
    hostile = json.load(open(cell / "hostile.json", encoding="utf-8"))
    if (cell / "controller.json").is_file():
        controller = json.load(open(cell / "controller.json", encoding="utf-8"))
    else:  # adversarial cell: same trace/decoy evidence, no payload/proc cross-channel records
        adv = json.load(open(cell / "adversarial.json", encoding="utf-8"))
        controller = {"arm": adv["arm"], "tree": adv["tree"], "controller_pid": adv["controller_pid"], "displays": run["displays"],
                      "runtime_sha256": run["tree_runtime_sha256"], "phases": {"adversarial": {"ok": run["returncode"] == 0}},
                      "payload_records": [], "proc_views": [], "transport_events": adv.get("transport_events") or [],
                      "fd_transport_declarations": adv.get("fd_transport_declarations") or [],
                      "declared_payload_env": adv.get("declared_payload_env") or [],
                      "slots": adv.get("slots") or [], "dispatch_audits": adv.get("dispatch_audits") or []}
    tree = Path(controller["tree"])
    displays = controller["displays"]
    controller_pid = controller["controller_pid"]
    tmap = load_transport_map(transport_map_path, controller["arm"])
    if workspace_root:
        tmap["fd_transport"]["workspace_root"] = workspace_root
    parsed = parse_trace_dir(str(cell))
    preds, slots, workspace_roots, pool_listing, pool_non_slot, slots_missing = value_predicates(
        cell, tree, displays, tmap, controller.get("slots") or [])

    records = []
    roles = defaultdict(lambda: {"count": 0, "success": 0, "failed": 0, "keys_union": set(), "keys_intersection": None, "pids": []})
    exposure_rows = []
    violation_rows = []
    waived_rows = []
    waiver_counts = defaultdict(int)
    decoy_attempts = []
    for rec in parsed["records"]:
        role = classify(rec, cell, controller_pid)
        if role != "controller":
            chk = check_env(rec["env"], hostile, preds, role, tmap, slots, workspace_roots, rec=rec)
        else:
            chk = {"hostile_hits": [], "unknown_names": [], "bad_values": [], "violations": 0,
                   "transport_names_used": [], "transport_bad_values": [], "waived": [],
                   "skipped": "controller carries the hostile parent environment by design"}
        row = {
            "pid": rec["pid"], "file": rec["file"], "line": rec["line"], "role": role, "path": rec["path"],
            "argv_head": rec["argv"][:4], "result": rec["result"], "errno": rec["errno"], "truncated": rec["truncated"],
            "env_names": sorted(rec["env"]), "env_count": len(rec["env"]), "check": chk,
            "env_duplicate_names": rec["env_duplicate_names"], "env_malformed_entries": rec["env_malformed_entries"],
            "fd_flags": fd_flags_in_argv(rec["argv"]),
        }
        records.append(row)
        if chk.get("waived"):
            waived_rows.append({"pid": rec["pid"], "role": role, "path": rec["path"],
                                "file": rec["file"], "line": rec["line"], "waived": chk["waived"]})
            for entry in chk["waived"]:
                waiver_counts[entry["rule"]] += 1
        if rec["path"].startswith(str(cell / "decoys") + "/"):
            decoy_attempts.append({"pid": rec["pid"], "path": rec["path"], "result": rec["result"], "errno": rec["errno"]})
        r = roles[role]
        r["count"] += 1
        r["pids"].append(rec["pid"])
        if rec["result"] == 0:
            r["success"] += 1
            keys = set(rec["env"])
            r["keys_union"] |= keys
            r["keys_intersection"] = keys if r["keys_intersection"] is None else (r["keys_intersection"] & keys)
        else:
            r["failed"] += 1
        if role != "controller" and rec["result"] == 0:
            if chk["hostile_hits"]:
                exposure_rows.append({"pid": rec["pid"], "role": role, "hits": chk["hostile_hits"]})
            if chk["unknown_names"] or chk["bad_values"] or chk["transport_bad_values"]:
                violation_rows.append({"pid": rec["pid"], "role": role, "unknown_names": chk["unknown_names"],
                                       "bad_values": chk["bad_values"],
                                       "transport_bad_values": chk["transport_bad_values"]})

    # full per-role environment maps (values) for successful execs, deduplicated
    role_maps = defaultdict(set)
    for rec in parsed["records"]:
        if rec["result"] != 0:
            continue
        role = classify(rec, cell, controller_pid)
        if role == "controller":
            continue
        role_maps[role].add(json.dumps(rec["env"], sort_keys=True))
    transport_names_used = defaultdict(set)
    for rec in parsed["records"]:
        role = classify(rec, cell, controller_pid)
        if role == "controller":
            continue
        for name, spec in transport_names_for(role, tmap).items():
            if name in rec["env"]:
                transport_names_used[role].add(name)

    # cross-channel: payload/service self dumps vs strace exec env
    cross = []
    by_pid_env = {}
    for rec in parsed["records"]:
        if rec["result"] == 0:
            by_pid_env[rec["pid"]] = rec["env"]
    for pr in controller["payload_records"]:
        for label, dump in (("payload", pr), *((f"service:{s.get('pid')}", s) for s in pr.get("services", []))):
            pid = dump.get("pid")
            self_env = dump.get("environ_proc")
            if pid is None or self_env is None:
                cross.append({"tag": pr["tag"], "which": label, "status": "no dump"})
                continue
            # strace reports host-namespace pids; the sandbox reports its own pid -> match on content instead
            matches = [p for p, e in by_pid_env.items() if e == self_env]
            role = "payload" if label == "payload" else "activated-service"
            cross.append({"tag": pr["tag"], "which": label, "sandbox_pid": pid, "strace_pids_with_identical_env": matches,
                          "identical_exec_env_found": bool(matches), "self_sources_agree": dump.get("environ_sources_agree"),
                          "check": check_env(self_env, hostile, preds, role, tmap, slots, workspace_roots)})
        leaf = pr.get("leaf", {})
        if isinstance(leaf.get("environ"), dict):
            cross.append({"tag": pr["tag"], "which": "leaf", "check": check_env(leaf["environ"], hostile, preds, "leaf", tmap, slots, workspace_roots),
                          "strace_pids_with_identical_env": [p for p, e in by_pid_env.items() if e == leaf["environ"]]})

    proc_rows = []
    for view in controller["proc_views"]:
        for keeper in view["keepers"]:
            for row in keeper["tree"]:
                env = row["environ"]
                if "__error__" in env:
                    proc_rows.append({"label": view["label"], "keeper": keeper["keeper_role"], "pid": row["pid"], "depth": row["depth"], "cmdline_head": row["cmdline"][:3], "error": env["__error__"]})
                    continue
                role = "keeper" if row["pid"] == keeper["keeper_pid"] else "keeper-descendant"
                proc_rows.append({"label": view["label"], "keeper": keeper["keeper_role"], "pid": row["pid"], "depth": row["depth"], "cmdline_head": row["cmdline"][:3],
                                  "env_names": sorted(env), "check": check_env(env, hostile, preds, role, tmap, slots, workspace_roots)})

    decoy_log = (cell / "decoys.log").read_text(encoding="utf-8").splitlines()
    fd_transport = fd_handoff_summary(controller, parsed)

    # the runtime's own declared envelope vs the names actually observed
    declared_env_union = set()
    declared_env_entries = []
    for entry in controller.get("declared_payload_env") or []:
        declared_env_entries.append({k: entry[k] for k in ("label", "names", "sha256") if k in entry} | ({"error": entry["error"]} if "error" in entry else {}))
        declared_env_union |= set(entry.get("names") or [])
    observed_names_union = set()
    for rec in parsed["records"]:
        if rec["result"] == 0 and classify(rec, cell, controller_pid) != "controller":
            observed_names_union |= set(rec["env"])
    observed_not_declared = sorted(observed_names_union - declared_env_union - ALLOWED_KEYS)

    summary = {
        "schema": "vtcu.slot-identity.d6.env-analysis/1",
        "arm": controller["arm"],
        "tree": str(tree),
        "runtime_sha256": controller["runtime_sha256"],
        "payload_env_signature": controller.get("payload_env_signature"),
        "controller_returncode": run["returncode"],
        "phases_ok": {k: v["ok"] for k, v in controller["phases"].items()},
        "trace_files": parsed["files"],
        "exec_records": len(records),
        "exec_success": sum(1 for r in records if r["result"] == 0),
        "exec_failed": sum(1 for r in records if r["result"] != 0),
        "parser_unparsed": len(parsed["unparsed"]),
        "parser_issues": len(parsed["issues"]),
        "truncated_records": sum(1 for r in records if r["truncated"]),
        "duplicate_env_names": sum(1 for r in records if r["env_duplicate_names"]),
        "non_controller_success_execs": sum(1 for r in records if r["result"] == 0 and r["role"] != "controller"),
        "hostile_exposed_success_execs": len(exposure_rows),
        "hostile_exposed_failed_exec_attempts": sum(1 for r in records if r["result"] != 0 and r["role"] != "controller" and r["check"]["hostile_hits"]),
        "hostile_exposed_roles": sorted({r["role"] for r in exposure_rows}),
        "allowed_universe_violations": len(violation_rows),
        "supervisor_waived_flags": sum(waiver_counts.values()),
        "supervisor_waiver_counts": dict(sorted(waiver_counts.items())),
        "decoy_executions_logged": len(decoy_log),
        "decoy_exec_attempts_traced": len(decoy_attempts),
        "roles": {k: {"count": v["count"], "success": v["success"], "failed": v["failed"],
                      "keys_union": sorted(v["keys_union"]), "keys_intersection": sorted(v["keys_intersection"] or []),
                      "distinct_full_maps": len(role_maps.get(k, ()))} for k, v in sorted(roles.items())},
        "cross_channel": cross,
        "cross_channel_all_found": all(c.get("identical_exec_env_found", True) and not (c.get("check") or {}).get("violations") for c in cross),
        "proc_view_rows": len(proc_rows),
        "proc_view_violations": [r for r in proc_rows if r.get("check", {}).get("violations")],
        "proc_view_errors": [r for r in proc_rows if "error" in r],
        "pwd_values": sorted({r.get("env", {}).get("PWD") for r in parsed["records"] if r["result"] == 0 and "PWD" in r["env"] and r["pid"] != controller_pid} - {None}),
        "displays_free_after": run["displays_free_after"],
        "slots_used": sorted(p.name for p in slots),
        "slots_missing": slots_missing,
        "pool_listing": pool_listing,
        "pool_non_slot_entries": pool_non_slot,
        "warm_states": {name: _warm_state(controller["phases"].get(name))
                        for name in ("C_warm_unavailable", "D_warm_failed")},
        "payload_records": [{"phase": p["phase"], "tag": p["tag"], "role": p["role"], "cwd": p.get("cwd"),
                             "sources_agree": p.get("environ_sources_agree"), "leaf_rc": (p.get("leaf") or {}).get("rc"),
                             "activation_rc": (p.get("activation") or {}).get("rc"),
                             "service_name_reply": [(s.get("request_name_reply") or {}).get("u32") for s in p.get("services", [])]}
                            for p in controller["payload_records"]],
        "transport_map": {"source": tmap.get("source"), "declared_env_names": sorted((tmap.get("env") or {})),
                          "declared_roles": sorted((tmap.get("roles") or {})),
                          "fd_transport": tmap.get("fd_transport")},
        "transport_names_used": {k: sorted(v) for k, v in sorted(transport_names_used.items())},
        "fd_transport": fd_transport,
        "declared_payload_env": declared_env_entries,
        "declared_env_names": sorted(declared_env_union),
        "observed_env_names_not_declared_and_not_generated": observed_not_declared,
        "unclassified_roles": sorted(r for r in roles if r.startswith("other:") or r.endswith("-unknown")),
    }
    full = {"summary": summary, "exposures": exposure_rows, "violations": violation_rows, "decoy_attempts": decoy_attempts,
            "decoy_log": decoy_log, "records": records, "role_full_maps": {k: [json.loads(m) for m in sorted(v)] for k, v in role_maps.items()},
            "waived_rows": waived_rows,
            "proc_rows": proc_rows, "parser_unparsed": parsed["unparsed"], "parser_issues": parsed["issues"]}
    (out / "analysis.json").write_text(json.dumps(full, indent=1, sort_keys=True, default=sorted), encoding="utf-8")
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True, default=sorted), encoding="utf-8")

    lines = [f"# Environment witness analysis — arm `{summary['arm']}`", ""]
    for k in ("tree", "runtime_sha256", "controller_returncode", "trace_files", "exec_records", "exec_success", "exec_failed",
              "parser_unparsed", "parser_issues", "truncated_records", "non_controller_success_execs",
              "hostile_exposed_success_execs", "hostile_exposed_failed_exec_attempts", "allowed_universe_violations", "decoy_executions_logged",
              "decoy_exec_attempts_traced", "cross_channel_all_found", "proc_view_rows", "pwd_values",
              "supervisor_waived_flags", "supervisor_waiver_counts",
              "observed_env_names_not_declared_and_not_generated"):
        lines.append(f"- {k}: `{summary[k]}`")
    lines.append(f"- hostile_exposed_roles: {summary['hostile_exposed_roles']}")
    lines += ["", "| role | execs | ok | failed | distinct full maps | env names (union of successful execs) |", "|---|---:|---:|---:|---:|---|"]
    for role, r in summary["roles"].items():
        lines.append(f"| {role} | {r['count']} | {r['success']} | {r['failed']} | {r['distinct_full_maps']} | {' '.join(r['keys_union'])} |")
    if violation_rows:
        lines += ["", "## Allowed-universe violations", ""]
        for v in violation_rows[:50]:
            lines.append(f"- pid {v['pid']} {v['role']}: unknown={v['unknown_names']} bad={v['bad_values']} transport_bad={v['transport_bad_values']}")
    fd = summary["fd_transport"]
    lines += ["", "## Command-owned descriptor handoff (D4/C1)", "",
              f"- launch events observed: {fd['launch_events']} (with fd flags {fd['launch_events_with_fd_flags']}, with pass_fds {fd['launch_events_with_pass_fds']}, command-owned {fd['launch_events_with_command_pass_fds']})",
              f"- argv-referenced descriptors covered by launch pass_fds: {fd['handoff_ok']}; mismatches: {len(fd['handoff_mismatches'])}",
              f"- launch pass_fds equal to command pass_fds: {not fd['command_pass_fds_mismatches']}; mismatches: {fd['command_pass_fds_mismatches']}",
              f"- descriptors opened by a dispatch and still open afterwards: {fd['duplicate_fd_leaks']}",
              f"- descriptor identity recorded for {fd['pass_fds_events_with_fstat']} launches; fstat errors: {fd['pass_fds_fstat_errors']}",
              f"- runtime-level payload_pass_fds presence (not called): {[d.get('present') for d in fd['declarations']]}",
              f"- descriptor flags in traced argv: {list(fd['trace_fd_flags'])}",
              f"- in-sandbox descriptor tables recorded: {len(fd['in_sandbox_fds'])}"]
    (out / "ANALYSIS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("arm", "exec_records", "non_controller_success_execs", "hostile_exposed_success_execs", "allowed_universe_violations", "decoy_executions_logged", "parser_unparsed", "parser_issues", "cross_channel_all_found", "observed_env_names_not_declared_and_not_generated")}))
    print(json.dumps({"fd_handoff_ok": fd["handoff_ok"], "handoff_mismatches": len(fd["handoff_mismatches"]),
                      "declared_fds_missing_from_pass_fds": fd["declared_fds_missing_from_pass_fds"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())