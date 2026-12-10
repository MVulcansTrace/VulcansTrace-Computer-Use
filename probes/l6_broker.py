#!/usr/bin/env python3
"""Benign physical L6 product probe (M1-M8, lifecycle, v3 records).

Runs the real ``WorkerRuntime`` and ``Supervisor`` on this host (inside the
cell through ``python -m src.workers.cell_l6`` when a cell admits only the
bound owner; on an ordinary host directly).  Every check is a real process:
Xvfb, the private or supervisor-held D-Bus bus, bubblewrap sandboxes, real
payload launches and real teardown.  Nothing here is a stand-in and no seam
is injected.

Covered, where the host supports it:

* M1 confinement probe, M2 font warm, M3/M4 display readiness, M7 Xvfb.
* M5 ``WorkerRuntime.run`` payload and M6 supervisor bounded payload with a
  published capped log.
* M8 supervisor-held session bus (reset survives the bus).
* startup positive/negative (a bad Xvfb argument is a real not-ready start),
  reset + generation bump, replacement, stale-lease gate and dispatch
  refusals with no finalization, an operation refused while another payload
  is in flight, shutdown and terminal claim refusal.
* previous/current generation markers written inside the slot ``HOME``:
  reset wipes the previous marker and the current one proves the new state.
* every returned receipt is a stamped v3 worker record (round-tripped).

Usage (ordinary host)::

    python kit/probes/l6_product.py --repo /path/to/checkout \\
        --pool-root /var/tmp --display-a :187 --display-b :188 --display-c :189 \\
        --output /path/to/l6_product_probe.json

Inside the cell, first install this file (or the tiny driver below) root-owned
and run it through the supported entry::

    python -m src.workers.cell_l6 /opt/vtcu-l6/l6_product.py --repo ...

Exit status: 0 every required check passed; 1 a check failed (the JSON says
which); 2 the probe could not run at all (a missing prerequisite).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_DEFAULT = "/opt/vtcu-d4store-M9szssbi/release/lib/python3.12/site-packages"
TOOL_PATH = "/usr/bin:/bin"
REQUIRED_TOOLS = ("bwrap", "Xvfb", "xauth", "xset", "dbus-daemon", "dbus-run-session")

PAYLOAD = """import os, sys
home = os.environ.get("HOME") or ""
marker = os.path.join(home, "l6_marker")
with open(marker, "w", encoding="utf-8") as handle:
    handle.write(sys.argv[1])
print("l6-marker:" + sys.argv[1])
"""


class Probe:
    def __init__(self) -> None:
        self.checks: List[Dict[str, Any]] = []
        self.records: Dict[str, Any] = {}
        self.pools: List[Path] = []

    def check(self, name: str, ok: bool, detail: Any = None) -> bool:
        self.checks.append({"check": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    def add_pool(self, path: Path) -> Path:
        self.pools.append(path)
        return path

    def cleanup(self) -> None:
        # Broker geometry: the store's names belong to the storage principal;
        # the driver never removes them (DAC would refuse, and the broker's
        # reset/release operations are the product's own cleanup path).
        pass


def _tool(name: str) -> Optional[str]:
    return shutil.which(name, path=TOOL_PATH)


def _v3(probe: Probe, label: str, record: Any) -> Dict[str, Any]:
    """Assert one returned receipt is a stamped v3 record and record it."""
    import src.workers.contracts as contracts

    if record is None:
        probe.check(f"v3:{label}", False, "no record")
        return {}
    data = record.to_dict() if hasattr(record, "to_dict") else dict(record)
    stamp_ok = (
        data.get("schema_version") == contracts.WORKERS_CONTRACTS_VERSION
        and data.get("receipt_type") == type(record).__name__
        and hasattr(type(record), "from_dict")
    )
    if stamp_ok:
        type(record).from_dict(data)
    probe.check(f"v3:{label}", stamp_ok, {"schema_version": data.get("schema_version"),
                                          "receipt_type": data.get("receipt_type")})
    probe.records[label] = data
    return data


def _membership_counts(runtime: Any) -> Dict[str, int]:
    evidence = runtime._identity_evidence()  # trusted probe: the published identity evidence
    rows = evidence.get("membership", {}).get("classes", [])
    return {row["id"]: int(row.get("in_domain", {}).get("launches_built", 0)) for row in rows}


def _marker(slot_home: Path) -> Optional[str]:
    # The owner holds no per-slot content group: read the marker through a
    # child at the slot's primary gid (the owner has CAP_SETGID in its userns).
    import grp
    path = slot_home / "l6_marker"
    slot_id = slot_home.parent.name
    try:
        gid = grp.getgrnam("vtcu-" + slot_id).gr_gid
    except KeyError:
        return None
    code = ("import os,sys\n"
            "p=sys.argv[1]\n"
            "try:\n"
            "    sys.stdout.write(open(p, encoding='utf-8').read() if os.path.isfile(p) else '')\n"
            "except OSError:\n"
            "    pass\n")
    try:
        r = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, str(path)],
                           group=gid, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.stdout else None


def _spec(pool: Path, slot: str, display: str, *, bus: str, app: str = "benign-l6-probe"):
    from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
    from src.workers.runtime import RUNTIME_IDENTITY

    slot_root = pool / slot
    return WorkerSpec(
        slot_id=slot,
        runtime=RUNTIME_IDENTITY,
        display=display,
        bus_address=bus,
        xdg_roots={key: str(slot_root / key) for key in REQUIRED_XDG_ROOTS},
        app_identity=app,
        fixture_set="",
        clipboard="x11-display",
        artifact_root=str(slot_root / "artifacts"),
        policy_context="canonical",
    )


def _prepare_slot(spec) -> Path:
    # Broker geometry: the slot is established by the broker at acquisition;
    # the driver creates nothing under the protected pool.
    return Path(next(iter(spec.xdg_roots.values()))).parent


def _display_free(display: str) -> bool:
    number = display.lstrip(":")
    return not (Path("/tmp/.X11-unix") / f"X{number}").exists()


def phase_standalone(probe: Probe, args, pool: Path) -> None:
    from src.workers.runtime import WorkerRuntime

    slot = "standalone"
    spec = _spec(pool, slot, args.display_a, bus="private:dbus-run-session")
    slot_root = _prepare_slot(spec)
    marker_path = Path(spec.xdg_roots["home_dir"]) / "l6_marker"
    runtime = WorkerRuntime(spec, pool=pool, siblings=())
    probe.check("standalone:real-launch-path", runtime._injected_launch is False, "no seam injected")

    started = time.monotonic()
    receipt = runtime.start(readiness_timeout=25.0)
    probe.check("standalone:startup-positive", receipt.ready is True,
                {"detail": receipt.detail, "readiness_ms": round(receipt.readiness_ms, 1)})
    _v3(probe, "standalone.start", receipt)
    counts = _membership_counts(runtime)
    probe.records["standalone.membership_after_start"] = counts
    probe.check("M1:confinement-probe", counts.get("M1", 0) >= 1, counts)
    probe.check("M3:display-positive", counts.get("M3", 0) >= 1, counts)
    probe.check("M4:display-negative", counts.get("M4", 0) >= 1, counts)
    probe.check("M7:xvfb-daemon", counts.get("M7", 0) >= 1, counts)
    font_state = receipt.font_cache.get("state") if isinstance(receipt.font_cache, dict) else None
    probe.check("M2:font-warm", counts.get("M2", 0) >= 1 or font_state in ("unavailable", "skipped", "failed"),
                {"count": counts.get("M2", 0), "font_cache_state": font_state})

    if receipt.ready:
        result = runtime.run([_tool("python3") or "/usr/bin/python3", "-c", PAYLOAD, "standalone-current"],
                             timeout=60.0)
        probe.check("M5:payload", result.returncode == 0, {"returncode": result.returncode,
                                                           "stderr": (result.stderr or "")[-400:]})
        probe.check("standalone:slot-marker", _marker(Path(spec.xdg_roots["home_dir"])) == "standalone-current",
                    str(marker_path))
        counts = _membership_counts(runtime)
        probe.check("M5:membership-count", counts.get("M5", 0) >= 1, counts)
    reap = runtime.stop()
    probe.check("standalone:stop-clean", reap.clean is True,
                {"surviving_pids": reap.surviving_pids, "errors": reap.errors})
    _v3(probe, "standalone.reap", reap)


def phase_failed_readiness(probe: Probe, args, pool: Path) -> None:
    from src.workers.runtime import WorkerRuntime

    spec = _spec(pool, "failed", args.display_c, bus="private:dbus-run-session")
    _prepare_slot(spec)
    runtime = WorkerRuntime(spec, pool=pool, siblings=(), xvfb_args=("-no-such-xvfb-argument",))
    receipt = runtime.start(readiness_timeout=8.0)
    probe.check("failed-readiness:not-ready", receipt.ready is False, receipt.detail)
    _v3(probe, "failed.start", receipt)
    reap = runtime.stop()
    probe.check("failed-readiness:stop-clean", reap.clean is True,
                {"surviving_pids": reap.surviving_pids, "errors": reap.errors})
    _v3(probe, "failed.reap", reap)


def phase_supervisor(probe: Probe, args, pool: Path, evidence: Path) -> None:
    from src.workers.contracts import WorkerRefusal
    from src.workers.supervisor import Supervisor

    slots = {
        "slot-a": _spec(pool, "slot-a", args.display_a, bus="supervisor-held"),
        "slot-b": _spec(pool, "slot-b", args.display_b, bus="supervisor-held"),
    }
    for spec in slots.values():
        _prepare_slot(spec)
    supervisor = Supervisor(list(slots.values()), pool=pool, evidence_root=evidence)

    # ── claim, M8 bus, M7 display, M3/M4 readiness ────────────────────
    lease = supervisor.claim("slot-a", ttl=300.0, wall_limit=600.0)
    probe.check("supervisor:claim", not isinstance(lease, WorkerRefusal),
                lease.to_dict() if isinstance(lease, WorkerRefusal) else
                {"lease": lease.lease_id[:8], "generation": lease.generation})
    if isinstance(lease, WorkerRefusal):
        _v3(probe, "supervisor.claim_refusal", lease)
        return
    generation_one = lease.generation
    states = {row["slot_id"]: row for row in supervisor.slot_states()}
    probe.check("supervisor:ready", states["slot-a"]["ready"] is True, states["slot-a"])
    runtime = supervisor._slots["slot-a"].runtime  # trusted probe: the installed runtime
    counts = _membership_counts(runtime)
    probe.records["supervisor.membership_after_claim"] = counts
    probe.check("M8:session-bus-daemon", counts.get("M8", 0) >= 1, counts)
    probe.check("M7:supervisor-xvfb", counts.get("M7", 0) >= 1, counts)
    probe.check("M3:supervisor-display-positive", counts.get("M3", 0) >= 1, counts)
    probe.check("M4:supervisor-display-negative", counts.get("M4", 0) >= 1, counts)

    home_a = Path(slots["slot-a"].xdg_roots["home_dir"])
    first = supervisor.run_payload(lease, [_tool("python3") or "/usr/bin/python3", "-c", PAYLOAD,
                                            f"generation-{generation_one}"], timeout=90.0)
    probe.check("supervisor:run-payload", not isinstance(first, WorkerRefusal) and first.returncode == 0,
                {"returncode": getattr(first, "returncode", None),
                 "refusal": first.to_dict() if isinstance(first, WorkerRefusal) else None})
    probe.check("markers:previous", _marker(home_a) == f"generation-{generation_one}", _marker(home_a))

    # ── M6 bounded payload with a real published log ─────────────────
    log_path = evidence / "m6-bounded.log"
    bounded = supervisor.run_payload_bounded(
        lease, [_tool("python3") or "/usr/bin/python3", "-c", PAYLOAD, f"generation-{generation_one}"],
        timeout=90.0, log_path=log_path,
    )
    published = (
        not isinstance(bounded, (WorkerRefusal,)) and getattr(bounded, "returncode", None) == 0
        and log_path.is_file()
    )
    probe.check("M6:bounded-payload", published,
                {"returncode": getattr(bounded, "returncode", None),
                 "refusal": bounded.to_dict() if isinstance(bounded, WorkerRefusal) else None,
                 "log": str(log_path), "log_exists": log_path.is_file()})
    if published and getattr(bounded, "log_identity", None):
        info = log_path.stat()
        probe.check("M6:bounded-log-identity", (info.st_dev, info.st_ino) == tuple(bounded.log_identity),
                    {"observed": [info.st_dev, info.st_ino], "receipt": list(bounded.log_identity)})
    if hasattr(bounded, "to_dict"):
        _v3(probe, "supervisor.bounded", bounded)
    probe.check("M6:membership-count", _membership_counts(runtime).get("M6", 0) >= 1,
                _membership_counts(runtime))

    # ── an operation in flight refuses reset ─────────────────────────
    long_lease = lease
    inflight: Dict[str, Any] = {}

    def _long_payload() -> None:
        inflight["result"] = supervisor.run_payload(
            long_lease, [_tool("python3") or "/usr/bin/python3", "-c", "import time; time.sleep(3)"],
            timeout=60.0,
        )

    thread = threading.Thread(target=_long_payload, daemon=True)
    thread.start()
    time.sleep(0.6)
    refused_reset = supervisor.reset("slot-a")
    probe.check("lifecycle:reset-refused-in-flight", isinstance(refused_reset, WorkerRefusal),
                refused_reset.to_dict() if isinstance(refused_reset, WorkerRefusal) else "reset ran")
    if isinstance(refused_reset, WorkerRefusal):
        _v3(probe, "supervisor.inflight_reset_refusal", refused_reset)
    thread.join(timeout=90.0)
    probe.check("lifecycle:in-flight-payload-finished",
                not isinstance(inflight.get("result"), WorkerRefusal)
                and inflight["result"].returncode == 0, getattr(inflight.get("result"), "returncode", None))
    supervisor.release(lease)

    # ── reset: previous generation marker is wiped, new one proves ───
    reset = supervisor.reset("slot-a")
    probe.check("lifecycle:reset-ready", not isinstance(reset, WorkerRefusal), reset.to_dict()
                if isinstance(reset, WorkerRefusal) else getattr(reset, "kind", None))
    if not isinstance(reset, WorkerRefusal):
        receipt = reset.receipt()
        probe.check("lifecycle:reset-v3", isinstance(receipt, dict)
                    and receipt.get("schema_version") is not None and receipt.get("receipt_type") is not None,
                    receipt)
        probe.records["supervisor.reset"] = receipt
    probe.check("markers:previous-wiped", _marker(home_a) is None, _marker(home_a))
    replacement = supervisor.claim("slot-a", ttl=300.0, wall_limit=600.0)
    probe.check("lifecycle:replacement-claim", not isinstance(replacement, WorkerRefusal),
                getattr(replacement, "generation", None))
    if not isinstance(replacement, WorkerRefusal):
        probe.check("lifecycle:generation-bumped", replacement.generation > generation_one,
                    {"before": generation_one, "after": replacement.generation})
        current = f"generation-{replacement.generation}"
        result = supervisor.run_payload(replacement, [_tool("python3") or "/usr/bin/python3", "-c", PAYLOAD,
                                                      current], timeout=90.0)
        probe.check("lifecycle:replacement-payload", not isinstance(result, WorkerRefusal)
                    and result.returncode == 0, getattr(result, "returncode", None))
        probe.check("markers:current", _marker(home_a) == current, _marker(home_a))
        probe.check("markers:previous-not-current", _marker(home_a) != f"generation-{generation_one}",
                    _marker(home_a))
        supervisor.release(replacement)

    # ── stale lease: gate and dispatch refuse with no finalization ───
    stale = supervisor.claim("slot-a", ttl=0.4, wall_limit=60.0)
    probe.check("lifecycle:stale-claim", not isinstance(stale, WorkerRefusal),
                getattr(stale, "generation", None))
    if not isinstance(stale, WorkerRefusal):
        time.sleep(0.6)
        gate = supervisor.gate(stale)
        dispatch = supervisor.run_payload(stale, ["/bin/true"], timeout=5.0)
        probe.check("lifecycle:stale-gate-refused", isinstance(gate, WorkerRefusal), gate.to_dict()
                    if isinstance(gate, WorkerRefusal) else "open")
        probe.check("lifecycle:stale-dispatch-refused", isinstance(dispatch, WorkerRefusal),
                    dispatch.to_dict() if isinstance(dispatch, WorkerRefusal) else "ran")
        for label, record in (("gate", gate), ("dispatch", dispatch)):
            if isinstance(record, WorkerRefusal):
                _v3(probe, f"supervisor.stale_{label}_refusal", record)
                probe.check(f"lifecycle:stale-{label}-no-finalization", record.finalization == [],
                            record.finalization)

    # ── shutdown is terminal ─────────────────────────────────────────
    observations = supervisor.shutdown()
    probe.check("lifecycle:shutdown-observations", all(o.kind == "reap" for o in observations),
                [o.kind for o in observations])
    for index, observation in enumerate(observations):
        receipt = observation.receipt()
        if receipt is not None:
            probe.records[f"supervisor.shutdown[{index}]"] = receipt
            probe.check(f"lifecycle:shutdown-v3[{index}]",
                        receipt.get("schema_version") is not None and receipt.get("receipt_type") is not None,
                        receipt.get("receipt_type"))
    terminal = supervisor.claim("slot-a")
    probe.check("lifecycle:terminal-claim-refused", isinstance(terminal, WorkerRefusal),
                terminal.to_dict() if isinstance(terminal, WorkerRefusal) else "claimed after shutdown")
    if isinstance(terminal, WorkerRefusal):
        _v3(probe, "supervisor.terminal_refusal", terminal)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.environ.get("VTCU_REPO", REPO_DEFAULT))
    parser.add_argument("--pool-root", default="/var/lib/vtcu")
    parser.add_argument("--display-a", default=":187")
    parser.add_argument("--display-b", default=":188")
    parser.add_argument("--display-c", default=":189")
    parser.add_argument("--output", default=None, help="JSON evidence path (default: stdout)")
    parser.add_argument("--keep-pools", action="store_true")
    parser.add_argument("--skip-standalone", action="store_true")
    parser.add_argument("--skip-supervisor", action="store_true")
    args = parser.parse_args(argv)

    sys.path.insert(0, args.repo)
    missing = [name for name in REQUIRED_TOOLS if _tool(name) is None]
    if missing:
        sys.stderr.write(f"l6_product: missing prerequisites on {TOOL_PATH}: {missing}\n")
        return 2
    for display in (args.display_a, args.display_b, args.display_c):
        if not _display_free(display):
            sys.stderr.write(f"l6_product: display {display} already has a socket\n")
            return 2

    from src.cell_a2 import cell_required, owner_refusal
    in_cell = cell_required()
    refusal = owner_refusal(namespace_init=True)

    probe = Probe()
    started = time.monotonic()
    pool_root = Path(args.pool_root)
    # The protected store: one pool and one evidence root, broker-owned.
    # Slot ids distinguish the phases; assertions are unchanged.
    pool = probe.add_pool(pool_root / "pool")
    evidence = probe.add_pool(pool_root / "evidence")
    # The owner's gid map is one-shot, bound to the control flocks it
    # holds at completion. This driver exercises several slots across phases in one owner, so
    # it acquires every slot authority up front, completes the credential map once (mapping all
    # owned slot groups), then releases; the phases re-acquire under the persisted map. A
    # single-slot product session needs no such step (its one slot is acquired before its workers).
    from src.cell_a2 import cell_required
    if cell_required():
        from src.workers.slot_identity import SlotOwnership
        from src.workers.descriptor_custody import CustodyRoot
        from src.workers._sandbox_launcher import complete_owner_credential_map
        pre_custody = CustodyRoot("l6 credential pre-acquire")
        pre_owned = []
        for slot, display in (("standalone", args.display_a), ("slot-a", args.display_a),
                              ("slot-b", args.display_b), ("failed", args.display_c)):
            spec = _spec(pool, slot, display, bus="supervisor-held")
            pre_owned.append(SlotOwnership.acquire(
                spec, pool=pool, create=True, holder="l6 pre-acquire", custody=pre_custody))
        detail = complete_owner_credential_map()
        for own in pre_owned:
            own.close()
        if detail:
            sys.stderr.write(f"l6_product: owner credential map refused: {detail}\n")
            return 2
    try:
        if not args.skip_standalone:
            phase_standalone(probe, args, pool)
            phase_failed_readiness(probe, args, pool)
        if not args.skip_supervisor:
            phase_supervisor(probe, args, pool, evidence)
    finally:
        if not args.keep_pools:
            probe.cleanup()

    failed = [check for check in probe.checks if not check["ok"]]
    report = {
        "probe": "l6_product",
        "date": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "host": {
            "cell": in_cell,
            "owner_refusal": refusal,
            "namespace_pid": os.getpid(),
            "tools": {name: _tool(name) for name in REQUIRED_TOOLS},
            "python": sys.version.split()[0],
        },
        "checks": probe.checks,
        "records": probe.records,
        "passed": not failed,
        "failed": [check["check"] for check in failed],
        "elapsed_s": round(time.monotonic() - started, 2),
    }
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        print(f"l6_product: {'PASS' if report['passed'] else 'FAIL'} -> {args.output}")
    else:
        print(text)
    if failed:
        for check in failed:
            print(f"l6_product FAILED: {check['check']}: {check['detail']}", file=sys.stderr)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
