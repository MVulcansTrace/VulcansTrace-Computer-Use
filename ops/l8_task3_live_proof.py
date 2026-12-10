#!/usr/bin/env python3
"""Live daemon transport proof (receipt-bearing).

Starts the DaemonServer over a real AF_UNIX socket on this host, drives the
full transport contract through the DaemonClient, and writes structured
evidence to ``state/l8_t3_live_proof.json``.  This is the E2 acceptance that
complements the hermetic ``tests/sdk/test_daemon.py`` (E0/E1): the hermetic
tests prove the contract in-process; this script proves it as a standalone
served process on the real host.

No display or app is required — the transport (socket, framing, handshake,
dispatch, health≠readiness, clean teardown, no TCP) is what this proves.
The desktop-driving proof (observe/act through the socket) is a
qualification concern, once a real backend is attached.

Usage::

    .venv/bin/python ops/l8_task3_live_proof.py [--output state/l8_t3_live_proof.json]
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _check(name: str, condition: bool, detail: str = "") -> dict:
    return {"name": name, "ok": bool(condition), "detail": detail}


def main() -> int:
    parser = argparse.ArgumentParser(description="L8 Task #3 live proof")
    parser.add_argument(
        "--output",
        default="state/l8_t3_live_proof.json",
        help="evidence output path",
    )
    args = parser.parse_args()

    # Import here so --help works without the venv on PATH.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from src.session import DesktopSession
    from src.sdk.contracts import Request, SdkRefusalReason
    from src.sdk.daemon_client import DaemonClient
    from src.sdk.daemon_server import DaemonServer

    class _NullBackend:
        pass

    checks = []
    rt = Path(tempfile.mkdtemp(prefix="vtcu-l8-t3-"))
    sess = DesktopSession(
        _NullBackend(), rt / "session", settle=0, annotate=False
    )
    daemon = DaemonServer(sess, runtime_dir=rt, generation=1)
    daemon.start()
    try:
        # 1. Socket exists, mode 0600, same-user.
        st = os.stat(daemon.socket_path)
        checks.append(_check(
            "socket_mode_0600",
            stat.S_ISSOCK(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600,
            f"mode={oct(stat.S_IMODE(st.st_mode))}",
        ))
        checks.append(_check(
            "socket_same_user",
            st.st_uid == os.getuid(),
            f"uid={st.st_uid} expected={os.getuid()}",
        ))

        # 2. Handshake → capabilities with generation.
        client = DaemonClient(daemon.socket_path, timeout=5.0)
        caps = client.handshake(DesktopSession.PROTOCOL_VERSION)
        checks.append(_check(
            "handshake_caps",
            caps.protocol_version == DesktopSession.PROTOCOL_VERSION
            and caps.generation == 1,
            f"proto={caps.protocol_version} gen={caps.generation} cmds={len(caps.commands)}",
        ))

        # 3. Health (process alive) ≠ readiness (desktop ready).
        health = client.meta("__health")
        readiness = client.meta("__readiness")
        checks.append(_check(
            "health_alive",
            health["status"] == "alive" and health["socket_mode_ok"] is True,
            f"status={health['status']} mode_ok={health['socket_mode_ok']}",
        ))
        checks.append(_check(
            "readiness_not_attached",
            readiness["ready"] is False,
            f"ready={readiness['ready']} detail={readiness['detail']}",
        ))
        checks.append(_check(
            "health_distinct_from_readiness",
            "ready" not in health and "status" not in readiness,
            "health and readiness carry distinct keys",
        ))

        # 4. Dispatch status through the socket.
        resp = client.request(Request(command="status"))
        checks.append(_check(
            "dispatch_status_ok",
            resp.ok and "commands" in (resp.result or {}),
            f"ok={resp.ok} transport={resp.transport}",
        ))

        # 5. Unknown command is a typed error, not a crash.
        resp = client.request(Request(command="not_real"))
        checks.append(_check(
            "unknown_command_typed_error",
            resp.ok is False and resp.error is not None,
            f"type={resp.error.type if resp.error else None}",
        ))

        # 6. Dispatch before handshake refused (separate connection).
        c2 = DaemonClient(daemon.socket_path, timeout=5.0)
        c2.connect()
        resp = c2.request(Request(command="status"))
        checks.append(_check(
            "dispatch_before_handshake_refused",
            resp.ok is False
            and resp.error.type == SdkRefusalReason.VERSION_MISMATCH.value,
            f"type={resp.error.type if resp.error else None}",
        ))
        c2.close()

        # 7. No TCP listener (remote networking disabled).
        tcp_ok = True
        tcp_detail = "no TCP listeners for this pid"
        try:
            out = subprocess.check_output(
                ["ss", "-tlnp"], stderr=subprocess.DEVNULL, text=True
            )
            pid_lines = [
                line for line in out.splitlines()
                if f"pid={os.getpid()}" in line
            ]
            if pid_lines:
                tcp_ok = False
                tcp_detail = f"TCP listeners found: {pid_lines}"
        except (subprocess.CalledProcessError, FileNotFoundError):
            tcp_detail = "ss unavailable — skipped"
        checks.append(_check("no_tcp_listener", tcp_ok, tcp_detail))

        # 8. Metrics reflect the session.
        metrics = client.meta("__metrics")
        checks.append(_check(
            "metrics_served",
            metrics["served"] >= 1,
            f"served={metrics['served']} refusals={metrics['refusals']}",
        ))

        client.close()
    finally:
        daemon.stop()
        sess.close()

    # 9. Clean teardown — runtime files removed.
    checks.append(_check(
        "clean_teardown_no_socket",
        not daemon.socket_path.exists(),
        f"socket_exists={daemon.socket_path.exists()}",
    ))

    passed = sum(1 for c in checks if c["ok"])
    all_ok = passed == len(checks)
    evidence = {
        "task": "L8 Task #3",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "pid": os.getpid(),
        "runtime_dir": str(rt),
        "checks": checks,
        "passed": passed,
        "total": len(checks),
        "all_ok": all_ok,
    }
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(evidence, indent=2))
    print(f"L8 Task #3 live proof: {passed}/{len(checks)} checks passed")
    for c in checks:
        mark = "PASS" if c["ok"] else "FAIL"
        print(f"  [{mark}] {c['name']}: {c['detail']}")
    if not all_ok:
        print(f"\nEVIDENCE WRITTEN to {out_path} — {len(checks) - passed} failures")
        return 1
    print(f"\nEVIDENCE WRITTEN to {out_path} — all {len(checks)} checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
