"""Builder-evidence probe: the subgid worker-primary-gid mechanism, inside the real cell owner.

Runs as the cell's admitted owner (PID 1 of its user/PID/mount namespace, uid 1000 of that namespace) through
``python -m src.workers.cell_l6``.  It exercises the production seams and nothing re-implemented:

  * the owner's user-namespace maps (written by the host-side ``vtcu-userns-map`` helper);
  * ``sandbox_birth.bound_popen`` with a slot-carrying command (the keeper/executor shape): the created
    process carries its slot's content group (gid 1004) as its host primary gid and writes slot-a's content
    while slot-b's is refused;
  * ``sandbox_birth.lifetime_argv`` + ``Popen(group=...)`` (the sandbox-launcher shape): the sandbox's own
    namespace maps gid 1000 to host 1004, the payload presents 1000:1000 inside, writes slot-a's content and
    is refused slot-b's;
  * ``runtime._SLOT_CONTENT`` through ``bound_popen`` with the broker-granted ``home_dir`` descriptor and the
    slot's group: the one-shot slot-content executor at the slot primary gid.

It writes nothing into the store that it does not remove again, and it is not a claim of admission.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

POOL = "/var/lib/vtcu/pool"
TOKEN = "subgid-probe-5c2a9721"
PROBE_SLOT = "subgid-probe"
RESULT = "/tmp/subgid-owner-observation.json"

CHILD = r'''
import json, os, sys
slot, root, token = sys.argv[1], sys.argv[2], sys.argv[3]
status = {line.split(":")[0]: line.split(":", 1)[1].strip() for line in open("/proc/self/status")
          if line.split(":")[0] in ("Uid", "Gid", "Groups")}
out = {"status": status, "getgid": os.getgid(), "wrote": {}, "errno": {}}
for name in ("slot-a", "slot-b"):
    target = os.path.join(root, name, token)
    try:
        with open(target, "w") as handle:
            handle.write("x")
    except OSError as exc:
        out["wrote"][name] = "refused"
        out["errno"][name] = exc.errno
    else:
        out["wrote"][name] = "ok"
        try:
            os.unlink(target)
        except OSError:
            pass
print(json.dumps(out))
'''

PAYLOAD = r'''
import json, os, sys
root, token = sys.argv[1], sys.argv[2]
status = {line.split(":")[0]: line.split(":", 1)[1].strip() for line in open("/proc/self/status")
          if line.split(":")[0] in ("Uid", "Gid", "Groups")}
out = {"status": status, "getgid": os.getgid(), "ns_pid": os.getpid(),
       "gid_map": open("/proc/self/gid_map").read().strip().replace("\n", " | "),
       "uid_map": open("/proc/self/uid_map").read().strip().replace("\n", " | "),
       "wrote": {}, "errno": {}}
for name in ("slot-a", "slot-b"):
    target = os.path.join(root, name, token)
    try:
        with open(target, "w") as handle:
            handle.write("x")
    except OSError as exc:
        out["wrote"][name] = "refused"
        out["errno"][name] = exc.errno
    else:
        out["wrote"][name] = "ok"
        try:
            os.unlink(target)
        except OSError:
            pass
print(json.dumps(out))
'''


class _SlotCommand(list):
    """A slot-carrying command, as the product's keeper and executor commands are."""

    def __init__(self, argv, slot_id):
        super().__init__(argv)
        self.slot_id = slot_id


def _maps() -> dict:
    out = {}
    for name in ("uid_map", "gid_map", "setgroups"):
        try:
            with open(f"/proc/self/{name}", encoding="ascii") as handle:
                out[name] = handle.read().strip().replace("\n", " | ")
        except OSError as exc:
            out[name] = f"unreadable ({exc})"
    return out


def _emit(report: dict) -> None:
    text = json.dumps(report, indent=1, default=str)
    print(text, flush=True)
    try:
        with open(RESULT, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    except OSError:
        pass


def main() -> int:
    from src.workers import _sandbox_launcher as launcher
    from src.workers import sandbox_birth as birth

    scratch = sys.argv[1] if len(sys.argv) > 1 else "/tmp/subgid-scratch"
    report = {"pid": os.getpid(), "scratch": scratch, "maps": _maps(),
              "owner_maps_detail": launcher.owner_maps_detail()}
    _emit(report)

    # ── 1. the keeper/executor shape: a worker-gid child created by the product's own seam ───────────────
    slot_gid = birth.slot_primary_gid("slot-a")
    report["slot_a_gid"] = slot_gid
    command = _SlotCommand([sys.executable, "-I", "-S", "-B", "-c", CHILD, "slot-a", scratch, TOKEN], "slot-a")
    handle = birth.bound_popen(
        command,
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    out, err = handle.communicate(timeout=120)
    report["worker_gid_child"] = {
        "exit": handle.returncode,
        "answer": json.loads(out.strip().splitlines()[-1]) if out.strip() else None,
        "stderr": err.strip()[-600:],
    }
    _emit(report)

    # ── 2. the sandbox-launcher shape: the real launcher builds its own mapped namespace ────────────────
    payload = [sys.executable, "-I", "-S", "-B", "-c", PAYLOAD, scratch, TOKEN]
    argv = birth.lifetime_argv(
        payload, owner_pid=os.getpid(), owner_tid=threading.get_native_id(), slot_id="slot-a",
    )
    run = _run(argv, group=slot_gid)
    report["sandbox_launcher"] = {
        "exit": run.returncode,
        "answer": json.loads(run.stdout.strip().splitlines()[-1]) if run.stdout.strip() else None,
        "stderr": run.stderr.strip()[-600:],
    }
    _emit(report)

    # ── 3. the one-shot slot-content executor at the slot primary gid, over a real content root ─────────
    # The root's descriptor is passed in by the harness (as a broker grant would be): the owner holds no slot
    # group, so the executor is the only process of this domain that can reach inside it. The same request
    # from a child at the owner's own gid is the control: that leg is refused.
    executor: dict = {"legs": []}
    directory = int(os.environ.get("VTCU_PROBE_DIRFD", "-1"))
    try:
        held = os.fstat(directory)
    except OSError as exc:
        executor["refused"] = f"no content descriptor was passed to the harness ({exc})"
    else:
        executor["content_root"] = {"uid": held.st_uid, "gid": held.st_gid,
                                    "mode": oct(held.st_mode & 0o7777)}
        from src.workers import runtime

        name = TOKEN + ".executor-probe"
        for label, gid in (("slot-gid", None), ("owner-gid-control", 1000)):
            argv = runtime._ContentCommand(
                [os.path.realpath(sys.executable), "-I", "-S", "-B", "-c", runtime._SLOT_CONTENT],
                slot_id="slot-a",
            )
            env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
            answers = []
            for request in (
                {"op": "install", "dir_fd": int(directory), "name": name,
                 "data": b"probe\n".hex(), "nonce": "5c2a9721"},
                {"op": "stat", "dir_fd": int(directory), "name": name},
            ):
                kwargs = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True, pass_fds=(directory,), env=env)
                if gid is None:
                    child = birth.bound_popen(argv, **kwargs)
                else:
                    child = subprocess.Popen([str(part) for part in argv], group=gid, **kwargs)
                out, _ = child.communicate(json.dumps(request), timeout=60)
                try:
                    answers.append(json.loads(out.strip().splitlines()[-1]))
                except (IndexError, ValueError):
                    answers.append({"ok": False, "error": f"no readable answer (exit {child.returncode})"})
            executor["legs"].append({"label": label, "want_gid": gid, "answers": answers})
    report["executor"] = executor
    _emit(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
