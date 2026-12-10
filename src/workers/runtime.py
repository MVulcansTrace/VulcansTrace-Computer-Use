"""Worker runtime — one isolated desktop envelope (L6).

Starts and stops the *desktop envelope* for one worker: a private Xvfb
display, a private D-Bus session (``dbus-run-session``), an isolated XDG
root set, private Xauthority, and a bubblewrap namespace per the
``WorkerSpec`` (L6.A).  Payload commands (a session,
a campaign run) execute inside the envelope with ``payload_command`` /
``run`` — they inherit ``DISPLAY``, the private bus, and the XDG roots
from the environment, so the existing session protocol and
``launch()`` env merge (``src/backends/linux/windows.py``) work
unchanged while the process boundary enforces the declared ownerships.

The environment is built, never inherited.  Every launch class gets its
own fresh dictionary: host maintenance tools (``xauth``, ``pgrep``), the
confinement probe, the fontconfig warm and its ``fc-cache`` child, the
Xvfb keeper and its daemon, the private session-bus keeper and daemon
and the services that daemon activates, the payload-owned
``dbus-run-session``, and every payload (direct, bounded, fan-out) with
its descendants.  No host environment value is a worker input, so there
is nothing to drop from one: the display, the private Xauthority, the
slot's XDG roots and ``HOME`` come from the ``WorkerSpec`` and
runtime-owned state, the tool path (``/usr/bin:/bin``), the UTF-8 locale
(``C.UTF-8``), the private temporary directory (``/tmp``) and the
granted XDG data directory are trusted constants, and
``FONTCONFIG_FILE`` appears only when this slot's own warm produced a
fontconfig cache — a failed, unavailable or unattempted warm restores no
host fontconfig setting.  Tool discovery searches that fixed path, never
the host's ``PATH``; which binary answers stays open.

Per-call values are not an unrestricted exception API.  ``payload_env``
accepts only the qualified L6 application inputs, each with its one
authorized value, and an existing trusted worker value may be repeated
identically but never changed; anything else raises ``ValueError``
before any payload is dispatched and before any output log is created.

Two host facts drive the envelope composition:

* The AT-SPI bus is discovered with ``dbus-send --session``
  (``src/platform/factory.py::_get_accessibility_bus_address``), which
  reads ``DBUS_SESSION_BUS_ADDRESS`` from the environment — a private
  ``dbus-run-session`` therefore carries the whole accessibility stack
  (bus launcher + registryd auto-activate inside it; see
  ``ops/l6_substrate_probe.sh``).
* The backend locks to Wayland when ``WAYLAND_DISPLAY`` is set at worker
  init; the worker envelope therefore drops ``WAYLAND_DISPLAY`` and sets
  ``XDG_SESSION_TYPE=x11``.

What this module does NOT own: a persistent
supervisor-held bus, lease enforcement, and reset-with-readiness.  The
payload's own processes (app, a11y worker) are owned by the session
protocol's existing teardown; ``stop`` reaps the envelope itself and
asserts zero orphans.

Filesystem confinement is default-deny: each command starts with an empty
root and receives only enumerated read-only system dependencies, this
checkout (not its parent) read-only, its own slot read-write, and its own
private X11 socket directory. /tmp, /run, /dev and /dev/shm are private; the
network and IPC namespaces are unshared.  No network exception is
implemented: an environment value or a payload argument cannot grant one.
The persistent session bus is confined too, including service activation.

The declaration remains mandatory: every spec root is a direct child
of one slot, and the slot and named siblings are distinct direct children
of the explicitly declared pool.  A pool inside a read-only grant is a
conflict, not a reason to restore a host-root mount or carve out another
deny-list.  Pools can otherwise live wherever the namespace can safely
represent them.  start() observes the real boundary before declaring it
proven, and every payload revalidates the declaration and proven slot path.

Slot ownership and the host-side path races are part of this contract.  Every
operation runs under one exclusive, identity-pinned authority
(``slot_identity.SlotOwnership``): the pool, the slot and every declared root
are pinned by kernel identity (device + inode) in pool-local metadata the
first time the slot is established, two advisory locks — one on the slot
directory's own inode, one on a stable pool-local control file — exclude every
other owner (another supervisor, a standalone runtime, a second spelling of
the same directory), and every sandbox carries a duplicate of the authority's
sandbox-lifetime lock — a regular file in the pool's identity metadata keyed
by the slot's pinned identity, never a directory descriptor — through
``--sync-fd``, so the authority outlives this process for as long as a
sandbox it launched is alive.  A slot whose identity changes — renamed aside
and replaced, replaced by a symlink, recreated — is refused permanently: it is
never re-proven, re-adopted, wiped or mounted.  Declarations are frozen
absolute (a relative root is refused) and every authority-bearing mount source
is a verified descriptor (``--bind-fd``/``--ro-bind-fd``), never a pathname
resolved at launch time, so a host swap between planning and launch cannot
redirect the mount.  Host-side preparation, credential installation, socket
removal and the reset wipe walk descriptors with ``O_NOFOLLOW`` and act only
on the inode they verified; nothing outside the slot is chmodded or removed.

Font warmth is part of every start: after the boundary is proven, the
runtime rebuilds a fontconfig cache in ``vtcu-fontconfig/`` under the
slot's cache root by running ``fc-cache`` inside the same sandbox
construction as every payload.  The warm writes only into the slot's own
read-write grant — no host-side write into payload-writable space, no new
mount — so a cold fontconfig cache (the allow-list regression)
is corrected grant-free.  The selection
travels as ``FONTCONFIG_FILE`` through ``_envelope_env`` to the display, the
bus daemon and every payload; a failed or unavailable warm is reported in
the receipt's ``font_cache`` and never gates readiness.  The cache is slot
data: rebuilt from scratch by every ``start()`` and removed with the rest
of the slot's XDG content by the supervisor's reset wiper.

Ownership of long-lived envelope daemons (Xvfb and the supervisor-held session
bus daemon) is process-bounded and sandbox-scoped: each daemon is held by a
dedicated, host-side keeper process that monitors its creating process and is
the child subreaper of the sandbox it launches.  Whatever ends the daemon —
owner death, ``stop()``, ``revoke()``, or the daemon's own exit — the keeper
then kills and reaps every process still left of that sandbox (bubblewrap's
sandbox init included, even before it armed its own death signal) and only
then exits, so a keeper that has exited leaves no sandbox process behind.
Daemons live until an explicit stop/revoke or until the owner process
terminates; daemon lifetime is never tied to a calling thread.  Every step a
teardown must not be followed by is ordered against the instant ``stop()`` or
``revoke()`` sets its begin latch, on every thread - the one that
holds the lifecycle lock included, which a signal handler calling ``stop()``
re-enters.  Keepers are launched under the lifecycle lock those calls take to
begin; every sandbox's release byte, a held daemon's owner key and the
publication of readiness are made under it too, each as one C-level step that
reads the latches and acts with no interpreter check point between
(``_unless_begun``); and the first process of a launch - a daemon's keeper, a
payload's or probe's launcher - is created by the owner's lifetime thread
under the creation lock, which a teardown takes to set its latch
(``_fence_creation``, ``_begin_after_creation``).  So once a teardown has
begun nothing is released, published or dispatched and no process of a new
launch is created; a launch created before it and not yet released is never
released.
Envelope liveness is verifiable
with ``liveness_refusal()`` before claim or payload dispatch; dispatching into
a dead, stopped or revoked envelope raises ``EnvelopeNotLive``.  Teardown via
``stop()`` is fault-tolerant, recording failing cleanup steps in
``ReapReceipt.errors``, and ``revoke()`` provides idempotent forced
termination through each keeper.  Readiness enforces X11 access control
by asserting that an unauthenticated probe is rejected.  One residual is
outside any keeper's reach: an external SIGKILL of the keeper itself while
bubblewrap is still arming its sandbox.

Process seams (``runner`` / ``popen`` / ``clock``) are injectable per the
``wayland_probe`` convention so the command construction, env composition,
readiness gating, and stop ordering are unit-testable without a display.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import weakref
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import compress, repeat, starmap
from operator import attrgetter, not_
from pathlib import Path
from threading import TIMEOUT_MAX as _LOCK_WAIT_MAX
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
from xml.sax.saxutils import escape as xml_escape

from .contracts import (
    InvalidWorkerReceipt,
    UnsupportedWorkerReceiptVersion,
    WorkerReceipt,
    WorkerSpec,
    WORKERS_CONTRACTS_VERSION,
    _require_bool,
    _require_number,
    _require_str,
    _require_text,
)
from ..cell_a2 import cell_required as _cell_required, owner_refusal as _cell_owner_refusal
from .slot_identity import (
    IDENTITY_REFUSED,
    SLOT_PIN,
    X11_PIN,
    PinnedPath,
    SlotIdentityRefused,
    SlotOwnership,
    descriptor_identity,
    host_homes,
    open_at,
    open_pinned_entry,
    open_verified_fd,
    pool_declaration,
    refuse_symlinked_pool,
    slot_root_for,
    stat_at,
)
from .descriptor_custody import (
    STDIO_LIMIT,
    Admission,
    CustodyEntry,
    CustodyRoot,
    capture_dup,
    capture_open,
    identify,
    release,
    release_all,
)
from .lock_custody import CustodyLock, holding, holding_within
from .membership import membership as _membership_table
from .readiness import (
    BusRoundTripFailed,
    ReadinessAttestation,
    bus_round_trip,
    classify_negative_leg,
    parse_bus_address,
    process_identity,
)
from . import host_admission as _host_admission
from .sandbox_birth import (
    LIFETIME_POLL_S,
    PIN_TIMEOUT_S,
    LifetimeUnavailable,
    SandboxGate,
    SandboxUnattested,
    adopt,
    bound_popen,
    complete_owner_credential_map,
    custody_pipe,
    describe_status,
    exit_status_observable,
    held_daemon_argv,
    held_daemon_plan_refusal,
    launcher_prefix,
    lifetime_spawner,
    release_raw_ends,
    reopen_end,
    run_gated,
    status_returncode,
    unsupported as _birth_unsupported,
)

#: Envelope driver identity recorded in receipts (L6.A "one driver
#: process/runtime").  The supervisor keys slots by this + display.
RUNTIME_IDENTITY = "xvfb-dbus"

#: The only PATH any worker tool discovery may use.  Tool discovery never
#: consumes the host's PATH: the search path is this constant, so a host
#: PATH value is not a worker input.  Which binary answers stays
#: open — this constant removes the host's PATH, it does not qualify an
#: executable.
_SYSTEM_TOOL_PATH = "/usr/bin:/bin"

#: The UTF-8 locale every launched process runs under.
_SYSTEM_LOCALE = "C.UTF-8"

#: The private temporary directory sandboxed processes use.  It is the
#: sandbox's own tmpfs, never a host temporary directory.
_SANDBOX_TMPDIR = "/tmp"

#: The XDG data search directory.  Only already granted system locations
#: are named (both are inside the granted ``/usr`` tree); no config search
#: directory is named at all, because the only granted ``/etc`` tree
#: (``/etc/fonts``) is not a config search root and the default
#: ``/etc/xdg`` is not granted.
_SYSTEM_XDG_DATA_DIRS = "/usr/local/share:/usr/share"

#: The qualified L6 application inputs a caller may set per call.  Each
#: name has exactly one authorized value; any other value refuses.  These
#: are instrument parameters (they originate in the harness's staged app
#: stage), not ambient host values.
_QUALIFIED_APP_ENV: Dict[str, str] = {
    "DOTNET_ROOT": "/usr/lib/dotnet",
    "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
    "DOTNET_NOLOGO": "1",
    "VT_MACHINE_MODE": "1",
    "VTCU_L6_APP_EXE": "dotnet",
    "VTCU_L6_APP_TITLE": "VulcansTrace",
    "VTCU_L6_APP_LAUNCH_WAIT": "35.0",
}

#: The one qualified application input whose value is validated
#: structurally: a JSON singleton whose single string is exactly the
#: absolute path of the own-slot staged application assembly.  The text
#: is compared as it is transported, never canonicalized.
_QUALIFIED_APP_ARGS = "VTCU_L6_APP_ARGS"
_QUALIFIED_APP_ARGS_DIR = "app"
_QUALIFIED_APP_ARGS_FILE = "VulcansTrace.Linux.Avalonia.dll"

#: Dummy Xauthority path used to verify X11 access control enforcement.
_UNAUTHENTICATED_XAUTHORITY = "/dev/null"

#: The separately granted writable child of the runtime root.  In a cell the runtime root is a protected
#: parent (group search/read, no write) whose ``x11`` and ``run`` names only the broker may create or replace;
#: ``run`` holds the Xauthority, the session-bus socket and ``XDG_RUNTIME_DIR``.  Outside a cell the runtime
#: root is itself writable and the child does not exist, so nothing that names it is used.
_RUNTIME_RUN_CHILD = "run"

#: The name the slot authority holds the broker-granted run child under.  Unlike ``@x11`` it is *not* a
#: pinned root and draws no record pin (no identity-schema change): it is content-grant ground, its name is
#: protected by the 0750 runtime root, and the broker attests its inode at grant.  ``held_dir_fd`` returns it.
_RUN_GRANT = "@run"

#: How long one slot-content executor may take to answer before the answer is a refusal.
CONTENT_TIMEOUT_S = 5.0


class EnvelopeNotLive(RuntimeError):
    """The envelope's daemons are no longer running; nothing was dispatched."""


#: Both begin latches of a runtime, read together by one C-level call.
_BEGUN = attrgetter("_stopped", "_revoked")


def _unless_begun(runtime: "WorkerRuntime", step: Callable[[], Any]) -> bool:
    """``step()`` unless ``runtime``'s ``stop()`` or ``revoke()`` has begun - decided and done in one C-level call.

    A lock orders a step against a teardown begun on another thread.  It
    cannot order it against one begun on the thread that holds it: a signal
    handler that calls ``stop()`` or ``revoke()`` runs on the main thread at
    its next interpreter check point and re-enters the lifecycle lock, and a
    latch tested in Python is followed by such a check point - the callee's
    ``RESUME`` - before the step it guards.  Here the two latches are read
    and, when neither is set, ``step`` is called inside one ``list.extend``
    over native C iterators.  On the qualified CPython 3.14.4/GIL cell,
    allocation-triggered cyclic GC is deferred to evaluator checkpoints;
    the intervening decrefs here release only exact builtin values, not
    callback-bearing objects.  ``step`` is a native ``partial`` of
    ``os.write`` or ``setattr`` on ordinary runtime attributes.  The pipe
    write is tiny and one-shot into an empty pipe: it cannot enter the
    full-pipe EINTR retry path that could run a Python handler internally.
    This is a concrete call-graph guarantee, not a property of arbitrary
    C callables or Python wrappers an instrument might substitute.
    """
    done: List[Any] = []
    done.extend(starmap(step, compress(repeat((), 1), map(not_, map(any, map(_BEGUN, repeat(runtime, 1)))))))
    return bool(done)


def _require_c_latch_step() -> None:
    """Every link of ``_unless_begun`` is C code, so none of them is a check point (as ``lock_custody`` requires)."""
    for name, value in (
        ("starmap", starmap), ("compress", compress), ("repeat", repeat), ("map", map), ("partial", partial),
        ("any", any), ("not_", not_), ("list.extend", list.extend), ("attrgetter.__call__", type(_BEGUN).__call__),
    ):
        if type(value).__name__ not in ("type", "builtin_function_or_method", "method_descriptor", "wrapper_descriptor"):
            raise RuntimeError(f"the begin-latch step's constituent {name} is not C code: {value!r}")


_require_c_latch_step()

#: Exit status of a keeper that could not make itself the child subreaper of
#: the sandbox it would launch.  It then launches nothing (fail closed).
_KEEPER_NO_SUBREAPER = 125

#: The signal ``revoke()`` sends a keeper: SIGKILL the launcher now, then sweep
#: the sandbox.  ``stop()`` keeps sending SIGTERM, which the keeper forwards.
_KEEPER_REVOKE_SIGNAL = signal.SIGUSR1

#: How long the authenticated round-trip with a supervisor-held bus may take before readiness is refused.
BUS_ROUND_TRIP_TIMEOUT_S = 2.0

#: How many of each launch class's most recent gates the published membership table carries.
_MEMBERSHIP_TAIL = 4

#: Host-side keeper script (stdlib only, unconfined, runs under -I -S on the host).
#: One keeper process per long-lived envelope daemon (Xvfb, persistent session bus).
#: Default factories create keepers from the stable lifetime thread and arm them
#: to that thread before keeper code executes. Owner death therefore kills even a
#: stopped keeper in-kernel. A gated daemon's launcher is itself namespace PID 1
#: under an armed bootstrap (Alternative F): its death zaps the nested sandbox,
#: independent of keeper scheduling or bubblewrap's later parent-death arm.
#: The keeper's pidfd/PPID watch remains a diagnostic/legacy-seam fallback, never
#: the essential lifetime boundary. It also verifies PR_SET_CHILD_SUBREAPER before
#: launching, forwards stop/revoke signals, sweeps only its own unreaped children
#: and mirrors its launcher's real exit/signal status.
#: It only ever signals its own unreaped children, whose pids cannot be reused before
#: it reaps them.  Never writes to stdout; reads only its own /proc entries (and
#: /proc/*/stat when its children file is unavailable).  It forwards exactly the
#: descriptors it was handed (``pass_fds``) to its launcher, so the slot authority the
#: sandbox carries — and the mount sources it is built from — are the ones this owner
#: verified, held for as long as the sandbox lives and never inherited by the payload.
#: The sandbox's birth-gate descriptors (``launch_fds``: the info pipe and the gate,
#: ``sandbox_birth``) are forwarded too, and the keeper closes its own copies as soon as
#: its launcher exists: the owner pins the sandbox's init through them, and the keeper
#: never holds a sandbox's gate or info pipe.
#: The keeper reports what it did on ``report_fd``, a pipe whose read end only the
#: owner holds and which it never forwards: one JSON line, written after its sweep returned
#: and before it mirrors its launcher's end (``vtcu_keeper_report``).  That line is the only
#: evidence the owner credits as the keeper's own cleanup; a keeper that ends without writing
#: it (killed while stopped, killed mid-sweep, SIGKILLed by a forced fallback) has no
#: confirmed cleanup, whatever its exit status says - a mirrored ``-9`` is also what a keeper
#: that did sweep reports for a daemon that was SIGKILLed.
_KEEPER = r"""
import ctypes, json, os, select, signal, subprocess, sys, time

cfg = json.loads(sys.argv[1])
argv = sys.argv[sys.argv.index("--", 1) + 1:]
owner = int(cfg["owner"])
report_fd = cfg.get("report_fd")


def report(**facts):
    if report_fd is None:
        return
    line = json.dumps({"vtcu_keeper_report": 1, "keeper": os.getpid(), **facts}, separators=(",", ":"))
    try:
        os.write(report_fd, (line + "\n").encode())
    except OSError:
        pass


try:
    os.setsid()
except OSError:
    pass

try:
    libc = ctypes.CDLL(None, use_errno=True)
    zero = ctypes.c_ulong(0)
    if libc.prctl(36, ctypes.c_ulong(1), zero, zero, zero) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")
    flag = ctypes.c_int(0)
    if libc.prctl(37, ctypes.byref(flag), zero, zero, zero) != 0 or flag.value != 1:
        raise OSError(ctypes.get_errno(), "PR_GET_CHILD_SUBREAPER")
except Exception:
    report(launched=False, sweep="not needed", reason="PR_SET_CHILD_SUBREAPER failed: nothing was launched")
    os._exit(@NO_SUBREAPER@)

try:
    owner_fd = os.pidfd_open(owner)
except (AttributeError, OSError):
    owner_fd = None

if os.getppid() != owner:
    report(launched=False, sweep="not needed", reason="the owner is not this keeper's parent: nothing was launched")
    os._exit(0)

REVOKE = @REVOKE_SIGNAL@
state = {"child": None, "pending": [], "received": [], "forwarded": []}


def forward(signum, _f):
    state["received"].append(int(signum))
    sig = signal.SIGKILL if signum == REVOKE else signum
    c = state["child"]
    if c is not None and c.returncode is None:
        try:
            c.send_signal(sig)
            state["forwarded"].append(int(sig))
        except OSError:
            pass
    else:
        state["pending"].append(sig)


for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, REVOKE):
    signal.signal(s, forward)


def children():
    me = os.getpid()
    try:
        with open("/proc/%d/task/%d/children" % (me, me)) as fh:
            return [int(p) for p in fh.read().split()]
    except (OSError, ValueError):
        pass
    found = []
    try:
        names = os.listdir("/proc")
    except OSError:
        return found
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % name) as fh:
                text = fh.read()
        except OSError:
            continue
        fields = text[text.rfind(")") + 2:].split()
        if len(fields) > 1 and fields[1] == str(me):
            found.append(int(name))
    return found


def sweep():
    # (complete, reaped [[pid, raw wait status]], error): complete only once no child of this keeper is left.
    reaped = []
    while True:
        for pid in children():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return True, reaped, None
        except OSError as exc:
            return False, reaped, str(exc)
        if pid == 0:
            time.sleep(0.002)
        else:
            reaped.append([pid, status])


if signal.SIGKILL in state["pending"]:
    report(launched=False, sweep="not needed", received=state["received"][:16],
           reason="revoked before its launcher was started: nothing was launched")
    os.kill(os.getpid(), signal.SIGKILL)

try:
    if cfg.get("launcher"):
        with open("/proc/self/task/%d/stat" % os.getpid()) as stream:
            task = stream.read()
        started = task[task.rindex(")") + 2:].split()[19]
        mode = cfg.get("mode") or "spawn"
        argv = [*cfg["launcher"], mode, str(os.getpid()), str(os.getpid()), started, "--", *argv]
    child = subprocess.Popen(argv, pass_fds=tuple(cfg.get("pass_fds") or ()))
except (OSError, ValueError, IndexError) as exc:
    report(launched=False, sweep="not needed", reason="the launcher could not be started: %s" % exc)
    os._exit(127)
for fd in cfg.get("launch_fds") or ():
    try:
        os.close(fd)
    except OSError:
        pass

state["child"] = child
for s in state["pending"]:
    if child.returncode is None:
        try:
            child.send_signal(s)
            state["forwarded"].append(int(s))
        except OSError:
            pass
state["pending"].clear()

try:
    child_fd = os.pidfd_open(child.pid)
except (AttributeError, OSError):
    child_fd = None

owner_gone = False
while child.poll() is None:
    fds = [fd for fd in (owner_fd, child_fd) if fd is not None]
    try:
        ready, _, _ = select.select(fds, [], [], None if len(fds) == 2 else 0.02)
    except OSError:
        ready = []
    if (owner_fd is not None and owner_fd in ready) or os.getppid() != owner:
        owner_gone = True
        try:
            child.kill()
        except OSError:
            pass
        try:
            child.wait()
        except OSError:
            pass
        break

complete, reaped, error = sweep()
report(launched=True, launcher=child.pid, launcher_returncode=child.returncode,
       received=state["received"][:16], forwarded=state["forwarded"][:16],
       sweep="complete" if complete else "incomplete", reaped=reaped[:32], reaped_more=max(0, len(reaped) - 32),
       sweep_error=None if error is None else error[:200], owner_gone=owner_gone)
if owner_gone:
    os._exit(0)

rc = child.returncode
if rc < 0:
    sig = -rc
    try:
        signal.signal(sig, signal.SIG_DFL)
    except (OSError, ValueError):
        pass
    try:
        os.kill(os.getpid(), sig)
    except OSError:
        pass
    os._exit(128 + sig)
os._exit(rc)
""".replace("@NO_SUBREAPER@", str(_KEEPER_NO_SUBREAPER)).replace(
    "@REVOKE_SIGNAL@", str(int(_KEEPER_REVOKE_SIGNAL))
)

#: The record a keeper writes once on its report pipe (``vtcu_keeper_report``) is read at most this far.
_KEEPER_REPORT_LIMIT = 4096


class _KeeperReport:
    """The one channel a keeper reports its own cleanup on - positive evidence, never inferred.

    A pipe whose write end the keeper alone inherits (``report_fd``; never forwarded to its launcher) and whose
    read end this owner keeps in its custody.  ``collect`` reads it without ever blocking; ``record`` is the
    keeper's line once one complete line arrived.  Its absence after the keeper ended (end-of-file with no line,
    or a partial one) is only that - ``absent`` - and proves no cleanup; nothing here reads the keeper's exit
    status, its wait or its death as a report.

    Custody.  A report is made holding nothing - a root under the runtime's custody, claimed by the
    report - and the runtime publishes it (``WorkerRuntime._keeper_reports``) before ``open`` builds its pipe, so
    every descriptor ``open`` acquires is reachable from the runtime's own registry from the first one on, whether
    the construction completes or not, and ``close`` releases it.  ``open`` registers both raw ends before the pipe
    exists (``custody_pipe``), re-opens the owner's and the keeper's ends from them and releases the raw ends, each
    once (``release_raw_ends``).  A construction that fails releases everything it acquired before its failure
    propagates - the failure keeps its precedence over its cleanup's exception and both are kept - and the
    report reads ``unavailable``; what that cleanup could not settle stays in the report's root, registered for
    ``close`` or uncertain for the runtime's receipt, never read as released.

    Lifetime.  Whatever else keeps a report object alive - an interrupted ``start()``'s traceback
    holds the frame that built it - the runtime holds every report it built until its descriptors are settled: the
    role's registry entry names a report until a later launch of that role has closed it
    (``WorkerRuntime._launch_keeper``), so a retried ``start()`` never displaces an obligation, and only the report
    of a keeper the runtime installed and that still runs is kept open by a ``stop()`` or left out of a receipt's
    custody debt (``WorkerRuntime._report_in_use``).  Neither the claim on the report's root nor the collection of
    an exception decides what is owed.
    """

    def __init__(self, custody: CustodyRoot, role: str) -> None:
        self.role = role
        self.state = "awaiting"  # awaiting | received | absent | unreadable | unavailable
        self.record: Optional[Dict[str, Any]] = None
        self.detail = ""
        self._raw = b""
        self._lock = CustodyLock()
        self._root = custody.child(f"{role} keeper report")
        self._root.claim(self)
        self._read: Optional[CustodyEntry] = None
        self._write: Optional[CustodyEntry] = None
        #: The number of the keeper's end, once ``open`` built the pipe.
        self.fd: Optional[int] = None
        #: Whether a keeper was given its end (``launched``).  Being handed is not being in use: a stop keeps a report
        #: open only while the keeper the runtime installed for it still runs (``WorkerRuntime._report_in_use``).
        self.handed = False

    def open(self) -> int:
        """Build the report pipe in this report's custody; the number of the keeper's end."""
        role, root = self.role, self._root
        admitted = root.admit()
        try:
            raw_read, raw_write = custody_pipe(root, f"{role} keeper report")
            self._read = reopen_end(root, f"{role} keeper report (owner)", raw_read, os.O_RDONLY | os.O_NONBLOCK)
            opened = reopen_end(root, f"{role} keeper report (keeper, opened)", raw_write, os.O_WRONLY)
            if opened.fd >= STDIO_LIMIT:
                self._write = opened
            else:
                self._write = root.entry(f"{role} keeper report (keeper)", parent=opened)
                capture_dup(self._write, opened)
                release(opened)
            release_raw_ends(raw_read, raw_write)
        except BaseException as failure:
            # Nothing of a report that was never built is kept for later: everything its construction acquired is
            # attempted once, now.  The construction failure keeps its precedence over this cleanup's exception
            # unless that is an interruption and the failure an ordinary one (an original interruption keeps
            # its precedence over a later cleanup interruption); both are kept by the report's root.
            self.state, self.detail = "unavailable", "the keeper's report pipe could not be built"
            try:
                interrupted = release_all(root.entries)
                if interrupted:
                    raise interrupted[0]
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, *root.entries) is cleanup:
                    raise
            raise
        self.fd = self._write.fd
        return self.fd

    def admit(self) -> Admission:
        """An admission to this report's custody, for a construction whose cleanup closes the report."""
        return self._root.admit()

    def entries(self) -> Tuple[CustodyEntry, ...]:
        """Every descriptor record of this report (a cleanup's contest names them)."""
        return tuple(self._root.walk())

    def held(self) -> List[CustodyEntry]:
        """The descriptors this report still holds."""
        return [entry for entry in self._root.walk() if entry.held]

    def launched(self) -> None:
        """The keeper holds its own copy now (or was never created): this owner drops its copy of the keeper's end."""
        self.handed = True
        if self._write is not None:
            release(self._write)

    def collect(self) -> None:
        """Read whatever the keeper wrote, without blocking; settle ``absent`` only at end-of-file."""
        holding(self._lock, self._collect)

    def _collect(self) -> None:
        reader = self._read
        if self.state != "awaiting" or reader is None or not reader.held:
            return
        ended = False
        while len(self._raw) <= _KEEPER_REPORT_LIMIT:
            try:
                chunk = os.read(reader.fd, _KEEPER_REPORT_LIMIT + 1 - len(self._raw))
            except BlockingIOError:
                break  # its writer is still open: the keeper has not ended (or not reported) yet
            except OSError as exc:
                self.state, self.detail = "unreadable", f"the keeper's report could not be read ({exc})"
                release(reader)
                return
            if not chunk:
                ended = True
                break
            self._raw += chunk
        line, newline, _rest = self._raw.partition(b"\n")
        if newline:
            try:
                record = json.loads(line)
            except ValueError:
                record = None
            if isinstance(record, dict) and record.get("vtcu_keeper_report") == 1:
                self.record, self.state = record, "received"
                release(reader)
                return
            self.state, self.detail = "absent", "the keeper wrote something that is not its report"
            release(reader)
            return
        if ended or len(self._raw) > _KEEPER_REPORT_LIMIT:
            self.state = "absent"
            self.detail = ("the keeper's report pipe closed without a report" if not self._raw
                           else "the keeper's report pipe closed after an incomplete report")
            release(reader)

    def close(self) -> None:
        """Release every descriptor of this report (idempotent); what was collected stays readable.

        Each one is attempted once, whatever another one's attempt met - the raw ends a failed construction left
        included - and the first interruption is raised once every one was attempted; what it kept from its
        attempt stays registered for the next ``close`` (or the runtime's drain).  An uncertain outcome stays in
        this report's root, under the runtime's custody, where the runtime's receipt names it.
        """
        root = self._root
        interrupted = release_all(root.entries)
        root.unclaim()
        root.retire()
        if interrupted:
            raise interrupted[0]


#: Every runtime that has launched a keeper and not yet been stopped (or revoked
#: with no keeper left running).  The strong reference keeps a dropped runtime
#: from being finalized - its finalizer retires the read-only import layer and
#: closes an owned slot authority - while its keepers still hold a live envelope.
#: Changed only through ``holding``: no interruption leaves the lock held.
_LIVE_RUNTIMES: "set[WorkerRuntime]" = set()
_LIVE_RUNTIMES_LOCK = CustodyLock()

#: start() detail when a stop() or revoke() began before the display was launched.
_TEARDOWN_BEFORE_DISPLAY = "envelope was stopped or revoked during start(); no daemon was launched"

#: start() detail when a stop() or revoke() began before the session bus was launched.
_TEARDOWN_BEFORE_BUS = "envelope was stopped or revoked during start(); its session bus daemon was not launched"

#: start() detail when a stop() or revoke() began while a readiness phase ran (its daemons were launched).
_TEARDOWN_DURING_START = "envelope was stopped or revoked during start(); readiness is not published"

#: start() refusal once an earlier start() that was cut short (an interruption, or an exception) had installed a
#: keeper: that keeper, its sandbox gate, its report and the credential its display runs with stay this
#: runtime's until stop() reaps them, and a second launch of the role would displace them.
_RESTART_REFUSED = (
    "an earlier start() of this envelope was cut short after it installed a keeper; stop() it"
    " (WorkerRuntime is not reusable)"
)

#: Why the readiness contract declares no envelope bus for a payload-owned session bus.
_PAYLOAD_OWNED_BUS = "the payload owns its session bus (dbus-run-session inside each payload)"

#: L6 secure-cell condition: an envelope in a cell is created only by the admitted namespace-init owner.
CELL_REFUSED = "cell protection refused: "

#: How long a refusal waits for a pinned daemon's own wait status once it has ended (its reaper collects it at
#: once; a kernel without ``PIDFD_INFO_EXIT`` never reports it, and the daemon is then named as ended).
_DAEMON_END_WAIT_S = 0.5


def _keeper_refused_detail(role: str) -> str:
    """Detail for a keeper that exited ``_KEEPER_NO_SUBREAPER`` before launching."""
    return (
        f"the {role} keeper exited {_KEEPER_NO_SUBREAPER}: it could not make itself the "
        "sandbox's child subreaper (PR_SET_CHILD_SUBREAPER) and launched nothing"
    )


@dataclass
class EnvelopeReceipt(WorkerReceipt):
    """Evidence of one envelope start or stop (L6 receipt convention).

    A stamped worker receipt: ``to_dict``/``from_dict`` carry the shared
    ``schema_version``/``receipt_type`` stamps, revalidate every field, and
    keep unknown additive JSON keys without interpreting them.  The
    ``schema_version`` field is the stamp: construction and serialization
    refuse any value but the current version, so a mutated or historical
    receipt never passes as current evidence.
    """

    runtime: str
    display: str
    readiness_ms: float = 0.0
    ready: bool = False
    detail: str = ""
    bus_address: str = ""  # set when the envelope owns the session bus
    isolation_backend: str = ""
    isolation_proven: bool = False
    font_cache: Dict[str, Any] = field(default_factory=dict)
    identity: Dict[str, Any] = field(default_factory=dict)
    schema_version: int = WORKERS_CONTRACTS_VERSION

    def __post_init__(self) -> None:
        self.runtime = _require_str("runtime", self.runtime)
        self.display = _require_str("display", self.display)
        self.readiness_ms = _require_number("readiness_ms", self.readiness_ms, minimum=0)
        self.ready = _require_bool("ready", self.ready)
        self.detail = _require_text("detail", self.detail)
        self.bus_address = _require_text("bus_address", self.bus_address)
        self.isolation_backend = _require_text("isolation_backend", self.isolation_backend)
        self.isolation_proven = _require_bool("isolation_proven", self.isolation_proven)
        if not isinstance(self.font_cache, dict):
            raise ValueError(f"font_cache must be a dict, got {self.font_cache!r}")
        if not isinstance(self.identity, dict):
            raise ValueError(f"identity must be a dict, got {self.identity!r}")
        if type(self.schema_version) is not int or self.schema_version != WORKERS_CONTRACTS_VERSION:
            raise UnsupportedWorkerReceiptVersion(
                f"envelope schema_version must be {WORKERS_CONTRACTS_VERSION}, got {self.schema_version!r}"
            )


@dataclass
class ReapReceipt(WorkerReceipt):
    """Evidence that ``stop`` left no orphans.

    A stamped worker receipt: the wire carries the shared
    ``schema_version``/``receipt_type`` stamps, revalidated fields, and any
    unknown additive JSON keys.  ``clean`` is derived from the fields that
    decide it, never stored state: the wire spells it as a summary beside
    them, and loading refuses a summary that contradicts the carried
    evidence instead of trusting it.
    """

    display: str
    xvfb_killed: bool = False
    bus_killed: bool = False  # set when the envelope owned the session bus
    surviving_pids: List[int] = field(default_factory=list)
    leftover_socket: bool = False
    errors: List[str] = field(default_factory=list)
    identity: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.display = _require_str("display", self.display)
        self.xvfb_killed = _require_bool("xvfb_killed", self.xvfb_killed)
        self.bus_killed = _require_bool("bus_killed", self.bus_killed)
        self.leftover_socket = _require_bool("leftover_socket", self.leftover_socket)
        if not isinstance(self.surviving_pids, (list, tuple)):
            raise ValueError(f"surviving_pids must be a list of pids, got {self.surviving_pids!r}")
        for pid in self.surviving_pids:
            if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1:
                raise ValueError(f"surviving_pids entries must be positive ints, got {pid!r}")
        self.surviving_pids = list(self.surviving_pids)
        if not isinstance(self.errors, (list, tuple)):
            raise ValueError(f"errors must be a list of messages, got {self.errors!r}")
        for error in self.errors:
            if not isinstance(error, str):
                raise ValueError(f"errors entries must be strs, got {error!r}")
        self.errors = list(self.errors)
        if not isinstance(self.identity, dict):
            raise ValueError(f"identity must be a dict, got {self.identity!r}")

    @property
    def clean(self) -> bool:
        return not self.surviving_pids and not self.leftover_socket and not self.errors

    def _wire_payload(self) -> Dict[str, Any]:
        payload = super()._wire_payload()
        payload["clean"] = self.clean
        return payload

    @classmethod
    def _from_wire_payload(cls, data: Dict[str, Any]) -> "ReapReceipt":
        # Every field that decides ``clean`` is required on current wire: a
        # stamped payload must not inherit a dataclass default and silently
        # read as clean.  The summary is required with them and checked.
        missing = [
            key for key in ("display", "surviving_pids", "leftover_socket", "errors", "clean")
            if key not in data
        ]
        if missing:
            raise InvalidWorkerReceipt(f"ReapReceipt wire payload is missing {', '.join(missing)}")
        summary = data.pop("clean")
        if not isinstance(summary, bool):
            raise InvalidWorkerReceipt(f"clean must be a bool, got {summary!r}")
        receipt = cls(
            display=data["display"],
            xvfb_killed=data.get("xvfb_killed", False),
            bus_killed=data.get("bus_killed", False),
            surviving_pids=data["surviving_pids"],
            leftover_socket=data["leftover_socket"],
            errors=data["errors"],
            identity=data.get("identity", {}),
        )
        if summary is not receipt.clean:
            raise InvalidWorkerReceipt(
                f"clean does not match the carried evidence: the receipt is {receipt.clean}"
            )
        return receipt


def _which_tool(name: str) -> Optional[str]:
    """Locate one system tool on the fixed system-tool PATH.

    The search path is ``_SYSTEM_TOOL_PATH``, never the host's ``PATH``: a
    host PATH value is not a worker input.  This is the single discovery
    seam; it says nothing about which binary answers.

    A tool launched by name is selected by the same fixed path: the
    launch environment carries ``PATH=_SYSTEM_TOOL_PATH``, so the kernel
    resolves the name against exactly this search path — never the host's.
    """
    return shutil.which(name, path=_SYSTEM_TOOL_PATH)


#: Every bubblewrap option a sandbox command can carry (``_bwrap_argv``, ``ConfinementPlan.bwrap_mount_args``,
#: ``SandboxGate.argv``): a bubblewrap that does not know one of them cannot build the sandbox.
_BWRAP_OPTIONS = (
    "--die-with-parent", "--new-session",
    "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net",
    "--cap-drop", "--tmpfs", "--proc", "--dev", "--dir", "--symlink",
    "--bind-fd", "--ro-bind-fd", "--ro-bind", "--overlay-src", "--ro-overlay", "--remount-ro",
    "--sync-fd", "--info-fd", "--block-fd", "--chdir",
)


def _bwrap_refusal() -> Optional[str]:
    """Why the bubblewrap on the tool path may not build a sandbox, or ``None``.

    Absent, not executable, setuid or setgid, carrying file capabilities, or
    not knowing an option a sandbox command uses - the read-only overlay
    options among them (``host_admission.bubblewrap_refusal``).
    """
    return _host_admission.bubblewrap_refusal(_which_tool("bwrap"), _BWRAP_OPTIONS)


def _release_command_custody(custody: CustodyRoot) -> None:
    """Attempt every descriptor a command holds once, even if an attempt is interrupted.

    An attempted number is never a retry capability.  An interruption cannot
    land inside an attempt; one that lands between attempts does not stop
    the others (the sandbox-lifetime duplicate among them), and a descriptor
    it reached before its attempt stays held in ``custody`` for the next
    release.  The first interruption is raised, the others become notes.
    """
    interrupted = release_all(custody.entries)
    if interrupted:
        first = interrupted[0]
        held = custody.held()
        first.add_note(
            "command descriptor release interrupted: every other held descriptor was attempted once"
            + (f"; {len(held)} never attempted stay held for the next close()" if held else "")
        )
        for other in interrupted[1:]:
            first.add_note(f"also interrupted during command close: {type(other).__name__}: {other}")
        raise first


class PayloadCommand(list):
    """A sandbox argv and the descriptors it must inherit, as one value.

    The argv carries raw descriptor numbers (``--bind-fd``/``--ro-bind-fd``
    for every mount source, ``--sync-fd`` for the slot authority), so the
    descriptor set is part of the command: this object owns those descriptors,
    verifies them against the inodes they were opened for on every read, and
    closes them exactly once.  They live in the command's custody root, where
    each was registered before it was opened, and a number is handed out only
    while its entry still holds it.  Nothing is cached process-wide and no
    runtime "last command" state exists, so a number can never be silently
    paired with another command's argv; after ``close()`` the command refuses
    to hand out descriptors at all.  There is no bare-number form: the
    descriptors arrive in a custody root its builder created and keeps
    reachable, and ``on_release`` (held weakly) hears about the root once its
    release has run, so an uncertain outcome reaches the owner at once.

    A command built by a gating runtime carries its sandbox's birth gate
    (``birth``, a ``sandbox_birth.SandboxGate``; global R1): its argv names the
    gate's info and block descriptors and its ``pass_fds`` include them.  Such
    a sandbox runs nothing until a gate-aware launcher (``GatedPopen``,
    ``run_gated``, the runtime's own keeper launch) has pinned its init and
    released it; launched any other way it stays held forever.  Reading
    ``pass_fds`` marks the gate handed out, and once ``close()`` has released
    the descriptors the builder settles a gate that was handed out but never
    pinned (``on_release``: whatever of it may exist is ended and its end
    witnessed through the gate pipe).
    """

    def __init__(
        self,
        argv: Sequence[str],
        *,
        custody: CustodyRoot,
        pass_fds: Sequence[int] = (),
        expected: Optional[Dict[int, Tuple[int, int]]] = None,
        on_release: Optional[Callable[[CustodyRoot], None]] = None,
        birth: Optional[SandboxGate] = None,
        slot_id: Optional[str] = None,
    ) -> None:
        super().__init__(argv)
        self._custody = custody
        custody.claim(self)
        #: The slot whose content group the launch is granted in a cell (``sandbox_birth.launcher_prefix``).
        self.slot_id = slot_id
        self._pass_fds = tuple(pass_fds)
        self._expected = dict(expected or {})
        self._on_release: Optional[weakref.WeakMethod[Callable[[CustodyRoot], None]]] = (
            weakref.WeakMethod(on_release) if on_release is not None else None
        )
        self._closed = False
        #: The sandbox's birth gate (``sandbox_birth``), when the builder gates sandboxes.
        self.birth = birth
        self._creation: Any = None

    def _begin_creation(self, request: Any) -> None:
        """Keep the source command reachable and its raw numbers leased until asynchronous Popen quiesces."""
        if self._closed:
            raise SlotIdentityRefused(f"{IDENTITY_REFUSED}this command is closed to new launches")
        if self.birth is not None:
            self.birth.begin_creation(request)
        self._creation = request

    def _verify(self) -> None:
        if self._closed:
            raise SlotIdentityRefused(
                f"{IDENTITY_REFUSED}this command is closed to new launches; its descriptors are released "
                "or retained for pending cleanup"
            )
        held = {entry.number for entry in self._custody.entries if entry.held}
        for fd in self._pass_fds:
            if fd not in held:
                raise SlotIdentityRefused(
                    f"{IDENTITY_REFUSED}the descriptor {fd} this command carries is no longer held; "
                    "nothing was launched"
                )
            expected = self._expected.get(fd)
            if expected is None:
                continue
            if descriptor_identity(fd) != expected:
                raise SlotIdentityRefused(
                    f"{IDENTITY_REFUSED}the descriptor {fd} this command carries no longer names "
                    f"inode {expected[0]}:{expected[1]}; nothing was launched"
                )

    @property
    def pass_fds(self) -> Tuple[int, ...]:
        """The descriptors a launcher must pass through (verified first).

        Reading them hands the command to a launcher: a gated command's
        sandbox may exist from now on, and its gate is settled accordingly.
        """
        self._verify()
        if self.birth is not None:
            self.birth.handed_out()
        return self._pass_fds

    def close(self) -> None:
        """Close this command's descriptors; idempotent.

        A sandbox already launched with these descriptors holds its own copies:
        closing here releases this process's copies only (the ``--sync-fd``
        lock therefore outlives the launch until the sandbox exits).  Each
        held descriptor is attempted once; a repeated ``close()`` attempts
        only one that an interruption kept from its first attempt.  Once the
        release has run, the builder hears about the root (``on_release``):
        a duplicate of the slot's lock whose close is uncertain refuses every
        later command of that runtime and latches the authority.
        """
        self._closed = True
        if self.birth is not None and self.birth.defer_close():
            return
        creation = self._creation
        if creation is not None and not creation.construction_settled:
            creation.cancelled = True
            creation.close_requested = True
            return
        self._pass_fds = ()
        self._expected = {}
        custody = self._custody
        custody.unclaim()
        _release_command_custody(custody)
        notify = self._on_release() if self._on_release is not None else None
        if notify is not None:
            notify(custody)
        custody.retire()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class _KeeperCommand(list):
    """A keeper argv retaining the source descriptor custodian; no ownership is duplicated here.

    ``slot_id`` names the slot whose content group this keeper must carry as its primary gid (a cell launch);
    ``bound_popen`` gives the created process that gid, so the keeper and everything it starts hold the slot's
    group while its uid stays 1000. It rides on the argv so the popen seam keeps its signature and a stand-in
    keeps receiving a plain list.
    """

    def __init__(self, argv: Sequence[str], custodian: Optional[PayloadCommand],
                 slot_id: Optional[str] = None) -> None:
        super().__init__(argv)
        self.custodian = custodian
        self.slot_id = slot_id


#: The owner's slot-content executor (standard library only; runs under ``-I -S -B`` in a child of the owner
#: that carries the slot's content group as its primary gid).  The owner itself holds no per-slot group: the
#: broker grants it descriptors, and a descriptor lets it *identify* a directory (``fstat``, ``fdinfo``) but not
#: look inside it - every ``*at`` call is checked against the caller's live credentials.  So the operations that
#: must reach into a granted directory (stat a socket name, unlink this envelope's own socket, install or inspect
#: the Xauthority, clear a stale bus socket) run here, in a short-lived child the owner creates with the slot's
#: group (``bound_popen`` applies ``Popen(group=...)``) while it holds the slot's control flock: the executor is a
#: descendant of the flock holder, it carries exactly the one slot's group, and it holds no other authority.  One
#: JSON request on stdin, one JSON answer on stdout; a refusal is an answer, never a guess.
_SLOT_CONTENT = r"""
import json, os, stat, sys

def answer(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()

def refusal(reason):
    answer({"ok": False, "error": reason})
    raise SystemExit(65)

def one_component(name):
    if not isinstance(name, str) or not name or name in (".", "..") or "/" in name or "\x00" in name:
        refusal("the entry name is not one safe component")
    return name

def inspect(directory, name):
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        refusal("the entry cannot be inspected (%s)" % (exc.strerror or exc,))

try:
    request = json.loads(sys.stdin.read())
    if not isinstance(request, dict):
        raise ValueError("not an object")
except (ValueError, TypeError) as exc:
    refusal("the request is not a JSON object (%s)" % (exc,))
try:
    directory = int(request["dir_fd"])
    held = os.fstat(directory)
except (KeyError, TypeError, ValueError, OSError) as exc:
    refusal("the granted directory is not held (%s)" % (exc,))
if not stat.S_ISDIR(held.st_mode):
    refusal("the granted descriptor does not name a directory")
op = request.get("op")
name = one_component(request.get("name"))

if op == "stat":
    seen = inspect(directory, name)
    if seen is None:
        answer({"ok": True, "entry": None})
    else:
        kind = ("socket" if stat.S_ISSOCK(seen.st_mode) else "dir" if stat.S_ISDIR(seen.st_mode)
                else "file" if stat.S_ISREG(seen.st_mode) else "other")
        answer({"ok": True, "entry": {"kind": kind, "dev": seen.st_dev, "ino": seen.st_ino,
                                      "size": seen.st_size, "mtime_ns": seen.st_mtime_ns,
                                      "uid": seen.st_uid, "nlink": seen.st_nlink}})
elif op == "unlink":
    seen = inspect(directory, name)
    if seen is None:
        answer({"ok": True, "removed": False, "reason": "already absent"})
    elif not stat.S_ISSOCK(seen.st_mode):
        answer({"ok": True, "removed": False, "reason": "it is not a socket"})
    elif (seen.st_dev, seen.st_ino) != (int(request["dev"]), int(request["ino"])):
        answer({"ok": True, "removed": False, "reason": "it is not this envelope's socket"})
    else:
        try:
            os.unlink(name, dir_fd=directory)
        except OSError as exc:
            answer({"ok": True, "removed": False, "reason": "it could not be removed (%s)" % (exc,)})
        else:
            answer({"ok": True, "removed": True, "reason": "removed the pinned socket"})
elif op == "install":
    data = bytes.fromhex(request["data"])
    nonce = request["nonce"]
    if not isinstance(nonce, str) or not nonce.isalnum() or len(nonce) > 32:
        refusal("the temporary name is not a safe suffix")
    temp = name + ".tmp-" + nonce
    fd = None
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        created = os.fstat(fd)
        written = 0
        while written < len(data):
            written += os.write(fd, data[written:])
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temp, dir_fd=directory)
        except OSError:
            pass
        refusal("the credential file cannot be written (%s)" % (exc.strerror or exc,))
    try:
        os.close(fd)
    except OSError:
        pass
    seen = inspect(directory, temp)
    if (seen is None or not stat.S_ISREG(seen.st_mode) or seen.st_nlink != 1
            or (seen.st_dev, seen.st_ino) != (created.st_dev, created.st_ino)
            or seen.st_uid != os.getuid() or seen.st_mode & 0o077):
        try:
            os.unlink(temp, dir_fd=directory)
        except OSError:
            pass
        refusal("the credential file is not the one this envelope created")
    try:
        os.rename(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
    except OSError as exc:
        try:
            os.unlink(temp, dir_fd=directory)
        except OSError:
            pass
        refusal("the credential file cannot be installed (%s)" % (exc.strerror or exc,))
    installed = inspect(directory, name)
    if (installed is None or not stat.S_ISREG(installed.st_mode)
            or (installed.st_dev, installed.st_ino) != (created.st_dev, created.st_ino)):
        refusal("the installed credential is not the one this envelope created")
    answer({"ok": True, "identity": [installed.st_dev, installed.st_ino,
                                     installed.st_size, installed.st_mtime_ns]})
else:
    refusal("the request names no supported operation")
"""


class _ContentCommand(list):
    """A slot-content executor argv carrying the slot whose content grant it runs under."""

    def __init__(self, argv: Sequence[str], slot_id: str) -> None:
        super().__init__(argv)
        self.slot_id = slot_id


def _default_popen(
    argv: Sequence[str], *, env: Dict[str, str], pass_fds: Sequence[int] = (),
) -> subprocess.Popen:
    return bound_popen(
        argv,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        pass_fds=tuple(pass_fds),
    )


def _default_bus_popen(
    argv: Sequence[str], *, env: Dict[str, str], pass_fds: Sequence[int] = (),
) -> subprocess.Popen:
    """Bus-daemon spawn: stdout must stay readable (the address line)."""
    return bound_popen(
        argv,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        pass_fds=tuple(pass_fds),
    )


def _default_runner(
    argv: Sequence[str], *, env: Dict[str, str], timeout: float, pass_fds: Sequence[int] = (),
) -> subprocess.CompletedProcess:
    """``subprocess.run`` with captured text output; a gated sandbox command goes through ``run_gated``."""
    if getattr(argv, "birth", None) is not None:
        return run_gated(argv, env=env, timeout=timeout, pass_fds=pass_fds)
    return subprocess.run(
        list(argv), env=env, capture_output=True, text=True, timeout=timeout,
        pass_fds=tuple(pass_fds),
    )


def _live_pin_identity(pinned: PinnedPath, custody: CustodyRoot) -> Tuple[int, int]:
    """The live ``(st_dev, st_ino)`` of a record-sourced pin, verified durably.

    A record's raw device number is a fact of the boot it was written on: a
    reboot may renumber the device that holds the same filesystem, so the
    record's ``st_dev`` is never compared with a live one.  The path is proved
    by its durable identity (filesystem id, inode and recorded generation) and
    the identity returned here is the one the mounted inode actually has, so
    the in-sandbox probe compares like with like.  The probing descriptor is
    registered in ``custody`` before it is opened.
    """
    entry = open_pinned_entry(custody, pinned)
    try:
        return descriptor_identity(entry.fd)
    finally:
        release(entry)


def _relocate_entry(custody: CustodyRoot, entry: CustodyEntry) -> CustodyEntry:
    """A command descriptor the launcher's own stdio setup cannot overwrite.

    On a host whose stdio is closed, a freshly opened descriptor can land on
    0, 1 or 2 — numbers a launcher's own stdio arrangement (a
    ``Popen(stdout=PIPE)`` among them) replaces in the child, silently
    dropping the command's descriptor.  Such a descriptor is duplicated once
    (``F_DUPFD_CLOEXEC``) to the lowest free number at or above 3, into the
    same custody, and only then released; the duplicate names the same
    inode, so a recorded identity stays valid.  A descriptor at 3 or higher
    is kept as it is.  Neither descriptor is ever held by a local name alone.
    """
    if entry.fd >= STDIO_LIMIT:
        return entry
    moved = custody.entry(f"{entry.role} above stdio", parent=entry)
    capture_dup(moved, entry)
    release(entry)
    return moved


# ── Filesystem confinement ───────────────────────────────────────────────

class ConfinementRefused(RuntimeError):
    """The worker filesystem boundary cannot be established for this layout.

    Raised before any sandbox command exists, so a worker never launches
    with a broader filesystem view than the confinement contract allows.
    """


@dataclass(frozen=True)
class MountEntry:
    """One ``/proc/self/mountinfo`` row: which filesystem subtree a path shows."""

    mount_id: int
    device: str  # "major:minor" of the mounted filesystem
    root: str  # the shown subtree's path inside that filesystem
    mount_point: str


@dataclass(frozen=True)
class PathIdentity:
    """The mount a path resolves through, and the inode it names."""

    mount_id: int
    st_dev: int
    st_ino: int


@dataclass(frozen=True)
class ProtectedRoot:
    """A host directory no worker may reach — at its own path or any alias."""

    kind: str  # "home" | "pool" | "sibling"
    path: Path
    device: str
    fs_path: str
    st_dev: int
    st_ino: int
    aliases: Tuple[Path, ...]


@dataclass(frozen=True)
class FdMount:
    """One mount whose source is a verified descriptor, not a pathname.

    ``access`` is ``"bind"`` (the read-write own slot) or ``"x11"`` (the X11
    interface directory: read-write for the display, read-only for clients).
    The descriptor names the pinned inode itself, so a host rename or symlink
    swap after planning cannot change what is mounted, and bubblewrap
    re-checks the mounted inode against the descriptor and refuses on any
    mismatch before the payload runs.
    """

    access: str
    fd: int
    dest: str
    st_dev: int
    st_ino: int


@dataclass(frozen=True)
class ConfinementPlan:
    """Explicit host grants and the facts the real namespace must prove.

    ``rules`` contains only read-only/read-write grants, never a host-root
    grant. Submounts below a granted directory are not implicit authority:
    each is replaced with an empty tmpfs rather than recursively imported.
    """

    slot_root: Path
    pool_root: Path
    workspace_root: Path
    protected: Tuple[ProtectedRoot, ...]
    rules: Tuple[Tuple[str, Path], ...]
    hidden_identities: Tuple[Tuple[Path, int, int], ...]
    links: Tuple[Tuple[Path, str], ...]
    blocked_submounts: Tuple[Path, ...]
    mount_sources: Tuple[Tuple[Path, str, str], ...]
    x11_socket: Optional[Path]
    readonly_skeletons: Tuple[Path, ...] = ()
    readonly_directories: Tuple[Path, ...] = ()
    readonly_layer: Optional[Path] = None
    fd_mounts: Tuple[FdMount, ...] = ()
    identity_checks: Tuple[Tuple[str, int, int], ...] = ()
    #: In the protected store the slot directory itself is a protected name
    #: (owner-group search/read only); the writable grant lives on the declared
    #: roots.  The probe proves writability where the grant actually is.
    writable_roots: Tuple[Path, ...] = ()

    def fd_mount(self, dest: str) -> Optional[FdMount]:
        for mount in self.fd_mounts:
            if mount.dest == dest:
                return mount
        return None

    def bwrap_mount_args(self, *, x11_server: bool = False) -> List[str]:
        args: List[str] = []
        for path in self.readonly_skeletons:
            args.extend(["--tmpfs", str(path)])
        for path in self.readonly_directories:
            args.extend(["--dir", str(path)])
        for path, target in self.links:
            args.extend(["--symlink", target, str(path)])
        for kind, path in self.rules:
            dest = str(path)
            pinned = self.fd_mount(dest)
            if pinned is not None:
                # The writable slot is descriptor-backed: what is mounted is
                # the inode this runtime verified, never whatever the
                # pathname names when bubblewrap runs.
                args.extend(["--bind-fd" if kind == "rw" else "--ro-bind-fd", str(pinned.fd), dest])
            elif kind == "rw":
                raise ConfinementRefused(
                    f"{IDENTITY_REFUSED}the writable grant {dest} has no verified descriptor; "
                    "no pathname is bound read-write"
                )
            elif kind == "ro" and path.is_dir():
                if self.readonly_layer is None:
                    raise ConfinementRefused("read-only directory imports need a private empty overlay layer")
                # A bind keeps a host socket's inode, even when read-only.
                # An overlay imports files without granting that host IPC
                # endpoint. Two distinct lower layers are required by bwrap.
                args.extend(["--overlay-src", str(self.readonly_layer),
                             "--overlay-src", str(path), "--ro-overlay", str(path)])
            else:
                args.extend(["--ro-bind", str(path), str(path)])
        for path in self.blocked_submounts:
            args.extend(["--tmpfs", str(path)])
        for path in self.readonly_skeletons:
            args.extend(["--remount-ro", str(path)])
        for path in self.blocked_submounts:
            if any(_within(path, root) for root in self.readonly_skeletons):
                args.extend(["--remount-ro", str(path)])
        if self.x11_socket is not None:
            interface = self.fd_mount("/tmp/.X11-unix")
            if interface is None:
                # The X11 interface is inside the writable slot: a pathname
                # bind here would mount whatever the path names at launch
                # time.  Like every other writable grant, it needs the
                # verified descriptor or the command is refused.
                raise ConfinementRefused(
                    f"{IDENTITY_REFUSED}the writable X11 interface /tmp/.X11-unix has no "
                    "verified descriptor; no pathname is bound"
                )
            args.extend(["--bind-fd" if x11_server else "--ro-bind-fd",
                         str(interface.fd), "/tmp/.X11-unix"])
        return args

    def probe_spec(self) -> Dict[str, Any]:
        """What the in-namespace probe must observe for the plan to hold."""
        overlays = [str(path) for kind, path in self.rules if kind == "ro" and path.is_dir()]
        return {
            "hidden": [[str(path), dev, ino] for path, dev, ino in self.hidden_identities],
            "protected": [
                {
                    "kind": item.kind, "path": str(item.path), "device": item.device,
                    "fs_path": item.fs_path, "st_dev": item.st_dev, "st_ino": item.st_ino,
                }
                for item in self.protected
            ],
            "exempt": [*(str(path) for _, path in self.rules),
                       *(["/tmp/.X11-unix"] if self.x11_socket is not None else [])],
            "readonly": [*(str(path) for kind, path in self.rules if kind == "ro"),
                         *(str(path) for path in self.readonly_skeletons),
                         *(str(path) for path in self.blocked_submounts
                           if any(_within(path, root) for root in self.readonly_skeletons)),
                         *(["/tmp/.X11-unix"] if self.x11_socket is not None else [])],
            "writable": [str(path) for path in (self.writable_roots or (self.slot_root,))],
            "mount_sources": [[str(path), device, root] for path, device, root in self.mount_sources
                              if str(path) not in overlays],
            "overlays": overlays,
            "overlay_layer": f"/oldroot{self.readonly_layer}",
            "private": ["/", "/tmp", "/run", "/dev", "/dev/shm",
                        *(str(path) for path in (*self.blocked_submounts, *self.readonly_skeletons))],
            "identity": [[path, dev, ino] for path, dev, ino in self.identity_checks],
            "host_namespaces": {
                name: os.stat(f"/proc/self/ns/{name}").st_ino for name in ("net", "ipc", "pid")
            },
        }


_MOUNTINFO_ESCAPE = re.compile(r"\\([0-7]{3})")


def _mountinfo_field(text: str) -> str:
    return _MOUNTINFO_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), text)


def read_mount_table(text: str) -> Tuple[MountEntry, ...]:
    """Parse ``/proc/self/mountinfo`` text, decoding its octal escapes."""
    entries: List[MountEntry] = []
    for line in text.splitlines():
        fields = line.split(" - ", 1)[0].split()
        if len(fields) < 5:
            continue
        entries.append(MountEntry(
            mount_id=int(fields[0]),
            device=fields[2],
            root=_mountinfo_field(fields[3]),
            mount_point=_mountinfo_field(fields[4]),
        ))
    return tuple(entries)


def path_identity(path: Path, *, custody: CustodyRoot) -> Optional[PathIdentity]:
    """The kernel-resolved mount id and inode of ``path``; ``None`` if unreachable.

    Both descriptors — the ``O_PATH`` handle and its ``fdinfo`` reader — are
    registered in the caller's ``custody`` before they are opened and
    released here, so they stay accountable to a live owner even when this
    frame never finishes.
    """
    handle = custody.entry(f"path {path}")
    try:
        capture_open(handle, path, os.O_PATH | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        held = identify(handle)
        text = _read_fdinfo(custody, handle.fd)
    except (OSError, ValueError):
        return None
    finally:
        release(handle)
    for line in text.splitlines():
        if line.startswith("mnt_id:"):
            try:
                mount_id = int(line.split()[1])
            except ValueError:
                return None
            return PathIdentity(mount_id, held.st_dev, held.st_ino)
    return None


def fd_path_identity(fd: int, *, custody: CustodyRoot) -> Optional[PathIdentity]:
    """The mount id and inode one *held* descriptor names; ``None`` if either cannot be observed.

    The descriptor is borrowed, never closed or duplicated: only the ``fdinfo`` reader is registered in
    ``custody`` and released here.  A cell's owner holds no per-slot group, so this - with ``fstat`` - is how it
    identifies a directory the broker granted it: the identity comes from the descriptor, never from a pathname
    it cannot open.
    """
    try:
        held = os.fstat(fd)
        text = _read_fdinfo(custody, fd)
    except (OSError, ValueError):
        return None
    for line in text.splitlines():
        if line.startswith("mnt_id:"):
            try:
                mount_id = int(line.split()[1])
            except ValueError:
                return None
            return PathIdentity(mount_id, held.st_dev, held.st_ino)
    return None


def _read_fdinfo(custody: CustodyRoot, fd: int) -> str:
    """``/proc/self/fdinfo/<fd>``, read through a descriptor held in ``custody``."""
    reader = custody.entry("fdinfo reader")
    capture_open(reader, f"/proc/self/fdinfo/{fd}", os.O_RDONLY | os.O_CLOEXEC)
    chunks: List[bytes] = []
    try:
        while True:
            chunk = os.read(reader.fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        release(reader)
    return b"".join(chunks).decode("ascii")


def protected_homes() -> Tuple[Path, ...]:
    """The host user's home directories, symlinks resolved.

    The passwd home is authoritative and is never replaced by ``$HOME``; an
    environment ``$HOME`` naming a different directory is protected as well,
    because applications keep their private state wherever it points.
    """
    try:
        return host_homes()
    except SlotIdentityRefused as exc:
        raise ConfinementRefused(str(exc)) from exc


def worker_slot_root(spec: WorkerSpec) -> Path:
    """The one directory a worker owns: the parent of every root its spec names.

    Each XDG root and the artifact root, declared absolutely and named
    lexically, must be a direct child of the same directory. That directory
    is the worker's slot, bound read-write; its parent is the pool of its
    siblings, never granted. Roots that do not share one parent are refused
    rather than widened to a common ancestor. A relative declaration is
    refused outright. No path is resolved here to discover an alias: the
    authority opens declared components without following links.
    """
    try:
        return slot_root_for(spec)
    except SlotIdentityRefused as exc:
        raise ConfinementRefused(str(exc)) from exc


@dataclass(frozen=True)
class WorkerDomain:
    """One worker's declared isolation domain, resolved and validated now."""

    slot: Path
    pool: Path
    siblings: Tuple[Path, ...]


def worker_domain(spec: WorkerSpec, *, pool: Union[str, os.PathLike[str]], siblings: Sequence[WorkerSpec],
                  custody: CustodyRoot) -> WorkerDomain:
    """The slot, pool and sibling slots one worker's declaration names, or ``ConfinementRefused``.

    The pool is the operator's statement of the directory holding every slot
    whose worker must not reach another; it is never inferred from the slot.
    The worker's slot and each named sibling's, named lexically, must be
    distinct direct children of the declared pool. This preflight refuses a
    symlinked pool spelling rather than treating its current target as a new
    authority domain. The acquisition path independently checks the held
    directories: preflight is not authority to mutate anything.  The
    preflight's descriptors are registered in the caller's ``custody``.
    """
    try:
        declared = pool_declaration(pool)
        refuse_symlinked_pool(declared, custody=custody)
    except SlotIdentityRefused as exc:
        raise ConfinementRefused(str(exc)) from exc
    slot = worker_slot_root(spec)
    if slot.parent != declared:
        raise ConfinementRefused(
            f"worker {spec.slot_id}'s slot {slot} is not a direct child of its declared pool {declared}"
        )
    owners: Dict[Path, str] = {slot: spec.slot_id}
    sibling_slots: List[Path] = []
    for sibling in siblings:
        root = worker_slot_root(sibling)
        if root in owners:
            raise ConfinementRefused(
                f"slots {owners[root]} and {sibling.slot_id} share the slot directory {root}"
            )
        owners[root] = sibling.slot_id
        if root.parent != declared:
            raise ConfinementRefused(
                f"sibling slot {root} ({sibling.slot_id}) is not a direct child of the declared pool {declared}"
            )
        sibling_slots.append(root)
    return WorkerDomain(slot=slot, pool=declared, siblings=tuple(sibling_slots))


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _fs_within(path: str, root: str) -> bool:
    return path == root or root == "/" or path.startswith(root.rstrip("/") + "/")


def _concealed(path: Path, intents: Dict[Path, str]) -> bool:
    """Nothing at or below ``path`` is covered by an explicit host grant."""
    return not any(_within(path, grant) or _within(grant, path) for grant in intents)


def _protect(
    kind: str,
    path: Path,
    *,
    exposed: Sequence[Path],
    mounts: Sequence[MountEntry],
    identify: Callable[[Path], Optional[PathIdentity]],
) -> ProtectedRoot:
    """Resolve a protected directory and every other path that reaches it.

    An alias is any mount of the same filesystem showing the directory (or a
    subtree of it) somewhere else, confirmed by inode or mount identity on
    the host, so a shadowed mount is not mistaken for a live alias.
    """
    seen = identify(path)
    if seen is None:
        raise ConfinementRefused(f"the protected {kind} {path} cannot be resolved to a mount")
    backing = next((mount for mount in mounts if mount.mount_id == seen.mount_id), None)
    if backing is None:
        raise ConfinementRefused(f"the mount backing the protected {kind} {path} is not in the mount table")
    fs_path = posixpath.normpath(
        posixpath.join(backing.root, os.path.relpath(path, backing.mount_point))
    )
    aliases = set()
    for mount in mounts:
        if mount.device != backing.device:
            continue
        if _fs_within(fs_path, mount.root):
            candidate = Path(posixpath.normpath(posixpath.join(
                mount.mount_point, posixpath.relpath(fs_path, mount.root)
            )))
            if candidate == path:
                continue
            other = identify(candidate)
            if other is not None and (other.st_dev, other.st_ino) == (seen.st_dev, seen.st_ino):
                aliases.add(candidate)
        elif _fs_within(mount.root, fs_path):
            candidate = Path(mount.mount_point)
            if candidate in exposed:
                continue  # the workspace or own slot, deliberately re-exposed
            other = identify(candidate)
            if other is not None and other.mount_id == mount.mount_id:
                aliases.add(candidate)
    return ProtectedRoot(
        kind=kind, path=path, device=backing.device, fs_path=fs_path,
        st_dev=seen.st_dev, st_ino=seen.st_ino, aliases=tuple(sorted(aliases)),
    )


#: The software-rendered Linux worker's dependency grant, not a host-root
#: allow-list with broad /etc, /opt, /var or Windows-drive exceptions.
_SYSTEM_TREES = ("/usr",)
_SYSTEM_FILES = (
    "/etc/ld.so.cache", "/etc/fonts", "/etc/passwd", "/etc/group",
    "/etc/localtime", "/etc/os-release",
)
_USR_COMPAT = ("/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32")
_RESERVED_TREES = ("/dev", "/proc", "/run", "/sys")


def plan_confinement(
    *,
    slot_root: Path,
    workspace_root: Path,
    homes: Sequence[Path],
    mounts: Sequence[MountEntry],
    identify: Callable[[Path], Optional[PathIdentity]],
    x11_socket_dir: Optional[Path],
    siblings: Sequence[Path] = (),
    display: Optional[str] = None,
    writable_roots: Sequence[Path] = (),
    x11_dir_fd: Optional[int] = None,
    fd_identify: Optional[Callable[[int], Optional[PathIdentity]]] = None,
) -> ConfinementPlan:
    """Compose an allow-list namespace, refusing overlapping authorities.

    The checkout and dependencies are deliberate read grants. Private data
    and pools must not live inside them; carving out only the caller's pool
    would leave another pool in the same checkout readable. No common host
    worker root is required. Nested host mounts are not dependency grants.
    """
    filesystem_root = Path("/")
    if slot_root == filesystem_root:
        raise ConfinementRefused("worker roots do not share a safely narrow slot root")
    pool_root = slot_root.parent
    if pool_root == filesystem_root:
        raise ConfinementRefused(
            f"worker slot {slot_root} sits directly under the filesystem root; its pool cannot be hidden"
        )
    if workspace_root == filesystem_root:
        raise ConfinementRefused("the workspace is the filesystem root; it cannot be re-exposed alone")
    for home in homes:
        if home == filesystem_root:
            raise ConfinementRefused("a host home is the filesystem root; it cannot be hidden")
        if _within(home, workspace_root):
            raise ConfinementRefused(
                f"the workspace {workspace_root} is the host home or contains it; exposing it would expose the whole home"
            )
        if _within(home, slot_root):
            raise ConfinementRefused(f"host home {home} lies inside the worker's own writable slot {slot_root}")
    if _within(pool_root, workspace_root) or _within(workspace_root, pool_root):
        raise ConfinementRefused(
            f"the worker pool {pool_root} overlaps the workspace {workspace_root}; source and private pools must be separate"
        )
    for reserved in map(Path, _RESERVED_TREES):
        if any(_within(path, reserved) or _within(reserved, path) for path in (workspace_root, slot_root)):
            raise ConfinementRefused(f"workspace or slot overlaps reserved namespace interface {reserved}")

    dependencies = [Path(path) for path in (*_SYSTEM_TREES, *_SYSTEM_FILES) if Path(path).exists()]
    links = []
    for name in _USR_COMPAT:
        path = Path(name)
        if path.is_symlink():
            if not _within(path.resolve(), Path("/usr")):
                raise ConfinementRefused(f"system compatibility link {path} points outside /usr")
            links.append((path, os.readlink(path)))
        elif path.exists():
            dependencies.append(path)
    for dependency in dependencies:
        if not dependency.is_dir() and not dependency.is_file():
            raise ConfinementRefused(f"system dependency {dependency} is not a directory or regular file")
        resolved = dependency.resolve()
        if any(_within(pool_root, root) or _within(root, pool_root)
               for root in (dependency, resolved)):
            raise ConfinementRefused(f"worker pool {pool_root} overlaps system dependency {dependency}")
        if any(_within(workspace_root, root) or _within(root, workspace_root)
               for root in (dependency, resolved)):
            raise ConfinementRefused(f"workspace {workspace_root} overlaps system dependency {dependency}")
        if any(_within(resolved, home) or _within(home, resolved) for home in homes):
            raise ConfinementRefused(f"system dependency {dependency} resolves into a protected home")

    exposed = (workspace_root, slot_root)
    protected = []
    for kind, path in [*(("home", home) for home in homes), ("pool", pool_root),
                       *(("sibling", sibling) for sibling in siblings)]:
        if identify(path) is not None:
            protected.append(_protect(kind, path, exposed=exposed, mounts=mounts, identify=identify))
        elif kind == "home":
            raise ConfinementRefused(f"the protected {kind} {path} cannot be resolved to a mount")
    rules: List[Tuple[str, Path]] = []
    skeletons: List[Path] = []
    directories: List[Path] = []
    blocked = set()

    def import_readonly(path: Path) -> None:
        nested = {Path(mount.mount_point) for mount in mounts
                  if Path(mount.mount_point) != path and _within(Path(mount.mount_point), path)}
        if not path.is_dir() or not nested:
            rules.append(("ro", path))
            return
        # The kernel cannot clone an overlay lower directory with locked
        # descendant mounts. Project a private, read-only skeleton instead:
        # overlay only mount-free subtrees; never import the nested mounts.
        skeletons.append(path)

        def project(directory: Path) -> None:
            directories.append(directory)
            for entry in sorted(directory.iterdir()):
                if entry in nested:
                    if not entry.is_dir():
                        raise ConfinementRefused(f"unqualified file mount below read grant: {entry}")
                    blocked.add(entry)
                elif entry.is_symlink():
                    links.append((entry, os.readlink(entry)))
                elif entry.is_dir():
                    if any(_within(at, entry) for at in nested):
                        project(entry)
                    else:
                        rules.append(("ro", entry))
                elif entry.is_file():
                    rules.append(("ro", entry))
                # Sockets, FIFOs and devices at a split point are not file
                # inputs. Other read subtrees get inert overlay inodes.

        try:
            project(path)
        except OSError as exc:
            raise ConfinementRefused(f"read grant {path} cannot be projected: {exc}") from exc

    for path in (*dependencies, workspace_root):
        import_readonly(path)
    rules.append(("rw", slot_root))
    intents = {path: kind for kind, path in rules}
    for sibling in siblings:
        tree = next((tree for tree in protected if tree.kind == "sibling" and tree.path == sibling), None)
        for path in (sibling, *(tree.aliases if tree else ())):
            if not _concealed(path, intents):
                raise ConfinementRefused(f"sibling slot {sibling} would stay reachable at {path}")
    # A bind alias of a whole home/pool is no more legitimate than its
    # canonical path. Narrow own-slot/source grants within the home are
    # intentional; another alias exposing the containing tree is not.
    for tree in protected:
        for path in (tree.path, *tree.aliases):
            if any(_within(path, grant) for grant in intents):
                raise ConfinementRefused(f"protected {tree.kind} {tree.path} would stay reachable at {path}")

    for _, grant in rules:
        for mount in mounts:
            at = Path(mount.mount_point)
            if at != grant and _within(at, grant):
                blocked.add(at)
    # One empty mount hides the entire nested mount tree; do not try to
    # recreate deeper mountpoints below it.
    blocked = {path for path in blocked if not any(parent in blocked for parent in path.parents)}
    sources = []
    for kind, path in rules:
        if kind == "ro" and path.is_dir():
            continue
        seen = identify(path)
        if seen is None:
            if path == slot_root:  # preflight before the slot is created
                continue
            raise ConfinementRefused(f"granted dependency {path} cannot be resolved to a mount")
        backing = next((mount for mount in mounts if mount.mount_id == seen.mount_id), None)
        if backing is None:
            raise ConfinementRefused(f"granted dependency {path} has no mount-table identity")
        root = posixpath.normpath(posixpath.join(
            backing.root, os.path.relpath(path.resolve(), backing.mount_point)
        ))
        sources.append((path, backing.device, root))
    x11_socket = None
    if x11_socket_dir is not None and display is not None:
        if re.fullmatch(r":[0-9]+", display) is None:
            raise ConfinementRefused("the worker display must name one local X11 socket")
        directory = x11_socket_dir.resolve()
        if not _within(directory, slot_root):
            raise ConfinementRefused("the worker X11 directory must be inside its own slot")
        if x11_dir_fd is not None:
            # Cell: the directory is a broker-granted descriptor the owner holds (an identity, not an open
            # right - it holds no per-slot group).  Its inode and mount come from that descriptor; the socket
            # *name* cannot be looked up by a non-member, so its presence and type are established at
            # readiness (``_pin_display_socket``, through the slot-content executor) and before every dispatch.
            try:
                held_dir = os.fstat(x11_dir_fd)
            except OSError as exc:
                raise ConfinementRefused(
                    f"the worker X11 directory cannot be inspected ({exc.strerror or exc})"
                )
            if not stat.S_ISDIR(held_dir.st_mode):
                raise ConfinementRefused("the worker X11 directory is not a directory")
            x11_socket = directory / f"X{display[1:]}"
            seen = fd_identify(x11_dir_fd) if fd_identify is not None else None
            if seen is None:
                raise ConfinementRefused("the worker X11 directory has no mount-table identity")
            # The broker-granted fd carries the broker's mount id, which differs from
            # the owner's mount namespace; match the backing by device + containment.
            dev_str = f"{os.major(seen.st_dev)}:{os.minor(seen.st_dev)}"
            candidates = [m for m in mounts
                          if m.device == dev_str and _within(directory, Path(m.mount_point))]
            backing = max(candidates, key=lambda m: len(m.mount_point), default=None)
            if backing is None:
                raise ConfinementRefused("the worker X11 directory has no mount-table identity")
            root = posixpath.normpath(posixpath.join(
                backing.root, os.path.relpath(directory, backing.mount_point)
            ))
            sources.append((Path("/tmp/.X11-unix"), backing.device, root))
        elif not _cell_required() and directory.exists():
            # In a cell the owner holds no per-slot group and cannot stat the
            # protected runtime_dir/x11 by pathname; without a granted @x11 fd
            # (a preflight that holds no authority yet) the X11 mount source is
            # established later at claim/start, never observed here.
            if not directory.is_dir():
                raise ConfinementRefused("the worker X11 directory is not a directory")
            x11_socket = directory / f"X{display[1:]}"
            if x11_socket.exists() and (not x11_socket.is_socket() or x11_socket.is_symlink()):
                raise ConfinementRefused("the worker X11 interface is not a pathname socket")
            seen = identify(directory)
            backing = next((mount for mount in mounts if seen is not None and mount.mount_id == seen.mount_id), None)
            if seen is None or backing is None:
                raise ConfinementRefused("the worker X11 directory has no mount-table identity")
            root = posixpath.normpath(posixpath.join(
                backing.root, os.path.relpath(directory, backing.mount_point)
            ))
            sources.append((Path("/tmp/.X11-unix"), backing.device, root))
    hidden = []
    for path in map(Path, ("/", "/tmp", "/run", "/dev", "/dev/shm")):
        seen = identify(path)
        if seen is not None:
            hidden.append((path, seen.st_dev, seen.st_ino))
    return ConfinementPlan(
        slot_root=slot_root, pool_root=pool_root, workspace_root=workspace_root,
        protected=tuple(protected), rules=tuple(rules), hidden_identities=tuple(hidden),
        links=tuple(links), blocked_submounts=tuple(sorted(blocked)),
        mount_sources=tuple(sources), x11_socket=x11_socket,
        readonly_skeletons=tuple(skeletons), readonly_directories=tuple(directories),
        writable_roots=tuple(writable_roots),
    )


def plan_worker_confinement(spec: WorkerSpec, domain: WorkerDomain, *,
                            custody: CustodyRoot,
                            ownership: Optional["SlotOwnership"] = None) -> ConfinementPlan:
    """Preflight a declared worker without allocating or modifying resources.

    Shared by runtime start and supervisor claim/reset, so a namespace grant
    conflict refuses before the host-side wiper as well as before launch.
    The runtime supplies domain()'s declaration, preserving factory checks.
    The descriptors the identity probes open are registered in the caller's
    ``custody``.

    In a cell, ``ownership`` is the slot authority the caller holds: the X11
    directory is then identified through the authority's broker-granted
    ``@x11`` descriptor (the owner holds no per-slot group and cannot open the
    pathname), and its mount identity comes from that descriptor's ``fdinfo``.
    Without it - an ordinary host, or a preflight that holds no authority yet
    - the pathname identity is used exactly as before.
    """
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as handle:
            mounts = read_mount_table(handle.read())
    except OSError as exc:
        raise ConfinementRefused(f"the mount table is unavailable: {exc}") from exc
    x11_dir_fd: Optional[int] = None
    fd_identify: Optional[Callable[[int], Optional[PathIdentity]]] = None
    if _cell_required() and ownership is not None and ownership.identity().pinned(X11_PIN) is not None:
        x11_dir_fd = ownership.dir_fd(X11_PIN)
        fd_identify = lambda fd: fd_path_identity(fd, custody=custody)
    return plan_confinement(
        slot_root=domain.slot, workspace_root=Path(__file__).resolve().parents[2],
        homes=protected_homes(), mounts=mounts,
        identify=lambda path: path_identity(path, custody=custody),
        x11_socket_dir=Path(spec.xdg_roots["runtime_dir"]) / "x11",
        siblings=domain.siblings, display=spec.display,
        writable_roots=(
            # In a cell the runtime root is a protected parent: the worker's writable runtime grant is
            # the `run` child it holds the slot group for, and the probe judges that grant.
            [
                (Path(path) / _RUNTIME_RUN_CHILD) if str(name) == "runtime_dir" else Path(path)
                for name, path in spec.xdg_roots.items()
            ] + [Path(spec.artifact_root)]
            if _cell_required() else ()
        ),
        x11_dir_fd=x11_dir_fd, fd_identify=fd_identify,
    )


#: Runs inside the same real namespace as payloads (stdlib only). Every
#: mount must be an enumerated grant, a qualified device/interface or a
#: private filesystem. The probe also observes protected identities, mount
#: access modes, and network/IPC/PID separation; tool presence is not proof.
_CONFINEMENT_PROBE = r"""
import json, os, re, stat, sys
spec = json.loads(sys.argv[1])
failures = []
def identity(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return [st.st_dev, st.st_ino]
def mount_id(path):
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    try:
        with open("/proc/self/fdinfo/" + str(fd), encoding="ascii") as info:
            return next(int(line.split()[1]) for line in info if line.startswith("mnt_id:"))
    finally:
        os.close(fd)
def within(path, root):
    return path == root or root == "/" or path.startswith(root.rstrip("/") + "/")
def field(text):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), text)
for path, dev, ino in spec["hidden"]:
    if identity(path) == [dev, ino]:
        failures.append("hidden path " + path + " still shows its host directory")
mounts = []
lowerdirs = {}
with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as handle:
    for line in handle:
        before, after = line.split(" - ", 1)
        fields = before.split()
        at = field(fields[4])
        if mount_id(at) == int(fields[0]):
            super_options = after.split()[2].split(",")
            mounts.append((fields[2], field(fields[3]), at, fields[5].split(",") + super_options, after.split()[0]))
            lowerdirs[at] = next((field(option.split("=", 1)[1]) for option in super_options
                                 if option.startswith("lowerdir=")), None)
sources = {path: (device, root) for path, device, root in spec["mount_sources"]}
private = set(spec["private"])
readonly = set(spec["readonly"])
devices = {"/dev/null": (1, 3), "/dev/zero": (1, 5), "/dev/full": (1, 7),
           "/dev/random": (1, 8), "/dev/urandom": (1, 9), "/dev/tty": (5, 0)}
seen_mounts = set()
for device, root, at, flags, filesystem in mounts:
    seen_mounts.add(at)
    if at in sources:
        if (device, root) != sources[at]:
            failures.append("grant " + at + " has an unauthorized mount source")
        if at in readonly and "ro" not in flags:
            failures.append("read-only grant " + at + " is writable")
    elif at in spec["overlays"]:
        expected = "/oldroot" + at + ":" + spec["overlay_layer"]
        if filesystem != "overlay" or "ro" not in flags or lowerdirs[at] != expected:
            failures.append("read-only import " + at + " has an unauthorized overlay source or access mode")
    elif at in private:
        if filesystem != "tmpfs":
            failures.append("private filesystem " + at + " is not tmpfs")
    elif at == "/proc":
        if filesystem != "proc":
            failures.append("private process view is not procfs")
    elif at == "/dev/pts":
        if filesystem != "devpts":
            failures.append("private terminals are not devpts")
    elif at in devices:
        st = os.stat(at)
        if not stat.S_ISCHR(st.st_mode) or (os.major(st.st_rdev), os.minor(st.st_rdev)) != devices[at]:
            failures.append("unqualified device " + at)
    else:
        failures.append("unauthorized host mount at " + at)
for path in set(sources) | set(spec["overlays"]) | private | {"/proc", "/dev/pts"}:
    if path not in seen_mounts:
        failures.append("required mount " + path + " is absent")
for name, host_inode in spec["host_namespaces"].items():
    if os.stat("/proc/self/ns/" + name).st_ino == host_inode:
        failures.append("host " + name + " namespace is still shared")
exempt = set(spec["exempt"])
for item in spec["protected"]:
    for device, root, mount_point, flags, filesystem in mounts:
        if device != item["device"]:
            continue
        if within(item["fs_path"], root):
            at = os.path.normpath(os.path.join(mount_point, os.path.relpath(item["fs_path"], root)))
            if identity(at) == [item["st_dev"], item["st_ino"]]:
                failures.append(item["kind"] + " " + item["path"] + " is reachable at " + at)
        elif within(root, item["fs_path"]) and mount_point not in exempt:
            major, minor = (int(part) for part in device.split(":"))
            seen = identity(mount_point)
            if seen is not None and seen[0] == os.makedev(major, minor):
                failures.append("part of " + item["kind"] + " " + item["path"] + " is reachable at " + mount_point)
for path in spec["readonly"]:
    if not os.access(path, os.R_OK):
        failures.append("read-only grant " + path + " is not readable")
    elif os.access(path, os.W_OK):
        failures.append("read-only grant " + path + " is writable")
for path in spec["writable"]:
    if not os.access(path, os.W_OK):
        failures.append("own slot " + path + " is not writable")
for path, dev, ino in spec["identity"]:
    seen = identity(path)
    if seen != [dev, ino]:
        failures.append("mount " + path + " is inode " + repr(seen) + ", not the pinned " + repr([dev, ino]))
print(json.dumps({"proven": not failures, "failures": failures}))
sys.exit(0 if not failures else 3)
"""


def parse_probe_verdict(stdout: str) -> Optional[Dict[str, Any]]:
    lines = [line for line in (stdout or "").splitlines() if line.strip()]
    if not lines:
        return None
    try:
        verdict = json.loads(lines[-1])
    except ValueError:
        return None
    return verdict if isinstance(verdict, dict) else None


#: The slot-local fontconfig cache directory, under the slot's ``cache_dir``
#: root: inside the own slot's read-write grant at the same path inside and
#: outside the sandbox, and removed with the slot's XDG content by reset.
_FONTCONFIG_DIRNAME = "vtcu-fontconfig"

#: Budget given to ``fc-cache`` inside the sandbox; the host-side runner gets
#: this plus headroom so the sandbox itself is never what times out first.
_FONTCONFIG_WARM_TIMEOUT_S = 90.0


#: Runs inside the same sandbox as every payload (stdlib only, ``-I -S``):
#: rebuilds the slot-local fontconfig cache from scratch and prints one JSON
#: verdict.  Never raises; every step reports its own failure.  The
#: ``fc-cache`` child runs with the explicit environment the host built
#: (``spec["fc_env"]``) — never this process's inherited environment — so no
#: host ``FONTCONFIG_FILE``, ``FONTCONFIG_PATH`` or ``FONTCONFIG_SYSROOT``
#: can reach the warm.
_FONTCONFIG_WARM = r"""
import json, os, shutil, subprocess, sys, time
spec = json.loads(sys.argv[1])
directory = spec["dir"]
out = {"returncode": None, "cache_files": 0, "elapsed_ms": 0, "stderr_tail": ""}
started = time.monotonic()
error = ""
stderr_tail = ""
# Discard any earlier warm cache without following anything out of the slot.
try:
    if os.path.islink(directory) or (os.path.exists(directory) and not os.path.isdir(directory)):
        os.unlink(directory)
    elif os.path.isdir(directory):
        shutil.rmtree(directory)
except OSError as exc:
    error = "previous cache could not be cleared: " + str(exc)
cache_path = os.path.join(directory, "cache")
conf_path = os.path.join(directory, "fonts.conf")
if error == "":
    try:
        os.makedirs(cache_path, mode=0o770 if spec.get("cell") else 0o700)
    except OSError as exc:
        error = "cache directory could not be created: " + str(exc)
if error == "":
    try:
        with open(conf_path, "x", encoding="utf-8") as handle:
            handle.write(spec["conf"])
    except OSError as exc:
        error = "fonts.conf could not be written: " + str(exc)
if error == "":
    fc_cache = shutil.which("fc-cache", path=spec["fc_env"]["PATH"])
    if fc_cache is None:
        error = "fc-cache not found inside the sandbox"
    else:
        env = dict(spec["fc_env"])
        env["FONTCONFIG_FILE"] = conf_path
        try:
            completed = subprocess.run(
                [fc_cache, "-f"], env=env, timeout=spec["timeout"],
                capture_output=True, text=True,
            )
            out["returncode"] = completed.returncode
            stderr_tail = completed.stderr or ""
        except subprocess.TimeoutExpired as exc:
            error = "fc-cache did not finish within " + str(spec["timeout"]) + "s"
            stderr_tail = exc.stderr or ""
        except OSError as exc:
            error = "fc-cache could not run: " + str(exc)
if error == "":
    # fontconfig names caches <hash>-<arch>.cache-<N>; CACHEDIR.TAG never counts.
    try:
        out["cache_files"] = sum(
            1 for entry in os.scandir(cache_path)
            if ".cache-" in entry.name and entry.is_file(follow_symlinks=False)
        )
    except OSError:
        pass  # an absent or unreadable cache directory simply holds no warm files
if isinstance(stderr_tail, bytes):
    stderr_tail = stderr_tail.decode("utf-8", "replace")
out["stderr_tail"] = stderr_tail[-400:]
out["elapsed_ms"] = int((time.monotonic() - started) * 1000)
if error:
    out["error"] = error
print(json.dumps(out))
"""


def _fontconfig_conf(cache_path: Path) -> str:
    """The warm cache's ``fonts.conf``.

    The slot cachedir precedes the include: fontconfig writes to the first
    writable cachedir and reads cachedirs in order, so the slot cache is both
    the one that gets written and the first one read (the shape the
    warm-cache harness demonstrated).
    """
    return (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">\n'
        "<fontconfig>\n"
        f"  <cachedir>{xml_escape(str(cache_path))}</cachedir>\n"
        '  <include ignore_missing="yes">/etc/fonts/fonts.conf</include>\n'
        "</fontconfig>\n"
    )


class WorkerRuntime:
    """One worker's desktop envelope.

    Lifecycle: ``start()`` (Xvfb + readiness) → ``run()``/``payload_command``
    (payloads inside the envelope) → ``stop()`` (reap + orphan assertion).
    Not reusable after ``stop``; the supervisor owns slot reuse.

    Each long-lived daemon has one keeper, created from the stable lifetime
    thread and kernel-bound to that thread before keeper code runs. Request
    thread exit is not a lifetime event. The keeper forwards signals and reaps
    its children; Alternative F's namespace-init death, not its userspace
    sweep, is the essential descendant boundary. Keepers are launched
    under ``_lifecycle_lock``; ``stop()`` and ``revoke()`` take the same lock
    to begin, so once either has begun no further keeper is launched and
    ``start()`` reports the envelope not ready.  The release byte of every
    sandbox this runtime builds is written under that lock too
    (``_fence_release``): a payload or probe whose release had not
    been written when a teardown began is never released - its launch is
    ended, witnessed and raises ``SandboxUnattested``.  The latch read and
    the write are one C-level step (``_unless_begun``), so a teardown begun
    on the releasing thread itself - a signal handler re-entering the lock -
    is ordered against the byte as one begun on another thread is; a held
    daemon's owner key and the publication of readiness are made the same
    way.  The first process of every launch (a keeper, a payload's or probe's
    launcher) is created by the owner's lifetime thread under
    ``_creation_lock``, after reading the begin latches there
    (``_fence_creation``), and ``stop()`` and ``revoke()`` set their latch
    under that lock (``_begin_after_creation``): a process is created before
    a teardown begins or it is not created, so a dispatch admitted before a
    teardown creates nothing after it.  A teardown waits for a creating call
    in flight no longer than its own timeout.  If that wait expires it
    refuses before beginning, reports an incomplete teardown and retains
    authority; the caller must explicitly retry.  Every outstanding
    sandbox prevents a clean completion until its end is witnessed.
    Liveness is verified via ``liveness_refusal()``; dispatch refuses with ``EnvelopeNotLive`` if a
    daemon has terminated or the envelope was stopped or revoked.  Teardown via
    ``stop()`` executes all cleanup steps recording errors in
    ``ReapReceipt.errors``, while ``revoke()`` provides idempotent forced
    termination through each keeper.  A runtime with a keeper launched stays
    referenced by the module until it is stopped, so dropping it never
    finalizes its read-only import layer under a live envelope; a dropped
    runtime with no keeper left releases what it alone owns — the import
    layer and an owned slot authority — in its finalizer.  Readiness
    verifies X11 access control (D3).

    Every default sandbox is born held behind a gate, under an armed launcher
    that is PID 1 of a fresh namespace (``sandbox_birth``, Alternative F).
    Owner/keeper death kills that launcher through kernel parent-death
    bindings; its namespace's members, including a stopped and still-unarmed
    nested init, are killed by the kernel. The owner stays a normal host
    process and retains a verified pidfd to the nested init for per-sandbox
    revocation and a witnessed end. Gate observation failures refuse admission
    and remain in receipt evidence. An unwitnessed end retains authority and
    refuses later commands; an explicit later stop may finish release only
    after containment is witnessed. Literal clone-time D2 binding is not
    supplied: the first bootstrap is inert until its post-birth binding checks.
    Injected seams disable gating unless ``birth_gate=True`` and must preserve
    the real bound factories to carry the default lifetime guarantee.  Gating
    is the lifetime mechanism, not an admission switch: every sandbox command
    of every runtime, gating or not, is built only on a host and under an
    interpreter that pass ``sandbox_birth.unsupported`` and with a bubblewrap
    that passes ``_bwrap_refusal``.

    Every runtime is told its isolation domain; nothing about it is
    inferred. ``pool`` declares the directory holding the slot and its
    siblings; ``siblings`` names the other specs whose exclusion readiness
    must observe. These declarations cannot authorize any extra host mount.
    Both are required: a runtime given neither cannot exist, so a missing declaration
    can never read as "no siblings" or as "the slot's parent is the pool".
    ``siblings=()`` declares the worker alone in its pool.  The declaration
    is judged by ``worker_domain`` before ``start()`` creates anything and
    again for every payload; the supervisor declares its own pool and every
    other slot. Other pools are absent by construction, not by enumeration.
    Deliberate source/system grants must contain no private pools or data.
    """

    def __init__(
        self,
        spec: WorkerSpec,
        *,
        pool: Union[str, os.PathLike[str]],
        siblings: Sequence[WorkerSpec],
        runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
        popen: Optional[Callable[..., subprocess.Popen]] = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        xvfb_args: Sequence[str] = ("-screen", "0", "1280x800x24"),
        bus_owner: str = "payload",
        bus_popen: Optional[Callable[..., subprocess.Popen]] = None,
        isolation_backend: str = "bwrap",
        ownership: Optional[SlotOwnership] = None,
        birth_gate: Optional[bool] = None,
        bus_probe: Optional[Callable[..., Dict[str, Any]]] = None,
    ) -> None:
        if spec.runtime != RUNTIME_IDENTITY:
            raise ValueError(
                f"WorkerRuntime serves {RUNTIME_IDENTITY!r} specs, got {spec.runtime!r}"
            )
        if not isinstance(pool, (str, os.PathLike)) or not os.fspath(pool):
            raise TypeError("pool must name the directory holding this worker's slot and its siblings'")
        if siblings is None or isinstance(siblings, (str, bytes)):
            raise TypeError("siblings must be the specs of the other workers in the pool (() for none)")
        declared_siblings = tuple(siblings)
        if not all(isinstance(sibling, WorkerSpec) for sibling in declared_siblings):
            raise TypeError("siblings must be WorkerSpec objects")
        self._spec = spec
        self._pool = Path(os.fspath(pool))
        self._siblings = declared_siblings
        self._runner = runner or _default_runner
        self._popen = popen or _default_popen
        self._clock = clock
        self._sleep = sleep
        self._xvfb_args = list(xvfb_args)
        if bus_owner not in ("payload", "supervisor"):
            raise ValueError(f"bus_owner must be 'payload' or 'supervisor', got {bus_owner!r}")
        self._bus_owner = bus_owner
        self._busd: Optional[subprocess.Popen] = None
        self._bus_popen = bus_popen or _default_bus_popen
        self._bus_address = ""
        # The authenticated bus round-trip (``readiness.bus_round_trip``); a seam only for stand-in daemons.
        self._bus_probe = bus_probe or bus_round_trip
        # The socket the supervisor-held bus is launched at (its address line must name exactly this one), and why a
        # bus could not be launched at all (named by the bus establishment checkpoint).
        self._bus_socket_path = ""
        self._bus_launch_failure: Optional[str] = None
        # The one readiness record of this start(), and the phase start() is in (for attributions).
        self._readiness: Optional[ReadinessAttestation] = None
        self._readiness_phase = ""
        # Commands built per launch class, and the bounded tail of each class's gates (membership evidence).
        self._launch_counts: Dict[str, int] = {}
        self._launch_gates: Dict[str, List[SandboxGate]] = {}
        # How each daemon's teardown went (keeper signal, forced fallback, keeper report, containment witness),
        # each keeper's report channel by role, and what this owner itself cleaned up (envelope-wide).
        self._teardown: Dict[str, Dict[str, Any]] = {}
        self._keeper_reports: Dict[str, _KeeperReport] = {}
        self._owner_cleanup: Dict[str, Any] = {}
        # Whether this kernel reports a daemon's own wait status, probed by start() (a receipt never probes).
        self._status_observable: Optional[bool] = None
        if isolation_backend != "bwrap":
            raise ValueError("isolation_backend must be 'bwrap'")
        self._isolation_backend = isolation_backend
        self._xauthority = str(self._runtime_content_path() / "Xauthority")
        self._xvfb: Optional[subprocess.Popen] = None
        self._display_socket: Optional[Path] = None
        # The X11 socket identity pinned at readiness; None until then.
        self._x11_pin: Optional[PinnedPath] = None
        # The X11 directory's own pinned identity, recorded when the authority
        # establishes the slot: teardown anchors the display-socket unlink to
        # this directory alone, never to the whole identity record.
        self._x11_dir_identity: Optional[Tuple[int, int]] = None
        self._readonly_layer: Optional[Path] = None
        self._readonly_layer_identity: Optional[Tuple[int, int]] = None
        self._started = False
        self._stopped = False
        self._isolation_proven = False
        self._isolation_detail = "envelope not started"
        self._proven_slot_root: Optional[Path] = None
        self._fontconfig_file: Optional[str] = None
        # The slot authority this runtime dispatches under.  A supervisor
        # hands its own (one authority across claims, reaps and resets); a
        # standalone runtime acquires and releases its own.  Nothing here is
        # touched until an operation actually needs the slot.
        self._ownership: Optional[SlotOwnership] = ownership
        # Every descriptor this runtime acquires (a standalone authority, each
        # command's mount sources and sandbox-lifetime duplicate, identity
        # probes) is registered under this root before it is opened.  The
        # runtime owns its authority exactly when that authority was acquired
        # into this root (``_owns_ownership``): no flag set after an
        # acquisition returns can be lost between the two.
        self._custody = CustodyRoot(f"worker runtime {spec.slot_id}")
        # Command assembly, standalone acquisition and the release of
        # abandoned acquisitions are serialized here, so an assembly in
        # flight is never taken for an abandoned one.  Both locks are custody
        # locks (``lock_custody``): no interruption leaves either held, and the
        # terminal paths take them through ``holding``.
        self._command_lock = CustodyLock()
        # Keeper launches, the begin of stop()/revoke(), every sandbox's release byte, a held daemon's owner key and
        # the publication of readiness are serialized here.
        self._lifecycle_lock = CustodyLock()
        # The lifetime thread admits each first process under this lock. Teardown holds it while
        # awaiting the admitted launches' complete first-edge construction, then sets its begin latch.
        # An expired wait refuses before begin; neither an unfinished call nor an unpinned birth is an exception.
        self._creation_lock = CustodyLock()
        self._creating: Optional[SandboxGate] = None
        self._constructing: List[SandboxGate] = []
        self._revoked = False
        # stop()'s receipt and the steps it completed: a stop() that an
        # interruption cut short is continued by the next call, which repeats
        # no completed step and attempts no descriptor a second time.
        self._reap: Optional[ReapReceipt] = None
        self._reap_handles: Tuple[Optional[subprocess.Popen], Optional[subprocess.Popen]] = (None, None)
        self._reap_done: set[str] = set()
        # Every gate this runtime built whose end is not witnessed yet (pruned
        # once closed), and the envelope daemons' gates by role ("xvfb",
        # "bus"): their sandboxes are this runtime's to end.
        self._gates: List[SandboxGate] = []
        self._births: Dict[str, SandboxGate] = {}
        # Why a daemon's sandbox could not be pinned at launch, by role.
        self._birth_failures: Dict[str, str] = {}
        # Global R1 (``sandbox_birth``): whether every sandbox this runtime
        # builds is born held behind a gate and pinned before it runs.  On by
        # default with the default launchers; an injected seam (a stand-in that
        # cannot publish a sandbox init) turns it off unless asked for.  It
        # selects the lifetime mechanism only: host and interpreter admission
        # (``_command_for``) does not depend on it.
        if birth_gate is None:
            birth_gate = runner is None and popen is None and bus_popen is None
        if type(birth_gate) is not bool:
            raise TypeError("birth_gate must be a bool or None")
        self._birth_gate = birth_gate
        # L6 secure cell: a supported launch is the real gated path on the
        # lifetime thread.  Injected seams (a stand-in runner/popen/bus, a
        # disabled birth gate, a stand-in bus probe) are not that path and are
        # refused before any effect when this host is a cell.
        self._injected_launch = (
            runner is not None or popen is not None or bus_popen is not None
            or bus_probe is not None or birth_gate is False
        )

    # ── Slot authority ───────────────────────────────────────────────

    @property
    def ownership(self) -> Optional[SlotOwnership]:
        """The slot authority this runtime uses, if one is bound yet."""
        return self._ownership

    @property
    def _owns_ownership(self) -> bool:
        """Whether this runtime acquired its authority, and so must release it.

        Read from where the authority's descriptors live: a supervisor's
        authority is in the supervisor's custody, a standalone one in this
        runtime's.
        """
        ownership = self._ownership
        return ownership is not None and ownership.custody.parent is self._custody

    def bind_ownership(self, ownership: SlotOwnership) -> None:
        """Dispatch under a caller's slot authority instead of acquiring one.

        The supervisor binds the authority it already holds, so one exclusive
        claim covers the supervisor's claims, this envelope and every sandbox
        it launches — a second acquisition would be a competing owner, not a
        shared one.
        """
        if not isinstance(ownership, SlotOwnership):
            raise TypeError("ownership must be a SlotOwnership")
        if self._started or self._stopped:
            raise RuntimeError("the runtime already began; its slot authority cannot change")
        if self._ownership is ownership:
            return
        if self._ownership is not None:
            raise RuntimeError("this runtime is already bound to another slot authority")
        self._ownership = ownership

    def _require_ownership(self, *, create: bool = False) -> SlotOwnership:
        """This runtime's slot authority, verified against the live host.

        Acquired only once an operation needs the slot (never at construction
        or for a pure environment view), and always after the grant/domain
        validation that precedes it.
        """
        if self._ownership is None:
            with self._command_lock:
                if self._ownership is None:
                    self._ownership = SlotOwnership.acquire(
                        self._spec, pool=self._pool, create=create,
                        holder=f"worker {self._spec.slot_id}", custody=self._custody,
                    )
                    # The owner's gid map is bound to the control flocks it holds; complete it
                    # now that this slot's authority is acquired, before any worker is created.
                    detail = complete_owner_credential_map()
                    if detail:
                        raise LifetimeUnavailable(
                            errno.EINVAL, f"the owner credential map is unusable: {detail}")
        if create:
            self._ownership.establish(create=True)
        else:
            self._ownership.verify()
        return self._ownership

    def _keeper_command(
        self, inner: Sequence[str], pass_fds: Sequence[int] = (), launch_fds: Sequence[int] = (),
        *, held: bool = False, report_fd: Optional[int] = None,
    ) -> List[str]:
        """Wrap a daemon argv with the host keeper script.

        Default factories use the stable lifetime thread, not a request thread.
        Kernel parent-death bindings end even a stopped keeper and its
        namespace-owned sandbox when the owner dies; the sweep is supplementary.
        The keeper forwards exactly ``pass_fds`` to its launcher, so the
        verified mount sources and the slot authority survive inside the
        sandbox without ever reaching the payload.  ``launch_fds`` (the birth
        gate's descriptors, part of ``pass_fds``) are closed by the keeper once
        its launcher exists.  A ``held`` daemon command is launched in the
        launcher's ``daemon`` mode, which pins the daemon itself and mirrors the
        daemon's own wait status, so the keeper's re-raise carries it to this
        owner instead of bubblewrap's ``128 + N`` rendering of it.  ``report_fd``
        is the keeper's own report pipe: inherited by the keeper alone,
        never part of ``pass_fds``, so its launcher never holds it.
        """
        return _KeeperCommand([
            os.path.realpath(sys.executable),
            "-I",
            "-S",
            "-c",
            _KEEPER,
            json.dumps({
                "owner": os.getpid(), "pass_fds": list(pass_fds), "launch_fds": list(launch_fds),
                "launcher": launcher_prefix() if launch_fds else [],
                "mode": "daemon" if held and launch_fds else "spawn",
                "report_fd": report_fd,
            }),
            "--",
            *inner,
        ], inner if isinstance(inner, PayloadCommand) else None, slot_id=self._spec.slot_id)

    def _spawn_keeper(
        self,
        role: str,
        command: Sequence[str],
        env: Dict[str, str],
        *,
        pass_fds: Sequence[int] = (),
        display_socket: Optional[Path] = None,
    ) -> Optional[subprocess.Popen]:
        """Launch one daemon under its keeper, unless a teardown has begun.

        ``role`` is ``"xvfb"`` (through the ``popen`` seam) or ``"bus"``
        (through ``bus_popen``).  The launch and the handle's installation
        (and, for the display, its socket path) happen under the lifecycle
        lock ``stop()`` and ``revoke()`` take to snapshot the handles, so every
        keeper this runtime launches is either visible to that teardown or
        never launched.  ``pass_fds`` are the descriptors the daemon's sandbox
        is built from and the authority it must keep holding; the keeper
        forwards them, the payload never inherits them.  Returns ``None`` when
        a stop or revoke has begun.
        """
        launch = self._bus_popen if role == "bus" else self._popen
        return holding(
            self._lifecycle_lock, self._launch_keeper, launch, role, command, env, tuple(pass_fds), display_socket,
        )

    def _launch_keeper(
        self, launch: Callable[..., subprocess.Popen], role: str, command: Sequence[str], env: Dict[str, str],
        pass_fds: Tuple[int, ...], display_socket: Optional[Path],
    ) -> Optional[subprocess.Popen]:
        """``_spawn_keeper`` under the lifecycle lock: launch and install, or nothing once a teardown began.

        A gated command's sandbox is pinned and released here, still under the
        lock, so a teardown that begins next finds it pinned: its gate is
        recorded under the role before anything can fail, the init's identity
        is verified against this keeper (the launcher must be the keeper's
        child), and only then is the gate opened.  A held daemon's own process
        is then pinned while it still waits at its hold, and only after that
        is this owner's key turned (``SandboxGate.admit_command``): its
        actual incarnation is this runtime's before it can run or die.  A
        sandbox that cannot be pinned or admitted was contained by its gate
        (``SandboxUnattested``); the keeper is then told to revoke whatever it
        still holds and the failure is kept for the start receipt.  A keeper
        that dies at any point leaves an init this runtime holds by pidfd, or
        one that never ran its command.  Every keeper gets its own report pipe,
        published by role before it holds anything and built only then:
        a stop finds and closes whatever its construction - or a
        launch that failed - left, and its receipt names what it cannot
        vouch was released.

        A role is launched at most once by a runtime that installed its
        keeper (``start()`` refuses to run again then, and so does this), so a
        report already registered for the role belongs to an earlier
        ``start()`` cut short before its keeper was installed: nothing will
        ever read it.  It is closed before the role names another -
        each descriptor attempted once, an uncertain one left
        in this runtime's custody for its receipts - so a retried
        ``start()`` never displaces an obligation, whatever still holds the
        old report object (the traceback of the interruption that cut the
        first ``start()`` short holds its frame).  An interruption of that
        close propagates with the role still naming the old report, for the
        next ``start()`` or ``stop()``.
        """
        if self._stopped or self._revoked:
            return None
        if (self._busd if role == "bus" else self._xvfb) is not None:
            raise RuntimeError(_RESTART_REFUSED)  # never displace an installed keeper, its gate or its report
        gate = getattr(command, "birth", None)
        launch_fds = gate.pass_fds if gate is not None else ()
        held = gate is not None and getattr(gate, "held", False)
        if held:
            env = {**env, **gate.launch_env()}
        previous = self._keeper_reports.get(role)
        if previous is not None:
            previous.close()
        report = _KeeperReport(self._custody, role)
        self._keeper_reports[role] = report
        report_fd = report.open()
        admitted = report.admit()
        try:
            handle = launch(
                self._keeper_command(command, pass_fds, launch_fds, held=held, report_fd=report_fd),
                env=env, pass_fds=(*pass_fds, report_fd),
            )
        except BaseException as failure:
            # No keeper was given the report: it is closed now.  The launch failure keeps its precedence over the
            # close's exception unless that is an interruption and the failure an ordinary one; both
            # are kept by the report's custody, and what the close did not reach stays registered for stop().
            try:
                report.close()
            except BaseException as cleanup:
                if admitted.prevailing(failure, cleanup, *report.entries()) is cleanup:
                    raise
            if isinstance(failure, SandboxUnattested) and (self._stopped or self._revoked):
                # A teardown began on this very thread after the check above (a signal handler
                # re-entering the lifecycle lock), and the lifetime thread did not create the keeper
                # (``_fence_creation``).  As when a teardown had begun before: nothing was launched.
                return None
            raise
        report.launched()  # the keeper holds its own copy of its end; this owner never writes it
        if role == "bus":
            self._busd = handle
        else:
            self._xvfb = handle
            self._display_socket = display_socket
        holding(_LIVE_RUNTIMES_LOCK, _LIVE_RUNTIMES.add, self)
        adopt(handle)  # Both the handle and its strong runtime owner are installed before custody is handed over.
        if gate is not None:
            self._births[role] = gate
            gate.launched(keeper_pid=handle.pid)
            try:
                init = gate.pin(timeout=PIN_TIMEOUT_S, ended=lambda: handle.poll() is not None)
                if init is not None:
                    gate.release()
                    if held:
                        gate.admit_command(timeout=PIN_TIMEOUT_S, ended=lambda: handle.poll() is not None)
            except SandboxUnattested as exc:
                self._birth_failures[role] = str(exc)
                try:
                    if handle.poll() is None:
                        handle.send_signal(_KEEPER_REVOKE_SIGNAL)
                except OSError:
                    pass
        return handle

    def _forget_if_quiet(self, *, force: bool = False) -> None:
        """Drop this runtime from the live registry only once none of its sandboxes remains outstanding.

        A pending payload, not just an already-unproven gate, retains the
        runtime: a later pin/refusal must not discover that its authority was
        finalized under it.
        """
        if holding(self._command_lock, self._prune_gates):
            return
        handles = (self._xvfb, self._busd)
        quiet = all(handle is None or handle.poll() is not None for handle in handles) and all(
            gate.closed for gate in self._births.values()
        )
        if force or quiet:
            holding(_LIVE_RUNTIMES_LOCK, _LIVE_RUNTIMES.discard, self)

    def _unproven_gates(self) -> List[SandboxGate]:
        """Gates whose sandbox's end could not be witnessed (a sandbox of them may still run).

        Closed gates are pruned under ``_command_lock`` (re-entrant), the lock
        command assembly registers new gates under, so no registration is lost.
        """
        return [gate for gate in holding(self._command_lock, self._prune_gates) if gate.unproven]

    def _prune_gates(self) -> List[SandboxGate]:
        """Prune witnessed ends and snapshot every outstanding gate under ``_command_lock``."""
        self._gates[:] = [gate for gate in self._gates if not gate.closed]
        return list(self._gates)

    def _daemon_refusal(self) -> Optional[str]:
        """Why the envelope's daemons are not running, from their keepers, pinned sandbox inits and daemons."""
        for role, handle, label in (("xvfb", self._xvfb, "Xvfb"), ("bus", self._busd, "session bus daemon")):
            if handle is None or (role == "bus" and self._bus_owner != "supervisor"):
                continue
            refusal = self._role_refusal(role, label)
            if refusal is not None:
                return refusal
        return None

    def _role_refusal(self, role: str, label: str) -> Optional[str]:
        """Why one launched daemon is not running - keeper, admission, pinned daemon, sandbox init - or ``None``.

        A pinned daemon that ended is named by the identity this owner pinned before its release, with its own
        end; its reaper (the sandbox init) collects it at once, so its status is awaited for ``_DAEMON_END_WAIT_S``
        before it is reported only as ended.
        """
        handle = self._busd if role == "bus" else self._xvfb
        if handle is None:
            return f"the envelope's {label} was never launched"
        if handle.poll() is not None:
            return self._keeper_launched_nothing(role, label) or self._daemon_end_detail(role, label, handle)
        failure = self._birth_failures.get(role)
        if failure is not None:
            return f"the envelope's {label} sandbox was not admitted: {failure}"
        gate = self._births.get(role)
        if gate is not None and gate.command is not None and not gate.command_running():
            own = gate.command_end()
            deadline = time.monotonic() + _DAEMON_END_WAIT_S
            while own is None and time.monotonic() < deadline:
                time.sleep(0.005)
                own = gate.command_end()
            return (f"{self._command_words(gate, label)} "
                    + (describe_status(status_returncode(own)) if own is not None else "has exited"))
        if gate is not None and not gate.running():
            return f"the envelope's {label} sandbox is not running ({gate.state}: {gate.detail or 'its init exited'})"
        return None

    def _keeper_launched_nothing(self, role: str, label: str) -> Optional[str]:
        """An ended keeper's own report that it launched nothing, as a refusal detail - never read from its code.

        A keeper's exit status mirrors what it launched (``125`` is also a launcher's or a hold's refusal), so
        only the keeper's report says that the keeper itself refused before launching.
        """
        report = self._keeper_reports.get(role)
        if report is None:
            return None
        report.collect()
        record = report.record
        if record is None or record.get("launched") is not False:
            return None
        reason = str(record.get("reason") or "")
        if "PR_SET_CHILD_SUBREAPER" in reason:
            return _keeper_refused_detail(label)
        return f"the {label} keeper launched nothing ({reason})"

    @staticmethod
    def _command_words(gate: SandboxGate, label: str) -> str:
        """The pinned daemon by its identity: the daemon once its hold was seen to ``exec`` it, else its hold."""
        assert gate.command is not None
        pid = gate.command.pid
        if gate.command_exec_observed or not gate.held:
            return f"the envelope's {label} (pid {pid})"
        return (f"the envelope's held {label} command (pid {pid}; pinned before its release, {label} never observed"
                f" running in it)")

    def _daemon_end_detail(self, role: str, label: str, handle: subprocess.Popen) -> str:
        """The end of a daemon launch whose keeper exited, naming the identity that actually died.

        The keeper re-raises what its launcher reports, and a ``daemon``-mode launcher reports the daemon's own
        wait status when the daemon ended first.  Which identity died is read from kernel records, never from
        ``128 + N`` arithmetic: the pinned daemon's own status and the sandbox init's own status (``PIDFD_INFO_EXIT``)
        - an init that exited normally outlived its command, one killed by a signal was torn down from outside.
        The daemon was pinned before its release, so it is named by that identity even when it died at once; when
        this kernel does not report its status, it is named as ended and only the launch's end is quoted.
        """
        returncode = handle.returncode
        gate = self._births.get(role)
        command = gate.command if gate is not None else None
        own = gate.command_end() if gate is not None else None
        init_end = gate.init_end() if gate is not None else None
        if gate is not None and command is not None:
            who = self._command_words(gate, label)
            if own is not None:
                daemon = f"{who} {describe_status(status_returncode(own))}"
                if init_end is not None and os.WIFSIGNALED(init_end):
                    return (f"the envelope's {label} sandbox was torn down from outside it (its sandbox init"
                            f" {describe_status(status_returncode(init_end))}): {daemon}, and its keeper"
                            f" {describe_status(returncode)}")
                if status_returncode(own) == returncode:
                    return daemon
                return f"{daemon}; its keeper {describe_status(returncode)}"
            if gate.command_running():
                return f"the envelope's {label} keeper {describe_status(returncode)} while {who} still ran"
            return (f"{who} has ended; its own wait status is not observable (no PIDFD_INFO_EXIT on this kernel, or"
                    f" not reaped yet), so only the launch's end is quoted: the {label} launch"
                    f" {describe_status(returncode)}")
        return f"the envelope's {label} launch {describe_status(returncode)}"

    def _sandbox_doubt(self) -> Optional[str]:
        """Why no sandbox may be built or used: one of this runtime's sandboxes has an unwitnessed end."""
        unproven = self._unproven_gates()
        if not unproven:
            return None
        return (
            f"{IDENTITY_REFUSED}the end of a sandbox this runtime launched could not be witnessed ("
            + "; ".join(f"{gate.label}: {gate.detail}" for gate in unproven)
            + "); it may still hold this slot's lock and write its slot, so no command or sandbox is built"
        )

    def liveness_refusal(self) -> Optional[str]:
        """Check whether the envelope's daemons are currently alive.

        Returns None if all launched daemons are running. Otherwise returns a
        refusal reason detailing why the envelope cannot dispatch payloads.
        Launches no commands.  A daemon is running only while its keeper runs
        and, for a gated launch, its pinned sandbox init has not exited; a
        sandbox of this runtime whose end could not be witnessed refuses too.
        """
        if not self._started or self._stopped:
            return "envelope is not running"
        if not self._isolation_proven:
            return f"envelope isolation is unproven ({self._isolation_detail})"
        doubt = self._sandbox_doubt()
        if doubt is not None:
            return doubt
        return self._daemon_refusal()

    # ── Envelope environment ─────────────────────────────────────────

    def payload_env(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """The complete environment a payload inherits inside the envelope.

        The envelope's own fresh environment (see ``_envelope_env``): the
        worker's display, private Xauthority, slot XDG roots and ``HOME``,
        the fixed tool path, the UTF-8 locale, the private temporary
        directory and the warmed slot-local fontconfig selection.  When the
        bus is supervisor-held (``bus_owner="supervisor"``), the envelope's
        own session-bus address is exported so payloads join the slot's
        persistent bus.

        ``extra`` is not an unrestricted exception API.  Only the qualified
        L6 application inputs are accepted, each with its one authorized
        value; an existing trusted worker value may be repeated identically
        (a no-op) but never changed.  Every other name — a spelling that
        differs from an authorized name only in case, a loader, interpreter,
        plugin, fontconfig, service or endpoint name, or any name the
        envelope does not carry — and every conflicting value raise
        ``ValueError`` — before any payload is dispatched and before any
        output log is created.
        """
        env = self._envelope_env()
        if self._bus_owner == "supervisor":
            if not self._bus_address:
                raise RuntimeError(
                    "supervisor-held bus requested but the envelope has no bus address"
                )
            env["DBUS_SESSION_BUS_ADDRESS"] = self._bus_address
        if extra is None:
            return env
        if not isinstance(extra, dict):
            raise ValueError(
                f"extra_env must be a dict of names to values, got {type(extra).__name__}"
            )
        for key, value in extra.items():
            self._check_extra(env, key, value)
            env[key] = value
        return env

    def _check_extra(self, env: Dict[str, str], key: Any, value: Any) -> None:
        """Refuse one per-call value the envelope does not authorize.

        ``env`` is the envelope's own environment: a name already present
        there with the same value is a trusted worker value repeated
        identically, which is allowed and changes nothing.

        The qualified application inputs are matched case-sensitively, each
        with its one authorized value.  Every other name is refused, so a
        differently cased spelling of an authorized name and a loader,
        interpreter, plugin, fontconfig, service or endpoint name are all
        unrecognized names here: none of them is a trusted worker value, so
        none of them reaches a payload.
        """
        if not isinstance(key, str) or not key:
            raise ValueError(f"extra_env names must be non-empty strings, got {key!r}")
        if not isinstance(value, str):
            raise ValueError(f"extra_env[{key}] must be a string, got {value!r}")
        qualified = _QUALIFIED_APP_ENV.get(key)
        if qualified is not None:
            if value != qualified:
                raise ValueError(
                    f"extra_env[{key}] must be {qualified!r}, got {value!r}"
                )
            return
        if key == _QUALIFIED_APP_ARGS:
            self._check_app_args(value)
            return
        current = env.get(key)
        if current is None or current != value:
            raise ValueError(
                f"extra_env may not set unrecognized or conflicting name {key!r}"
            )

    def _check_app_args(self, value: str) -> None:
        """Refuse application arguments that are not the own-slot staged app.

        The value must be a JSON list of exactly one string, and that
        string must be exactly the absolute path of the application
        assembly staged in this worker's own slot.

        The comparison is exact and the transported text is never rewritten.
        The value crosses into the payload and is interpreted there, in the
        payload's own working directory, so a relative spelling, a ``..``
        segment or a symlinked alias names a different file (or no file)
        there even when it names the staged assembly here.  The JSON
        encoding itself may use any whitespace; the string it carries may
        not be canonicalized, resolved or replaced.
        """
        try:
            parsed = json.loads(value)
        except ValueError as exc:
            raise ValueError(
                f"extra_env[{_QUALIFIED_APP_ARGS}] must be a JSON list of one path: {exc}"
            ) from exc
        if (
            not isinstance(parsed, list)
            or len(parsed) != 1
            or not all(isinstance(item, str) for item in parsed)
        ):
            raise ValueError(
                f"extra_env[{_QUALIFIED_APP_ARGS}] must be a JSON list of exactly one string"
            )
        expected = str(self._staged_app_assembly())
        if parsed[0] != expected:
            raise ValueError(
                f"extra_env[{_QUALIFIED_APP_ARGS}] must name the own-slot staged "
                f"{expected}, got {parsed[0]!r}"
            )

    def _staged_app_assembly(self) -> Path:
        """The application assembly staged in this worker's own slot.

        The slot is the parent of the XDG roots the spec names (the F1
        declaration), so the staged application lives beside them.
        """
        slot = self._frozen_roots()["home_dir"].parent
        return slot / _QUALIFIED_APP_ARGS_DIR / _QUALIFIED_APP_ARGS_FILE

    def payload_command(self, argv: Sequence[str], *, launch_class: str = "M5") -> PayloadCommand:
        """The command a payload runs inside the envelope, with its descriptors.

        Payload-owned bus (default): wraps in ``dbus-run-session``, which
        starts a fresh session bus, exports ``DBUS_SESSION_BUS_ADDRESS``,
        and execs the payload — the AT-SPI bus launcher and registryd then
        auto-activate inside it on first use (proven by
        ``ops/l6_substrate_probe.sh``).  Supervisor-held bus: payloads run
        bare and join the envelope's persistent ``dbus-daemon`` via the
        address exported by ``payload_env`` — the bus survives across
        payload runs, which reset (L6) requires.

        The returned value is the argv *and* the descriptors it must inherit
        (``pass_fds``); a launcher that runs the argv without them fails
        closed inside bubblewrap rather than falling back to a pathname
        mount.  Every mount source in it is a verified descriptor, so a host
        rename or symlink swap after this call cannot redirect what is
        mounted.
        """
        cell_refusal = self._cell_launch_refusal()
        if cell_refusal is not None:
            raise ConfinementRefused(f"{IDENTITY_REFUSED}{cell_refusal}; no sandbox is built")
        if not _which_tool("bwrap"):
            raise RuntimeError("bwrap is required for enforceable worker isolation")
        if self._bus_owner == "supervisor":
            inner = list(argv)
        else:
            if not _which_tool("dbus-run-session"):
                raise RuntimeError("dbus-run-session is not available on this host")
            inner = ["dbus-run-session", "--", *argv]
        if launch_class not in ("M5", "M6"):
            raise ValueError(f"a payload command is launch class M5 (run) or M6 (supervisor), not {launch_class!r}")
        return self._sandbox_command(inner, launch_class=launch_class)

    def payload_pass_fds(self, command: Sequence[str]) -> Tuple[int, ...]:
        """The descriptors a launcher must inherit for ``command``.

        Descriptors belong to the command that names them (one opened per
        verified mount source plus the authority duplicate for ``--sync-fd``),
        so this accessor requires the command and returns exactly its
        ``pass_fds``.  The runtime keeps no "last command" state, allocates
        nothing, and a command that was already closed refuses here.
        """
        pass_fds = getattr(command, "pass_fds", None)
        if pass_fds is None:
            raise TypeError(
                "payload_pass_fds() needs the command it describes: descriptors belong to the "
                "payload_command() result, and this runtime keeps no last-command state"
            )
        return tuple(pass_fds)

    @staticmethod
    def _launch_fds(command: PayloadCommand) -> Tuple[int, ...]:
        """The command's descriptors, as a confinement refusal if they moved."""
        try:
            return command.pass_fds
        except SlotIdentityRefused as exc:
            raise ConfinementRefused(str(exc)) from exc

    def __del__(self) -> None:
        """Finalizer backstop: release what this runtime alone owns.

        A runtime that is dropped without ``stop()`` still leaves nothing a
        replacement could inherit: the read-only import layer it created is
        removed only while the path still names the pinned inode (a swapped
        directory or symlink belongs to someone else and is never unlinked),
        an owned slot authority is closed (a sandbox already launched
        holds its own copies of its descriptors), and whatever an interrupted
        acquisition left in this runtime's custody is released.  A runtime
        whose keepers may still run stays referenced by ``_LIVE_RUNTIMES``, so
        this never races a live envelope; a stopped runtime has nothing left
        for this to do.  An owned authority is never closed while a sandbox of
        this runtime has an unwitnessed end (it may still hold the slot's lock).
        """
        try:
            self._retire_readonly_layer([])
            unproven = [gate for gate in getattr(self, "_gates", ()) if gate.unproven]
            if self._owns_ownership and self._ownership is not None and not unproven:
                self._ownership.close()
        except Exception:
            pass  # a finalizer reports nothing; every owned path is identity-checked
        try:
            # The keepers' report pipes are this runtime's alone; no keeper is left to write them by now.
            for report in getattr(self, "_keeper_reports", {}).values():
                report.close()
        except Exception:
            pass
        try:
            self._release_abandoned_custody()
        except Exception:
            pass

    def _release_abandoned_custody(self) -> None:
        """Release what interrupted acquisitions left in this runtime's custody.

        A command assembly that never produced its command, a standalone
        acquisition whose authority never arrived, or an identity probe that
        never finished leaves its descriptors registered here; each is
        released now, once.  A command root its command claimed belongs to
        that command, and the authority this runtime holds is released by its
        own ``close()``.  Serialized with assembly, acquisition and probing
        (``_command_lock``), so one in flight is never mistaken for an
        abandoned one.  Each root is drained under its own handler, so an
        interruption in one drain does not keep the next root from its
        attempts; one delivered between roots propagates at once, leaving
        what it did not reach registered for the next call (``stop()`` is
        re-entered for exactly that).  Otherwise the first interruption
        propagates after every root was drained.  A duplicate of the slot's
        lock whose close turned out uncertain reaches the authority here
        (``_doubt_detail``).
        """
        interrupted = holding(self._command_lock, self._drain_abandoned_custody)
        if interrupted:
            raise interrupted[0]

    def _drain_abandoned_custody(self) -> List[BaseException]:
        """``_release_abandoned_custody`` under ``_command_lock``; returns the interruptions it collected."""
        held = self._ownership.custody if self._owns_ownership and self._ownership is not None else None
        interrupted = release_all(self._custody.entries)
        for child in tuple(self._custody.children):
            if child is not held and not child.claimed:
                try:
                    interrupted.extend(child.drain())
                except BaseException as exc:  # delivered at the drain's own check points
                    interrupted.append(exc)
            child.retire()
        self._doubt_detail()
        return interrupted

    def _doubt_detail(self) -> Optional[str]:
        """Why no new command may be built: a duplicate of the slot's lock has an uncertain close.

        A command's ``--sync-fd`` descriptor shares the sandbox-lifetime
        lock.  When its close outcome is uncertain the lock may still be held
        through it, in this process, where nobody will ever release it: this
        runtime then refuses every new command, duplicate and launch, and the
        authority it dispatches under retains the record and refuses as well
        (``SlotOwnership.retain_uncertain``).  Derived from the custody
        records themselves, so it cannot be skipped by an interruption and it
        is never cleared; called with ``_command_lock`` held.  A sandbox of
        this runtime whose end could not be witnessed refuses the same way (it
        carries a duplicate of that lock); that refusal lasts until a later
        containment witnesses the end (``sandbox_birth``).
        """
        doubted = self._custody.doubted()
        if not doubted:
            return self._sandbox_doubt()
        if self._ownership is not None:
            self._ownership.retain_uncertain(doubted)
        return (
            f"{IDENTITY_REFUSED}a descriptor sharing this slot's lock has an uncertain close outcome ("
            + ", ".join(f"{entry.role} fd {entry.number}" for entry in doubted)
            + "); the lock may still be held through it, so no command, duplicate or sandbox is built; "
            "descriptor numbers are not retry capabilities"
        )

    def _command_released(self, custody: CustodyRoot) -> None:
        """A command released its root (``PayloadCommand.close``): latch an uncertain lock at once.

        A gated command's birth gate that was handed out but never pinned is
        settled here, once the command's descriptors are released: whatever of
        its launch may exist is ended and its end witnessed (``sandbox_birth``).
        """
        if custody.doubted():
            holding(self._command_lock, self._doubt_detail)
        for gate in tuple(self._gates):
            if gate.command_custody is custody:
                gate.command_closed()

    def _release_leftover_probes(self) -> None:
        """Release identity probes an interruption kept from finishing (``_command_lock`` held).

        Probes are this runtime's only direct custody entries — commands and
        authorities are child roots — and every probe runs under the lock, so
        a registered one found here belongs to a probe that will never finish.
        """
        interrupted = release_all(self._custody.entries)
        if interrupted:
            raise interrupted[0]

    def _pin_identity(self, pinned: PinnedPath) -> Tuple[int, int]:
        """:func:`_live_pin_identity`, probed in this runtime's custody under its lock.

        In a cell the authority holds the broker-granted descriptor for every
        pinned path, and the owner carries no per-slot group: the identity is
        the held descriptor's own (``fstat``), never a pathname it could not
        open.
        """
        if _cell_required() and self._ownership is not None:
            return descriptor_identity(self._ownership.dir_fd(pinned.name))
        with self._command_lock:
            self._release_leftover_probes()
            return _live_pin_identity(pinned, self._custody)

    # ── Lifecycle ────────────────────────────────────────────────────

    def start(self, *, readiness_timeout: float = 10.0) -> EnvelopeReceipt:
        """Launch Xvfb on the spec's display and wait for readiness.

        Order: authority → proof → font warm → Xvfb (through its keeper) →
        readiness → credential check → bus.  The slot authority is taken
        *before* anything is created, and only after the declaration has been
        judged: the grant/domain plan is refused first, so a spec the
        declaration does not describe never gets directories made, pinned,
        credentialled or handed to a mount.  Once the in-namespace probe has
        proven the boundary (including that every fd-bound mount shows the
        pinned inode), the slot-local fontconfig cache is rebuilt inside that
        same sandbox (grant-free), so Xvfb, the bus daemon and every payload
        inherit the warm ``FONTCONFIG_FILE`` selection; ``readiness_ms`` keeps
        measuring only the display, its credential check (and the
        supervisor-held bus).  The warm's outcome rides the receipt's
        ``font_cache`` and never gates readiness.  A display that admits a
        client without the envelope's credential is never ready.

        A ``start()`` cut short by an interruption or an exception can be
        called again only while no keeper of it was installed: a retry then
        first closes the report the earlier attempt built for its role
        (``_launch_keeper``).  Once a keeper was installed, its
        keeper, sandbox gate, report and the display's credential are this
        runtime's until ``stop()`` reaps them, so a further ``start()``
        refuses before it touches anything.
        """
        if self._stopped:
            raise RuntimeError("envelope stopped; WorkerRuntime is not reusable")
        if self._started:
            raise RuntimeError("envelope already started")
        if self._xvfb is not None or self._busd is not None:
            raise RuntimeError(_RESTART_REFUSED)
        # L6 secure cell: no envelope is created by an unadmitted process.  The
        # judgment is made before the grant plan, the roots, the warm or the
        # authority, and every command builder asks again where the sandbox is
        # actually built (``_command_for``).
        cell_refusal = self._cell_launch_refusal()
        if cell_refusal is not None:
            return self._not_started(
                f"{cell_refusal}; no envelope is created",
                self._clock(),
                {"state": "not_attempted"},
            )
        try:
            self._confinement_plan(preflight=True)
        except ConfinementRefused as exc:
            isolation_detail: Optional[str] = f"filesystem confinement refused: {exc}"
        else:
            try:
                self._prepare_xdg_roots()
                isolation_detail = self._prepare_isolation()
            except SlotIdentityRefused as exc:
                isolation_detail = f"filesystem confinement refused: {exc}"
        if isolation_detail is not None:
            self._started = True
            self._isolation_detail = isolation_detail
            return EnvelopeReceipt(
                runtime=RUNTIME_IDENTITY,
                display=self._spec.display,
                ready=False,
                detail=isolation_detail,
                isolation_backend=self._isolation_backend,
                isolation_proven=False,
                font_cache={"state": "not_attempted"},
                identity=self._identity_evidence(),
            )

        font_cache = self._warm_font_cache()

        started = self._clock()
        try:
            xvfb_plan = self._current_plan()
        except ConfinementRefused:
            # A stop() that began during the warm removed the import layer.
            if self._stopped or self._revoked:
                return self._not_started(_TEARDOWN_BEFORE_DISPLAY, started, font_cache)
            raise
        try:
            xvfb_command = self._command_for(xvfb_plan, [
                "Xvfb", self._spec.display,
                "-auth", self._xauthority, "-nolisten", "tcp",
                *self._xvfb_args,
            ], x11_server=True, daemon=True, launch_class="M7")
        except ConfinementRefused as exc:
            # An identity that changed between the plan and the command's
            # descriptors is a not-ready receipt, not an exception: the
            # supervisor handles the exception, a standalone caller gets
            # the receipt.
            return self._not_started(f"filesystem confinement refused: {exc}", started, font_cache)
        try:
            xvfb_fds = self._launch_fds(xvfb_command)
        except ConfinementRefused as exc:
            xvfb_command.close()
            return self._not_started(f"filesystem confinement refused: {exc}", started, font_cache)
        try:
            handle = self._spawn_keeper(
                "xvfb", xvfb_command, self._envelope_env(),
                pass_fds=xvfb_fds, display_socket=xvfb_plan.x11_socket,
            )
        finally:
            # The keeper inherited its own copies of the descriptors; this
            # process keeps none of them beyond the command's lifetime.
            xvfb_command.close()
        if handle is None:
            return self._not_started(_TEARDOWN_BEFORE_DISPLAY, started, font_cache)
        attestation = ReadinessAttestation()
        self._readiness = attestation
        ready, detail, bus_address = self._attest_readiness(attestation, readiness_timeout)
        # Publication is fenced under the lifecycle lock stop() and revoke() take to begin, so a teardown that
        # began before this point refuses here and one that begins after it sees a published envelope.
        ready, detail, bus_address = holding(
            self._lifecycle_lock, self._publish_readiness, attestation, ready, detail, bus_address,
        )
        elapsed_ms = (self._clock() - started) * 1000.0
        return EnvelopeReceipt(
            runtime=RUNTIME_IDENTITY,
            display=self._spec.display,
            readiness_ms=elapsed_ms,
            ready=ready,
            detail=detail,
            bus_address=bus_address,
            isolation_backend=self._isolation_backend,
            isolation_proven=ready,
            font_cache=font_cache,
            identity=self._identity_evidence(),
        )

    # ── Readiness (R1-R5) ────────────────────────────────────────────

    def _attest_readiness(self, attestation: ReadinessAttestation, timeout: float) -> Tuple[bool, str, str]:
        """Establish the complete identity contract, then run the phases: ``(ready, detail, bus_address)``.

        The contract is declared first - this owner process and lifetime thread, the slot authority's pinned
        domain, the display's keeper/sandbox init/daemon/X11 socket and, for a supervisor-held bus, the bus's
        keeper/sandbox init/daemon (a payload-owned bus is declared not applicable, with its reason).  Every required
        identity is then established - the display's socket once it exists, the bus launched with its daemon pinned
        - before any phase is credited, and each establishment checkpoint records what is established and what is
        still pending.  Only a complete contract opens the phases, and every phase observes the complete set: one
        that finds a member gone or different refuses, naming the phase and the identity; an establishment
        checkpoint refuses the same way.  The display's access control is credited only from three timestamped legs
        (R1); a supervisor-held bus only after its address names the envelope's own socket and an authenticated
        round-trip with its pinned daemon completes.
        """
        self._readiness_phase = "establishment"
        self._status_observable = exit_status_observable()
        gated = self._birth_gate
        attestation.declare("owner", ("process", "lifetime_thread") if gated else ("process",))
        attestation.declare("domain", ("slot", "slot_id", "record"))
        attestation.declare("display", ("keeper", "init", "daemon", "socket") if gated else ("keeper", "socket"))
        if self._bus_owner == "supervisor":
            attestation.declare("bus", ("keeper", "init", "daemon") if gated else ("keeper",))
        else:
            attestation.declare("bus", not_applicable=_PAYLOAD_OWNED_BUS)
        refusal = attestation.establish("owner", self._owner_identity())
        if refusal is not None:
            return False, refusal, ""
        domain = self._domain_identity()
        if domain is None:
            return False, attestation.refuse_establishment(
                "domain", "the domain owner (this slot's authority) could not be verified"), ""
        refusal = attestation.establish("domain", domain)
        if refusal is None:
            refusal = self._establish_display(attestation, timeout)
        if refusal is None and self._bus_owner == "supervisor":
            refusal = self._establish_bus(attestation)
        if refusal is None:
            refusal = attestation.complete_contract()
        if refusal is not None:
            return False, refusal, ""
        self._readiness_phase = "display_positive"
        started = time.monotonic()
        credential = self._credential_identity()
        ready, detail = self._wait_for_display(timeout)
        refusal = self._phase_end(attestation, "display_positive", ready, detail,
                                  {"answered": detail if ready else None, "t_start_mono": started,
                                   "credential": credential})
        if refusal is not None:
            return False, refusal, ""
        self._readiness_phase = "display_negative"
        credited, facts, failure = self._negative_display_leg()
        refusal = self._phase_end(attestation, "display_negative", credited, failure, facts)
        if refusal is not None:
            return False, refusal, ""
        self._readiness_phase = "display_confirm"
        confirmed, facts, failure = self._positive_display_leg()
        if confirmed and facts.get("credential") != credential:
            confirmed, failure = False, (
                "the envelope credential changed between the positive and the confirming leg"
                f" ({credential} -> {facts.get('credential')})")
        refusal = self._phase_end(attestation, "display_confirm", confirmed, failure, facts)
        if refusal is not None:
            return False, refusal, ""
        self._readiness_phase = "bus_round_trip"
        if self._bus_owner != "supervisor":
            attestation.not_applicable("bus_round_trip", _PAYLOAD_OWNED_BUS)
            return True, detail, ""
        return self._attest_bus(attestation, timeout, detail)

    def _establishment_teardown(self, attestation: ReadinessAttestation, role: str, *, launched: bool) -> str:
        """An establishment checkpoint a stop() or revoke() overtook: named as the cause."""
        began = "revoke()" if self._revoked else "stop()"
        return attestation.refuse_establishment(
            role, f"{began} began while the {role} was established; "
                  + (_TEARDOWN_DURING_START if launched else _TEARDOWN_BEFORE_BUS))

    def _establish_display(self, attestation: ReadinessAttestation, timeout: float) -> Optional[str]:
        """The display's identities - keeper, sandbox init, daemon (pinned before its release), X11 socket.

        A teardown that began is named first at each step: what it tore down is its consequence.
        """
        present, why = self._await_display_socket(timeout)
        if self._stopped or self._revoked:
            return self._establishment_teardown(attestation, "display", launched=True)
        if not present:
            return attestation.refuse_establishment("display", why)
        pinned = self._pin_display_socket()
        if self._stopped or self._revoked:
            return self._establishment_teardown(attestation, "display", launched=True)
        if not pinned:
            return attestation.refuse_establishment(
                "display", "X11 interface identity unverified: the display socket is not the one socket inside the"
                           " envelope's own X11 directory")
        gone = self._role_refusal("xvfb", "Xvfb")
        if self._stopped or self._revoked:
            return self._establishment_teardown(attestation, "display", launched=True)
        if gone is not None:
            return attestation.refuse_establishment("display", gone)
        return self._establish_launch(attestation, "xvfb", "display", "Xvfb")

    def _establish_bus(self, attestation: ReadinessAttestation) -> Optional[str]:
        """Launch the supervisor-held bus and establish its keeper, sandbox init and daemon before any phase."""
        if self._stopped or self._revoked:
            return self._establishment_teardown(attestation, "bus", launched=False)
        launched = self._start_bus_daemon()
        if launched is None:
            return attestation.refuse_establishment("bus", _TEARDOWN_BEFORE_BUS)
        if not launched:
            return attestation.refuse_establishment("bus", self._bus_failure_detail(launched=False))
        if self._stopped or self._revoked:
            return self._establishment_teardown(attestation, "bus", launched=True)
        gone = self._role_refusal("bus", "session bus daemon")
        if self._stopped or self._revoked:
            return self._establishment_teardown(attestation, "bus", launched=True)
        if gone is not None:
            return attestation.refuse_establishment("bus", gone)
        return self._establish_launch(attestation, "bus", "bus", "session bus daemon")

    def _establish_launch(self, attestation: ReadinessAttestation, role: str, contract_role: str,
                          label: str) -> Optional[str]:
        """Bind one launch's identity; a member that ended in the meantime is refused by its pinned identity."""
        identity = self._launch_identity(role)
        members = attestation.contract.get(contract_role, {}).get("members", ())
        if any(not isinstance(identity, dict) or identity.get(member) is None for member in members):
            gone = self._role_refusal(role, label)
            if gone is not None:
                return attestation.refuse_establishment(contract_role, gone, identity=identity)
        return attestation.establish(contract_role, identity)

    def _phase_refusal(self, attestation: ReadinessAttestation, phase: str, failure: str, **facts: Any) -> str:
        """A phase's refusal: a teardown that began first, then a required owner found gone, then ``failure``.

        Every refusal of a readiness phase goes through here, so a stop() or revoke() that began during the phase
        is named as the cause even when the phase failed because of it (a sandbox it tore down, a daemon it ended).
        """
        if self._stopped or self._revoked:
            began = "revoke()" if self._revoked else "stop()"
            return attestation.refuse(phase, f"{began} began during this phase; {_TEARDOWN_DURING_START}",
                                      phase_failure=failure, **facts)
        return attestation.fail(phase, failure, self._observed_identities(), **facts)

    def _phase_end(self, attestation: ReadinessAttestation, phase: str, passed: bool, failure: str,
                   facts: Dict[str, Any]) -> Optional[str]:
        """A phase's verdict: a teardown first, then a required owner found gone, then the phase's own check."""
        if self._stopped or self._revoked or not passed:
            return self._phase_refusal(attestation, phase, failure, **facts)
        return attestation.observe(phase, self._observed_identities(), **facts)

    def _cell_bus_probe(self, dir_fd: int, name: str, expected_pid: Optional[int], *,
                        timeout: float) -> Dict[str, Any]:
        """Run the authenticated bus round-trip at the slot primary gid (cell).

        The owner holds no per-slot group and cannot connect through the ``run``
        directory; a child at the slot gid (the owner has CAP_SETGID in its
        wide-mapped userns) performs the round-trip with the granted ``@run``
        descriptor, authenticating as the owner uid the bus admits.
        """
        from .sandbox_birth import slot_primary_gid
        gid = slot_primary_gid(self._spec.slot_id)
        site = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
        code = (
            "import json,sys\n"
            f"sys.path.insert(0, {site!r})\n"
            "from src.workers.readiness import bus_round_trip, BusRoundTripFailed\n"
            "fd=int(sys.argv[1]); name=sys.argv[2]\n"
            "pid=None if sys.argv[3]=='None' else int(sys.argv[3]); to=float(sys.argv[4])\n"
            "try:\n"
            "    t=bus_round_trip(fd,name,pid,timeout=to); print(json.dumps({'ok':True,'transcript':t}))\n"
            "except BusRoundTripFailed as e:\n"
            "    print(json.dumps({'ok':False,'error':str(e),'transcript':e.transcript}))\n"
            "except Exception as e:\n"
            "    print(json.dumps({'ok':False,'error':str(e),'transcript':{}}))\n"
        )
        argv = [os.path.realpath(sys.executable), "-I", "-S", "-B", "-c", code,
                str(dir_fd), name, str(expected_pid), str(timeout)]
        try:
            proc = subprocess.run(argv, group=gid, pass_fds=(dir_fd,),
                                  capture_output=True, text=True, timeout=timeout + 15)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BusRoundTripFailed(f"the slot-gid bus probe could not run ({exc})", {}) from exc
        try:
            answer = json.loads(proc.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise BusRoundTripFailed(
                f"the slot-gid bus probe gave no answer ({proc.stderr.strip()[:200]})", {})
        if not answer.get("ok"):
            raise BusRoundTripFailed(answer.get("error", "the bus round-trip failed"),
                                     answer.get("transcript") or {})
        return answer["transcript"]

    def _attest_bus(self, attestation: ReadinessAttestation, timeout: float, detail: str) -> Tuple[bool, str, str]:
        """Address line ∧ pinned live daemon ∧ one authenticated round-trip with that daemon, in that order.

        The bus was launched and its daemon pinned during establishment, so this phase starts with the
        address line - read within ``timeout``, never a hang - and every refusal names the daemon pinned then.
        """
        started = time.monotonic()
        address = self._read_bus_address(timeout)
        if not address:
            return False, self._phase_refusal(attestation, "bus_round_trip", self._bus_failure_detail()), ""
        facts: Dict[str, Any] = {"address": address, "expected_socket": self._bus_socket_path,
                                 "t_address_mono": time.monotonic(), "t_start_mono": started}
        guid, problem = parse_bus_address(address, self._bus_socket_path)
        if problem:
            return False, self._phase_refusal(attestation, "bus_round_trip", problem, **facts), ""
        gate = self._births.get("bus")
        command = gate.command if gate is not None else None
        if gate is not None and command is None:
            return False, self._phase_refusal(
                attestation, "bus_round_trip", f"the session bus daemon was never pinned ({gate.command_detail})",
                **facts), ""
        if self._ownership is None:
            return False, self._phase_refusal(
                attestation, "bus_round_trip", "no slot authority holds the bus socket", **facts), ""
        try:
            if _cell_required():
                runtime_fd = self._ownership.held_dir_fd(_RUN_GRANT)
                probe = self._cell_bus_probe
            else:
                runtime_fd = self._ownership.root_fd("runtime_dir")
                probe = self._bus_probe
        except SlotIdentityRefused as exc:
            return False, self._phase_refusal(
                attestation, "bus_round_trip", f"the bus socket's directory moved ({exc})", **facts), ""
        failure = ""
        try:
            transcript = probe(
                runtime_fd, Path(self._bus_socket_path).name, command.pid if command is not None else None,
                timeout=min(BUS_ROUND_TRIP_TIMEOUT_S, max(timeout, 0.1)),
            )
        except BusRoundTripFailed as exc:
            facts["transcript"] = exc.transcript
            failure = f"the session bus did not answer an authenticated round-trip: {exc}"
        else:
            facts["transcript"] = transcript
            if transcript.get("auth_guid") != guid:
                failure = (f"the bus that answered (guid {transcript.get('auth_guid')!r}) is not the one that"
                           f" published the address (guid {guid!r})")
            elif command is not None and not gate.command_running():
                failure = f"the session bus daemon (pid {command.pid}) ended during its round-trip"
        refusal = self._phase_end(attestation, "bus_round_trip", not failure, failure, facts)
        if refusal is not None:
            return False, refusal, ""
        return True, detail, address

    def _publish_readiness(
        self, attestation: ReadinessAttestation, ready: bool, detail: str, bus_address: str,
    ) -> Tuple[bool, str, str]:
        """The final fence, under the lifecycle lock: refuse a teardown or a dead/changed owner, then publish.

        The lock orders the publication against a teardown begun on another
        thread.  One begun on this thread after the checks below - a signal
        handler re-entering the lock - is refused by the publication itself:
        ``_isolation_proven`` is stored by the one C-level step that reads
        the begin latches (``_unless_begun``), so the envelope is
        published before a teardown begins or it is never published ready.
        """
        self._readiness_phase = "publication"
        if ready and (self._stopped or self._revoked):
            began = "revoke()" if self._revoked else "stop()"
            ready, detail = False, attestation.refuse(
                "publication", f"{began} began during start(), before readiness was published")
        if ready:
            # Global R1: a daemon whose keeper or pinned sandbox init is already gone when readiness would
            # be published is reported, never published ready.  Later deaths are the per-use gates' to refuse.
            refusal = self._sandbox_doubt() or self._daemon_refusal()
            if refusal is not None:
                ready, detail = False, attestation.refuse("publication", refusal)
        if ready:
            refusal = attestation.observe(
                "publication", self._observed_identities(),
                fence="lifecycle lock held: not stopped, not revoked, every required owner alive")
            if refusal is not None:
                ready, detail = False, refusal
        if ready and not _unless_begun(self, partial(setattr, self, "_isolation_proven", True)):
            began = "revoke()" if self._revoked else "stop()"
            ready, detail = False, attestation.refuse(
                "publication", f"{began} began during start(), before readiness was published")
        if not ready:
            bus_address = ""
            self._isolation_proven = False
        self._bus_address = bus_address
        self._started = True
        self._isolation_detail = "" if ready else detail
        return ready, detail, bus_address

    def _negative_display_leg(self) -> Tuple[bool, Dict[str, Any], str]:
        """R1's negative leg: credit only for a refusal carrying an X server authorization rejection."""
        facts: Dict[str, Any] = {"t_start_mono": time.monotonic(), "credential": "none (XAUTHORITY=/dev/null)"}
        try:
            command = self._sandbox_command(["xset", "-q"], launch_class="M4")
        except ConfinementRefused as exc:
            return False, facts, f"filesystem confinement refused: {exc}"
        env = {**self._envelope_env(), "XAUTHORITY": _UNAUTHENTICATED_XAUTHORITY}
        try:
            result = self._runner(command, env=env, timeout=5.0, pass_fds=self._launch_fds(command))
        except (OSError, subprocess.TimeoutExpired) as exc:
            facts.update(t_end_mono=time.monotonic(), error=str(exc))
            return False, facts, f"X11 access control unverified: {exc}"
        except ConfinementRefused as exc:
            facts.update(t_end_mono=time.monotonic(), error=str(exc))
            return False, facts, f"filesystem confinement refused: {exc}"
        finally:
            command.close()
        stderr = getattr(result, "stderr", "") or ""
        credited, classification, signature = classify_negative_leg(result.returncode, stderr)
        facts.update(t_end_mono=time.monotonic(), returncode=result.returncode, classification=classification,
                     signature=signature, stderr=stderr[-2000:])
        if classification == "accepted":
            return False, facts, "X11 access control not enforced: a client without the envelope's credential connected"
        if not credited:
            return False, facts, (
                "X11 access control unverified: the unauthenticated client failed without an X server authorization"
                f" rejection ({classification}: {signature})")
        return True, facts, ""

    def _positive_display_leg(self) -> Tuple[bool, Dict[str, Any], str]:
        """R1's third leg: the envelope's credential is still accepted after the negative leg."""
        facts: Dict[str, Any] = {"t_start_mono": time.monotonic(), "credential": self._credential_identity()}
        try:
            command = self._sandbox_command(["xset", "-q"], launch_class="M3")
        except ConfinementRefused as exc:
            return False, facts, f"filesystem confinement refused: {exc}"
        try:
            result = self._runner(command, env=self._envelope_env(), timeout=5.0,
                                  pass_fds=self._launch_fds(command))
        except (OSError, subprocess.TimeoutExpired) as exc:
            facts.update(t_end_mono=time.monotonic(), error=str(exc))
            return False, facts, f"the authorized client could not confirm the display after the negative leg ({exc})"
        except ConfinementRefused as exc:
            facts.update(t_end_mono=time.monotonic(), error=str(exc))
            return False, facts, f"filesystem confinement refused: {exc}"
        finally:
            command.close()
        stderr = getattr(result, "stderr", "") or ""
        facts.update(t_end_mono=time.monotonic(), returncode=result.returncode, stderr=stderr[-2000:])
        if result.returncode != 0:
            return False, facts, (
                f"the authorized client was refused after the negative leg (xset exit {result.returncode})")
        return True, facts, ""

    def _owner_identity(self) -> Dict[str, Any]:
        """This owner process and the lifetime thread every launch is bound to."""
        token = lifetime_spawner().current_token()
        return {"process": process_identity(os.getpid()),
                "lifetime_thread": None if token is None else [token[1], token[2]]}

    def _domain_identity(self) -> Optional[Dict[str, Any]]:
        """The slot authority's domain, re-verified now (readiness phases only), or ``None`` when it does not verify.

        ``verify()`` acts - a failure latches the authority's refusal - so only a start's attestation calls this;
        receipt evidence reads the pinned record (``_domain_record``) instead.
        """
        if self._ownership is None:
            return None
        try:
            identity = self._ownership.verify()
        except SlotIdentityRefused:
            return None
        slot = identity.pinned(SLOT_PIN)
        return {"slot": None if slot is None else [slot.st_dev, slot.st_ino], "slot_id": identity.slot_id,
                "record": self._ownership.evidence().get("record")}

    def _domain_record(self) -> Optional[Dict[str, Any]]:
        """The slot authority's domain as pinned, without re-verifying it (receipt evidence never acts)."""
        if self._ownership is None:
            return None
        pinned = self._ownership.evidence()
        identity = pinned.get("identity") or {}
        slot = identity.get("slot") or {}
        return {"slot": [slot["st_dev"], slot["st_ino"]] if slot else None, "slot_id": identity.get("slot_id"),
                "record": pinned.get("record"), "refusal": pinned.get("refusal")}

    def _launch_identity(self, role: str) -> Optional[Dict[str, Any]]:
        """A daemon launch's live identities (keeper, sandbox init, daemon, X11 socket); a gone member is ``None``."""
        handle = self._busd if role == "bus" else self._xvfb
        if handle is None:
            return None
        pid = getattr(handle, "pid", None)
        keeper: Optional[List[Any]] = None
        if handle.poll() is None:
            # A stand-in handle without a real process stays identifiable as itself until it ends.
            keeper = process_identity(pid) or ["unverified handle", pid]
        identity: Dict[str, Any] = {"keeper": keeper}
        gate = self._births.get(role)
        if gate is not None:
            init, command = gate.init, gate.command
            identity["init"] = process_identity(init.pid) if init is not None and gate.running() else None
            identity["daemon"] = (process_identity(command.pid)
                                  if command is not None and gate.command_running() else None)
        if role == "xvfb" and self._x11_pin is not None:
            identity["socket"] = [self._x11_pin.st_dev, self._x11_pin.st_ino]
        return identity

    def _observed_identities(self) -> Dict[str, Any]:
        observed: Dict[str, Any] = {"owner": self._owner_identity(), "domain": self._domain_identity(),
                                    "display": self._launch_identity("xvfb")}
        if self._busd is not None:
            observed["bus"] = self._launch_identity("bus")
        return observed

    def _credential_identity(self) -> Optional[List[int]]:
        """The envelope credential file's identity (device, inode, size, mtime), the same across R1's legs.

        In a cell the file lives in the granted ``run`` child, which this
        process cannot stat itself; the identity comes from the slot-content
        executor, and no readable answer is ``None`` - never an invented one.
        """
        if _cell_required():
            answer = self._slot_content("stat", grant=_RUN_GRANT, name="Xauthority")
            entry = answer.get("entry") if answer.get("ok") else None
            if not isinstance(entry, dict):
                return None
            return [entry.get("dev"), entry.get("ino"), entry.get("size"), entry.get("mtime_ns")]
        try:
            seen = os.stat(self._xauthority)
        except OSError:
            return None
        return [seen.st_dev, seen.st_ino, seen.st_size, seen.st_mtime_ns]

    def _identity_evidence(self) -> Dict[str, Any]:
        """The pinned slot identity this envelope speaks for (receipt evidence).

        Existing free-form identity evidence, not a new receipt schema: the gate records (``sandbox_birth``), the
        readiness attestation of this start (``readiness``, R1-R5), the membership table of the domain (``membership``,
        M10) and, on a teardown receipt, how each daemon's teardown went (``teardown``).
        """
        if self._ownership is None:
            return {}
        evidence = self._ownership.evidence()
        if self._x11_pin is not None:
            evidence["x11_socket"] = self._x11_pin.evidence()
        if self._births or self._birth_failures:
            # Retain admission proof/refusal even after successful containment.
            evidence["sandbox_birth"] = {
                "observation_phase": "receipt_creation",
                "daemons": {role: gate.evidence() for role, gate in self._births.items()},
                "admission_failures": dict(self._birth_failures),
                # Whether this kernel reports a daemon's own wait status (PIDFD_INFO_EXIT), as start() probed
                # it; without it a daemon launch reports bubblewrap's status and no receipt names it as the daemon's.
                "daemon_status_observable": self._status_observable,
            }
        if self._readiness is not None:
            evidence["readiness"] = self._readiness.evidence()
        try:
            evidence["membership"] = self._membership_evidence()
        except Exception as exc:  # noqa: BLE001 - receipt evidence never turns a teardown into an exception
            evidence["membership"] = {"unavailable": f"{type(exc).__name__}: {exc}"}
        if self._teardown:
            evidence["teardown"] = {role: dict(record) for role, record in self._teardown.items()}
        return evidence

    def _membership_evidence(self) -> Dict[str, Any]:
        """The one membership table of this runtime's domain (domain, owner identity, every launch class)."""
        owner = dict(self._owner_identity())
        owner["authority"] = "standalone runtime" if self._owns_ownership else "supervisor-held slot authority"
        owner["birth_gate"] = self._birth_gate
        domain = self._domain_record()
        if domain is not None:
            domain["namespaces"] = (
                "per launch: a user/PID/mount namespace created by U with I as its PID 1; inside it, bubblewrap's"
                " nested user/PID/IPC/UTS/network namespace with C1 as its PID 1")
        gates, counts = holding(self._command_lock, self._launch_ledger)
        launches = {key: [gate.summary() for gate in tail] for key, tail in gates.items()}
        return _membership_table(domain=domain, owner=owner, bus_owner=self._bus_owner, launches=launches,
                                 counts=counts, cell=_cell_required() and _cell_owner_refusal(namespace_init=True) is None)

    def _launch_ledger(self) -> Tuple[Dict[str, List[SandboxGate]], Dict[str, int]]:
        """A copy of the launch ledger, taken under ``_command_lock`` (the lock commands are recorded under)."""
        return {key: list(tail) for key, tail in self._launch_gates.items()}, dict(self._launch_counts)

    def _not_started(self, detail: str, started: float, font_cache: Dict[str, Any]) -> EnvelopeReceipt:
        """The not-ready receipt of a start() whose display was never launched."""
        self._started = True
        self._isolation_proven = False
        self._isolation_detail = detail
        return EnvelopeReceipt(
            runtime=RUNTIME_IDENTITY,
            display=self._spec.display,
            readiness_ms=(self._clock() - started) * 1000.0,
            ready=False,
            detail=detail,
            isolation_backend=self._isolation_backend,
            isolation_proven=False,
            font_cache=font_cache,
            identity=self._identity_evidence(),
        )

    def _x11_socket_entry(self, name: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """One name's live entry in the X11 interface directory, and why it could not be read.

        Outside a cell the authority's held descriptor answers: ``stat_at``
        against the directory it pinned.  In a cell the owner holds the
        broker-granted descriptor but may not look inside it (it carries no
        per-slot group, so the name lookup is refused), and the entry is read
        by the slot-content executor.  An unreadable entry is reported as a
        problem - never as an absent socket.
        """
        if _cell_required():
            answer = self._slot_content("stat", grant=X11_PIN, name=name)
            if not answer.get("ok"):
                return None, str(answer.get("error") or "the X11 interface directory could not be inspected")
            entry = answer.get("entry")
            return (entry if isinstance(entry, dict) else None), None
        if self._ownership is None:
            return None, "the envelope holds no slot authority"
        try:
            directory_fd = self._ownership.dir_fd(X11_PIN)
            seen = stat_at(directory_fd, name)
        except SlotIdentityRefused as exc:
            return None, str(exc)
        except OSError as exc:
            return None, f"the X11 interface directory cannot be read ({exc.strerror or exc})"
        if seen is None:
            return None, None
        kind = "socket" if stat.S_ISSOCK(seen.st_mode) else "other"
        return {"kind": kind, "dev": seen.st_dev, "ino": seen.st_ino}, None

    def _pin_display_socket(self) -> bool:
        """Pin the X11 socket the envelope's display owns, now that it exists.

        The interface the payload talks to is one socket file inside the
        envelope's own X11 directory.  Its identity is pinned here and
        re-checked before every dispatch, so a socket swapped after readiness
        is not silently connected to.
        """
        if self._ownership is None or self._display_socket is None:
            return False
        name = self._display_socket.name
        entry, problem = self._x11_socket_entry(name)
        if problem is not None or not entry or entry.get("kind") != "socket":
            return False
        self._x11_pin = PinnedPath(
            name="x11_socket", path=str(self._display_socket), kind="socket",
            st_dev=entry["dev"], st_ino=entry["ino"],
        )
        return True

    def _verify_display_socket(self) -> None:
        """Refuse a dispatch whose X11 interface is no longer the pinned socket."""
        if self._x11_pin is None:
            return
        if self._ownership is None:
            raise ConfinementRefused(
                f"{IDENTITY_REFUSED}the envelope's X11 socket has no pinned authority"
            )
        entry, problem = self._x11_socket_entry(Path(self._x11_pin.path).name)
        if problem is not None:
            # Dispatch refusals are confinement refusals: a claim() or
            # run_payload caller is answered with the refusal, never with a
            # raised identity error.
            raise ConfinementRefused(
                f"{IDENTITY_REFUSED}the envelope's X11 interface cannot be read: {problem}; "
                "no payload was dispatched"
            )
        if entry is None or entry.get("kind") != "socket":
            raise ConfinementRefused(
                f"{IDENTITY_REFUSED}the envelope's X11 socket {self._x11_pin.path} is gone; "
                "no payload was dispatched"
            )
        if (entry["dev"], entry["ino"]) != (self._x11_pin.st_dev, self._x11_pin.st_ino):
            raise ConfinementRefused(
                f"{IDENTITY_REFUSED}the envelope's X11 socket {self._x11_pin.path} is now inode "
                f"{entry['dev']}:{entry['ino']}, not {self._x11_pin.st_dev}:{self._x11_pin.st_ino}; "
                "no payload was dispatched"
            )

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> subprocess.CompletedProcess:
        """Run one payload inside the envelope (blocking).

        Refused unless ``start()`` proved the envelope's isolation: a failed
        or unproven start never degrades into an unconfined launch.  A stopped
        or revoked envelope, or one whose daemons died, raises
        ``EnvelopeNotLive``.  The
        payload launcher receives the command's own descriptors (``pass_fds``)
        through the runner seam, so an injected seam forwards exactly the set
        the verified mounts were built from.  These checks are an early
        refusal, not the boundary: a dispatch they admitted just before a
        ``stop()`` or ``revoke()`` began creates no process of its sandbox
        after it (``_fence_creation``), and one whose sandbox already existed
        and was not yet released is never released (``_fence_release``) - in
        both cases ``SandboxUnattested`` propagates, the launch that existed
        ended and witnessed.
        """
        if not self._started:
            raise RuntimeError("envelope is not running; call start() first")
        if self._stopped:
            raise EnvelopeNotLive("envelope is not live; payload refused (envelope is not running)")
        if not self._isolation_proven:
            raise RuntimeError(
                f"envelope isolation is unproven; payload refused ({self._isolation_detail})"
            )
        refusal = self.liveness_refusal()
        if refusal is None and self._revoked:
            # A revocation that has begun refuses a dispatch whether or not a daemon was seen dead yet.
            refusal = "revoke() of its runtime had begun"
        if refusal is not None:
            raise EnvelopeNotLive(f"envelope is not live; payload refused ({refusal})")
        env = self.payload_env(extra_env)
        command = self.payload_command(argv)
        try:
            return self._runner(
                command, env=env, timeout=timeout, pass_fds=self._launch_fds(command),
            )
        finally:
            command.close()

    def stop(self, *, kill_timeout: float = 5.0) -> ReapReceipt:
        """Reap the envelope; record every survivor and failing step.

        Each live keeper (bus first, then Xvfb) is sent SIGTERM, which it
        forwards to its launcher; once the launcher is gone the keeper kills
        and reaps every remaining process of its sandbox before it exits.  A
        keeper still running after ``kill_timeout`` is SIGKILLed.  The runtime
        is marked stopped first, under the lifecycle lock, so no keeper is
        launched afterwards.  Every step runs even when an earlier one fails;
        failures are recorded in ``ReapReceipt.errors``.  A standalone
        runtime's own slot authority is released here and only here, once no
        keeper it launched is still live — ``revoke()`` leaves it to this
        method; a release that cannot be established complete is recorded in
        the receipt, never retried by number.

        A stop is one teardown, carried by one receipt.  An interruption that
        cuts it short propagates; the next ``stop()`` continues the same
        teardown and returns that receipt, repeating no completed step and
        attempting no descriptor a second time (the descriptor release is
        re-entrant by construction).  Once a stop has completed its authority
        release, a further ``stop()`` raises before touching anything.  If a
        sandbox's end remains unproven, explicit later calls may continue
        containment and release this same owner's authority after a witnessed
        end; the receipt retains the earlier errors and never rewrites that
        failure as clean.  Uncertain descriptor numbers are never retried.

        Global R1: once the keepers are reaped, each daemon sandbox this runtime
        pinned is ended through its init's pidfd (a keeper that was killed, or
        never swept, does not leave it running) and counted gone only when that
        pidfd reports exit; a daemon launch that was never pinned is settled by
        its gate.  An end that cannot be witnessed is an error naming the init
        (and a surviving pid), and keeps this runtime's own authority held, as
        does any other sandbox of this runtime whose end is unproven.

        The lifecycle lock is taken through ``holding``, so no interruption
        leaves it held for a later ``stop()``, ``revoke()`` or keeper launch to
        wait on.  The stop begins with plain stores made after its receipt
        exists: an interruption before them leaves nothing begun, one after
        them is continued by the next call.  It begins under the creation
        lock (``_begin_after_creation``), waiting up to
        ``kill_timeout`` for a process creation of this runtime in flight.
        If that wait expires, this attempt returns an explicitly incomplete,
        non-clean receipt without beginning or doing cleanup.  The runtime
        may remain live and retains authority; an explicit retry is required.
        """
        ordered, receipt = holding(
            self._lifecycle_lock, self._begin_after_creation, self._begin_stop, kill_timeout)
        if not ordered:
            return self._creation_wait_refused("stop()")
        busd, xvfb = self._reap_handles
        done = self._reap_done
        if "bus" not in done:
            self._reap_keeper("bus", busd, receipt, kill_timeout, self._teardown_record("bus", busd))
            done.add("bus")
        if "xvfb" not in done:
            self._reap_keeper("xvfb", xvfb, receipt, kill_timeout, self._teardown_record("xvfb", xvfb))
            done.add("xvfb")
        if "sandboxes" not in done:
            self._close_daemon_sandboxes(receipt, kill_timeout)
            done.add("sandboxes")
        if "survivors" not in done:
            try:
                for pid in self._surviving_xvfb_pids():
                    if pid not in receipt.surviving_pids:
                        receipt.surviving_pids.append(pid)
            except Exception as exc:
                receipt.errors.append(f"survivors check error: {exc}")
            done.add("survivors")
        if "socket" not in done:
            if not receipt.surviving_pids:
                # Killing the PID namespace can preclude Xvfb's socket cleanup.
                # Remove only this envelope's own socket, through its verified
                # X11 directory, so a replaced socket is never removed.
                self._unlink_display_socket(receipt)
            else:
                self._owner_cleanup["display_socket"] = (
                    f"not attempted: survivors {receipt.surviving_pids} were recorded first")
            receipt.leftover_socket = self._display_socket_exists()
            done.add("socket")
        if "layer" not in done:
            before = len(receipt.errors)
            self._retire_readonly_layer(receipt.errors)
            self._owner_cleanup["readonly_layer"] = (
                "retired (or there was none)" if len(receipt.errors) == before
                else f"not retired: {receipt.errors[-1]}")
            done.add("layer")
        if "forget" not in done:
            # The envelope is down (or its survivors are recorded): the registry
            # no longer has a live keeper to protect, so a runtime whose
            # descriptor release below is cut short stays releasable — by the
            # next stop(), or by its finalizer once it is dropped.
            self._forget_if_quiet(force=True)
            done.add("forget")
        live = any(
            handle is not None and handle.poll() is None for handle in (busd, xvfb)
        ) or any(not gate.closed for gate in self._births.values())
        if self._record_outstanding_sandboxes(receipt):
            live = True
        # A report no running keeper of this runtime may still write is closed by every
        # stop, the others once no keeper or daemon sandbox is left to write them - all before the descriptor custody
        # is judged, so its receipt names what their release could not vouch for.
        self._close_keeper_reports(everything=not live)
        self._release_owned(receipt, live=live)
        if live:
            # No release happened: an explicit later stop continues the same
            # ownership, not an adoption or automatic recovery by another owner.
            done.discard("sandboxes")
            done.discard("forget")
            authority = ("retained: a keeper or sandbox of this runtime has no witnessed end"
                         if self._owns_ownership else "held by its supervisor (never this runtime's to release)")
        else:
            done.add("released")
            authority = ("released after every keeper and sandbox end was witnessed"
                         if self._owns_ownership else "held by its supervisor (never this runtime's to release)")
        if self._teardown:
            # The receipt's identity evidence was taken when the stop began; how the teardown went is added
            # to it now, so a forced fallback is never read from a receipt that predates it.
            receipt.identity["teardown"] = {role: dict(record) for role, record in self._teardown.items()}
        receipt.identity["cleanup"] = self._cleanup_summary(receipt, authority)
        return receipt

    def _teardown_record(self, role: str, handle: Optional[subprocess.Popen]) -> Dict[str, Any]:
        """The teardown record of one daemon (created once per role, continued by a later stop)."""
        record = self._teardown.setdefault(role, {"role": role})
        if handle is not None:
            record.setdefault("keeper", getattr(handle, "pid", None))
        return record

    def _begin_stop(self) -> ReapReceipt:
        """``stop()`` under the lifecycle lock: begin the one stop, or return the one in progress.

        The receipt is built before anything is marked, so ``_stopped`` is
        never left set without the receipt that continues it.  Only a stop
        that completed refuses.
        """
        receipt = self._reap
        if receipt is None:
            receipt = ReapReceipt(display=self._spec.display, identity=self._identity_evidence())
            self._reap_handles = (self._busd, self._xvfb)
            self._stopped = True
            self._reap = receipt
        elif "released" in self._reap_done:
            raise RuntimeError("envelope already stopped")
        return receipt

    def _begin_revoke(self) -> Tuple[Optional[subprocess.Popen], Optional[subprocess.Popen]]:
        """``revoke()`` under the lifecycle lock: mark revoked; the handles to signal."""
        self._revoked = True
        return self._busd, self._xvfb

    def _fence_release(self, write: Callable[[], Any]) -> str:
        """Write a sandbox's release byte only while no teardown of this runtime has begun.

        Every gate this runtime builds writes its byte - and a held daemon's
        gate its owner key - through here (``SandboxGate._fenced_write``),
        under the lock ``stop()`` and ``revoke()`` take to begin: the write is
        made before a teardown begins, or it is not made at all and the gate
        ends its launch and raises ``SandboxUnattested``.  Returns why it was
        not written, or ``""`` once it was.  The lock covers the latch read
        and the write only - never the gate observation before them - so a
        release in flight delays the begin of a teardown by no more than that
        write, and a daemon's release, made with the lock already held by its
        keeper launch, re-enters it.  ``write`` is one C-level call, and the
        latch read and that call are one C-level step (``_unless_begun``): a
        teardown that a signal handler begins on this very thread, re-entering
        the lock, lands before the read - the write is refused - or after the
        write, never between them.
        """
        return holding(self._lifecycle_lock, self._release_unless_begun, write)

    def _release_unless_begun(self, write: Callable[[], Any]) -> str:
        """``_fence_release`` under the lifecycle lock."""
        if _unless_begun(self, write):
            return ""
        return f"{'revoke()' if self._revoked else 'stop()'} of its runtime had begun"

    def _fence_creation(self, gate: SandboxGate, create: Callable[[], Any]) -> str:
        """Create the first process of a launch only while no teardown of this runtime has begun.

        The owner's lifetime thread makes every creating call of a gate this
        runtime built through here (``_Request.start``, ``SandboxGate.create``):
        a daemon's keeper, a payload's or probe's launcher.  Under the
        creation lock it reads the begin latches and, when neither is set,
        makes the call; ``stop()`` and ``revoke()`` set their latch under the
        same lock (``_begin_after_creation``). The first process is created
        before a teardown begins, or the call is not made. The admitted
        gate remains in ``_constructing`` beyond this call: returning from
        Popen does not mean its namespace init has been created. Begin also
        waits for that remaining first-edge construction to settle.
        ``run()``'s earlier checks are not this admission boundary.

        The lock is this thread's alone to hold across a creating call, so a
        teardown begun from a signal handler on a dispatching or launching
        thread is ordered like one begun on any other thread: it waits for
        the lifetime thread, never for itself.  The lifecycle lock is not
        taken here, and nothing this thread does under the creation lock
        waits for another lock of this runtime.
        """
        return holding(self._creation_lock, self._create_unless_begun, gate, create)

    def _create_unless_begun(self, gate: SandboxGate, create: Callable[[], Any]) -> str:
        """``_fence_creation`` under the creation lock; a teardown cannot begin until this call returns."""
        if self._stopped or self._revoked:
            return f"{'revoke()' if self._revoked else 'stop()'} of its runtime had begun"
        self._prune_constructions()
        self._constructing.append(gate)
        self._creating = gate
        try:
            create()
        finally:
            self._creating = None
        return ""

    def _prune_constructions(self) -> None:
        """Under the creation lock: retain launches whose first edges could still be constructed."""
        self._constructing = [gate for gate in self._constructing if not gate.first_edges_settled]

    def _begin_after_creation(self, begin: Callable[[], Any], patience: float) -> Tuple[bool, Any]:
        """Await complete first-edge construction within the existing wait, or refuse before begin.

        The creation lock prevents further admission while a launch already
        admitted finishes pinning. No gate lock is taken: pinning may be in
        progress on another thread, or on the interrupted caller itself.
        That latter case must expire without begin, not wait for itself
        indefinitely. Lock acquisition and pinning share the same budget.
        """
        wait = min(max(float(patience), 0.0), _LOCK_WAIT_MAX)
        entered = time.monotonic()
        acquired, result = holding_within(
            self._creation_lock, wait, self._begin_when_constructed, begin, entered, wait)
        return result if acquired else (False, None)

    def _begin_when_constructed(
        self, begin: Callable[[], Any], entered: float, patience: float,
    ) -> Tuple[bool, Any]:
        """Under the creation lock; no lifecycle boundary exists until every admitted birth settles."""
        while True:
            self._prune_constructions()
            if not self._constructing:
                return True, begin()
            remaining = patience - (time.monotonic() - entered)
            if remaining <= 0.0:
                return False, None
            time.sleep(min(remaining, LIFETIME_POLL_S))

    def _creation_wait_refused(self, operation: str) -> ReapReceipt:
        """A truthful, non-clean refusal before begin; no cleanup or authority release was performed."""
        pending = self._constructing
        gate = self._creating if self._creating is not None else (pending[0] if pending else None)
        subject = "a process creation" if gate is None else f"{gate.label} sandbox first-edge construction"
        receipt = ReapReceipt(
            display=self._spec.display, identity=self._identity_evidence(),
            errors=[f"{operation} did not begin: {subject} did not settle within the teardown's wait;"
                    " teardown is incomplete, the runtime may remain live, and an explicit retry is required"],
        )
        receipt.identity["cleanup"] = self._cleanup_summary(
            receipt, "retained: teardown did not begin; no authority was released")
        return receipt

    def _record_outstanding_sandboxes(self, receipt: ReapReceipt) -> bool:
        """A clean receipt requires witnessed ends, including payloads still pinning or held at their gates.

        Begin was ordered after complete first-edge construction, not after
        every admitted operation's end. A registered gate may still await
        its dispatch, or have an unproven end. It cannot disappear behind a
        clean daemon-only receipt.
        The release fence prevents a pending byte.  The dispatch owns its
        normal settlement; until that witnesses an end, authority stays held.
        """
        gates = holding(self._command_lock, self._prune_gates)
        for gate in gates:
            init = gate.init
            who = f"init {init.pid}" if init is not None else "init not yet pinned"
            error = f"{gate.label} sandbox has no witnessed end ({who}; state {gate.state})"
            if error not in receipt.errors:
                receipt.errors.append(error)
        return bool(gates)

    def _close_daemon_sandboxes(self, receipt: ReapReceipt, timeout: float) -> None:
        """End each daemon sandbox this runtime pinned and witness it; record what could not be witnessed.

        Runs after the keepers were reaped: a keeper that swept its sandbox
        leaves an init that has already exited, and a keeper that was killed
        (or could not sweep) leaves one this runtime still holds by pidfd and
        kills now.  A daemon launch that was never pinned is settled by its
        gate pipe. Other unproven gates are contained on this explicit stop
        too, including a creation that settled after an earlier stop.
        Process reaping remains with the original consumer.
        """
        named: List[SandboxGate] = []
        for role in ("bus", "xvfb"):
            gate = self._births.get(role)
            if gate is None:
                continue
            named.append(gate)
            witnessed = gate.contain(timeout=timeout)
            record = self._teardown.get(role)
            if record is not None:
                # What ended the sandbox is the kernel (its launch chain, or the init's pidfd here) and the
                # witness is the pinned launch's pidfds - the sandbox init reporting its namespace empty, then its
                # launcher and namespace init reporting their own exit - never a keeper's sweep.
                evidence = gate.evidence()
                record["containment"] = {
                    "witness": ("the pinned sandbox init's pidfd (exit reported only once its namespace is empty)"
                                + (" and the pinned launch chain's pidfds" if evidence["chain"] else "")),
                    "witnessed": witnessed, "state": gate.state, "detail": gate.detail,
                    "init": None if gate.init is None else gate.init.pid,
                    "chain": evidence["chain"],
                    "owner_killed_init": gate.owner_killed_init,
                    "daemon": None if gate.command is None else gate.command.pid,
                    "daemon_start_ticks": gate.command_start,
                    "daemon_end": None if gate.command_status is None else describe_status(
                        status_returncode(gate.command_status)),
                }
                record["survivors"] = {"observed": list(gate.survivors), "unknown": not witnessed}
            chain_kills = (f"; it SIGKILLed launch-chain members {gate.owner_killed_chain} through their pidfds"
                           if gate.owner_killed_chain else "")
            self._owner_cleanup.setdefault("daemon_sandboxes", {})[role] = (
                "never pinned: settled by its gate" if gate.init is None
                else (f"this owner SIGKILLed sandbox init {gate.init.pid} through its pidfd" if gate.owner_killed_init
                      else f"sandbox init {gate.init.pid} had already exited; nothing to kill") + chain_kills)
            if witnessed:
                continue
            receipt.errors.append(f"{role} sandbox closure unproven: {gate.detail}")
            for pid in gate.survivors:
                if pid not in receipt.surviving_pids:
                    receipt.surviving_pids.append(pid)
        for gate in self._unproven_gates():
            if gate in named:
                continue
            if gate.contain(timeout=timeout):
                continue
            receipt.errors.append(f"{gate.label} sandbox closure unproven: {gate.detail}")
            for pid in gate.survivors:
                if pid not in receipt.surviving_pids:
                    receipt.surviving_pids.append(pid)

    def _reap_keeper(self, role: str, handle: Optional[subprocess.Popen], receipt: ReapReceipt,
                     kill_timeout: float, record: Dict[str, Any]) -> None:
        """SIGTERM one live keeper, SIGKILL it after ``kill_timeout``; record what remains.

        What the keeper did is credited only from its own report (``_KeeperReport``).  A keeper that ended -
        on its own after the SIGTERM, killed from outside while it could not run, or SIGKILLed by this stop's
        forced fallback - without reporting a completed sweep has no confirmed cleanup, whatever its wait or its
        exit status say (``_keeper_ended`` records it, and says when that leaves an obligation); its sandbox's end
        then rests on the kernel and the pinned launch's closure witness (``_close_daemon_sandboxes``).  The forced
        fallback is this owner's own action, recorded as such and an error of the receipt as before.  Once
        the keeper is gone, the pipe it answered on (the bus keeper's address line) is closed: a stopped runtime
        retained by an obligation or a diagnosis record no longer keeps it open.  An injected launcher's handle
        need not model ``stdout``.
        """
        if handle is None:
            return
        if handle.poll() is None:
            try:
                handle.terminate()
                self._requested(record, "stop", "SIGTERM")
                try:
                    handle.wait(timeout=kill_timeout)
                except subprocess.TimeoutExpired:
                    handle.kill()
                    record["fallback"] = (
                        f"SIGKILL by this stop (owner-performed): the keeper had not exited {kill_timeout}s after SIGTERM")
                    record["fallback_by"] = "stop"
                    try:
                        handle.wait(timeout=kill_timeout)
                    except subprocess.TimeoutExpired:
                        pass
                if role == "bus":
                    receipt.bus_killed = True
                else:
                    receipt.xvfb_killed = True
            except Exception as exc:
                receipt.errors.append(f"{role} teardown error: {exc}")
            if handle.poll() is None and handle.pid not in receipt.surviving_pids:
                receipt.surviving_pids.append(handle.pid)
        elif not record.get("requests"):
            record["requests"] = []
            record["signal"] = None
        self._keeper_ended(role, handle, record, receipt, "stop")
        pipe = getattr(handle, "stdout", None)
        if pipe is not None and not pipe.closed and handle.poll() is not None:
            try:
                pipe.close()
            except OSError as exc:
                receipt.errors.append(f"{role} keeper pipe close error: {exc}")

    @staticmethod
    def _requested(record: Dict[str, Any], by: str, what: str) -> None:
        """A teardown request was delivered to the keeper (``signal``/``requests``) - asked for, not done."""
        record["signal"] = what
        record.setdefault("requests", []).append({"by": by, "signal": what, "t_mono": time.monotonic()})

    def _keeper_ended(self, role: str, handle: subprocess.Popen, record: Dict[str, Any], receipt: ReapReceipt,
                      by: str) -> None:
        """Record how a keeper ended and what of its cleanup is confirmed - by its own report, nothing else.

        ``confirmed`` only when the keeper's report says its sweep completed (no child of it was left);
        ``not needed`` when its report says it launched nothing; ``unconfirmed`` otherwise - no report, an
        incomplete sweep, a keeper still running.  A keeper's wait returning, its death and its exit status (a
        mirrored ``-9`` included) are never read as its cleanup.

        An unconfirmed cleanup is recorded as exactly that (``requested_unconfirmed`` once a request reached the
        keeper); it is an error of the receipt - an obligation, never ``clean`` - when nothing else can witness
        what the keeper's sweep was for: this owner's forced fallback (kept as it was), a
        keeper that reported its own sweep incomplete, or a launch with no pinned sandbox whose end the kernel
        witness covers.  For a pinned launch, the closure witness (``_close_daemon_sandboxes``: the sandbox init,
        then its launcher and namespace init, each by pidfd) decides whether an obligation remains.
        """
        record["keeper_returncode"] = handle.returncode
        record["keeper_end"] = describe_status(handle.returncode)
        report = self._keeper_reports.get(role)
        if report is not None and handle.poll() is not None:
            report.collect()
        state, basis = self._keeper_cleanup(handle, report)
        record["keeper_report"] = None if report is None else report.record
        record["keeper_report_state"] = "unavailable" if report is None else report.state
        record["keeper_cleanup"] = {"state": state, "basis": basis}
        record["keeper_sweep"] = f"{state}: {basis}"
        pid = getattr(handle, "pid", None)
        reported = None if report is None else report.record
        error: Optional[str] = None
        if record.get("fallback") and record.get("fallback_by") == by:
            error = (f"{role} keeper {pid} did not exit within the {by}'s timeout of its {record.get('signal')} and was"
                     " SIGKILLed (forced fallback): " + (
                         "it had reported its sweep complete before the kill" if state == "confirmed" else
                         "no completed sweep was reported, so its cleanup is unconfirmed; its sandbox's end rests on"
                         " the kernel and its pinned launch's closure witness alone"))
        elif state == "unconfirmed" and reported is not None and reported.get("sweep") not in (None, "complete"):
            error = f"{role} keeper {pid} reported its own cleanup incomplete: {basis}"
        elif state == "unconfirmed" and handle.poll() is not None and self._births.get(role) is None:
            error = (f"{role} keeper {pid} {record['keeper_end']} without reporting a completed sweep, and no pinned"
                     " sandbox of it can witness its end: its cleanup is unconfirmed")
        if error is not None and error not in receipt.errors:
            receipt.errors.append(error)

    @staticmethod
    def _keeper_cleanup(handle: subprocess.Popen, report: Optional[_KeeperReport]) -> Tuple[str, str]:
        """``(state, basis)`` of a keeper's own cleanup from its report alone."""
        if handle.poll() is None:
            return "unconfirmed", "the keeper is still running"
        record = None if report is None else report.record
        if record is None:
            why = ("no report channel (an injected launcher)" if report is None
                   else report.detail or f"its report is {report.state}")
            return "unconfirmed", (f"the keeper ended ({describe_status(handle.returncode)}) without reporting a"
                                   f" completed sweep ({why}); its userspace cleanup is not credited")
        if record.get("launched") is False:
            return "not needed", f"the keeper reported it launched nothing ({record.get('reason')})"
        if record.get("sweep") == "complete":
            reaped = [entry[0] for entry in record.get("reaped") or [] if isinstance(entry, list) and entry]
            return "confirmed", (f"the keeper reported its sweep complete: no child of it was left (it reaped"
                                 f" {reaped}{' and more' if record.get('reaped_more') else ''}) after its launcher"
                                 f" {describe_status(record.get('launcher_returncode'))}")
        return "unconfirmed", (f"the keeper reported its sweep {record.get('sweep')}"
                               f" ({record.get('sweep_error') or 'no reason given'})")

    def _cleanup_summary(self, receipt: ReapReceipt, authority: str) -> Dict[str, Any]:
        """Who did what of this teardown, kept apart - receipt evidence, never a claim beyond its source.

        ``kernel_containment``: each daemon sandbox's end as its pinned pidfds witnessed it (the kernel ends the
        namespace; the witness is the pidfd, never a keeper).  ``keeper_cleanup``: each keeper's own cleanup, from
        its report alone.  ``owner_cleanup``: what this owner itself did (pidfd kills, forced keeper SIGKILLs, the
        display socket, the import layer).  ``requested_unconfirmed``: teardown requests delivered to a keeper whose
        cleanup was then never confirmed.  ``unresolved``: what still owes an end or a release, with the authority
        it keeps.  ``authority``: what happened to this runtime's slot authority.
        """
        kernel: Dict[str, Any] = {}
        keepers: Dict[str, Any] = {}
        requested: List[str] = []
        unresolved: List[str] = []
        for role, record in self._teardown.items():
            containment = record.get("containment")
            if containment is not None:
                kernel[role] = {"witnessed": containment.get("witnessed"), "witness": containment.get("witness"),
                                "init": containment.get("init"), "chain": containment.get("chain"),
                                "state": containment.get("state")}
                if not containment.get("witnessed"):
                    unresolved.append(
                        f"the {role} sandbox's end is unwitnessed ({containment.get('detail')}): this runtime keeps its"
                        " pidfds and refuses every new command; its slot authority is not released")
            cleanup = record.get("keeper_cleanup") or {}
            keepers[role] = {"state": cleanup.get("state"), "basis": cleanup.get("basis"),
                             "report": record.get("keeper_report")}
            requests = record.get("requests") or []
            if requests and cleanup.get("state") == "unconfirmed":
                asked = ", ".join(f"{entry.get('signal')} by {entry.get('by')}()" for entry in requests)
                requested.append(f"{role} keeper {record.get('keeper')}: {asked} delivered; {cleanup.get('basis')}")
        owner = {key: (dict(value) if isinstance(value, dict) else value) for key, value in self._owner_cleanup.items()}
        fallbacks = {role: record["fallback"] for role, record in self._teardown.items() if record.get("fallback")}
        if fallbacks:
            owner["keeper_fallback"] = fallbacks
        if receipt.surviving_pids:
            unresolved.append(f"surviving processes {receipt.surviving_pids} were recorded")
        unresolved.extend(error for error in receipt.errors
                          if error.startswith(("descriptor custody incomplete", "slot authority release error")))
        return {"kernel_containment": kernel, "keeper_cleanup": keepers, "owner_cleanup": owner,
                "requested_unconfirmed": requested, "unresolved": unresolved, "authority": authority}

    def _release_owned(self, receipt: ReapReceipt, *, live: bool) -> None:
        """stop()'s descriptor release: re-entrant, once-only, recorded in ``receipt``.

        Abandoned command, acquisition and probe roots are released first, so
        an authority whose release is uncertain never keeps them from their
        attempts.  The authority this runtime owns is closed only once no
        keeper it launched is still live (a keeper holds its own copy of the
        lock and would otherwise outlive the release); a release it cannot
        establish complete is recorded, not raised.  An interruption
        propagates and leaves every unattempted descriptor registered for the
        next call.  Every uncertain record left in this runtime's custody is
        named in the receipt, so it is never clean while a descriptor - a
        duplicate of the slot's lock above all - may still be open
        (``_record_custody_debt``).
        """
        self._release_abandoned_custody()
        if self._owns_ownership and self._ownership is not None and not live:
            try:
                self._ownership.close()
            except SlotIdentityRefused as exc:
                receipt.errors.append(f"slot authority release error: {exc}")
        self._record_custody_debt(receipt)

    def _report_in_use(self, report: _KeeperReport) -> bool:
        """Whether ``report`` may still be written by its keeper: the only report a stop keeps open.

        That is the role's current report, handed to the keeper this runtime installed for the role, while that
        keeper still runs.  Every other report holds its descriptors for nothing: one no keeper was
        given (its construction or its launch failed, or a ``start()`` was cut short before its launch), one whose
        keeper was launched but never installed (a ``start()`` cut short between the two: that keeper is not this
        runtime's - with the default launchers the lifetime spawner ends a keeper nobody adopted, and its gate settles
        its sandbox - and nothing will read its report), and one whose keeper has ended (its report was collected when
        its end was recorded).
        """
        handle = self._busd if report.role == "bus" else self._xvfb
        return (report.handed and handle is not None and self._keeper_reports.get(report.role) is report
                and handle.poll() is None)

    def _close_keeper_reports(self, *, everything: bool) -> None:
        """Close the keepers' report pipes: every report no running keeper may still write, all when ``everything``.

        A report not in use (``_report_in_use``) has no writer to wait for; a running keeper's report is closed once
        no keeper or daemon sandbox is left.  Each report is attempted whatever another one's close met, and the first
        interruption is raised once every one was attempted: what it kept from its attempt stays registered for the
        next ``stop()``.
        """
        interrupted: List[BaseException] = []
        for report in tuple(self._keeper_reports.values()):
            if everything or not self._report_in_use(report):
                try:
                    report.close()
                except BaseException as exc:
                    interrupted.append(exc)
        if interrupted:
            raise interrupted[0]

    def _record_custody_debt(self, receipt: ReapReceipt) -> None:
        """Name in ``receipt`` every descriptor this runtime cannot vouch was released: never clean then.

        First every uncertain record of this runtime's custody - a close attempted with no success recorded, or a
        number given up unattempted because it no longer named its descriptor (descriptor numbers are never
        retried) - then every descriptor still held that nothing will ever ask for: one an interrupted acquisition
        abandoned (an unclaimed root, released by ``stop()``'s drain) and one of a keeper report no running keeper
        may still write (``_report_in_use``; closed by every ``stop()``), whatever keeps that report object alive.
        ``stop()`` releases both kinds before it asks, so it names the second only if that release was itself cut
        short; ``revoke()``, which releases nothing, names whatever is there - a report whose keeper was launched but
        never installed included.  The failed constructions leave exactly
        these records, so their receipts are never clean.  A repeated record is not added twice to one receipt.
        """
        uncertain = self._custody.uncertain()
        if uncertain:
            error = (
                "descriptor custody incomplete: the close outcome is uncertain for "
                + ", ".join(
                    f"{entry.role} fd {entry.number}" + (" (shares the slot's lock)" if entry.bears_lock else "")
                    for entry in uncertain
                )
                + "; descriptor numbers are not retried"
            )
            if error not in receipt.errors:
                receipt.errors.append(error)
        left = holding(self._command_lock, self._abandoned_held)
        for report in tuple(self._keeper_reports.values()):
            if not self._report_in_use(report):
                for entry in report.held():
                    if entry not in left:  # a report root its own close unclaimed is also an abandoned one
                        left.append(entry)
        if left:
            error = (
                "descriptor custody incomplete: "
                + ", ".join(f"{entry.role} fd {entry.number}" for entry in left)
                + " still held with nothing left to use them (an interrupted acquisition, or a keeper report no"
                " running keeper of this runtime can write); stop() releases them"
            )
            if error not in receipt.errors:
                receipt.errors.append(error)

    def _abandoned_held(self) -> List[CustodyEntry]:
        """``_record_custody_debt`` under ``_command_lock``: what ``_drain_abandoned_custody`` would release now."""
        held = self._ownership.custody if self._owns_ownership and self._ownership is not None else None
        found = [entry for entry in self._custody.entries if entry.held]
        for child in tuple(self._custody.children):
            if child is not held and not child.claimed:
                found.extend(entry for entry in child.walk() if entry.held)
        return found

    def _unlink_display_socket(self, receipt: ReapReceipt) -> None:
        """Remove this envelope's own display socket, never a substitute.

        The unlink is relative to a descriptor verified against the X11
        directory's own pinned identity — recorded when the authority
        established the slot, so a teardown reaches this envelope's socket
        even when the authority has latched a refusal about some other pinned
        path — and only the pinned socket inode is removed: a socket that
        appeared in its place belongs to someone else and is left untouched
        (recorded in ``receipt.errors``), never deleted.  Once the socket is
        gone the runtime forgets it, so the receipt's leftover-socket truth
        reflects the live host and a revoke followed by ``stop()`` reaps
        nothing a second time.
        """
        socket_path = self._display_socket
        if socket_path is None or self._x11_dir_identity is None:
            self._owner_cleanup["display_socket"] = "nothing to remove: no display socket of this envelope is known"
            return
        name = socket_path.name
        if _cell_required():
            self._unlink_display_socket_in_cell(name, receipt)
            return
        directory = socket_path.parent
        try:
            directory_fd = open_verified_fd(
                directory, expected_dev=self._x11_dir_identity[0],
                expected_ino=self._x11_dir_identity[1], kind="dir",
                label=f"X11 interface directory {directory}",
            )
        except SlotIdentityRefused as exc:
            receipt.errors.append(f"display socket unlink error: {exc}")
            self._owner_cleanup["display_socket"] = f"not removed: {exc}"
            return
        try:
            seen = stat_at(directory_fd, name)
            if seen is not None and not stat.S_ISSOCK(seen.st_mode):
                receipt.errors.append(
                    f"display socket unlink error: {name} is no longer a socket; it was not removed"
                )
                self._owner_cleanup["display_socket"] = f"not removed: {name} is no longer a socket"
                return
            if seen is not None and self._x11_pin is not None and (seen.st_dev, seen.st_ino) != (
                self._x11_pin.st_dev, self._x11_pin.st_ino
            ):
                receipt.errors.append(
                    f"display socket unlink error: {name} is no longer the envelope's socket; "
                    "it was not removed"
                )
                self._owner_cleanup["display_socket"] = f"not removed: {name} is no longer the envelope's socket"
                return
            if seen is None:
                self._display_socket = None
                self._owner_cleanup["display_socket"] = f"already absent: {name} was gone before this owner looked"
                return
            try:
                os.unlink(name, dir_fd=directory_fd)
            except OSError as exc:
                receipt.errors.append(f"display socket unlink error: {exc}")
                self._owner_cleanup["display_socket"] = f"not removed: {exc}"
                return
            self._display_socket = None
            self._owner_cleanup["display_socket"] = f"removed by this owner: {name} (the pinned socket inode)"
        finally:
            try:
                os.close(directory_fd)
            except OSError:
                pass

    def _unlink_display_socket_in_cell(self, name: str, receipt: ReapReceipt) -> None:
        """``_unlink_display_socket``'s cell form, through the authority's granted X11 descriptor.

        The owner holds no per-slot group, so it cannot open the X11 pathname.
        The directory descriptor the broker granted is checked against the
        identity recorded at establishment, and the entry is read and removed
        by the slot-content executor - only a socket, and only the inode this
        envelope pinned.  Every other outcome is recorded, and nothing is
        removed.
        """
        if self._ownership is None or self._x11_dir_identity is None:
            self._owner_cleanup["display_socket"] = "nothing to remove: no display socket of this envelope is known"
            return
        try:
            directory_fd = self._ownership.dir_fd(X11_PIN)
            directory_identity = descriptor_identity(directory_fd)
        except SlotIdentityRefused as exc:
            receipt.errors.append(f"display socket unlink error: {exc}")
            self._owner_cleanup["display_socket"] = f"not removed: {exc}"
            return
        except OSError as exc:
            receipt.errors.append(f"display socket unlink error: the X11 directory cannot be identified ({exc})")
            self._owner_cleanup["display_socket"] = f"not removed: {exc.strerror or exc}"
            return
        if directory_identity != self._x11_dir_identity:
            message = (
                f"the X11 directory is now inode {directory_identity[0]}:{directory_identity[1]}, not the "
                f"recorded {self._x11_dir_identity[0]}:{self._x11_dir_identity[1]}"
            )
            receipt.errors.append(f"display socket unlink error: {message}")
            self._owner_cleanup["display_socket"] = f"not removed: {message}"
            return
        entry, problem = self._x11_socket_entry(name)
        if problem is not None:
            receipt.errors.append(f"display socket unlink error: {problem}")
            self._owner_cleanup["display_socket"] = f"not removed: {problem}"
            return
        if entry is not None and entry.get("kind") != "socket":
            receipt.errors.append(
                f"display socket unlink error: {name} is no longer a socket; it was not removed"
            )
            self._owner_cleanup["display_socket"] = f"not removed: {name} is no longer a socket"
            return
        if entry is not None and self._x11_pin is not None and (entry.get("dev"), entry.get("ino")) != (
            self._x11_pin.st_dev, self._x11_pin.st_ino
        ):
            receipt.errors.append(
                f"display socket unlink error: {name} is no longer the envelope's socket; it was not removed"
            )
            self._owner_cleanup["display_socket"] = f"not removed: {name} is no longer the envelope's socket"
            return
        if entry is None:
            self._display_socket = None
            self._owner_cleanup["display_socket"] = f"already absent: {name} was gone before this owner looked"
            return
        answer = self._slot_content(
            "unlink", grant=X11_PIN, name=name, dev=entry.get("dev"), ino=entry.get("ino"),
        )
        if not answer.get("ok") or not answer.get("removed"):
            reason = answer.get("reason") or answer.get("error") or "unknown reason"
            receipt.errors.append(f"display socket unlink error: {reason}")
            self._owner_cleanup["display_socket"] = f"not removed: {reason}"
            return
        self._display_socket = None
        self._owner_cleanup["display_socket"] = f"removed by this owner: {name} (the pinned socket inode)"

    def revoke(self, *, timeout: float = 5.0) -> ReapReceipt:
        """Force the envelope down now, regardless of started/stopped state.

        Each live keeper (bus first, then Xvfb) is sent the revoke signal: it
        SIGKILLs its launcher, then kills and reaps every remaining process of
        its sandbox - bubblewrap's sandbox init included, armed or not - before
        it exits.  Only a keeper that has not exited within ``timeout`` (or
        could not be signalled) is SIGKILLed directly; that last resort is
        recorded in ``errors``, because a keeper killed that way cannot sweep
        its sandbox.  The runtime is marked revoked first, under the
        lifecycle lock, so no keeper is launched afterwards - and under the
        creation lock (``_begin_after_creation``), waiting up to
        ``timeout`` for a process creation of this runtime in flight.  If
        that wait expires, revocation has not begun: this attempt returns
        an incomplete, non-clean receipt, retains authority and requires
        an explicit retry.  The runtime may still be live.
        Never raises an
        ``Exception``; idempotent; signals only handles this runtime
        launched; retires the read-only import layer once no survivor
        remains; does not flip ``_stopped`` and releases nothing of this
        runtime's own slot authority — that release is ``stop()``'s, once no
        keeper is live.  Its receipt names every descriptor this runtime
        cannot vouch was released - an uncertain close, or one held for
        nothing, such as the pipe of a keeper report whose construction failed
        or whose keeper was launched but never installed
        (``_record_custody_debt``; ``stop()`` releases those) - so a revocation
        after a failed or cut-short construction is never clean while that debt
        stands.

        Global R1: before any keeper is signalled, each daemon sandbox this
        runtime pinned is SIGKILLed through its init's pidfd - revocation does
        not depend on the keeper being alive or scheduled - and after the
        keepers, each is counted gone only when its pidfd reports exit; an
        unwitnessed end is an error with the init's pid as a survivor.
        """
        receipt = ReapReceipt(
            display=self._spec.display, identity=self._identity_evidence(),
        )
        try:
            ordered, handles = holding(
                self._lifecycle_lock, self._begin_after_creation, self._begin_revoke, timeout)
            if not ordered:
                return self._creation_wait_refused("revoke()")
            busd, xvfb = handles
            for role in ("bus", "xvfb"):
                gate = self._births.get(role)
                if gate is not None:
                    gate.kill()
                    if gate.init is not None:
                        self._owner_cleanup.setdefault("revoke_init_kill", {})[role] = (
                            f"this owner SIGKILLed sandbox init {gate.init.pid} through its pidfd before signalling"
                            " its keeper")
            for role, handle in (("bus", busd), ("xvfb", xvfb)):
                if handle is None:
                    continue
                record = self._teardown_record(role, handle)
                if handle.poll() is not None:
                    if not record.get("requests"):
                        record["requests"] = []
                        record["signal"] = None
                    self._keeper_ended(role, handle, record, receipt, "revoke")
                    continue
                self._requested(record, "revoke", "revoke signal (the keeper SIGKILLs its launcher, then sweeps)")
                issued, errors, forced = self._revoke_keeper(handle, timeout)
                receipt.errors.extend(f"revoke {role} kill error: {error}" for error in errors)
                if forced:
                    record["fallback"] = (
                        f"SIGKILL by this revoke (owner-performed): the keeper had not exited {timeout}s after the"
                        " revoke signal")
                    record["fallback_by"] = "revoke"
                self._keeper_ended(role, handle, record, receipt, "revoke")
                if issued:
                    if role == "bus":
                        receipt.bus_killed = True
                    else:
                        receipt.xvfb_killed = True
                if handle.poll() is None and handle.pid not in receipt.surviving_pids:
                    receipt.surviving_pids.append(handle.pid)

            self._close_daemon_sandboxes(receipt, timeout)
            self._sleep(0.05)
            try:
                for pid in self._surviving_xvfb_pids():
                    if pid not in receipt.surviving_pids:
                        receipt.surviving_pids.append(pid)
            except Exception as exc:
                receipt.errors.append(f"survivors check error: {exc}")

            if not receipt.surviving_pids:
                self._unlink_display_socket(receipt)
            else:
                self._owner_cleanup["display_socket"] = (
                    f"not attempted: survivors {receipt.surviving_pids} were recorded first")
            receipt.leftover_socket = self._display_socket_exists()
            if not receipt.surviving_pids:
                before = len(receipt.errors)
                self._retire_readonly_layer(receipt.errors)
                self._owner_cleanup["readonly_layer"] = (
                    "retired (or there was none)" if len(receipt.errors) == before
                    else f"not retired: {receipt.errors[-1]}")
            # This runtime's own slot authority stays bound: revoke() releases
            # nothing it owns — stop() does, once no keeper is live.
            self._forget_if_quiet()
            self._record_outstanding_sandboxes(receipt)
            self._record_custody_debt(receipt)
        except Exception as exc:
            receipt.errors.append(f"revoke error: {exc}")
        if self._teardown:
            receipt.identity["teardown"] = {role: dict(record) for role, record in self._teardown.items()}
        try:
            receipt.identity["cleanup"] = self._cleanup_summary(
                receipt, "not released by revoke() (stop() releases it, once no keeper or daemon sandbox is live)")
        except Exception as exc:  # noqa: BLE001 - revoke() never raises an ordinary exception
            receipt.errors.append(f"revoke cleanup summary error: {exc}")
        return receipt

    @staticmethod
    def _revoke_keeper(handle: subprocess.Popen, timeout: float) -> Tuple[bool, List[str], bool]:
        """Ask one keeper to revoke its sandbox; SIGKILL the keeper only as a last resort.

        Returns whether a teardown signal reached the keeper, the errors met, and whether this owner had to SIGKILL
        the keeper itself (the forced fallback).  What the keeper's own cleanup did is its report's to say.
        """
        errors: List[str] = []
        issued = False
        try:
            handle.send_signal(_KEEPER_REVOKE_SIGNAL)
            issued = True
            try:
                handle.wait(timeout=timeout)
                return issued, errors, False
            except subprocess.TimeoutExpired:
                pass
        except Exception as exc:
            errors.append(f"revoke signal failed: {exc}")
        try:
            handle.kill()
            issued = True
            try:
                handle.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                pass
        except Exception as exc:
            errors.append(str(exc))
        return issued, errors, True

    # ── Internals ────────────────────────────────────────────────────

    def _frozen_roots(self) -> Dict[str, Path]:
        """The worker's roots as absolute frozen paths, or the spec's own view.

        Before an authority is bound (a pure environment query) the spec's
        declaration is read as-is; once it is bound, the authority's frozen
        paths are used, so a later mutation of the spec cannot silently
        re-point an environment value the envelope already proved.
        """
        if self._ownership is not None:
            return self._ownership.roots()
        return {str(name): Path(path).resolve() for name, path in self._spec.xdg_roots.items()}

    def _runtime_content_path(self) -> Path:
        """The directory holding this envelope's writable runtime content.

        In a cell the runtime root is a protected parent (group search/read,
        no write) whose ``x11`` and ``run`` names only the broker may create or
        replace; ``run`` is the separately granted writable child, so the
        Xauthority, the session-bus socket and ``XDG_RUNTIME_DIR`` live there.
        Outside a cell the runtime root itself is writable and holds them
        directly.  The X11 interface directory stays ``runtime_dir/x11`` in
        both (mounted at ``/tmp/.X11-unix``; ``DISPLAY`` unchanged).
        """
        # During __init__ the authority is not yet bound (the attribute does not
        # exist); fall back to the spec's declaration, as the original did.
        ownership = getattr(self, "_ownership", None)
        base = (
            ownership.root_path("runtime_dir")
            if ownership is not None
            else Path(self._spec.xdg_roots["runtime_dir"]).resolve()
        )
        return base / _RUNTIME_RUN_CHILD if _cell_required() else base

    def _slot_content(self, op: str, *, grant: str, name: str, **payload: Any) -> Dict[str, Any]:
        """One slot-content operation, in a child of the owner that carries the slot's content group.

        The owner holds no per-slot group: the broker grants it descriptors, and the executor is created with
        the slot's group as its primary gid (``bound_popen``), as a descendant of the slot's control-flock
        holder - which this owner is for as long as its authority lives.  A granted descriptor therefore lets
        this runtime *identify* ``@run``/``@x11`` (``fstat``, ``fdinfo``) but not look inside it: every ``*at``
        call is checked against the caller's live credentials.  So an operation that must reach in (stat a
        socket name, unlink this envelope's own socket, install or inspect the Xauthority, clear a stale bus
        socket) runs in a short-lived executor, armed to this owner's lifetime thread like every other process
        of its domain, which reports one JSON answer.  Every failure - no authority, no gid, no answer, a
        refusal - is ``{"ok": False, ...}``: the caller refuses, never guesses.
        """
        if self._ownership is None:
            return {"ok": False, "error": "the envelope holds no slot authority"}
        try:
            if grant == _RUN_GRANT:
                # The run child is content-grant ground, not a pinned root: it draws no record pin, and the
                # authority holds the descriptor the broker granted and attested.
                directory = self._ownership.held_dir_fd(grant)
            else:
                directory = self._ownership.dir_fd(grant)
        except SlotIdentityRefused as exc:
            return {"ok": False, "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "error": f"the granted directory {grant} cannot be held ({exc})"}
        request = {"op": op, "dir_fd": int(directory), "name": name, **payload}
        argv = _ContentCommand(
            [os.path.realpath(sys.executable), "-I", "-S", "-B", "-c", _SLOT_CONTENT],
            slot_id=self._spec.slot_id,
        )
        try:
            handle = bound_popen(
                argv,
                env={"PATH": _SYSTEM_TOOL_PATH, "LANG": _SYSTEM_LOCALE, "LC_ALL": _SYSTEM_LOCALE},
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                pass_fds=(directory,),
            )
        except (OSError, LifetimeUnavailable) as exc:
            return {"ok": False, "error": f"the slot-content executor cannot be started ({exc})"}
        try:
            out, _ = handle.communicate(json.dumps(request), timeout=CONTENT_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            handle.kill()
            handle.wait()
            return {"ok": False, "error": "the slot-content executor did not answer"}
        try:
            answer = json.loads((out or "").strip().splitlines()[-1])
        except (IndexError, ValueError):
            return {"ok": False, "error": "the slot-content executor produced no readable answer"}
        if not isinstance(answer, dict) or "ok" not in answer:
            return {"ok": False, "error": "the slot-content executor's answer is not a result"}
        return answer

    def _envelope_env(self) -> Dict[str, str]:
        """The fresh environment every envelope process runs under.

        Nothing here is copied from the host.  The display, the private
        Xauthority, the slot's XDG roots and ``HOME`` come from the
        ``WorkerSpec`` and runtime-owned state; the tool path, the UTF-8
        locale, the private temporary directory and the granted XDG data
        directory are trusted constants; the fontconfig selection is the
        runtime's own warmed cache.  Because no host value is carried, there
        is nothing to drop: a worker never inherits a host display, bus,
        Wayland, loader, interpreter, plugin, endpoint or credential value.

        This environment is the launch environment of the confined display,
        the session bus daemon and every service it activates, and of every
        payload (direct, bounded, fan-out) and its descendants.
        """
        roots = self._frozen_roots()
        env = {
            "PATH": _SYSTEM_TOOL_PATH,
            "LANG": _SYSTEM_LOCALE,
            "LC_ALL": _SYSTEM_LOCALE,
            "TMPDIR": _SANDBOX_TMPDIR,
            "XDG_DATA_DIRS": _SYSTEM_XDG_DATA_DIRS,
            "DISPLAY": self._spec.display,
            "XAUTHORITY": self._xauthority,
            "XDG_SESSION_TYPE": "x11",
            "AVALONIA_ACCESSIBILITY": "1",
            "HOME": str(roots["home_dir"]),
        }
        for root_name, root_path in roots.items():
            env_var = _XDG_ENV_BY_ROOT.get(str(root_name))
            if env_var:
                env[env_var] = str(root_path)
        if _cell_required():
            # The runtime root is a protected parent in a cell; the writable, slot-granted child is the
            # runtime directory payloads actually get.
            env["XDG_RUNTIME_DIR"] = str(self._runtime_content_path())
        if self._fontconfig_file is not None:
            env["FONTCONFIG_FILE"] = self._fontconfig_file
        return env

    def _host_tool_env(self) -> Dict[str, str]:
        """The environment of a host-side maintenance tool (xauth, pgrep).

        These tools run outside the sandbox and touch nothing but the
        worker's own files, so they get the trusted constants and no slot
        identity at all.
        """
        return {
            "PATH": _SYSTEM_TOOL_PATH,
            "LANG": _SYSTEM_LOCALE,
            "LC_ALL": _SYSTEM_LOCALE,
        }

    def _probe_env(self) -> Dict[str, str]:
        """The environment of the in-namespace confinement probe.

        The probe observes mounts and namespaces; it needs no slot
        identity, no display and no bus, so it gets the trusted constants
        and the sandbox's own temporary directory.
        """
        return {
            "PATH": _SYSTEM_TOOL_PATH,
            "LANG": _SYSTEM_LOCALE,
            "LC_ALL": _SYSTEM_LOCALE,
            "TMPDIR": _SANDBOX_TMPDIR,
        }

    def _warm_env(self) -> Dict[str, str]:
        """The environment of the fontconfig warm wrapper.

        The warm writes into the slot's own cache root, so it runs with the
        slot's XDG roots and ``HOME``; it is not an X client, so it carries
        neither the display nor the Xauthority.  It has no fontconfig
        selection of its own: the warm produces one.
        """
        env = self._envelope_env()
        for key in ("DISPLAY", "XAUTHORITY"):
            env.pop(key, None)
        return env

    def _fc_cache_env(self, fonts_conf: Path) -> Dict[str, str]:
        """The explicit environment of the warm's ``fc-cache`` child.

        Built by the host and handed to the warm script, so the child never
        inherits this process's environment: no host ``FONTCONFIG_FILE``,
        ``FONTCONFIG_PATH`` or ``FONTCONFIG_SYSROOT`` can reach it, and the
        only fontconfig selection it sees is the slot-local one.
        """
        return {
            "PATH": _SYSTEM_TOOL_PATH,
            "LANG": _SYSTEM_LOCALE,
            "LC_ALL": _SYSTEM_LOCALE,
            "TMPDIR": _SANDBOX_TMPDIR,
            "HOME": str(self._frozen_roots()["home_dir"]),
            "FONTCONFIG_FILE": str(fonts_conf),
        }

    def _prepare_xdg_roots(self) -> None:
        """Create/verify the slot's roots and the X11 directory under one authority.

        Nothing here is pathname-based: the slot directory, every declared
        root and ``<runtime_dir>/x11`` are created relative to the verified
        descriptor of their parent and pinned by inode, so a symlink planted
        in the pool or in the slot can never redirect a creation, and no
        pre-existing directory is chmodded — a created directory is born
        0700, which no umask can widen.  The authority is taken only after the
        declaration passed the grant/domain plan.
        """
        ownership = self._require_ownership(create=True)
        self._xauthority = str(self._runtime_content_path() / "Xauthority")
        x11_pin = ownership.identity().pinned(X11_PIN)
        if x11_pin is not None:
            # The display socket itself is pinned only at readiness; the
            # directory it lives in is this envelope's from here on, and its
            # live identity (not the record's raw device number) is what
            # teardown anchors the socket unlink to.
            self._x11_dir_identity = self._pin_identity(x11_pin)

    def _prepare_isolation(self) -> Optional[str]:
        """Verify sandbox tools, create the private X11 credential, prove confinement."""
        if not _which_tool("bwrap"):
            return "bwrap unavailable; mount/PID/IPC isolation is unproven"
        if not _which_tool("xauth"):
            return "xauth unavailable; private X11 authority is unproven"
        detail = self._write_xauthority()
        if detail is not None:
            return detail
        return self._prove_confinement()

    def _write_xauthority(self) -> Optional[str]:
        """Create this envelope's X11 credential inside its own runtime root.

        ``xauth`` never writes through a path the payload can mutate: it fills
        a file in a private, unguessable scratch directory outside every
        grant, and this runtime copies those bytes into the slot itself —
        created with ``O_EXCL|O_NOFOLLOW`` relative to the verified
        runtime-root descriptor, verified by inode (regular, one link, this
        user's) and installed with a ``renameat`` in the same directory.  A
        symlink planted at either name is replaced, never followed, and no
        other owner's file can be written to or chmodded.  The scratch
        directory is removed on every path — xauth's own temporary and lock
        files with it — and a leftover it could not remove is reported, never
        swallowed: a cookie stranded in ``/tmp`` is exactly the leak this
        cleanup exists to prevent.
        """
        if self._ownership is None:
            return "xauth setup failed: the envelope has no pinned slot authority"
        try:
            root_fd = self._ownership.root_fd("runtime_dir")
        except SlotIdentityRefused as exc:
            return f"xauth setup failed: {exc}"
        try:
            scratch, scratch_identity = self._private_scratch()
        except ConfinementRefused as exc:
            return f"xauth setup failed: {exc}"
        cookie = secrets.token_hex(16)
        detail: Optional[str] = None
        try:
            source = scratch / "Xauthority"
            try:
                result = self._runner(
                    ["xauth", "-f", str(source), "add", self._spec.display, ".", cookie],
                    env=self._host_tool_env(),
                    timeout=5.0,
                    pass_fds=(),
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                detail = f"xauth setup failed: {exc}"
            else:
                if result.returncode != 0:
                    detail = f"xauth setup failed with code {result.returncode}"
                else:
                    data = self._read_scratch_credential(source)
                    if data is None:
                        detail = "xauth setup failed: xauth produced no readable credential"
                    else:
                        detail = self._install_credential_at(root_fd, data)
        finally:
            cleanup = self._discard_scratch(scratch, scratch_identity)
        if cleanup is not None:
            detail = cleanup if detail is None else f"{detail}; {cleanup}"
        return detail

    def _private_scratch(self) -> Tuple[Path, Tuple[int, int]]:
        """A private scratch directory outside every payload grant, and its inode.

        The payload cannot create, rename or replace anything inside it, so a
        host tool writing there cannot be steered at another owner's tree.
        """
        workspace = Path(__file__).resolve().parents[2]
        guards: List[Path] = [workspace]
        if self._ownership is not None:
            guards.append(self._ownership.slot_root)
            guards.extend(self._ownership.roots().values())
        try:
            guards.extend(protected_homes())
        except ConfinementRefused as exc:
            raise ConfinementRefused(str(exc)) from exc
        base = "/var/tmp" if any(_within(Path("/tmp"), guard) for guard in guards) else "/tmp"
        try:
            path = Path(tempfile.mkdtemp(prefix="vtcu-xauth-", dir=base))
        except OSError as exc:
            raise ConfinementRefused(
                f"the private credential scratch directory cannot be created: {exc}"
            ) from exc
        st = os.lstat(path)
        if any(_within(path, guard) for guard in guards) or not stat.S_ISDIR(st.st_mode):
            self._discard_scratch(path, (st.st_dev, st.st_ino))
            raise ConfinementRefused("the private credential scratch directory is not usable")
        return path, (st.st_dev, st.st_ino)

    @staticmethod
    def _discard_scratch(path: Path, identity: Tuple[int, int]) -> Optional[str]:
        """Remove the scratch directory this call created, never a replacement.

        Only the entries this call could have produced are unlinked (without
        following a symlink) — the credential and xauth's own temporary and
        lock files, which a timed-out or crashed ``xauth`` leaves behind — and
        only the directory whose inode was recorded is removed; a path that
        now names something else is left alone.  The cleanup is path-based on
        purpose (the directory is this call's own private ``mkdtemp``) and a
        failure is reported as the returned error, never swallowed.
        """
        try:
            st = os.lstat(path)
        except OSError as exc:
            return f"the private credential scratch {path} cannot be observed: {exc.strerror or exc}"
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != identity:
            return (
                f"the private credential scratch {path} is no longer the directory this "
                "call created; it was not removed"
            )
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError as exc:
            return f"the private credential scratch {path} cannot be opened: {exc.strerror or exc}"
        error: Optional[str] = None
        try:
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) != identity:
                return (
                    f"the private credential scratch {path} is no longer the directory this "
                    "call created; it was not removed"
                )
            for name in ("Xauthority", "Xauthority-c", "Xauthority-l", "Xauthority-n"):
                try:
                    os.unlink(name, dir_fd=fd)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    if error is None:
                        error = f"{path}/{name} cannot be removed: {exc.strerror or exc}"
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.rmdir(path)
        except OSError as exc:
            rmdir_error = f"the private credential scratch {path} could not be removed: {exc.strerror or exc}"
            return rmdir_error if error is None else f"{error}; {rmdir_error}"
        return error

    @staticmethod
    def _read_scratch_credential(path: Path) -> Optional[bytes]:
        """The bytes ``xauth`` wrote, read without following anything."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != os.getuid()
                or st.st_nlink != 1
                or not 1 <= st.st_size <= 8192
            ):
                return None
            data = b""
            while len(data) < st.st_size:
                chunk = os.read(fd, st.st_size - len(data))
                if not chunk:
                    break
                data += chunk
            return data or None
        except OSError:
            return None
        finally:
            os.close(fd)

    def _install_credential_at(self, root_fd: int, data: bytes) -> Optional[str]:
        """Install the credential in the runtime's writable content directory.

        Outside a cell that directory is the runtime root, and this process
        creates the file in it relative to the authority's descriptor.  In a
        cell it is the granted ``run`` child, which this process may identify
        but not write into (it holds no per-slot group): the same
        create-write-verify-rename-install sequence runs in the slot-content
        executor, whose answer carries the installed file's identity.
        """
        if not _cell_required():
            return self._install_credential(root_fd, data)
        answer = self._slot_content(
            "install", grant=_RUN_GRANT, name="Xauthority",
            data=data.hex(), nonce=secrets.token_hex(8),
        )
        if not answer.get("ok"):
            return f"xauth setup failed: {answer.get('error') or 'the credential could not be installed'}"
        identity = answer.get("identity")
        if (
            not isinstance(identity, list)
            or len(identity) != 4
            or not all(isinstance(item, int) for item in identity)
        ):
            return "xauth setup failed: the installed credential has no identity"
        return None

    def _install_credential(self, root_fd: int, data: bytes) -> Optional[str]:
        """Install the credential bytes as ``Xauthority`` in the runtime root."""
        temp = f"Xauthority.tmp-{secrets.token_hex(8)}"
        try:
            fd = open_at(root_fd, temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except SlotIdentityRefused as exc:
            return f"xauth setup failed: {exc}"
        try:
            created = os.fstat(fd)
            written = 0
            while written < len(data):
                written += os.write(fd, data[written:])
        except OSError as exc:
            # Closed once, by the ``finally`` below: a second close of this
            # number could close whatever another thread opened on it since.
            self._discard_at(root_fd, temp)
            return f"xauth setup failed: the credential could not be written: {exc.strerror or exc}"
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            seen = stat_at(root_fd, temp)
        except SlotIdentityRefused as exc:
            self._discard_at(root_fd, temp)
            return f"xauth setup failed: {exc}"
        if (
            seen is None
            or not stat.S_ISREG(seen.st_mode)
            or (seen.st_dev, seen.st_ino) != (created.st_dev, created.st_ino)
            or seen.st_nlink != 1
            or seen.st_uid != os.getuid()
            or seen.st_mode & 0o077
        ):
            self._discard_at(root_fd, temp)
            return "xauth setup failed: the credential file is not the one this envelope created"
        try:
            os.rename(temp, "Xauthority", src_dir_fd=root_fd, dst_dir_fd=root_fd)
        except OSError as exc:
            self._discard_at(root_fd, temp)
            return f"xauth setup failed: the credential could not be installed: {exc.strerror or exc}"
        try:
            installed = stat_at(root_fd, "Xauthority")
        except SlotIdentityRefused as exc:
            return f"xauth setup failed: {exc}"
        if (
            installed is None
            or not stat.S_ISREG(installed.st_mode)
            or (installed.st_dev, installed.st_ino) != (created.st_dev, created.st_ino)
        ):
            return "xauth setup failed: the installed credential is not the one this envelope created"
        return None

    @staticmethod
    def _discard_at(directory_fd: int, name: str) -> None:
        """Remove one entry this call created, never following anything."""
        try:
            os.unlink(name, dir_fd=directory_fd)
        except OSError:
            pass

    def _warm_font_cache(self) -> Dict[str, Any]:
        """Rebuild the slot-local fontconfig cache inside the real sandbox.

        ``fc-cache -f`` runs through the same sandbox construction as every
        payload and writes only into this worker's own read-write slot — the
        warm is grant-free: no host-side write into payload-writable space,
        no extra mount.  The warm and its ``fc-cache`` child run with
        purpose-built environments (no host value is inherited); when the
        warm succeeds the produced ``fonts.conf`` is selected for the whole
        envelope via ``_envelope_env``; any other outcome is reported here
        and leaves the envelope's environment and readiness untouched —
        without restoring any host fontconfig setting.  The next
        ``start()`` rebuilds the cache from scratch, so no envelope inherits
        a previous one's cache.
        """
        cache_dir = self._frozen_roots()["cache_dir"] / _FONTCONFIG_DIRNAME
        fonts_conf = cache_dir / "fonts.conf"
        result: Dict[str, Any] = {"fontconfig_file": str(fonts_conf), "cache_dir": str(cache_dir)}
        if _which_tool("fc-cache") is None:
            return {"state": "unavailable", "detail": "fc-cache not found on this host"}
        interpreter = os.path.realpath(sys.executable) if sys.executable else ""
        argv = [
            interpreter, "-I", "-S", "-c", _FONTCONFIG_WARM,
            json.dumps({
                "dir": str(cache_dir),
                "conf": _fontconfig_conf(cache_dir / "cache"),
                "timeout": _FONTCONFIG_WARM_TIMEOUT_S,
                "fc_env": self._fc_cache_env(fonts_conf),
                "cell": _cell_required(),
            }),
        ]
        try:
            command = self._sandbox_command(argv, launch_class="M2")
        except ConfinementRefused as exc:
            return {**result, "state": "failed", "detail": f"font cache warm did not run: {exc}"}
        try:
            warm_fds = self._launch_fds(command)
        except ConfinementRefused as exc:
            command.close()
            return {**result, "state": "failed", "detail": f"font cache warm did not run: {exc}"}
        try:
            completed = self._runner(
                command,
                env=self._warm_env(),
                timeout=_FONTCONFIG_WARM_TIMEOUT_S + 30.0,
                pass_fds=warm_fds,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {**result, "state": "failed", "detail": f"font cache warm did not run: {exc}"}
        finally:
            command.close()
        verdict = parse_probe_verdict(completed.stdout)
        if (
            verdict is not None
            and not verdict.get("error")
            and verdict.get("returncode") == 0
            and isinstance(verdict.get("cache_files"), int)
            and not isinstance(verdict.get("cache_files"), bool)
            and verdict["cache_files"] >= 1
        ):
            # A host-computed path: the sandbox sees the slot at the same path.
            self._fontconfig_file = str(fonts_conf)
            warmed = {**result, "state": "warmed"}
            for key in ("returncode", "cache_files", "elapsed_ms"):
                if key in verdict:
                    warmed[key] = verdict[key]
            return warmed
        if verdict is None:
            stderr = (getattr(completed, "stderr", "") or "").strip().splitlines()
            detail = "font cache warm produced no verdict"
            if stderr:
                detail += f"; stderr: {stderr[-1]}"
            return {**result, "state": "failed", "detail": detail}
        detail = verdict.get("error")
        if not detail:
            code = verdict.get("returncode")
            if code != 0:
                detail = f"fc-cache exited {code}" if code is not None else "fc-cache did not run"
            else:
                detail = "no cache files written"
        stderr_tail = (verdict.get("stderr_tail") or "").strip().splitlines()
        if stderr_tail:
            detail += f"; stderr: {stderr_tail[-1]}"
        return {**result, "state": "failed", "detail": detail}

    def domain(self) -> WorkerDomain:
        """This worker's declared domain as it resolves now, or ``ConfinementRefused``.

        The pool preflight's descriptors are registered in this runtime's
        custody under ``_command_lock``: a preflight an interruption cut short
        is released before the next probe, never lost.
        """
        with self._command_lock:
            self._release_leftover_probes()
            return worker_domain(self._spec, pool=self._pool, siblings=self._siblings, custody=self._custody)

    def confinement_refusal(self) -> Optional[str]:
        """Why a payload launched now would be refused, or ``None``.

        Re-plans from the declaration and the live mount table and checks the
        slot against the one ``start()`` proved, launching nothing — so a
        holder of a started envelope (the supervisor, before it issues a
        lease) can tell that the envelope's proof no longer describes it.
        """
        try:
            self._current_plan()
        except ConfinementRefused as exc:
            return f"filesystem confinement refused: {exc}"
        return None

    def _confinement_plan(self, *, preflight: bool = False) -> ConfinementPlan:
        """This worker's filesystem confinement on this host, or a refusal.

        ``preflight=True`` validates the declaration and the grants without
        touching the host: it is what ``start()`` asks before anything is
        created, and it therefore pins nothing and opens nothing.  Every other
        call binds the plan to this runtime's slot authority: the plan's slot
        and pool must be the frozen declaration, every pinned path (slot,
        roots, X11 interface) must still be the recorded inode, and each
        authority-bearing mount source becomes a verified descriptor instead of
        a pathname.
        """
        try:
            with self._command_lock:
                self._release_leftover_probes()
                plan = plan_worker_confinement(
                    self._spec, self.domain(), custody=self._custody,
                    ownership=self._ownership if _cell_required() else None,
                )
        except SlotIdentityRefused as exc:
            raise ConfinementRefused(str(exc)) from exc
        # Keep the second, empty overlay layer outside every payload grant.
        # Allocation happens only after declaration and layout validation.
        granted = (plan.workspace_root, plan.slot_root, *plan.readonly_skeletons,
                   *(path for _, path in plan.rules))
        layer = self._readonly_layer_dir(granted)
        plan = replace(plan, readonly_layer=layer)
        if preflight:
            return plan
        try:
            ownership = self._require_ownership()
        except SlotIdentityRefused as exc:
            raise ConfinementRefused(str(exc)) from exc
        return self._bind_plan(plan, ownership)

    def _readonly_layer_dir(self, granted: Sequence[Path]) -> Path:
        """The private, empty overlay layer, created once and pinned by inode.

        The layer is this runtime's own scratch directory (it deliberately
        holds nothing), so it is created with ``mkdtemp`` and its identity is
        recorded.  It is never re-created and never cleaned recursively: at
        teardown only the empty directory this runtime created is removed, and
        only while the path still names that inode.
        """
        if self._readonly_layer is None:
            base = "/var/tmp" if any(_within(Path("/tmp"), grant) for grant in granted) else "/tmp"
            try:
                path = Path(tempfile.mkdtemp(prefix="vtcu-ro-layer-", dir=base))
            except OSError as exc:
                raise ConfinementRefused(
                    f"the private read-only import layer cannot be created: {exc}"
                ) from exc
            st = os.lstat(path)
            if not stat.S_ISDIR(st.st_mode):
                raise ConfinementRefused("the private read-only import layer is not a directory")
            self._readonly_layer = path
            self._readonly_layer_identity = (st.st_dev, st.st_ino)
        layer = self._readonly_layer
        if any(_within(layer, grant) for grant in granted):
            raise ConfinementRefused("the private read-only import layer overlaps a payload grant")
        try:
            st = os.lstat(layer)
        except OSError as exc:
            raise ConfinementRefused(f"the private read-only import layer is unavailable: {exc}") from exc
        if (
            not stat.S_ISDIR(st.st_mode)
            or (st.st_dev, st.st_ino) != self._readonly_layer_identity
        ):
            raise ConfinementRefused(
                "the private read-only import layer is no longer the directory this runtime created"
            )
        try:
            if any(layer.iterdir()):
                raise ConfinementRefused("the private read-only import layer is not empty")
        except OSError as exc:
            raise ConfinementRefused(f"the private read-only import layer is unavailable: {exc}") from exc
        return layer

    def _retire_readonly_layer(self, errors: List[str]) -> None:
        """Remove the empty layer this runtime created, never a replacement.

        An overlay lower layer is empty by construction, so teardown is a
        single ``rmdir`` — no recursive deletion, and nothing at all when the
        path no longer names the pinned inode (a swapped directory or symlink
        belongs to someone else and is left untouched, with the refusal
        recorded).
        """
        layer, identity = self._readonly_layer, self._readonly_layer_identity
        if layer is None or identity is None:
            return
        try:
            st = os.lstat(layer)
        except OSError:
            return
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != identity:
            errors.append(
                f"readonly layer cleanup error: {layer} is no longer the directory this "
                "runtime created; it was not removed"
            )
            return
        try:
            os.rmdir(layer)
        except OSError as exc:
            errors.append(f"readonly layer cleanup error: {exc.strerror or exc}")

    def _cell_launch_refusal(self) -> Optional[str]:
        """Why no sandbox command of this runtime may be built, or ``None``.

        L6 secure cell only: the admitted namespace-init owner is required,
        and the launch must be the real gated path (no injected stand-in
        runner/popen/bus, no disabled birth gate).  Outside a cell both
        answers are ``None``.
        """
        refusal = _cell_owner_refusal(namespace_init=True)
        if refusal is not None:
            return f"{CELL_REFUSED}{refusal}"
        if self._injected_launch and _cell_required():
            return (
                f"{CELL_REFUSED}an injected launch seam (stand-in runner/popen/bus or a disabled"
                " birth gate) is not a supported secure-cell launch"
            )
        return None

    def _command_for(
        self, plan: ConfinementPlan, inner: Sequence[str], *, x11_server: bool = False, daemon: bool = False,
        launch_class: str = "",
    ) -> PayloadCommand:
        """One sandbox argv plus the descriptors it owns and must inherit.

        Every authority-bearing mount source is opened here, verified against
        its pinned inode and handed to the command; the command closes them.
        The single ``--sync-fd`` descriptor comes from the authority's
        ``dup_sync_fd()`` — a caller-owned duplicate of the sandbox-lifetime
        lock, a regular file in the pool's identity metadata keyed by the
        slot's pinned identity, taken and checked atomically under the
        authority's own lock.  It is never a directory descriptor and never
        one of the mount descriptors, so a sandbox keeps the slot locked for
        its whole lifetime without the payload ever seeing a descriptor (or
        an open path out of the sandbox).  An authority that is closed,
        latched, or has no lifetime lock yet refuses, and that refusal
        propagates: there is no silent launch-without-the-lock fallback.
        Every command descriptor is relocated to fd 3 or higher, so a host
        with closed stdio cannot see a launcher's own stdio setup overwrite
        one.

        A gating runtime (global R1) also builds the command's birth gate here,
        after the lifetime duplicate: the sandbox-side info and gate
        descriptors join the command's custody, ``pass_fds`` and argv
        (``--info-fd``/``--block-fd``), the owner-side ends and the future
        init pidfd live in the gate's own custody root under this runtime's,
        and the gate is registered with this runtime once the command exists.
        A host that cannot gate refuses every sandbox.
        """
        # Every M1-M8 command is built here, so the secure cell's condition is
        # asked again at the one place a sandbox actually exists - a runtime
        # started before the cell profile appeared (or with injected seams)
        # cannot build a command afterwards.
        cell_refusal = self._cell_launch_refusal()
        if cell_refusal is not None:
            raise ConfinementRefused(f"{IDENTITY_REFUSED}{cell_refusal}; no sandbox is built")
        if self._ownership is None:
            raise ConfinementRefused(
                f"{IDENTITY_REFUSED}no slot authority is pinned; no sandbox is built"
            )
        if not any(kind == "rw" and path == plan.slot_root for kind, path in plan.rules):
            raise ConfinementRefused(
                f"{IDENTITY_REFUSED}the plan grants no writable own slot; no sandbox is built"
            )
        # Host and interpreter admission belongs to building a sandbox, not to this runtime's
        # configuration: a runtime that does not gate its births, or was given its own launchers, is admitted
        # exactly as a gating one is, before a descriptor of the command or a process of the sandbox exists.
        missing = _birth_unsupported() or _bwrap_refusal()
        if missing is not None:
            raise ConfinementRefused(f"{IDENTITY_REFUSED}{missing}; no sandbox is built")
        with self._command_lock:
            # A duplicate of the slot's lock whose close is uncertain may still
            # hold it: no command, duplicate or sandbox is built after it.
            doubt = self._doubt_detail()
            if doubt is not None:
                raise ConfinementRefused(doubt)
            try:
                identity = self._ownership.verify()
                slot_pin = identity.pinned(SLOT_PIN)
                x11_pin = identity.pinned(X11_PIN)
                if slot_pin is None:
                    raise SlotIdentityRefused(
                        f"{IDENTITY_REFUSED}the own slot {plan.slot_root} has no pinned identity"
                    )
                # Every descriptor of this command is registered here before it
                # is opened; the root hangs off the runtime's, so an assembly
                # that never returns leaves nothing unaccounted.
                custody = self._custody.child("payload command")
                admitted = custody.admit()
                fds: List[int] = []
                expected: Dict[int, Tuple[int, int]] = {}
                try:
                    # A record-sourced pin is opened by its durable identity
                    # (filesystem id + inode + generation), never by the record's
                    # raw device number: a reboot may renumber the device, and the
                    # mounted inode's live identity is what the sandbox and the
                    # probe must compare against.
                    if _cell_required():
                        # Cell: the authority holds the broker-granted descriptor for the slot (the owner
                        # holds no per-slot group, so the pathname would be refused at the traverse).  The
                        # command gets its own copy at 3 or above, in this command's custody.
                        slot_fd = self._ownership.dup_dir_fd(SLOT_PIN, custody)
                    else:
                        slot_fd = _relocate_entry(
                            custody, open_pinned_entry(custody, slot_pin, label=f"slot {slot_pin.path}"),
                        ).fd
                    fds.append(slot_fd)
                    slot_identity = descriptor_identity(slot_fd)
                    expected[slot_fd] = slot_identity
                    mounts: List[FdMount] = [
                        FdMount("bind", slot_fd, str(plan.slot_root), *slot_identity),
                    ]
                    # Read-only grants (system files and imported directories) are
                    # not slot resources and carry no write authority; they keep
                    # the allow-list's pathname binds and post-mount source proof.
                    # Only the writable slot and the X11 interface are
                    # descriptor-bound.
                    if plan.x11_socket is not None:
                        if x11_pin is None:
                            raise SlotIdentityRefused(
                                f"{IDENTITY_REFUSED}the worker's X11 interface has no pinned identity"
                            )
                        if _cell_required():
                            x11_fd = self._ownership.dup_dir_fd(X11_PIN, custody)
                        else:
                            x11_fd = _relocate_entry(
                                custody,
                                open_pinned_entry(custody, x11_pin, label=f"X11 interface {x11_pin.path}"),
                            ).fd
                        fds.append(x11_fd)
                        x11_identity = descriptor_identity(x11_fd)
                        expected[x11_fd] = x11_identity
                        mounts.append(
                            FdMount("x11", x11_fd, "/tmp/.X11-unix", *x11_identity)
                        )
                    # The one sandbox-lifetime descriptor.  dup_sync_fd() refuses
                    # when the authority is closed, latched, or holds no lifetime
                    # lock yet; a sandbox that cannot carry the lock must not run.
                    # It is taken at fd 3 or above, straight into this custody.
                    sync_fd, sync_identity = self._ownership.dup_sync_fd(custody)
                    fds.append(sync_fd)
                    expected[sync_fd] = sync_identity
                    # The birth gate (global R1): built last, so a refusal above
                    # never leaves a gate behind; its sandbox side is command
                    # custody like every other descriptor here.
                    gate: Optional[SandboxGate] = None
                    if self._birth_gate:
                        if daemon:
                            # The hold shell, looked for in the sandbox this very command builds (its mount
                            # table), before a gate or any process of the daemon exists.
                            absent = held_daemon_plan_refusal(self._bwrap_argv(
                                replace(plan, fd_mounts=tuple(mounts)), (), x11_server=x11_server, sync_fd=sync_fd))
                            if absent is not None:
                                raise SlotIdentityRefused(f"{IDENTITY_REFUSED}{absent}; no sandbox is built")
                        label = f"{os.path.basename(str(inner[0])) if inner else 'sandbox'} ({self._spec.slot_id})"
                        try:
                            gate = SandboxGate(command_custody=custody, owner_custody=self._custody, label=label,
                                               held=daemon,
                                               daemon_comm=os.path.basename(str(inner[0]))[:15] if daemon and inner
                                               else "",
                                               release_fence=self._fence_release,
                                               creation_fence=self._fence_creation)
                        except OSError as exc:
                            raise SlotIdentityRefused(
                                f"{IDENTITY_REFUSED}the sandbox's birth gate cannot be built ({exc}); nothing was launched"
                            ) from exc
                        fds.extend(gate.pass_fds)
                        expected.update(gate.expected())
                    # Ownership transfers only when the complete command returns.
                    # Assembly and construction failures still belong to this scope.
                    bound = replace(plan, fd_mounts=tuple(mounts))
                    if gate is None:
                        argv = self._bwrap_argv(bound, inner, x11_server=x11_server, sync_fd=sync_fd)
                    else:
                        # An envelope daemon starts with its hold: only its daemon-mode launcher releases it.
                        program = held_daemon_argv(inner) if gate.held else inner
                        argv = self._bwrap_argv(bound, program, x11_server=x11_server, sync_fd=sync_fd, birth=gate)
                    command = PayloadCommand(
                        argv, custody=custody, pass_fds=tuple(fds), expected=expected,
                        on_release=self._command_released, birth=gate, slot_id=self._spec.slot_id,
                    )
                    if gate is not None:
                        self._gates.append(gate)
                    self._record_launch(launch_class, gate)
                    return command
                except BaseException as failure:
                    # The construction failure keeps its precedence over its cleanup's exception unless that is
                    # an interruption and the failure an ordinary one (an original interruption keeps its
                    # precedence over a later cleanup interruption).  The winner is re-raised as it is -
                    # never ``from`` the other, whose cause, context, suppression and notes stay as they were -
                    # and both are kept by the command's root with its entries (its admission's ``prevailing``).  The
                    # root is retired only by a release that completed: what an interrupted or failed one left
                    # stays in the runtime's custody, registered or uncertain, beside that contest.
                    try:
                        _release_command_custody(custody)
                        custody.retire()
                    except BaseException as cleanup:
                        if admitted.prevailing(failure, cleanup, *custody.entries) is cleanup:
                            raise
                    raise
            except SlotIdentityRefused as exc:
                raise ConfinementRefused(str(exc)) from exc

    def _current_plan(self) -> ConfinementPlan:
        """The plan a payload launched now runs under, or ``ConfinementRefused``.

        The plan is rebuilt for every payload, so a slot that moved since
        ``start()`` proved it (a mutated spec, a directory swapped for a
        symlink) would otherwise be confined somewhere its proof never looked.
        The pinned identities are re-checked here — the last moment before a
        sandbox is built — and the X11 socket this envelope proved is not
        substituted.
        """
        plan = self._confinement_plan()
        if self._proven_slot_root is not None and plan.slot_root != self._proven_slot_root:
            raise ConfinementRefused(
                f"the worker's slot is now {plan.slot_root}; start() proved its confinement at {self._proven_slot_root}"
            )
        self._verify_display_socket()
        return plan

    def _bind_plan(self, plan: ConfinementPlan, ownership: SlotOwnership) -> ConfinementPlan:
        """Attach the pinned identity to a validated plan.

        The declaration is frozen in the authority: a plan built from a spec
        that now resolves somewhere else is refused rather than mounted, and
        the plan's slot, pool and roots must be the ones the record pins.  The
        mount descriptors themselves are opened per command (``_command_for``)
        and live exactly as long as that command.
        """
        if plan.slot_root != ownership.slot_root or plan.pool_root != ownership.pool_root:
            raise ConfinementRefused(
                f"{IDENTITY_REFUSED}the declaration now resolves to slot {plan.slot_root} in pool "
                f"{plan.pool_root}; this authority froze {ownership.slot_root} in "
                f"{ownership.pool_root}"
            )
        try:
            identity = ownership.verify()
            ownership.verify_declaration(self._spec)
            checks: List[Tuple[str, int, int]] = []
            slot_pin = identity.pinned(SLOT_PIN)
            if slot_pin is None:
                raise SlotIdentityRefused(
                    f"{IDENTITY_REFUSED}the slot {ownership.slot_root} has no pinned identity"
                )
            checks.append((str(plan.slot_root), *self._pin_identity(slot_pin)))
            if plan.x11_socket is not None:
                x11_pin = identity.pinned(X11_PIN)
                if x11_pin is None:
                    raise SlotIdentityRefused(
                        f"{IDENTITY_REFUSED}the worker's X11 interface has no pinned identity"
                    )
                if self._display_socket is not None and plan.x11_socket != self._display_socket:
                    raise SlotIdentityRefused(
                        f"{IDENTITY_REFUSED}the worker's X11 socket is now {plan.x11_socket}, "
                        f"not the pinned {self._display_socket}"
                    )
                if Path(x11_pin.path) != plan.x11_socket.parent:
                    raise SlotIdentityRefused(
                        f"{IDENTITY_REFUSED}the worker's X11 directory is now "
                        f"{plan.x11_socket.parent}, not the pinned {x11_pin.path}"
                    )
                checks.append(("/tmp/.X11-unix", *self._pin_identity(x11_pin)))
            for root_name, root_path in ownership.roots().items():
                pinned = identity.pinned(root_name)
                if pinned is None:
                    raise SlotIdentityRefused(
                        f"{IDENTITY_REFUSED}root {root_name} ({root_path}) has no pinned identity"
                    )
                checks.append((str(root_path), *self._pin_identity(pinned)))
        except SlotIdentityRefused as exc:
            raise ConfinementRefused(str(exc)) from exc
        return replace(plan, identity_checks=tuple(checks))

    @staticmethod
    def _bwrap_argv(
        plan: ConfinementPlan,
        inner: Sequence[str],
        *,
        x11_server: bool = False,
        sync_fd: int,
        birth: Optional[SandboxGate] = None,
    ) -> List[str]:
        """The one bubblewrap command shape every payload and the probe run in.

        ``--sync-fd`` hands bubblewrap the command's sandbox-lifetime lock
        descriptor: its sandbox init holds it for the sandbox's lifetime and
        does not pass it to the payload, so the slot stays owned while the
        sandbox runs and is released only when it exits.  Every command is
        built with one; there is no launch without it.  A birth gate adds
        ``--info-fd`` (the launcher publishes its sandbox init there) and
        ``--block-fd`` (the init waits there, before it forks the command,
        until its owner releases it).
        """
        return [
            "bwrap",
            "--die-with-parent", "--new-session",
            "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net",
            "--cap-drop", "ALL",
            "--tmpfs", "/",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/dev/shm",
            "--tmpfs", "/tmp", "--tmpfs", "/run", "--dir", "/sys",
            *plan.bwrap_mount_args(x11_server=x11_server),
            "--sync-fd", str(sync_fd),
            *(birth.argv() if birth is not None else ()),
            "--chdir", str(plan.workspace_root),
            "--", *inner,
        ]

    def _sandbox_command(
        self, inner: Sequence[str], *, x11_server: bool = False, daemon: bool = False, launch_class: str = "",
    ) -> PayloadCommand:
        """Wrap a payload in an enforceable mount/PID/IPC namespace.

        Raises ``ConfinementRefused`` when this layout cannot be confined, when
        the worker's slot is no longer the one ``start()`` proved, or when a
        pinned identity was substituted.  ``daemon`` marks an envelope daemon
        (held until its init pins it, so its own wait status is observable),
        ``launch_class`` is the class the command is published under.
        """
        cell_refusal = self._cell_launch_refusal()
        if cell_refusal is not None:
            raise ConfinementRefused(f"{IDENTITY_REFUSED}{cell_refusal}; no sandbox is built")
        return self._command_for(self._current_plan(), inner, x11_server=x11_server, daemon=daemon,
                                 launch_class=launch_class)

    def _record_launch(self, launch_class: str, gate: Optional[SandboxGate]) -> None:
        """Count one built command of ``launch_class`` and keep the bounded tail of that class's gates."""
        key = launch_class or "unclassified"
        self._launch_counts[key] = self._launch_counts.get(key, 0) + 1
        if gate is not None:
            tail = self._launch_gates.setdefault(key, [])
            tail.append(gate)
            del tail[:-_MEMBERSHIP_TAIL]

    def _prove_confinement(self) -> Optional[str]:
        """Observe the filesystem boundary from inside the real namespace.

        ``isolation_proven`` is never inferred from tool presence: a probe
        launched through the same command construction as every payload
        must find each protected tree unreachable at every path a mount
        would show it, the workspace read-only and the own slot writable.
        Returns ``None`` when proven, else the refusal detail.
        """
        try:
            plan = self._confinement_plan()
        except ConfinementRefused as exc:
            return f"filesystem confinement refused: {exc}"
        interpreter = os.path.realpath(sys.executable) if sys.executable else ""
        if not interpreter:
            return "filesystem confinement unproven: no interpreter for the namespace probe"
        try:
            command = self._command_for(plan, [
                interpreter, "-I", "-S", "-c", _CONFINEMENT_PROBE, json.dumps(plan.probe_spec()),
            ], launch_class="M1")
        except ConfinementRefused as exc:
            return f"filesystem confinement refused: {exc}"
        env = self._probe_env()
        try:
            probe_fds = self._launch_fds(command)
        except ConfinementRefused as exc:
            command.close()
            return f"filesystem confinement refused: {exc}"
        try:
            result = self._runner(
                command, env=env, timeout=30.0, pass_fds=probe_fds,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"filesystem confinement unproven: namespace probe did not run: {exc}"
        finally:
            command.close()
        verdict = parse_probe_verdict(result.stdout)
        if (
            result.returncode == 0
            and verdict is not None
            and verdict.get("proven") is True
            and not verdict.get("failures")
        ):
            self._proven_slot_root = plan.slot_root
            return None
        failures = (verdict or {}).get("failures") or []
        if failures:
            return "filesystem confinement unproven: " + "; ".join(str(item) for item in failures[:5])
        stderr = (result.stderr or "").strip().splitlines()
        tail = f": {stderr[-1]}" if stderr else ""
        return f"filesystem confinement unproven: namespace probe exited {result.returncode}{tail}"

    def _start_bus_daemon(self) -> Optional[bool]:
        """Launch a persistent ``dbus-daemon --session`` for this slot, its daemon pinned before it runs.

        Returns ``True`` once launched (its keeper installed, its sandbox admitted or its admission failure kept),
        ``False`` when it could not be launched (``_bus_launch_failure`` says why), or ``None`` when a stop or revoke
        had already begun (nothing launched).  The daemon and its activated services run inside the same
        confinement as payloads. Its pathname socket is in the slot's runtime dir, so separately confined payloads
        can join without sharing host /tmp or the host network namespace. ``stop`` reaps the daemon's envelope.  Its
        address line is read by the bus phase (``_read_bus_address``), within a bound, never here.
        """
        if not _which_tool("dbus-daemon"):
            return self._bus_not_launched("dbus-daemon is not available on the system tool path")
        env = self._envelope_env()
        if self._ownership is None:
            return self._bus_not_launched("no slot authority holds the bus socket's directory")
        try:
            runtime_fd = self._ownership.root_fd("runtime_dir")
        except SlotIdentityRefused as exc:
            return self._bus_not_launched(f"the bus socket's directory moved ({exc})")
        bus_socket = self._runtime_content_path() / "session-bus"
        self._bus_socket_path = str(bus_socket)
        if _cell_required():
            # The socket lives in the granted `run` child.  Its directory is held as a descriptor, but this
            # process may not look inside it; the stale-socket check and its removal run in the slot-content
            # executor, which removes only a socket and only this envelope's own inode.
            answer = self._slot_content("stat", grant=_RUN_GRANT, name=bus_socket.name)
            if not answer.get("ok"):
                return self._bus_not_launched(
                    f"the bus socket's directory cannot be inspected ({answer.get('error')})")
            entry = answer.get("entry")
            if entry is not None:
                if entry.get("kind") != "socket":
                    return self._bus_not_launched(
                        f"{bus_socket} is not a socket; it was not removed and no bus launched")
                removed = self._slot_content(
                    "unlink", grant=_RUN_GRANT, name=bus_socket.name,
                    dev=entry.get("dev"), ino=entry.get("ino"),
                )
                if not removed.get("ok") or not removed.get("removed"):
                    reason = removed.get("reason") or removed.get("error") or "unknown reason"
                    return self._bus_not_launched(f"a stale bus socket could not be removed ({reason})")
        else:
            try:
                seen = stat_at(runtime_fd, bus_socket.name)
            except SlotIdentityRefused as exc:
                return self._bus_not_launched(f"the bus socket's directory moved ({exc})")
            if seen is not None:
                # Remove only this envelope's own socket file, and only one: a
                # symlink or a directory planted at that name is never followed or
                # recursed into.
                if stat.S_ISSOCK(seen.st_mode):
                    try:
                        os.unlink(bus_socket.name, dir_fd=runtime_fd)
                    except OSError as exc:
                        return self._bus_not_launched(f"a stale bus socket could not be removed ({exc})")
                else:
                    return self._bus_not_launched(
                        f"{bus_socket} is not a socket; it was not removed and no bus launched")
        try:
            command = self._sandbox_command([
                "dbus-daemon", "--session", "--nofork", "--print-address=1",
                f"--address=unix:path={bus_socket}",
            ], daemon=True, launch_class="M8")
        except ConfinementRefused as exc:
            return self._bus_not_launched(f"filesystem confinement refused: {exc}")
        try:
            bus_fds = self._launch_fds(command)
        except ConfinementRefused as exc:
            command.close()
            return self._bus_not_launched(f"filesystem confinement refused: {exc}")
        try:
            handle = self._spawn_keeper(
                "bus", command, env, pass_fds=bus_fds,
            )
        finally:
            command.close()
        if handle is None:
            return None
        return True

    def _bus_not_launched(self, why: str) -> bool:
        """Record why the supervisor-held bus was not launched; ``False`` for ``_start_bus_daemon``."""
        self._bus_launch_failure = why
        return False

    def _read_bus_address(self, timeout: float) -> str:
        """The launched bus's address line within ``timeout`` (``""`` when none arrives, or it was never released)."""
        handle = self._busd
        if handle is None or "bus" in self._birth_failures:
            return ""  # never released: no daemon of it runs, and its contained launch writes no address
        stream = getattr(handle, "stdout", None)
        if stream is None:
            return ""
        return self._read_address_line(stream, timeout)

    @staticmethod
    def _read_address_line(stream: Any, timeout: float) -> str:
        """One line from the bus keeper's stdout within ``timeout`` (``""`` on end of file, deadline or close).

        Reads go through the stream's buffered reader, whose lock its ``close()`` also takes, never through a
        raw descriptor number: a stop() that closes the pipe (``_reap_keeper``) while start() reads it ends the
        read with ``""`` instead of leaving it on a number the close freed for reuse.
        """
        raw = getattr(stream, "buffer", stream)
        try:
            raw.fileno()
            real = hasattr(raw, "read1")
        except (AttributeError, OSError, ValueError):
            real = False
        if not real:
            if getattr(stream, "closed", False):
                return ""  # closed by a teardown that began before the read
            try:
                return stream.readline().strip()  # an injected stand-in stream: read it as it is
            except (OSError, ValueError):
                return ""
        deadline = time.monotonic() + timeout
        line = b""
        while not line.endswith(b"\n") and len(line) < 4096:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return ""
            try:
                readable, _w, _x = select.select([raw], [], [], remaining)
                if not readable:
                    return ""
                # With nothing buffered, read1(n) is one raw read of at most n bytes: nothing is left behind it.
                chunk = raw.read1(4096 - len(line))
            except (OSError, ValueError):
                return ""  # closed by a teardown that began during the read, or unreadable
            if not chunk:
                break
            line += chunk
        return line.decode("utf-8", "replace").strip() if line.endswith(b"\n") else ""

    def _bus_failure_detail(self, *, launched: bool = True) -> str:
        """Why the supervisor-held bus was not launched or printed no address: the identity that died, or why."""
        if not launched:
            return self._bus_launch_failure or "the session bus daemon could not be launched"
        failure = self._birth_failures.get("bus")
        if failure is not None:
            return f"the session bus sandbox was not admitted: {failure}"
        if self._stopped or self._revoked:
            began = "revoke()" if self._revoked else "stop()"
            return f"{began} began while the session bus was starting (its address line was being read)"
        if self._busd is not None:
            try:
                code = self._busd.wait(timeout=1.0)
            except Exception:
                code = self._busd.poll()
            if code is not None:
                return (self._keeper_launched_nothing("bus", "session bus")
                        or self._daemon_end_detail("bus", "session bus daemon", self._busd) + " before printing its address")
            gone = self._role_refusal("bus", "session bus daemon")
            if gone is not None:
                return f"{gone} before printing its address"
        gate = self._births.get("bus")
        if gate is not None and gate.command is not None:
            return (f"dbus-daemon printed no address line in time"
                    f" ({self._command_words(gate, 'session bus daemon')} still runs)")
        return "dbus-daemon printed no address line in time"

    def _await_display_socket(self, timeout: float) -> Tuple[bool, str]:
        """Establishment: wait for the display's socket in the envelope's own X11 directory (``(present, why)``).

        A display whose keeper, admission, sandbox or pinned daemon ended first is refused by the identity that
        ended; a teardown that began is left to the caller to name.
        """
        deadline = self._clock() + timeout
        while True:
            gone = self._role_refusal("xvfb", "Xvfb")
            if gone is not None:
                return False, f"{gone} before its display socket appeared"
            if self._stopped or self._revoked or self._display_socket_present():
                return True, ""
            if self._clock() >= deadline:
                return False, f"the display socket did not appear within {timeout}s"
            self._sleep(0.02)

    def _display_socket_present(self) -> bool:
        """Whether the display's socket now exists in the pinned X11 directory.

        The owner holds no per-slot group, so the socket is observed through the
        slot-content executor (at the slot primary gid), never a pathname stat
        the owner cannot traverse.
        """
        if self._ownership is None or self._display_socket is None:
            return False
        entry, problem = self._x11_socket_entry(self._display_socket.name)
        return problem is None and bool(entry) and entry.get("kind") == "socket"

    def _wait_for_display(self, timeout: float) -> tuple[bool, str]:
        """Poll ``xset -q`` against the worker display until it answers."""
        deadline = self._clock() + timeout
        while True:
            gone = self._role_refusal("xvfb", "Xvfb")
            if gone is not None:
                return False, f"{gone} before the display answered"
            try:
                command = self._sandbox_command(["xset", "-q"], launch_class="M3")
            except ConfinementRefused as exc:
                return False, f"filesystem confinement refused: {exc}"
            try:
                result = self._runner(
                    command,
                    env=self._envelope_env(),
                    timeout=2.0,
                    pass_fds=self._launch_fds(command),
                )
                if result.returncode == 0:
                    return True, "display answered xset -q"
            except ConfinementRefused as exc:
                return False, f"filesystem confinement refused: {exc}"
            except (subprocess.TimeoutExpired, OSError):
                pass
            finally:
                command.close()
            if self._clock() >= deadline:
                return False, f"display not ready within {timeout}s"
            self._sleep(0.1)

    def _surviving_xvfb_pids(self) -> List[int]:
        """PIDs of any Xvfb still bound to this worker's display."""
        try:
            result = subprocess.run(
                ["pgrep", "-f", f"Xvfb {self._spec.display}"],
                env=self._host_tool_env(),
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            return []
        pids = []
        for line in (result.stdout or "").splitlines():
            line = line.strip()
            if line.isdigit():
                pids.append(int(line))
        return pids

    def _display_socket_exists(self) -> bool:
        socket_path = self._display_socket
        if socket_path is None:
            return False
        if self._ownership is not None:
            try:
                directory_fd = self._ownership.dir_fd(X11_PIN)
                return stat_at(directory_fd, socket_path.name) is not None
            except SlotIdentityRefused:
                return True  # the interface itself is no longer ours to observe
        return socket_path.exists()


#: create_scenario_run root name → XDG environment variable.  ``home_dir``
#: is handled separately (``HOME``); ``fixture``-style names map to nothing.
_XDG_ENV_BY_ROOT: Dict[str, str] = {
    "config_dir": "XDG_CONFIG_HOME",
    "data_dir": "XDG_DATA_HOME",
    "cache_dir": "XDG_CACHE_HOME",
    "runtime_dir": "XDG_RUNTIME_DIR",
}
