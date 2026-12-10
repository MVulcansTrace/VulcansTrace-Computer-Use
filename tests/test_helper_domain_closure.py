"""Operation-owned xdotool helper domains (``vtcu.helper_domain/1``).

Behavioral evidence for the helper-producer closure boundary, on a private
Xvfb this module owns and real kernel namespaces. The oracle for an effect is
what an independent X client receives at the server (pointer motion, button
and key presses), and for a lifetime it is the kernel (pidfds, namespace
identities) - never the supervisor's own claim.

1. Production path: a public best-effort operation drives real xdotool; the
   helper's membership in its operation's domain is proven while it is still
   gated, before its first effect reaches the X server.
2. The worker-side sink reaches the same domain over the worker's channel:
   both sides of one operation share one domain.
3. Grants sharing a worker get disjoint domains; closing one leaves another
   grant's running producer untouched.
4. Admission-to-invocation races: a helper paused after its permit - before
   or after it was spawned - is never released after its domain's fence.
5. Detached (fork + setsid) descendants die with the domain; outside a
   domain they outlive their helper (negative control).
6. Worker death: the helper and its accounting outlive the worker; closure
   still certifies, and certifies only once the producers are gone.
7. Fail-closed: no binding, unavailable containment, an untrusted
   executable, contract refusal, forged or stale membership, a supervisor
   inherited by a fork, withheld termination (``unproven``).
8. Closure terminates only its own domain's members.
9. Cancellation and receipt semantics are preserved: closure revives no
   revoked grant and records no effect.
10. Resource hygiene: finished helpers hold no descriptors; a failed
    materialization releases what it started.
11. A helper its own timeout killed is counted (``timed_out``) apart from one
    the closure cut short (``interrupted``); either says ``held_input``.
12. A worker whose helper channel is absent or broken refuses every covered
    helper with a lasting, named refusal no replay clears - for every grant
    and session sharing it - while health reports both ends of the channel.
    Under a daemon, closing every peer and reconnecting keeps that worker;
    the refusal a peer receives names the daemon's operator, and what it
    names - the daemon's host closing the session - stops the worker.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import random
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import pytest

Xlib = pytest.importorskip("Xlib")
from Xlib import X, XK  # noqa: E402
from Xlib import display as xdisplay  # noqa: E402

from src.backends.linux import _helpers  # noqa: E402
from src.mcp_agent_results import _compact_authorization, _project_agent_result  # noqa: E402
from src.platform import authority, helper_domain  # noqa: E402
from src.platform.a11y_client import A11yClient  # noqa: E402
from src.platform.contracts import AuthorityRefusedError, PlatformCapabilities, WorkerError  # noqa: E402
from src.platform.dispatch_scope import request_scope  # noqa: E402
from src.platform.factory import Platform  # noqa: E402
from src.sdk.contracts import Request, Response  # noqa: E402
from src.sdk.daemon_client import DaemonClient  # noqa: E402
from src.sdk.daemon_server import DaemonServer  # noqa: E402
from src.session import DesktopSession  # noqa: E402
from src.session_authority import sink_refusal_envelope  # noqa: E402
from tests.authority_helpers import admission_context  # noqa: E402
from tests.test_session import FakeBackend  # noqa: E402

if not sys.platform.startswith("linux") or shutil.which("Xvfb") is None or shutil.which("xdotool") is None:
    pytest.skip("Linux with Xvfb and xdotool is required", allow_module_level=True)

pytestmark = pytest.mark.real_helper_domain

_ROOT = Path(__file__).resolve().parents[1]
_PY = os.path.realpath(sys.executable)


# -- the private X server and an independent observer ---------------------------


class _XServer:
    """A private Xvfb whose own process staying alive proves we own the slot."""

    def __init__(self) -> None:
        self.display: Optional[str] = None
        self.proc: Optional[subprocess.Popen] = None
        for number in range(150, 200):
            if os.path.exists(f"/tmp/.X{number}-lock"):
                continue
            candidate = f":{number}"
            proc = subprocess.Popen(["Xvfb", candidate, "-nolisten", "tcp", "-screen", "0", "640x480x24"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    xdisplay.Display(candidate).close()
                except Exception:
                    time.sleep(0.05)
                    continue
                if proc.poll() is None:
                    self.display, self.proc = candidate, proc
                    # A closure cuts a running helper short and releases
                    # nothing, and autorepeat would turn a key it left pressed
                    # into fresh KeyPress events. This module's oracles count
                    # what producers send; stranded input has its own test.
                    conn = xdisplay.Display(candidate)
                    conn.change_keyboard_control(auto_repeat_mode=X.AutoRepeatModeOff)
                    conn.sync()
                    conn.close()
                    return
            proc.kill()
            proc.wait(5)

    def close(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            self.proc.wait(5)


@pytest.fixture(scope="module")
def xserver() -> Iterator[_XServer]:
    probe = helper_domain._Spawner()
    try:
        domain = helper_domain._KernelDomain.materialize(epoch=uuid.uuid4().hex, spawner=probe, masks=[])
    except AuthorityRefusedError as exc:
        pytest.skip(f"unprivileged PID/user/mount namespaces unavailable: {exc}")
    domain.dispose()
    server = _XServer()
    if server.display is None:
        pytest.skip("no free private display")
    yield server
    server.close()


@pytest.fixture
def private_display(xserver: _XServer, monkeypatch: pytest.MonkeyPatch) -> str:
    assert xserver.display is not None
    monkeypatch.setenv("DISPLAY", xserver.display)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("XDG_SESSION_TYPE", raising=False)
    monkeypatch.delenv("XAUTHORITY", raising=False)
    return xserver.display


class _Observer:
    """An independent X client: one full-screen window holding input focus,
    recording every KeyPress, ButtonPress and MotionNotify the server routes
    to it, stamped when it arrived."""

    def __init__(self, display_name: str) -> None:
        self.conn = xdisplay.Display(display_name)
        screen = self.conn.screen()
        self.root = screen.root
        self.window = self.root.create_window(
            0, 0, screen.width_in_pixels, screen.height_in_pixels, 0, screen.root_depth,
            X.InputOutput, X.CopyFromParent,
            event_mask=X.KeyPressMask | X.ButtonPressMask | X.PointerMotionMask)
        self.window.map()
        self.conn.sync()
        time.sleep(0.1)
        self.window.set_input_focus(X.RevertToParent, X.CurrentTime)
        self.root.warp_pointer(320, 240)
        self.conn.sync()
        self.keycodes = {name: self.conn.keysym_to_keycode(XK.string_to_keysym(name)) for name in ("a", "b", "c")}
        self.events: List[Tuple[float, int, int]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        time.sleep(0.1)
        self._drain()
        with self._lock:
            self.events.clear()
        self._thread = threading.Thread(target=self._pump, name="x-observer", daemon=True)
        self._thread.start()

    def _drain(self) -> None:
        while self.conn.pending_events():
            event = self.conn.next_event()
            with self._lock:
                self.events.append((time.monotonic(), event.type, int(getattr(event, "detail", 0) or 0)))

    def _pump(self) -> None:
        while not self._stop.is_set():
            try:
                self._drain()
            except Exception:
                return
            time.sleep(0.003)

    def count(self, kind: int, detail: Optional[int] = None, since: float = 0.0) -> int:
        with self._lock:
            return sum(1 for at, typ, det in self.events
                       if typ == kind and (detail is None or det == detail) and at >= since)

    def first(self, kind: int) -> Optional[float]:
        with self._lock:
            return next((at for at, typ, _det in self.events if typ == kind), None)

    def wait_for(self, kind: int, at_least: int, detail: Optional[int] = None, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        while self.count(kind, detail) < at_least:
            assert time.monotonic() < deadline, f"the X server never delivered {at_least} events of type {kind}"
            time.sleep(0.01)

    def key_down(self, keycode: int) -> bool:
        """Whether the server holds ``keycode`` down (its own connection: the
        pump thread owns ``conn``)."""
        probe = xdisplay.Display(self.conn.get_display_name())
        try:
            return bool(probe.query_keymap()[keycode // 8] & (1 << (keycode % 8)))
        finally:
            probe.close()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(2)
        # Harness only, on this private server: return every key and button a
        # cut-short helper left pressed, so the next test starts from rest.
        keymap = self.conn.query_keymap()
        for keycode in range(8, 256):
            if keymap[keycode // 8] & (1 << (keycode % 8)):
                self.conn.xtest_fake_input(X.KeyRelease, keycode)
        buttons = self.root.query_pointer().mask
        for button, mask in ((1, X.Button1Mask), (2, X.Button2Mask), (3, X.Button3Mask)):
            if buttons & mask:
                self.conn.xtest_fake_input(X.ButtonRelease, button)
        self.conn.sync()
        self.conn.close()


@pytest.fixture
def observer(private_display: str) -> Iterator[_Observer]:
    watcher = _Observer(private_display)
    yield watcher
    watcher.close()


# -- shared helpers ------------------------------------------------------------------


_CLICK = {"type": "click", "coords": [30, 30]}
_RECIPIENT = {"window_id": "0x400001", "pid": 4242}


def _grant(action: Optional[Dict[str, Any]] = None, *, worker: Optional[A11yClient] = None) -> authority.OperationGrant:
    facts = admission_context(environment=authority.environment_identity())
    if worker is not None:
        facts = admission_context(environment=authority.environment_identity(),
                                  worker_instance_id=worker.worker_instance_id,
                                  provider_instance_generation=worker.generation, target_identity=dict(_RECIPIENT))
    decision = authority.admit("act", {"mode": "best_effort", "action": dict(action or _CLICK)}, facts)
    assert decision.grant is not None, decision.denial
    return decision.grant


@pytest.fixture
def supervisor() -> Iterator[helper_domain.HelperDomainSupervisor]:
    sup = helper_domain.HelperDomainSupervisor(contracts={
        helper_domain_contract.name: helper_domain_contract for helper_domain_contract in (
            _helpers.XDOTOOL_HELPER_CONTRACT, _FIXTURE_CONTRACT)})
    yield sup
    sup.shutdown()


@contextlib.contextmanager
def _operation(grant: authority.OperationGrant, lifecycle: Optional[Any]) -> Iterator[authority.ExecutionContext]:
    """The grant installed as the issuer installs it, its domain bound."""
    ledger = authority.GrantLedger(grant.issuer_instance_id)
    context = authority.ExecutionContext(
        grant=grant, ledger=ledger, origin="session", provider_generation=lambda: None,
        binding_generation=lambda: None, environment=authority.environment_identity, helper_domain=lifecycle)
    with authority.executing(context):
        yield context
    ledger.retire(grant.grant_id)


def _run(lifecycle: helper_domain.HelperDomainLifecycle, argv: List[str], *, origin: str = "session",
         timeout: float = 10.0, released: Optional[List[float]] = None) -> Any:
    marks = released if released is not None else []
    return lifecycle.run(argv[0] if argv[0] == "xdotool" else "fixture", argv, origin=origin, timeout=timeout,
                         on_release=lambda: marks.append(time.time()))


def _pidfd(pid: int) -> int:
    return os.pidfd_open(pid)


def _alive(pidfd: int) -> bool:
    return not helper_domain._pidfd_exited(pidfd)


def _rows(context: authority.ExecutionContext) -> List[Tuple[str, str]]:
    assert context.execution is not None
    return [(row.kind, row.outcome) for row in context.execution.effects]


# -- fixture programs (a trusted interpreter, never the production contract) ---------

# Each fixture writes its pids as ``pid <NSpid...> sid <sid>``: NSpid read from
# the HOST procfs lists the host pid first and the namespace pid last, so a
# test pins the right process (inside a domain ``getpid()`` is the namespace's).
_DETACH = r"""
import os, sys, time
path = sys.argv[1]
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        null = os.open("/dev/null", os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        nspid = [l.split()[1:] for l in open("/proc/self/status") if l.startswith("NSpid:")][0]
        out = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        os.write(out, ("pid %s sid %d\n" % (" ".join(nspid), os.getsid(0))).encode())
        while True:
            os.write(out, ("%d\n" % time.monotonic_ns()).encode())
            time.sleep(0.02)
    os._exit(0)
os.wait()
"""
_TICK = r"""
import os, sys, time
out = os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
nspid = [l.split()[1:] for l in open("/proc/self/status") if l.startswith("NSpid:")][0]
os.write(out, ("pid %s sid %d\n" % (" ".join(nspid), os.getsid(0))).encode())
for _ in range(int(sys.argv[2])):
    os.write(out, ("%d\n" % time.monotonic_ns()).encode())
    time.sleep(0.02)
"""
_PROBE = r"""
import json, os, socket, sys
result = {"env": sorted(os.environ), "connect": {}, "pidns": os.stat("/proc/self/ns/pid").st_ino}
for path in sys.argv[1:]:
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.connect(path)
        result["connect"][path] = "connected"
    except OSError as exc:
        result["connect"][path] = exc.errno
    finally:
        sock.close()
print(json.dumps(result))
"""
_PROGRAMS = (_DETACH, _TICK, _PROBE)


def _validate_fixture(argv: Any) -> None:
    if list(argv[:4]) != [_PY, "-I", "-S", "-c"] or len(argv) < 5 or argv[4] not in _PROGRAMS:
        raise ValueError("not one of this module's fixture programs")


_FIXTURE_CONTRACT = helper_domain.HelperContract(name="fixture", command=_PY, validate=_validate_fixture)


def _fixture(program: str, *args: str) -> List[str]:
    return [_PY, "-I", "-S", "-c", program, *args]


def _trusted_interpreter() -> None:
    st = os.stat(_PY)
    if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        pytest.skip(f"{_PY} is not a root-owned interpreter, so it cannot pin as a fixture helper")


def _file_lines(path: Path) -> List[str]:
    return path.read_text().splitlines() if path.exists() else []


def _pids(path: Path) -> Tuple[int, int, int]:
    """``(host pid, namespace pid, session id)`` a fixture program reported."""
    fields = _file_lines(path)[0].split()
    sid_at = fields.index("sid")
    nspid = [int(value) for value in fields[1:sid_at]]
    return nspid[0], nspid[-1], int(fields[sid_at + 1])


# -- 1. the production path: membership before the first effect ----------------------


class _ScriptedBackend(FakeBackend):
    def __init__(self, script: Callable[[], None]) -> None:
        super().__init__()
        self.script = script

    def click_at(self, *_args: Any, **_kwargs: Any) -> str:
        return self.click()

    def click(self, *_args: Any, **_kwargs: Any) -> str:
        self.script()
        return "xdotool"


def test_a_public_operation_runs_real_xdotool_only_after_its_membership_is_proven(
        observer: _Observer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proofs: List[Dict[str, Any]] = []
    original = helper_domain._KernelDomain.release

    def release(domain: Any, member: Any) -> bool:
        # The moment the gate opens: the process is a member of exactly this
        # domain, is still the gated interpreter (not yet xdotool), and the
        # X server has seen nothing from it.
        proofs.append({
            "pidns": helper_domain._ns_identity(f"/proc/{member.pid}/ns/pid"),
            "userns": helper_domain._ns_identity(f"/proc/{member.pid}/ns/user"),
            "domain": (domain.pidns, domain.userns),
            "host": helper_domain._ns_identity("/proc/self/ns/pid"),
            "exe": os.readlink(f"/proc/{member.pid}/exe"),
            "motion": observer.count(X.MotionNotify),
            "at": time.monotonic(),
        })
        return original(domain, member)

    monkeypatch.setattr(helper_domain._KernelDomain, "release", release)
    session = DesktopSession(_ScriptedBackend(lambda: _helpers._xdotool("mousemove", "30", "30")),
                             tmp_path / "session", settle=0, annotate=False)
    try:
        response = session.process({"command": "act", "mode": "best_effort", "observe": False, "settle": 0,
                                    "action": {"type": "click", "coords": {"x": 30, "y": 30}}})
    finally:
        session.close()
    receipt = response["authorization"]
    assert [(row["kind"], row["outcome"]) for row in receipt["effects"]] == [("pointer.motion", "applied")]
    observer.wait_for(X.MotionNotify, 1)
    [proof] = proofs
    assert proof["pidns"] == proof["domain"][0] != proof["host"]
    assert proof["userns"] == proof["domain"][1]
    assert proof["exe"] == _PY and "xdotool" not in proof["exe"]
    assert proof["motion"] == 0
    first = observer.first(X.MotionNotify)
    assert first is not None and first > proof["at"]
    certificate = receipt["helper_domain"]
    assert certificate["status"] == helper_domain.CONFIRMED and certificate["materialized"] is True
    assert certificate["owner"]["grant_id"] == receipt["grant_id"]
    assert certificate["owner"]["request_id"] == receipt["request_id"]
    assert certificate["members"]["count"] == certificate["members"]["released"] == 1
    assert certificate["members"]["by_origin"] == {"session": 1}
    assert certificate["members"]["interrupted"] == 0  # it had finished before its operation retired
    assert certificate["members"]["timed_out"] == 0
    assert "held_input" not in certificate  # nothing was killed mid-command
    assert (certificate["restoration_claimed"], certificate["quiescence_claimed"]) == (False, False)
    assert certificate["evidence"]["init_exit_observed"] is True
    assert certificate["domain"]["pid_namespace"]["ino"] == proof["domain"][0][1]
    # The agent surface keeps the verdict, not the kernel identities.
    projected = {"authorization": dict(receipt)}
    _compact_authorization(projected)
    assert projected["authorization"]["helper_domain"] == {"status": "confirmed", "members": 1}


def test_an_operation_that_never_ran_a_helper_keeps_its_receipt_unchanged(private_display: str,
                                                                          tmp_path: Path) -> None:
    session = DesktopSession(_ScriptedBackend(lambda: None), tmp_path / "session", settle=0, annotate=False)
    try:
        response = session.process({"command": "act", "mode": "best_effort", "observe": False, "settle": 0,
                                    "action": {"type": "click", "coords": {"x": 30, "y": 30}}})
    finally:
        session.close()
    assert "helper_domain" not in response["authorization"]
    assert helper_domain.receipt_certificate({"status": "confirmed", "materialized": False}) is None
    assert helper_domain.receipt_certificate({"status": "unproven", "materialized": False}) is not None


# -- 2/3/6. the worker side ------------------------------------------------------------

_WORKER = r'''
import os, sys, time
sys.path.insert(0, {root!r})
from src.platform import a11y_worker as worker
from src.backends.linux import _helpers, LinuxBackend

PAUSE, GO, DELAY, CLICK = {pause!r}, {go!r}, {delay!r}, {click!r}
MARGIN, ADOPT = {margin!r}, {adopt!r}

if MARGIN is not None:
    # The worker's channel deadline (the helper timeout plus this margin)
    # shrinks to a second, so it - not the client's 30 s dispatch deadline -
    # ends a stalled request. In production the client's deadline starts
    # first and usually wins that race (it then replaces the worker): this
    # ordering is the test's, chosen to reach a live worker with a broken
    # channel, not a claim about production timing.
    from src.platform import helper_domain as _helper_domain
    _helper_domain._CHANNEL_MARGIN_S = MARGIN
if not ADOPT:
    # A worker that never adopts the channel its client passed.
    os.environ.pop("VTCU_HELPER_DOMAIN_FD", None)

if PAUSE:
    _contained = _helpers._run_contained_helper

    def _paused(binary, cmd, **kwargs):
        # After the sink's permit, before the helper is requested.
        open(PAUSE, "w").close()
        deadline = time.monotonic() + 30
        while not os.path.exists(GO) and time.monotonic() < deadline:
            time.sleep(0.005)
        return _contained(binary, cmd, **kwargs)

    _helpers._run_contained_helper = _paused


def click(self, *args, coords=None, **kwargs):
    if CLICK == "button":
        _helpers._xdotool("click", "1")
    else:
        x, y = (str(value) for value in (coords or [30, 30]))
        _helpers._xdotool("mousemove", x, y)
    return "xdotool"


def set_text(self, text="", automation_id="", name=None, name_re="", role="", index=0, **kwargs):
    _helpers._xdotool("type", "--delay", DELAY, "--", text)
    return "xdotool"


LinuxBackend.click = click
LinuxBackend.set_text = set_text
# Post-dispatch reads never enumerate the host accessibility bus.
worker._OPS["list_apps"] = lambda params: {{"apps": []}}
worker.main()
'''


class _Worker:
    def __init__(self, client: A11yClient, pause: Path, go: Path) -> None:
        self.client = client
        self.pause = pause
        self.go = go


@pytest.fixture
def real_worker(private_display: str, tmp_path: Path) -> Iterator[Callable[..., _Worker]]:
    try:
        import gi

        gi.require_version("Atspi", "2.0")
        __import__("gi.repository.Atspi")
    except Exception as exc:
        pytest.skip(f"GI/Atspi unavailable: {exc}")
    started: List[A11yClient] = []

    def start(*, pause: bool = False, delay: str = "1", click: str = "move", margin: Optional[float] = None,
              adopt: bool = True) -> _Worker:
        home = tmp_path / f"worker-{len(started)}"
        home.mkdir()
        pause_file, go = home / "paused", home / "go"
        script = home / "worker.py"
        script.write_text(_WORKER.format(root=str(_ROOT), pause=str(pause_file) if pause else "", go=str(go),
                                         delay=delay, click=click, margin=margin, adopt=adopt))
        launcher = home / "python"
        launcher.write_text(f"#!/bin/sh\nexec {sys.executable} {script}\n")
        launcher.chmod(0o755)
        client = A11yClient(str(launcher))
        try:
            client.start()
        except WorkerError as exc:
            pytest.skip(f"real AT-SPI worker unavailable: {exc}")
        started.append(client)
        return _Worker(client=client, pause=pause_file, go=go)

    yield start
    for client in started:
        client.stop()


def _dispatch(client: A11yClient, grant: authority.OperationGrant, method: str, kwargs: Dict[str, Any],
              label: str) -> Any:
    """One mutating worker request under ``grant``, as the client sends it."""
    return client._call("backend_call", {
        "method": method, **_RECIPIENT, "args": [], "kwargs": dict(kwargs),
        "operation_grant": grant.to_wire(), "dispatch_id": f"{grant.grant_id}:{label}",
    }, 30_000, read_only=False)


class _WorkerRoutedBackend(FakeBackend):
    """The issuer side of one operation with BOTH sinks: a parent-side
    pointer move, then the worker-executed button press."""

    def __init__(self, client: A11yClient) -> None:
        super().__init__()
        self._a11y_client = client
        self._window_id = self.window_id = _RECIPIENT["window_id"]
        self._pid = _RECIPIENT["pid"]

    def click_at(self, x: int, y: int, **_kwargs: Any) -> Any:
        _helpers._xdotool("mousemove", str(x), str(y))
        return self._a11y_client.backend_call("click", pid=_RECIPIENT["pid"], window_id=_RECIPIENT["window_id"],
                                              kwargs={"coords": [x, y]}, mutating=True)


def test_parent_and_worker_helpers_of_one_operation_share_its_one_domain(
        observer: _Observer, real_worker: Callable[..., _Worker], tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    worker = real_worker(click="button")
    namespaces: List[Tuple[str, Tuple[int, int]]] = []
    original = helper_domain._KernelDomain.release

    def release(domain: Any, member: Any) -> bool:
        namespaces.append((member.origin, helper_domain._ns_identity(f"/proc/{member.pid}/ns/pid")))
        return original(domain, member)

    monkeypatch.setattr(helper_domain._KernelDomain, "release", release)
    session = DesktopSession(_WorkerRoutedBackend(worker.client), tmp_path / "session", settle=0, annotate=False)
    try:
        response = session.process({"command": "act", "mode": "best_effort", "observe": False, "settle": 0,
                                    "action": {"type": "click", "coords": {"x": 30, "y": 30}}})
    finally:
        session.close()
    receipt = response["authorization"]
    rows = sorted((row["kind"], row["origin"], row["outcome"]) for row in receipt["effects"])
    assert rows == [("pointer.button", "worker", "applied"), ("pointer.motion", "session", "applied")]
    observer.wait_for(X.MotionNotify, 1)
    observer.wait_for(X.ButtonPress, 1)
    certificate = receipt["helper_domain"]
    assert certificate["status"] == helper_domain.CONFIRMED
    assert certificate["members"]["by_origin"] == {"session": 1, "worker": 1}
    assert certificate["owner"]["worker_instance_id"] == worker.client.worker_instance_id
    assert [origin for origin, _ns in namespaces] == ["session", "worker"]
    assert namespaces[0][1] == namespaces[1][1] == (certificate["domain"]["pid_namespace"]["dev"],
                                                    certificate["domain"]["pid_namespace"]["ino"])


def test_grants_sharing_a_worker_get_disjoint_domains_and_no_shared_helper_authority(
        observer: _Observer, real_worker: Callable[..., _Worker]) -> None:
    worker = real_worker(pause=True, click="button")
    client = worker.client
    first, second = _grant(worker=client), _grant(worker=client)
    supervisor = helper_domain.process_supervisor()
    lifecycles = [supervisor.open_lifecycle(first), supervisor.open_lifecycle(second)]
    box: Dict[str, Any] = {}
    dispatch = threading.Thread(target=lambda: box.update(value=_dispatch(client, first, "click", {"coords": [30, 30]},
                                                                            "first")))
    dispatch.start()
    deadline = time.monotonic() + 20
    while not worker.pause.exists():
        assert time.monotonic() < deadline, "the worker never reached its helper request"
        time.sleep(0.005)
    # While the FIRST grant's dispatch is in flight, the shared worker holds
    # no helper authority for the second grant, nor for another dispatch.
    for request in ({"grant_id": second.grant_id, "dispatch_id": f"{first.grant_id}:first"},
                    {"grant_id": first.grant_id, "dispatch_id": f"{first.grant_id}:forged"},
                    {"grant_id": second.grant_id, "dispatch_id": f"{second.grant_id}:first"}):
        with pytest.raises(AuthorityRefusedError) as refused:
            client._authorize_helper(client._proc, request)
        assert refused.value.code == authority.HELPER_DISPATCH_UNBOUND
    lifecycle, _admitted = client._authorize_helper(client._proc, {"grant_id": first.grant_id,
                                                                   "dispatch_id": f"{first.grant_id}:first"})
    assert lifecycle is lifecycles[0]
    worker.go.write_text("go")
    dispatch.join(30)
    assert box["value"]["value"] == "xdotool"
    assert _dispatch(client, second, "click", {"coords": [30, 30]}, "second")["value"] == "xdotool"
    observer.wait_for(X.ButtonPress, 2)
    certificates = [lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED) for lifecycle in lifecycles]
    assert [c["status"] for c in certificates] == [helper_domain.CONFIRMED] * 2
    assert [c["members"]["by_origin"] for c in certificates] == [{"worker": 1}] * 2
    assert certificates[0]["epoch"] != certificates[1]["epoch"]
    assert certificates[0]["domain"]["init"] != certificates[1]["domain"]["init"]
    # Closing both domains left the shared worker alive and serving.
    assert client.alive and client._proc is not None
    with pytest.raises(AuthorityRefusedError) as late:
        client._authorize_helper(client._proc, {"grant_id": first.grant_id, "dispatch_id": "late"})
    assert late.value.code == authority.HELPER_DISPATCH_UNBOUND


def test_closing_one_grants_domain_spares_another_grants_running_producer(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor) -> None:
    doomed, kept = supervisor.open_lifecycle(_grant()), supervisor.open_lifecycle(_grant())
    results: Dict[str, Any] = {}

    def type_letters(name: str, lifecycle: Any, letter: str) -> None:
        try:
            results[name] = _run(lifecycle, ["xdotool", "type", "--delay", "120", "--", letter * 24], timeout=20)
        except BaseException as exc:  # recorded for the assertions
            results[name] = exc

    threads = [threading.Thread(target=type_letters, args=("doomed", doomed, "a")),
               threading.Thread(target=type_letters, args=("kept", kept, "b"))]
    for thread in threads:
        thread.start()
    a, b = observer.keycodes["a"], observer.keycodes["b"]
    observer.wait_for(X.KeyPress, 3, detail=a)
    observer.wait_for(X.KeyPress, 3, detail=b)
    certificate = doomed.close(helper_domain.CAUSE_OPERATION_RETIRED)
    closed_at = time.monotonic()
    assert certificate["status"] == helper_domain.CONFIRMED
    assert certificate["members"]["interrupted"] == 1  # killed mid-type
    for thread in threads:
        thread.join(30)
    # The closed grant's producer stopped; the other grant's kept producing
    # after the closure and completed its whole effect.
    assert isinstance(results["doomed"], helper_domain.HelperDomainLost)
    assert observer.count(X.KeyPress, a, since=closed_at + 0.3) == 0
    assert observer.count(X.KeyPress, b, since=closed_at + 0.3) > 0
    assert results["kept"].returncode == 0
    assert observer.count(X.KeyPress, b) == 24 and observer.count(X.KeyPress, a) < 24
    second = kept.close(helper_domain.CAUSE_OPERATION_RETIRED)
    assert second["status"] == helper_domain.CONFIRMED and second["epoch"] != certificate["epoch"]
    assert second["members"]["count"] == second["members"]["exits_observed"] == 1
    assert second["members"]["interrupted"] == 0


def test_worker_death_leaves_its_helper_supervised_and_closure_still_certifies(
        observer: _Observer, real_worker: Callable[..., _Worker]) -> None:
    worker = real_worker(delay="150")
    client = worker.client
    text = "a" * 20
    grant = _grant({"type": "set_text", "name": "Field", "role": "entry", "text": text}, worker=client)
    lifecycle = helper_domain.process_supervisor().open_lifecycle(grant)
    box: Dict[str, Any] = {}

    def dispatch() -> None:
        try:
            box["value"] = _dispatch(client, grant, "set_text", {"name": "Field", "role": "entry", "text": text},
                                     "death")
        except BaseException as exc:  # recorded for the assertions
            box["value"] = exc

    thread = threading.Thread(target=dispatch)
    thread.start()
    a = observer.keycodes["a"]
    observer.wait_for(X.KeyPress, 2, detail=a)
    process = client._proc
    assert process is not None
    process.kill()
    process.wait(5)
    died_at = time.monotonic()
    # Worker death is not closure: the helper keeps producing in its domain.
    observer.wait_for(X.KeyPress, observer.count(X.KeyPress, a) + 2, detail=a, timeout=5)
    assert observer.count(X.KeyPress, a, since=died_at) >= 2
    [member] = lifecycle.ledger()["members"]
    assert member["origin"] == "worker" and member["released"] is True
    helper = _pidfd(member["pid"])
    try:
        assert _alive(helper)
        # Disposed by the supervisor while the dispatch that started it is
        # already lost: closure does not wait for, or depend on, the worker.
        certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
        closed_at = time.monotonic()
        assert certificate["status"] == helper_domain.CONFIRMED
        assert certificate["members"]["by_origin"] == {"worker": 1}
        assert certificate["members"]["interrupted"] == 1
        assert certificate["evidence"]["init_exit_observed"] is True
        assert not _alive(helper)
        time.sleep(0.6)
        assert observer.count(X.KeyPress, a, since=closed_at + 0.2) == 0
        assert observer.count(X.KeyPress, a) < len(text)
        thread.join(30)
        assert isinstance(box["value"], WorkerError)  # the dispatch's reply was lost with the worker
    finally:
        os.close(helper)


# -- 4. admission-to-invocation races ---------------------------------------------------


def _paused(monkeypatch: pytest.MonkeyPatch, target: str) -> Tuple[threading.Event, threading.Event]:
    """Pause the next call of ``HelperDomainLifecycle.<target>`` until released."""
    entered, go = threading.Event(), threading.Event()
    original = getattr(helper_domain.HelperDomainLifecycle, target)
    state = {"armed": True}

    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        if state["armed"]:
            state["armed"] = False
            entered.set()
            assert go.wait(20), "the paused helper was never resumed"
        return original(self, *args, **kwargs)

    monkeypatch.setattr(helper_domain.HelperDomainLifecycle, target, wrapper)
    return entered, go


@pytest.mark.parametrize("pause_at", ["_prepare", "_release"])
def test_a_helper_paused_after_its_permit_never_runs_after_the_certified_closure(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor,
        monkeypatch: pytest.MonkeyPatch, pause_at: str) -> None:
    grant = _grant()
    lifecycle = supervisor.open_lifecycle(grant)
    outcome: Dict[str, Any] = {}
    first_done, admitted = threading.Event(), threading.Event()

    def operation() -> None:
        with request_scope() as scope, _operation(grant, lifecycle) as context:
            _helpers._xdotool("mousemove", "30", "30")  # materializes the domain; applied
            first_done.set()
            assert admitted.wait(20)
            try:
                _helpers._xdotool("click", "1")
            except AuthorityRefusedError as exc:
                outcome["refused"] = exc.code
            outcome["rows"] = _rows(context)
            outcome["marks"] = scope.peek_marks()

    thread = threading.Thread(target=operation)
    thread.start()
    assert first_done.wait(20)
    # The first helper's motion is delivered asynchronously by the X server:
    # observe it before the closure, so motion after it has no other source.
    observer.wait_for(X.MotionNotify, 1)
    entered, go = _paused(monkeypatch, pause_at)
    admitted.set()
    assert entered.wait(20)
    gated: Optional[int] = None
    if pause_at == "_release":
        [_first, second] = lifecycle.ledger()["members"]
        assert second["released"] is False
        gated = _pidfd(second["pid"])
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    closed_at = time.monotonic()
    go.set()
    thread.join(20)
    assert outcome["refused"] == authority.HELPER_DOMAIN_CLOSED
    # The permit was admitted, and the helper never ran: withheld, not invoked.
    assert outcome["rows"] == [("pointer.motion", "applied"), ("pointer.button", "not_applied")]
    assert outcome["marks"] == (1, 0)
    assert certificate["status"] == helper_domain.CONFIRMED
    expected = {"_prepare": (1, 1, 0), "_release": (2, 1, 1)}[pause_at]
    members = certificate["members"]
    assert (members["count"], members["released"], members["unreleased"]) == expected
    assert members["exits_observed"] == members["count"]
    assert members["interrupted"] == 0  # the gated one was never released; the first had finished
    if gated is not None:
        assert not _alive(gated)  # the gated child died with the domain, unreleased
        os.close(gated)
    time.sleep(0.4)
    assert observer.count(X.ButtonPress) == 0
    assert observer.count(X.MotionNotify, since=closed_at) == 0


def test_closure_racing_helper_starts_never_releases_after_its_fence(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor,
        monkeypatch: pytest.MonkeyPatch) -> None:
    gate_opened: List[float] = []
    original = helper_domain._KernelDomain.release

    def release(domain: Any, member: Any) -> bool:
        opened = original(domain, member)  # called under the lifecycle lock
        if opened:
            gate_opened.append(time.time())
        return opened

    monkeypatch.setattr(helper_domain._KernelDomain, "release", release)
    rng = random.Random(20261013)
    for trial in range(8):
        gate_opened.clear()
        lifecycle = supervisor.open_lifecycle(_grant())
        released: List[float] = []
        state: Dict[str, Any] = {"refused": None}

        def starts() -> None:
            for step in range(200):
                try:
                    _run(lifecycle, ["xdotool", "mousemove", str(20 + step % 50), "40"], released=released)
                except AuthorityRefusedError as exc:
                    state["refused"] = exc.code
                    return
                except helper_domain.HelperDomainLost:
                    state["lost"] = state.get("lost", 0) + 1  # killed in flight by the closure

        thread = threading.Thread(target=starts)
        thread.start()
        time.sleep(rng.uniform(0.05, 0.4))
        certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
        thread.join(30)
        fence = certificate["fence"]["at"]
        assert state["refused"] == authority.HELPER_DOMAIN_CLOSED, trial
        assert gate_opened and all(at <= fence for at in gate_opened), trial
        assert len(released) == len(gate_opened) == certificate["members"]["released"], trial
        assert certificate["status"] == helper_domain.CONFIRMED, trial
        assert certificate["members"]["exits_observed"] == certificate["members"]["count"], trial


def test_a_worker_helper_paused_after_its_permit_is_refused_once_its_domain_closed(
        observer: _Observer, real_worker: Callable[..., _Worker]) -> None:
    worker = real_worker(pause=True, click="button")
    client = worker.client
    grant = _grant(worker=client)
    lifecycle = helper_domain.process_supervisor().open_lifecycle(grant)
    box: Dict[str, Any] = {}

    def dispatch() -> None:
        try:
            box["value"] = _dispatch(client, grant, "click", {"coords": [30, 30]}, "paused")
        except BaseException as exc:  # recorded for the assertions
            box["value"] = exc

    thread = threading.Thread(target=dispatch)
    thread.start()
    deadline = time.monotonic() + 20
    while not worker.pause.exists():
        assert time.monotonic() < deadline, "the worker never reached its helper request"
        time.sleep(0.005)
    certificate = lifecycle.close(helper_domain.CAUSE_SESSION_CLOSED)
    assert certificate["status"] == helper_domain.CONFIRMED and certificate["materialized"] is False
    worker.go.write_text("go")
    thread.join(30)
    refusal = box["value"]
    assert isinstance(refusal, AuthorityRefusedError)
    assert refusal.code == authority.HELPER_DOMAIN_UNAVAILABLE
    time.sleep(0.4)
    assert observer.count(X.ButtonPress) == 0
    assert client.alive  # a refused helper is not a lost worker


def test_a_worker_helper_is_never_released_after_its_dispatch_ended(
        observer: _Observer, real_worker: Callable[..., _Worker], monkeypatch: pytest.MonkeyPatch) -> None:
    """Admitted while its dispatch was in flight, prepared and proven - and
    the dispatch ended (its worker was lost) before the gate opened. The gate
    decides the binding again, under the lock the dispatch's end takes, so
    nothing is released."""
    worker = real_worker(click="button")
    client = worker.client
    grant = _grant(worker=client)
    lifecycle = helper_domain.process_supervisor().open_lifecycle(grant)
    entered, go = _paused(monkeypatch, "_release")
    box: Dict[str, Any] = {}
    thread = threading.Thread(target=lambda: box.setdefault(
        "value", _safe(lambda: _dispatch(client, grant, "click", {"coords": [30, 30]}, "ended"))))
    thread.start()
    assert entered.wait(20)  # spawned and proven, still gated
    process = client._proc
    assert process is not None
    process.kill()
    thread.join(30)
    assert isinstance(box["value"], WorkerError)  # the dispatch ended with its worker
    go.set()
    deadline = time.monotonic() + 10
    while not (lifecycle.ledger()["members"] and lifecycle.ledger()["members"][0]["rejected"]):
        assert time.monotonic() < deadline, "the paused release never decided"
        time.sleep(0.01)
    [member] = lifecycle.ledger()["members"]
    assert member["released"] is False and authority.HELPER_DISPATCH_UNBOUND in member["rejected"]
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    assert certificate["status"] == helper_domain.CONFIRMED
    assert (certificate["members"]["released"], certificate["members"]["unreleased"]) == (0, 1)
    time.sleep(0.4)
    assert observer.count(X.ButtonPress) == 0


# -- 5. detached descendants ----------------------------------------------------------------


def test_detached_descendants_die_with_the_domain_and_outlive_their_helper_without_it(
        private_display: str, supervisor: helper_domain.HelperDomainSupervisor, tmp_path: Path) -> None:
    _trusted_interpreter()
    contained, loose = tmp_path / "contained.log", tmp_path / "loose.log"
    lifecycle = supervisor.open_lifecycle(_grant())
    result = _run(lifecycle, _fixture(_DETACH, str(contained)))
    assert result.returncode == 0  # the helper itself has exited
    deadline = time.monotonic() + 5
    while len(_file_lines(contained)) < 3:
        assert time.monotonic() < deadline
        time.sleep(0.02)
    grandchild, ns_pid, sid = _pids(contained)
    # Detached: the intermediate's setsid() made a new session inside the
    # domain (its leader, the intermediate, has already exited); the helper's
    # own session leader lives outside the namespace (sid 0 seen from inside).
    assert 2 <= sid < ns_pid
    pinned = _pidfd(grandchild)
    try:
        domain = lifecycle._domain
        assert domain is not None
        assert helper_domain._ns_identity(f"/proc/{grandchild}/ns/pid") == domain.pidns  # a member nonetheless
        assert _alive(pinned)
        before = len(_file_lines(contained))
        time.sleep(0.3)
        assert len(_file_lines(contained)) > before  # it outlived its helper, still producing
        certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
        assert certificate["status"] == helper_domain.CONFIRMED
        assert certificate["members"]["count"] == 1  # the descendant was never itself a member row
        assert not _alive(pinned)
        stopped = len(_file_lines(contained))
        time.sleep(0.4)
        assert len(_file_lines(contained)) == stopped
    finally:
        os.close(pinned)
    # Negative control: the same program run as a plain child (the uncontained
    # path) leaves its detached descendant running after the helper exited -
    # a certificate built on the helper's own exit would be false.
    plain = subprocess.run(_fixture(_DETACH, str(loose)), capture_output=True, timeout=10)
    assert plain.returncode == 0
    deadline = time.monotonic() + 5
    while len(_file_lines(loose)) < 3:
        assert time.monotonic() < deadline
        time.sleep(0.02)
    escaped, escaped_ns, _sid = _pids(loose)
    assert escaped == escaped_ns  # the host's own namespace: no domain holds it
    pinned = _pidfd(escaped)
    try:
        before = len(_file_lines(loose))
        time.sleep(0.3)
        assert _alive(pinned) and len(_file_lines(loose)) > before
    finally:
        signal.pidfd_send_signal(pinned, signal.SIGKILL)
        helper_domain._pidfd_exited(pinned, 2.0)
        os.close(pinned)


# -- 7. fail-closed --------------------------------------------------------------------------


def test_no_bound_domain_refuses_before_any_helper_exists(observer: _Observer) -> None:
    with request_scope() as scope, _operation(_grant(), None) as context:
        with pytest.raises(AuthorityRefusedError) as refused:
            _helpers._xdotool("mousemove", "30", "30")
        assert refused.value.code == authority.HELPER_DOMAIN_UNAVAILABLE
        assert _rows(context) == [("pointer.motion", "not_applied")]
        assert scope.peek_marks() == (0, 0)
    time.sleep(0.3)
    assert observer.count(X.MotionNotify) == 0


def test_a_domain_that_cannot_be_established_refuses_every_helper_and_latches(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor,
        monkeypatch: pytest.MonkeyPatch) -> None:
    # A real kernel refusal inside the launcher: a mask target that does not exist.
    monkeypatch.setattr(helper_domain, "_runtime_masks", lambda: ["/nonexistent-vtcu-helper-domain-mask"])
    launches: List[int] = []
    spawn = supervisor.spawner.run
    monkeypatch.setattr(supervisor.spawner, "run", lambda job, timeout: launches.append(1) or spawn(job, timeout))
    lifecycle = supervisor.open_lifecycle(_grant())
    for _attempt in range(2):
        with pytest.raises(AuthorityRefusedError) as refused:
            _run(lifecycle, ["xdotool", "mousemove", "30", "30"])
        assert refused.value.code == authority.HELPER_DOMAIN_UNAVAILABLE
    assert "nonexistent-vtcu-helper-domain-mask" in str(refused.value)
    assert launches == [1]  # latched: the failed domain is not retried behind the caller
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    assert certificate["status"] == helper_domain.CONFIRMED and certificate["materialized"] is False
    assert certificate["materialization_failures"] == 1
    time.sleep(0.3)
    assert observer.count(X.MotionNotify) == 0


def test_a_shadowing_untrusted_executable_refuses_instead_of_running(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    shadow = tmp_path / "bin"
    shadow.mkdir()
    impostor = shadow / "xdotool"
    shutil.copy2(shutil.which("xdotool") or "/usr/bin/xdotool", impostor)
    impostor.chmod(0o755)
    monkeypatch.setenv("PATH", f"{shadow}:{os.environ.get('PATH', '')}")
    lifecycle = supervisor.open_lifecycle(_grant())
    with pytest.raises(AuthorityRefusedError) as refused:
        _run(lifecycle, ["xdotool", "mousemove", "30", "30"])
    assert refused.value.code == authority.HELPER_DOMAIN_UNAVAILABLE
    assert "not owned by root" in str(refused.value)
    assert lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)["materialized"] is False
    time.sleep(0.3)
    assert observer.count(X.MotionNotify) == 0


@pytest.mark.parametrize("argv", [
    ["xdotool", "exec", "sh", "-c", "true"],
    ["xdotool", "behave", "1", "focus", "exec", "true"],
    ["xdotool", "key", "a", "mousemove", "1", "1"],
    ["xdotool", "getmouselocation"],
    ["xdotool", "type"],
    ["sh", "-c", "xdotool mousemove 1 1"],
    ["/usr/bin/xdotool", "mousemove", "1", "1"],
], ids=["exec", "behave", "chain", "read", "arity", "shell", "spelling"])
def test_the_positive_contract_refuses_delegation_reads_and_other_argv(
        private_display: str, supervisor: helper_domain.HelperDomainSupervisor, argv: List[str]) -> None:
    lifecycle = supervisor.open_lifecycle(_grant())
    with pytest.raises(AuthorityRefusedError) as refused:
        lifecycle.run("xdotool", argv, origin="session", timeout=10, on_release=lambda: None)
    assert refused.value.code == authority.HELPER_CONTRACT_REFUSED
    assert lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)["materialized"] is False


def test_a_forged_membership_claim_is_refused_never_signalled_and_leaves_closure_unproven(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor,
        monkeypatch: pytest.MonkeyPatch) -> None:
    impostor = subprocess.Popen(["sleep", "30"])
    impostor_fd = _pidfd(impostor.pid)
    original = helper_domain._KernelDomain._take_spawned

    def forged(domain: Any, rid: str, deadline: float) -> Any:
        claim, failure = original(domain, rid, deadline)
        if claim is None:
            return claim, failure
        ns_pid, _real = claim  # the real gated child stays a (gated) member of the domain
        return (ns_pid, os.dup(impostor_fd)), failure

    monkeypatch.setattr(helper_domain._KernelDomain, "_take_spawned", forged)
    try:
        lifecycle = supervisor.open_lifecycle(_grant())
        with pytest.raises(AuthorityRefusedError) as refused:
            _run(lifecycle, ["xdotool", "mousemove", "30", "30"])
        assert refused.value.code == authority.HELPER_MEMBERSHIP_UNPROVEN
        assert _alive(impostor_fd)  # an unproven claim is never signalled
        certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
        assert certificate["status"] == helper_domain.UNPROVEN
        assert any("member exits not observed" in reason for reason in certificate["reasons"])
        assert _alive(impostor_fd) and impostor.poll() is None
        time.sleep(0.3)
        assert observer.count(X.MotionNotify) == 0
    finally:
        impostor.kill()
        impostor.wait(5)
        os.close(impostor_fd)


def test_a_member_gone_before_its_proof_is_refused_not_mistaken_for_a_live_one(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor,
        monkeypatch: pytest.MonkeyPatch) -> None:
    original = helper_domain._KernelDomain._verify_member

    def stale(domain: Any, pidfd: int, ns_pid: int) -> Any:
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        assert helper_domain._pidfd_exited(pidfd, 2.0)
        return original(domain, pidfd, ns_pid)

    monkeypatch.setattr(helper_domain._KernelDomain, "_verify_member", stale)
    lifecycle = supervisor.open_lifecycle(_grant())
    with pytest.raises(AuthorityRefusedError) as refused:
        _run(lifecycle, ["xdotool", "mousemove", "30", "30"])
    assert refused.value.code == authority.HELPER_MEMBERSHIP_UNPROVEN
    assert "exited" in str(refused.value)
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    assert certificate["status"] == helper_domain.CONFIRMED
    assert certificate["members"]["rejected"] == 1 and certificate["members"]["released"] == 0
    time.sleep(0.3)
    assert observer.count(X.MotionNotify) == 0


def test_a_released_helper_that_never_became_its_program_is_reported_not_completed(
        private_display: str, supervisor: helper_domain.HelperDomainSupervisor) -> None:
    """After its gate opened the child's execve failed (no execve can pass a
    NUL byte): it reports that on its status pipe, and its run raises
    ``HelperExecFailed`` instead of returning an exit status as if its
    program had run."""
    _trusted_interpreter()
    lifecycle = supervisor.open_lifecycle(_grant())
    released: List[float] = []
    with pytest.raises(helper_domain.HelperExecFailed) as failed:
        _run(lifecycle, _fixture(_TICK, "/dev/null\x00", "1"), released=released)
    assert released and "null byte" in str(failed.value)
    [member] = lifecycle.ledger()["members"]
    assert member["released"] is True and "null byte" in member["exec_failed"]
    # The same domain still runs a helper that does become its program.
    assert _run(lifecycle, ["xdotool", "mousemove", "20", "20"]).returncode == 0
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    assert certificate["status"] == helper_domain.CONFIRMED and certificate["members"]["interrupted"] == 0


def test_a_script_is_never_pinned_as_a_helper_executable(private_display: str) -> None:
    """The domain executes the pinned file itself; a ``#!`` script would run
    an unpinned interpreter, so it is refused before any domain exists."""
    def shebang(path: str) -> bool:
        with open(path, "rb") as stream:
            return stream.read(2) == b"#!"

    script = next((os.path.realpath(path) for path in ("/usr/bin/which", "/usr/bin/xdg-open", "/usr/bin/lsb_release")
                   if os.path.isfile(path) and os.stat(path).st_uid == 0 and shebang(path)), None)
    if script is None:
        pytest.skip("no root-owned #! script to try")
    contract = helper_domain.HelperContract(name="script", command=script, validate=lambda argv: None)
    supervisor = helper_domain.HelperDomainSupervisor(contracts={"script": contract})
    try:
        lifecycle = supervisor.open_lifecycle(_grant())
        with pytest.raises(AuthorityRefusedError) as refused:
            lifecycle.run("script", [script], origin="session", timeout=10, on_release=lambda: None)
        assert refused.value.code == authority.HELPER_DOMAIN_UNAVAILABLE
        assert "not an ELF executable" in str(refused.value)
        assert lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)["materialized"] is False
    finally:
        supervisor.shutdown()


def test_a_supervisor_inherited_by_a_fork_and_a_reused_grant_refuse(
        private_display: str, supervisor: helper_domain.HelperDomainSupervisor) -> None:
    grant = _grant()
    lifecycle = supervisor.open_lifecycle(grant)
    with pytest.raises(ValueError):
        supervisor.open_lifecycle(grant)
    assert _run(lifecycle, ["xdotool", "mousemove", "30", "30"]).returncode == 0
    real_pid = supervisor.pid
    supervisor.pid = real_pid + 1  # what a forked child would hold
    try:
        with pytest.raises(AuthorityRefusedError) as refused:
            _run(lifecycle, ["xdotool", "mousemove", "30", "30"])
        assert refused.value.code == authority.HELPER_DOMAIN_UNAVAILABLE
        # Nor may the child close it: the parent's init is not its to kill.
        with pytest.raises(AuthorityRefusedError):
            lifecycle.close(helper_domain.CAUSE_SESSION_CLOSED)
        assert lifecycle.state == helper_domain.OPEN
    finally:
        supervisor.pid = real_pid
    assert lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)["status"] == helper_domain.CONFIRMED
    with pytest.raises(AuthorityRefusedError) as closed:
        _run(lifecycle, ["xdotool", "mousemove", "30", "30"])
    assert closed.value.code == authority.HELPER_DOMAIN_CLOSED
    with pytest.raises(ValueError):  # a closed grant never gets a second domain
        supervisor.open_lifecycle(grant)


def test_withheld_termination_evidence_makes_the_certificate_unproven(
        private_display: str, supervisor: helper_domain.HelperDomainSupervisor,
        monkeypatch: pytest.MonkeyPatch) -> None:
    lifecycle = supervisor.open_lifecycle(_grant())
    assert _run(lifecycle, ["xdotool", "mousemove", "30", "30"]).returncode == 0
    domain = lifecycle._domain
    assert domain is not None
    init = _pidfd(domain.identity["init"]["pid"])
    alive_when_judged: List[bool] = []
    reap = helper_domain._reap_launcher

    def judged(launcher: Any, *, kill: bool) -> Any:
        alive_when_judged.append(_alive(init))
        return reap(launcher, kill=kill)

    monkeypatch.setattr(helper_domain, "signal", SimpleNamespace(
        pidfd_send_signal=lambda fd, sig: None, SIGKILL=signal.SIGKILL))
    monkeypatch.setattr(helper_domain, "_DISPOSE_TIMEOUT_S", 0.3)
    monkeypatch.setattr(helper_domain, "_reap_launcher", judged)
    try:
        certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
        assert certificate["status"] == helper_domain.UNPROVEN
        assert any("init's exit was not observed" in reason for reason in certificate["reasons"])
        assert alive_when_judged == [True]  # the init really was alive when the certificate was decided
    finally:
        # The launcher's death takes the init with it (PR_SET_PDEATHSIG).
        assert helper_domain._pidfd_exited(init, 5.0)
        os.close(init)


# -- 8. closure terminates only its own members -------------------------------------------


def test_closure_terminates_only_its_own_domains_members(
        private_display: str, supervisor: helper_domain.HelperDomainSupervisor, tmp_path: Path) -> None:
    _trusted_interpreter()
    if shutil.which("xclip") is None:
        pytest.skip("xclip is required")
    unrelated = subprocess.Popen(["sleep", "30"])
    custodian = subprocess.Popen(["xclip", "-selection", "clipboard", "-quiet"], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert custodian.stdin is not None
    custodian.stdin.write(b"custodian-held text")
    custodian.stdin.close()
    other_log, mine_log = tmp_path / "other.log", tmp_path / "mine.log"
    other, mine = supervisor.open_lifecycle(_grant()), supervisor.open_lifecycle(_grant())
    finished: Dict[str, Any] = {}
    other_thread = threading.Thread(target=lambda: finished.update(
        other=_safe(lambda: _run(other, _fixture(_TICK, str(other_log), "150")))))
    other_thread.start()
    mine_thread = threading.Thread(target=lambda: finished.update(
        mine=_safe(lambda: _run(mine, _fixture(_TICK, str(mine_log), "500")))))
    mine_thread.start()
    deadline = time.monotonic() + 5
    while len(_file_lines(other_log)) < 3 or len(_file_lines(mine_log)) < 3:
        assert time.monotonic() < deadline
        time.sleep(0.02)
    pinned = {name: _pidfd(pid) for name, pid in (
        ("unrelated", unrelated.pid), ("custodian", custodian.pid),
        ("other", _pids(other_log)[0]), ("mine", _pids(mine_log)[0]))}
    try:
        certificate = mine.close(helper_domain.CAUSE_OPERATION_RETIRED)
        assert certificate["status"] == helper_domain.CONFIRMED
        assert not _alive(pinned["mine"])
        assert _alive(pinned["unrelated"]) and _alive(pinned["custodian"]) and _alive(pinned["other"])
        before = len(_file_lines(other_log))
        time.sleep(0.3)
        assert len(_file_lines(other_log)) > before  # the other grant's producer kept producing
        served = subprocess.run(["xclip", "-selection", "clipboard", "-o"], capture_output=True, timeout=5)
        assert served.stdout == b"custodian-held text"  # the custodian still serves its selection
        mine_thread.join(10)
        assert isinstance(finished["mine"], helper_domain.HelperDomainLost)
        other_thread.join(20)
        assert finished["other"].returncode == 0
        assert other.close(helper_domain.CAUSE_OPERATION_RETIRED)["status"] == helper_domain.CONFIRMED
    finally:
        for name, fd in pinned.items():
            if name in ("unrelated", "custodian") and _alive(fd):
                signal.pidfd_send_signal(fd, signal.SIGKILL)
            os.close(fd)
        unrelated.wait(5)
        custodian.wait(5)


def _safe(job: Callable[[], Any]) -> Any:
    try:
        return job()
    except BaseException as exc:  # recorded for the assertions
        return exc


# -- defense in depth: the domain's environment and brokers -------------------------------


def test_a_helper_sees_only_its_contract_environment_and_no_user_broker(
        private_display: str, supervisor: helper_domain.HelperDomainSupervisor,
        monkeypatch: pytest.MonkeyPatch) -> None:
    _trusted_interpreter()
    runtime = f"/run/user/{os.getuid()}"
    brokers = [path for path in (f"{runtime}/bus", f"{runtime}/systemd/private")
               if os.path.exists(path) and stat.S_ISSOCK(os.stat(path).st_mode)]
    if not brokers:
        pytest.skip("this host exposes no user bus or service-manager socket to hide")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={runtime}/bus")
    monkeypatch.setenv("LD_PRELOAD", "/nonexistent.so")
    lifecycle = supervisor.open_lifecycle(_grant())
    result = _run(lifecycle, _fixture(_PROBE, *brokers))
    lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    report = json.loads(result.stdout)
    assert "DISPLAY" in report["env"]
    assert set(report["env"]) <= {"DISPLAY", "LANG", "LC_ALL", "LC_CTYPE", "XAUTHORITY"}
    assert report["pidns"] != os.stat("/proc/self/ns/pid").st_ino
    # Each broker socket exists on the host and is unreachable from the domain.
    for path in brokers:
        assert report["connect"][path] in (errno.EACCES, errno.ENOENT), path


def test_an_auth_requiring_display_is_reached_through_the_in_memory_authority(
        xserver: _XServer, supervisor: helper_domain.HelperDomainSupervisor, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The domain hides the user's runtime directory, where a desktop often
    keeps its X authority; the helper reaches an authenticated display through
    the sealed in-memory copy, and without the cookie it cannot."""
    if shutil.which("xauth") is None or shutil.which("mcookie") is None:
        pytest.skip("xauth and mcookie are required")
    cookie = subprocess.run(["mcookie"], capture_output=True, text=True, check=True).stdout.strip()
    server_auth, client_auth, empty_auth = tmp_path / "server", tmp_path / "client", tmp_path / "empty"
    empty_auth.write_bytes(b"")
    proc, display = None, None
    for number in range(200, 230):
        if os.path.exists(f"/tmp/.X{number}-lock"):
            continue
        candidate = f":{number}"
        for path in (server_auth, client_auth):
            subprocess.run(["xauth", "-f", str(path), "add", candidate, ".", cookie], check=True,
                           capture_output=True)
        proc = subprocess.Popen(["Xvfb", candidate, "-auth", str(server_auth), "-nolisten", "tcp",
                                 "-screen", "0", "320x200x24"], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        time.sleep(0.5)
        if proc.poll() is None:
            display = candidate
            break
    if display is None or proc is None:
        pytest.skip("no free display for an auth-requiring Xvfb")
    try:
        monkeypatch.setenv("DISPLAY", display)
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        monkeypatch.delenv("XDG_SESSION_TYPE", raising=False)
        monkeypatch.setenv("XAUTHORITY", str(client_auth))
        lifecycle = supervisor.open_lifecycle(_grant())
        authorized = _run(lifecycle, ["xdotool", "mousemove", "30", "30"])
        assert authorized.returncode == 0, authorized.stderr
        # Control: the same domain, an authority without the cookie.
        monkeypatch.setenv("XAUTHORITY", str(empty_auth))
        unauthorized = _run(lifecycle, ["xdotool", "mousemove", "30", "30"])
        assert unauthorized.returncode != 0 and "open display" in unauthorized.stderr
        assert lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)["status"] == helper_domain.CONFIRMED
    finally:
        proc.terminate()
        proc.wait(5)


# -- 9. closure is not grant authority ------------------------------------------------------


def test_closing_a_cancelled_operations_domain_revives_nothing_and_records_no_effect(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor) -> None:
    grant = _grant()
    lifecycle = supervisor.open_lifecycle(grant)
    revocation = authority.Revocation()
    with request_scope(), authority.revocation_scope(revocation), _operation(grant, lifecycle) as context:
        _helpers._xdotool("mousemove", "30", "30")
        outcome = revocation.revoke("operator")
        assert outcome["grants"][0]["effects_admitted"] == 1
        with pytest.raises(AuthorityRefusedError) as refused:
            _helpers._xdotool("click", "1")
        assert refused.value.code == authority.AUTHORITY_REVOKED
        before = (_rows(context), dict(context.execution.revoked or {}), len(context.execution.permits))
        certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
        after = (_rows(context), dict(context.execution.revoked or {}), len(context.execution.permits))
        assert after == before == ([("pointer.motion", "applied")], before[1], 1)
        assert certificate["status"] == helper_domain.CONFIRMED
        assert certificate["members"]["count"] == 1 and certificate["owner"]["grant_id"] == grant.grant_id
        with pytest.raises(AuthorityRefusedError) as still:
            _helpers._xdotool("mousemove", "31", "31")
        assert still.value.code == authority.AUTHORITY_REVOKED
    with pytest.raises(AuthorityRefusedError) as reopened:
        context.ledger.open(grant, origin="worker")
    assert reopened.value.code == authority.AUTHORITY_REVOKED
    time.sleep(0.3)
    assert observer.count(X.ButtonPress) == 0


def test_a_closure_that_cuts_a_helper_short_says_so_and_releases_nothing(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor) -> None:
    """Closure stops a running helper mid-command and reports it. It never
    acts with the grant, so it releases nothing: the key the helper held stays
    down in the X server (released inputs are outside the guarantee)."""
    lifecycle = supervisor.open_lifecycle(_grant())
    box: Dict[str, Any] = {}
    # xdotool holds each key for a quarter of its --delay: a second here.
    thread = threading.Thread(target=lambda: box.setdefault(
        "result", _safe(lambda: _run(lifecycle, ["xdotool", "type", "--delay", "4000", "--", "ab"]))))
    thread.start()
    a, b = observer.keycodes["a"], observer.keycodes["b"]
    observer.wait_for(X.KeyPress, 1, detail=a)
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    thread.join(10)
    assert certificate["status"] == helper_domain.CONFIRMED
    assert certificate["members"]["interrupted"] == 1
    assert certificate["members"]["timed_out"] == 0  # cut short by the closure, not by its own timeout
    # The certificate says what it cannot rule out and what it never claims.
    assert certificate["held_input"] == helper_domain.HELD_INPUT_POSSIBLE
    assert (certificate["restoration_claimed"], certificate["quiescence_claimed"]) == (False, False)
    assert isinstance(box["result"], helper_domain.HelperDomainLost)
    projected = {"authorization": {"effects": [], "helper_domain": certificate}}
    _compact_authorization(projected)
    assert projected["authorization"]["helper_domain"] == {"status": "confirmed", "members": 1, "interrupted": 1,
                                                           "held_input": "possible"}
    time.sleep(0.3)
    assert observer.count(X.KeyPress, b) == 0
    assert observer.key_down(a)


# -- 10. resource hygiene --------------------------------------------------------------------


def _launchers() -> List[int]:
    """This process's live helper-domain launcher children."""
    found: List[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as stream:
                cmdline = stream.read()
            with open(f"/proc/{entry}/status") as stream:
                ppid = int(next(line.split()[1] for line in stream if line.startswith("PPid:")))
        except (OSError, StopIteration, ValueError):
            continue
        if ppid == os.getpid() and b"_helper_domain_init.py" in cmdline:
            found.append(int(entry))
    return found


def test_finished_helpers_hold_no_descriptors_while_their_operation_runs(
        private_display: str, supervisor: helper_domain.HelperDomainSupervisor) -> None:
    lifecycle = supervisor.open_lifecycle(_grant())
    _run(lifecycle, ["xdotool", "mousemove", "10", "10"])
    before = len(os.listdir("/proc/self/fd"))
    for step in range(40):
        _run(lifecycle, ["xdotool", "mousemove", str(11 + step), "10"])
    # Held one pidfd per finished helper, an operation's fds grew with its
    # helpers (a long animated move issues one per step).
    assert len(os.listdir("/proc/self/fd")) - before <= 2
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    assert certificate["status"] == helper_domain.CONFIRMED
    assert certificate["members"]["count"] == certificate["members"]["exits_observed"] == 41


def test_a_failed_materialization_releases_what_it_started_latches_and_lets_interrupts_through(
        private_display: str, supervisor: helper_domain.HelperDomainSupervisor,
        monkeypatch: pytest.MonkeyPatch) -> None:
    calls: List[str] = []

    def failing(kind: type) -> Callable[..., Any]:
        def verify(*_args: Any) -> Any:
            calls.append(kind.__name__)
            raise kind("the init vanished while it was verified")
        return verify

    assert _launchers() == []
    monkeypatch.setattr(helper_domain, "_verify_init", failing(OSError))
    lifecycle = supervisor.open_lifecycle(_grant())
    for _attempt in range(2):
        with pytest.raises(AuthorityRefusedError) as refused:
            _run(lifecycle, ["xdotool", "mousemove", "10", "10"])
        assert refused.value.code == authority.HELPER_DOMAIN_UNAVAILABLE
    assert calls == ["OSError"]  # latched: the second helper started no launcher
    assert _launchers() == []  # the failed launcher was killed and reaped
    lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    monkeypatch.setattr(helper_domain, "_verify_init", failing(KeyboardInterrupt))
    interrupted = supervisor.open_lifecycle(_grant())
    with pytest.raises(KeyboardInterrupt):
        _run(interrupted, ["xdotool", "mousemove", "10", "10"])
    assert _launchers() == []
    interrupted.close(helper_domain.CAUSE_OPERATION_RETIRED)


# -- 11. a helper killed by its own timeout is counted apart from closure --------------------


def test_a_helper_its_own_timeout_killed_is_counted_apart_from_closure_interruption(
        observer: _Observer, supervisor: helper_domain.HelperDomainSupervisor) -> None:
    """The helper timeout kills a running helper exactly as a closure does -
    mid-command, releasing nothing - so the certificate counts it
    (``timed_out``), says a key may still be down (``held_input``) and never
    also counts it as cut short by the closure (``interrupted``)."""
    lifecycle = supervisor.open_lifecycle(_grant())
    a, b = observer.keycodes["a"], observer.keycodes["b"]
    with pytest.raises(subprocess.TimeoutExpired):
        # xdotool presses each key at once and holds it for a quarter of its
        # --delay (one second here): its own timeout kills it holding "a".
        _run(lifecycle, ["xdotool", "type", "--delay", "4000", "--", "ab"], timeout=0.6)
    observer.wait_for(X.KeyPress, 1, detail=a)
    [member] = lifecycle.ledger()["members"]
    assert (member["timed_out"], member["interrupted"], member["exit_observed"]) == (True, False, True)
    certificate = lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)
    assert certificate["status"] == helper_domain.CONFIRMED
    assert (certificate["members"]["timed_out"], certificate["members"]["interrupted"]) == (1, 0)
    assert certificate["held_input"] == helper_domain.HELD_INPUT_POSSIBLE
    assert (certificate["restoration_claimed"], certificate["quiescence_claimed"]) == (False, False)
    projected = {"authorization": {"effects": [], "helper_domain": certificate}}
    _compact_authorization(projected)
    assert projected["authorization"]["helper_domain"] == {"status": "confirmed", "members": 1, "timed_out": 1,
                                                           "held_input": "possible"}
    time.sleep(0.3)
    assert observer.count(X.KeyPress, b) == 0
    assert observer.key_down(a)  # what held_input warns of: nothing released it


# -- 12. the worker's helper channel: absent or broken, named, lasting, reported -------------


class _WorkerOnlyBackend(_WorkerRoutedBackend):
    """An operation whose one effect is the worker's button press."""

    def click_at(self, x: int, y: int, **_kwargs: Any) -> Any:
        return self._a11y_client.backend_call("click", pid=_RECIPIENT["pid"], window_id=_RECIPIENT["window_id"],
                                              kwargs={"coords": [x, y]}, mutating=True)


def _act_click(client: A11yClient, output: Path) -> Dict[str, Any]:
    """One public best-effort act whose effect is the worker's, from its own
    session: sessions built this way share ``client``'s one worker."""
    session = DesktopSession(_WorkerOnlyBackend(client), output, settle=0, annotate=False)
    try:
        return session.process({"command": "act", "mode": "best_effort", "observe": False, "settle": 0,
                                "action": {"type": "click", "coords": {"x": 30, "y": 30}}})
    finally:
        session.close()


def _wait_ended(server: helper_domain.HelperChannelServer, timeout: float = 10.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    while server.status()["state"] != "ended":
        assert time.monotonic() < deadline, "the supervisor end never recorded that it stopped"
        time.sleep(0.02)
    return server.status()


def test_a_broken_worker_channel_is_named_lasting_and_unreplayable_for_every_grant_and_session(
        observer: _Observer, real_worker: Callable[..., _Worker], tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """One supervisor request answered too late breaks the worker's channel
    (in one second here: the worker's margin is shortened so its deadline
    precedes the client's - an ordering production does not have). Every later
    covered helper of that worker - any grant, any session sharing it -
    refuses at once, names the broken channel and its cause, and is published
    as a refusal no replay clears; the issuer's own helpers are unaffected;
    health reports both ends; only a replaced worker serves again."""
    worker = real_worker(click="button", margin=-9.0)  # deadline: 10 s helper timeout - 9 s
    client = worker.client
    assert client.health()["helper_channel"]["state"] == "open"
    original = client._authorize_helper
    stalled: List[float] = []

    def stall_once(process: Any, request: Any) -> Any:
        if not stalled:
            stalled.append(time.monotonic())
            time.sleep(2.0)  # past the worker's deadline
        return original(process, request)

    monkeypatch.setattr(client, "_authorize_helper", stall_once)
    supervisor = helper_domain.process_supervisor()
    first = _grant(worker=client)
    first_domain = supervisor.open_lifecycle(first)
    started = time.monotonic()
    with pytest.raises(WorkerError) as lost:
        _dispatch(client, first, "click", {"coords": [30, 30]}, "stalled")
    assert lost.value.outcome == "unknown"  # sent before the break: whether it ran is unknown
    assert time.monotonic() - started < 10
    server = client._helper_channel.server
    assert _wait_ended(server)["cause"] in {"reply_failed", "worker_closed"}
    health = client.health()["helper_channel"]
    assert health["state"] == "broken" and health["adopted"] is True
    assert (health["worker"]["state"], health["worker"]["cause"]) == ("broken", "no_reply")
    assert health["supervisor"]["state"] == "ended"
    # A later grant on the same worker: refused at once, before anything is sent.
    second = _grant(worker=client)
    supervisor.open_lifecycle(second)
    started = time.monotonic()
    with pytest.raises(AuthorityRefusedError) as refused:
        _dispatch(client, second, "click", {"coords": [30, 30]}, "later")
    assert time.monotonic() - started < 5
    assert refused.value.code == authority.HELPER_DOMAIN_UNAVAILABLE
    facts = refused.value.receipt["helper_domain"]
    assert {key: facts.get(key) for key in ("stage", "channel", "cause", "until")} == {
        "stage": "binding", "channel": "broken", "cause": "no_reply",
        "until": helper_domain.UNTIL_WORKER_REPLACED}
    assert facts["since"] == health["worker"]["since"]
    assert client.alive  # a refused helper is not a lost worker
    # Two sessions sharing that worker each publish a refusal no replay clears.
    for index in range(2):
        response = _act_click(client, tmp_path / f"session-{index}")
        assert (response["status"], response["outcome"]) == ("refused", "not_applied")
        assert response["retry_allowed"] is False and response["error"] == authority.HELPER_DOMAIN_UNAVAILABLE
        assert response["refusal"]["receipt"]["helper_domain"]["channel"] == "broken"
        assert response["next"]["command"] is None and "worker is replaced" in response["next"]["reason"]
        projected = _project_agent_result("act", response)
        assert projected["postcondition"]["retry_allowed"] is False
        assert projected["postcondition"]["terminal"] is False
    # The issuer's own covered helpers never use the worker's channel.
    own = supervisor.open_lifecycle(_grant())
    assert _run(own, ["xdotool", "mousemove", "40", "40"]).returncode == 0
    observer.wait_for(X.MotionNotify, 1)
    assert own.close(helper_domain.CAUSE_OPERATION_RETIRED)["status"] == helper_domain.CONFIRMED
    time.sleep(0.3)
    assert observer.count(X.ButtonPress) == 0
    # The late request was decided after its dispatch ended: nothing ran.
    assert first_domain.close(helper_domain.CAUSE_OPERATION_RETIRED)["materialized"] is False
    # Only a replaced worker serves again.
    client.restart()
    assert client.health()["helper_channel"]["state"] == "open"
    third = _grant(worker=client)
    supervisor.open_lifecycle(third)
    assert _dispatch(client, third, "click", {"coords": [30, 30]}, "replaced")["value"] == "xdotool"
    observer.wait_for(X.ButtonPress, 1)


def test_a_worker_that_never_adopted_its_channel_says_so_and_refuses_lastingly(
        observer: _Observer, real_worker: Callable[..., _Worker]) -> None:
    worker = real_worker(click="button", adopt=False)
    client = worker.client
    health = client.health()["helper_channel"]
    assert (health["state"], health["adopted"], health["worker"]) == ("absent", False, {"state": "absent"})
    grant = _grant(worker=client)
    lifecycle = helper_domain.process_supervisor().open_lifecycle(grant)
    with pytest.raises(AuthorityRefusedError) as refused:
        _dispatch(client, grant, "click", {"coords": [30, 30]}, "absent")
    assert refused.value.code == authority.HELPER_DOMAIN_UNAVAILABLE
    assert refused.value.receipt["helper_domain"] == {
        "protocol": helper_domain.PROTOCOL, "stage": "binding", "channel": "absent",
        "until": helper_domain.UNTIL_WORKER_REPLACED}
    reason = helper_domain.lasting_refusal_reason(refused.value.receipt)
    assert reason is not None and "never established" in reason
    assert client.alive
    assert lifecycle.close(helper_domain.CAUSE_OPERATION_RETIRED)["materialized"] is False
    time.sleep(0.3)
    assert observer.count(X.ButtonPress) == 0


def test_a_supervisor_end_that_fails_while_serving_is_reported_at_once_and_refuses_lastingly(
        observer: _Observer, real_worker: Callable[..., _Worker], monkeypatch: pytest.MonkeyPatch) -> None:
    """A defect in the supervisor's serving thread ends it. It records why and
    releases its end, so the worker learns now - not at its 30 s deadline -
    the request in flight is ``unknown`` (it had been sent), and every later
    covered helper of that worker refuses as a broken channel."""
    worker = real_worker(click="button")
    client = worker.client
    server = client._helper_channel.server

    def defect(_request: Any) -> Dict[str, Any]:
        raise RuntimeError("injected serving defect")

    monkeypatch.setattr(server, "handle", defect)
    first = _grant(worker=client)
    helper_domain.process_supervisor().open_lifecycle(first)
    started = time.monotonic()
    with pytest.raises(WorkerError) as lost:
        _dispatch(client, first, "click", {"coords": [30, 30]}, "defect")
    assert time.monotonic() - started < 10  # the channel's own deadline is 30 s
    assert lost.value.outcome == "unknown"
    ended = _wait_ended(server)
    assert ended["cause"] == "crashed" and "injected serving defect" in ended["error"]
    health = client.health()["helper_channel"]
    assert health["state"] == "broken"
    assert (health["worker"]["cause"], health["supervisor"]["cause"]) == ("supervisor_closed", "crashed")
    second = _grant(worker=client)
    helper_domain.process_supervisor().open_lifecycle(second)
    with pytest.raises(AuthorityRefusedError) as refused:
        _dispatch(client, second, "click", {"coords": [30, 30]}, "later")
    facts = refused.value.receipt["helper_domain"]
    assert (facts["channel"], facts["cause"], facts["until"]) == ("broken", "supervisor_closed",
                                                                  helper_domain.UNTIL_WORKER_REPLACED)
    assert client.alive
    time.sleep(0.3)
    assert observer.count(X.ButtonPress) == 0


def test_a_supervisor_end_that_stopped_while_idle_shows_in_health_and_the_next_helper_refuses_unsent(
        observer: _Observer, real_worker: Callable[..., _Worker]) -> None:
    """The supervisor end stops while no request is in flight (its read side
    is shut here, standing in for a read failure). Health says the channel is
    broken although the worker has not noticed yet, and the worker's next
    covered helper refuses - it could not be sent, so nothing ran."""
    worker = real_worker(click="button")
    client = worker.client
    server = client._helper_channel.server
    server._sock.shutdown(socket.SHUT_RD)
    assert _wait_ended(server)["state"] == "ended"
    health = client.health()["helper_channel"]
    assert (health["state"], health["worker"], health["supervisor"]["state"]) == ("broken", {"state": "open"},
                                                                                 "ended")
    grant = _grant(worker=client)
    helper_domain.process_supervisor().open_lifecycle(grant)
    started = time.monotonic()
    with pytest.raises(AuthorityRefusedError) as refused:
        _dispatch(client, grant, "click", {"coords": [30, 30]}, "unsent")
    assert time.monotonic() - started < 5
    facts = refused.value.receipt["helper_domain"]
    assert (facts["channel"], facts["cause"], facts["until"]) == ("broken", "send_failed",
                                                                  helper_domain.UNTIL_WORKER_REPLACED)
    assert client.health()["helper_channel"]["worker"]["state"] == "broken"
    assert client.alive
    time.sleep(0.3)
    assert observer.count(X.ButtonPress) == 0


def test_closing_every_daemon_peer_keeps_a_broken_worker_and_its_refusal_names_the_daemons_operator(
        observer: _Observer, real_worker: Callable[..., _Worker], tmp_path: Path) -> None:
    """A daemon owns the session it hosts and the worker under it. Every
    peer closing and a new one connecting replaces nothing - the same worker,
    the same refusal, no button pressed - so the refusal a peer receives,
    whole across the socket, must not prescribe close-and-reopen: it names
    the daemon's operator. And what it names works: the daemon's host
    closing the session stops that worker, and a new daemon over a new
    session presses the button again."""
    client = real_worker(click="button").client
    server = client._helper_channel.server
    server.close()  # the supervisor end stops: the worker's next request cannot be sent
    _wait_ended(server)
    backend = _WorkerOnlyBackend(client)
    # The session's platform owns this worker, as a production session's does.
    backend._platform_owner = Platform(backend, PlatformCapabilities(platform="x11"), a11y_client=client)
    session = DesktopSession(backend, tmp_path / "daemon-session", settle=0, annotate=False)
    daemon = DaemonServer(session, runtime_dir=tmp_path / "runtime", generation=1)
    daemon.start()
    peers: List[DaemonClient] = []

    def act(socket_path: Path) -> Response:
        peer = DaemonClient(socket_path, timeout=30.0)
        peer.handshake(DesktopSession.PROTOCOL_VERSION)
        peers.append(peer)
        return peer.request(Request(command="act", args={
            "mode": "best_effort", "observe": False, "settle": 0,
            "action": {"type": "click", "coords": {"x": 30, "y": 30}}}))

    try:
        pid, instance = client._proc.pid, client.worker_instance_id
        first = act(daemon.socket_path)
        assert first.ok is False and first.result is not None, "the refusal did not cross the socket"
        assert (first.error.code, first.error.retryable) == (authority.HELPER_DOMAIN_UNAVAILABLE, False)
        receipt = first.result["refusal"]["receipt"]
        assert receipt["helper_domain"]["channel"] == "broken"
        refused = AuthorityRefusedError(first.error.code, "the same refusal", receipt=receipt)
        held = sink_refusal_envelope(refused, dispatched=False)["next"]["reason"]  # a caller holding its session
        assert first.result["next"]["command"] is None and first.result["next"]["reason"] != held
        assert first.result["next"]["reason"] == sink_refusal_envelope(
            refused, dispatched=False, owner=session.session_owner)["next"]["reason"]
        act(daemon.socket_path)  # a second peer
        for peer in peers:
            peer.close()
        again = act(daemon.socket_path)
        # Close-and-reopen, followed on a daemon, replaced nothing.
        assert (client._proc.pid, client.worker_instance_id, client.alive, session.closed) == (
            pid, instance, True, False)
        assert (again.ok, again.error.code) == (False, authority.HELPER_DOMAIN_UNAVAILABLE)
    finally:
        for peer in peers:
            peer.close()
        daemon.stop()
    time.sleep(0.3)
    assert observer.count(X.ButtonPress) == 0
    # What the refusal names: the daemon's host closes the session (the daemon
    # command does when SIGINT stops it), which stops this worker ...
    session.close()
    assert not client.alive
    # ... and a new daemon over a new session and worker serves again.
    fresh = real_worker(click="button").client
    successor_session = DesktopSession(_WorkerOnlyBackend(fresh), tmp_path / "successor-session", settle=0,
                                       annotate=False)
    successor = DaemonServer(successor_session, runtime_dir=tmp_path / "runtime", generation=2)
    successor.start()
    try:
        served = act(successor.socket_path)
    finally:
        for peer in peers:
            peer.close()
        successor.stop()
        successor_session.close()
    assert served.ok is True, served
    observer.wait_for(X.ButtonPress, 1)
    time.sleep(0.3)
    assert observer.count(X.ButtonPress) == 1
