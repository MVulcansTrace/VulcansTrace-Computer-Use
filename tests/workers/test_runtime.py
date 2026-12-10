"""L6 — Worker runtime unit tests (fake process layer).

Env composition, refusal-before-command, readiness gating, lifecycle
state machine, and stop/reap ordering — all exercised without a display.
What is asserted is consumer-visible behavior (what is exported, what is
refused, what is launched, what a receipt reports), never the sandbox's
command shape: the fake process layer distinguishes the sandboxed xset
readiness poll from the in-namespace confinement probe and from the
slot-local fontconfig warm by what runs, not by how it is wrapped.  The
live single-worker proof is acceptance
(``campaign_report_live_l6_t2.json``), not a unit test.
"""

from __future__ import annotations

import errno
import gc
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import weakref
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pytest

import src.workers.descriptor_custody as custody_module
import src.workers.runtime as runtime_module
from src.workers.contracts import REQUIRED_XDG_ROOTS, WorkerSpec
from src.workers.runtime import (
    RUNTIME_IDENTITY,
    ConfinementRefused,
    EnvelopeReceipt,
    ReapReceipt,
    WorkerRuntime,
)
import tests.workers.test_descriptor_custody as custody_tests
from src.workers import sandbox_birth
from tests.workers.handler_teardown import TeardownFromAHandler, signal_inside
from tests.workers.keeper_stand_in import StandInReport
from tests.workers.test_construction_custody import _DECOY, _Cut, _Seam, _Tap, _pipe_holders
from tests.workers.test_descriptor_custody import _fd_table, _interrupt_everywhere


def _probe_answer(argv: List[str], probe: str) -> subprocess.CompletedProcess:
    """What the fake process layer returns for the in-namespace confinement probe."""
    if probe == "unlaunchable":
        raise OSError("bwrap: setting up uid map: Permission denied")
    if probe == "silent":
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
    if probe == "exposed":
        verdict = {"proven": False, "failures": ["home /home/u is reachable at /mnt/alias/home/u"]}
        return subprocess.CompletedProcess(argv, 3, stdout=json.dumps(verdict) + "\n", stderr="")
    assert probe == "proven", probe
    verdict = {"proven": True, "failures": []}
    return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(verdict) + "\n", stderr="")


def _is_probe(argv: List[str]) -> bool:
    """The in-namespace confinement probe, recognized by what it runs."""
    return runtime_module._CONFINEMENT_PROBE in argv


def _is_warm(argv: List[str]) -> bool:
    """The slot-local fontconfig warm, recognized by what it runs."""
    return runtime_module._FONTCONFIG_WARM in argv


def _warm_answer(argv: List[str], warm: str) -> subprocess.CompletedProcess:
    """What the fake process layer returns for the font-cache warm."""
    if warm == "timeout":
        raise subprocess.TimeoutExpired(cmd=list(argv), timeout=120.0)
    if warm == "silent":
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
    if warm == "script-error":
        verdict: Dict[str, Any] = {
            "returncode": None, "cache_files": 0, "elapsed_ms": 5,
            "stderr_tail": "", "error": "fonts.conf could not be written",
        }
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(verdict) + "\n", stderr="")
    verdict = {
        "returncode": 1 if warm == "rc1" else 0,
        "cache_files": 0 if warm in ("rc1", "empty") else 3,
        "elapsed_ms": 25,
        "stderr_tail": "",
    }
    return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(verdict) + "\n", stderr="")


def _display_socket_path(argv: List[str], pass_fds: tuple) -> Optional[str]:
    """Where a fake Xvfb binds this envelope's display socket, or ``None``.

    A real Xvfb creates ``/tmp/.X11-unix/X<n>`` — inside the sandbox the
    envelope's own X11 directory — and readiness pins exactly that pathname
    socket.  The fake display stands in for that: its keeper argv mounts the
    X11 directory by descriptor (``--bind-fd <fd> /tmp/.X11-unix``) and that
    descriptor is one of the launch's ``pass_fds``, so the stand-in binds
    through the same descriptor.  ``/proc/self/fd/<fd>/X<n>`` names the very
    directory the runtime pinned and mounts, and it stays inside AF_UNIX's
    107-byte path limit whatever length pytest chose for ``tmp_path``.

    A launch that is not an Xvfb display (the bus keeper) gets ``None``, and
    so does one that models an Xvfb which exits early: such a display never
    produced a socket, and its refusal must stay the readiness refusal.
    """
    try:
        display_at = argv.index("Xvfb") + 1
    except ValueError:
        return None
    if display_at >= len(argv) or re.fullmatch(r":[0-9]+", argv[display_at]) is None:
        return None
    for at, token in enumerate(argv):
        if token not in ("--bind-fd", "--ro-bind-fd") or at + 2 >= len(argv):
            continue
        if argv[at + 2] != "/tmp/.X11-unix":
            continue
        fd = int(argv[at + 1])
        if fd in pass_fds:
            return f"/proc/self/fd/{fd}/X{argv[display_at][1:]}"
    return None


#: The pool this test's slots are direct children of, set by ``owned_pool``.
#: A shared literal pool in host ``/tmp`` would let two tests — or two runs —
#: resolve, prove and reap the same slot directory; the ownership correction
#: refuses exactly that substitution, so every spec here lives in a pool the
#: test owns and takes away with it.
_POOL: Optional[Path] = None


@pytest.fixture(autouse=True)
def owned_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Give this test a pool of its own, with its default slot already there.

    The pool and the slot a runtime is told about are created inside
    ``tmp_path`` before the test body can run, so a launch, proof or reap in
    this module can only ever touch paths the test owns; nothing is removed
    outside the temporary root pytest keeps.
    """
    pool = tmp_path / "pool"
    slot = pool / "slot-1"
    for key in REQUIRED_XDG_ROOTS:
        (slot / key).mkdir(parents=True, exist_ok=True)
    (slot / "artifacts").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sys.modules[__name__], "_POOL", pool)
    return pool


def _pool() -> Path:
    """This test's owned pool (bound by :func:`owned_pool`)."""
    if _POOL is None:
        raise RuntimeError("a spec was built outside the owned_pool fixture")
    return _POOL


#: Every runtime this test built, reaped by handle at teardown when the test
#: leaves it running: an envelope's own ``stop()`` is the only cleanup that may
#: touch what it created, and it is chosen by object, never by pattern.
_OWNED_RUNTIMES: List["WorkerRuntime"] = []

#: What xset prints when a real X server refuses a client that brought no credential (observed on this host's
#: Xvfb): the server's own reason, then xset's line.  R1 credits a negative leg only with such a reason.
_X_AUTH_REJECTED = 'Authorization required, but no authorization protocol specified\n\nxset:  unable to open display ":187"\n'


@pytest.fixture(autouse=True)
def owned_runtimes(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Stop, by handle, the envelopes this test created and left running.

    The survivor and display-socket queries are neutralized so a reap is
    judged on its own receipt rather than on the host's process table; a test
    that patches them itself still wins, because its patch is applied later.
    """
    monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
    monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
    try:
        yield
    finally:
        owned, _OWNED_RUNTIMES[:] = list(_OWNED_RUNTIMES), []
        for runtime in owned:
            try:
                runtime.stop()
            except RuntimeError:
                pass  # never started, or already reaped by the test itself


def _assert_roots_untouched(*specs: WorkerSpec) -> None:
    """A refused declaration created nothing inside the slot it named.

    The directories exist before the refusal, so "refused before any of it is
    made" is asserted against its own slots: every declared root and the
    artifact root are still empty, and nothing was created beside the slot.
    """
    for spec in specs:
        for path in (*spec.xdg_roots.values(), spec.artifact_root):
            assert list(Path(path).iterdir()) == [], f"the refused declaration wrote into {path}"
        assert Path(spec.artifact_root).is_dir()


def _make_declared(spec: WorkerSpec) -> WorkerSpec:
    """Create a declared slot for real, so a refusal is judged on its layout.

    The refusal tests below declare slots that exist (this test owns them), so
    a refusal cannot be an artifact of a missing path; what those tests then
    assert is that the refused runtime created nothing inside them.
    """
    for path in spec.xdg_roots.values():
        os.makedirs(path, mode=0o700, exist_ok=True)
    os.makedirs(spec.artifact_root, exist_ok=True)
    return spec


def _spec(**over) -> WorkerSpec:
    """The default slot of this test, declared inside its owned pool."""
    slot_root = _pool() / "slot-1"
    base = dict(
        slot_id="slot-1",
        runtime=RUNTIME_IDENTITY,
        display=":187",
        bus_address=f"unix:path={slot_root}/bus-socket",
        xdg_roots={key: str(slot_root / key) for key in REQUIRED_XDG_ROOTS},
        app_identity="dotnet run --project App.csproj",
        fixture_set="",
        clipboard="x11-display",
        artifact_root=str(slot_root / "artifacts"),
        policy_context="policy-default",
    )
    base.update(over)
    return WorkerSpec(**base)


class FakePopen:
    """Minimal Popen stand-in for a keeper process (Xvfb or bus).

    ``send_signal`` models the keeper's revoke protocol: on the revoke
    signal the keeper SIGKILLs its launcher, sweeps its sandbox and mirrors
    the launcher's -9.

    An Xvfb launch that is meant to come up binds the display's AF_UNIX
    pathname socket where the real server would, while it is "alive": the
    runtime's readiness then pins the socket it really launched.  The
    stand-in closes the socket — never unlinks it — when the display is
    terminated, killed or revoked, or exits on its own (``exit``): a process's
    descriptors close when it ends, so none is left for the garbage collector
    to close later, inside another test.  Removing the file is the reaping
    runtime's own step, through the X11 directory it pinned.  A launch that
    models an Xvfb exiting early binds nothing, because that display never
    had a socket.

    Like the real keeper it keeps its own copy of the report pipe it was
    handed and writes its report line when it ends after a sweep (stop's
    SIGTERM, the revoke signal, its launcher's own end - or, launched with
    ``_KEEPER_NO_SUBREAPER``, that it launched nothing); a ``kill`` (SIGKILL)
    ends it without a report, as it ends a real keeper.
    """

    def __init__(self, argv: List[str], env: Dict[str, str], *, exit_code: Optional[int] = None,
                 pass_fds: tuple = ()):
        self.argv = list(argv)
        self.env = dict(env)
        self.pass_fds = tuple(pass_fds)
        self._exit_code = exit_code
        self.returncode = exit_code
        self.terminated = False
        self.killed = False
        self.signals: List[int] = []
        self.display_socket: Optional[socket.socket] = None
        #: Where the socket was bound, as a host path (for a stand-in no runtime installed: ``_vanish``).
        self.socket_file: Optional[str] = None
        self.report = StandInReport(self.argv, self.pass_fds)
        if exit_code == runtime_module._KEEPER_NO_SUBREAPER:
            self.report.launched_nothing("PR_SET_CHILD_SUBREAPER failed: nothing was launched")
        elif exit_code is not None:
            self.report.swept(exit_code)
        if exit_code is None:
            socket_path = _display_socket_path(self.argv, self.pass_fds)
            if socket_path is not None:
                bound = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    bound.bind(socket_path)
                except OSError:
                    bound.close()
                    raise
                self.display_socket = bound
                self.socket_file = os.path.realpath(socket_path)

    def _close_display_socket(self) -> None:
        """Drop the stand-in's socket descriptor; the socket file stays put."""
        if self.display_socket is not None:
            self.display_socket.close()
            self.display_socket = None

    def poll(self) -> Optional[int]:
        return self._exit_code

    def terminate(self) -> None:
        self.terminated = True
        self._exit_code = 0
        self._close_display_socket()
        self.report.swept(0)

    def kill(self) -> None:
        self.killed = True
        self._exit_code = -9
        self._close_display_socket()
        self.report.drop()

    def send_signal(self, sig: int) -> None:
        self.signals.append(sig)
        if sig == runtime_module._KEEPER_REVOKE_SIGNAL:
            self._exit_code = -9
            self.returncode = -9
            self._close_display_socket()
            self.report.swept(-9)

    def exit(self, code: int) -> None:
        """The process ends by itself with ``code``; its socket descriptor closes with it."""
        self._exit_code = code
        self.returncode = code
        self._close_display_socket()
        self.report.swept(code)

    def wait(self, timeout: float = 0) -> int:
        return self._exit_code if self._exit_code is not None else 0


def _vanish(proc: FakePopen) -> None:
    """End a stand-in keeper no runtime installed, as the lifetime spawner ends a keeper nobody adopted.

    The display it models never ran (a real launch waits behind its gate until the installed keeper's gate is
    released), so it leaves no socket file either: the stand-in's own, removed by path.
    """
    proc.kill()
    if proc.socket_file is not None and os.path.lexists(proc.socket_file):
        os.unlink(proc.socket_file)


class FakeClock:
    """Clock that advances only when the runtime sleeps."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _runtime(
    spec: Optional[WorkerSpec] = None,
    *,
    ready_after: int = 0,
    xvfb_exit: Optional[int] = None,
    probe: str = "proven",
    probe_calls: Optional[List[List[str]]] = None,
    pool: Optional[Path] = None,
    siblings: tuple = (),
    warm: str = "warmed",
    warm_calls: Optional[List[Dict[str, Any]]] = None,
    unauth_probe: str = "reject",
) -> tuple:
    """Build a runtime with recorded fakes.

    ``ready_after`` = number of xset polls that fail before readiness;
    ``probe`` = how the in-namespace confinement probe answers (see
    ``_probe_answer``); its launches are appended to ``probe_calls``.
    ``warm`` = how the font-cache warm answers (see ``_warm_answer``);
    its launches are appended to ``warm_calls``.
    ``pool``/``siblings`` are the declaration: the default spec's slot is
    this test's own ``pool/slot-1``, alone in that pool.
    """
    spec = spec or _spec()
    pool = _pool() if pool is None else pool
    clock = FakeClock()
    popens: List[FakePopen] = []
    xset_calls: List[Dict[str, str]] = []
    state = {"polls": 0}

    def fake_popen(argv, *, env, pass_fds=()):
        proc = FakePopen(argv, env, exit_code=xvfb_exit, pass_fds=pass_fds)
        popens.append(proc)
        return proc

    def fake_runner(argv, *, env, timeout, pass_fds=()):
        if "xset" in argv:
            if env.get("XAUTHORITY") == runtime_module._UNAUTHENTICATED_XAUTHORITY:
                if unauth_probe == "oserror":
                    raise OSError("unauthenticated xset failed")
                if unauth_probe == "timeout":
                    raise subprocess.TimeoutExpired(cmd=list(argv), timeout=timeout)
                if unauth_probe == "accept":
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
                # A real X server refuses a client without the credential with its own reason (R1's signature);
                # an absent display or broken transport prints only xset's own line.
                stderr = (f'xset:  unable to open display "{env.get("DISPLAY")}"\n' if unauth_probe == "transport"
                          else _X_AUTH_REJECTED)
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr=stderr)
            xset_calls.append(dict(env))
            ok = state["polls"] >= ready_after
            state["polls"] += 1
            return subprocess.CompletedProcess(
                argv, 0 if ok else 1, stdout="", stderr=""
            )
        if _is_probe(argv):
            if probe_calls is not None:
                probe_calls.append(list(argv))
            return _probe_answer(argv, probe)
        if _is_warm(argv):
            if warm_calls is not None:
                warm_calls.append({"argv": list(argv), "env": dict(env), "timeout": timeout})
            return _warm_answer(argv, warm)
        if list(argv)[:1] == ["xauth"]:
            # xauth's contract here: the credential lands in the scratch file
            # named after ``-f`` (the runtime reads exactly that file back and
            # installs it itself), so a fake that only returns rc 0 would make
            # the credential setup fail closed.
            Path(argv[2]).write_bytes(b"fake-mit-magic-cookie-1")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    runtime = WorkerRuntime(
        spec,
        pool=pool,
        siblings=siblings,
        runner=fake_runner,
        popen=fake_popen,
        clock=clock,
        sleep=clock.sleep,
    )
    _OWNED_RUNTIMES.append(runtime)
    return runtime, popens, xset_calls, clock


# ── payload_env ────────────────────────────────────────────────────────────

class TestPayloadEnv:
    def test_worker_display_set(self, monkeypatch):
        monkeypatch.setenv("DISPLAY", ":0")
        runtime, *_ = _runtime()
        env = runtime.payload_env()
        assert env["DISPLAY"] == ":187"

    def test_host_display_dropped(self, monkeypatch):
        monkeypatch.setenv("DISPLAY", ":0")
        runtime, *_ = _runtime()
        env = runtime.payload_env()
        assert env["DISPLAY"] != ":0"

    def test_host_session_bus_dropped(self, monkeypatch):
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/host-bus")
        runtime, *_ = _runtime()
        env = runtime.payload_env()
        assert "DBUS_SESSION_BUS_ADDRESS" not in env

    def test_host_ipc_and_network_helpers_dropped(self, monkeypatch):
        # The host's system bus, accessibility bus, agent socket and audio
        # endpoints are host IPC/network authority: a worker gets none of it.
        for key, value in {
            "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/run/dbus/system_bus_socket",
            "DBUS_STARTER_ADDRESS": "unix:path=/tmp/starter",
            "DBUS_STARTER_BUS_TYPE": "session",
            "AT_SPI_BUS_ADDRESS": "unix:path=/tmp/at-spi",
            "SESSION_MANAGER": "local/host:/tmp/.ICE-unix/1",
            "ICEAUTHORITY": "/home/u/.ICEauthority",
            "SSH_AUTH_SOCK": "/home/u/.ssh/agent.sock",
            "PULSE_SERVER": "unix:/tmp/pulse-socket",
            "PIPEWIRE_REMOTE": "pipewire-0",
        }.items():
            monkeypatch.setenv(key, value)
        runtime, *_ = _runtime()
        env = runtime.payload_env()
        for key in (
            "DBUS_SYSTEM_BUS_ADDRESS", "DBUS_STARTER_ADDRESS", "DBUS_STARTER_BUS_TYPE",
            "AT_SPI_BUS_ADDRESS", "SESSION_MANAGER", "ICEAUTHORITY",
            "SSH_AUTH_SOCK", "PULSE_SERVER", "PIPEWIRE_REMOTE",
        ):
            assert key not in env, key

    def test_wayland_vars_suppressed(self, monkeypatch):
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        runtime, *_ = _runtime()
        env = runtime.payload_env()
        assert "WAYLAND_DISPLAY" not in env
        assert env["XDG_SESSION_TYPE"] == "x11"

    def test_extra_env_cannot_override_isolation(self):
        runtime, *_ = _runtime()
        with pytest.raises(ValueError):
            runtime.payload_env({"DISPLAY": ":188"})


# ── The envelope's environment is built, never inherited ───────────────────

#: A host value that exists only in this test's environment: a synthetic
#: credential that must never reach a worker, in any form.
_SYNTHETIC_SECRET_NAME = "VTCU_D6_SYNTHETIC_SECRET"
_SYNTHETIC_SECRET_VALUE = "synthetic-not-a-real-credential"

#: One name per class of host authority that the older host-drop tests do
#: not already cover: a loader, an interpreter, a plugin search path, a
#: font selection and a config search directory.  Every such name is
#: refused by the same rule, so the exhaustive inventory of them is
#: external adversarial evidence, not a unit table.
_HOST_AUTHORITY_NAMES = (
    "LD_PRELOAD", "PYTHONPATH", "GTK_PATH", "FONTCONFIG_PATH", "XDG_CONFIG_DIRS",
)


class TestTheEnvelopeEnvironmentIsBuiltNotInherited:
    """No host value is a worker input: the envelope builds its own environment."""

    def test_an_arbitrary_host_credential_never_reaches_the_payload(self, monkeypatch):
        monkeypatch.setenv(_SYNTHETIC_SECRET_NAME, _SYNTHETIC_SECRET_VALUE)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "synthetic-not-a-real-key")
        runtime, *_ = _runtime()
        env = runtime.payload_env()
        assert _SYNTHETIC_SECRET_NAME not in env
        assert "AWS_ACCESS_KEY_ID" not in env
        assert _SYNTHETIC_SECRET_VALUE not in env.values()

    def test_a_host_value_never_outranks_the_worker_owned_values(self, tmp_path, monkeypatch):
        host_home = tmp_path / "host-home"
        host_home.mkdir()
        monkeypatch.setenv("HOME", str(host_home))
        monkeypatch.setenv("PATH", "/host/poison/path")
        monkeypatch.setenv("LANG", "host_LANG")
        monkeypatch.setenv("LC_ALL", "host_LC_ALL")
        monkeypatch.setenv("TMPDIR", "/host/tmp")
        monkeypatch.setenv("DISPLAY", ":0")
        monkeypatch.setenv("XAUTHORITY", "/host/xauthority")
        monkeypatch.setenv("XDG_CONFIG_HOME", "/host/config")
        monkeypatch.setenv("XDG_DATA_HOME", "/host/data")
        monkeypatch.setenv("XDG_CACHE_HOME", "/host/cache")
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/host/run")
        monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
        runtime, *_ = _runtime()
        env = runtime.payload_env()
        # What the worker owns is what a payload sees.
        assert env["DISPLAY"] == ":187"
        assert env["XDG_SESSION_TYPE"] == "x11"
        assert env["HOME"] == str(Path(runtime._spec.xdg_roots["home_dir"]).resolve())
        assert env["XDG_CONFIG_HOME"] == str(Path(runtime._spec.xdg_roots["config_dir"]).resolve())
        # Not one host value survives into the payload.
        for host_value in (
            "/host/poison/path", "host_LANG", "host_LC_ALL", "/host/tmp", ":0",
            "/host/xauthority", "/host/config", "/host/data", "/host/cache",
            "/host/run", "wayland", str(host_home),
        ):
            assert host_value not in env.values(), host_value

    def test_no_host_loader_interpreter_or_plugin_name_is_exported_to_the_payload(self, monkeypatch):
        for name in _HOST_AUTHORITY_NAMES:
            monkeypatch.setenv(name, "/host/authority")
        runtime, *_ = _runtime()
        env = runtime.payload_env()
        for name in _HOST_AUTHORITY_NAMES:
            assert name not in env, name


# ── Per-call values are qualified, not a free-form override ────────────────

class TestPerCallValuesAreQualified:
    """``extra`` is a qualified exception API: only the authorized inputs pass."""

    def test_an_unrecognized_per_call_name_is_refused(self):
        # One rule refuses every name the envelope neither carries nor
        # qualifies: an arbitrary name, and a host-authority class (a
        # loader) that would re-open the host's own authority.  The
        # exhaustive inventory of such names is external adversarial
        # evidence, not a unit table.
        runtime, *_ = _runtime()
        for name, value in (
            (_SYNTHETIC_SECRET_NAME, _SYNTHETIC_SECRET_VALUE),
            ("LD_PRELOAD", "/host/authority"),
        ):
            with pytest.raises(ValueError):
                runtime.payload_env({name: value})

    def test_a_qualified_application_input_is_accepted(self):
        runtime, *_ = _runtime()
        env = runtime.payload_env({"DOTNET_ROOT": "/usr/lib/dotnet"})
        assert env["DOTNET_ROOT"] == "/usr/lib/dotnet"
        # The qualified value is layered on; the envelope keeps its own values.
        assert env["DISPLAY"] == runtime._spec.display
        assert env["HOME"] == str(Path(runtime._spec.xdg_roots["home_dir"]).resolve())

    def test_a_qualified_application_input_with_another_value_is_refused(self):
        runtime, *_ = _runtime()
        with pytest.raises(ValueError):
            runtime.payload_env({"DOTNET_ROOT": "/usr/local/share/dotnet"})

    def test_a_qualified_name_spelled_in_another_case_is_refused(self):
        runtime, *_ = _runtime()
        with pytest.raises(ValueError):
            runtime.payload_env({"dotnet_root": "/usr/lib/dotnet"})

    def test_a_trusted_worker_value_may_be_repeated_but_never_changed(self):
        runtime, *_ = _runtime()
        path = runtime.payload_env()["PATH"]
        # Repeating a worker-owned value identically changes nothing.
        assert runtime.payload_env({"PATH": path})["PATH"] == path
        # Changing it is refused: the envelope owns its own values.
        with pytest.raises(ValueError):
            runtime.payload_env({"PATH": path + ":/host/poison"})

    @pytest.mark.parametrize("extra", [
        {"VT_MACHINE_MODE": 1},
        {1: "value"},
        {"": "value"},
        ["VT_MACHINE_MODE", "1"],
    ], ids=["a-number-value", "a-number-name", "an-empty-name", "a-list"])
    def test_a_per_call_value_that_is_not_a_name_and_a_string_is_refused(self, extra):
        runtime, *_ = _runtime()
        with pytest.raises(ValueError):
            runtime.payload_env(extra)

    def test_a_refused_per_call_value_never_dispatches_a_payload(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        runtime, *_ = _runtime()
        assert runtime.start().ready is True
        dispatched: List[List[str]] = []
        inner = runtime._runner

        def recording(argv, *, env, timeout, pass_fds=()):
            dispatched.append(list(argv))
            return inner(argv, env=env, timeout=timeout, pass_fds=pass_fds)

        runtime._runner = recording
        try:
            with pytest.raises(ValueError):
                runtime.run(
                    ["echo", "must-not-run"], timeout=5.0,
                    extra_env={_SYNTHETIC_SECRET_NAME: _SYNTHETIC_SECRET_VALUE},
                )
            assert dispatched == []
        finally:
            monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
            monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
            runtime.stop()


# ── payload_command ────────────────────────────────────────────────────────

class TestPayloadCommand:
    def test_missing_dbus_run_session_refused(self, monkeypatch):
        monkeypatch.setattr(
            "src.workers.runtime.shutil.which",
            lambda name, path=None: "/usr/bin/bwrap" if name == "bwrap" else None,
        )
        runtime, *_ = _runtime()
        with pytest.raises(RuntimeError):
            runtime.payload_command(["a"])

    def test_missing_bwrap_refused(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda _, path=None: None)
        runtime, *_ = _runtime()
        with pytest.raises(RuntimeError):
            runtime.payload_command(["a"])

    @pytest.mark.parametrize("home", ["checkout", "inside"], ids=["the-checkout-itself", "inside-the-checkout"])
    def test_a_home_inside_the_read_grant_is_refused_before_any_command(self, monkeypatch, home):
        # The checkout is the read grant; a protected home at or inside it
        # would make the grant expose private state, so nothing exists to run.
        checkout = Path(runtime_module.__file__).resolve().parents[2]
        monkeypatch.setenv("HOME", str(checkout if home == "checkout" else checkout / "src"))
        runtime, *_ = _runtime()
        with pytest.raises(ConfinementRefused):
            runtime.payload_command(["a"])


# ── start / readiness ──────────────────────────────────────────────────────

class TestStart:
    def test_display_envelope_starts_and_reports_receipt(self, tmp_path, monkeypatch):
        runtime, popens, *_ = _runtime()
        receipt = runtime.start()
        assert len(popens) == 1  # one display envelope, on the worker's display
        assert receipt.ready is True
        assert receipt.isolation_backend == "bwrap"
        assert receipt.isolation_proven is True
        assert receipt.runtime == RUNTIME_IDENTITY
        assert receipt.display == ":187"

    def test_readiness_polls_until_ready(self, monkeypatch):
        runtime, _, xset_calls, _ = _runtime(ready_after=2)

        receipt = runtime.start()
        assert receipt.ready is True
        # 2 failed polls + 1 answer (positive leg), then R1's confirming positive leg after the negative one.
        assert len(xset_calls) == 4

    def test_xvfb_early_exit_refuses(self, monkeypatch):
        runtime, _, _, _ = _runtime(xvfb_exit=1)

        receipt = runtime.start()
        assert receipt.ready is False

    def test_readiness_timeout_refuses(self, monkeypatch):
        runtime, _, _, clock = _runtime(ready_after=10_000)

        receipt = runtime.start(readiness_timeout=0.5)
        assert receipt.ready is False
        assert clock.now >= 0.5  # clock advanced via injected sleep

    def test_double_start_refused(self, monkeypatch):
        runtime, *_ = _runtime()

        runtime.start()
        with pytest.raises(RuntimeError):
            runtime.start()

    def test_wrong_runtime_identity_refused(self):
        with pytest.raises(ValueError):
            WorkerRuntime(_spec(runtime="wayland-nested"), pool=_pool(), siblings=())


class TestConfinementReadiness:
    """``isolation_proven`` is what the in-namespace probe observed — nothing else."""

    def _start(self, monkeypatch, probe: str, **kw) -> tuple:
        runtime, popens, *_ = _runtime(probe=probe, **kw)

        return runtime, popens, runtime.start()

    def test_leaking_boundary_refuses_before_any_display(self, monkeypatch):
        _, popens, receipt = self._start(monkeypatch, "exposed")
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        assert popens == []

    def test_probe_exit_zero_without_a_verdict_is_not_proof(self, monkeypatch):
        _, popens, receipt = self._start(monkeypatch, "silent")
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        assert popens == []

    def test_probe_that_cannot_launch_refuses(self, monkeypatch):
        _, popens, receipt = self._start(monkeypatch, "unlaunchable")
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        assert popens == []

    def test_unconfinable_layout_never_launches_the_probe(self, monkeypatch):
        checkout = Path(runtime_module.__file__).resolve().parents[2]
        monkeypatch.setenv("HOME", str(checkout))
        probe_calls: List[List[str]] = []
        _, popens, receipt = self._start(monkeypatch, "proven", probe_calls=probe_calls)
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        assert probe_calls == []
        assert popens == []

    @pytest.mark.parametrize("artifact_beside_slot", [True, False],
                             ids=["artifact-root-beside-the-slot", "artifact-root-in-a-subdirectory"])
    def test_a_slot_whose_roots_share_no_parent_is_refused_before_any_of_it_is_made(
        self, monkeypatch, artifact_beside_slot,
    ):
        probe_calls: List[List[str]] = []
        pool = _pool()
        # The declared slot really exists, so the refusal is about the layout
        # (two parents for one slot) and not about a missing path.
        slot = pool / "slot-x"
        artifact_root = pool / "slot-x-artifacts" if artifact_beside_slot else pool / "shared" / "artifacts"
        spec = _make_declared(_spec(
            xdg_roots={key: str(slot / key) for key in REQUIRED_XDG_ROOTS},
            artifact_root=str(artifact_root),
        ))
        runtime, popens, *_ = _runtime(spec, probe_calls=probe_calls, pool=pool)
        receipt = runtime.start()
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        assert (probe_calls, popens) == ([], [])
        _assert_roots_untouched(spec)

    @pytest.mark.parametrize("declaration", [
        "nothing", "no-siblings", "no-pool", "pool-none", "pool-empty", "siblings-none", "siblings-a-string",
    ])
    def test_a_runtime_not_told_its_domain_never_exists(self, declaration):
        # A missing declaration must never read as "no siblings" or as "the
        # slot's parent is the pool": there is no runtime to start or run.
        pool = _pool()
        declared = {
            "nothing": {},
            "no-siblings": {"pool": pool},
            "no-pool": {"siblings": ()},
            "pool-none": {"pool": None, "siblings": ()},
            "pool-empty": {"pool": "", "siblings": ()},
            "siblings-none": {"pool": pool, "siblings": None},
            "siblings-a-string": {"pool": pool, "siblings": "slot-2"},
        }[declaration]
        with pytest.raises(TypeError):
            WorkerRuntime(_spec(), **declared)

    @pytest.mark.parametrize("contradiction", [
        "slot-below-the-declared-pool",
        "sibling-outside-the-declared-pool",
        "sibling-sharing-the-own-slot",
    ])
    def test_a_declaration_the_layout_contradicts_is_refused_before_any_of_it_is_made(
        self, monkeypatch, contradiction,
    ):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        probe_calls: List[List[str]] = []
        pool = _pool()
        # Every declared slot really exists, so the refusal is about the
        # contradicted layout rather than about a missing path.
        pristine = pool / "slot-y"
        if contradiction == "slot-below-the-declared-pool":
            slot, declared_pool, sibling = pool / "grpA" / "slot-1", pool, None
        elif contradiction == "sibling-outside-the-declared-pool":
            slot, declared_pool, sibling = pristine, pool, pool.parent / "elsewhere" / "slot-2"
        else:
            slot, declared_pool, sibling = pristine, pool, pristine
        spec = _make_declared(_spec(
            xdg_roots={key: str(slot / key) for key in REQUIRED_XDG_ROOTS},
            artifact_root=str(slot / "artifacts"),
        ))
        siblings = () if sibling is None else (_make_declared(_spec(
            slot_id="slot-2", display=":188",
            xdg_roots={key: str(sibling / key) for key in REQUIRED_XDG_ROOTS},
            artifact_root=str(sibling / "artifacts"),
        )),)
        runtime, popens, *_ = _runtime(spec, probe_calls=probe_calls, pool=declared_pool, siblings=siblings)
        with pytest.raises(ConfinementRefused):
            runtime.payload_command(["true"])
        receipt = runtime.start()
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        assert (probe_calls, popens) == ([], [])
        _assert_roots_untouched(spec, *siblings)

    def test_a_slot_that_moved_since_its_proof_is_reported_without_launching_anything(self, monkeypatch):
        probe_calls: List[List[str]] = []
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        runtime, popens, receipt = self._start(monkeypatch, "proven", probe_calls=probe_calls)
        assert (receipt.ready, receipt.isolation_proven) == (True, True)
        assert runtime.confinement_refusal() is None
        launched = (len(probe_calls), len(popens))
        # The slot really moves out of the declared pool: the same declaration
        # now names a different directory, and nothing may be launched into it.
        pool = _pool()
        moved = pool.parent / "moved" / "slot-1"
        moved.parent.mkdir()
        (pool / "slot-1").rename(moved)
        runtime._spec.xdg_roots = {key: str(moved / key) for key in REQUIRED_XDG_ROOTS}
        runtime._spec.artifact_root = str(moved / "artifacts")
        assert runtime.confinement_refusal() is not None
        with pytest.raises(ConfinementRefused):
            runtime.run(["true"], timeout=5.0)
        assert (len(probe_calls), len(popens)) == launched

    def test_an_identity_refusal_while_building_the_display_command_is_a_receipt(self, monkeypatch):
        # Finding 9: a swap between the plan and the command's descriptors
        # refuses the Xvfb launch; a standalone caller gets the not-ready
        # receipt, not a raised exception.
        def refuse(self, plan, inner, **_options):
            raise ConfinementRefused("slot identity refused: the own slot moved")

        monkeypatch.setattr(WorkerRuntime, "_command_for", refuse)
        runtime, popens, *_ = _runtime()
        receipt = runtime.start()
        assert (receipt.ready, receipt.isolation_proven) == (False, False)
        assert receipt.detail == "filesystem confinement refused: slot identity refused: the own slot moved"
        assert popens == []

    def test_a_swapped_display_socket_is_a_confinement_refusal_not_an_identity_escape(self, monkeypatch):
        # Finding 10: the display-socket re-check refuses dispatches as
        # confinement refusals, so claim()/run_payload answer callers with
        # the refusal instead of letting a SlotIdentityRefused escape.
        runtime, popens, receipt = self._start(monkeypatch, "proven")
        assert receipt.ready is True
        socket_path = runtime._display_socket
        assert socket_path is not None
        twin = socket_path.with_name(socket_path.name + ".swapped")
        replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            replacement.bind(str(twin))
            os.replace(twin, socket_path)
        finally:
            replacement.close()

        refusal = runtime.confinement_refusal()
        assert refusal is not None
        assert "is now inode" in refusal
        with pytest.raises(ConfinementRefused):
            runtime.run(["true"], timeout=5.0)

    def test_run_after_an_unproven_start_never_dispatches(self, monkeypatch):
        runtime, _, _ = self._start(monkeypatch, "exposed")
        dispatched: List[Any] = []
        runtime._runner = lambda argv, **kw: dispatched.append(argv)
        with pytest.raises(RuntimeError):
            runtime.run(["true"], timeout=5.0)
        assert dispatched == []

    @pytest.mark.parametrize("refusal", ["probe_exposed", "xauth_missing"])
    def test_stop_after_a_refused_start_is_clean(self, monkeypatch, refusal):
        # A refused start launched no display; teardown (the supervisor's
        # reset/shutdown) must still reap it rather than fail.
        if refusal == "xauth_missing":
            monkeypatch.setattr(
                "src.workers.runtime.shutil.which",
                lambda name, path=None: None if name == "xauth" else f"/usr/bin/{name}",
            )
        runtime, _, receipt = self._start(monkeypatch, "exposed" if refusal == "probe_exposed" else "proven")
        assert receipt.ready is False
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        reap = runtime.stop()
        assert reap.clean is True
        assert reap.xvfb_killed is False


# ── font cache warm ────────────────────────────────────────────────────────

def _fonts_conf_path(spec: WorkerSpec) -> str:
    """The host-computed warm selection the envelope must export."""
    return str(Path(spec.xdg_roots["cache_dir"]).resolve() / "vtcu-fontconfig" / "fonts.conf")


class TestFontCache:
    """The warm is slot data rebuilt by every start; readiness never depends on it."""

    def _started(self, monkeypatch, **kw) -> tuple:
        runtime, popens, xset_calls, clock = _runtime(**kw)
        return runtime, popens, runtime.start()

    def test_a_warmed_start_selects_the_slot_cache_for_every_payload(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.setenv("FONTCONFIG_FILE", "/host/fonts.conf")
        warm_calls: List[Dict[str, Any]] = []
        runtime, popens, receipt = self._started(monkeypatch, warm_calls=warm_calls)
        expected = _fonts_conf_path(runtime._spec)
        assert receipt.ready is True
        assert receipt.isolation_proven is True
        assert receipt.font_cache["state"] == "warmed"
        assert receipt.font_cache["fontconfig_file"] == expected
        assert receipt.font_cache["cache_dir"] == str(Path(expected).parent)
        assert receipt.font_cache["cache_files"] >= 1
        assert len(warm_calls) == 1  # one warm per start, inside the sandbox
        assert runtime.payload_env()["FONTCONFIG_FILE"] == expected  # host value overridden
        assert receipt.to_dict()["font_cache"]["state"] == "warmed"

    def test_a_missing_fc_cache_reports_unavailable_and_exports_nothing(self, monkeypatch):
        monkeypatch.setattr(
            "src.workers.runtime.shutil.which",
            lambda name, path=None: None if name == "fc-cache" else f"/usr/bin/{name}",
        )
        monkeypatch.delenv("FONTCONFIG_FILE", raising=False)
        warm_calls: List[Dict[str, Any]] = []
        runtime, popens, receipt = self._started(monkeypatch, warm_calls=warm_calls)
        assert receipt.ready is True
        assert receipt.isolation_proven is True
        assert receipt.font_cache["state"] == "unavailable"
        assert receipt.font_cache["detail"]
        assert warm_calls == []  # nothing launched, nothing created
        assert "FONTCONFIG_FILE" not in runtime.payload_env()

    @pytest.mark.parametrize(
        "warm", ["rc1", "empty", "silent", "script-error", "timeout"],
        ids=["fc-cache-fails", "no-cache-files", "no-verdict", "warm-reports-an-error", "warm-timeout"],
    )
    def test_a_failed_warm_is_reported_but_never_gates_readiness(self, monkeypatch, warm):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.delenv("FONTCONFIG_FILE", raising=False)
        runtime, popens, receipt = self._started(monkeypatch, warm=warm)
        assert receipt.ready is True
        assert receipt.isolation_proven is True
        assert receipt.font_cache["state"] == "failed"
        assert receipt.font_cache["detail"]
        assert "FONTCONFIG_FILE" not in runtime.payload_env()

    def test_a_warmed_start_never_adopts_a_host_fontconfig_setting(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.setenv("FONTCONFIG_FILE", "/host/fonts.conf")
        monkeypatch.setenv("FONTCONFIG_PATH", "/host/fontconfig")
        monkeypatch.setenv("FONTCONFIG_SYSROOT", "/host/fontroot")
        runtime, popens, receipt = self._started(monkeypatch)
        assert receipt.font_cache["state"] == "warmed"
        env = runtime.payload_env()
        # The slot's own warmed cache is the only fontconfig selection.
        assert env["FONTCONFIG_FILE"] == _fonts_conf_path(runtime._spec)
        assert "FONTCONFIG_PATH" not in env
        assert "FONTCONFIG_SYSROOT" not in env
        for host_value in ("/host/fonts.conf", "/host/fontconfig", "/host/fontroot"):
            assert host_value not in env.values(), host_value

    def test_a_failed_warm_never_restores_a_host_fontconfig_setting(self, monkeypatch):
        # One failed warm is the representative: every failure mode of the
        # warm ends in the same state, and the older test above already
        # walks each of them.
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.setenv("FONTCONFIG_FILE", "/host/fonts.conf")
        monkeypatch.setenv("FONTCONFIG_PATH", "/host/fontconfig")
        monkeypatch.setenv("FONTCONFIG_SYSROOT", "/host/fontroot")
        runtime, popens, receipt = self._started(monkeypatch, warm="rc1")
        assert receipt.font_cache["state"] == "failed"
        env = runtime.payload_env()
        # No warm, no fontconfig selection - and no host one either.
        assert "FONTCONFIG_FILE" not in env
        assert "FONTCONFIG_PATH" not in env
        assert "FONTCONFIG_SYSROOT" not in env
        for host_value in ("/host/fonts.conf", "/host/fontconfig", "/host/fontroot"):
            assert host_value not in env.values(), host_value

    def test_an_unavailable_warm_never_restores_a_host_fontconfig_setting(self, monkeypatch):
        monkeypatch.setattr(
            "src.workers.runtime.shutil.which",
            lambda name, path=None: None if name == "fc-cache" else f"/usr/bin/{name}",
        )
        monkeypatch.setenv("FONTCONFIG_FILE", "/host/fonts.conf")
        monkeypatch.setenv("FONTCONFIG_PATH", "/host/fontconfig")
        monkeypatch.setenv("FONTCONFIG_SYSROOT", "/host/fontroot")
        runtime, popens, receipt = self._started(monkeypatch)
        assert receipt.font_cache["state"] == "unavailable"
        env = runtime.payload_env()
        assert "FONTCONFIG_FILE" not in env
        assert "FONTCONFIG_PATH" not in env
        assert "FONTCONFIG_SYSROOT" not in env
        for host_value in ("/host/fonts.conf", "/host/fontconfig", "/host/fontroot"):
            assert host_value not in env.values(), host_value

    def test_a_refused_start_never_attempts_the_warm(self, monkeypatch):
        warm_calls: List[Dict[str, Any]] = []
        runtime, popens, receipt = self._started(monkeypatch, probe="exposed", warm_calls=warm_calls)
        assert receipt.ready is False
        assert receipt.font_cache == {"state": "not_attempted"}
        assert warm_calls == []
        assert popens == []


# ── run ────────────────────────────────────────────────────────────────────

class TestRun:
    def test_run_before_start_refused(self):
        runtime, *_ = _runtime()
        with pytest.raises(RuntimeError) as excinfo:
            runtime.run(["true"], timeout=5.0)
        # A never-started envelope is a caller error, not a dead envelope.
        assert not isinstance(excinfo.value, runtime_module.EnvelopeNotLive)


# ── stop / reap ────────────────────────────────────────────────────────────

class TestStop:
    def _started_runtime(self, monkeypatch) -> tuple:
        runtime, popens, *_ = _runtime()
        runtime.start()
        return runtime, popens

    def test_stop_terminates_xvfb(self, monkeypatch):
        runtime, popens = self._started_runtime(monkeypatch)
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        receipt = runtime.stop()
        assert popens[0].terminated is True
        assert receipt.xvfb_killed is True
        assert receipt.clean is True

    def test_stop_reports_survivors(self, monkeypatch):
        runtime, _ = self._started_runtime(monkeypatch)
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [4242])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        receipt = runtime.stop()
        assert receipt.clean is False
        assert receipt.surviving_pids == [4242]

    def test_stop_reports_leftover_socket(self, monkeypatch):
        runtime, _ = self._started_runtime(monkeypatch)
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: True)
        receipt = runtime.stop()
        assert receipt.clean is False
        assert receipt.leftover_socket is True

    def test_run_after_stop_raises_envelope_not_live(self, monkeypatch):
        runtime, popens = self._started_runtime(monkeypatch)
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime.stop()
        with pytest.raises(runtime_module.EnvelopeNotLive, match="envelope is not running"):
            runtime.run(["true"], timeout=5.0)

    def test_double_stop_refused(self, monkeypatch):
        runtime, _ = self._started_runtime(monkeypatch)
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime.stop()
        with pytest.raises(RuntimeError):
            runtime.stop()

    def test_restart_after_stop_refused(self, monkeypatch):
        runtime, _ = self._started_runtime(monkeypatch)
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime.stop()
        with pytest.raises(RuntimeError):
            runtime.start()


# ── Receipts ───────────────────────────────────────────────────────────────

class TestReceipts:
    def test_reap_receipt_clean_semantics(self):
        assert ReapReceipt(display=":187").clean is True
        assert ReapReceipt(display=":187", surviving_pids=[1]).clean is False
        assert ReapReceipt(display=":187", leftover_socket=True).clean is False

# ── Supervisor-held bus ────────────────────────────────────────

_FAKE_BUS_GUID = "0123456789abcdef0123456789abcdef"


def _supervisor_runtime(
    ready_after: int = 0,
    bus_address: Optional[str] = None,
    spec: Optional[WorkerSpec] = None,
    unauth_probe: str = "reject",
    bus_probe: Any = None,
) -> tuple:
    """Runtime with bus_owner='supervisor'; fake bus daemon emits bus_address.

    By default the stand-in daemon prints the address a real ``dbus-daemon --print-address`` prints for the
    socket the runtime asked for (its ``--address`` plus a server guid), and the stand-in round-trip (R2's
    ``bus_probe`` seam) answers as that daemon would, with the same guid.
    """
    spec = spec or _spec()
    clock = FakeClock()
    popens: List[FakePopen] = []
    state = {"polls": 0}
    from io import StringIO

    class FakeBusPopen(FakePopen):
        def __init__(self, argv, env, **kw):
            super().__init__(argv, env, **kw)
            requested = next((part[len("--address="):] for part in argv if str(part).startswith("--address=")), "")
            line = f"{requested},guid={_FAKE_BUS_GUID}" if bus_address is None else bus_address
            self.stdout = StringIO(line + "\n")

    def fake_popen(argv, *, env, pass_fds=()):
        if "dbus-daemon" in argv:
            proc = FakeBusPopen(argv, env, pass_fds=pass_fds)
        else:
            proc = FakePopen(argv, env, pass_fds=pass_fds)
        popens.append(proc)
        return proc

    def fake_runner(argv, *, env, timeout, pass_fds=()):
        if "xset" in argv:
            if env.get("XAUTHORITY") == runtime_module._UNAUTHENTICATED_XAUTHORITY:
                if unauth_probe == "oserror":
                    raise OSError("unauthenticated xset failed")
                if unauth_probe == "timeout":
                    raise subprocess.TimeoutExpired(cmd=list(argv), timeout=timeout)
                if unauth_probe == "accept":
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
                if unauth_probe == "transport":
                    return subprocess.CompletedProcess(
                        argv, 1, stdout="", stderr=f'xset:  unable to open display "{env.get("DISPLAY")}"\n')
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr=_X_AUTH_REJECTED)
            ok = state["polls"] >= ready_after
            state["polls"] += 1
            return subprocess.CompletedProcess(argv, 0 if ok else 1, stdout="", stderr="")
        if _is_probe(argv):
            return _probe_answer(argv, "proven")
        if _is_warm(argv):
            return _warm_answer(argv, "warmed")
        if list(argv)[:1] == ["xauth"]:
            Path(argv[2]).write_bytes(b"fake-mit-magic-cookie-1")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    def fake_bus_probe(dir_fd, name, expected_pid, *, timeout):
        return {"socket": name, "expected_peer_pid": expected_pid, "auth_guid": _FAKE_BUS_GUID,
                "hello_reply": ":1.0"}

    runtime = WorkerRuntime(
        spec, pool=_pool(), siblings=(), runner=fake_runner, popen=fake_popen,
        clock=clock, sleep=clock.sleep, bus_owner="supervisor",
        bus_popen=fake_popen, bus_probe=bus_probe or fake_bus_probe,
    )
    _OWNED_RUNTIMES.append(runtime)
    return runtime, popens


class TestSupervisorBus:
    def _started(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        runtime, popens = _supervisor_runtime()
        receipt = runtime.start()
        return runtime, popens, receipt

    def test_payload_env_without_bus_refuses(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        runtime, _ = _supervisor_runtime()
        with pytest.raises(RuntimeError):
            runtime.payload_env()

    def test_bus_failure_marks_envelope_not_ready(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        runtime, _ = _supervisor_runtime(bus_address="")
        receipt = runtime.start()
        assert receipt.ready is False

    def test_stop_reaps_bus_daemon(self, monkeypatch):
        runtime, popens, _ = self._started(monkeypatch)
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        receipt = runtime.stop()
        bus_procs = [p for p in popens if "dbus-daemon" in p.argv]
        assert bus_procs[0].terminated is True
        assert receipt.bus_killed is True
        assert receipt.clean is True

    def test_invalid_bus_owner_refused(self):
        with pytest.raises(ValueError):
            WorkerRuntime(_spec(), pool=_pool(), siblings=(), bus_owner="nobody")


class TestLiveness:
    def test_liveness_refusal_lifecycle_states(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")

        # 1. Not started
        runtime, popens, *_ = _runtime()
        assert runtime.liveness_refusal() == "envelope is not running"

        # 2. Unproven
        unproven_runtime, *_ = _runtime(probe="exposed")
        receipt = unproven_runtime.start()
        assert not receipt.isolation_proven
        assert unproven_runtime.liveness_refusal() == f"envelope isolation is unproven ({unproven_runtime._isolation_detail})"
        # A refused start still holds its slot authority exclusively, so it is
        # reaped before another envelope may claim the same slot.
        assert unproven_runtime.stop().clean is True

        # 3. All live
        receipt = runtime.start()
        assert receipt.ready is True
        assert runtime.liveness_refusal() is None

        # 4. Xvfb exited
        popens[0]._exit_code = -9
        popens[0].returncode = -9
        refusal = runtime.liveness_refusal()
        # A negative returncode is a signal death: never spelled as an exit code.
        assert refusal is not None and "Xvfb" in refusal and "signal 9 (SIGKILL)" in refusal
        assert "exited with code -9" not in refusal

        # 5. After stop
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime.stop()
        assert runtime.liveness_refusal() == "envelope is not running"

        # 6. Session bus daemon exited (supervisor-held)
        sup_runtime, sup_popens = _supervisor_runtime()
        sup_receipt = sup_runtime.start()
        assert sup_receipt.ready is True
        assert sup_runtime.liveness_refusal() is None
        bus_proc = [p for p in sup_popens if "dbus-daemon" in p.argv][0]
        bus_proc._exit_code = -15
        bus_proc.returncode = -15
        bus_refusal = sup_runtime.liveness_refusal()
        assert bus_refusal is not None and "session bus daemon" in bus_refusal
        assert "signal 15 (SIGTERM)" in bus_refusal and "code -15" not in bus_refusal

    def test_run_raises_envelope_not_live_when_daemon_exited(self, monkeypatch):
        calls: List[List[str]] = []
        runtime, popens, *_ = _runtime()
        orig_runner = runtime._runner

        def recording_runner(argv, *, env, timeout, pass_fds=()):
            calls.append(list(argv))
            return orig_runner(argv, env=env, timeout=timeout, pass_fds=pass_fds)

        runtime._runner = recording_runner
        receipt = runtime.start()
        assert receipt.ready is True

        # Daemon dies, and its display socket closes with it
        popens[0].exit(-9)

        with pytest.raises(runtime_module.EnvelopeNotLive) as excinfo:
            runtime.run(["echo", "should_not_run"], timeout=5.0)
        assert "envelope is not live; payload refused (the envelope's Xvfb" in str(excinfo.value)
        assert "signal 9 (SIGKILL)" in str(excinfo.value)
        assert not any("should_not_run" in call for call in calls)


class TestTeardownRobustness:
    def test_stop_never_removes_a_readonly_layer_that_is_not_the_one_it_created(
        self, tmp_path, monkeypatch,
    ):
        """A refused layer cleanup is recorded; the other owner's tree survives.

        Teardown removes only the empty directory this runtime created, and
        only while the path still names that inode.  A path that now names
        someone else's directory is reported and left alone — and the failed
        cleanup neither raises nor stops the display reaping.
        """
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, popens, *_ = _runtime()
        assert runtime.start().ready is True
        layer = runtime._readonly_layer
        assert layer is not None, "the read-only checkout grant needs the private import layer"
        # Rename within the layer's own directory: a rename across filesystems
        # cannot preserve the inode, and this test is about identity, not
        # about where the runtime's scratch filesystem happens to be mounted.
        retired = layer.with_name(layer.name + "-retired")
        layer.rename(retired)             # the empty layer this runtime created
        layer.mkdir()                     # a directory that is not this runtime's
        marker = layer / "neighbour.txt"
        marker.write_text("not this runtime's layer", encoding="utf-8")
        try:
            stop_receipt = runtime.stop()
            assert stop_receipt.clean is False
            assert stop_receipt.errors
            assert marker.read_text(encoding="utf-8") == "not this runtime's layer"
            assert popens[0].terminated is True
            assert stop_receipt.xvfb_killed is True

            with pytest.raises(RuntimeError, match="envelope already stopped"):
                runtime.stop()
        finally:
            os.rmdir(retired)
            shutil.rmtree(layer, ignore_errors=True)

    def test_revoke_signals_each_keeper_and_is_idempotent(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, popens = _supervisor_runtime()
        receipt = runtime.start()
        assert receipt.ready is True
        assert [p.poll() for p in popens] == [None, None]

        # First call: every live keeper gets the revoke request and exits;
        # no keeper needed the last-resort SIGKILL.
        r1 = runtime.revoke()
        assert r1.clean is True
        assert r1.xvfb_killed is True
        assert r1.bus_killed is True
        assert all(p.signals == [runtime_module._KEEPER_REVOKE_SIGNAL] for p in popens)
        assert all(p.poll() == -9 and p.killed is False for p in popens)
        assert "signal 9 (SIGKILL)" in (runtime.liveness_refusal() or "")

        # Second call is idempotent, never raises, signals nothing again.
        # A revoke releases nothing this runtime owns — the authority stays
        # with stop() — so the second reap is clean too, with no false
        # unclean socket or layer.
        r2 = runtime.revoke()
        assert r2.clean is True
        assert r2.xvfb_killed is False
        assert r2.bus_killed is False
        assert r2.surviving_pids == []
        assert all(len(p.signals) == 1 for p in popens)

    def test_standalone_revoke_leaves_the_authority_to_stop(self, monkeypatch):
        """A standalone runtime's revoke→stop chain is truthful end to end.

        ``revoke()`` reaps the envelope, removes its own display socket and
        forgets it, and releases nothing it owns; the ``stop()`` that follows
        therefore re-signals nothing and is clean — no false unclean socket,
        layer or authority error — and only that ``stop()`` releases the
        runtime's own slot authority.
        """
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        runtime, popens, *_ = _runtime()
        assert runtime.start().ready is True
        assert runtime.ownership is not None

        revoke_receipt = runtime.revoke()
        assert revoke_receipt.clean is True          # the unlink really happened
        assert runtime._display_socket is None       # and the runtime forgot it
        assert runtime.ownership is not None         # revoke released nothing

        stop_receipt = runtime.stop()
        assert stop_receipt.clean is True
        assert stop_receipt.xvfb_killed is False     # nothing left to signal
        assert stop_receipt.surviving_pids == []

    def test_revoke_kills_a_keeper_that_does_not_exit_and_records_it(self, monkeypatch):
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, popens, *_ = _runtime()
        runtime.start()
        keeper = popens[0]
        keeper.pid = 4321

        def deaf_signal(sig):
            keeper.signals.append(sig)  # delivered, but the keeper never exits

        def wait_or_timeout(timeout=0):
            if keeper._exit_code is None:
                raise subprocess.TimeoutExpired(cmd="keeper", timeout=timeout)
            return keeper._exit_code

        keeper.send_signal = deaf_signal
        keeper.wait = wait_or_timeout
        receipt = runtime.revoke(timeout=0.01)
        assert keeper.signals == [runtime_module._KEEPER_REVOKE_SIGNAL]
        assert keeper.killed is True               # last resort: SIGKILL the keeper itself
        assert receipt.xvfb_killed is True
        assert receipt.surviving_pids == []
        # A keeper killed directly reported no completed sweep: its cleanup is unconfirmed, never a clean receipt.
        assert receipt.clean is False
        assert any("did not exit within" in err and "unconfirmed" in err for err in receipt.errors)
        assert receipt.identity["teardown"]["xvfb"]["keeper_cleanup"]["state"] == "unconfirmed"

    def test_revoke_never_raises_on_handle_error_and_reports_survivors(self, monkeypatch):
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [9999])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, popens, *_ = _runtime()
        runtime.start()
        popens[0].pid = 12345

        def broken_signal(sig):
            raise OSError("signal failed: EPERM")

        def broken_kill():
            raise OSError("kill failed: EPERM")

        popens[0].send_signal = broken_signal
        popens[0].kill = broken_kill
        receipt = runtime.revoke()
        assert receipt.clean is False
        assert any("signal failed: EPERM" in err for err in receipt.errors)
        assert any("kill failed: EPERM" in err for err in receipt.errors)
        assert 12345 in receipt.surviving_pids
        assert 9999 in receipt.surviving_pids
        assert runtime in runtime_module._LIVE_RUNTIMES  # its keeper still runs


class TestTeardownMediation:
    """No keeper is launched once stop() or revoke() has begun."""

    def _runtime_with_warm_hook(self, monkeypatch, hook):
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, popens, *_ = _runtime()
        inner = runtime._runner

        def runner(argv, *, env, timeout, pass_fds=()):
            if _is_warm(argv):
                hook(runtime)
            return inner(argv, env=env, timeout=timeout, pass_fds=pass_fds)

        runtime._runner = runner
        return runtime, popens

    def test_revoke_during_start_launches_no_keeper(self, monkeypatch):
        runtime, popens = self._runtime_with_warm_hook(monkeypatch, lambda rt: rt.revoke())
        receipt = runtime.start()
        assert popens == []                        # the Xvfb keeper was never launched
        assert receipt.ready is False and receipt.isolation_proven is False
        assert receipt.detail == runtime_module._TEARDOWN_BEFORE_DISPLAY
        assert runtime not in runtime_module._LIVE_RUNTIMES
        assert runtime.liveness_refusal() is not None

    def test_stop_during_start_launches_no_keeper(self, monkeypatch):
        runtime, popens = self._runtime_with_warm_hook(monkeypatch, lambda rt: rt.stop())
        receipt = runtime.start()
        assert popens == []
        assert receipt.ready is False
        assert receipt.detail == runtime_module._TEARDOWN_BEFORE_DISPLAY
        assert runtime not in runtime_module._LIVE_RUNTIMES
        with pytest.raises(RuntimeError, match="envelope already stopped"):
            runtime.stop()

    def test_a_revoke_during_display_establishment_launches_no_bus_keeper(self, monkeypatch):
        """The bus is launched only once the display is established; a revoke before that launches none.

        The revoke lands while the display's socket is being pinned: the establishment names the revoke as the
        cause (never the consequence it tore down), and no bus keeper is launched behind it.
        """
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, popens = _supervisor_runtime()
        pin = runtime._pin_display_socket

        def revoke_then_pin():
            runtime.revoke()
            return pin()

        runtime._pin_display_socket = revoke_then_pin
        receipt = runtime.start()
        assert receipt.ready is False
        assert receipt.detail.startswith(
            "readiness phase establishment (display): revoke() began while the display was established")
        assert [p for p in popens if "dbus-daemon" in p.argv] == []
        assert popens[0].signals == [runtime_module._KEEPER_REVOKE_SIGNAL]

    def test_a_revoke_during_the_negative_leg_is_named_and_revokes_the_established_bus(self, monkeypatch):
        """A revoke that lands inside the unauthenticated probe is named with that phase.

        The bus belongs to the contract every phase is judged against, so it was launched before the legs;
        the revoke reaches its keeper as well as the display's.
        """
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, popens = _supervisor_runtime()
        inner = runtime._runner

        def runner(argv, *, env, timeout, pass_fds=()):
            if "xset" in argv and env.get("XAUTHORITY") == runtime_module._UNAUTHENTICATED_XAUTHORITY:
                runtime.revoke()
            return inner(argv, env=env, timeout=timeout, pass_fds=pass_fds)

        runtime._runner = runner
        receipt = runtime.start()
        assert receipt.ready is False
        assert receipt.detail.startswith("readiness phase display_negative: revoke() began during this phase")
        bus = [p for p in popens if "dbus-daemon" in p.argv]
        assert len(bus) == 1 and bus[0].signals == [runtime_module._KEEPER_REVOKE_SIGNAL]
        assert popens[0].signals == [runtime_module._KEEPER_REVOKE_SIGNAL]

    def test_revoke_during_the_bus_handover_launches_no_bus_keeper(self, monkeypatch):
        """A revoke that lands after the bus command is built still stops it.

        The last moment start() can be refused a daemon it was about to
        launch is between the bus command's construction and its keeper's
        spawn: the revoke is honored there, and the receipt reports the
        teardown rather than a bus that was never launched.
        """
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, popens = _supervisor_runtime()
        launch_fds = WorkerRuntime._launch_fds

        def revoke_while_the_bus_is_handed_over(command):
            # The mixed-in revoke lands after the bus command is built and
            # before its keeper is spawned: the last moment start() can still
            # be refused a daemon it was about to launch.
            if "dbus-daemon" in command:
                runtime.revoke()
            return launch_fds(command)

        runtime._launch_fds = revoke_while_the_bus_is_handed_over
        receipt = runtime.start()
        assert receipt.ready is False
        assert receipt.detail == f"readiness phase establishment (bus): {runtime_module._TEARDOWN_BEFORE_BUS}"
        assert [p for p in popens if "dbus-daemon" in p.argv] == []
        assert popens[0].signals == [runtime_module._KEEPER_REVOKE_SIGNAL]

    def test_a_stop_during_the_bus_address_read_is_named_as_the_cause(self, monkeypatch):
        """Whatever the bus phase finds after a stop() began in it, the refusal names the stop.

        The stop tears down what the phase was about to check (the bus sandbox, the slot authority), so the
        phase's own failure is a consequence; reporting it instead of the stop would misattribute the refusal.
        """
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, _popens = _supervisor_runtime()
        read = runtime._read_address_line

        def stop_then_read(stream, timeout):
            runtime.stop()
            return read(stream, timeout)

        runtime._read_address_line = stop_then_read
        receipt = runtime.start()
        assert receipt.ready is False
        assert receipt.detail.startswith("readiness phase bus_round_trip: stop() began during this phase")
        assert receipt.bus_address == ""

    def test_started_runtime_is_registered_until_stopped(self, monkeypatch):
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        runtime, *_ = _runtime()
        assert runtime not in runtime_module._LIVE_RUNTIMES
        assert runtime.start().ready is True
        assert runtime in runtime_module._LIVE_RUNTIMES
        runtime.stop()
        assert runtime not in runtime_module._LIVE_RUNTIMES

    def test_keeper_without_subreaper_reports_it(self, monkeypatch):
        runtime, *_ = _runtime(xvfb_exit=runtime_module._KEEPER_NO_SUBREAPER)
        receipt = runtime.start()
        assert receipt.ready is False
        assert "PR_SET_CHILD_SUBREAPER" in receipt.detail and "launched nothing" in receipt.detail

    @pytest.mark.parametrize("teardown", ["stop", "revoke"])
    def test_a_teardown_a_signal_handler_begins_inside_publication_is_never_followed_by_it(self, monkeypatch, teardown):
        """On the publishing thread itself: the handler re-enters the lifecycle lock publication holds.

        One landing a run, at every line and return of the publication itself and of the step that stores it (the
        frames its checks call are not swept: a teardown landing in one has begun before the publication's next
        line, which is).  The envelope is reported ready exactly when it had been published before the teardown
        began: a teardown that began first - wherever it landed, after every check included - is never followed
        by the publication.
        """
        monkeypatch.setattr(WorkerRuntime, "_surviving_xvfb_pids", lambda self: [])
        monkeypatch.setattr(WorkerRuntime, "_display_socket_exists", lambda self: False)
        publish, hook = WorkerRuntime._publish_readiness, {}

        def traced_publication(self, *args):
            sys.settrace(hook["trace"])  # the publication alone is traced; the start before it runs at full speed
            try:
                return publish(self, *args)
            finally:
                sys.settrace(None)

        monkeypatch.setattr(WorkerRuntime, "_publish_readiness", traced_publication)
        landings = published_first = 0
        for index in range(200):
            runtime, *_ = _runtime()
            hook["trace"], landed = signal_inside("_publish_readiness", index, depth=2, only=("_unless_begun",))
            with TeardownFromAHandler(runtime, teardown, before=lambda: runtime._isolation_proven) as handler:
                receipt = runtime.start()
            if not landed["delivered"]:
                assert receipt.ready is True  # the undisturbed start: the sweep is complete
                runtime.stop()
                break
            landings += 1
            published_first += bool(handler.saw)
            assert handler.ran and (runtime._stopped or runtime._revoked)
            assert receipt.ready is bool(handler.saw), (index, receipt.detail)
            assert receipt.isolation_proven is receipt.ready and runtime._isolation_proven is receipt.ready
            if teardown == "revoke":
                runtime.stop()
        else:
            pytest.fail("publication never ran undisturbed: the sweep did not end")
        assert landings >= 10 and published_first >= 1, (landings, published_first)


class TestKeeperReportCustody:
    """A keeper's report pipe is reachable from the runtime's registry from its first descriptor on.

    A report is published before its pipe is built, so a construction that fails, or a launch whose cleanup is cut
    short, leaves nothing a stop cannot find; a report no keeper was given is closed by every stop, before the
    receipt judges the descriptor custody, and both receipts name what custody cannot vouch was released.  The
    faults are *modeled* custody bindings (``_close``, ``_fstat``) and a launch stand-in that refuses.
    """

    def test_a_report_whose_construction_failed_is_named_until_a_stop_and_never_read_as_released(self, monkeypatch):
        runtime, popens, *_ = _runtime()
        tap = _Tap(monkeypatch, "xvfb keeper report", end=0, mode="consumed")
        with pytest.raises(OSError) as raised:
            runtime.start()
        assert tap.fired is not None, "the report's raw pipe ends never passed through descriptor custody"
        assert "xvfb keeper report (raw read end)" in str(raised.value)
        assert popens == []  # no keeper was launched without its report channel
        report = runtime._keeper_reports["xvfb"]
        assert report.state == "unavailable" and report.held() == []
        owed = "descriptor custody incomplete: the close outcome is uncertain for xvfb keeper report (raw read end)"
        revoked = runtime.revoke()
        assert not revoked.clean and any(error.startswith(owed) for error in revoked.errors), revoked.errors
        stopped = runtime.stop()
        assert not stopped.clean and any(error.startswith(owed) for error in stopped.errors), stopped.errors
        assert any(entry.startswith(owed) for entry in stopped.identity["cleanup"]["unresolved"])
        assert _pipe_holders(tap.identity) == [], "a descriptor of the report's pipe outlived the stop"
        assert tap.later == 0

    def test_a_report_left_by_an_interrupted_launch_cleanup_is_owed_until_a_continued_stop_closes_it(
        self, monkeypatch,
    ):
        runtime, popens, *_ = _runtime()
        assert runtime.start().ready is True
        real_fstat = custody_module._fstat
        armed: List[int] = []
        interruptions = [KeyboardInterrupt("at the launch cleanup's identity check"),
                         KeyboardInterrupt("at the first stop's identity check")]

        def fstat(fd: int) -> os.stat_result:
            if armed and fd == armed[0] and interruptions:
                armed.clear()
                raise interruptions.pop(0)
            return real_fstat(fd)

        refusal = OSError("modeled launch refusal")

        def refused_launch(argv, *, env, pass_fds=()):
            armed.append(runtime._keeper_reports["bus"]._read.fd)
            raise refusal

        monkeypatch.setattr(custody_module, "_fstat", fstat)
        runtime._bus_popen = refused_launch
        with pytest.raises(KeyboardInterrupt) as raised:
            runtime._spawn_keeper("bus", ["dbus-daemon", "--session"], runtime._envelope_env(), pass_fds=())
        report = runtime._keeper_reports["bus"]
        # The cleanup's interruption outranks the ordinary launch failure; both are kept, as the objects they are,
        # beside the descriptor the cut-short close left registered in the published report.
        [contest] = [found for found in runtime._custody.contested() if found.failure is refusal]
        assert raised.value is contest.cleanup and contest.prevailed is contest.cleanup
        [left] = report.held()
        assert left.role == "bus keeper report (owner)" and not report.handed
        revoked = runtime.revoke()
        assert not revoked.clean
        assert any(error.startswith("descriptor custody incomplete: bus keeper report (owner) fd ")
                   and "still held with nothing left to use them" in error for error in revoked.errors), revoked.errors
        armed.append(left.fd)
        with pytest.raises(KeyboardInterrupt):
            runtime.stop()
        assert left.held, "an interruption before the close attempt leaves the descriptor for the next stop"
        receipt = runtime.stop()
        assert receipt.clean, receipt.errors
        assert left.state == "closed" and report.held() == []
        assert _pipe_holders(left.identity) == []
        assert not contest.kept, "the contest outlived the settlement that discharged what it named"
        with pytest.raises(RuntimeError, match="envelope already stopped"):
            runtime.stop()


class TestKeeperReportLifetime:
    """A keeper report is its runtime's until its descriptors are settled, whatever keeps it alive.

    Cut a real ``start()`` short at two seams of the
    display keeper's launch, kept the interruption - its traceback holds the frame that built the report, so the
    report and the claim on its root stay alive - retried ``start()`` and stopped: the retry replaced the role's
    registry entry, the stop closed only the new report and read ``clean`` while both registered ends of the first
    report stayed open in the owner.  Held fixed here: a retried ``start()`` closes the report its cut-short attempt
    built before the role names another, so neither the receipt nor the descriptors depend on whether the exception
    is ever collected; a report whose keeper was launched but never installed is owed by every receipt until a stop
    closes it; and a ``start()`` that installed a keeper is never run again over that keeper.  The interruptions are
    *modeled* (``_Seam``, and trace-hook raises in the sweep: model controls that choose a site); every physical
    claim is an observation of this process's descriptor table.
    """

    @pytest.mark.parametrize("exception", ["retained", "collected"])
    @pytest.mark.parametrize("where", ["admission", "handoff"])
    def test_a_retried_start_closes_the_report_its_cut_short_attempt_built(self, monkeypatch, where, exception):
        runtime, popens, *_ = _runtime()
        gc.collect()  # an earlier test's garbage closing its descriptors later is no change of this one's
        before = _fd_table()
        seam = _Seam(monkeypatch, where)
        with pytest.raises(_Cut) as raised:
            runtime.start()
        assert raised.value is seam.cut and runtime._started is False and runtime._xvfb is None
        for proc in popens:
            _vanish(proc)  # handoff: the keeper launched for the first report was never installed
        first = runtime._keeper_reports["xvfb"]
        assert first.handed is (where == "handoff")
        held = first.held()
        assert sorted(entry.role for entry in held) == [
            "xvfb keeper report (keeper, opened)", "xvfb keeper report (owner)"]
        identity = first._read.identity
        assert _pipe_holders(identity) == sorted(entry.number for entry in held)
        kept = raised.value if exception == "retained" else None
        if kept is None:
            seam.cut.__traceback__ = None  # collected: nothing keeps the frames that built the first report any more
        alive = weakref.ref(first)
        del raised, first, held
        gc.collect()
        receipt = runtime.start()
        assert receipt.ready is True, receipt.detail
        # The premise: the role names another report now, so only the kept traceback still holds the first one.
        assert (alive() is not None) is (exception == "retained")
        # The retry closed the first report before its role named another: nothing of it is left for a stop to find,
        # and nothing waits on the collection of the exception that cut its start() short.
        assert _pipe_holders(identity) == []
        stopped = runtime.stop()
        assert stopped.clean, stopped.errors
        assert _pipe_holders(identity) == [] and runtime._custody.unsettled() == []
        assert _fd_table() == before
        assert kept is None or kept.__traceback__ is not None

    def test_a_report_whose_keeper_was_launched_but_never_installed_is_owed_until_a_stop_closes_it(self, monkeypatch):
        runtime, popens, *_ = _runtime()
        seam = _Seam(monkeypatch, "handoff")
        with pytest.raises(_Cut) as raised:
            runtime.start()
        kept = raised.value
        report = runtime._keeper_reports["xvfb"]
        assert kept is seam.cut and report.handed and runtime._xvfb is None
        [proc] = popens
        _vanish(proc)
        held = report.held()
        identity = report._read.identity
        assert len(held) == 2
        # Handed is not in use: no keeper of this runtime will ever read that report, so revoke(), which releases
        # nothing, owes both of its descriptors.
        revoked = runtime.revoke()
        [owed] = [error for error in revoked.errors if "still held with nothing left to use them" in error]
        assert not revoked.clean and owed.startswith("descriptor custody incomplete: ")
        for entry in held:
            assert f"{entry.role} fd {entry.number}" in owed, owed
        stopped = runtime.stop()
        assert stopped.clean, stopped.errors
        assert _pipe_holders(identity) == []
        assert kept.__traceback__ is not None

    def test_a_start_cut_short_after_it_installed_a_keeper_is_never_run_again_over_it(self, monkeypatch):
        probe_calls: List[List[str]] = []
        warm_calls: List[Dict[str, Any]] = []
        runtime, popens, *_ = _runtime(probe_calls=probe_calls, warm_calls=warm_calls)
        cut = _Cut("modeled interruption while readiness is awaited")
        real_attest = WorkerRuntime._attest_readiness
        fired: List[bool] = []

        def attest(self, attestation, timeout):
            if not fired:
                fired.append(True)
                raise cut
            return real_attest(self, attestation, timeout)

        monkeypatch.setattr(WorkerRuntime, "_attest_readiness", attest)
        with pytest.raises(_Cut) as raised:
            runtime.start()
        assert raised.value is cut
        [keeper] = popens
        report = runtime._keeper_reports["xvfb"]
        assert runtime._xvfb is keeper and runtime._started is False and report.handed
        identity = report._read.identity
        prepared = (len(probe_calls), len(warm_calls))
        with pytest.raises(RuntimeError, match="cut short after it installed a keeper"):
            runtime.start()
        # Refused before it touched anything: no second keeper, no second proof or warm (nor a credential rewritten
        # under the running display); the installed keeper and its report are still the runtime's.
        assert popens == [keeper] and (len(probe_calls), len(warm_calls)) == prepared
        assert runtime._xvfb is keeper and runtime._keeper_reports["xvfb"] is report
        stopped = runtime.stop()
        assert stopped.clean, stopped.errors
        assert keeper.terminated and keeper.poll() is not None
        assert stopped.identity["teardown"]["xvfb"]["keeper_cleanup"]["state"] == "confirmed"
        assert _pipe_holders(identity) == []

    def test_a_retry_whose_closing_of_the_old_report_is_interrupted_leaves_it_named_for_the_next_one(
        self, monkeypatch,
    ):
        runtime, popens, *_ = _runtime()
        gc.collect()
        before = _fd_table()
        _Seam(monkeypatch, "admission")
        with pytest.raises(_Cut):
            runtime.start()
        first = runtime._keeper_reports["xvfb"]
        owner, keeper_end = first._read, first._write
        identity = owner.identity
        real_fstat = custody_module._fstat
        armed = [owner.fd]
        cut = KeyboardInterrupt("modeled interruption at the old report's owner end, before its close")

        def fstat(fd: int) -> os.stat_result:
            if armed and fd == armed[0]:
                armed.clear()
                raise cut
            return real_fstat(fd)

        monkeypatch.setattr(custody_module, "_fstat", fstat)
        with pytest.raises(KeyboardInterrupt) as raised:
            runtime.start()
        assert raised.value is cut and not armed
        # Cut short inside that close: the role still names the old report, whose owner end was never attempted
        # (still held, for the next attempt) while its keeper end was closed regardless.
        assert runtime._keeper_reports["xvfb"] is first and runtime._started is False
        assert owner.held and keeper_end.state == "closed"
        assert _pipe_holders(identity) == [owner.number]
        receipt = runtime.start()
        assert receipt.ready is True, receipt.detail
        assert owner.state == "closed" and _pipe_holders(identity) == []
        stopped = runtime.stop()
        assert stopped.clean, stopped.errors
        assert _fd_table() == before

    def test_a_retry_whose_closing_of_the_old_report_fails_owes_it_to_every_later_receipt_and_never_retries_it(
        self, monkeypatch,
    ):
        runtime, popens, *_ = _runtime()
        gc.collect()
        before = _fd_table()
        _Seam(monkeypatch, "admission")
        with pytest.raises(_Cut):
            runtime.start()
        owner = runtime._keeper_reports["xvfb"]._read
        target = owner.number
        real_close = custody_module._close
        fault: Dict[str, Any] = {"fired": False, "later": 0, "decoy": None}

        def close(fd: int) -> None:
            """*Modeled*: the old owner end's close frees its number, which an unrelated memfd takes, then fails."""
            if fault["fired"] and fd == target:
                fault["later"] += 1
            if fault["fired"] or fd != target:
                real_close(fd)
                return
            fault["fired"] = True
            real_close(fd)
            decoy = os.memfd_create("vtcu-recycled-decoy", os.MFD_CLOEXEC)
            if decoy != fd:
                os.dup2(decoy, fd, inheritable=False)
                os.close(decoy)
            os.pwrite(fd, _DECOY, 0)
            st = os.fstat(fd)
            fault["decoy"] = (st.st_dev, st.st_ino)
            raise OSError(errno.EIO, "modeled close failure after the descriptor was freed")

        monkeypatch.setattr(custody_module, "_close", close)
        receipt = runtime.start()
        assert receipt.ready is True, receipt.detail
        assert fault["fired"] and owner.state == "uncertain" and not owner.held
        stopped = runtime.stop()
        owed = f"descriptor custody incomplete: the close outcome is uncertain for xvfb keeper report (owner) fd {target}"
        assert not stopped.clean and any(error.startswith(owed) for error in stopped.errors), stopped.errors
        assert any(entry.startswith(owed) for entry in stopped.identity["cleanup"]["unresolved"])
        # The uncertain number was never closed again: the unrelated descriptor that took it survives untouched.
        assert fault["later"] == 0
        st = os.fstat(target)
        assert (st.st_dev, st.st_ino) == fault["decoy"] and os.pread(target, len(_DECOY), 0) == _DECOY
        assert {fd: seen for fd, seen in _fd_table().items() if before.get(fd) != seen} == {target: fault["decoy"]}
        os.close(target)
        assert _fd_table() == before

    def test_an_interruption_anywhere_in_a_keeper_launch_leaves_nothing_a_retried_start_or_its_stop_misses(
        self, monkeypatch,
    ):
        """Line events beneath ``_launch_keeper`` - the display's and the supervisor-held bus's - in turn.

        The interruption is kept (with its traceback, the frames it unwound); a ``start()`` that installed no
        keeper is retried and must come up, one that installed a keeper must refuse the retry; then the stop must
        be clean, every custody record settled and this process's descriptor table back to what it was.  Each run
        is a whole fake envelope start, so the ordinary suite interrupts an evenly spread sample of 40 events;
        ``VTCU_CUSTODY_SWEEP=all`` interrupts every one of them (the evidence runs).
        """
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        monkeypatch.setattr(custody_tests, "_PRODUCT_FILES", custody_tests._PRODUCT_FILES | {sandbox_birth.__file__})
        launch = WorkerRuntime._launch_keeper.__code__

        def beneath_launch(frame: Any) -> bool:
            for _ in range(12):  # every frame a launch makes is within a few calls of it; never the whole stack
                if frame is None:
                    return False
                if frame.f_code is launch:
                    return True
                frame = frame.f_back
            return False

        def run(interruption: custody_tests._Interruption) -> None:
            runtime, popens = _supervisor_runtime()
            gc.collect()  # the previous run's kept interruption and its frames, among others
            before = _fd_table()
            kept: List[BaseException] = []
            try:
                with interruption:
                    first = runtime.start()
            except KeyboardInterrupt as exc:
                kept.append(exc)
            else:
                assert first.ready is True and interruption.fired is None, first.detail
            installed = (runtime._xvfb, runtime._busd)
            for proc in popens:
                if proc not in installed:
                    _vanish(proc)
            if kept and runtime._xvfb is not None:
                with pytest.raises(RuntimeError, match="cut short after it installed a keeper"):
                    runtime.start()
            elif kept:
                retried = runtime.start()
                assert retried.ready is True, (interruption.fired, retried.detail)
            stopped = runtime.stop()
            assert stopped.clean, (interruption.fired, stopped.errors)
            assert runtime._custody.unsettled() == [], (interruption.fired, runtime._custody.evidence())
            assert all(proc.poll() is not None for proc in popens), interruption.fired
            for proc in popens:
                # The display a stand-in modeled is unlinked by the stop through its pinned directory - unless the
                # interruption came before the runtime learned where (the real receipt then reports it left over).
                if proc.socket_file is not None and os.path.lexists(proc.socket_file):
                    os.unlink(proc.socket_file)
            assert _fd_table() == before, interruption.fired
            kept.clear()

        fired = _interrupt_everywhere(run, scope=beneath_launch, samples=40)
        sites = {site.split(":")[0] for site in fired if site}
        construction = {"_KeeperReport.open", "custody_pipe", "capture_pipe", "reopen_end", "release_raw_ends"}
        assert "WorkerRuntime._launch_keeper" in sites and sites & construction, sorted(sites)
        if custody_tests._SWEEP_ALL:
            assert {"_KeeperReport.__init__", "_KeeperReport.admit", "_KeeperReport.launched", *construction} <= sites, (
                sorted(sites))


class TestX11AccessControlVerification:
    def test_unauthenticated_probe_rc0_marks_not_ready_against_the_complete_contract(self, monkeypatch):
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        runtime, popens = _supervisor_runtime(unauth_probe="accept")
        receipt = runtime.start()
        assert receipt.ready is False
        assert receipt.detail.endswith(
            "X11 access control not enforced: a client without the envelope's credential connected")
        # The bus is part of the contract every phase is judged against, so it was established before the legs.
        assert len([p for p in popens if "dbus-daemon" in p.argv]) == 1
        readiness = receipt.identity["readiness"]
        assert readiness["complete"] is True and readiness["attested"] is False
        assert sorted(readiness["required"]) == ["bus", "display", "domain", "owner"]

    def test_unauthenticated_probe_oserror_marks_not_ready_fail_closed(self, monkeypatch):
        runtime, *_ = _runtime(unauth_probe="oserror")
        receipt = runtime.start()
        assert receipt.ready is False
        assert "X11 access control unverified:" in receipt.detail
        assert "unauthenticated xset failed" in receipt.detail

    def test_unauthenticated_probe_timeout_marks_not_ready_fail_closed(self, monkeypatch):
        runtime, *_ = _runtime(unauth_probe="timeout")
        receipt = runtime.start()
        assert receipt.ready is False
        assert "X11 access control unverified:" in receipt.detail

    def test_a_negative_leg_without_an_authorization_rejection_earns_no_credit(self, monkeypatch):
        """R1: an unauthenticated client failing for any reason but the X server's refusal is unverified."""
        runtime, popens = _supervisor_runtime(unauth_probe="transport")
        monkeypatch.setattr("src.workers.runtime.shutil.which", lambda name, path=None: f"/usr/bin/{name}")
        receipt = runtime.start()
        assert receipt.ready is False
        assert receipt.detail.startswith("readiness phase display_negative: X11 access control unverified")
        assert "transport_failure" in receipt.detail
        assert receipt.identity["readiness"]["refusal"]["phase"] == "display_negative"
