"""A helper-domain launcher verifies the task that created it after arming towards it.

The launcher arms ``PR_SET_PDEATHSIG`` towards the thread that forked it, and
the kernel never delivers a parent-death signal armed after that thread had
already ended; the parent process id names only the thread group, which
outlives it. So the spawner names its own task in the launch spec - pid,
thread id and that thread's start time - and the launcher proves, after
arming and before anything else, that the task is alive, is that same task
(not a later thread that inherited the id) and has the launcher among its own
children, as the worker launcher's ``_bind_to_owner`` does. A launcher that
cannot prove it reports an ``error`` at its ``pdeathsig`` stage, exits ``70``
and creates nothing. The predecessor checked only the parent
process id and announced ``ready`` in every refusal case below.

The launcher program runs unmodified. The one seam is a shell that holds the
created child - before the launcher program runs - on a pipe, so the creating
thread can end (or a test can decide the spec) before the launcher arms; the
shell then ``exec``s the launcher in place, keeping the pid its creator saw.
"""

from __future__ import annotations

import json
import os
import select
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Optional

import pytest

from src.platform import _helper_domain_init as init_program
from src.platform import helper_domain
from src.platform.contracts import AuthorityRefusedError

_INIT = Path(init_program.__file__).resolve()
_HOLD = 'read -r _hold; exec "$@" </dev/null'


def _domains_available() -> bool:
    if not sys.platform.startswith("linux") or not hasattr(os, "pidfd_open") or not hasattr(os, "unshare"):
        return False
    try:
        domain = helper_domain._KernelDomain.materialize(
            epoch=uuid.uuid4().hex, spawner=helper_domain._Spawner(), masks=[])
    except AuthorityRefusedError:
        return False
    domain.dispose()
    return True


pytestmark = pytest.mark.skipif(not _domains_available() or not os.path.exists("/bin/sh"),
                                reason="needs user/PID namespaces, pidfds and /bin/sh")


def _this_task() -> Dict[str, int]:
    """The calling thread's ``pid``, ``tid`` and start time (``stat`` field 22), read here, not by the product."""
    pid, tid = os.getpid(), threading.get_native_id()
    raw = Path(f"/proc/{pid}/task/{tid}/stat").read_bytes()
    return {"pid": pid, "tid": tid, "starttime": int(raw[raw.rindex(b")") + 2:].split()[19])}


def _launch(creator_spec: Callable[[Dict[str, int]], Optional[Dict[str, Any]]], *,
            creator_ends_first: bool) -> Dict[str, Any]:
    """Create a held launcher from a fresh thread, let ``creator_spec`` (given that thread's own token) decide
    what the spec names, optionally let the creating thread end first, then release the launcher and report
    what it answered, how it ended, and the creating task's fate at the moment of the release."""
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    hold_r, hold_w = os.pipe2(os.O_CLOEXEC)
    created: Dict[str, Any] = {}
    finish = threading.Event()

    def create() -> None:
        token = _this_task()
        spec: Dict[str, Any] = {"socket_fd": child.fileno(), "supervisor_pid": os.getpid(), "uid": os.getuid(),
                                "gid": os.getgid(), "mask": [], "epoch": uuid.uuid4().hex}
        named = creator_spec(token)
        if named is not None:
            spec["creator"] = named
        argv = [sys.executable, "-I", "-S", "-B", str(_INIT), "launch", json.dumps(spec)]
        created["token"] = token
        created["launcher"] = subprocess.Popen(
            ["/bin/sh", "-c", _HOLD, "vtcu-hold", *argv], stdin=hold_r, pass_fds=(child.fileno(),),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/", env={}, start_new_session=True)
        if not creator_ends_first:
            finish.wait(30)

    creator = threading.Thread(target=create, name="vtcu-test-launcher-creator")
    creator.start()
    try:
        deadline = time.monotonic() + 10
        while "launcher" not in created and time.monotonic() < deadline:
            time.sleep(0.005)
        assert "launcher" in created, "the creating thread never created the launcher"
        token = created["token"]
        task = Path(f"/proc/{token['pid']}/task/{token['tid']}")
        if creator_ends_first:
            creator.join(10)
            assert not creator.is_alive()
            deadline = time.monotonic() + 10
            while task.exists() and time.monotonic() < deadline:  # the kernel task ends just after the join
                time.sleep(0.005)
        created["creator_alive_at_release"] = task.exists()
        os.write(hold_w, b"go\n")
        os.close(hold_w)
        hold_w = -1
        child.close()
        parent.settimeout(15)
        try:
            data, fds, _flags, _address = socket.recv_fds(parent, 65536, 4)
        except OSError as exc:
            data, fds = b"", []
            created["recv_error"] = str(exc)
        created["message"] = json.loads(data.decode("utf-8")) if data else None
        for fd in fds:  # a ready init hands its pidfd over; end the domain here
            created.setdefault("init_pidfds", []).append(fd)
        parent.close()  # the init of a ready domain exits on end-of-file
        for fd in created.get("init_pidfds", []):
            select.select([fd], [], [], 10)
            os.close(fd)
        created["returncode"] = created["launcher"].wait(timeout=20)
        return created
    finally:
        finish.set()
        creator.join(10)
        if hold_w >= 0:
            os.close(hold_w)
        os.close(hold_r)
        launcher = created.get("launcher")
        if launcher is not None and launcher.poll() is None:
            launcher.kill()
            launcher.wait(timeout=10)


def _refused(result: Dict[str, Any], why: str) -> None:
    message = result["message"]
    assert message is not None and message["op"] == "error" and message["stage"] == "pdeathsig", result
    assert why in message["detail"], message
    assert result["returncode"] == 70, result


def test_a_launcher_whose_creating_thread_ended_before_the_arm_creates_nothing() -> None:
    result = _launch(lambda token: dict(token), creator_ends_first=True)
    assert result["creator_alive_at_release"] is False, "the creating thread was still alive at the release"
    _refused(result, "is gone")


def test_a_creator_id_reused_by_a_later_task_is_not_the_creator() -> None:
    result = _launch(lambda token: {**token, "starttime": token["starttime"] + 1}, creator_ends_first=False)
    assert result["creator_alive_at_release"] is True
    _refused(result, "is not the task that created this launcher")


def test_a_live_task_that_did_not_create_the_launcher_is_not_its_creator() -> None:
    main = _this_task()  # this (live) thread did not create the launcher
    result = _launch(lambda _token: main, creator_ends_first=False)
    _refused(result, "is not a child of thread")


def test_a_spec_that_names_no_creating_task_is_refused() -> None:
    result = _launch(lambda _token: None, creator_ends_first=False)
    _refused(result, "names no creating task")


def test_the_live_creator_the_spec_names_gets_its_domain() -> None:
    result = _launch(lambda token: dict(token), creator_ends_first=False)
    message = result["message"]
    assert message is not None and message["op"] == "ready" and message["ns_pid"] == 1, result
    assert result["returncode"] == 0, result
