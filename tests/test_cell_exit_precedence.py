"""A planned cell exit issues its terminal fan-out first and then holds no scheduling precedence.

The owner of a secure cell may be launched at nice -20; its workers run at normal priority. On a
planned exit the owner SIGKILLs its whole private namespace at the start of interpreter finalization
(``cell_a2.begin_cell_exit``) and then spends tens of milliseconds finalizing CPython. A SIGKILLed
process still has to be scheduled to die: on the predecessor the finalizing owner
kept its precedence and preempted its own dying workers on every CPU it shared with them (kernel
trace: the scored E1 entries ``proc-nice/exit/cpu0`` and ``proc-nice/exit/sixcpu``).

What these tests hold is the order of the two kernel requests and who is allowed to make them. Each
scenario runs in a child interpreter whose ``os.kill``/``os.getpriority``/``os.setpriority`` record
instead of acting (an unprivileged test process can neither be PID 1 of a cell nor hold a negative
nice), so nothing here signals or reprioritizes a real process. That the kernel then schedules the
workers ahead of the finalizing owner is not provable in a unit lane; it is shown live, in the cell,
by the scheduler trace of the installed wheel.

Predecessor discrimination: on the predecessor the first and third test fail - the fan-out is issued and
the priority is never touched.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the secure cell is a Linux deployment")

_REPO = Path(__file__).resolve().parents[1]

#: Runs ``body`` with ``src.cell_a2`` imported as ``cell_a2`` and the three kernel requests recorded in ``calls``.
_PRELUDE = """
import json, os, signal, sys
sys.path.insert(0, {repo!r})
from src import cell_a2
calls = []
nice = {nice}
empty = {empty}
def _kill(pid, sig):
    calls.append(["kill", pid, int(sig)])
    if empty:
        raise ProcessLookupError(3, "No such process")
def _getpriority(which, who):
    return nice
def _setpriority(which, who, value):
    global nice
    calls.append(["setpriority", which, who, value])
    nice = value
os.kill, os.getpriority, os.setpriority = _kill, _getpriority, _setpriority
os.getpid = lambda: {pid}
cell_a2._admitted_pid = {admitted}
cell_a2._init_report = {report}
"""


def _scenario(body: str, *, pid: int = 1, admitted: object = 1, report: object = 99, nice: int = -20,
              empty: bool = False) -> dict:
    script = _PRELUDE.format(repo=str(_REPO), pid=pid, admitted=admitted, report=report, nice=nice,
                             empty=empty) + body
    done = subprocess.run([sys.executable, "-I", "-B", "-c", script], capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


_EXIT = "print(json.dumps({'fired': cell_a2.begin_cell_exit(), 'calls': calls, 'nice': nice}))\n"
_FAN_OUT = ["kill", -1, int(signal.SIGKILL)]
_YIELD = ["setpriority", os.PRIO_PROCESS, 0, 0]


def test_the_fanout_is_issued_at_launch_priority_and_the_precedence_given_up_after_it():
    seen = _scenario(_EXIT, nice=-20)
    assert seen["fired"] is True
    # The revocation is not delayed behind a demoted owner, and nothing after it runs ahead of the workers.
    assert seen["calls"] == [_FAN_OUT, _YIELD], seen
    assert seen["nice"] == 0


def test_an_owner_at_normal_priority_only_fans_out():
    seen = _scenario(_EXIT, nice=0)
    assert seen["fired"] is True and seen["calls"] == [_FAN_OUT], seen


def test_an_already_empty_namespace_still_ends_the_precedence():
    seen = _scenario(_EXIT, nice=-20, empty=True)
    assert seen["fired"] is True and seen["calls"] == [_FAN_OUT, _YIELD], seen


@pytest.mark.parametrize("who", [
    {"pid": 4242, "admitted": 4242, "report": 99},   # an admitted A2 owner that is not a namespace init
    {"pid": 1, "admitted": None, "report": None},    # PID 1 of some namespace, never admitted
    {"pid": 1, "admitted": 1, "report": None},       # admitted without the init report: not an L6 owner
    {"pid": 4242, "admitted": 1, "report": 99},      # a fork child that inherited the owner's module state
])
def test_nobody_but_the_admitted_namespace_init_fans_out_or_is_reprioritized(who):
    seen = _scenario(_EXIT, nice=-20, **who)
    assert seen["fired"] is False and seen["calls"] == [] and seen["nice"] == -20, seen


def test_worker_threads_of_an_admitted_owner_are_still_normalized():
    body = "cell_a2.normalize_worker_thread()\nprint(json.dumps({'calls': calls, 'nice': nice}))\n"
    seen = _scenario(body, pid=4242, admitted=4242, nice=-20)
    assert seen["calls"] == [_YIELD] and seen["nice"] == 0, seen
    untouched = _scenario(body, pid=4242, admitted=None, report=None, nice=-20)
    assert untouched["calls"] == [], untouched


def test_a_task_below_normal_priority_is_never_raised():
    # Real kernel, no recording: an owner someone niced DOWN must stay there (raising it would need a
    # privilege an owner does not have, and the refusal would surface in the middle of its exit).
    script = (f"import json, os, sys\nsys.path.insert(0, {str(_REPO)!r})\nfrom src import cell_a2\n"
              "os.nice(5)\ncell_a2._admitted_pid = os.getpid()\ncell_a2._init_report = 99\n"
              "cell_a2.normalize_worker_thread()\n"
              "print(json.dumps(os.getpriority(os.PRIO_PROCESS, 0)))\n")
    done = subprocess.run([sys.executable, "-I", "-B", "-c", script], capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == 5
