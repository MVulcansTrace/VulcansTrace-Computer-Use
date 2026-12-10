"""A display that has been closed is never handed to libX11 again.

Live, on a private display: a public ``DesktopSession.close()`` was
interrupted inside ``AnchorWatch.close`` after the watch's display had been
closed and before the watch recorded it. The watch still looked usable -
``_conn`` set, ``_failed`` false - over a handle whose ``dpy`` read ``None``,
and the next liveness read passed that NULL to ``XSync``. libX11 dereferences
the pointer it is given: the process ended with SIGSEGV.

Nothing here is modelled. A private ``Xvfb`` is the server and ``NativeX`` /
``AnchorWatch`` are the real ctypes code. Because the failure being excluded
is the death of the process, every scenario runs in a process of its own and
the test reads that process's exit status and report; on a build without the
repair the child dies of SIGSEGV (exit -11) instead of reporting.

Skipped when ``Xvfb`` is unavailable.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from typing import Dict, Iterator

import pytest

from src.backends.linux import x11_native

if not shutil.which("Xvfb"):
    pytest.skip("Xvfb is required", allow_module_level=True)

_DISPLAY = ":197"
#: More line events than ``AnchorWatch.close`` executes: the highest indexes
#: never fire and are the uninterrupted controls.
_CLOSE_LINES = range(0, 8)


@pytest.fixture(scope="module")
def server() -> Iterator[None]:
    xvfb = subprocess.Popen(
        ["Xvfb", _DISPLAY, "-screen", "0", "640x480x24", "-nolisten", "tcp", "-noreset"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    previous = os.environ.get("DISPLAY")
    os.environ["DISPLAY"] = _DISPLAY
    try:
        for _ in range(200):
            try:
                with x11_native.connect():
                    break
            except x11_native.X11Unavailable as unavailable:
                refusal = unavailable
                time.sleep(0.05)
        else:
            raise RuntimeError(f"no connection to Xvfb: {refusal}")
        yield
    finally:
        xvfb.terminate()
        xvfb.wait(timeout=5)
        if previous is None:
            os.environ.pop("DISPLAY", None)
        else:
            os.environ["DISPLAY"] = previous


_SCENARIOS = r'''
import json, os, stat, sys
from src.backends.linux import x11_native


def sockets():
    found = set()
    for name in os.listdir("/proc/self/fd"):
        try:
            status = os.fstat(int(name))
        except OSError:
            continue
        if stat.S_ISSOCK(status.st_mode):
            found.add((int(name), status.st_ino))
    return found


def interrupted_at(function, index, interruption):
    """Call ``function`` with ``interruption`` raised before the ``index``-th
    line it executes; return (what escaped, whether the line was reached)."""
    code = function.__func__.__code__
    count = [-1]
    fired = [False]

    def line(frame, event, _arg):
        if event == "line" and not fired[0]:
            count[0] += 1
            if count[0] == index:
                fired[0] = True
                raise interruption
        return line

    def call(frame, event, _arg):
        return line if event == "call" and frame.f_code is code and not fired[0] else None

    sys.settrace(call)
    try:
        function()
    except BaseException as escaped:
        return escaped, fired[0]
    finally:
        sys.settrace(None)
    return None, fired[0]


scenario = sys.argv[1]
before = sockets()
report = {}
with x11_native.connect() as probe:
    root = probe.root

if scenario == "watch-close":
    interruption = {"KeyboardInterrupt": KeyboardInterrupt, "SystemExit": SystemExit}[sys.argv[3]]("cut")
    watch = x11_native.AnchorWatch()
    report["watching"] = watch.watch(root) and watch.status(root) == "continuous"
    escaped, fired = interrupted_at(watch.close, int(sys.argv[2]), interruption)
    report["fired"] = fired
    report["escaped_unchanged"] = escaped is interruption if fired else escaped is None
    conn = watch._conn
    report["named_after_interruption"] = conn is not None
    report["display_closed_after_interruption"] = conn is not None and conn.dpy is None
    report["terminal_after_interruption"] = watch._failed
    # What reached XSync(NULL): the liveness read, then a new watch request.
    report["status"] = watch.status(root)
    report["watch_again"] = watch.watch(root)
    report["status_again"] = watch.status(root)
    watch.close()                      # the repeat finishes what was stopped
    report["conn_after_repeat"] = watch._conn is None
    report["status_after_repeat"] = watch.status(root)
    watch.close()                      # and may itself be repeated
elif scenario == "reads":
    conn = x11_native.NativeX()
    report["read_while_open"] = conn.attributes(root) is not None
    conn.close()
    reads = {
        "children": lambda: conn.children(root),
        "parent": lambda: conn.parent(root),
        "attributes": lambda: conn.attributes(root),
        "shape_rects": lambda: conn.shape_rects(root, x11_native.SHAPE_BOUNDING),
        "pointer": conn.pointer,
        "held_buttons": conn.held_buttons,
        "input_focus": conn.input_focus,
        "tree": conn.tree,
        "top_level": lambda: conn.top_level(root),
        "title": lambda: conn.title(root),
        "cardinals": lambda: conn.cardinals(root, "_NET_WM_PID"),
        "client_pids": conn.client_pids,
        "watch": lambda: conn.watch(root),
        "changes": lambda: conn.changes([root]),
        "pointer_mapping": conn.pointer_mapping,
    }
    outcome = {}
    for name, read in reads.items():
        try:
            read()
            outcome[name] = "answered"
        except x11_native.X11Unavailable:
            outcome[name] = "refused"
    report["after_close"] = outcome
    conn.close()

report["custody"] = x11_native.settle_abandoned()
report["left"] = len(sockets() - before)
print(json.dumps(report))
'''


def _isolated(*arguments: str) -> Dict[str, object]:
    """Run one scenario in a process of its own. A process that died - of
    SIGSEGV, on a build that hands a closed display to libX11 - fails here
    with its exit status; otherwise its last line is its report."""
    package_parent = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(x11_native.__file__)))))
    done = subprocess.run(
        [sys.executable, "-c", _SCENARIOS, *arguments],
        env={**os.environ, "DISPLAY": _DISPLAY, "PYTHONPATH": package_parent},
        cwd=package_parent, capture_output=True, text=True, timeout=120,
    )
    assert done.returncode == 0, (
        f"the process ended with status {done.returncode} "
        f"(-11 is SIGSEGV): {done.stderr[-2000:]}")
    return json.loads(done.stdout.splitlines()[-1])


@pytest.mark.parametrize("interruption", ["KeyboardInterrupt", "SystemExit"])
@pytest.mark.parametrize("index", _CLOSE_LINES)
def test_a_watch_whose_close_was_interrupted_at_any_line_never_reaches_a_closed_display(
        server, index, interruption):
    """The watch's close is stopped before each of its lines in turn. The
    process survives every later read. A close stopped before it began
    leaves a working watch; from its first effect on the watch is ended for
    good (``unknown``, no new watch) - in particular whenever its display is
    closed. The interruption arrives unchanged, and the repeat leaves no
    socket and nothing in custody. One of these points is the retained
    counterexample: the display closed, ``_conn`` still naming it."""
    seen = _isolated("watch-close", str(index), interruption)
    assert seen["watching"]
    assert seen["escaped_unchanged"]
    if seen["display_closed_after_interruption"]:
        assert seen["terminal_after_interruption"], "a closed display under a watch that still looks usable"
    if seen["terminal_after_interruption"] or not seen["fired"]:
        assert seen["status"] == "unknown" and seen["status_again"] == "unknown"
        assert seen["watch_again"] is False
    else:
        assert seen["status"] == "continuous" and seen["watch_again"] is True
    assert seen["conn_after_repeat"] and seen["status_after_repeat"] == "unknown"
    assert (seen["custody"], seen["left"]) == (0, 0)


def test_the_sweep_reaches_the_point_where_the_display_is_closed_and_still_named(server):
    """The counterexample's own state is among the swept points: after the
    interruption the watch still names a connection whose display is closed."""
    reached = [_isolated("watch-close", str(index), "KeyboardInterrupt") for index in _CLOSE_LINES]
    assert any(seen["fired"] and seen["display_closed_after_interruption"] for seen in reached)
    assert not reached[-1]["fired"], "the sweep ended before the close did"


def test_every_read_of_a_closed_connection_refuses_instead_of_reaching_the_library(server):
    """A handle whose display was closed answers ``X11Unavailable`` to every
    read. Each of them passed ``dpy`` - ``None`` by then - straight to a
    library call."""
    seen = _isolated("reads")
    assert seen["read_while_open"]
    assert set(seen["after_close"].values()) == {"refused"}, seen["after_close"]
    assert (seen["custody"], seen["left"]) == (0, 0)
