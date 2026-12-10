"""Private Xvfb display harness for capture parity tests.

Spawns a dedicated Xvfb subprocess on an unused :NN display so parity and
fallback coverage can exercise the production X11/XShm/xwd capture routes
against deterministic, non-black window content **without** touching the
caller's ``DISPLAY`` environment, the visible desktop, or any host X server
the user is interacting with.

Two entry points:

* :class:`PrivateXvfb` — a context manager that starts a private Xvfb on
  exit, hands the chosen display number to the ``with`` body, and
  unconditionally terminates and reaps the subprocess.
* :func:`find_free_display` — pick an unused :NN for the test process.
  The probe uses an X11 server test extension (``XC-MISC``) via a short
  Ctypes probe; if the slot is already in use, ``False`` is returned and
  the caller tries the next number.

The harness is intentionally narrow: it owns the Xvfb process and surfaces
its display number. The actual capture work happens in a separate child
process so the test process's ``os.environ`` and the user's display are
never altered.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from typing import Iterator, Optional


# X11 server query probe (XC-MISC): the libX11 we already link supports
# XOpenDisplay on a candidate :NN. If the display does not exist, XOpenDisplay
# returns NULL and we move to the next slot.
def _open_display(name: str) -> Optional[int]:
    """Return an opaque display pointer for ``name`` if the server is up.

    Returns ``None`` if libX11 is unavailable or the server is not running.
    """
    lib_name = ctypes.util.find_library("X11")
    if not lib_name:
        return None
    lib = ctypes.CDLL(lib_name, mode=ctypes.RTLD_GLOBAL)
    lib.XOpenDisplay.restype = ctypes.c_void_p
    lib.XOpenDisplay.argtypes = [ctypes.c_char_p]
    lib.XCloseDisplay.restype = ctypes.c_int
    lib.XCloseDisplay.argtypes = [ctypes.c_void_p]
    ptr = lib.XOpenDisplay(name.encode("utf-8"))
    return ptr or None


def _close_display(ptr: int) -> None:
    lib_name = ctypes.util.find_library("X11")
    if not lib_name:
        return
    lib = ctypes.CDLL(lib_name, mode=ctypes.RTLD_GLOBAL)
    lib.XCloseDisplay.restype = ctypes.c_int
    lib.XCloseDisplay.argtypes = [ctypes.c_void_p]
    lib.XCloseDisplay(ctypes.c_void_p(ptr))


def _display_socket_alive(display: str) -> bool:
    """Best-effort liveness check: probe the abstract/unix socket path.

    We only need a cheap "is anything listening on this :NN" check before
    spawning Xvfb. The X server's normal socket is either ``/tmp/.X11-unix/X<N>``
    or (on Linux) abstract ``@/tmp/.X11-unix/X<N>``. We try both.
    """
    if not display.startswith(":"):
        return False
    try:
        n = int(display[1:])
    except ValueError:
        return False
    path = f"/tmp/.X11-unix/X{n}"
    if os.path.exists(path):
        return True
    abstract = b"\x00" + path.encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            s.connect(abstract)
        return True
    except OSError:
        return False


def find_free_display(start: int = 91, end: int = 199) -> Optional[str]:
    """Return the first free ``:NN`` display number between ``start`` and ``end``.

    A slot is considered free when no X server is listening and ``XOpenDisplay``
    on the candidate name returns NULL. The probe prefers the cheap socket
    check; the XOpenDisplay call confirms that libX11 also sees the slot as
    free, so a half-started server cannot slip past.
    """
    for n in range(start, end + 1):
        name = f":{n}"
        if _display_socket_alive(name):
            continue
        ptr = _open_display(name)
        if ptr is None:
            return name
        _close_display(ptr)
    return None


def x11_tools_available() -> Optional[str]:
    """Return a precise skip reason if any required X11 tool is missing.

    ``None`` means everything the harness needs is present. The harness only
    requires the X server itself; callers that need ``xwd``/``convert`` should
    check those separately.
    """
    if sys.platform != "linux":
        return "Linux only"
    if not shutil.which("Xvfb"):
        return "Xvfb not on PATH (apt install xvfb)"
    return None


@contextmanager
def PrivateXvfb(width: int = 320, height: int = 200, *, display: Optional[str] = None) -> Iterator[str]:
    """Yield a private ``:NN`` display driven by a dedicated Xvfb subprocess.

    On entry, spawns Xvfb with the requested screen geometry and waits for
    the socket to appear. On exit, terminates the subprocess and reaps it;
    a hard kill is used if Xvfb ignores SIGTERM within the timeout.

    Parameters
    ----------
    width, height
        Screen geometry in pixels. ``320x200`` is the canonical default —
        small, deterministic, and below any capture-route threshold.
    display
        Optional explicit ``:NN`` to use. ``None`` auto-selects via
        :func:`find_free_display`.
    """
    if x11_tools_available() is not None:
        raise RuntimeError(x11_tools_available() or "")
    chosen = display or find_free_display()
    if chosen is None:
        raise RuntimeError("no free :NN display found for private Xvfb")

    proc: Optional[subprocess.Popen] = None
    try:
        proc = subprocess.Popen(
            [
                "Xvfb",
                chosen,
                "-screen", "0", f"{width}x{height}x24",
                "-nolisten", "tcp",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            # New process group so a stray X client cannot take down the
            # user's display; the harness owns the lifecycle.
            preexec_fn=os.setsid,
        )

        # Wait for the socket to appear. Xvfb is fast on a quiet host; the
        # 5s ceiling is a generous safety bound.
        deadline = time.monotonic() + 5.0
        ready = False
        while time.monotonic() < deadline:
            if _display_socket_alive(chosen):
                ready = True
                break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        if not ready:
            raise RuntimeError(
                f"private Xvfb on {chosen} did not become ready within 5s"
            )
        # One short grace tick lets the server accept the first XOpenDisplay.
        time.sleep(0.1)
        yield chosen
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass


def child_env(display: str, parent_env: Optional[dict] = None) -> dict:
    """Build an environment dict that locks a child to the private display.

    The child must not see the caller's ``DISPLAY`` or Xauthority — those
    point at the user's desktop session and would cause the X client to
    connect there instead. We pass through ``PATH``, ``PYTHONPATH``,
    ``HOME``, and the rest of the parent's environment so the child can
    import the project modules the same way the test process can.
    """
    src = parent_env if parent_env is not None else os.environ
    passthrough = {
        k: v
        for k, v in src.items()
        if k not in {"DISPLAY", "XAUTHORITY", "DISPLAY_LOCK"}
    }
    passthrough["DISPLAY"] = display
    # Xvfb without -auth does not require xauthority; setting an
    # explicit empty value prevents the child from picking up a stale
    # ``~/.Xauthority`` that targets the user's real display.
    passthrough["XAUTHORITY"] = "/dev/null"
    return passthrough
