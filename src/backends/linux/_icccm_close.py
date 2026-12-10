"""The fixed ICCCM ``WM_DELETE_WINDOW`` close-request helper role.

The only argv this role admits is
``/usr/bin/python3 -I -S -c <PROGRAM> <xid> <horizon_ns>``: one pinned
interpreter, one embedded immutable program, one bounded XID and one bounded
absolute monotonic deadline. There is no module path, ``-m``, extra token or
uncontained fallback, so an admitted close can never become arbitrary code.

The program validates the target's ``WM_PROTOCOLS`` (type ``ATOM``, format
32, complete bounded advertisement containing ``WM_DELETE_WINDOW``), takes a
real server timestamp from a private ``PropertyNotify``, sends exactly one
``ClientMessage`` with ``NoEventMask`` and no propagation, and confirms only
on a later non-synthetic ``DestroyNotify`` whose event and window are the
target. A synthetic event, an unmap, a title change, or any destroy seen
before the send is never confirmation. The X connection is disposable.

It emits this exact status-line grammar on stdout (``<d>`` is one token of
``[A-Za-z0-9_.:,+-]``, at most 120 characters):

    PRESEND_REFUSED <d>              # first line only; nothing was sent
    ABOUT_TO_SEND                    # about to hand one request to the server
    SERVER_ACCEPTED                  # after a round trip proved no X error
    SERVER_REJECTED <d>              # after ABOUT; server refused the SendEvent
    CONFIRMED                        # after SERVER_ACCEPTED; real DestroyNotify
    NOT_COMPLETED <d>                # after SERVER_ACCEPTED; no removal

``ABOUT_TO_SEND`` is not proof of a send; only ``SERVER_ACCEPTED`` is.
:func:`parse_output` is the one interpretation of that output.
"""

from __future__ import annotations

import os
import re
import stat
from typing import Any, Dict, List, Optional, Sequence

from ...platform import helper_domain as _helper_domain

COMMAND = "/usr/bin/python3"
HELPER_NAME = "icccm_close"
SYSTEM_XLIB = "/usr/lib/python3/dist-packages"
MAX_XID = 0xFFFFFFFF
_MAX_HORIZON_NS = (1 << 63) - 1
#: The helper's own short bound on connect/read/select round trips before the
#: one send. It is always min()'d with the grant's absolute horizon, so a
#: missing server/timestamp can never consume a five- or thirty-minute grant.
SETUP_ALLOWANCE_S = 1.0
#: The confirmation window starts when the send is queued, never after its
#: round trip; a slow sync consumes it.
CONFIRM_WINDOW_NS = 250_000_000
#: Parent-side process supervision/collection margin. Not part of the
#: helper's deadline and never extends it.
STARTUP_ALLOWANCE_S = 0.75

PRESEND_REFUSED = "PRESEND_REFUSED"
ABOUT_TO_SEND = "ABOUT_TO_SEND"
SERVER_ACCEPTED = "SERVER_ACCEPTED"
SERVER_REJECTED = "SERVER_REJECTED"
CONFIRMED = "CONFIRMED"
NOT_COMPLETED = "NOT_COMPLETED"

_PROGRAM = r'''
import importlib.util, os, select, stat, sys, time
PRESEND = "PRESEND_REFUSED"
ABOUT = "ABOUT_TO_SEND"
ACCEPTED = "SERVER_ACCEPTED"
REJECTED = "SERVER_REJECTED"
CONFIRMED = "CONFIRMED"
NOT_COMPLETED = "NOT_COMPLETED"
XLIB = "/usr/lib/python3/dist-packages"
MAX_XID = 0xFFFFFFFF
MAX_NS = (1 << 63) - 1
SETUP_NS = 1000000000
WINDOW_NS = 250000000
ATOMS = 64
SAFE = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:,+-"


def out(line):
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def detail(value):
    text = "".join(ch if ch in SAFE else "_" for ch in str(value))
    return text[:120] or "unknown"


def presend(why):
    out(PRESEND + " " + detail(why))


def trusted(path):
    """The helper's effective identity cannot write this system path or any
    ancestor. uid numbers are meaningless inside the user namespace (host
    root is overflow, namespace root is the operator), so writability for
    THIS identity is the check; the session validates host-root ownership
    before building this argv."""
    current = path
    while True:
        try:
            info = os.stat(current)
        except OSError:
            return False
        if not stat.S_ISDIR(info.st_mode) or os.access(current, os.W_OK):
            return False
        if not os.access(current, os.R_OK | os.X_OK):
            return False
        if current == "/":
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


def load_xlib():
    package = XLIB + "/Xlib"
    if not trusted(package):
        raise RuntimeError("untrusted_system_xlib_path")
    spec = importlib.util.spec_from_file_location("Xlib", package + "/__init__.py",
                                                 submodule_search_locations=[package])
    module = importlib.util.module_from_spec(spec)
    sys.modules["Xlib"] = module
    spec.loader.exec_module(module)
    from Xlib import X, Xatom, display as xdisplay, error as xerror
    from Xlib.protocol import event as xevent
    return X, Xatom, xdisplay, xerror, xevent


def wid(value):
    return int(getattr(value, "id", value))


def next_event(display, until_ns):
    """One event, or None at the deadline. Queued events are drained first;
    select() alone misses events an earlier sync already queued. The deadline
    is rechecked before every fetch, so a queued flood cannot extend it."""
    while True:
        now = time.monotonic_ns()
        if now >= until_ns:
            return None
        try:
            if display.pending_events() and time.monotonic_ns() < until_ns:
                return display.next_event()
        except InterruptedError:
            continue
        try:
            select.select([display.fileno()], [], [], min((until_ns - now) / 1e9, 0.05))
        except InterruptedError:
            continue


def drain(display, xid, X, until_ns):
    while time.monotonic_ns() < until_ns and display.pending_events():
        event = display.next_event()
        if int(event.type) == X.DestroyNotify and not event.send_event and wid(event.window) == xid:
            return True
    return False


def protocols(display, xid, wm_protocols, wm_delete, X, Xatom):
    prop = display.create_resource_object("window", xid).get_property(
        wm_protocols, X.AnyPropertyType, 0, ATOMS)
    if prop is None:
        return None, "wm_protocols_absent"
    if int(prop.property_type) != int(Xatom.ATOM):
        return None, "wm_protocols_type_not_atom"
    if int(prop.format) != 32:
        return None, "wm_protocols_format_not_32"
    if int(prop.bytes_after) != 0:
        return None, "wm_protocols_incomplete"
    atoms = [int(value) for value in (prop.value or ())]
    if len(atoms) > ATOMS:
        return None, "wm_protocols_unbounded"
    if wm_delete not in atoms:
        return None, "wm_delete_window_not_advertised"
    return display.create_resource_object("window", xid), None


def timestamp(display, private, atom, xid, X, until_ns):
    while True:
        event = next_event(display, until_ns)
        if event is None:
            return None, "timestamp_unavailable"
        kind = int(event.type)
        if kind == X.PropertyNotify and not event.send_event and event.state == X.PropertyNewValue \
                and wid(event.window) == private and int(event.atom) == atom:
            moment = int(event.time)
            return (moment, None) if moment else (None, "timestamp_zero")
        if kind == X.DestroyNotify and not event.send_event and wid(event.window) == xid:
            return None, "target_destroyed_before_send"


def destroyed(display, xid, X, until_ns):
    while True:
        event = next_event(display, until_ns)
        if event is None:
            return False
        if int(event.type) == X.DestroyNotify and not event.send_event \
                and wid(event.window) == xid and wid(event.event) == xid:
            return True


def main():
    if len(sys.argv) != 3:
        return presend("bad_argv")
    try:
        xid, horizon = int(sys.argv[1]), int(sys.argv[2])
    except ValueError:
        return presend("bad_argv")
    if not 0 < xid <= MAX_XID or not 0 < horizon <= MAX_NS:
        return presend("bad_argv")
    setup_until = min(horizon, time.monotonic_ns() + SETUP_NS)
    if time.monotonic_ns() >= setup_until:
        return presend("deadline_before_start")
    try:
        X, Xatom, xdisplay, xerror, xevent = load_xlib()
    except BaseException as exc:
        return presend("xlib_unavailable:" + type(exc).__name__)
    started = acknowledged = False
    display = None
    try:
        try:
            display = xdisplay.Display()
            wm_protocols = display.intern_atom("WM_PROTOCOLS")
            wm_delete = display.intern_atom("WM_DELETE_WINDOW")
            target, why = protocols(display, xid, wm_protocols, wm_delete, X, Xatom)
            if target is None:
                return presend(why)
            errors = []

            def on_select(error, request):
                errors.append(type(error).__name__)
                return True

            target.change_attributes(event_mask=X.StructureNotifyMask, onerror=on_select)
            display.sync()
            if errors:
                return presend("select_input_refused:" + ",".join(sorted(set(errors))))
        except xerror.BadWindow:
            return presend("target_absent")
        except BaseException as exc:
            return presend("presend_error:" + type(exc).__name__)
        try:
            private = display.screen().root.create_window(
                0, 0, 1, 1, 0, 0, X.InputOnly, X.CopyFromParent,
                event_mask=X.PropertyChangeMask, override_redirect=1)
            display.sync()
            private.change_property(Xatom.WM_NAME, Xatom.STRING, 8, b"vtcu")
            display.flush()
            atom = int(Xatom.WM_NAME)
            moment, why = timestamp(display, int(private.id), atom, xid, X, setup_until)
            if moment is None:
                return presend(why)
        except BaseException as exc:
            return presend("timestamp_error:" + type(exc).__name__)
        try:
            if drain(display, xid, X, setup_until):
                return presend("target_destroyed_before_send")
        except BaseException as exc:
            return presend("predrain_error:" + type(exc).__name__)
        try:
            message = xevent.ClientMessage(window=xid, client_type=wm_protocols,
                                           data=(32, [wm_delete, moment, 0, 0, 0]))
        except BaseException as exc:
            return presend("message_error:" + type(exc).__name__)
        if time.monotonic_ns() >= setup_until:
            return presend("setup_deadline_before_send")
        confirm_until = min(horizon, time.monotonic_ns() + WINDOW_NS)
        started = True
        try:
            out(ABOUT)
        except BaseException:
            return
        if time.monotonic_ns() >= setup_until:
            return  # marker out, nothing sent: ambiguous
        try:
            errors = []

            def on_send(error, request):
                errors.append(type(error).__name__)
                return True

            display.send_event(target, message, event_mask=0, propagate=False, onerror=on_send)
            display.flush()
            display.sync()
        except BaseException:
            return  # may have reached the server
        if errors:
            return out(REJECTED + " send_refused:" + ",".join(sorted(set(errors))))
        try:
            out(ACCEPTED)
        except BaseException:
            return
        acknowledged = True
        if destroyed(display, xid, X, confirm_until):
            return out(CONFIRMED)
        return out(NOT_COMPLETED + " removal_unconfirmed")
    except xerror.BadWindow:
        if not (started or acknowledged):
            presend("badwindow")
    except BaseException as exc:
        if not (started or acknowledged):
            presend("helper_error:" + type(exc).__name__)
    finally:
        if display is not None:
            try:
                display.close()
            except BaseException:
                pass


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        pass
'''

_TOKEN = r"[A-Za-z0-9_.:,+-]{1,120}"
_PRESEND_RE = re.compile(r"^PRESEND_REFUSED (" + _TOKEN + r")$")
_REJECTED_RE = re.compile(r"^SERVER_REJECTED (" + _TOKEN + r")$")
_NOT_COMPLETED_RE = re.compile(r"^NOT_COMPLETED (" + _TOKEN + r")$")

def system_xlib_refusal() -> Optional[str]:
    """Why this host's python3-xlib location is not trusted, or ``None``.

    Runs in the SESSION process (outside the helper's user namespace), where
    ``st_uid == 0`` means host root: every ancestor directory and every file
    of the ``Xlib`` package this helper imports must be root-owned and not
    group/other writable. Only this package is made importable in the helper."""
    def check(path: str, *, directory: bool) -> None:
        info = os.lstat(path)
        expected = stat.S_ISDIR if directory else stat.S_ISREG
        if not expected(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise OSError(f"untrusted python3-xlib {'directory' if directory else 'file'}: {path}")

    def unreadable(exc: OSError) -> None:
        raise exc

    package = os.path.join(SYSTEM_XLIB, "Xlib")
    try:
        current = package
        while True:
            check(current, directory=True)
            if current == "/":
                break
            current = os.path.dirname(current)
        for root, dirs, files in os.walk(package, onerror=unreadable):
            for name in dirs:
                check(os.path.join(root, name), directory=True)
            for name in files:
                check(os.path.join(root, name), directory=False)
    except OSError as exc:
        return str(exc)
    return None


def helper_argv(xid: int, horizon_ns: int) -> List[str]:
    return [COMMAND, "-I", "-S", "-c", _PROGRAM, str(int(xid)), str(int(horizon_ns))]


def validate_argv(argv: Sequence[str]) -> None:
    """Exactly the pinned interpreter, its two isolation flags, THIS embedded
    program, one decimal XID and one decimal absolute monotonic horizon.
    Raises ``ValueError`` before a process exists."""
    parts = list(argv)
    if len(parts) != 7 or parts[0] != COMMAND or tuple(parts[1:4]) != ("-I", "-S", "-c"):
        raise ValueError("icccm_close_contract: argv is not the fixed -I -S -c shape")
    if parts[4] != _PROGRAM:
        raise ValueError("icccm_close_contract: argv does not carry this build's program")
    if any("\x00" in part for part in parts):
        raise ValueError("icccm_close_contract: a NUL byte cannot reach execve")
    xid, horizon = parts[5], parts[6]
    if not (xid.isascii() and xid.isdigit() and len(xid) <= 10 and 0 < int(xid) <= MAX_XID):
        raise ValueError("icccm_close_contract: xid is not a bounded decimal window id")
    if not (horizon.isascii() and horizon.isdigit() and len(horizon) <= 19
            and 0 < int(horizon) <= _MAX_HORIZON_NS):
        raise ValueError("icccm_close_contract: horizon_ns is not a bounded decimal deadline")


def parse_output(raw: Any) -> Dict[str, Any]:
    """The exact legal status-line sequence, or a fail-closed reading.

    ``acknowledged`` survives a later missing/illegal line (the send is still
    a fact); ``about`` records that ``ABOUT_TO_SEND`` appeared. No output at
    all is NOT a proof that nothing was sent. ``valid`` is False for any
    extra, duplicate, contradictory or out-of-order line."""
    text = bytes(raw).decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    tokens = [line.strip() for line in text.splitlines() if line.strip()]
    state = 0  # 0 start, 1 about, 2 accepted, 3 terminal
    about = acknowledged = False
    valid = True
    outcome = None
    detail = ""
    for line in tokens:
        if state == 0:
            if line == ABOUT_TO_SEND:
                state, about = 1, True
            else:
                match = _PRESEND_RE.match(line)
                if match is None:
                    valid = False
                    break
                state, outcome, detail = 3, "presend_refused", match.group(1)
        elif state == 1:
            if line == SERVER_ACCEPTED:
                state, acknowledged = 2, True
            else:
                match = _REJECTED_RE.match(line)
                if match is None:
                    valid = False
                    break
                state, outcome, detail = 3, "server_rejected", match.group(1)
        elif state == 2:
            if line == CONFIRMED:
                state, outcome = 3, "confirmed"
            elif _NOT_COMPLETED_RE.match(line):
                state, outcome = 3, "not_completed"
                detail = _NOT_COMPLETED_RE.match(line).group(1)
            else:
                valid = False
                break
        else:
            valid = False
            break
    if not valid:
        return {"outcome": None, "about": about, "acknowledged": acknowledged,
                "detail": "invalid_output", "valid": False}
    return {"outcome": outcome, "about": about, "acknowledged": acknowledged,
            "detail": detail or (outcome or "no_verdict"), "valid": True}


ICCCM_CLOSE_HELPER_CONTRACT = _helper_domain.HelperContract(
    name=HELPER_NAME,
    command=COMMAND,
    validate=validate_argv,
    session_only=True,
)


__all__ = [
    "COMMAND", "HELPER_NAME", "MAX_XID", "SETUP_ALLOWANCE_S", "CONFIRM_WINDOW_NS",
    "STARTUP_ALLOWANCE_S",
    "ICCCM_CLOSE_HELPER_CONTRACT", "helper_argv", "validate_argv", "parse_output",
    "system_xlib_refusal",
]
