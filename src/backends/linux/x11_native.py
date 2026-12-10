"""Read-only X11 window facts over a short-lived ctypes connection.

What remains of the checked pointer transaction is its *reads*:
window attributes, tree, shapes, the pointer position and button state,
the input focus and the pointer mapping. The server grab, the grab
probes, the private probe window and the XTEST sends are gone. Under the
exact-authority contract no global X11 pointer or keyboard
route is qualified for exact execution, so there is nothing for a
recipient proof to license: exact admission denies global input before
any preparation, and best-effort global input goes through xdotool as an
explicitly requested automation mode that claims no recipient. This
module therefore neither grabs nor sends.

The window-correspondence rule adds three more reads: window properties
(``XGetWindowProperty``), the X-Resource extension's server-measured client
process ids, and change notification. :meth:`NativeX.watch` selects
structure/property notification on a window *for this connection only*;
it changes nothing another client sees or receives, and the selection ends
with the connection. It lets a reader prove that no window it read changed
while it was reading (:meth:`NativeX.changes`).

The pure functions take any object with the primitive methods of
:class:`NativeX`, so tests drive them with an independent model.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import threading
import weakref
from ctypes import (
    CFUNCTYPE,
    POINTER,
    Structure,
    byref,
    c_char_p,
    c_int,
    c_long,
    c_short,
    c_ubyte,
    c_uint,
    c_ulong,
    c_ushort,
    c_void_p,
)
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

SHAPE_BOUNDING = 0

_IS_VIEWABLE = 2
_INPUT_ONLY = 2
_MAX_DEPTH = 64
#: Upper bound on windows one :meth:`NativeX.tree` walk may return.
_MAX_TREE_WINDOWS = 8192

# Event masks and event types this module reads (X.h).
_STRUCTURE_NOTIFY_MASK = 1 << 17
_SUBSTRUCTURE_NOTIFY_MASK = 1 << 19
_PROPERTY_CHANGE_MASK = 1 << 22
_CREATE_NOTIFY = 16
_DESTROY_NOTIFY = 17
_PROPERTY_NOTIFY = 28
_XRES_CLIENT_ID_PID_MASK = 1 << 1
_XA_STRING = 31
#: Longs one property read requests (256 KiB): far beyond any title or
#: frame-extents value; a longer value is unreadable, never truncated.
_PROPERTY_LONGS = 65536

#: A property the window does not carry (distinct from an unreadable one).
ABSENT = object()


class X11Unavailable(RuntimeError):
    """No usable X11 connection; callers refuse rather than guess."""


@dataclass(frozen=True)
class WindowFacts:
    """Server facts about one window; ``x``/``y`` relative to its parent's
    origin, ``viewable`` the map state, ``input_only`` the window class."""

    x: int
    y: int
    width: int
    height: int
    border_width: int
    viewable: bool
    input_only: bool


Rect = Tuple[int, int, int, int]

# -- ctypes implementation ------------------------------------------------


# -- ctypes implementation ------------------------------------------------


class _XWindowAttributes(Structure):
    _fields_ = [
        ("x", c_int),
        ("y", c_int),
        ("width", c_int),
        ("height", c_int),
        ("border_width", c_int),
        ("depth", c_int),
        ("visual", c_void_p),
        ("root", c_ulong),
        ("class_", c_int),
        ("bit_gravity", c_int),
        ("win_gravity", c_int),
        ("backing_store", c_int),
        ("backing_planes", c_ulong),
        ("backing_pixel", c_ulong),
        ("save_under", c_int),
        ("colormap", c_ulong),
        ("map_installed", c_int),
        ("map_state", c_int),
        ("all_event_masks", c_long),
        ("your_event_mask", c_long),
        ("do_not_propagate_mask", c_long),
        ("override_redirect", c_int),
        ("screen", c_void_p),
    ]


class _XRectangle(Structure):
    _fields_ = [("x", c_short), ("y", c_short), ("width", c_ushort), ("height", c_ushort)]


class _XErrorEvent(Structure):
    _fields_ = [
        ("type", c_int),
        ("display", c_void_p),
        ("resourceid", c_ulong),
        ("serial", c_ulong),
        ("error_code", c_ubyte),
        ("request_code", c_ubyte),
        ("minor_code", c_ubyte),
    ]


class _DisplayPrefix(Structure):
    """Public ``_XPrivDisplay`` prefix (Xlib.h): private3/private4 are the
    connection's resource base and the server-assigned resource-id mask."""

    _fields_ = [
        ("ext_data", c_void_p),
        ("private1", c_void_p),
        ("fd", c_int),
        ("private2", c_int),
        ("proto_major_version", c_int),
        ("proto_minor_version", c_int),
        ("vendor", c_char_p),
        ("resource_base", c_ulong),
        ("resource_mask", c_ulong),
    ]


class _XResClientIdSpec(Structure):
    _fields_ = [("client", c_ulong), ("mask", c_uint)]


class _XResClientIdValue(Structure):
    _fields_ = [("spec", _XResClientIdSpec), ("length", c_long), ("value", c_void_p)]


#: ``XEvent`` is a union padded to 24 longs; only the leading fields are read.
_XEvent = c_long * 24


_ErrorHandler = CFUNCTYPE(c_int, c_void_p, POINTER(_XErrorEvent))
_LIBS: Optional[Tuple[Any, Any]] = None
#: Re-entrant, like every lock here: an interruption can leave a lock held
#: by a thread that has left its ``with`` (it is raised after the lock was
#: acquired and before the block that releases it is entered), and the
#: thread a signal interrupts is the one that comes back for it. With a
#: plain lock that thread then waited on itself forever (L-LOCK). Another
#: thread still waits on a lock stranded that way.
_LIBS_LOCK = threading.RLock()
# One trap at a time: XSetErrorHandler is process-global.
_TRAP_LOCK = threading.RLock()
#: libXRes, loaded on first use; ``False`` once it proved unavailable.
_XRES: Any = None
#: The compiled custody helper (``_xdisplay_custody.c``, built by
#: ``setup.py``), loaded together with the libraries.
_HELPER: Any = None
_HELPER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_xdisplay_custody.so")


def _libs() -> Tuple[Any, Any]:
    global _LIBS, _HELPER
    if _LIBS is not None:
        # Loaded: taken without the lock, so that an interruption which left
        # the lock held cannot make every later constructor - and the
        # settlement of abandoned displays it begins with - wait forever.
        return _LIBS
    with _LIBS_LOCK:
        if _LIBS is not None:
            return _LIBS
        try:
            x11 = ctypes.cdll.LoadLibrary("libX11.so.6")
            xext = ctypes.cdll.LoadLibrary("libXext.so.6")
        except OSError as exc:
            raise X11Unavailable(f"libX11/libXext unavailable: {exc}") from exc
        try:
            helper = ctypes.CDLL(_HELPER_PATH)
        except OSError as exc:
            # Never a fallback to opening and closing through ctypes alone:
            # that is the ownership this module may not lose.
            raise X11Unavailable(
                f"display custody helper unavailable ({exc}); a source checkout "
                "builds it with `python setup.py build_ext --inplace`"
            ) from exc
        helper.vtcu_xdisplay_open.argtypes = [POINTER(c_void_p), c_void_p, c_char_p]
        helper.vtcu_xdisplay_open.restype = c_int
        helper.vtcu_xdisplay_close.argtypes = [POINTER(c_void_p), c_void_p]
        helper.vtcu_xdisplay_close.restype = c_int
        x11.XInitThreads.argtypes = []
        x11.XInitThreads.restype = c_int
        x11.XInitThreads()
        sig = {
            # The two ends of a display's life are reached through the
            # helper only, which is handed these functions' addresses
            # (:data:`_CUSTODY`, rules 2 and 4). Called through ctypes they
            # refuse every argument.
            "XOpenDisplay": ([_ThroughCustody], c_void_p),
            "XCloseDisplay": ([_ThroughCustody], c_int),
            "XConnectionNumber": ([c_void_p], c_int),
            "XDefaultRootWindow": ([c_void_p], c_ulong),
            "XSetErrorHandler": ([_ErrorHandler], _ErrorHandler),
            "XSync": ([c_void_p, c_int], c_int),
            "XFree": ([c_void_p], c_int),
            "XQueryTree": (
                [c_void_p, c_ulong, POINTER(c_ulong), POINTER(c_ulong),
                 POINTER(POINTER(c_ulong)), POINTER(c_uint)],
                c_int,
            ),
            "XGetWindowAttributes": ([c_void_p, c_ulong, POINTER(_XWindowAttributes)], c_int),
            "XQueryPointer": (
                [c_void_p, c_ulong, POINTER(c_ulong), POINTER(c_ulong), POINTER(c_int),
                 POINTER(c_int), POINTER(c_int), POINTER(c_int), POINTER(c_uint)],
                c_int,
            ),
            "XGetInputFocus": ([c_void_p, POINTER(c_ulong), POINTER(c_int)], c_int),
            "XGetPointerMapping": ([c_void_p, POINTER(c_ubyte), c_int], c_int),
            "XInternAtom": ([c_void_p, c_char_p, c_int], c_ulong),
            "XGetWindowProperty": (
                [c_void_p, c_ulong, c_ulong, c_long, c_long, c_int, c_ulong,
                 POINTER(c_ulong), POINTER(c_int), POINTER(c_ulong), POINTER(c_ulong),
                 POINTER(POINTER(c_ubyte))],
                c_int,
            ),
            "XSelectInput": ([c_void_p, c_ulong, c_long], c_int),
            "XPending": ([c_void_p], c_int),
            "XNextEvent": ([c_void_p, POINTER(_XEvent)], c_int),
        }
        for name, (argtypes, restype) in sig.items():
            fn = getattr(x11, name)
            fn.argtypes = argtypes
            fn.restype = restype
        xext.XShapeQueryExtension.argtypes = [c_void_p, POINTER(c_int), POINTER(c_int)]
        xext.XShapeQueryExtension.restype = c_int
        xext.XShapeGetRectangles.argtypes = [
            c_void_p, c_ulong, c_int, POINTER(c_int), POINTER(c_int)
        ]
        xext.XShapeGetRectangles.restype = POINTER(_XRectangle)
        _HELPER = helper
        _LIBS = (x11, xext)
        return _LIBS


def _xres() -> Any:
    """libXRes with its signatures, or ``None`` when it is not installed."""
    global _XRES
    if _XRES is not None:
        # Decided already: answered without the lock, as ``_libs`` does.
        return _XRES or None
    with _LIBS_LOCK:
        if _XRES is None:
            try:
                lib = ctypes.cdll.LoadLibrary("libXRes.so.1")
                lib.XResQueryExtension.argtypes = [c_void_p, POINTER(c_int), POINTER(c_int)]
                lib.XResQueryExtension.restype = c_int
                lib.XResQueryClientIds.argtypes = [
                    c_void_p, c_long, POINTER(_XResClientIdSpec), POINTER(c_long),
                    POINTER(POINTER(_XResClientIdValue)),
                ]
                lib.XResQueryClientIds.restype = c_int
                lib.XResGetClientPid.argtypes = [POINTER(_XResClientIdValue)]
                lib.XResGetClientPid.restype = c_int
                lib.XResClientIdsDestroy.argtypes = [c_long, POINTER(_XResClientIdValue)]
                lib.XResClientIdsDestroy.restype = None
                _XRES = lib
            except (OSError, AttributeError):
                _XRES = False
        return _XRES or None


#: Every display this module has opened and not yet physically closed.
#:
#: A :class:`NativeX` is the handle its caller reads through. The display it
#: reads - the ``Display*`` libX11 returned - is held by a :class:`_Display`
#: this list keeps alive, in a pointer-sized cell that only the compiled
#: helper ``_xdisplay_custody.c`` changes. So the socket has an owner the
#: process can reach whatever becomes of the handle, its constructor, its
#: exception or its traceback. Four rules make that hold under threads and
#: under whatever stops a call on its way into or out of a library - an
#: interruption at a bytecode boundary or in a hook the interpreter runs,
#: an argument it cannot convert, an allocation it cannot make:
#:
#: 1. The record is in the list before ``XOpenDisplay`` is called and leaves
#:    only after a close of it has returned from the helper (rule 4), when
#:    its cell is empty.
#: 2. Opening the display and recording its pointer are one native call
#:    (``vtcu_xdisplay_open``): the helper stores what ``XOpenDisplay``
#:    returned in the cell before it returns to the interpreter. At no
#:    moment does the socket exist while only an interpreter temporary
#:    knows the pointer.
#: 3. Nothing hands a connection over. The constructor returns its handle
#:    and the record stays; a display is abandoned exactly when its handle
#:    no longer exists. A constructor still running, a caller, an exception
#:    not yet dropped all keep the handle alive and so keep
#:    :func:`settle_abandoned` away; once the handle is gone nobody can use
#:    the display again, and that never reverts. So there is no custody to
#:    lose between "constructed" and "returned", and a
#:    settlement working from an old snapshot cannot take a connection that
#:    has since reached its caller for an abandoned one.
#: 4. Taking the pointer out of the record and closing the display are one
#:    native call (``vtcu_xdisplay_close``): the helper exchanges the cell
#:    for NULL atomically and calls ``XCloseDisplay`` on what it took.
#:    Whoever's call takes it closes it and nobody else can;
#:    the call is made with the cell, never with a
#:    descriptor number or a copy of the pointer, so a number another owner
#:    was since given is not touched. A close that does not reach the
#:    helper has changed nothing: the cell still names the display, the
#:    record is still in custody, whatever stopped it propagates to the
#:    caller, and the close can be repeated, by its caller or by a later
#:    settlement. A close stopped after the
#:    helper returned leaves an empty cell; repeating it closes nothing.
#:
#: What rules 2 and 4 rest on is the helper's C and not the interpreter's
#: conduct around a foreign call. A pointer changes hands only while the
#: helper is executing, and the helper runs no Python; so whatever the
#: interpreter does before it enters the helper or after the helper has
#: returned - run a hook, deliver a signal, convert an argument or a
#: result, fail to allocate - happens with the cell either not yet or
#: already changed, never in between. That conduct differs between
#: interpreter versions, and none of it is relied on:
#:
#: - Executed: on CPython 3.14.4 the
#:   ordinary ctypes call raises the ``ctypes.call_function`` audit event,
#:   before it converts the arguments, and an allocation that fails during
#:   that conversion surfaces as ``ctypes.ArgumentError``. On CPython
#:   3.11.15, 3.12.13 and 3.13.13 the same call raises no
#:   ``ctypes.call_function`` event at all.
#: - Read in CPython's sources at the tags of those four releases, not
#:   executed: where the event is raised agrees with what was run. Nothing
#:   is known here about any other release or implementation.
#:
#: Not claimed: ``fork()`` (the child holds a copy of the cell and of the
#: socket); a free-threaded build (the helper's exchange is atomic, the
#: rest of this module was not examined there); code that writes a cell
#: itself or replaces the functions handed to the helper with ones that
#: run Python; an ``XCloseDisplay`` that does not return; and memory
#: exhaustion as such - only that an allocation the interpreter fails to
#: make on the way into or out of these two calls does not change who owns
#: the display.
_CUSTODY: List["_Display"] = []


class _ThroughCustody:
    """The parameter type ``XOpenDisplay`` and ``XCloseDisplay`` are
    declared with: it converts nothing, so a call of either through ctypes
    fails (``ctypes.ArgumentError``) before libX11 is reached. Displays are
    opened and closed by the helper, on a record's cell."""

    @staticmethod
    def from_param(_value: Any) -> Any:
        raise TypeError("a display is opened and closed through its custody record only")


class _Display:
    """The physical half of one connection (:data:`_CUSTODY`)."""

    __slots__ = ("x11", "helper", "cell", "owner")

    def __init__(self, x11: Any, helper: Any, owner: "NativeX") -> None:
        self.x11 = x11
        self.helper = helper
        #: The ``Display*`` while the display is open; NULL before the open,
        #: after an open that failed, and from the moment the helper has
        #: taken the display to close it. Written by the helper only.
        self.cell = c_void_p()
        #: The handle, for as long as anything can still reach it.
        self.owner = weakref.ref(owner)

    def open(self, name: bytes) -> None:
        self.helper.vtcu_xdisplay_open(self.cell, self.x11.XOpenDisplay, name)

    def close(self) -> None:
        """Close the display unless it has already been taken to be closed,
        then leave custody. Safe to repeat and to run concurrently. An
        attempt that did not reach the helper raises what stopped it and
        leaves the record as it was, in custody, to be closed by the next
        attempt; nothing is swallowed here."""
        self.helper.vtcu_xdisplay_close(self.cell, self.x11.XCloseDisplay)
        try:
            _CUSTODY.remove(self)
        except ValueError:
            pass


def settle_abandoned() -> int:
    """Close every display whose handle no longer exists; return how many
    displays remain in custody (each has a living handle: a constructor
    still at work, or a caller that has not closed it yet).

    Every constructor runs this before it opens another display. A handle
    that is merely unreachable - held only by a reference cycle - counts as
    living until the collector has run."""
    for display in list(_CUSTODY):
        if display.owner() is None:
            display.close()
    return len(_CUSTODY)


class NativeX:
    """One short-lived display connection: reads only (module docstring).

    The object is the handle to one X socket; the display itself is held by
    :data:`_CUSTODY` from before ``XOpenDisplay`` until the helper has taken
    it to close it. ``dpy`` reads it from there: it names the display until
    that moment and never afterwards, so whatever stops a call leaves
    either an owner that can still be asked to close or a display that is
    already being closed.
    ``close`` may be repeated after an attempt that raised.

    A handle dropped without ``close`` - by a constructor that failed and
    whose cleanup was interrupted too, or by its caller - leaves
    its display in custody, and the next constructor closes it.
    """

    def __init__(self) -> None:
        self.x11, self.xext = _libs()
        self._display = _Display(self.x11, _HELPER, self)
        display = os.environ.get("DISPLAY")
        if not display:
            raise X11Unavailable("DISPLAY is not set")
        # What an earlier handle left open is closed before another display
        # is opened.
        settle_abandoned()
        _CUSTODY.append(self._display)
        try:
            self._display.open(display.encode())
            if not self.dpy:
                raise X11Unavailable(f"XOpenDisplay failed for {display!r}")
            self.root = int(self.x11.XDefaultRootWindow(self.dpy))
            prefix = ctypes.cast(self.dpy, POINTER(_DisplayPrefix)).contents
            mask = int(prefix.resource_mask)
            # A server-assigned id mask is contiguous low bits; anything else
            # means the struct prefix is not what this reader assumes.
            if mask <= 0 or mask & (mask + 1) or mask >= 1 << 29:
                raise X11Unavailable(f"unreadable X resource-id mask {mask:#x}")
            self.resource_mask = mask
            self.resource_base = int(prefix.resource_base)
            self._atoms: Dict[str, int] = {}
            events, errors = c_int(), c_int()
            self.has_shape = bool(self.xext.XShapeQueryExtension(self.dpy, byref(events), byref(errors)))
        except BaseException:
            # No caller will hold this handle, so the display is closed now
            # rather than by a later constructor, and the exception continues
            # unchanged. If this cleanup is interrupted too, that
            # interruption propagates with the first as its context and the
            # display is still in custody.
            self.close()
            raise

    @property
    def dpy(self) -> Optional[int]:
        """The display until the helper has taken it to close it, else
        ``None``."""
        return self._display.cell.value

    def close(self) -> None:
        """Close the display; safe to repeat, also after an attempt that
        raised. An attempt stopped before the helper was entered has closed
        nothing, leaves ``dpy`` set and raises what stopped it; repeat it."""
        self._display.close()

    def _live(self) -> int:
        """The display, for a library call. A handle whose display has been
        closed refuses here (:class:`X11Unavailable`): libX11 dereferences
        the pointer it is given, and a NULL one ends the process."""
        dpy = self.dpy
        if not dpy:
            raise X11Unavailable("this display connection has been closed")
        return dpy

    @contextlib.contextmanager
    def _trap(self) -> Iterator[List[int]]:
        errors: List[int] = []
        dpy = self._live()

        def record(display: int, event: Any) -> int:
            if display == dpy:
                errors.append(int(event.contents.error_code))
                return 0
            if previous:
                return previous(display, event)
            return 0

        handler = _ErrorHandler(record)
        with _TRAP_LOCK:
            previous = self.x11.XSetErrorHandler(handler)
            try:
                yield errors
                self.x11.XSync(self.dpy, False)
            finally:
                self.x11.XSetErrorHandler(previous)

    # -- primitives (all reads) --------------------------------------------

    def children(self, window: int) -> Optional[List[int]]:
        root, parent = c_ulong(), c_ulong()
        kids = POINTER(c_ulong)()
        count = c_uint()
        with self._trap() as errors:
            ok = self.x11.XQueryTree(
                self.dpy, window, byref(root), byref(parent), byref(kids), byref(count)
            )
        try:
            if not ok or errors:
                return None
            return [int(kids[i]) for i in range(count.value)]
        finally:
            if kids:
                self.x11.XFree(kids)

    def parent(self, window: int) -> Optional[int]:
        """The window's parent (``XQueryTree``), ``None`` when unreadable."""
        root, parent = c_ulong(), c_ulong()
        kids = POINTER(c_ulong)()
        count = c_uint()
        with self._trap() as errors:
            ok = self.x11.XQueryTree(
                self.dpy, window, byref(root), byref(parent), byref(kids), byref(count)
            )
        try:
            if not ok or errors:
                return None
            return int(parent.value)
        finally:
            if kids:
                self.x11.XFree(kids)

    def attributes(self, window: int) -> Optional[WindowFacts]:
        attrs = _XWindowAttributes()
        with self._trap() as errors:
            ok = self.x11.XGetWindowAttributes(self.dpy, window, byref(attrs))
        if not ok or errors:
            return None
        return WindowFacts(
            x=attrs.x, y=attrs.y, width=attrs.width, height=attrs.height,
            border_width=attrs.border_width,
            viewable=attrs.map_state == _IS_VIEWABLE,
            input_only=attrs.class_ == _INPUT_ONLY,
        )

    def shape_rects(self, window: int, kind: int) -> Optional[List[Rect]]:
        if not self.has_shape:
            # No SHAPE extension: every window is its border box.
            facts = self.attributes(window)
            if facts is None:
                return None
            bw = facts.border_width
            return [(-bw, -bw, facts.width + 2 * bw, facts.height + 2 * bw)]
        count, ordering = c_int(), c_int()
        with self._trap() as errors:
            rects = self.xext.XShapeGetRectangles(
                self.dpy, window, kind, byref(count), byref(ordering)
            )
        try:
            if errors:
                return None
            return [
                (rects[i].x, rects[i].y, rects[i].width, rects[i].height)
                for i in range(count.value)
            ]
        finally:
            if rects:
                self.x11.XFree(rects)

    def _query_pointer(self) -> Optional[Tuple[int, int, int]]:
        root, child = c_ulong(), c_ulong()
        rx, ry, wx, wy = c_int(), c_int(), c_int(), c_int()
        mask = c_uint()
        with self._trap() as errors:
            same_screen = self.x11.XQueryPointer(
                self.dpy, self.root, byref(root), byref(child), byref(rx), byref(ry),
                byref(wx), byref(wy), byref(mask),
            )
        if errors or not same_screen:
            return None
        return int(rx.value), int(ry.value), int(mask.value)

    def pointer(self) -> Optional[Tuple[int, int]]:
        state = self._query_pointer()
        return None if state is None else (state[0], state[1])

    def held_buttons(self) -> List[int]:
        """Pointer buttons logically down right now."""
        state = self._query_pointer()
        if state is None:
            return []
        return [button for button in range(1, 6) if state[2] & (1 << (7 + button))]

    def input_focus(self) -> Optional[int]:
        focus, revert = c_ulong(), c_int()
        with self._trap() as errors:
            self.x11.XGetInputFocus(self.dpy, byref(focus), byref(revert))
        return None if errors else int(focus.value)

    def client_of(self, window: int) -> int:
        """The resource base of the client that created ``window``: the
        server allocates every client a disjoint id range, so this cannot be
        claimed by a property write."""
        return int(window) & ~self.resource_mask

    def own_client(self) -> int:
        """This connection's own resource base."""
        return self.resource_base & ~self.resource_mask

    def tree(self, limit: int = _MAX_TREE_WINDOWS) -> Optional[List[int]]:
        """Every window below the root, breadth first.

        A window that vanishes during the walk has no subtree left to own a
        frame and is skipped; an unreadable root or a walk past ``limit``
        windows is ``None`` (unreadable, never a partial inventory)."""
        top = self.children(self.root)
        if top is None:
            return None
        found: List[int] = []
        queue = list(top)
        while queue:
            window = queue.pop(0)
            found.append(window)
            if len(found) > limit:
                return None
            kids = self.children(window)
            if kids:
                queue.extend(kids)
        return found

    def top_level(self, window: int) -> Optional[int]:
        """The root's child that contains ``window`` (the window itself
        when unparented; a reparenting window manager's frame otherwise),
        ``None`` when the ancestry is unreadable or deeper than the walk."""
        current = int(window)
        for _ in range(_MAX_DEPTH):
            parent = self.parent(current)
            if parent is None or parent == 0:
                return None
            if parent == self.root:
                return current
            current = parent
        return None

    def _atom(self, name: str) -> int:
        """The atom for ``name``, or ``0`` when the server never interned
        it (then no window can carry a property of that name)."""
        if name not in self._atoms:
            self._atoms[name] = int(self.x11.XInternAtom(self._live(), name.encode(), True))
        return self._atoms[name]

    def _property(self, window: int, name: str) -> Any:
        """``(type_atom, format, items)`` of one property, :data:`ABSENT`
        when the window carries none, ``None`` when it cannot be read.
        Format-8 items are bytes, format-32 items unsigned 32-bit ints. A
        value longer than one read is unreadable, never parsed in part."""
        atom = self._atom(name)
        if not atom:
            return ABSENT
        actual_type, actual_format = c_ulong(), c_int()
        nitems, after = c_ulong(), c_ulong()
        data = POINTER(c_ubyte)()
        with self._trap() as errors:
            status = self.x11.XGetWindowProperty(
                self.dpy, window, atom, 0, _PROPERTY_LONGS, False, 0,
                byref(actual_type), byref(actual_format), byref(nitems), byref(after),
                byref(data),
            )
        try:
            if status != 0 or errors:
                return None
            if not actual_type.value:
                return ABSENT
            if after.value:
                return None
            count = int(nitems.value)
            if actual_format.value == 8:
                items: Any = ctypes.string_at(data, count) if count else b""
            elif actual_format.value == 32:
                longs = ctypes.cast(data, POINTER(c_long))
                items = [int(longs[i]) & 0xFFFFFFFF for i in range(count)]
            else:
                return None
            return int(actual_type.value), int(actual_format.value), items
        finally:
            if data:
                self.x11.XFree(data)

    def title(self, window: int) -> Optional[str]:
        """The window's title: ``_NET_WM_NAME`` (UTF-8), else ``WM_NAME``.
        ``""`` when it publishes neither, ``None`` when unreadable or not
        decodable exactly (a compound-text title outside ASCII)."""
        utf8 = self._atom("UTF8_STRING")
        for name in ("_NET_WM_NAME", "WM_NAME"):
            prop = self._property(window, name)
            if prop is None:
                return None
            if prop is ABSENT:
                continue
            type_atom, fmt, raw = prop
            if fmt != 8:
                return None
            try:
                if utf8 and type_atom == utf8:
                    return raw.decode("utf-8")
                if type_atom == _XA_STRING:
                    return raw.decode("latin-1")
                return raw.decode("ascii")
            except UnicodeDecodeError:
                return None
        return ""

    def cardinals(self, window: int, name: str) -> Optional[List[int]]:
        """A format-32 property's values; ``[]`` when absent, ``None`` when
        unreadable or of another format."""
        prop = self._property(window, name)
        if prop is None:
            return None
        if prop is ABSENT:
            return []
        _type_atom, fmt, values = prop
        return list(values) if fmt == 32 else None

    def client_pids(self) -> Optional[Dict[int, int]]:
        """Resource base -> process id of every local client, as the X server
        measured it (X-Resource ``XResQueryClientIds``). ``None`` when the
        extension or library is unavailable. A client the server measured no
        pid for is absent. The ids are in the X server's pid namespace,
        which need not be the caller's (see :meth:`pids_comparable`)."""
        dpy = self._live()
        lib = _xres()
        if lib is None:
            return None
        events, errors_base = c_int(), c_int()
        if not lib.XResQueryExtension(dpy, byref(events), byref(errors_base)):
            return None
        spec = _XResClientIdSpec(client=0, mask=_XRES_CLIENT_ID_PID_MASK)
        count = c_long()
        values = POINTER(_XResClientIdValue)()
        with self._trap() as errors:
            status = lib.XResQueryClientIds(self.dpy, 1, byref(spec), byref(count), byref(values))
        try:
            if status != 0 or errors:
                return None
            pids: Dict[int, int] = {}
            for index in range(int(count.value)):
                pid = int(lib.XResGetClientPid(byref(values[index])))
                if pid > 0:
                    pids[int(values[index].spec.client) & ~self.resource_mask] = pid
            return pids
        finally:
            if values:
                lib.XResClientIdsDestroy(count, values)

    def pids_comparable(self, pids: Optional[Dict[int, int]]) -> bool:
        """Do the server's client pids name processes in THIS pid namespace?
        Only when the pid it measured for this very connection is ours (a
        server in another namespace - WSLg's XWayland - reports its own)."""
        return bool(pids) and pids.get(self.own_client()) == os.getpid()

    def watch(self, window: int, *, substructure: bool = False) -> bool:
        """Select change notification on ``window`` for this connection:
        structure (map, unmap, configure, reparent, destroy) and property
        changes, or - with ``substructure`` - its children's structure
        changes and creations. False when the window is unreadable."""
        mask = (_SUBSTRUCTURE_NOTIFY_MASK if substructure
                else _STRUCTURE_NOTIFY_MASK | _PROPERTY_CHANGE_MASK)
        with self._trap() as errors:
            self.x11.XSelectInput(self.dpy, window, mask)
        return not errors

    def changes(self, tracked: Iterable[int]) -> List[Dict[str, int]]:
        """Drain every notification delivered since the watches began and
        return the relevant ones: any change to a ``tracked`` window and
        any window created under a substructure-watched parent. A sibling's
        unrelated move or map is not a change to what was read."""
        watched = {int(w) for w in tracked}
        self.x11.XSync(self._live(), False)
        found: List[Dict[str, int]] = []
        event = _XEvent()
        while self.x11.XPending(self.dpy) > 0:
            self.x11.XNextEvent(self.dpy, byref(event))
            kind = ctypes.c_int.from_buffer(event).value
            # XPropertyEvent.window is the 5th field; every structure event
            # (and XCreateWindowEvent) carries the changed window 6th.
            window = (int(event[4]) if kind == _PROPERTY_NOTIFY else int(event[5])) & 0xFFFFFFFF
            if kind == _CREATE_NOTIFY or window in watched:
                found.append({"type": kind, "window": window})
        return found

    def pointer_mapping(self) -> Optional[List[int]]:
        """Logical button per device button (``XGetPointerMapping``)."""
        buffer = (c_ubyte * 256)()
        with self._trap() as errors:
            count = int(self.x11.XGetPointerMapping(self.dpy, buffer, 256))
        if errors or count <= 0:
            return None
        return [int(buffer[i]) for i in range(count)]



@contextlib.contextmanager
def connect() -> Iterator[Any]:
    """A fresh connection; :class:`X11Unavailable` if none."""
    conn: Optional[NativeX] = None
    try:
        conn = NativeX()
        yield conn
    finally:
        if conn is not None:
            conn.close()


#: ``XAnyEvent.send_event`` is a C ``Bool`` - an ``int`` - inside a
#: pointer-sized ``XEvent`` slot. Only its four bytes are written; the rest
#: of the slot is untouched by the conversion, so it is read exactly.
_SEND_EVENT_OFFSET = ctypes.sizeof(c_long) * 2


def _send_event(event: Any) -> bool:
    """Did this event arrive through ``SendEvent`` rather than the server?

    A synthetic event is another client's claim, not the server's record of
    what happened to a window. The flag's own four bytes are read - never the
    whole pointer-sized slot, whose remaining bytes Xlib does not set - and a
    build that leaves the bit in the type code instead is read the same way.
    """
    if ctypes.c_int.from_buffer(event, _SEND_EVENT_OFFSET).value:
        return True
    return bool(ctypes.c_int.from_buffer(event).value & 0x80)


def _direct_destroy(event: Any, target: int) -> bool:
    """Does this ``DestroyNotify`` prove *that* window was destroyed?

    Only a notification the server delivered about the window itself
    qualifies: the selection's window (``event``) and the affected window
    (``window``) are both ``target``, and the event is not synthetic. A
    substructure notification about a child names its parent in ``event``, a
    notification another client sent is its author's claim, and neither
    proves anything about the window whose number is reused later.
    """
    if _send_event(event):
        return False
    return (
        (int(event[4]) & 0xFFFFFFFF) == target
        and (int(event[5]) & 0xFFFFFFFF) == target
    )


class AnchorWatch:
    """Destruction latch for exactly bound windows, on one connection held
    for the binding's lifetime.

    A window ID names a window only until that window is destroyed: the
    server may hand the same ID to a later window (a client that closes and
    reconnects gets its old resource base back), and an existence probe
    then answers ``live`` for a different window object. Structure
    notification selected on the window before it is destroyed is
    delivered to this connection however the window ends, so a
    ``DestroyNotify`` latches that ID ``destroyed`` for good. A window that
    was unreadable when the watch was asked for, or a connection that
    failed, is ``unknown``: continuity is then unproven, never assumed.

    Reading the queue is not atomic: an event taken off the connection is
    gone from the server's side before this object has recorded it, and an
    interruption (``KeyboardInterrupt``, ``SystemExit`` - anything that is
    not an ``Exception``) can land between the two. ``_unsettled`` is set
    before the first event is taken and cleared only after the last one is
    recorded, so a read that did not finish is visible afterwards: every
    window watched until then becomes ``unknown`` for good and the
    connection that may have lost an event is discarded.
    The interruption itself is never caught here. A
    later, deliberate :meth:`watch` starts on a fresh connection and proves
    continuity only from that moment on.

    :meth:`close` ends the watch for good, and says so before it touches
    the connection: from its first statement on, :meth:`status` answers
    ``unknown`` and :meth:`watch` ``False`` without reaching a display,
    wherever the close itself was stopped. Closing the display first and
    recording that afterwards left an interruption between the two with a
    watch that still looked usable over a display that no longer existed,
    and the next liveness read passed NULL to libX11. A
    close that was stopped keeps naming its connection, so repeating it
    finishes the job; ``_failed`` never reverts.
    """

    def __init__(self) -> None:
        # Re-entrant for the reason given at ``_LIBS_LOCK``: the thread whose
        # read or close was interrupted must be able to finish it.
        self._lock = threading.RLock()
        self._conn: Optional[NativeX] = None
        self._failed = False
        self._unsettled = False
        self._watched: set = set()
        self._destroyed: set = set()
        #: Windows this watch proved destroyed: a direct, non-synthetic
        #: ``DestroyNotify`` for the window itself (``_direct_destroy``).
        self._genuine: set = set()
        #: Windows a *server* destruction notification named without proving
        #: it - about a child, or naming another window. Never a witness for
        #: the window whose number it carried. A synthetic notification is
        #: not recorded here: it is evidence of nothing (``_drain``).
        self._unproven: set = set()

    def _abandon_unsettled(self) -> None:
        """Forget everything an unfinished queue read could have been about
        (lock held). Re-runs from the top if it is itself interrupted:
        ``_unsettled`` is cleared last, and each step is safe to repeat.

        ``_conn`` keeps naming the discarded connection until its socket is
        closed. Detaching it first left an interruption between the two
        steps with an open X socket no attribute named and no later call
        could close; kept, the next call - or
        :meth:`close` - finishes the close."""
        if not self._unsettled:
            return
        self._watched = set()
        conn = self._conn
        if conn is not None:
            conn.close()
            self._conn = None
        self._unsettled = False

    def watch(self, window: int) -> bool:
        """Select structure notification on ``window`` (and nothing else,
        so property traffic does not queue here); False when the window is
        unreadable or no connection can be held. The selection precedes the
        readability check, so a window destroyed in between is reported by
        its own ``DestroyNotify`` rather than missed."""
        window = int(window)
        with self._lock:
            self._abandon_unsettled()
            if self._failed:
                return False
            try:
                if self._conn is None:
                    self._conn = NativeX()
                conn = self._conn
                with conn._trap() as errors:
                    conn.x11.XSelectInput(conn.dpy, window, _STRUCTURE_NOTIFY_MASK)
                if errors or conn.attributes(window) is None:
                    return False
            except X11Unavailable:
                self._failed = True
                return False
            self._watched.add(window)
            return True

    def _drain(self) -> bool:
        """Take every queued event off the connection and record it (lock
        held, ``_unsettled`` already set by the caller). False when the read
        failed; the watch is then unknown for good.

        Three recorders, deliberately separate: ``_destroyed`` is the
        historical ``status`` verdict - any destruction notification naming
        the XID - while ``_genuine`` holds only the proof ``witness`` needs (a
        direct, non-synthetic notification about this very window) and
        ``_unproven`` every server notification that named it without
        proving it.

        A synthetic notification (``SendEvent``) reaches neither ``_genuine``
        nor ``_unproven``. The server marks every relayed event and relays it
        in order on this same connection: it takes nothing but itself off
        the queue and leaves the selection in place, so the window's own
        ``DestroyNotify`` is still delivered here. Its fields are its
        author's, so it says nothing about any window - not that one was
        destroyed, and not that this read missed anything. Continuity is
        lost only by what actually interrupts the read (``_unsettled``,
        ``_failed``, a closed or absent connection), which no event repairs.
        """
        conn = self._conn
        try:
            dpy = conn.dpy
            if not dpy:
                # Never NULL into libX11: a connection
                # closed under the watch is a failed one.
                raise X11Unavailable("the watch's display connection is closed")
            conn.x11.XSync(dpy, False)
            event = _XEvent()
            while conn.x11.XPending(dpy) > 0:
                conn.x11.XNextEvent(dpy, byref(event))
                kind = ctypes.c_int.from_buffer(event).value
                if (kind & 0x7F) != _DESTROY_NOTIFY:
                    continue
                target = int(event[5]) & 0xFFFFFFFF
                if kind == _DESTROY_NOTIFY:
                    self._destroyed.add(target)
                if _send_event(event):
                    continue
                if _direct_destroy(event, target):
                    self._genuine.add(target)
                else:
                    # A server notification that proves nothing taints both
                    # windows it names: the one whose selection delivered it
                    # and the one it reports destroyed.
                    self._unproven.add(target)
                    self._unproven.add(int(event[4]) & 0xFFFFFFFF)
            return True
        except Exception:
            self._failed = True
            return False

    def status(self, window: int) -> str:
        """``destroyed``, ``continuous`` (watched since binding and not
        destroyed) or ``unknown``."""
        window = int(window)
        with self._lock:
            self._abandon_unsettled()
            if window in self._destroyed:
                return "destroyed"
            if self._failed or self._conn is None or window not in self._watched:
                return "unknown"
            conn = self._conn
            # From here until the queue is empty and every event recorded,
            # an exit by any route leaves the read unsettled.
            self._unsettled = True
            if not self._drain():
                return "unknown"
            self._unsettled = False
            return "destroyed" if window in self._destroyed else "continuous"

    def witness(self, window: int) -> str:
        """What this watch proves about ``window``'s own destruction.

        ``destroyed`` - a direct, non-synthetic ``DestroyNotify`` for that
        very window was delivered here, on a watch that still holds the
        window. ``unproven`` - a server destruction notification named the
        XID without proving the window was destroyed (about a child, or
        naming another window): the ID may have been reused since.
        ``continuous`` - the watch has read the window continuously and no
        server notification of its destruction was delivered; a synthetic
        notification is another client's claim and changes none of this.
        ``unknown`` - the window was never watched here, the watch failed or
        was closed, or a read was interrupted; an interrupted read is
        ``unknown`` because the notification it took may be the one that was
        lost.

        A remembered witness is only reported while the watch still holds the
        window on a live connection: once observation was interrupted,
        nothing it recorded can be trusted any more.
        """
        window = int(window)
        with self._lock:
            self._abandon_unsettled()
            if self._failed or self._conn is None or window not in self._watched:
                return "unproven" if window in self._unproven or window in self._destroyed else "unknown"
            self._unsettled = True
            if not self._drain():
                return "unproven" if window in self._unproven or window in self._destroyed else "unknown"
            self._unsettled = False
            if window in self._genuine:
                return "destroyed"
            if window in self._unproven:
                return "unproven"
            return "continuous"

    def attachment_state(self, window: int, *, requested: bool) -> str:
        """A deny-only sample for explicit selection; never arm a new watch.

        The ordinary binding's conservative revocation and the close watch's
        stricter death witness must describe the *same* read. Neither a
        synthetic notification nor a lost connection proves a window died.
        """
        with self._lock:
            if not requested:
                if window in self._destroyed:
                    return "revoked"
                if window in self._watched or window in self._unproven or window in self._genuine:
                    return "unknown"  # disagrees with the enrollment history
                return "new"
            proof = self.witness(window)  # one synchronized read under this RLock
            if proof == "destroyed":
                return "destroyed"
            if window in self._destroyed:
                return "revoked"
            return "continuous" if proof == "continuous" else "unknown"

    def rewatch(self, window: int) -> bool:
        """Watch the window that holds ``window``'s number now, after this
        watch witnessed the destruction of the window that held it before.

        The server hands a destroyed window's number to a later window: a
        client that quits and is started again gets its old resource base
        back, and Mousepad, started again after closing its last tab, showed
        its new window under the old window's number. Only a witnessed
        destruction (:meth:`witness` answers ``destroyed``) proves that the
        number names another window now, so only then is the old window's
        record set aside and the number watched again from this read on.
        :meth:`witness` drains the queue first, so a notification already
        delivered about the old window is recorded against it, never against
        the new one. The verdicts are set aside last, ``_destroyed`` after the
        other two, so a call stopped part way still reads as destroyed.

        False, with nothing set aside, when the destruction was not
        witnessed, the watch failed, or the window under the number now
        cannot be read.
        """
        window = int(window)
        with self._lock:
            if self.witness(window) != "destroyed":
                return False
            conn = self._conn
            try:
                with conn._trap() as errors:
                    conn.x11.XSelectInput(conn.dpy, window, _STRUCTURE_NOTIFY_MASK)
                if errors or conn.attributes(window) is None:
                    return False
            except X11Unavailable:
                self._failed = True
                return False
            self._genuine.discard(window)
            self._unproven.discard(window)
            self._destroyed.discard(window)
            self._watched.add(window)
            return True

    def close(self) -> None:
        """End the watch: terminal first, then the connection (class
        docstring). Safe to repeat, also after an attempt that raised."""
        with self._lock:
            self._failed = True
            conn = self._conn
            if conn is not None:
                conn.close()
                self._conn = None

    def connection_fd(self) -> Optional[int]:
        """The connection number of this watch's live X connection, for
        another module to attest the server's peer with (read-only:
        sends nothing, selects nothing, owns nothing). ``None`` when the
        watch failed, was closed, was interrupted mid-read (its
        connection is then discarded, as in every other entry point), or
        never held a connection. The caller must not close or write to
        the descriptor; the kernel reads it for ``SO_PEERCRED`` only."""
        with self._lock:
            self._abandon_unsettled()
            if self._failed or self._conn is None or not self._conn.dpy:
                return None
            return int(self._conn.x11.XConnectionNumber(self._conn.dpy))
