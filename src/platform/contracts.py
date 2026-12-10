"""Platform contracts — the typed vocabulary every platform service speaks.

These dataclasses define the cross-platform identity and result types consumed
by the session, executor, scene, MCP server, and CLI.  They carry no
behaviour and import no heavy dependencies (no numpy, no GI, no dbus) so
they can be imported anywhere without side-effects.

Every contract provides ``to_dict()`` / ``from_dict()`` for lossless JSONL
round-tripping, matching the repo's existing trace and event protocols.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Iterable, List, Mapping, Optional


# ── Errors ────────────────────────────────────────────────────────────


class PlatformError(Exception):
    """Base for all platform-layer failures.

    ``outcome`` is deliberately machine-readable.  Mutating operations that
    lose their worker after dispatch use ``"unknown"`` so retry loops can
    reconcile state without replaying the action.
    """

    def __init__(
        self,
        message: str,
        *,
        outcome: str = "not_applied",
        generation: int = 0,
    ) -> None:
        super().__init__(message)
        self.outcome = outcome
        self.generation = generation


class WindowNotFoundError(PlatformError):
    """No window matched the query."""


class CaptureError(PlatformError):
    """All capture providers failed."""


class CaptureUnavailableError(CaptureError):
    """The requested capture route is unsupported, not a transient frame failure."""

    def __init__(self, message: str, *, code: str, route: str) -> None:
        super().__init__(message)
        self.code = code
        self.route = route


class InputError(PlatformError):
    """All input drivers failed."""

class RouteUnavailableError(InputError):
    """This input route cannot exist on the attached surface.

    Distinct from a control that is merely absent right now: re-observing,
    re-finding, or rephrasing cannot make a global pointer or keyboard
    primitive reachable on an attachment with no X11 window, so replaying
    *this* call can never work. Agents retried these in three consecutive
    fresh-pair rounds because the failure arrived as a generic, retryable
    error.

    ``route`` names a call that does work, and travels as data so the
    surface can publish it without prose-sniffing an error string. ``keys``
    are the keystrokes, in the order they are pressed, that do instead what
    was refused, when the refusal knows them: data too, so the surface can
    propose the first of them as ``next``.
    """

    def __init__(
        self,
        message: str,
        *,
        route: str = "",
        code: str = "route_unavailable",
        keys: Iterable[str] = (),
    ) -> None:
        super().__init__(message, outcome="not_applied")
        self.route = route
        self.code = code
        self.keys = tuple(str(key) for key in keys)


#: The refusal code of a click on a GTK 3 push button that is not showing or
#: cannot take keyboard focus: such a button is pressed only with its keyboard
#: focus and Space, never through its accessibility action, which can freeze
#: the application once a dialog it opens is dismissed.
BUTTON_NOT_PRESSABLE = "button_not_pressable"

#: The refusal code of a click on a GTK 3 menu item on a binding with a native
#: window: its accessibility action can freeze the application as a button's
#: can, so it is activated only from the keyboard - its shortcut, or the menu
#: bar's keys.
MENU_ITEM_KEYBOARD_ONLY = "menu_item_keyboard_only"

#: The refusal code of a ``select_row`` that selected no row: its
#: accessibility route found or chose none (the message says why), and the
#: OCR route it falls back to cannot deliver input to an attached surface.
ROW_NOT_SELECTED = "row_not_selected"


class AuthorityRefusedError(RouteUnavailableError):
    """An effect sink or admission point refused before any effect.

    ``code`` is one of the denial codes (``mode_required``,
    ``route_unqualified``, ``authority_*``, ``cleanup_unauthorized``);
    ``receipt`` carries the facts the refusal was made from. Terminal for
    this operation and never replayed: a new operation needs fresh
    admission. Subclasses :class:`RouteUnavailableError` so every layer
    that already promotes a route refusal to a terminal, not-applied
    refusal treats it the same way, with the code kept distinct.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        receipt: Optional[Dict[str, Any]] = None,
        route: str = "",
    ) -> None:
        super().__init__(message, route=route, code=code)
        self.receipt = dict(receipt or {})


class CoordinateAuthorityError(InputError):
    """A coordinate dispatch was refused by fresh topology/window truth."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        receipt: Optional[Dict[str, Any]] = None,
        generation: int = 0,
    ) -> None:
        super().__init__(
            message,
            outcome="not_applied",
            generation=generation,
        )
        self.code = code
        self.receipt = dict(receipt or {})


class ActionRefusedError(InputError):
    """A semantic input provider explicitly refused before dispatch.

    This outcome is safe to retry only because the provider returned an
    explicit negative result (or the standardized element-not-enabled
    refusal) before performing the action. Transport loss and unclassified
    provider exceptions must remain ``unknown`` instead.
    """

    def __init__(
        self,
        message: str = "Semantic action was refused before dispatch",
        *,
        generation: int = 0,
    ) -> None:
        super().__init__(
            message,
            outcome="not_applied",
            generation=generation,
        )


class WorkerError(PlatformError):
    """The AT-SPI worker process is unreachable or crashed."""


class AccessibilityInventoryError(PlatformError):
    """The accessibility inventory is not whole.

    Never "no application is registered", and never "these are all the
    windows": a consumer that turns it into an empty list, or into the rows
    it did get, presents an incomplete inventory as a complete one. Two
    causes, told apart by ``unread_applications``:

    * empty - the registry itself could not be read. Nothing
      the registry names is known.
    * not empty - the registry was read and every member is listed, but the
      read did not obtain these members' windows: an application that
      stopped answering (``unresponsive``, ``failed``) or one the read's
      budget never reached (``unread``). Membership is known; what those
      members show is not. The label is the worker's own and
      the pid is the bus daemon's; nothing about them is inferred here.

    ``windows`` carries the rows that *were* read (the X server's, and the
    frames of the applications that answered) when a desktop listing raised
    it. They are legitimate on their own and say nothing about the rest.
    """

    def __init__(
        self,
        message: str,
        *,
        windows: Optional[List[Dict[str, Any]]] = None,
        unread_applications: Optional[Mapping[str, List[Optional[int]]]] = None,
        registered_applications: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.windows: List[Dict[str, Any]] = list(windows or [])
        #: ``read`` label -> pids of the listed members carrying it.
        self.unread_applications: Dict[str, List[Optional[int]]] = {
            str(label): list(pids) for label, pids in (unread_applications or {}).items()
        }
        self.registered_applications = registered_applications

    @classmethod
    def for_unread(
        cls,
        apps: Iterable[Mapping[str, Any]],
        *,
        windows: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional["AccessibilityInventoryError"]:
        """The error for a registry read that listed applications it did not
        read; ``None`` when every listed application was read.

        A row without a ``read`` label comes from a reader that has no
        budget and marks nothing (the in-process sweep); it is taken as
        read, as :func:`_application_unread` does."""
        unread: Dict[str, List[Optional[int]]] = {}
        registered = 0
        for app in apps:
            registered += 1
            label = str(app.get("read") or "complete")
            if label == "complete":
                continue
            pid = app.get("pid")
            unread.setdefault(label, []).append(pid if isinstance(pid, int) else None)
        if not unread:
            return None
        total = sum(len(pids) for pids in unread.values())
        kinds = ", ".join(f"{label}: {len(pids)}" for label, pids in sorted(unread.items()))
        return cls(
            f"the accessibility registry lists {registered} application(s) and "
            f"the windows of {total} of them were not read ({kinds})",
            windows=windows,
            unread_applications=unread,
            registered_applications=registered,
        )

    def with_windows(self, windows: List[Dict[str, Any]]) -> "AccessibilityInventoryError":
        """The same failure beside another set of read rows."""
        return type(self)(
            str(self),
            windows=windows,
            unread_applications=self.unread_applications,
            registered_applications=self.registered_applications,
        )

    def inventory(self) -> Dict[str, Any]:
        """What a public reply says beside the rows it kept: which source
        answered, and how far the accessibility one got."""
        described: Dict[str, Any] = {
            "native_window_ids": "listed",
            "accessibility": "incomplete" if self.unread_applications else "failed",
            "cause": str(self),
        }
        if self.unread_applications:
            described["registered_applications"] = self.registered_applications
            described["unread_applications"] = {
                label: list(pids) for label, pids in sorted(self.unread_applications.items())
            }
        return described


# ── Window identity ───────────────────────────────────────────────────


@dataclass(frozen=True)
class WindowRef:
    """Immutable window identity consumed by input, capture, dialogs, and
    scene reconciliation.

    ``generation`` increments whenever the platform supervisor restarts
    (e.g. after an AT-SPI worker crash), letting consumers detect stale
    references without comparing timestamps.
    """

    platform: str  # "x11" | "wayland" | "win32"
    native_id: str  # platform-native window handle as string
    generation: int = 0
    pid: Optional[int] = None
    title: str = ""
    app_id: Optional[str] = None
    bbox: Optional[Dict[str, int]] = None  # left, top, width, height
    owner: Optional[str] = None  # native_id of transient-for parent
    modal: bool = False
    focused: bool = False
    source: str = ""  # "ewmh" | "atspi" | "explicit" | "portal"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> WindowRef:
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class ApplicationIdentity:
    """Source-qualified identity for one attached desktop application.

    A sandbox may put the launcher, X11 client, and accessibility bridge in
    different PID namespaces.  Their numeric PIDs are therefore evidence, not
    a portable application key.  ``window_id`` is the authoritative desktop
    attachment anchor; the PID fields retain their source and are used only by
    the subsystem that produced them.
    """

    window_id: Optional[str] = None
    title: str = ""
    launch_pid: Optional[int] = None
    agent_pid: Optional[int] = None
    window_pid: Optional[int] = None
    atspi_pid: Optional[int] = None
    authoritative: str = "window_id"  # or "atspi_registration" on native Wayland
    provenance: Dict[str, str] = field(default_factory=dict)
    relations: Dict[str, str] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ApplicationIdentity:
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


# ── Capture receipt ───────────────────────────────────────────────────


@dataclass
class CaptureResult:
    """Receipt returned alongside every captured frame.

    ``frame`` is typed as ``Any`` to avoid importing numpy here; at
    runtime it is a BGR ``numpy.ndarray`` of shape ``(H, W, 3)``.
    """

    provider: str  # "mss" | "xshm_ctypes" | "xwd" | "portal_pipewire" | "win32"
    frame: Any = None  # numpy BGR array at runtime
    window_generation: int = 0
    captured_at: float = 0.0  # time.monotonic()
    frame_size: Optional[List[int]] = None  # [width, height]
    coordinate_space: str = "window_pixels"  # "window_pixels" | "screen_pixels"
    frame_origin: Optional[Dict[str, int]] = None  # screen origin of frame pixel 0,0
    degraded_from: Optional[str] = None  # provider that failed first
    degraded_reason: Optional[str] = None  # e.g. "near_black_frame"
    display_generation: int = 0  # topology generation when captured
    topology_fingerprint: str = ""
    topology_status: str = ""
    global_bounds: Dict[str, int] = field(default_factory=dict)
    output_ids: List[str] = field(default_factory=list)
    dpi_awareness: Dict[str, Any] = field(default_factory=dict)
    window_context: Optional[Dict[str, Any]] = None
    topology_qualified: bool = False

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("frame", None)  # numpy arrays are not JSON-serialisable
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CaptureResult:
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


# ── Input receipt ─────────────────────────────────────────────────────


@dataclass
class InputResult:
    """Receipt returned by every input action.

    Tells the caller *which* driver was used, *where* the event landed,
    and *what* was verified — so an agent can decide whether to retry,
    re-observe, or escalate.
    """

    driver: str  # "atspi_action" | "xdotool" | "portal_remote_desktop" | "libei" | "ydotool"
    # No silent default — every
    # construction site states its claim explicitly.
    outcome: str  # "applied" | "not_applied" | "unknown"
    action: str = ""  # "click" | "type" | "key" | "scroll" | ...
    method: str = ""  # concrete backend method, if known
    # True only when the backend can observe application-side acceptance
    # (AT-SPI DoAction and equivalent semantic paths). Synthetic-event
    # drivers (xdotool/ydotool/visual) inject coordinates and can prove
    # delivery only — their receipts must never claim confirmation.
    delivery_confirmed: bool = False
    requested: Optional[Dict[str, Any]] = None  # original target/coords
    resolved_screen: Optional[Dict[str, int]] = None  # {"x": .., "y": ..}
    window_generation: int = 0
    focus_verified: bool = False
    readback_verified: bool = False
    detail: str = ""  # driver-specific note (e.g. "xclip_paste:clipboard_restored")
    display_generation: int = 0  # topology generation when dispatched
    coordinate_receipt: Optional[Dict[str, Any]] = None  # serialized CoordinateReceipt
    # Tri-state dispatch fact (src/platform/dispatch_scope.py): True = an
    # action-directed platform primitive is known to have been invoked;
    # False = known not invoked; None = UNKNOWN, transport or process loss
    # left the invocation unconfirmed. Never inferred from ``outcome`` - a
    # receipt may legitimately pair dispatched True with not_applied (the OS
    # accepted the call and reported zero effect), or None with unknown.
    dispatched: Optional[bool] = False
    # Portal sends: per-send provenance for a dispatch that hands more
    # than one primitive to the platform. ``sends`` records every send the
    # sink attempted (``applied`` returned / ``may_have_applied`` attempted
    # then unobserved / ``not_sent`` withheld) and ``applied_prefix`` counts
    # the leading sends that returned; a later failure never erases them.
    sends: List[Dict[str, Any]] = field(default_factory=list)
    applied_prefix: int = 0
    # VTCU_INPUT_TIMING — additive per-dispatch timing. Empty when the
    # flag is off (default). When on, populated with pre_clear_ms,
    # dispatch_ms, and post_release_ms.
    timing: Dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> InputResult:
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


# ── Platform capabilities ─────────────────────────────────────────────


@dataclass
class PlatformCapabilities:
    """What this platform session can actually do right now.

    Populated by the factory / doctor command.  Consumers (MCP, CLI,
    agent brief) use this to decide which operations to attempt and
    which to report as unsupported.
    """

    platform: str = ""  # "x11" | "wayland" | "win32"
    display: str = ""  # e.g. ":0"
    atspi_available: bool = False
    atspi_worker_alive: bool = False
    atspi_worker_generation: int = 0
    input_drivers: List[str] = field(default_factory=list)
    capture_providers: List[str] = field(default_factory=list)
    window_enumeration: str = ""  # "ewmh" | "atspi" | "ewmh+atspi" | "none"
    accessibility_bus: str = ""  # bus address or "" if unavailable
    accessibility_enabled: bool = False
    registered_apps: int = 0
    diagnostics: List[str] = field(default_factory=list)
    wayland_profile: Optional[Dict[str, Any]] = None  # serialized WaylandCapabilityProfile (L4); populated only on Wayland sessions

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> PlatformCapabilities:
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})
