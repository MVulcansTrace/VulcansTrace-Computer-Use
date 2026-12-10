"""Typed runtime contract for the SDK and local daemon.

The desktop session already speaks a request/response protocol today:
``DesktopSession.process(dict) -> dict`` (``src/session.py``), framed by
the ``serve()`` newline-JSON loop and version-negotiated by the ``hello``
handshake. This formalizes that into typed dataclasses for the in-process
client and daemon without duplicating desktop logic. CLI, MCP, and replay now
construct these envelopes at their internal dispatch boundaries while keeping
their canonical external JSON protocols wire-compatible.

This module is **contracts-only**: stdlib-only imports, no behavior beyond
construction validation, no I/O. It is inert until
``InProcessClient`` imports it. The discipline mirrors
``src/workers/contracts.py`` (L6):
mandatory-field validation fails at construction; refusal reasons are
journal-persistent string values; every dataclass round-trips through
``to_dict`` / ``from_dict``.

Design rules:

- **One typed service contract.** Request/Response/ErrorPayload are the
  service-boundary model used by the in-process SDK and Unix daemon. Raw
  session transports remain wire-equivalent, but are not called typed
  consumers until they actually import this contract.
- **Fail closed, never degrade silently.** Version mismatch, stale runtime
  generation, and unknown commands refuse before dispatch — never a
  best-effort serve.
- **Cancellation is honest.** A cancelled/deadlined request resolves to
  ``cancelled`` or ``indeterminate`` (input may be in flight), never a
  synthesized ``ok``/``error``.
- **Generation guards fail closed.** ``RuntimeGeneration.matches`` refuses
  any mismatch, including the client ahead of the daemon (partial-upgrade
  corruption signal) — the generation discipline generalized to the
  runtime lifetime.
"""

from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, Optional, Protocol, Tuple, Union, runtime_checkable

#: Schema version for the SDK contract surface.
SDK_CONTRACTS_VERSION = 1

#: The three transports that serve the runtime contract.  Carried
#: in the RunJournal ``transport`` provenance field (alongside
#: ``route``) so a request's path is always reconstructable from the
#: chronology.  ``in_process`` is the direct ``DesktopSession`` call;
#: ``stdio`` is the ``serve()`` newline-JSON loop; ``unix_socket`` is the
#: local daemon.
TRANSPORTS: Tuple[str, ...] = ("in_process", "stdio", "unix_socket")

#: Refusal reasons produced at the service boundary before any desktop
#: dispatch.  These are journal-persistent values.  Every refusal yields a typed ``SdkRefusal``
#: receipt — never a silent degradation to a guessed target or a
#: best-effort serve.
REFUSAL_REASONS: Tuple[str, ...] = (
    "version_mismatch",       # client/daemon protocol negotiation failed
    "stale_generation",       # client bound to a dead daemon generation
    "unauthorized",           # connection is not same-user authorized
    "permission_drift",       # socket ownership/mode drifted from 0600/same-uid
    "cancelled",              # request cancelled before or during dispatch
    "deadline_exceeded",      # request deadline elapsed
    "backpressure",           # in-flight cap exceeded; client refused, not queued
    "transport_closed",       # connection lost / malformed frame / EOF
    "unknown_command",        # command not in the negotiated surface
)


def _require_str(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} is required (non-empty str), got {value!r}")
    return value


RequestId = Union[str, int, None]


def _validate_request_id(name: str, value: Any) -> RequestId:
    """Validate a JSON correlation id without changing its wire type."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(f"{name} must be a string, integer, or None, got {value!r}")
    if isinstance(value, str) and not value:
        raise ValueError(f"{name} must not be an empty string")
    return value


def _require_int(name: str, value: Any, *, minimum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be an int (>= {minimum}), got {value!r}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _require_opt_int(name: str, value: Any, *, minimum: int) -> Optional[int]:
    if value is None:
        return None
    return _require_int(name, value, minimum=minimum)


def _require_number(name: str, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number, got {value!r}")
    return float(value)


def _require_opt_number(name: str, value: Any) -> Optional[float]:
    if value is None:
        return None
    return _require_number(name, value)


def _validate_transport(value: Any) -> str:
    if not isinstance(value, str) or value not in TRANSPORTS:
        raise ValueError(
            f"transport must be one of {TRANSPORTS}, got {value!r}"
        )
    return value


def _validate_command_list(value: Any) -> Tuple[str, ...]:
    if not isinstance(value, (tuple, list)):
        raise ValueError(f"commands must be a tuple/list, got {type(value).__name__}")
    out: Tuple[str, ...] = tuple()
    for item in value:
        if not isinstance(item, str) or not item:
            raise ValueError(f"each command must be a non-empty str, got {item!r}")
        out += (item,)
    if not out:
        raise ValueError("commands must name at least one command")
    return out


def _validate_transport_list(value: Any) -> Tuple[str, ...]:
    if not isinstance(value, (tuple, list)):
        raise ValueError(
            f"transports must be a tuple/list, got {type(value).__name__}"
        )
    out: Tuple[str, ...] = tuple()
    for item in value:
        out += (_validate_transport(item),)
    if not out:
        raise ValueError("transports must name at least one transport")
    return out


class Transport(str, Enum):
    """Which transport served a request (provenance)."""

    IN_PROCESS = "in_process"
    STDIO = "stdio"
    UNIX_SOCKET = "unix_socket"


class SdkRefusalReason(str, Enum):
    """Why a service-bound dispatch refused before execution (fail-closed).

    Every value is journal-persistent.  A refusal is a first-class outcome:
    the typed ``SdkRefusal`` receipt is produced *before* any desktop
    dispatch — never a guessed mutation or a best-effort serve.
    """

    VERSION_MISMATCH = "version_mismatch"
    STALE_GENERATION = "stale_generation"
    UNAUTHORIZED = "unauthorized"
    PERMISSION_DRIFT = "permission_drift"
    CANCELLED = "cancelled"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    BACKPRESSURE = "backpressure"
    TRANSPORT_CLOSED = "transport_closed"
    UNKNOWN_COMMAND = "unknown_command"


class CancellationOutcome(str, Enum):
    """How a cancellable request resolved (honest cancellation).

    Input is not transactional: a mutation may already be in flight when a
    cancellation arrives.  ``indeterminate`` records that honestly — it is
    a typed receipt, never a synthesized ``completed`` or a guessed error.
    """

    COMPLETED = "completed"
    CANCELLED = "cancelled"
    INDETERMINATE = "indeterminate"


class VersionCompat(str, Enum):
    """The four outcomes of client/server protocol negotiation.

    Mirrors the existing ``_hello`` handshake (``src/session.py:777``):
    ``undeclared`` (client said nothing — served), ``ok`` (exact or client
    older — served), ``newer_than_server`` (client newer — served with
    warning), ``below_minimum`` (client too old — **refused**, never
    served).
    """

    UNDECLARED = "undeclared"
    OK = "ok"
    NEWER_THAN_SERVER = "newer_than_server"
    BELOW_MINIMUM = "below_minimum"


@dataclass
class Request:
    """One typed protocol request, transport-agnostic.

    ``command`` names a member of the negotiated command surface
    (``CORE_COMMANDS`` plus federation commands, where present);
    ``args`` carries the command-specific arguments.  ``id`` correlates a
    response across an asynchronous transport (the daemon).  ``deadline_mono``
    is an absolute ``time.monotonic()`` instant at which the request lapses;
    ``None`` means no deadline.  ``transport`` records provenance for the
    journal.
    """

    command: str
    args: Dict[str, Any] = field(default_factory=dict)
    id: RequestId = None
    client_protocol: Optional[int] = None
    deadline_mono: Optional[float] = None
    transport: str = Transport.IN_PROCESS.value

    def __post_init__(self) -> None:
        self.command = _require_str("command", self.command)
        if not isinstance(self.args, dict):
            raise ValueError(f"args must be a dict, got {type(self.args).__name__}")
        self.id = _validate_request_id("id", self.id)
        self.client_protocol = _require_opt_int(
            "client_protocol", self.client_protocol, minimum=0
        )
        self.deadline_mono = _require_opt_number("deadline_mono", self.deadline_mono)
        self.transport = _validate_transport(self.transport)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Request":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class ErrorPayload:
    """A typed error in a response.

    ``type`` is a short stable discriminator (an ``SdkRefusalReason`` value
    for service-bound refusals, or a backend error class name for dispatch
    failures); ``message`` is human-readable.  ``details`` carries optional
    structured evidence such as a cancellation receipt.  It defaults empty,
    preserving the ``serve()`` error shape for ordinary failures.

    ``code`` is the domain refusal/error code the session itself reported
    (for an authority refusal, ``refusal.code`` — e.g. ``route_unqualified``
    or ``mode_required``); ``retryable`` is that verdict's own retry
    statement. Both stay ``None`` for ordinary dispatch failures so the
    historical shape is unchanged.
    """

    type: str
    message: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    code: Optional[str] = None
    retryable: Optional[bool] = None

    def __post_init__(self) -> None:
        self.type = _require_str("type", self.type)
        if not isinstance(self.message, str):
            raise ValueError(f"message must be a str, got {self.message!r}")
        if not isinstance(self.details, dict):
            raise ValueError(f"details must be a dict, got {self.details!r}")
        if self.code is not None and not isinstance(self.code, str):
            raise ValueError(f"code must be a str or None, got {self.code!r}")
        if self.retryable is not None and not isinstance(self.retryable, bool):
            raise ValueError(f"retryable must be a bool or None, got {self.retryable!r}")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ErrorPayload":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Response:
    """One typed protocol response.

    Mirrors the ``serve()`` envelope (``src/session.py:1219-1245``):
    ``ok`` distinguishes success from error; ``result`` carries the command
    payload on success; ``error`` carries the typed payload on failure;
    ``protocol`` stamps the server version on every response; ``transport``
    records which path served it.

    A failed response MAY also carry ``result``: a refused or errored
    session result is the detail of its own failure (the refusal receipt,
    the authorization decision, the candidates of a failed attach), and
    dropping it hid the very evidence the caller must act on. ``ok`` still
    arbitrates the two: a success never carries an error payload.
    """

    ok: bool
    protocol: int
    request_id: RequestId = ""
    result: Optional[Dict[str, Any]] = None
    error: Optional[ErrorPayload] = None
    transport: str = Transport.IN_PROCESS.value

    def __post_init__(self) -> None:
        self.protocol = _require_int("protocol", self.protocol, minimum=0)
        if self.request_id != "":
            self.request_id = _validate_request_id("request_id", self.request_id)
        if self.ok and self.error is not None:
            raise ValueError("an ok response must not carry an error payload")
        if self.error is not None and not isinstance(self.error, ErrorPayload):
            self.error = ErrorPayload(**self.error)
        self.transport = _validate_transport(self.transport)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "protocol": self.protocol,
            "request_id": self.request_id,
            "result": self.result,
            "error": self.error.to_dict() if self.error is not None else None,
            "transport": self.transport,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Response":
        error = data.get("error")
        if isinstance(error, dict):
            error = ErrorPayload.from_dict(error)
        return cls(
            ok=data["ok"],
            protocol=data["protocol"],
            request_id=data.get("request_id", ""),
            result=data.get("result"),
            error=error,
            transport=data.get("transport", Transport.IN_PROCESS.value),
        )


@dataclass
class ServerCapabilities:
    """What a server advertises after a successful handshake.

    Mirrors the ``_hello`` result shape (``src/session.py:819-829``) as a
    typed object.  ``generation`` is the runtime generation the daemon
    stamped into this handshake; a client bound to it is refused
    ``stale_generation`` after a daemon restart.
    """

    protocol_version: int
    min_client_protocol: int
    commands: Tuple[str, ...]
    transports: Tuple[str, ...]
    generation: int = 0

    def __post_init__(self) -> None:
        self.protocol_version = _require_int(
            "protocol_version", self.protocol_version, minimum=0
        )
        self.min_client_protocol = _require_int(
            "min_client_protocol", self.min_client_protocol, minimum=0
        )
        self.commands = _validate_command_list(self.commands)
        self.transports = _validate_transport_list(self.transports)
        self.generation = _require_int("generation", self.generation, minimum=0)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "min_client_protocol": self.min_client_protocol,
            "commands": list(self.commands),
            "transports": list(self.transports),
            "generation": self.generation,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ServerCapabilities":
        return cls(
            protocol_version=data["protocol_version"],
            min_client_protocol=data["min_client_protocol"],
            commands=tuple(data.get("commands", ())),
            transports=tuple(data.get("transports", ())),
            generation=data.get("generation", 0),
        )


@dataclass
class VersionNegotiation:
    """The outcome of one client/server protocol negotiation.

    Encodes the ``_hello`` state machine (``src/session.py:784-810``) as a
    pure value: construction never raises; ``servable`` and
    ``refusal_reason`` express the fail-closed decision.  ``below_minimum``
    is the only non-servable outcome — the caller refuses
    ``version_mismatch`` before any desktop-capable dispatch.
    """

    client_protocol: Optional[int]
    server_protocol: int
    min_client_protocol: int
    compat: str = VersionCompat.UNDECLARED.value
    warning: Optional[str] = None

    def __post_init__(self) -> None:
        self.server_protocol = _require_int(
            "server_protocol", self.server_protocol, minimum=0
        )
        self.min_client_protocol = _require_int(
            "min_client_protocol", self.min_client_protocol, minimum=0
        )
        self.client_protocol = _require_opt_int(
            "client_protocol", self.client_protocol, minimum=0
        )
        if self.compat not in {c.value for c in VersionCompat}:
            raise ValueError(f"compat must be a VersionCompat value, got {self.compat!r}")
        if self.warning is not None and not isinstance(self.warning, str):
            raise ValueError(f"warning must be a str or None, got {self.warning!r}")

    @property
    def servable(self) -> bool:
        """True unless the client is below the server's minimum protocol."""
        return self.compat != VersionCompat.BELOW_MINIMUM.value

    @property
    def refusal_reason(self) -> Optional[str]:
        """``version_mismatch`` when not servable, else ``None``."""
        return SdkRefusalReason.VERSION_MISMATCH.value if not self.servable else None

    @classmethod
    def negotiate(
        cls,
        client_protocol: Optional[int],
        server_protocol: int,
        min_client_protocol: int,
    ) -> "VersionNegotiation":
        """Run the handshake state machine (mirrors ``DesktopSession._hello``).

        A client that declares nothing is served (``undeclared``); one at
        or below the server but at/above the minimum is served (``ok``);
        one newer than the server is served with a warning
        (``newer_than_server``); one below the minimum is refused
        (``below_minimum`` — the only non-servable outcome).
        """
        _require_int("server_protocol", server_protocol, minimum=0)
        _require_int("min_client_protocol", min_client_protocol, minimum=0)
        if client_protocol is not None:
            client_protocol = _require_int(
                "client_protocol", client_protocol, minimum=0
            )

        if client_protocol is None:
            return cls(client_protocol, server_protocol, min_client_protocol)
        if client_protocol < min_client_protocol:
            return cls(
                client_protocol, server_protocol, min_client_protocol,
                compat=VersionCompat.BELOW_MINIMUM.value,
            )
        if client_protocol > server_protocol:
            return cls(
                client_protocol, server_protocol, min_client_protocol,
                compat=VersionCompat.NEWER_THAN_SERVER.value,
                warning=(
                    f"client protocol {client_protocol} is newer than server "
                    f"protocol {server_protocol}; newer commands will fail "
                    f"as unknown"
                ),
            )
        return cls(
            client_protocol, server_protocol, min_client_protocol,
            compat=VersionCompat.OK.value,
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VersionNegotiation":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class RuntimeGeneration:
    """A monotonic generation stamped by the daemon into each handshake.

    Generalizes the display-generation and document-generation
    discipline to the runtime lifetime: a client bound to generation N is
    refused — not re-resolved — when the daemon's generation is not exactly
    N (a restart advances it; a partial upgrade may regress it).
    ``matches`` fails closed on any mismatch, including the client ahead of
    the daemon (the corruption signal).
    """

    generation: int
    minted_at: float

    def __post_init__(self) -> None:
        self.generation = _require_int("generation", self.generation, minimum=0)
        self.minted_at = _require_number("minted_at", self.minted_at)

    def matches(self, current_generation: int) -> bool:
        """True only on exact equality; any mismatch refuses (fail-closed)."""
        if not isinstance(current_generation, int) or isinstance(current_generation, bool):
            raise ValueError(
                f"current_generation must be an int, got {current_generation!r}"
            )
        return self.generation == current_generation

    def refusal_reason(self, current_generation: int) -> Optional[str]:
        """Why a client bound to this generation would refuse now.

        ``stale_generation`` when the daemon advanced past the client
        (restart); ``version_mismatch`` when the client is ahead of the
        daemon (partial-upgrade corruption); ``None`` when they match.
        """
        if self.matches(current_generation):
            return None
        if self.generation < current_generation:
            return SdkRefusalReason.STALE_GENERATION.value
        return SdkRefusalReason.VERSION_MISMATCH.value

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuntimeGeneration":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Deadline:
    """An absolute monotonic deadline for one request.

    Pure arithmetic over an injected ``now`` (``time.monotonic()``) so tests
    can drive the clock.  A request whose deadline has elapsed refuses
    ``deadline_exceeded``; the in-flight mutation may still complete (input
    is not transactional), recorded as ``indeterminate``.
    """

    deadline_mono: float

    def __post_init__(self) -> None:
        self.deadline_mono = _require_number("deadline_mono", self.deadline_mono)

    @classmethod
    def at(cls, monotonic_instant: float) -> "Deadline":
        """Deadline at an absolute ``time.monotonic()`` instant."""
        return cls(deadline_mono=monotonic_instant)

    @classmethod
    def in_seconds(cls, seconds: float, now: float) -> "Deadline":
        """Deadline ``seconds`` from ``now``."""
        seconds = _require_number("seconds", seconds)
        if seconds < 0:
            raise ValueError(f"seconds must be >= 0, got {seconds}")
        now = _require_number("now", now)
        return cls(deadline_mono=now + seconds)

    def remaining(self, now: float) -> float:
        """Seconds left until the deadline, clamped to >= 0."""
        now = _require_number("now", now)
        return max(0.0, self.deadline_mono - now)

    def expired(self, now: float) -> bool:
        """True when ``now`` has reached or passed the deadline."""
        now = _require_number("now", now)
        return now >= self.deadline_mono

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Deadline":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class CancellationReceipt:
    """The journal-persistent outcome of a cancellable request.

    ``indeterminate`` is the honest receipt for a mutation that was in
    flight when cancellation arrived (input is not transactional) — never a
    synthesized ``completed`` or a guessed error.
    """

    outcome: str  # CancellationOutcome value
    reason: str = ""
    detail: str = ""

    def __post_init__(self) -> None:
        known = {o.value for o in CancellationOutcome}
        if self.outcome not in known:
            raise ValueError(
                f"outcome must be one of {sorted(known)}, got {self.outcome!r}"
            )
        if not isinstance(self.reason, str):
            raise ValueError(f"reason must be a str, got {self.reason!r}")
        if not isinstance(self.detail, str):
            raise ValueError(f"detail must be a str, got {self.detail!r}")

    @property
    def invented_outcome(self) -> bool:
        """Always False — a receipt never fabricates a success or failure."""
        return False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CancellationReceipt":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


class CancellationToken:
    """Cooperative cancellation handle for one request.

    Not a thread interrupt and not a serializable dataclass: it is the
    mutable handle a client/transport uses to signal cancellation, and the
    dispatch uses to record the honest outcome.  Thread-safe (the daemon
    serves connections on threads).  The serializable artifact is the
    ``CancellationReceipt`` produced by ``record_outcome``.

    A mutation already in flight when ``cancel`` arrives resolves to
    ``indeterminate`` (input is not transactional); one cancelled before
    dispatch resolves to ``cancelled``; one that ran to completion resolves
    to ``completed``.  ``record_outcome`` is idempotent — the first
    observer wins, so a late cancel cannot overwrite a completion.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancelled = False
        self._cancel_reason = ""
        self._receipt: Optional[CancellationReceipt] = None

    @property
    def is_cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    @property
    def cancel_reason(self) -> str:
        with self._lock:
            return self._cancel_reason

    def cancel(self, reason: str = "") -> None:
        """Signal cancellation.  Idempotent; does not interrupt in-flight work."""
        with self._lock:
            if self._cancelled:
                return
            if not isinstance(reason, str):
                raise ValueError(f"reason must be a str, got {reason!r}")
            self._cancelled = True
            self._cancel_reason = reason

    def record_outcome(
        self,
        outcome: str,
        *,
        reason: str = "",
        detail: str = "",
    ) -> CancellationReceipt:
        """Record the honest outcome.  Idempotent — the first observer wins.

        If the token was cancelled but the caller reports ``completed``,
        the receipt is downgraded to ``indeterminate``: the cancel signal
        arrived, so the completion cannot be trusted as authoritative
        (never invent an outcome).
        """
        receipt = CancellationReceipt(outcome=outcome, reason=reason, detail=detail)
        with self._lock:
            if self._receipt is not None:
                return self._receipt
            if (
                self._cancelled
                and receipt.outcome == CancellationOutcome.COMPLETED.value
            ):
                receipt = CancellationReceipt(
                    outcome=CancellationOutcome.INDETERMINATE.value,
                    reason=self._cancel_reason or reason,
                    detail=(
                        "cancel signal arrived before dispatch reported completion; "
                        "outcome cannot be trusted as authoritative"
                    ),
                )
            self._receipt = receipt
            return receipt

    @property
    def receipt(self) -> Optional[CancellationReceipt]:
        with self._lock:
            return self._receipt


@dataclass
class SdkRefusal:
    """Receipt for one fail-closed refusal at the service boundary.

    Sibling of L6's ``WorkerRefusal``: a typed
    receipt produced *before* any desktop dispatch when negotiation,
    authorization, generation, cancellation, or framing fails.  Never a
    guessed dispatch.
    """

    reason: str  # SdkRefusalReason value
    detail: str = ""
    command: str = ""  # the command involved, when one was presented
    request_id: RequestId = ""  # the request id involved, when one was presented

    def __post_init__(self) -> None:
        known = {r.value for r in SdkRefusalReason}
        if self.reason not in known:
            raise ValueError(
                f"reason must be one of {sorted(known)}, got {self.reason!r}"
            )
        if not isinstance(self.detail, str):
            raise ValueError(f"detail must be a str, got {self.detail!r}")
        if not isinstance(self.command, str):
            raise ValueError(f"command must be a str, got {self.command!r}")
        if self.request_id != "":
            self.request_id = _validate_request_id("request_id", self.request_id)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SdkRefusal":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})
@runtime_checkable
class DesktopClient(Protocol):
    """Unified client interface for in-process or daemon-connected desktop dispatch."""

    @property
    def protocol(self) -> int: ...

    @property
    def commands(self) -> Tuple[str, ...]: ...

    def process(self, request: Request) -> Response: ...

    def hello(self, client_protocol: Optional[int] = None) -> ServerCapabilities: ...

    def close(self) -> None: ...
