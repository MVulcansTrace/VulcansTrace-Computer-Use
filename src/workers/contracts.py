"""Worker isolation contracts.

Typed contracts for isolated desktop runners: a ``WorkerSpec`` naming every
ownership a single worker holds (one driver, one display,
one bus, one XDG root, one app/fixture, one clipboard, one artifact
directory, one policy context, one lease slot), a ``WorkerLease`` binding a
session to a worker slot at a generation, typed refusals for the
fail-closed dispatch gate, and the partial outcome of a bounded payload
that stopped after an effect.

Like ``src/platform/portal_contracts.py`` and ``src/vision/contracts.py``,
these dataclasses carry no behaviour beyond validation and serialization and
import no heavy dependencies, so they are safe to import anywhere.

Three invariants guard the isolation rules and the receipt contract:

* Every ownership field of ``WorkerSpec`` is mandatory — isolation is total
  or it is false.  A spec that cannot name all nine ownerships is
  not constructible.
* ``WorkerLease`` identity is unguessable (``secrets``-class entropy, never
  a counter) and generation-bound — lease expiry or a generation change
  fails closed before dispatch.
* A refusal is pre-effect.  A ``WorkerRefusal`` carrying a bounded-log
  effects record is constructible only when that record says nothing
  happened; a bounded-log operation that started its payload, or created,
  linked or removed anything, is a ``BoundedPayloadPartial``, whose record
  must say so (a failure after a possible effect is never a clean
  pre-effect refusal).  A partial that stopped after its publication carries
  that publication and names its final name among the surviving effects.

Contract version 3 adds the finishing record.  ``WorkerRefusal`` and
``BoundedPayloadPartial`` carry ``finalization``: the ordered finishing
failures (empty when nothing failed), and a partial that stopped after its
publication carries ``completed`` exactly when it carries that publication
pair.  A historical (v1/v2) record had no finishing channel: an explicit
``legacy_source`` marker is required to read it, its ``finalization`` is
null (never ``[]``, which would claim no failure), and it never gains
``completed``.
"""

from __future__ import annotations

import math
import re
import secrets
import sys
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime
from enum import Enum
from fractions import Fraction
from numbers import Real
from typing import Any, Dict, List, Optional
from typing import Self
import warnings

WORKERS_CONTRACTS_VERSION = 3
# Versions 1 and 2 are readable only through receipt_compat's explicit
# historical importer. Normal receipt loading accepts stamped version 3 only.
SUPPORTED_WORKERS_CONTRACTS_VERSIONS = frozenset({1, 2, WORKERS_CONTRACTS_VERSION})
SUPPORTED_WORKER_RECEIPT_WIRE_VERSIONS = frozenset({WORKERS_CONTRACTS_VERSION})


class _PublicationUnrecorded(Enum):
    """The singleton typed marker for a historical record's absent publication channel.

    A contract version 2 ``QuotaReceipt`` had no ``publication`` field.  A
    migrated record's typed state is this member — "the producer predates the
    channel", never ``None`` ("no capped log was opened in this operation").
    An ``Enum`` member is naturally a singleton, copies/pickles to itself and is
    not JSON data; only ``QuotaReceipt``'s wire methods may translate it to and
    from an omitted ``publication`` key beside a validated ``legacy_source``
    marker.  It is never a native value.
    """

    PUBLICATION_UNRECORDED = "PUBLICATION_UNRECORDED"

    def __repr__(self) -> str:
        return "PUBLICATION_UNRECORDED"


PUBLICATION_UNRECORDED = _PublicationUnrecorded.PUBLICATION_UNRECORDED

#: The explicit provenance marker a historically migrated record carries on the
#: wire.  It is a wire key, not a receipt field: native records never emit it.
LEGACY_SOURCE_KEY = "legacy_source"
LEGACY_SOURCE_VERSIONS = frozenset({1, 2})
_LEGACY_SOURCE_KEYS = frozenset({"schema_version", "receipt_type"})


class UnsupportedWorkerReceiptVersion(ValueError):
    """A missing, malformed, or unsupported worker receipt wire version."""


class InvalidWorkerReceipt(ValueError):
    """A stamped receipt whose carrier or payload is invalid."""


#: Carriers that existed in contract version 1; a v1-provenance record cannot
#: claim another carrier (e.g. a partial or a quota receipt).
_V1_CARRIER_NAMES = frozenset({
    "WorkerRefusal", "EnvelopeReceipt", "ReapReceipt", "BoundedPayloadResult",
})

#: The refusal reasons a contract version 1 producer could record.  The
#: evidence-route refusal (and its effects record) arrived with version 2.
_V1_REFUSAL_REASONS = frozenset({
    "lease_expired", "generation_mismatch", "worker_replaced", "isolation_unproven",
})

#: The version 3 semantic fields and the only carriers that may carry each.
#: A reserved field on the wrong carrier would claim evidence that carrier
#: cannot have (e.g. ``completed`` on a pre-effect refusal); unknown additive
#: keys outside this closed set stay retained, not interpreted.
_RESERVED_WIRE_OWNERS = {
    "finalization": frozenset({"WorkerRefusal", "BoundedPayloadPartial"}),
    "completed": frozenset({"BoundedPayloadPartial"}),
    "publication": frozenset({"QuotaReceipt"}),
}


def _wire_value(value: Any) -> Any:
    """Copy JSON values without silently coercing keys or dropping additions."""
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    if isinstance(value, (list, tuple)):
        return [_wire_value(item) for item in value]
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        return {key: _wire_value(item) for key, item in value.items()}
    raise InvalidWorkerReceipt(f"receipt values must be finite JSON data, got {type(value).__name__}")


class WorkerReceipt:
    """Strict wire boundary; Python objects alone are not validated wire evidence.

    All current receipts carry both ``schema_version`` and ``receipt_type``.
    Additive JSON fields are retained, including nested evidence, but not
    interpreted. New execution semantics require a version change, not an
    unknown field on an existing version. This is validation, not authenticity.
    """

    def _wire_payload(self) -> Dict[str, Any]:
        return {item.name: getattr(self, item.name) for item in fields(self)}

    @classmethod
    def _from_wire_payload(cls, data: Dict[str, Any]) -> Self:
        known = {item.name for item in fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in known})

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Self:
        if not isinstance(data, dict):
            raise InvalidWorkerReceipt("a worker receipt must be an object")
        version = data.get("schema_version")
        if type(version) is not int or version not in SUPPORTED_WORKER_RECEIPT_WIRE_VERSIONS:
            raise UnsupportedWorkerReceiptVersion(
                f"unsupported worker receipt schema_version {version!r}; "
                "stamped version 3 required (legacy input needs receipt_compat)"
            )
        if data.get("receipt_type") != cls.__name__:
            raise InvalidWorkerReceipt(f"receipt_type must be {cls.__name__!r}")
        marker = None
        if LEGACY_SOURCE_KEY in data:
            try:
                marker = validate_legacy_source(data[LEGACY_SOURCE_KEY], receipt_type=cls.__name__)
            except ValueError as exc:
                raise InvalidWorkerReceipt(str(exc)) from exc
            if marker["schema_version"] == 1 and cls.__name__ not in _V1_CARRIER_NAMES:
                raise InvalidWorkerReceipt(f"no v1 worker carrier {cls.__name__!r}")
        for key, owners in _RESERVED_WIRE_OWNERS.items():
            if key in data and cls.__name__ not in owners:
                raise InvalidWorkerReceipt(
                    f"{key!r} does not belong to a {cls.__name__} receipt"
                )
        try:
            payload = _wire_value(data)
            result = cls._from_wire_payload(payload)
            if marker is not None and marker["schema_version"] == 1 and (
                getattr(result, "log_identity", None) is not None
                or getattr(result, "verified_at_utc", None) is not None
            ):
                raise InvalidWorkerReceipt("a v1 record did not carry a publication pair")
            known = {item.name for item in fields(cls)} | {"schema_version", "receipt_type"}
            result._wire_extensions = {key: value for key, value in payload.items() if key not in known}
            return result
        except UnsupportedWorkerReceiptVersion:
            raise
        except (TypeError, ValueError, RecursionError) as exc:
            raise InvalidWorkerReceipt(str(exc)) from exc

    def to_dict(self, *, schema_version: int = WORKERS_CONTRACTS_VERSION) -> Dict[str, Any]:
        if type(schema_version) is not int or schema_version != WORKERS_CONTRACTS_VERSION:
            if type(schema_version) is int and schema_version in SUPPORTED_WORKERS_CONTRACTS_VERSIONS:
                warnings.warn("worker receipt writers emit version 3 only", DeprecationWarning, stacklevel=2)
            raise UnsupportedWorkerReceiptVersion(f"cannot write worker receipt version {schema_version!r}")
        stored_version = getattr(self, "schema_version", WORKERS_CONTRACTS_VERSION)
        if type(stored_version) is not int or stored_version != WORKERS_CONTRACTS_VERSION:
            raise UnsupportedWorkerReceiptVersion(f"invalid receipt schema_version {stored_version!r}")
        try:
            payload = {
                **getattr(self, "_wire_extensions", {}),
                **self._wire_payload(),
                "schema_version": WORKERS_CONTRACTS_VERSION,
                "receipt_type": type(self).__name__,
            }
            # Reconstruct rather than mutate the live receipt. This re-runs the
            # constructor invariants after direct/nested post-construction edits.
            checked = type(self).from_dict(payload)
            return _wire_value({
                **checked._wire_extensions,
                **checked._wire_payload(),
                "schema_version": WORKERS_CONTRACTS_VERSION,
                "receipt_type": type(self).__name__,
            })
        except UnsupportedWorkerReceiptVersion:
            raise
        except (TypeError, ValueError, RecursionError) as exc:
            raise InvalidWorkerReceipt(str(exc)) from exc

#: Reserved Xvfb display range for workers.  The host display (typically
#: ``:0`` or WSLg's ``:0``) is never a worker display; worker displays are
#: allocated from this range only (L6.B).
WORKER_DISPLAY_MIN = 90
WORKER_DISPLAY_MAX = 199

#: The XDG roots a worker spec must name; the worker runtime extends this
#: set, never bypasses it.
REQUIRED_XDG_ROOTS: tuple[str, ...] = (
    "home_dir",
    "config_dir",
    "data_dir",
    "cache_dir",
    "runtime_dir",
)

#: Minimum lease-id length in hex chars.  ``new_lease_id`` issues 32
#: (``secrets.token_hex(16)`` — 128 bits); validation accepts 32+ so a
#: future widening never reads as an invalid old lease.
LEASE_ID_MIN_HEX = 32

#: The ID alphabet, matched against the whole string (``fullmatch``): a
#: trailing newline is not a lowercase hex digit.
_HEX_RE = re.compile(r"[0-9a-f]+")
_DISPLAY_RE = re.compile(r"^:(\d+)$")
_PUBLICATION_UTC_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{6})?Z"
)


def new_lease_id() -> str:
    """Issue an unguessable lease identity.

    ``secrets.token_hex(16)`` — 128 bits of CSPRNG entropy.  Lease identity
    is never a counter or a slot name: an expired or replaced lease must not
    be reconstructible from observation of the pool (L6.C).
    """
    return secrets.token_hex(16)


def _require_str(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} is required (non-empty str), got {value!r}")
    return value


def validate_legacy_source(value: Any, *, receipt_type: str) -> Dict[str, Any]:
    """Validate the explicit provenance marker of a historically migrated record.

    A migrated record says which version produced it and for which carrier:
    ``{"schema_version": 1|2, "receipt_type": <carrier class name>}``.  The
    marker is a declaration on the wire, not authenticity; it is validated
    so a native record cannot launder an unsupported shape into a historical
    one, and so contradictory provenance fails closed.  It never overrides
    the wire's own ``schema_version``/``receipt_type`` stamps.
    """
    if not isinstance(value, dict):
        raise ValueError(f"{LEGACY_SOURCE_KEY} must be an object, got {value!r}")
    keys = set(value)
    if keys != _LEGACY_SOURCE_KEYS:
        raise ValueError(
            f"{LEGACY_SOURCE_KEY} must carry exactly schema_version and receipt_type, got {sorted(keys)}"
        )
    version = value["schema_version"]
    if type(version) is not int or version not in LEGACY_SOURCE_VERSIONS:
        raise ValueError(
            f"{LEGACY_SOURCE_KEY}.schema_version must be one of "
            f"{sorted(LEGACY_SOURCE_VERSIONS)}, got {version!r}"
        )
    if value["receipt_type"] != receipt_type:
        raise ValueError(
            f"{LEGACY_SOURCE_KEY}.receipt_type must be {receipt_type!r}, got {value['receipt_type']!r}"
        )
    return {"schema_version": version, "receipt_type": receipt_type}


def _validate_display(display: str) -> str:
    display = _require_str("display", display)
    match = _DISPLAY_RE.match(display)
    if not match:
        raise ValueError(
            f"display must be ':N' on the reserved worker range, got {display!r}"
        )
    number = int(match.group(1))
    if not WORKER_DISPLAY_MIN <= number <= WORKER_DISPLAY_MAX:
        raise ValueError(
            f"display {display!r} is outside the reserved worker range "
            f":{WORKER_DISPLAY_MIN}-:{WORKER_DISPLAY_MAX} — the host display "
            "is never a worker display"
        )
    return display


def _validate_xdg_roots(roots: Any) -> Dict[str, str]:
    if not isinstance(roots, dict):
        raise ValueError(f"xdg_roots must be a dict, got {type(roots).__name__}")
    out: Dict[str, str] = {}
    for key in REQUIRED_XDG_ROOTS:
        value = roots.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError(f"xdg_roots.{key} is required (non-empty str)")
        out[key] = value
    return out


def _require_int(name: str, value: Any, *, minimum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be an int, got {value!r}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _require_text(name: str, value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a str, got {value!r}")
    return value


def _require_bool(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a bool, got {value!r}")
    return value


def _require_number(name: str, value: Any, *, minimum: float = 0) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number")
    if (isinstance(value, float) and not math.isfinite(value)) or value < minimum:
        raise ValueError(f"{name} must be finite and >= {minimum}, got {value!r}")
    return value


def _require_positive_number(name: str, value: Any) -> None:
    """Validate a duration without narrowing working real-number inputs.

    TTL arithmetic already accepts real values such as ``Fraction`` with
    the native float clock. Keep that arithmetic, without float coercion;
    quota limits retain their separate int/float contract.
    """
    if not isinstance(value, Real) or isinstance(value, bool):
        raise ValueError(f"{name} must be a finite real number, got {value!r}")
    # Comparisons avoid overflowing on arbitrary-size ints and rationals.
    if not value > 0 or value == math.inf:
        raise ValueError(f"{name} must be finite and > 0, got {value!r}")


def _remaining_budget(limit: float, elapsed: float) -> float:
    """``limit - elapsed`` for a quota budget, exact wherever a float can be.

    Ordinary budgets subtract exactly as before — no rational arithmetic
    on the fast path.  When float subtraction overflows (exactly one side
    an int beyond float range, the other a float — int-int pairs subtract
    exactly), the exact rational remainder is computed and returned as the
    nearest float whenever one exists, so boundary cancellations stay
    honest: ``limit = 2**1024 - 2**970`` less an elapsed of
    ``sys.float_info.max`` is exactly ``2**970``, a finite budget a huge
    caller timeout must not bypass.  Only a true remainder beyond every
    finite float saturates to the finite extreme of its sign, handing the
    run to the finite caller timeout via ``min``.  The limit itself is
    never capped or coerced — quotas still record the exact number the
    caller named.
    """
    try:
        return limit - elapsed
    except OverflowError:
        exact = Fraction(limit) - Fraction(elapsed)
        try:
            return float(exact)
        except OverflowError:
            return sys.float_info.max if exact > 0 else -sys.float_info.max


def require_publication_pair(identity: Any, stamp: Any) -> Optional[List[int]]:
    """Validate the existing S-A publication identity/time pair, without a clock."""
    if (identity is None) != (stamp is None):
        raise ValueError("log_identity and verified_at_utc are set together, after a publication, or not at all")
    if identity is None:
        return None
    identity = _identity_pair("log_identity", identity, optional=False)
    if any(part < 0 for part in identity):
        raise ValueError("log_identity components must be nonnegative")
    stamp = _require_str("verified_at_utc", stamp)
    if not _PUBLICATION_UTC_RE.fullmatch(stamp):
        raise ValueError("verified_at_utc must be YYYY-MM-DDTHH:MM:SS[.ffffff]Z")
    try:
        datetime(
            int(stamp[:4]), int(stamp[5:7]), int(stamp[8:10]),
            int(stamp[11:13]), int(stamp[14:16]), int(stamp[17:19]),
        )
    except ValueError as exc:
        raise ValueError("verified_at_utc must be a valid UTC instant") from exc
    return identity


#: What a bounded-log operation can leave on the filesystem (an effect's ``kind``).
ROUTE_EFFECT_KINDS = frozenset({"directory", "staging_name", "final_name"})

_EFFECTS_KEYS = (
    "kind", "phase", "pre_effect", "payload_started", "cause", "errno",
    "created", "surviving", "removed", "uncertain",
)


def _identity_pair(name: str, value: Any, *, optional: bool) -> Optional[List[int]]:
    if value is None and optional:
        return None
    if (
        not isinstance(value, (list, tuple)) or len(value) != 2
        or any(not isinstance(part, int) or isinstance(part, bool) for part in value)
    ):
        raise ValueError(f"{name} must be [st_dev, st_ino], got {value!r}")
    return [value[0], value[1]]


def _errno_record(name: str, value: Any) -> Optional[Dict[str, Any]]:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be {{'name', 'number'}} or None, got {value!r}")
    label, number = value.get("name"), value.get("number")
    if not isinstance(label, str) or not label or not isinstance(number, int) or isinstance(number, bool):
        raise ValueError(f"{name} must be {{'name': str, 'number': int}}, got {value!r}")
    return {**value, "name": label, "number": number}


def _effect_record(name: str, value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be an effect record, got {value!r}")
    kind, path = value.get("kind"), value.get("path")
    if kind not in ROUTE_EFFECT_KINDS:
        raise ValueError(f"{name}.kind must be one of {sorted(ROUTE_EFFECT_KINDS)}, got {kind!r}")
    if not isinstance(path, str) or not path:
        raise ValueError(f"{name}.path must be a non-empty str, got {path!r}")
    return {
        **value,
        "kind": kind,
        "path": path,
        "directory": _identity_pair(f"{name}.directory", value.get("directory"), optional=False),
        "identity": _identity_pair(f"{name}.identity", value.get("identity"), optional=True),
    }


def validate_route_effects(effects: Any) -> Dict[str, Any]:
    """A bounded-log effects record (D2), validated and normalized; ``ValueError`` otherwise.

    The record says what one ``run_payload_bounded`` operation did before it
    stopped, without any text to parse:

    ``kind`` / ``phase``
        what stopped it (an evidence-route kind such as ``route_relocated``,
        or ``unshared_writer_unavailable``) and at which judgment or step.
    ``payload_started``
        whether the payload command was launched.
    ``created`` / ``surviving`` / ``removed``
        every directory the operation created (none is ever removed), every
        name it linked and did not remove, and every name it removed by name.
        Each effect is ``{"kind", "path", "directory": [st_dev, st_ino],
        "identity": [st_dev, st_ino] | None}``: ``path`` is the route
        spelling it was made under, which no receipt claims still names it;
        ``identity`` is ``None`` when the object was never observed, and a
        ``[st_dev, st_ino]`` pair names an object only while it exists.
    ``uncertain``
        what the operation cannot vouch for, each ``{"cause", "subject",
        "errno"}``: ``identity_unobserved``, ``path_relocated`` (the route
        was found relocated after the object was made), ``removed_unverified``
        (a removal by name, not an atomic remove-if-inode operation),
        ``absent_at_cleanup`` and ``cleanup_failed``.
    ``cause`` / ``errno``
        a sub-reason token and ``{"name", "number"}``, when one applies.
    ``pre_effect``
        true exactly when the payload was not started and nothing was
        created, linked or removed; a pre-effect record has no uncertainty.

    Additive keys are retained, not interpreted; a missing required key, a wrong
    type or an inconsistent ``pre_effect`` is refused.
    """
    if not isinstance(effects, dict):
        raise ValueError(f"effects must be a dict, got {effects!r}")
    missing = [key for key in _EFFECTS_KEYS if key not in effects]
    if missing:
        raise ValueError(f"effects is missing {missing}")
    for key in ("kind", "phase"):
        if not isinstance(effects[key], str) or not effects[key]:
            raise ValueError(f"effects.{key} must be a non-empty str, got {effects[key]!r}")
    for key in ("pre_effect", "payload_started"):
        if not isinstance(effects[key], bool):
            raise ValueError(f"effects.{key} must be a bool, got {effects[key]!r}")
    cause = effects["cause"]
    if cause is not None and (not isinstance(cause, str) or not cause):
        raise ValueError(f"effects.cause must be a non-empty str or None, got {cause!r}")
    if effects["kind"] != "finalization_incomplete" and cause in FINALIZATION_CAUSES.values():
        # A finishing step is told in ``finalization``, never by giving an
        # existing effect field a new meaning (OD-5).
        raise ValueError(
            "effects.cause carries a route/failure token; finishing failures belong in finalization"
        )
    lists: Dict[str, List[Dict[str, Any]]] = {}
    for key in ("created", "surviving", "removed"):
        value = effects[key]
        if not isinstance(value, (list, tuple)):
            raise ValueError(f"effects.{key} must be a list, got {value!r}")
        lists[key] = [_effect_record(f"effects.{key}[{index}]", item) for index, item in enumerate(value)]
    uncertain = effects["uncertain"]
    if not isinstance(uncertain, (list, tuple)):
        raise ValueError(f"effects.uncertain must be a list, got {uncertain!r}")
    entries: List[Dict[str, Any]] = []
    for index, item in enumerate(uncertain):
        name = f"effects.uncertain[{index}]"
        if not isinstance(item, dict) or any(key not in item for key in ("cause", "subject", "errno")):
            raise ValueError(f"{name} must be {{'cause', 'subject', 'errno'}}, got {item!r}")
        for key in ("cause", "subject"):
            if not isinstance(item[key], str) or not item[key]:
                raise ValueError(f"{name}.{key} must be a non-empty str, got {item[key]!r}")
        if item["cause"] in FINALIZATION_CAUSES.values():
            raise ValueError(
                f"{name}.cause cannot be a finishing step; finishing failures belong in finalization"
            )
        entries.append({
            **item,
            "cause": item["cause"], "subject": item["subject"],
            "errno": _errno_record(f"{name}.errno", item["errno"]),
        })
    had_effect = effects["payload_started"] or any(lists.values())
    if effects["pre_effect"] is had_effect:
        raise ValueError(
            "effects.pre_effect must be true exactly when the payload was not started "
            "and nothing was created, linked or removed"
        )
    if effects["pre_effect"] and entries:
        raise ValueError("a pre-effect record carries no uncertainty")
    return {
        **effects,
        "kind": effects["kind"],
        "phase": effects["phase"],
        "pre_effect": effects["pre_effect"],
        "payload_started": effects["payload_started"],
        "cause": cause,
        "errno": _errno_record("effects.errno", effects["errno"]),
        **lists,
        "uncertain": entries,
    }


#: The finishing steps, in the order they run and must be told.
FINALIZATION_STEPS: tuple[str, ...] = ("command_close", "authority_release")
FINALIZATION_OUTCOMES = frozenset({"may_have_applied", "not_applied"})
#: ``effects.cause`` for a published partial whose first finishing step failed.
FINALIZATION_CAUSES = {
    "command_close": "command_not_closed",
    "authority_release": "authority_not_released",
}
_FINALIZATION_KEYS = frozenset({"step", "outcome", "error", "errno"})
_COMPLETED_KEYS = frozenset({"returncode", "output_bytes", "timed_out"})
_QUOTA_PUBLICATION_KEYS = frozenset({"outcome", "log_identity", "verified_at_utc", "effects"})
QUOTA_PUBLICATION_OUTCOMES = frozenset({"published", "stopped"})


def _closed_errno(name: str, value: Any) -> Optional[Dict[str, Any]]:
    """``{"name", "number"}`` or ``None`` with no additive keys (a v3 closed shape)."""
    record = _errno_record(name, value)
    if record is not None and set(record) != {"name", "number"}:
        raise ValueError(f"{name} must carry exactly name and number, got {sorted(record)}")
    return record


def validate_finalization(value: Any) -> List[Dict[str, Any]]:
    """The ordered finishing failures of one operation (M2-D1/M2-D2), normalized.

    Each entry is closed: ``step`` is ``command_close`` or ``authority_release``,
    ``outcome`` is ``may_have_applied`` or ``not_applied``, ``error`` is the
    exception type name, and ``errno`` is ``{"name", "number"}`` or ``None``.
    Each step appears at most once, in execution order (close before release).
    An empty list says nothing failed while finishing; it is never a stand-in
    for a historical record, whose finishing outcome is unknown (``null`` only
    beside a validated ``legacy_source`` marker).
    """
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"finalization must be a list, got {value!r}")
    entries: List[Dict[str, Any]] = []
    last_order = -1
    seen = set()
    for index, item in enumerate(value):
        name = f"finalization[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{name} must be an object, got {item!r}")
        keys = set(item)
        if keys != _FINALIZATION_KEYS:
            raise ValueError(
                f"{name} must carry exactly step, outcome, error and errno, got {sorted(keys)}"
            )
        step = item["step"]
        if step not in FINALIZATION_STEPS:
            raise ValueError(f"{name}.step must be one of {list(FINALIZATION_STEPS)}, got {step!r}")
        if step in seen:
            raise ValueError(f"{name}.step {step!r} is told more than once")
        seen.add(step)
        order = FINALIZATION_STEPS.index(step)
        if order <= last_order:
            raise ValueError("finishing steps are told in execution order: command_close then authority_release")
        last_order = order
        outcome = item["outcome"]
        if outcome not in FINALIZATION_OUTCOMES:
            raise ValueError(f"{name}.outcome must be one of {sorted(FINALIZATION_OUTCOMES)}, got {outcome!r}")
        error = item["error"]
        if not isinstance(error, str) or not error:
            raise ValueError(f"{name}.error must be a non-empty str, got {error!r}")
        entries.append({
            "step": step, "outcome": outcome, "error": error,
            "errno": _closed_errno(f"{name}.errno", item["errno"]),
        })
    return entries


def validate_completed(value: Any) -> Dict[str, Any]:
    """The payload's completed execution evidence on a partial with a publication.

    Closed shape: ``returncode`` is an int or ``None``, ``output_bytes`` a
    nonnegative int and ``timed_out`` a bool.  There is no ``tail``: payload
    output is never persisted into partial evidence.  The values are the
    actual exit/timeout/byte facts, not an inferred outcome.
    """
    if not isinstance(value, dict):
        raise ValueError(f"completed must be an object, got {value!r}")
    keys = set(value)
    if keys != _COMPLETED_KEYS:
        raise ValueError(
            f"completed must carry exactly returncode, output_bytes and timed_out, got {sorted(keys)}"
        )
    returncode = value["returncode"]
    if returncode is not None and (not isinstance(returncode, int) or isinstance(returncode, bool)):
        raise ValueError(f"completed.returncode must be an int or None, got {returncode!r}")
    return {
        "returncode": returncode,
        "output_bytes": _require_int("completed.output_bytes", value["output_bytes"], minimum=0),
        "timed_out": _require_bool("completed.timed_out", value["timed_out"]),
    }


def _require_paired_effects(name: str, effects: Dict[str, Any], pair: List[int]) -> None:
    """RB-1 applied to a record that carries a publication pair.

    The pair requires the completed ``post_replace`` judgment and exactly one
    surviving final name carrying that identity.  The pair names an inode, not
    the requested pathname.
    """
    if effects["phase"] != "post_replace":
        raise ValueError(f"{name} requires the completed post_replace judgment")
    final_names = [effect for effect in effects["surviving"] if effect["kind"] == "final_name"]
    if len(final_names) != 1 or final_names[0]["identity"] != pair:
        raise ValueError(f"{name} has exactly one final name in effects.surviving with log_identity")


def validate_quota_publication(value: Any) -> Optional[Dict[str, Any]]:
    """A quota publication record, validated and normalized; ``None`` stays native.

    ``None`` means no capped log was opened (for example a wall budget
    exhausted before dispatch).  A record carries exactly ``outcome``,
    ``log_identity``, ``verified_at_utc`` and ``effects`` (additive keys are
    retained, not interpreted):

    ``published``
        the final judgment completed and nothing failed after it: the written
        inode's pair and verification time are present and ``effects`` is null.
    ``stopped``
        refused or failed at or after an effect: ``effects`` is the validated
        route record of a payload that started, and the pair is present only
        when that record stopped at the completed ``post_replace`` judgment
        (RB-1: phase ``post_replace`` and exactly one surviving final name
        carrying the pair's identity).

    ``PUBLICATION_UNRECORDED`` is never a native value and is refused here;
    only the historical importer's typed field carries it.
    """
    if value is None:
        return None
    if value is PUBLICATION_UNRECORDED:
        raise ValueError("PUBLICATION_UNRECORDED is a typed historical marker, never a native publication value")
    if not isinstance(value, dict):
        raise ValueError(f"publication must be an object or None, got {value!r}")
    for key in _QUOTA_PUBLICATION_KEYS:
        if key not in value:
            raise ValueError(f"publication is missing {key!r}")
    outcome = value["outcome"]
    if outcome not in QUOTA_PUBLICATION_OUTCOMES:
        raise ValueError(f"publication.outcome must be one of {sorted(QUOTA_PUBLICATION_OUTCOMES)}, got {outcome!r}")
    pair = require_publication_pair(value["log_identity"], value["verified_at_utc"])
    effects = value["effects"]
    if outcome == "published":
        if pair is None:
            raise ValueError("a published quota log carries the written inode's identity and verification time")
        if effects is not None:
            raise ValueError("a published quota log carries no stopped effects record")
        return {**value, "outcome": outcome, "log_identity": pair, "effects": None}
    if effects is None:
        raise ValueError("a stopped quota publication carries its effects record")
    effects = validate_route_effects(effects)
    if effects["pre_effect"] or not effects["payload_started"]:
        raise ValueError("a stopped quota publication follows a payload that started at or after an effect")
    if effects["kind"] == "finalization_incomplete":
        raise ValueError("finalization_incomplete is a finishing classification, not a quota route kind")
    if pair is not None:
        if effects["kind"] != "route_io_error":
            raise ValueError("a quota publication pair requires kind route_io_error")
        _require_paired_effects("a quota publication", effects, pair)
    return {**value, "outcome": outcome, "log_identity": pair, "effects": effects}


class WorkerRefusalReason(str, Enum):
    """Why a worker-bound dispatch refused before execution.

    String values are journal-persistent; do not rename without a schema
    bump.  ``evidence_route_refused`` (contracts version 2) is a bounded-log
    evidence route refused before any effect; its refusal carries the
    effects record.  A route stop after an effect is not a refusal.
    """

    LEASE_EXPIRED = "lease_expired"
    GENERATION_MISMATCH = "generation_mismatch"
    WORKER_REPLACED = "worker_replaced"
    ISOLATION_UNPROVEN = "isolation_unproven"
    EVIDENCE_ROUTE_REFUSED = "evidence_route_refused"


@dataclass
class WorkerSpec:
    """One isolated desktop worker's complete ownership set (L6.A).

    All nine master-plan ownerships are named explicitly: driver runtime,
    display, private bus, XDG roots, app identity + fixture set, clipboard
    authority, artifact root, policy context, and the lease slot.  A spec
    missing any one is not constructible — isolation is total or it is
    false.

    ``clipboard`` names the authority class, currently always
    ``"x11-display"`` (xclip/xselection on the worker's private display —
    clipboard isolation is a consequence of display isolation).
    ``fixture_set`` may be ``""`` when the scenario carries no fixtures;
    every other field must be non-empty.
    """

    slot_id: str
    runtime: str  # driver identity, e.g. "xvfb-dbus"
    display: str  # ":N" inside the reserved worker range
    bus_address: str  # private D-Bus session address
    xdg_roots: Dict[str, str] = field(default_factory=dict)
    app_identity: str = ""  # launch command / identity of the owned app
    fixture_set: str = ""  # fixture set reference; "" = no fixtures
    clipboard: str = "x11-display"  # the only supported authority class
    artifact_root: str = ""
    policy_context: str = ""

    def __post_init__(self) -> None:
        self.slot_id = _require_str("slot_id", self.slot_id)
        self.runtime = _require_str("runtime", self.runtime)
        self.display = _validate_display(self.display)
        self.bus_address = _require_str("bus_address", self.bus_address)
        self.xdg_roots = _validate_xdg_roots(self.xdg_roots)
        self.app_identity = _require_str("app_identity", self.app_identity)
        if not isinstance(self.fixture_set, str):
            raise ValueError(f"fixture_set must be a str, got {self.fixture_set!r}")
        self.clipboard = _require_str("clipboard", self.clipboard)
        self.artifact_root = _require_str("artifact_root", self.artifact_root)
        self.policy_context = _require_str("policy_context", self.policy_context)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WorkerSpec":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class WorkerLease:
    """A session's claim on one worker slot at one generation.

    ``generation`` is the slot's monotonic counter at claim time: when the
    supervisor reaps a slot its generation bumps, so any lease issued before
    the reap fails ``matches`` (fail closed).  Expiry is a wall-clock
    deadline; ``is_expired`` takes ``now`` so tests inject a clock.
    ``expires_at`` is exclusive: a lease is expired at ``now == expires_at``.
    """

    lease_id: str
    slot_id: str
    generation: int
    issued_at: float
    renewed_at: float
    expires_at: float

    def __post_init__(self) -> None:
        self.lease_id = _require_str("lease_id", self.lease_id)
        if len(self.lease_id) < LEASE_ID_MIN_HEX or not _HEX_RE.fullmatch(self.lease_id):
            raise ValueError(
                f"lease_id must be >= {LEASE_ID_MIN_HEX} lowercase hex chars "
                f"(unguessable identity), got {self.lease_id!r}"
            )
        self.slot_id = _require_str("slot_id", self.slot_id)
        self.generation = _require_int("generation", self.generation, minimum=0)
        for name in ("issued_at", "renewed_at", "expires_at"):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ValueError(f"{name} must be a number, got {value!r}")
        if self.expires_at <= self.issued_at:
            raise ValueError(
                f"expires_at ({self.expires_at}) must be after issued_at "
                f"({self.issued_at})"
            )

    def is_expired(self, now: float) -> bool:
        """True at or past ``expires_at`` (exclusive deadline)."""
        return now >= self.expires_at

    def matches(self, slot_id: str, generation: int) -> bool:
        """Fail-closed dispatch check: slot AND generation must both match."""
        return self.slot_id == slot_id and self.generation == generation

    def renew(self, now: float, ttl: float) -> "WorkerLease":
        """Extend the lease from ``now`` by ``ttl`` seconds.

        Identity, slot, and generation are preserved; ``renewed_at`` and
        ``expires_at`` advance.  Renewal never resurrects an expired lease —
        the supervisor decides whether a lapsed claim may renew; this method
        only computes the next deadline.

        ``ttl`` passes the same domain validation the supervisor's
        ``claim``/``heartbeat`` apply — a finite real duration strictly
        above zero, never bool (``_require_positive_number``). The deadline
        itself stays the native ``now + ttl`` sum with the value semantics
        this class always had: a ttl smaller than the clock's resolution
        can still renew to a deadline not after ``renewed_at`` (the lease
        is born expired), and a ttl beyond float summation still raises
        OverflowError.  Renewal behavior is unchanged; only the admitted
        ttl domain is now judged before any of it runs.
        """
        _require_positive_number("ttl", ttl)
        return WorkerLease(
            lease_id=self.lease_id,
            slot_id=self.slot_id,
            generation=self.generation,
            issued_at=self.issued_at,
            renewed_at=now,
            expires_at=now + ttl,
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WorkerLease":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


def _optional_generation(value: Any) -> Optional[int]:
    if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
        raise ValueError(f"generation must be an int or None, got {value!r}")
    return value


@dataclass
class WorkerRefusal(WorkerReceipt):
    """Receipt for one fail-closed refusal at the worker boundary.

    Refusal is a first-class outcome (L6 §1): a dispatch whose lease has
    expired, whose generation no longer matches, or whose worker isolation
    was never proven produces this receipt — never a shared desktop.

    ``effects`` is the bounded-log effects record (``validate_route_effects``)
    of an ``evidence_route_refused`` refusal and ``None`` for every other
    reason.  It is always pre-effect: a refusal says nothing happened, so a
    record that says otherwise is not constructible here (it belongs to a
    ``BoundedPayloadPartial``).

    ``finalization`` (contract version 3) is the ordered finishing-failure
    list; ``[]`` when nothing failed while finishing.  A refusal can own a
    constructed command or held authority, so its close/release can fail
    before nothing was executed.  ``None`` is the historical state of a
    v1/v2 record, read only beside a validated ``legacy_source`` marker: it
    says "not recorded", never "nothing failed".  An
    ``evidence_route_refused`` refusal never asserts the finishing
    classification ``finalization_incomplete`` (that classification requires
    a completed publication, which a refusal does not have).
    """

    reason: str  # WorkerRefusalReason value
    slot_id: str
    detail: str = ""
    lease_id: str = ""  # the lease that failed, when one was presented
    generation: Optional[int] = None  # the generation the lease claimed
    effects: Optional[Dict[str, Any]] = None  # evidence_route_refused only
    finalization: Optional[List[Dict[str, Any]]] = field(default_factory=list)  # v3; wire still requires the key

    def __post_init__(self) -> None:
        known = {r.value for r in WorkerRefusalReason}
        if self.reason not in known:
            raise ValueError(f"reason must be one of {sorted(known)}, got {self.reason!r}")
        self.slot_id = _require_str("slot_id", self.slot_id)
        if not isinstance(self.detail, str):
            raise ValueError(f"detail must be a str, got {self.detail!r}")
        if not isinstance(self.lease_id, str):
            raise ValueError(f"lease_id must be a str, got {self.lease_id!r}")
        self.generation = _optional_generation(self.generation)
        if self.finalization is not None:
            self.finalization = validate_finalization(self.finalization)
        route = WorkerRefusalReason.EVIDENCE_ROUTE_REFUSED.value
        if self.effects is None:
            if self.reason == route:
                raise ValueError(f"an {route} refusal carries its effects record")
            return
        if self.reason != route:
            raise ValueError(f"only an {route} refusal carries an effects record, not {self.reason!r}")
        self.effects = validate_route_effects(self.effects)
        if not self.effects["pre_effect"]:
            raise ValueError(
                "a refusal is pre-effect: an operation that started its payload or created, "
                "linked or removed anything is a BoundedPayloadPartial"
            )
        if self.effects["kind"] == "finalization_incomplete":
            raise ValueError("a route refusal cannot assert finalization_incomplete")

    @classmethod
    def _from_wire_payload(cls, data: Dict[str, Any]) -> "WorkerRefusal":
        # The finishing record is required on current wire: a native record
        # says "nothing failed" with [], never by omission.  Null is the
        # historical state and is accepted only beside a validated marker.
        if "finalization" not in data:
            raise InvalidWorkerReceipt("a WorkerRefusal wire payload carries its finalization list")
        finalization = data["finalization"]
        marker = data.get(LEGACY_SOURCE_KEY)
        if finalization is None:
            if marker is None:
                raise InvalidWorkerReceipt(
                    "a null finalization is only the historical state and requires a legacy_source marker"
                )
            legacy = validate_legacy_source(marker, receipt_type=cls.__name__)
            if legacy["schema_version"] == 1:
                if data.get("reason") not in _V1_REFUSAL_REASONS:
                    raise InvalidWorkerReceipt(
                        "a v1 refusal carried one of "
                        f"{sorted(_V1_REFUSAL_REASONS)}, got {data.get('reason')!r}"
                    )
                if data.get("effects") is not None:
                    raise InvalidWorkerReceipt("a v1 refusal cannot assert a route effect")
        elif marker is not None:
            raise InvalidWorkerReceipt(
                "a historically migrated record carries no native finalization list"
            )
        missing = [key for key in ("reason", "slot_id") if key not in data]
        if missing:
            raise InvalidWorkerReceipt(f"WorkerRefusal wire payload is missing {', '.join(missing)}")
        return cls(
            reason=data["reason"], slot_id=data["slot_id"], finalization=finalization,
            detail=data.get("detail", ""), lease_id=data.get("lease_id", ""),
            generation=data.get("generation"), effects=data.get("effects"),
        )



@dataclass
class BoundedPayloadPartial(WorkerReceipt):
    """A bounded payload operation that had an effect, then stopped short of a clean outcome.

    The result type ``Supervisor.run_payload_bounded`` returns for every stop
    after an effect: the payload was started, or the operation created a
    directory, linked a name or removed one, and then the evidence route was
    refused or failed.  It is never a refusal (a failure
    after a possible effect is partial or uncertain, never a clean pre-effect
    refusal); a stop with no effect at all is a ``WorkerRefusal``.

    ``effects`` is the effects record (``validate_route_effects``), always with
    ``pre_effect`` false: whether the payload started, what was created,
    what survives, what was removed by name and what is uncertain.
    ``log_path`` is the spelling the caller asked for, not a location this
    receipt vouches for; ``detail`` is the same account in words.

    ``log_identity`` and ``verified_at_utc`` are set, together, only when the
    operation stopped after its publication - its final route judgment
    (``post_replace``) had completed, and then something failed while the
    operation was being closed.  They mean what they mean on a success
    (``BoundedPayloadResult``): the ``[st_dev, st_ino]`` of the inode written
    and linked, and when that judgment completed; the final name is in
    ``effects["surviving"]`` with that identity.  Neither says the name still
    holds the inode, and the pair names an inode only while it exists.

    A pair requires ``kind`` ``route_io_error`` or ``finalization_incomplete``,
    ``phase == "post_replace"``, a nonnegative log identity, and exactly one
    surviving final name with that identity.  A route failure that happened
    before the finishing steps stays ``route_io_error`` with its own cause and
    errno; ``finalization_incomplete`` is the published success whose first
    finishing step failed, so its ``cause`` is that step's token
    (``command_not_closed``/``authority_not_released``), its ``errno`` is null
    (the errno is in ``finalization``) and its ``finalization`` is non-empty.
    The timestamp is a valid UTC calendar instant spelled
    ``YYYY-MM-DDTHH:MM:SS[.ffffff]Z``; it is not compared to the clock.
    The phase alone says only which stage was reached, not that its judgment
    passed: a partial at ``post_replace`` without the pair remains unpublished.

    ``finalization`` (contract version 3) is the ordered finishing-failure
    list, ``[]`` when nothing failed.  ``completed`` is the payload's actual
    execution evidence and is present exactly when the publication pair is.
    A historical (v1/v2) record carries ``finalization`` null (only beside a
    validated ``legacy_source`` marker) and never ``completed``; its kind is
    never the v3-only ``finalization_incomplete``.
    """

    slot_id: str
    lease_id: str
    generation: Optional[int]
    log_path: str
    effects: Dict[str, Any]
    detail: str = ""
    log_identity: Optional[List[int]] = None
    verified_at_utc: Optional[str] = None
    finalization: Optional[List[Dict[str, Any]]] = field(default_factory=list)  # v3; wire still requires the key
    completed: Optional[Dict[str, Any]] = None  # v3; exactly with the pair

    def __post_init__(self) -> None:
        self.slot_id = _require_str("slot_id", self.slot_id)
        if not isinstance(self.lease_id, str):
            raise ValueError(f"lease_id must be a str, got {self.lease_id!r}")
        self.generation = _optional_generation(self.generation)
        self.log_path = _require_str("log_path", self.log_path)
        if not isinstance(self.detail, str):
            raise ValueError(f"detail must be a str, got {self.detail!r}")
        self.effects = validate_route_effects(self.effects)
        if self.effects["pre_effect"]:
            raise ValueError("a partial outcome had an effect; a stop with none is a WorkerRefusal")
        self.log_identity = require_publication_pair(self.log_identity, self.verified_at_utc)
        if self.finalization is None:
            if self.completed is not None:
                raise ValueError("a historical record never carried completed")
            if self.effects["kind"] == "finalization_incomplete":
                raise ValueError("finalization_incomplete is a v3 classification, not a historical record")
        else:
            self.finalization = validate_finalization(self.finalization)
            if self.completed is not None:
                self.completed = validate_completed(self.completed)
            if self.log_identity is None:
                if self.completed is not None:
                    raise ValueError("completed is present only with a publication pair")
            elif self.completed is None:
                raise ValueError("a partial with a publication pair carries completed")
        if self.log_identity is None:
            if self.effects["kind"] == "finalization_incomplete":
                raise ValueError("finalization_incomplete requires the publication pair")
            return
        if self.effects["phase"] != "post_replace":
            raise ValueError("a publication requires the completed post_replace judgment")
        kind = self.effects["kind"]
        if kind not in ("route_io_error", "finalization_incomplete"):
            raise ValueError(
                "a published partial requires kind route_io_error or finalization_incomplete"
            )
        if kind == "finalization_incomplete":
            if not self.finalization:
                raise ValueError("finalization_incomplete carries a non-empty finalization list")
            expected = FINALIZATION_CAUSES[self.finalization[0]["step"]]
            if self.effects["cause"] != expected:
                raise ValueError(
                    f"finalization_incomplete cause must be {expected!r} "
                    "(the first failing finishing step)"
                )
            if self.effects["errno"] is not None:
                raise ValueError("finalization_incomplete carries the errno in finalization, not effects.errno")
        if not self.effects["payload_started"]:
            raise ValueError("a published log was written by a payload that started")
        _require_paired_effects("a publication", self.effects, self.log_identity)

    def _wire_payload(self) -> Dict[str, Any]:
        payload = super()._wire_payload()
        # Absent otherwise: a present null would claim the key without a block.
        if payload.get("completed") is None:
            payload.pop("completed", None)
        return payload

    @classmethod
    def _from_wire_payload(cls, data: Dict[str, Any]) -> "BoundedPayloadPartial":
        missing = [
            key for key in ("slot_id", "lease_id", "generation", "log_path", "effects", "finalization")
            if key not in data
        ]
        if missing:
            raise InvalidWorkerReceipt(f"BoundedPayloadPartial wire payload is missing {', '.join(missing)}")
        finalization = data["finalization"]
        marker = data.get(LEGACY_SOURCE_KEY)
        if finalization is None:
            if marker is None:
                raise InvalidWorkerReceipt(
                    "a null finalization is only the historical state and requires a legacy_source marker"
                )
            validate_legacy_source(marker, receipt_type=cls.__name__)
            if "completed" in data:
                raise InvalidWorkerReceipt("a historical record never carried completed")
        elif marker is not None:
            raise InvalidWorkerReceipt(
                "a historically migrated record carries no native finalization list"
            )
        completed = None
        if "completed" in data:
            completed = data["completed"]
            if completed is None:
                raise InvalidWorkerReceipt(
                    "completed is a block, never null; it is omitted when there is no publication pair"
                )
        return cls(
            slot_id=data["slot_id"], lease_id=data["lease_id"], generation=data["generation"],
            log_path=data["log_path"], effects=data["effects"], detail=data.get("detail", ""),
            log_identity=data.get("log_identity"), verified_at_utc=data.get("verified_at_utc"),
            finalization=finalization, completed=completed,
        )

