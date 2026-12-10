"""Explicit, offline compatibility for historical v1 and v2 worker receipt evidence.

This module is never a fallback from a current reader. The caller supplies the
version and carrier from independently established provenance, not field guessing.

A migrated record is written as current (version 3) wire data beside an explicit
``legacy_source`` marker naming the version and carrier that produced it.  A
historical producer had no finishing channel: the migrated record's
``finalization`` is null (``[]`` would claim that no finishing step failed) and
it never gains ``completed``.  A v2 ``QuotaReceipt`` predates the publication
channel too, so its migrated wire omits ``publication`` entirely (the typed
reader records ``contracts.PUBLICATION_UNRECORDED``).  Nothing is inferred from
a missing field, and no stored record is rewritten.
"""
from __future__ import annotations

from typing import Any

from .contracts import (
    InvalidWorkerReceipt,
    LEGACY_SOURCE_KEY,
    UnsupportedWorkerReceiptVersion,
    WORKERS_CONTRACTS_VERSION,
    WorkerReceipt,
    validate_legacy_source,
)
from .receipt_io import load_worker_receipt

SUPPORTED_LEGACY_WORKER_RECEIPT_VERSIONS = frozenset({1, 2})

#: Fields whose meaning arrived with contract version 3.  A v1/v2 producer could
#: not have written them; one that carries them is a version change disguised
#: as an additive field, not a compatibility target.
_RESERVED_CURRENT_KEYS = frozenset({"finalization", "completed", "publication"})

_V1_REASONS = frozenset({
    "lease_expired", "generation_mismatch", "worker_replaced", "isolation_unproven",
})
_V2_REASONS = _V1_REASONS | {"evidence_route_refused"}
_V1_CARRIERS = frozenset({"WorkerRefusal", "EnvelopeReceipt", "ReapReceipt", "BoundedPayloadResult"})
_V2_CARRIERS = _V1_CARRIERS | {"BoundedPayloadPartial", "QuotaReceipt"}
_V1_REAP_FIELDS = frozenset({
    "display", "xvfb_killed", "bus_killed", "surviving_pids", "leftover_socket", "errors",
})


def migrate_worker_receipt_v1(
    data: dict[str, Any], *, receipt_type: str, source_version: int,
) -> dict[str, Any]:
    """Validate and re-encode a provenance-identified v1 record as current wire data.

    Kept as the v1 entry point; the work is the shared historical importer.
    """
    if source_version != 1:
        raise UnsupportedWorkerReceiptVersion(
            f"migrate_worker_receipt_v1 accepts version 1 only, got {source_version!r}"
        )
    return migrate_worker_receipt(data, receipt_type=receipt_type, source_version=source_version)


def migrate_worker_receipt_v2(
    data: dict[str, Any], *, receipt_type: str, source_version: int,
) -> dict[str, Any]:
    """Validate and re-encode a provenance-identified v2 record as current wire data."""
    if source_version != 2:
        raise UnsupportedWorkerReceiptVersion(
            f"migrate_worker_receipt_v2 accepts version 2 only, got {source_version!r}"
        )
    return migrate_worker_receipt(data, receipt_type=receipt_type, source_version=source_version)


def migrate_worker_receipt(
    data: dict[str, Any], *, receipt_type: str, source_version: int,
) -> dict[str, Any]:
    """Validate a historical record as what it claims to be, then re-encode it as v3 wire.

    Provenance is never guessed: the caller names the version and carrier, and
    any stamp inside the record must agree with that claim.  A true v2 carrier
    is stamped with ``schema_version`` 2 and its ``receipt_type``; v1 records
    (which predate universal stamps) may omit the stamps, but one that carries
    them must agree.  A record that was itself produced by an explicit v1
    migration (a v2 record carrying ``legacy_source: {"schema_version": 1}``)
    keeps that original marker; the unknown finishing state stays null.  Its
    content must also satisfy the original version's rules: a v1-provenance
    record cannot carry a v2 carrier, refusal reason or publication pair.

    Refused, rather than guessed: an unsupported legacy carrier, a v1
    ``QuotaReceipt`` (its flat summary cannot reconstruct the reap receipt),
    a legacy record carrying a version 3 field, a contradictory stamp, or a
    marker that does not match the carrier.
    """
    if type(source_version) is not int or source_version not in SUPPORTED_LEGACY_WORKER_RECEIPT_VERSIONS:
        raise UnsupportedWorkerReceiptVersion(f"unsupported legacy worker version {source_version!r}")
    if not isinstance(data, dict):
        raise InvalidWorkerReceipt("a legacy worker receipt must be an object")
    if not isinstance(receipt_type, str):
        raise InvalidWorkerReceipt(f"no worker carrier {receipt_type!r}")
    embedded_version = data.get("schema_version")
    if "schema_version" in data:
        if type(embedded_version) is not int or embedded_version != source_version:
            raise UnsupportedWorkerReceiptVersion("legacy provenance conflicts with the embedded schema_version")
    elif source_version == 2:
        # v2 introduced the stamped wire boundary; an unstamped draft is not a
        # compatibility target (an old reader's output is not evidence).
        raise UnsupportedWorkerReceiptVersion("a v2 carrier is stamped; an unstamped v2 draft is not supported")
    if "receipt_type" in data:
        if data["receipt_type"] != receipt_type:
            raise InvalidWorkerReceipt("legacy provenance conflicts with the embedded receipt_type")
    elif source_version == 2:
        raise InvalidWorkerReceipt("a v2 carrier is stamped with its receipt_type")
    collision = sorted(_RESERVED_CURRENT_KEYS & set(data))
    if collision:
        raise InvalidWorkerReceipt(
            f"a v{source_version} record cannot carry version 3 field(s) {collision}"
        )
    prior_marker = None
    if LEGACY_SOURCE_KEY in data:
        if source_version != 2:
            raise InvalidWorkerReceipt("legacy input cannot override migration provenance")
        # Already migrated from v1: keep the original provenance, do not
        # promote its unknown finishing channel to a current claim.
        try:
            prior_marker = validate_legacy_source(data[LEGACY_SOURCE_KEY], receipt_type=receipt_type)
        except ValueError as exc:
            raise InvalidWorkerReceipt(str(exc)) from exc
        if prior_marker["schema_version"] != 1:
            # A v2 producer wrote no marker; the only pre-existing marker a v2
            # record can legitimately carry is the one a v1 migration left.
            raise InvalidWorkerReceipt(
                "a v2 carrier's legacy_source marks an original v1 record only, "
                "never a v2 record presented as its own migration"
            )
    # The record's own content must be legal for the version that produced it,
    # not merely for the version of the envelope that carried it forward.
    provenance_version = prior_marker["schema_version"] if prior_marker is not None else source_version
    if receipt_type == "QuotaReceipt" and provenance_version == 1:
        raise InvalidWorkerReceipt("v1 QuotaReceipt is lossy: reap_clean cannot reconstruct the reap receipt")
    if receipt_type not in (_V1_CARRIERS if provenance_version == 1 else _V2_CARRIERS):
        raise InvalidWorkerReceipt(f"no v{provenance_version} worker carrier {receipt_type!r}")

    if receipt_type == "WorkerRefusal":
        reasons = _V1_REASONS if provenance_version == 1 else _V2_REASONS
        reason = data.get("reason")
        if not isinstance(reason, str) or reason not in reasons:
            raise InvalidWorkerReceipt(f"no v{provenance_version} refusal reason {reason!r}")
        if provenance_version == 1 and data.get("effects") is not None:
            raise InvalidWorkerReceipt("a v1 refusal cannot assert a v2 route effect")
    if receipt_type == "BoundedPayloadResult" and provenance_version == 1 and any(
        data.get(key) is not None for key in ("log_identity", "verified_at_utc")
    ):
        raise InvalidWorkerReceipt("v1 results did not carry a publication pair")

    wire = dict(data)
    wire["schema_version"] = WORKERS_CONTRACTS_VERSION
    wire["receipt_type"] = receipt_type
    wire[LEGACY_SOURCE_KEY] = prior_marker or {
        "schema_version": source_version, "receipt_type": receipt_type,
    }
    if receipt_type in ("WorkerRefusal", "BoundedPayloadPartial"):
        wire["finalization"] = None
    if receipt_type == "QuotaReceipt":
        # A v2 quota carrier had no publication channel: the key is omitted,
        # never null and never JSON for the typed sentinel.
        wire.pop("publication", None)
        nested = wire.get("reap_receipt")
        if nested is not None:
            if not isinstance(nested, dict):
                raise InvalidWorkerReceipt(
                    f"reap_receipt must be a stamped ReapReceipt object, got {type(nested).__name__}"
                )
            if nested.get("receipt_type") != "ReapReceipt":
                raise InvalidWorkerReceipt("reap_receipt must be stamped as a ReapReceipt")
            nested_version = nested.get("schema_version")
            if type(nested_version) is not int or nested_version != 2:
                raise UnsupportedWorkerReceiptVersion(
                    "the nested reap of a v2 quota is stamped version 2, got "
                    f"{nested_version!r}"
                )
            wire["reap_receipt"] = migrate_worker_receipt(
                nested, receipt_type="ReapReceipt", source_version=nested_version,
            )
    if receipt_type == "ReapReceipt" and provenance_version == 1:
        if not _V1_REAP_FIELDS.issubset(data):
            raise InvalidWorkerReceipt("legacy reap omits cleanup evidence; clean cannot be inferred")
        wire.setdefault("clean", not data["surviving_pids"] and not data["leftover_socket"] and not data["errors"])
    return load_worker_receipt(wire).to_dict()


def load_legacy_worker_receipt(
    data: dict[str, Any], *, receipt_type: str, source_version: int,
) -> WorkerReceipt:
    """Opt-in historical interpretation, never implicit or used for live dispatch."""
    return load_worker_receipt(migrate_worker_receipt(
        data, receipt_type=receipt_type, source_version=source_version,
    ))
