"""Validated worker receipt loading for persisted evidence.

No unstamped fallback, carrier inference, filesystem access, or execution authority.
Versions 1 and 2 are refused here: they are readable only through
``receipt_compat``'s explicit historical importer.  Do not use dataclasses.asdict/vars
as a substitute for receipt.to_dict().
"""
from __future__ import annotations

import json
from typing import Any

from .contracts import (
    BoundedPayloadPartial,
    InvalidWorkerReceipt,
    SUPPORTED_WORKER_RECEIPT_WIRE_VERSIONS,
    UnsupportedWorkerReceiptVersion,
    WorkerReceipt,
    WorkerRefusal,
)
from .runtime import EnvelopeReceipt, ReapReceipt
from .supervisor import BoundedPayloadResult, QuotaReceipt

_RECEIPTS = {
    carrier.__name__: carrier for carrier in (
        WorkerRefusal, BoundedPayloadPartial, BoundedPayloadResult,
        QuotaReceipt, EnvelopeReceipt, ReapReceipt,
    )
}


def load_worker_receipt(data: dict[str, Any]) -> WorkerReceipt:
    """Load one stamped receipt; a failed load must never fall back to raw JSON."""
    if not isinstance(data, dict):
        raise InvalidWorkerReceipt("a worker receipt must be an object")
    version = data.get("schema_version")
    if type(version) is not int or version not in SUPPORTED_WORKER_RECEIPT_WIRE_VERSIONS:
        raise UnsupportedWorkerReceiptVersion(f"unsupported worker receipt schema_version {version!r}")
    name = data.get("receipt_type")
    if not isinstance(name, str) or name not in _RECEIPTS:
        raise InvalidWorkerReceipt(f"unknown worker receipt_type {name!r}")
    return _RECEIPTS[name].from_dict(data)


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidWorkerReceipt(f"duplicate worker receipt field {key!r}")
        result[key] = value
    return result


def _invalid_constant(value: str) -> Any:
    raise InvalidWorkerReceipt(f"non-finite worker receipt value {value}")


def load_worker_receipt_json(text: str | bytes) -> WorkerReceipt:
    """Decode persisted JSON without losing duplicate fields before validation.

    Call this on the original bytes, not on a dict already decoded by a parser
    that discarded duplicate keys. Decoding a dict cannot recover those bytes.
    """
    try:
        data = json.loads(text, object_pairs_hook=_unique_fields, parse_constant=_invalid_constant)
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise InvalidWorkerReceipt(str(exc)) from exc
    return load_worker_receipt(data)
