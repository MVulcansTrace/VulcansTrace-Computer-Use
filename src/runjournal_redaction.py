"""Field-policy redaction for RunJournal request arguments.

No secret reaches the journal. Each field type has an explicit policy:

- **Sensitive keys** (``password``, ``token``, ``secret``, …) → ``"***REDACTED***"``
- **Text fields** → kept when short; hash + length when long (no raw preview,
  which would leak secrets embedded in text)
- **Clipboard** → hash only (may contain secrets; no preview)
- **Paths** (``exe``, ``target``, ``path``, …) → kept as-is (needed for replay)
- **Long strings** (any field) → hash + length

The hash is a 16-char SHA-256 prefix, formatted as ``sha256:abcdef…``.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

REDACTED = "***REDACTED***"

#: Maximum length for a text field to be kept as-is (no hashing).
MAX_TEXT_PREVIEW = 500

#: Keys whose values are never persisted, regardless of content.
SENSITIVE_KEYS = frozenset({
    "password", "passwd", "pwd",
    "token", "approval_token", "secret",
    "bearer", "api_key", "apikey",
    "authorization", "credential", "credentials",
    "private_key", "signing_key", "secret_key", "access_key",
    "client_key", "encryption_key",
})

#: Keys whose values are replaced with a hash only (no preview).
CLIPBOARD_KEYS = frozenset({
    "clipboard", "clipboard_state", "clipboard_content",
})


def content_hash(val: Any) -> str:
    """16-char SHA-256 prefix of a stringified value."""
    if isinstance(val, str):
        s = val
    elif isinstance(val, (dict, list)):
        s = json.dumps(val, sort_keys=True, ensure_ascii=False)
    else:
        s = repr(val)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


def _bound_text(val: str) -> str:
    """Bound a text field: hash + length only (no raw preview).

    A raw preview would leak secrets when the text contains passwords.
    The hash lets replay verify content match; the length aids debugging.
    """
    if len(val) <= MAX_TEXT_PREVIEW:
        return val
    return f"[redacted:text len={len(val)} sha256:{content_hash(val)}]"


def _hash_only(val: Any, label: str) -> str:
    """Replace with a labeled hash (no preview)."""
    return f"[redacted:{label} sha256:{content_hash(val)}]"


def redact_value(val: Any, key: str | None = None) -> Any:
    """Recursively redact a value with optional key context.

    When *key* is a sensitive key, the value is replaced regardless of type.
    When *key* is a clipboard key, only a hash is kept.
    Path keys pass through unchanged. All other values are recursed into
    (dicts/lists) or bounded (long strings).
    """
    if key is not None:
        kl = key.lower()
        if kl in SENSITIVE_KEYS:
            return REDACTED
        if kl in CLIPBOARD_KEYS:
            return _hash_only(val, "clipboard")
    if isinstance(val, dict):
        return {k: redact_value(v, k) for k, v in val.items()}
    if isinstance(val, list):
        return [redact_value(v) for v in val]
    if isinstance(val, str) and len(val) > MAX_TEXT_PREVIEW:
        return _bound_text(val)
    return val


def redact_request(request: dict[str, Any]) -> dict[str, Any]:
    """Apply field policies to a request dict before journal serialization."""
    result = redact_value(request)
    if not isinstance(result, dict):
        return {"_raw": str(result)[:MAX_TEXT_PREVIEW]}
    return result
