"""Tests for ``src/runjournal_redaction.py`` — field-policy redaction.

Verifies that no secret reaches the RunJournal, that text fields are bounded
with a content hash, that clipboard is hash-only, and that paths survive
(needed for replay). Includes injection tests that scan the full serialized
output for known secret values.
"""
from __future__ import annotations

import json

import pytest

from src.runjournal_redaction import (
    MAX_TEXT_PREVIEW,
    REDACTED,
    content_hash,
    redact_request,
    redact_value,
)


class TestSensitiveKeys:
    @pytest.mark.parametrize("key", [
        "password", "PASSWORD", "Password",
        "token", "approval_token", "secret", "bearer",
        "api_key", "apikey", "authorization",
        "credential", "credentials",
        "passwd", "pwd", "private_key", "signing_key",
    ])
    def test_sensitive_key_redacted(self, key):
        result = redact_value("leaked_value_xyz", key)
        assert result == REDACTED

    def test_sensitive_key_in_nested_dict(self):
        result = redact_request({
            "command": "act",
            "action": {"type": "click", "password": "secret123"},
        })
        assert result["action"]["password"] == REDACTED
        assert result["action"]["type"] == "click"

    def test_sensitive_key_in_submit(self):
        result = redact_request({
            "command": "type",
            "submit": {"button": {"name": "OK", "token": "bearer_xyz"}},
        })
        assert result["submit"]["button"]["token"] == REDACTED
        assert result["submit"]["button"]["name"] == "OK"

    def test_keyboard_key_is_not_mistaken_for_a_secret(self):
        result = redact_request({
            "command": "act",
            "action": {"type": "press_key", "key": "Return"},
        })
        assert result["action"]["key"] == "Return"


class TestTextFields:
    def test_short_text_unchanged(self):
        result = redact_request({"command": "type", "text": "hello world"})
        assert result["text"] == "hello world"

    def test_long_text_bounded_with_hash(self):
        long_text = "x" * 1000
        result = redact_request({"command": "type", "text": long_text})
        val = result["text"]
        assert isinstance(val, str)
        assert len(val) < 600  # preview + hash suffix
        assert "sha256:" in val
        assert "x" * 1000 not in val  # raw text not present

    def test_text_at_boundary_unchanged(self):
        """Text exactly at the limit is kept as-is."""
        text = "a" * MAX_TEXT_PREVIEW
        result = redact_request({"command": "type", "text": text})
        assert result["text"] == text

    def test_text_over_boundary_bounded(self):
        text = "a" * (MAX_TEXT_PREVIEW + 1)
        result = redact_request({"command": "type", "text": text})
        assert "sha256:" in result["text"]


class TestClipboard:
    def test_clipboard_hash_only(self):
        result = redact_value("sensitive clipboard content", "clipboard_state")
        assert isinstance(result, str)
        assert "sha256:" in result
        assert "sensitive clipboard content" not in result

    def test_clipboard_content_key_hashed(self):
        result = redact_value({"text": "secret"}, "clipboard_content")
        assert "sha256:" in result
        assert "secret" not in result


class TestPaths:
    @pytest.mark.parametrize("key", ["exe", "target", "path", "source", "output"])
    def test_paths_kept(self, key):
        val = "/home/user/app/bin/app"
        result = redact_value(val, key)
        assert result == val


class TestHashDeterminism:
    def test_same_content_same_hash(self):
        h1 = content_hash("identical content")
        h2 = content_hash("identical content")
        assert h1 == h2
        assert len(h1) == 16

    def test_different_content_different_hash(self):
        assert content_hash("a") != content_hash("b")

    def test_hash_not_inverted(self):
        """The hash of a secret must not contain the secret."""
        secret = "supersecret_xyz_123"
        h = content_hash(secret)
        assert secret not in h


class TestNestedStructures:
    def test_list_with_dicts(self):
        result = redact_request({
            "command": "act",
            "actions": [
                {"type": "click", "password": "p1"},
                {"type": "type", "text": "ok"},
            ],
        })
        assert result["actions"][0]["password"] == REDACTED
        assert result["actions"][1]["text"] == "ok"

    def test_deeply_nested(self):
        result = redact_request({
            "command": "act",
            "query": {"name": "Login", "role": "button"},
            "action": {
                "type": "type",
                "credentials": {"password": "deep_secret"},
            },
        })
        assert result["action"]["credentials"] == REDACTED
        assert result["query"]["name"] == "Login"


class TestSecretInjectionScan:
    """Inject known secrets into every request shape and scan the output."""

    def test_act_with_password(self):
        secret = "act_password_leaked_xyz"
        result = redact_request({
            "command": "act",
            "password": secret,
            "action": {"type": "click", "name": "Submit"},
        })
        assert secret not in json.dumps(result)

    def test_type_with_sensitive_text(self):
        secret = "type_secret_text_abc123"
        result = redact_request({
            "command": "type",
            "text": secret * 100,  # long enough to be bounded
        })
        assert secret not in json.dumps(result)

    def test_attach_with_token(self):
        secret = "attach_bearer_token_zzz"
        result = redact_request({
            "command": "attach",
            "authorization": secret,
            "title": "VulcansTrace",
        })
        assert secret not in json.dumps(result)

    def test_query_with_nested_secret(self):
        secret = "nested_secret_abc"
        result = redact_request({
            "command": "find",
            "query": {"name": "Login", "api_key": secret},
        })
        assert secret not in json.dumps(result)

    def test_clipboard_secret_never_leaks(self):
        secret = "clipboard_password_xyz"
        result = redact_request({
            "command": "act",
            "clipboard_state": secret,
        })
        assert secret not in json.dumps(result)
