"""Security utilities: secret redaction, credential masking, and safe logging."""

from __future__ import annotations

import logging
import re
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_SECRET_KV_RE = re.compile(
    r'("(?:password|passwd|secret|token|access_token|refresh_token|api_key|apikey|authorization|cookie|set-cookie|session_id)"\s*:\s*")([^"]*)(")',
    re.IGNORECASE,
)
_HEADER_SECRET_RE = re.compile(
    r"((?:Authorization|Cookie|Set-Cookie|X-Api-Key|X-Auth-Token)\s*:\s*)(?!(?:\s|(?:Bearer\s+)?<SYNTHETIC_TEST_TOKEN>|\[REDACTED\]))([^\r\n]+)",
    re.IGNORECASE,
)

SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "proxy-authorization",
    }
)


def mask_secret(value: str | None, visible_prefix: int = 3) -> str:
    """Return a masked representation of a secret without exposing its contents."""
    if not value:
        return ""
    stripped = str(value).strip()
    if len(stripped) <= visible_prefix + 2:
        return "*" * max(6, len(stripped))
    return f"{stripped[:visible_prefix]}{'*' * 8}[REDACTED]"


def redact_sensitive_text(text: str | None) -> str:
    """Redact Bearer tokens, secret JSON fields, and auth headers from free text."""
    if not text:
        return ""
    redacted = _BEARER_RE.sub(r"\1[REDACTED]", text)
    redacted = _SECRET_KV_RE.sub(r"\1[REDACTED]\3", redacted)
    redacted = _HEADER_SECRET_RE.sub(r"\1[REDACTED]", redacted)
    return redacted


def mask_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """Return a copy of headers with authentication and cookie values redacted."""
    if not headers:
        return {}
    masked: dict[str, str] = {}
    for key, value in headers.items():
        key_str = str(key)
        if key_str.lower() in SENSITIVE_HEADER_NAMES:
            masked[key_str] = "[REDACTED]"
        else:
            masked[key_str] = redact_sensitive_text(str(value))
    return masked


def encrypt_credential(plaintext: str, fernet_key: str) -> str:
    """Encrypt a test account credential for storage in SQLite."""
    if not plaintext:
        return ""
    cipher = Fernet(fernet_key.encode("ascii"))
    return cipher.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_credential(ciphertext: str | None, fernet_key: str) -> str:
    """Decrypt a stored test account credential only when executing a request."""
    if not ciphertext:
        return ""
    cipher = Fernet(fernet_key.encode("ascii"))
    try:
        return cipher.decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Stored credential could not be decrypted with current key.") from exc


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips tokens, cookies, and passwords from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_sensitive_text(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_sensitive_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True
