"""Session ids and constant-time comparison."""

from __future__ import annotations

import hmac
import re
import secrets

from .errors import InvalidSessionIdError

_SESSION_RE = re.compile(r"[A-Za-z0-9_-]+")
MIN_LENGTH = 22  # 22 base64url characters carry 132 bits
MAX_LENGTH = 256


def new_session_id(nbytes: int = 32) -> str:
    """Return a URL-safe random id from the OS CSPRNG. 32 bytes = 256 bits."""
    if nbytes < 16:
        raise ValueError("nbytes must be at least 16 (128 bits)")
    return secrets.token_urlsafe(nbytes)


def validate_session_id(value: object, *, min_length: int = MIN_LENGTH, max_length: int = MAX_LENGTH) -> bool:
    """True if value is a str of base64url characters with a sane length.

    This only checks the shape. Look the id up in your session store and
    compare stored secrets with constant_time_equals.
    """
    if not isinstance(value, str):
        return False
    if not min_length <= len(value) <= max_length:
        return False
    return value.isascii() and _SESSION_RE.fullmatch(value) is not None


def ensure_session_id(value: object, **kwargs: int) -> str:
    """Return value if it is a valid session id, else raise InvalidSessionIdError."""
    if not validate_session_id(value, **kwargs):
        raise InvalidSessionIdError("invalid session id")
    return value  # type: ignore[return-value]


def constant_time_equals(a: str | bytes | None, b: str | bytes | None) -> bool:
    """Compare two tokens without leaking where they differ. None never matches."""
    if a is None or b is None:
        return False
    if isinstance(a, str):
        a = a.encode("utf-8")
    if isinstance(b, str):
        b = b.encode("utf-8")
    if not isinstance(a, bytes) or not isinstance(b, bytes):
        return False
    return hmac.compare_digest(a, b)
