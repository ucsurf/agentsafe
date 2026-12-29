from __future__ import annotations

import pytest

from agentsafe import (
    InvalidSessionIdError,
    constant_time_equals,
    ensure_session_id,
    new_session_id,
    validate_session_id,
)
from conftest import CASES


@pytest.mark.parametrize("case", CASES["session"], ids=lambda c: repr(c["id"][:20]))
def test_session_cases(case):
    assert validate_session_id(case["id"]) is case["valid"]


def test_new_ids_are_valid_unique_and_long():
    ids = {new_session_id() for _ in range(1000)}
    assert len(ids) == 1000
    for sid in ids:
        assert validate_session_id(sid)
        assert len(sid) >= 43  # 32 bytes of base64url


def test_minimum_entropy_enforced():
    with pytest.raises(ValueError):
        new_session_id(8)
    assert len(new_session_id(16)) == 22


def test_too_long_and_wrong_type():
    assert not validate_session_id("a" * 300)
    assert not validate_session_id(None)
    assert not validate_session_id(b"Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA")


def test_ensure_raises():
    with pytest.raises(InvalidSessionIdError):
        ensure_session_id("bad id")
    sid = new_session_id()
    assert ensure_session_id(sid) == sid


def test_constant_time_equals():
    assert constant_time_equals("abc", "abc")
    assert constant_time_equals(b"abc", "abc")
    assert not constant_time_equals("abc", "abd")
    assert not constant_time_equals("abc", "abcd")
    assert not constant_time_equals(None, None)
    assert not constant_time_equals("abc", None)
    assert not constant_time_equals(123, 123)  # type: ignore[arg-type]
