from __future__ import annotations

import pytest

from agentsafe import (
    BlockedAddressError,
    BlockedURLError,
    blocked_reason,
    check_url,
    is_blocked_ip,
)
from conftest import CASES, fake_resolver

ERRORS = {"BlockedAddressError": BlockedAddressError, "BlockedURLError": BlockedURLError}


@pytest.mark.parametrize("case", CASES["ip"], ids=lambda c: c["ip"])
def test_ip_classification(case):
    assert is_blocked_ip(case["ip"]) is case["blocked"], blocked_reason(case["ip"])


@pytest.mark.parametrize("case", CASES["url"], ids=lambda c: c["url"])
def test_url_cases(case):
    resolver = fake_resolver()
    if case["error"] is None:
        target = check_url(case["url"], resolver=resolver)
        assert target.ip == case["ip"]
    else:
        with pytest.raises(ERRORS[case["error"]]):
            check_url(case["url"], resolver=resolver)


def test_metadata_reason_is_specific():
    assert blocked_reason("169.254.169.254") == "cloud metadata"
    assert "NAT64" in blocked_reason("64:ff9b::a9fe:a9fe")


def test_resolver_called_once_and_first_address_pinned():
    resolver = fake_resolver({"two.test": ["93.184.215.14", "93.184.215.15"]})
    target = check_url("https://two.test/x", resolver=resolver)
    assert resolver.calls == ["two.test"]
    assert target.ip == "93.184.215.14"
    assert target.host == "two.test"
    assert target.port == 443


def test_allow_hosts_by_cidr_and_name():
    resolver = fake_resolver({"dev.test": ["127.0.0.1"]})
    with pytest.raises(BlockedAddressError):
        check_url("http://dev.test/", resolver=resolver)
    assert check_url("http://dev.test/", resolver=resolver, allow_hosts=["127.0.0.0/8"]).ip == "127.0.0.1"
    assert check_url("http://dev.test/", resolver=resolver, allow_hosts=["dev.test"]).ip == "127.0.0.1"
    assert (
        check_url(
            "http://localhost/",
            resolver=fake_resolver({"localhost": ["127.0.0.1"]}),
            allow_hosts=["localhost"],
        ).ip
        == "127.0.0.1"
    )


def test_allow_hosts_does_not_leak_to_other_ranges():
    with pytest.raises(BlockedAddressError):
        check_url("http://10.0.0.1/", allow_hosts=["127.0.0.1"])


def test_custom_scheme_allowlist():
    with pytest.raises(BlockedURLError):
        check_url("http://example.com/", allowed_schemes=["https"], resolver=fake_resolver())


def test_ambiguous_numeric_host_rejected():
    with pytest.raises(BlockedURLError):
        check_url("http://09.1.2.3/")


def test_blocked_address_error_fields():
    with pytest.raises(BlockedAddressError) as info:
        check_url("http://rebind.test/", resolver=fake_resolver())
    assert info.value.address == "10.0.0.5"
    assert info.value.reason == "private"
