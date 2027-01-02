"""Destination checks: which addresses a server-side fetch may connect to."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as _FutureTimeout
from dataclasses import dataclass
from urllib.parse import urlsplit

from .errors import BlockedAddressError, BlockedURLError, FetchError, FetchTimeoutError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Sequence[str]]

_V4 = ipaddress.IPv4Network
_V6 = ipaddress.IPv6Network

# Order matters: the first match gives the reason.
_V4_BLOCKED: tuple[tuple[ipaddress.IPv4Network, str], ...] = (
    (_V4("169.254.169.254/32"), "cloud metadata"),
    (_V4("168.63.129.16/32"), "cloud metadata"),
    (_V4("0.0.0.0/8"), "unspecified"),
    (_V4("10.0.0.0/8"), "private"),
    (_V4("100.64.0.0/10"), "shared address space (CGNAT)"),
    (_V4("127.0.0.0/8"), "loopback"),
    (_V4("169.254.0.0/16"), "link-local"),
    (_V4("172.16.0.0/12"), "private"),
    (_V4("192.0.0.0/24"), "reserved"),
    (_V4("192.0.2.0/24"), "documentation"),
    (_V4("192.88.99.0/24"), "reserved"),
    (_V4("192.168.0.0/16"), "private"),
    (_V4("198.18.0.0/15"), "benchmarking"),
    (_V4("198.51.100.0/24"), "documentation"),
    (_V4("203.0.113.0/24"), "documentation"),
    (_V4("224.0.0.0/4"), "multicast"),
    (_V4("255.255.255.255/32"), "broadcast"),
    (_V4("240.0.0.0/4"), "reserved"),
)

_V6_BLOCKED: tuple[tuple[ipaddress.IPv6Network, str], ...] = (
    (_V6("::/128"), "unspecified"),
    (_V6("::1/128"), "loopback"),
    (_V6("fd00:ec2::254/128"), "cloud metadata"),
    (_V6("64:ff9b:1::/48"), "local-use NAT64"),
    (_V6("100::/64"), "discard-only"),
    (_V6("2001::/32"), "Teredo"),
    (_V6("2001:2::/48"), "benchmarking"),
    (_V6("2001:10::/28"), "reserved"),
    (_V6("2001:20::/28"), "reserved"),
    (_V6("2001::/23"), "IETF protocol assignments"),
    (_V6("2001:db8::/32"), "documentation"),
    (_V6("3fff::/20"), "documentation"),
    (_V6("fc00::/7"), "unique local"),
    (_V6("fe80::/10"), "link-local"),
    (_V6("fec0::/10"), "site-local"),
    (_V6("ff00::/8"), "multicast"),
)

# IPv6 ranges that carry an IPv4 address in their low 32 bits.
_V6_EMBED_LOW32: tuple[tuple[ipaddress.IPv6Network, str], ...] = (
    (_V6("::ffff:0:0/96"), "IPv4-mapped"),
    (_V6("::ffff:0:0:0/96"), "IPv4-translated"),
    (_V6("64:ff9b::/96"), "NAT64"),
    (_V6("::/96"), "IPv4-compatible"),
)
_V6_6TO4 = _V6("2002::/16")
_V6_GLOBAL = _V6("2000::/3")

_BLOCKED_NAMES = frozenset({"localhost", "metadata", "metadata.goog", "instance-data"})
_BLOCKED_SUFFIXES = (".localhost", ".internal", ".local", ".home.arpa")

_NUMERIC_PART = re.compile(r"^(?:0[xX][0-9a-fA-F]*|[0-9]+)$")
_BAD_URL_CHARS = re.compile(r"[\\\x00-\x20\x7f]")
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_AUTHORITY = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]")


def _as_ip(value: str | IPAddress) -> IPAddress:
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return value
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if "%" in text:
        raise ValueError("IPv6 zone ids are not supported")
    return ipaddress.ip_address(text)


def blocked_reason(ip: str | IPAddress) -> str | None:
    """Return why an address is blocked, or None if it is a public unicast address."""
    addr = _as_ip(ip)
    if isinstance(addr, ipaddress.IPv4Address):
        for net, reason in _V4_BLOCKED:
            if addr in net:
                return reason
        return None
    for net, reason in _V6_BLOCKED:
        if addr in net:
            return reason
    for net, kind in _V6_EMBED_LOW32:
        if addr in net:
            inner = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
            reason = blocked_reason(inner)
            return f"{reason} ({kind} {inner})" if reason else None
    if addr in _V6_6TO4:
        inner = ipaddress.IPv4Address((int(addr) >> 80) & 0xFFFFFFFF)
        reason = blocked_reason(inner)
        return f"{reason} (6to4 {inner})" if reason else None
    if addr not in _V6_GLOBAL:
        return "reserved"
    return None


def is_blocked_ip(ip: str | IPAddress) -> bool:
    """True if a fetch must not connect to this address."""
    return blocked_reason(ip) is not None


def parse_ipv4_legacy(host: str) -> ipaddress.IPv4Address | None:
    """Parse the IPv4 forms browsers and inet_aton accept: 2130706433, 0x7f.1, 0177.0.0.1.

    Returns None when the host is not numeric. Raises BlockedURLError for numeric
    hosts that cannot be read unambiguously (for example "09.1.2.3").
    """
    parts = host.split(".")
    if parts and parts[-1] == "" and len(parts) > 1:
        parts = parts[:-1]
    if not parts or not all(_NUMERIC_PART.match(p) for p in parts):
        return None
    if len(parts) > 4:
        raise BlockedURLError(f"ambiguous numeric host: {host!r}")
    nums: list[int] = []
    for p in parts:
        try:
            if p[:2].lower() == "0x":
                nums.append(int(p[2:] or "0", 16))
            elif len(p) > 1 and p[0] == "0":
                nums.append(int(p, 8))
            else:
                nums.append(int(p, 10))
        except ValueError:
            raise BlockedURLError(f"ambiguous numeric host: {host!r}") from None
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(nums)):
        raise BlockedURLError(f"numeric host out of range: {host!r}")
    value = last
    for i, n in enumerate(head):
        value += n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def _host_ip(host: str) -> IPAddress | None:
    if "%" in host:
        raise BlockedURLError("IPv6 zone ids are not allowed")
    if ":" in host:
        try:
            return ipaddress.IPv6Address(host)
        except ValueError:
            raise BlockedURLError(f"invalid IPv6 literal: {host!r}") from None
    return parse_ipv4_legacy(host)


def _name_blocked(name: str) -> bool:
    return name in _BLOCKED_NAMES or name.endswith(_BLOCKED_SUFFIXES)


@dataclass(frozen=True)
class AllowList:
    names: frozenset[str]
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]

    @classmethod
    def build(cls, entries: Iterable[str]) -> AllowList:
        if isinstance(entries, str):
            entries = [entries]
        names: set[str] = set()
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in entries:
            entry = raw.strip().lower()
            if entry.startswith("[") and entry.endswith("]"):
                entry = entry[1:-1]
            try:
                nets.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                names.add(entry.rstrip("."))
        return cls(frozenset(names), tuple(nets))

    def has_name(self, name: str) -> bool:
        return name in self.names

    def has_ip(self, ip: IPAddress) -> bool:
        return any(ip.version == n.version and ip in n for n in self.networks)


@dataclass(frozen=True)
class Target:
    """A checked destination. Connect to `ip`, send `host` in the Host header and SNI."""

    url: str
    scheme: str
    host: str
    port: int
    ip: str
    path: str

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)


def default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in seen:
            seen.append(addr)
    return seen


def _resolve(resolver: Resolver, host: str, port: int, timeout: float | None) -> list[str]:
    if timeout is None:
        return list(resolver(host, port))
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        return list(pool.submit(resolver, host, port).result(timeout=timeout))
    except _FutureTimeout:
        raise FetchTimeoutError(f"DNS resolution for {host} timed out") from None
    finally:
        pool.shutdown(wait=False)


def check_url(
    url: str,
    *,
    allow_hosts: Iterable[str] = (),
    allowed_schemes: Iterable[str] = ("http", "https"),
    resolver: Resolver | None = None,
    timeout: float | None = None,
) -> Target:
    """Validate a URL and pick the one address to connect to.

    Raises BlockedURLError for a bad URL and BlockedAddressError for a bad
    destination. Every resolved address must be allowed, not just the first.
    """
    if not isinstance(url, str):
        raise TypeError("url must be a str")
    if _BAD_URL_CHARS.search(url):
        raise BlockedURLError("URL contains a backslash, whitespace or control character")
    schemes = {s.lower() for s in allowed_schemes}
    lead = _SCHEME.match(url)
    if lead and lead.group(1).lower() not in schemes:
        raise BlockedURLError(f"scheme {lead.group(1).lower()!r} is not allowed")
    if not _AUTHORITY.match(url):
        raise BlockedURLError("URL must have the form scheme://host/...")
    try:
        parts = urlsplit(url)
        port_value = parts.port
    except ValueError as exc:
        raise BlockedURLError(f"malformed URL: {exc}") from None
    scheme = parts.scheme.lower()
    if scheme not in schemes:
        raise BlockedURLError(f"scheme {scheme!r} is not allowed")
    if "@" in parts.netloc:
        raise BlockedURLError("credentials in the URL are not allowed")
    host = parts.hostname
    if not host:
        raise BlockedURLError("URL has no host")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise BlockedURLError(f"invalid hostname: {host!r}") from None
    port = port_value if port_value is not None else (443 if scheme == "https" else 80)
    if port == 0:
        raise BlockedURLError("port 0 is not allowed")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    allow = allow_hosts if isinstance(allow_hosts, AllowList) else AllowList.build(allow_hosts)
    literal = _host_ip(host)
    if literal is not None:
        if not allow.has_ip(literal):
            reason = blocked_reason(literal)
            if reason:
                raise BlockedAddressError(host, str(literal), reason)
        return Target(url, scheme, str(literal), port, str(literal), path)

    name = host.rstrip(".")
    if not name:
        raise BlockedURLError("URL has no host")
    name_allowed = allow.has_name(name)
    if not name_allowed and _name_blocked(name):
        raise BlockedAddressError(name, None, "blocked hostname")
    try:
        found = _resolve(resolver or default_resolver, name, port, timeout)
    except FetchError:
        raise
    except OSError as exc:
        raise FetchError(f"could not resolve {name}: {exc}") from None
    if not found:
        raise FetchError(f"could not resolve {name}")
    addrs: list[IPAddress] = []
    for raw in found:
        try:
            addrs.append(_as_ip(raw.split("%", 1)[0]))
        except ValueError:
            raise BlockedAddressError(name, str(raw), "resolver returned an invalid address") from None
    if not name_allowed:
        for addr in addrs:
            if allow.has_ip(addr):
                continue
            reason = blocked_reason(addr)
            if reason:
                raise BlockedAddressError(name, str(addr), reason)
    return Target(url, scheme, name, port, str(addrs[0]), path)
