"""safe_fetch: an HTTP client for tools that fetch URLs chosen by a model or a user."""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from .errors import (
    BlockedURLError,
    FetchError,
    FetchTimeoutError,
    ResponseTooLargeError,
    TooManyRedirectsError,
)
from .netguard import AllowList, Resolver, Target, _host_ip, check_url

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
_FORBIDDEN_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection"})
_CHUNK = 64 * 1024


@dataclass(frozen=True)
class FetchResponse:
    status: int
    url: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    address: str
    redirects: tuple[str, ...] = field(default_factory=tuple)

    def header(self, name: str) -> str | None:
        lname = name.lower()
        for k, v in self.headers:
            if k.lower() == lname:
                return v
        return None

    def text(self, encoding: str = "utf-8", errors: str = "replace") -> str:
        return self.body.decode(encoding, errors)

    def json(self) -> Any:
        return json.loads(self.body)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, target: Target, timeout: float) -> None:
        super().__init__(target.host, target.port, timeout=timeout)
        self._pinned_ip = target.ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, target: Target, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(target.host, target.port, timeout=timeout, context=context)
        self._pinned_ip = target.ip
        self._tls_context = context
        self._sni = target.host

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._tls_context.wrap_socket(raw, server_hostname=self._sni)
        except BaseException:
            raw.close()
            raise


def _clean_headers(headers: Mapping[str, str] | Iterable[tuple[str, str]] | None) -> list[tuple[str, str]]:
    if headers is None:
        return []
    items = headers.items() if isinstance(headers, Mapping) else headers
    out: list[tuple[str, str]] = []
    for name, value in items:
        name, value = str(name), str(value)
        if any(c in name + value for c in "\r\n\x00"):
            raise ValueError(f"header {name!r} contains CR, LF or NUL")
        if name.lower() in _FORBIDDEN_HEADERS:
            raise ValueError(f"header {name!r} is set by safe_fetch and cannot be overridden")
        out.append((name, value))
    return out


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise FetchTimeoutError("request timed out")
    return left


def _one_request(
    target: Target,
    method: str,
    headers: list[tuple[str, str]],
    body: bytes | None,
    deadline: float,
    max_bytes: int,
    context: ssl.SSLContext,
) -> tuple[int, tuple[tuple[str, str], ...], bytes]:
    timeout = _remaining(deadline)
    conn: http.client.HTTPConnection
    if target.scheme == "https":
        conn = _PinnedHTTPSConnection(target, timeout, context)
    else:
        conn = _PinnedHTTPConnection(target, timeout)
    expired = threading.Event()

    def _kill() -> None:
        expired.set()
        sock = conn.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    timer = threading.Timer(timeout, _kill)
    timer.daemon = True
    timer.start()
    try:
        conn.putrequest(method, target.path, skip_accept_encoding=True)
        names = {n.lower() for n, _ in headers}
        if "accept-encoding" not in names:
            conn.putheader("Accept-Encoding", "identity")
        if "user-agent" not in names:
            conn.putheader("User-Agent", "agentsafe")
        for name, value in headers:
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        status = resp.status
        resp_headers = tuple(resp.getheaders())
        if status in REDIRECT_STATUSES or method == "HEAD":
            return status, resp_headers, b""
        declared = resp.getheader("Content-Length")
        if declared is not None and declared.strip().isdigit() and int(declared) > max_bytes:
            raise ResponseTooLargeError(f"Content-Length {declared} is over max_bytes={max_bytes}")
        chunks: list[bytes] = []
        total = 0
        while True:
            if conn.sock is not None:
                conn.sock.settimeout(_remaining(deadline))
            chunk = resp.read1(_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ResponseTooLargeError(f"response body is over max_bytes={max_bytes}")
            chunks.append(chunk)
        return status, resp_headers, b"".join(chunks)
    except TimeoutError:
        raise FetchTimeoutError("request timed out") from None
    except (OSError, http.client.HTTPException) as exc:
        if expired.is_set():
            raise FetchTimeoutError("request timed out") from None
        raise FetchError(f"request to {target.host} failed: {exc}") from exc
    finally:
        timer.cancel()
        conn.close()


def safe_fetch(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | Iterable[tuple[str, str]] | None = None,
    body: bytes | str | None = None,
    timeout: float = 10.0,
    max_bytes: int = 10 * 1024 * 1024,
    max_redirects: int = 5,
    allow_hosts: Iterable[str] = (),
    allowed_schemes: Iterable[str] = ("http", "https"),
    allow_https_downgrade: bool = False,
    resolver: Resolver | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> FetchResponse:
    """Fetch a URL without letting it reach internal addresses.

    DNS is resolved once per hop and the connection goes to that address, so a
    second lookup cannot return something else. Redirects are followed by hand
    and every hop is checked again. `timeout` covers the whole call, redirects
    included. `allow_hosts` takes hostnames, IPs or CIDRs that skip the
    address checks; use it for local development and tests only.
    """
    method = method.upper()
    if not method.isalpha():
        raise ValueError("invalid HTTP method")
    if max_redirects < 0 or max_bytes < 0 or timeout <= 0:
        raise ValueError("max_redirects and max_bytes must be >= 0 and timeout > 0")
    deadline = time.monotonic() + timeout
    allow = AllowList.build(allow_hosts)
    schemes = tuple(allowed_schemes)
    hdrs = _clean_headers(headers)
    data = body.encode("utf-8") if isinstance(body, str) else body
    context = ssl_context or ssl.create_default_context()
    redirects: list[str] = []
    current = url
    hop = 0
    while True:
        target = check_url(
            current,
            allow_hosts=allow,
            allowed_schemes=schemes,
            resolver=resolver,
            timeout=_remaining(deadline),
        )
        status, resp_headers, payload = _one_request(target, method, hdrs, data, deadline, max_bytes, context)
        location = next((v for k, v in resp_headers if k.lower() == "location"), None)
        if status not in REDIRECT_STATUSES or location is None:
            return FetchResponse(status, current, resp_headers, payload, target.ip, tuple(redirects))
        if hop >= max_redirects:
            raise TooManyRedirectsError(f"more than {max_redirects} redirects")
        hop += 1
        nxt = urljoin(current, location.strip())
        nxt_scheme = nxt.split(":", 1)[0].lower()
        if target.scheme == "https" and nxt_scheme == "http" and not allow_https_downgrade:
            raise BlockedURLError("redirect from https to http is not allowed")
        if _origin_of(nxt) != target.origin:
            hdrs = [(k, v) for k, v in hdrs if k.lower() not in SENSITIVE_HEADERS]
        if status == 303 or (status in (301, 302) and method == "POST"):
            method = "HEAD" if method == "HEAD" else "GET"
            data = None
            hdrs = [(k, v) for k, v in hdrs if k.lower() != "content-type"]
        redirects.append(nxt)
        current = nxt


def _origin_of(url: str) -> tuple[str, str, int]:
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").rstrip(".")
        port = parts.port or (443 if scheme == "https" else 80)
        literal = _host_ip(host) if host else None
    except (ValueError, BlockedURLError):
        return ("", "", 0)
    return (scheme, str(literal) if literal is not None else host, port)
