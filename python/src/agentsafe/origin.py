"""Origin and Host checks for MCP Streamable HTTP servers.

The MCP transport spec asks servers to validate Origin on every request and to
answer 403 when it is not acceptable, so that a web page cannot use DNS
rebinding to talk to a server on localhost. Checking Host against an allowlist
closes the same hole for clients that send no Origin.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Iterable, Mapping, MutableMapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

HeaderInput = Mapping[str, str] | Iterable[tuple[str | bytes, str | bytes]]

_HOSTNAME = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$")
_V6 = re.compile(r"^\[[0-9a-f:.]+\]$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class OriginHostResult:
    ok: bool
    status: int
    reason: str


def _parse_hostport(value: str) -> tuple[str, int | None, bool] | None:
    """Parse host[:port] or host:* into (host, port, any_port)."""
    if not value.isascii():
        return None
    text = value.strip().lower()
    if not text:
        return None
    any_port = False
    port: int | None = None
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return None
        host, rest = text[: end + 1], text[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                return None
            rest = rest[1:]
        else:
            rest = None  # type: ignore[assignment]
        if not _V6.match(host):
            return None
    else:
        host, sep, rest_s = text.partition(":")
        rest = rest_s if sep else None  # type: ignore[assignment]
        if not _HOSTNAME.match(host):
            return None
        host = host.rstrip(".")
    if rest is not None:
        if rest == "*":
            any_port = True
        elif rest.isdigit() and 0 < int(rest) < 65536 and rest.isascii():
            port = int(rest)
        else:
            return None
    return host, port, any_port


def _parse_origin(value: str) -> tuple[str, str, int] | None:
    if not value.isascii():
        return None
    text = value.strip().lower()
    if text == "null":
        return None
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or parts.path or parts.query or parts.fragment:
        return None
    if "@" in parts.netloc or not parts.netloc:
        return None
    hp = _parse_hostport(parts.netloc)
    if hp is None or hp[2]:
        return None
    return parts.scheme, hp[0], port if port is not None else _DEFAULT_PORTS[parts.scheme]


def _collect(headers: HeaderInput) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    items = headers.items() if isinstance(headers, Mapping) else headers
    for name, value in items:
        n = name.decode("latin-1") if isinstance(name, bytes) else str(name)
        v = value.decode("latin-1") if isinstance(value, bytes) else str(value)
        out.setdefault(n.lower(), []).append(v)
    return out


class OriginHostPolicy:
    """A parsed allowlist. Build it once and call check() per request."""

    def __init__(
        self,
        allowed_hosts: Iterable[str],
        allowed_origins: Iterable[str] | None = None,
        *,
        allow_missing_origin: bool = True,
    ) -> None:
        if isinstance(allowed_hosts, str):
            allowed_hosts = [allowed_hosts]
        hosts = []
        for entry in allowed_hosts:
            parsed = _parse_hostport(entry)
            if parsed is None:
                raise ValueError(f"invalid allowed host: {entry!r}")
            hosts.append(parsed)
        if not hosts:
            raise ValueError("allowed_hosts must not be empty")
        self._hosts = tuple(hosts)
        self._origins: tuple[tuple[str, str, int], ...] | None = None
        if allowed_origins is not None:
            if isinstance(allowed_origins, str):
                allowed_origins = [allowed_origins]
            origins = []
            for entry in allowed_origins:
                parsed_o = _parse_origin(entry)
                if parsed_o is None:
                    raise ValueError(f"invalid allowed origin: {entry!r} (wildcards are not supported)")
                origins.append(parsed_o)
            self._origins = tuple(origins)
        self.allow_missing_origin = allow_missing_origin

    def _host_ok(self, host: str, port: int | None) -> bool:
        for h, p, any_port in self._hosts:
            if h != host:
                continue
            if p is None or any_port or p == port:
                return True
        return False

    def check(self, headers: HeaderInput) -> OriginHostResult:
        values = _collect(headers)
        hosts = values.get("host", [])
        if len(hosts) != 1:
            return OriginHostResult(False, 400, "missing or duplicate Host header")
        parsed = _parse_hostport(hosts[0])
        if parsed is None or parsed[2]:
            return OriginHostResult(False, 400, "malformed Host header")
        if not self._host_ok(parsed[0], parsed[1]):
            return OriginHostResult(False, 403, "Host not allowed")
        origins = values.get("origin", [])
        if not origins:
            if self.allow_missing_origin:
                return OriginHostResult(True, 200, "ok")
            return OriginHostResult(False, 403, "Origin header required")
        if len(origins) != 1:
            return OriginHostResult(False, 403, "duplicate Origin header")
        origin = _parse_origin(origins[0])
        if origin is None:
            return OriginHostResult(False, 403, "Origin not allowed")
        if self._origins is None:
            ok = self._host_ok(origin[1], origin[2])
        else:
            ok = origin in self._origins
        if not ok:
            return OriginHostResult(False, 403, "Origin not allowed")
        return OriginHostResult(True, 200, "ok")


def check_origin_host(
    headers: HeaderInput,
    allowed_hosts: Iterable[str],
    allowed_origins: Iterable[str] | None = None,
    *,
    allow_missing_origin: bool = True,
) -> OriginHostResult:
    """Check one request's Host and Origin headers.

    allowed_hosts entries look like "localhost:8000", "localhost:*" or
    "localhost" (any port). With allowed_origins=None an Origin is accepted
    when its host and port are in allowed_hosts. Status is 400 for a missing
    or malformed Host and 403 for anything not allowed.
    """
    policy = OriginHostPolicy(allowed_hosts, allowed_origins, allow_missing_origin=allow_missing_origin)
    return policy.check(headers)


def localhost_policy(port: int, *, allow_missing_origin: bool = True) -> OriginHostPolicy:
    """Policy for a server bound to loopback on one port."""
    hosts = [f"localhost:{port}", f"127.0.0.1:{port}", f"[::1]:{port}"]
    return OriginHostPolicy(hosts, allow_missing_origin=allow_missing_origin)


Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class OriginHostMiddleware:
    """ASGI middleware. Works with Starlette, FastAPI and FastMCP's ASGI app.

    app.add_middleware(OriginHostMiddleware, policy=localhost_policy(8000))
    """

    def __init__(
        self,
        app: ASGIApp,
        policy: OriginHostPolicy | None = None,
        *,
        allowed_hosts: Iterable[str] | None = None,
        allowed_origins: Iterable[str] | None = None,
        allow_missing_origin: bool = True,
    ) -> None:
        if policy is None:
            if allowed_hosts is None:
                raise ValueError("pass policy= or allowed_hosts=")
            policy = OriginHostPolicy(
                allowed_hosts, allowed_origins, allow_missing_origin=allow_missing_origin
            )
        self.app = app
        self.policy = policy

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        result = self.policy.check(scope.get("headers") or [])
        if result.ok:
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        body = (result.reason + "\n").encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": result.status,
                "headers": [
                    (b"content-type", b"text/plain; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
