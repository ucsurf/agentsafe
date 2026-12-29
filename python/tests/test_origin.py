from __future__ import annotations

import asyncio

import pytest

from agentsafe import (
    OriginHostMiddleware,
    OriginHostPolicy,
    check_origin_host,
    localhost_policy,
)
from conftest import CASES


@pytest.mark.parametrize("case", CASES["origin"], ids=lambda c: c["name"])
def test_origin_cases(case):
    pol = case["policy"]
    result = check_origin_host(
        case["headers"],
        pol["allowed_hosts"],
        pol.get("allowed_origins"),
        allow_missing_origin=pol.get("allow_missing_origin", True),
    )
    assert result.status == case["status"], result.reason
    assert result.ok is (case["status"] == 200)


def test_duplicate_host_rejected():
    result = check_origin_host([("host", "localhost:8000"), ("host", "evil.example")], ["localhost:8000"])
    assert result.status == 400


def test_bytes_headers_from_asgi():
    result = check_origin_host([(b"host", b"localhost:8000")], ["localhost:8000"])
    assert result.ok


def test_empty_allowlist_and_wildcards_refused():
    with pytest.raises(ValueError):
        OriginHostPolicy([])
    with pytest.raises(ValueError):
        OriginHostPolicy(["localhost"], ["*"])


def test_localhost_policy():
    pol = localhost_policy(3000)
    assert pol.check({"host": "127.0.0.1:3000", "origin": "http://localhost:3000"}).ok
    assert pol.check({"host": "[::1]:3000"}).ok
    assert not pol.check({"host": "0.0.0.0:3000"}).ok


def _run(app, headers, kind="http"):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(msg):
        sent.append(msg)

    scope = {"type": kind, "headers": headers, "path": "/mcp"}
    asyncio.run(app(scope, receive, send))
    return sent


async def _inner(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def test_asgi_middleware_blocks_rebinding():
    # GHSA-9h52-p55h-vw2f / CVE-2025-66416: the Python MCP SDK did not turn on
    # DNS rebinding protection by default for HTTP servers.
    app = OriginHostMiddleware(_inner, localhost_policy(8000))
    sent = _run(app, [(b"host", b"attacker.example:8000"), (b"origin", b"http://attacker.example:8000")])
    assert sent[0]["status"] == 403
    sent = _run(app, [(b"host", b"localhost:8000")])
    assert sent[0]["status"] == 200


def test_asgi_middleware_websocket_closed():
    app = OriginHostMiddleware(_inner, allowed_hosts=["localhost:8000"])
    sent = _run(app, [(b"host", b"evil.example")], kind="websocket")
    assert sent == [{"type": "websocket.close", "code": 1008}]


def test_asgi_middleware_passes_lifespan():
    seen = []

    async def inner(scope, receive, send):
        seen.append(scope["type"])

    app = OriginHostMiddleware(inner, allowed_hosts=["localhost"])
    asyncio.run(app({"type": "lifespan"}, None, None))
    assert seen == ["lifespan"]


def test_starlette_integration():
    starlette = pytest.importorskip("starlette")
    pytest.importorskip("httpx")
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient

    assert starlette
    app = Starlette(routes=[Route("/mcp", lambda r: PlainTextResponse("ok"), methods=["POST"])])
    app.add_middleware(OriginHostMiddleware, policy=localhost_policy(8000))
    client = TestClient(app, base_url="http://localhost:8000")
    assert client.post("/mcp").status_code == 200
    assert client.post("/mcp", headers={"origin": "http://evil.example"}).status_code == 403
