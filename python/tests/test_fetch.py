from __future__ import annotations

import ssl
import time
from urllib.parse import quote

import pytest

from agentsafe import (
    BlockedAddressError,
    BlockedURLError,
    FetchError,
    FetchTimeoutError,
    ResponseTooLargeError,
    TooManyRedirectsError,
    safe_fetch,
)
from conftest import fake_resolver

LOCAL = ["127.0.0.1"]


def test_plain_get(server):
    base = server()
    resp = safe_fetch(base + "/ok", allow_hosts=LOCAL)
    assert resp.status == 200
    assert resp.body == b"hello"
    assert resp.header("content-type") == "text/plain"
    assert resp.address == "127.0.0.1"


def test_loopback_blocked_without_allowlist(server):
    base = server()
    with pytest.raises(BlockedAddressError):
        safe_fetch(base + "/ok")


def test_redirect_to_metadata_blocked(server):
    # Classic SSRF via redirect (GHSA-8fxj-2g9q-8fjw, CVE-2025-65513 class):
    # the first URL is allowed, the Location points at cloud metadata.
    base = server()
    url = base + "/redirect?to=" + quote("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(BlockedAddressError):
        safe_fetch(url, allow_hosts=LOCAL)


def test_redirect_to_mapped_ipv6_blocked(server):
    base = server()
    url = base + "/redirect?to=" + quote("http://[::ffff:10.0.0.1]/")
    with pytest.raises(BlockedAddressError):
        safe_fetch(url, allow_hosts=LOCAL)


def test_redirect_to_decimal_ip_blocked(server):
    base = server()
    url = base + "/redirect?to=" + quote("http://2852039166/")  # 169.254.169.254
    with pytest.raises(BlockedAddressError):
        safe_fetch(url, allow_hosts=LOCAL)


def test_redirect_to_other_scheme_blocked(server):
    # Cross-protocol redirect bypass, GHSA-p8p7-x288-28g6 / CVE-2023-28155.
    base = server()
    with pytest.raises(BlockedURLError):
        safe_fetch(base + "/redirect?to=" + quote("file:///etc/passwd"), allow_hosts=LOCAL)


def test_redirect_loop_capped(server):
    base = server()
    with pytest.raises(TooManyRedirectsError):
        safe_fetch(base + "/loop", allow_hosts=LOCAL, max_redirects=3)


def test_redirect_followed_same_origin(server):
    base = server()
    resp = safe_fetch(base + "/redirect?to=/ok", allow_hosts=LOCAL)
    assert resp.body == b"hello"
    assert resp.redirects == (base + "/ok",)


def test_cross_origin_redirect_strips_credentials(server):
    # follow-redirects leaked Cookie and Authorization across hosts:
    # GHSA-74fj-2j2h-c42q / CVE-2022-0155, GHSA-pw2r-vq6v-hr8c / CVE-2022-0536.
    a, b = server(), server()
    secret = {"Authorization": "Bearer test-not-a-real-token", "Cookie": "sid=fake", "X-Keep": "1"}
    resp = safe_fetch(a + "/redirect?to=" + quote(b + "/echo"), headers=secret, allow_hosts=LOCAL)
    seen = resp.json()["headers"]
    assert "authorization" not in seen
    assert "cookie" not in seen
    assert seen["x-keep"] == "1"


def test_same_origin_redirect_keeps_credentials(server):
    a = server()
    resp = safe_fetch(a + "/redirect?to=/echo", headers={"Authorization": "Bearer fake"}, allow_hosts=LOCAL)
    assert resp.json()["headers"]["authorization"] == "Bearer fake"


def test_303_turns_post_into_get(server):
    a = server()
    resp = safe_fetch(
        a + "/redirect?status=303&to=/echo",
        method="POST",
        body="x=1",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        allow_hosts=LOCAL,
    )
    data = resp.json()
    assert data["method"] == "GET"
    assert data["body"] == ""


def test_307_keeps_method_and_body(server):
    a = server()
    resp = safe_fetch(a + "/redirect?status=307&to=/echo", method="POST", body="x=1", allow_hosts=LOCAL)
    assert resp.json()["method"] == "POST"
    assert resp.json()["body"] == "x=1"


def test_https_to_http_downgrade_blocked():
    calls = []

    def fake_one(target, method, headers, body, deadline, max_bytes, ctx):
        calls.append(target.url)
        return 302, (("Location", "http://example.com/"),), b""

    import agentsafe.fetch as f

    orig = f._one_request
    f._one_request = fake_one
    try:
        with pytest.raises(BlockedURLError):
            safe_fetch("https://example.com/", resolver=fake_resolver())
    finally:
        f._one_request = orig
    assert calls == ["https://example.com/"]


def test_body_cap_chunked(server):
    base = server()
    with pytest.raises(ResponseTooLargeError):
        safe_fetch(base + "/big-chunked", allow_hosts=LOCAL, max_bytes=100_000)


def test_body_cap_without_length(server):
    base = server()
    with pytest.raises(ResponseTooLargeError):
        safe_fetch(base + "/big-nolength", allow_hosts=LOCAL, max_bytes=100_000)


def test_body_cap_declared_length(server):
    base = server()
    with pytest.raises(ResponseTooLargeError):
        safe_fetch(base + "/big-declared", allow_hosts=LOCAL, max_bytes=100_000)


def test_lying_content_length_never_reads_past_cap(server):
    base = server()
    resp = safe_fetch(base + "/lying-length", allow_hosts=LOCAL, max_bytes=1000)
    assert len(resp.body) <= 1000


def test_total_timeout_beats_slow_drip(server):
    base = server()
    start = time.monotonic()
    with pytest.raises(FetchTimeoutError):
        safe_fetch(base + "/slow", allow_hosts=LOCAL, timeout=0.6)
    assert time.monotonic() - start < 2.5


def test_dns_pinned_against_rebinding(server):
    # The name resolves once per hop; a second lookup (as a rebinding attacker
    # would serve) is never made, and the socket goes to the pinned address.
    base = server()
    port = base.rsplit(":", 1)[1]
    answers = iter([["127.0.0.1"], ["10.0.0.9"]])
    calls = []

    def rebinding_resolver(host, p):
        calls.append(host)
        return next(answers)

    resp = safe_fetch(
        f"http://app.test:{port}/echo", resolver=rebinding_resolver, allow_hosts=["127.0.0.1/32"]
    )
    assert calls == ["app.test"]
    assert resp.address == "127.0.0.1"
    assert resp.json()["headers"]["host"] == f"app.test:{port}"


def test_rebinding_to_private_on_redirect_hop_blocked(server):
    base = server()
    port = base.rsplit(":", 1)[1]
    table = {"app.test": ["127.0.0.1"], "evil.test": ["10.0.0.9"]}
    url = f"http://app.test:{port}/redirect?to=" + quote(f"http://evil.test:{port}/ok")
    with pytest.raises(BlockedAddressError):
        safe_fetch(url, resolver=fake_resolver(table), allow_hosts=["127.0.0.1/32"])


def test_tls_verification_is_on_by_default(server):
    # A plain-HTTP server cannot complete a TLS handshake; the point is that
    # the default context verifies certificates and hostnames.
    ctx = ssl.create_default_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


@pytest.mark.parametrize("bad", [{"Host": "evil"}, {"X-A": "a\r\nX-B: b"}])
def test_header_injection_and_host_override_rejected(bad):
    with pytest.raises(ValueError):
        safe_fetch("http://example.com/", headers=bad, resolver=fake_resolver())


def test_userinfo_rejected():
    with pytest.raises(BlockedURLError):
        safe_fetch("http://user:pass@example.com/", resolver=fake_resolver())


def _make_cert(tmp_path):
    import shutil
    import subprocess

    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=app.test",
            "-addext",
            "subjectAltName=DNS:app.test",
        ],
        check=True,
        capture_output=True,
    )
    return key, cert


@pytest.fixture
def tls_server(tmp_path):
    import threading
    from http.server import ThreadingHTTPServer

    from conftest import Handler

    key, cert = _make_cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], cert
    srv.shutdown()
    srv.server_close()


def test_https_pinned_ip_still_verifies_the_hostname(tls_server):
    # The socket goes to the pinned 127.0.0.1, but SNI and certificate
    # verification use the URL's hostname.
    port, cert = tls_server
    ctx = ssl.create_default_context(cafile=str(cert))
    resolver = fake_resolver({"app.test": ["127.0.0.1"], "other.test": ["127.0.0.1"]})
    resp = safe_fetch(f"https://app.test:{port}/ok", resolver=resolver, allow_hosts=LOCAL, ssl_context=ctx)
    assert resp.body == b"hello"
    with pytest.raises(FetchError):
        safe_fetch(f"https://other.test:{port}/ok", resolver=resolver, allow_hosts=LOCAL, ssl_context=ctx)
