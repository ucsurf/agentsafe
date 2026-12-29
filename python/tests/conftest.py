from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

CASES = json.loads((Path(__file__).resolve().parents[2] / "testdata" / "cases.json").read_text())


def fake_resolver(table=None):
    table = CASES["resolver"] if table is None else table
    calls: list[str] = []

    def resolve(host: str, port: int) -> list[str]:
        calls.append(host)
        if host not in table:
            raise OSError(f"no such host in test table: {host}")
        return list(table[host])

    resolve.calls = calls  # type: ignore[attr-defined]
    return resolve


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        if not any(k.lower() in ("content-length", "transfer-encoding") for k, _ in headers):
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/ok":
            self._send(200, b"hello", [("Content-Type", "text/plain")])
        elif url.path == "/redirect":
            status = int(q.get("status", ["302"])[0])
            self._send(status, b"", [("Location", q["to"][0])])
        elif url.path == "/loop":
            self._send(302, b"", [("Location", "/loop")])
        elif url.path == "/echo":
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            data = {
                "method": self.command,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body.decode(),
            }
            self._send(200, json.dumps(data).encode(), [("Content-Type", "application/json")])
        elif url.path == "/big-chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            chunk = b"a" * 65536
            try:
                for _ in range(40):
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.write(b"0\r\n\r\n")
            except OSError:
                pass
        elif url.path == "/big-nolength":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                for _ in range(40):
                    self.wfile.write(b"b" * 65536)
            except OSError:
                pass
            self.close_connection = True
        elif url.path == "/big-declared":
            self._send(200, b"", [("Content-Length", str(50 * 1024 * 1024))])
        elif url.path == "/lying-length":
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.end_headers()
            try:
                self.wfile.write(b"x" * 100000)
            except OSError:
                pass
            self.close_connection = True
        elif url.path == "/slow":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for _ in range(50):
                    self.wfile.write(b"1\r\nx\r\n")
                    self.wfile.flush()
                    time.sleep(0.1)
                self.wfile.write(b"0\r\n\r\n")
            except OSError:
                pass
        else:
            self._send(404, b"not found")


@pytest.fixture
def server():
    servers = []

    def start():
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}"

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()
