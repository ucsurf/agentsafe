import assert from "node:assert/strict";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { OriginHostPolicy, checkOriginHost, localhostPolicy, originHostMiddleware } from "../src/index.js";
import { CASES } from "./helpers.js";

for (const c of CASES.origin) {
  test(`origin: ${c.name}`, () => {
    const r = checkOriginHost(c.headers, {
      allowedHosts: c.policy.allowed_hosts,
      ...(c.policy.allowed_origins ? { allowedOrigins: c.policy.allowed_origins } : {}),
      ...(c.policy.allow_missing_origin !== undefined ? { allowMissingOrigin: c.policy.allow_missing_origin } : {}),
    });
    assert.equal(r.status, c.status, r.reason);
    assert.equal(r.ok, c.status === 200);
  });
}

test("duplicate Host is rejected", () => {
  const r = checkOriginHost([["host", "localhost:8000"], ["host", "evil.example"]], { allowedHosts: ["localhost:8000"] });
  assert.equal(r.status, 400);
});

test("web Headers object is accepted", () => {
  const h = new Headers({ host: "localhost:8000", origin: "http://localhost:8000" });
  assert.ok(checkOriginHost(h, { allowedHosts: ["localhost:8000"] }).ok);
});

test("empty allowlist and wildcard origins are refused", () => {
  assert.throws(() => new OriginHostPolicy({ allowedHosts: [] }), TypeError);
  assert.throws(() => new OriginHostPolicy({ allowedHosts: ["localhost"], allowedOrigins: ["*"] }), TypeError);
});

test("localhostPolicy", () => {
  const p = localhostPolicy(3000);
  assert.ok(p.check({ host: "127.0.0.1:3000", origin: "http://localhost:3000" }).ok);
  assert.ok(p.check({ host: "[::1]:3000" }).ok);
  assert.ok(!p.check({ host: "0.0.0.0:3000" }).ok);
});

function rawRequest(port: number, headers: string[]): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method: "POST", path: "/mcp", setHost: false });
    for (let i = 0; i < headers.length; i += 2) req.setHeader(headers[i] as string, headers[i + 1] as string);
    req.on("response", (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on("error", reject);
    req.end();
  });
}

test("node:http middleware blocks DNS rebinding (GHSA-w48q-cv73-mx4w / CVE-2025-66414)", async () => {
  const guard = originHostMiddleware({ allowedHosts: ["localhost:8000", "127.0.0.1:8000"] });
  const srv = http.createServer((req, res) => {
    if (!guard(req, res)) return;
    res.end("ok");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as AddressInfo).port;
  try {
    assert.equal(await rawRequest(port, ["host", "localhost:8000"]), 200);
    assert.equal(await rawRequest(port, ["host", "attacker.example:8000", "origin", "http://attacker.example:8000"]), 403);
    assert.equal(await rawRequest(port, ["host", "localhost:8000", "origin", "http://evil.example"]), 403);
  } finally {
    srv.closeAllConnections();
    await new Promise<void>((r) => srv.close(() => r()));
  }
});

test("express-style next() is called on success only", () => {
  const guard = originHostMiddleware(localhostPolicy(8000));
  let nexted = 0;
  const fakeRes = { statusCode: 0, setHeader() {}, end() {} } as unknown as http.ServerResponse;
  const ok = { rawHeaders: ["Host", "localhost:8000"] } as unknown as http.IncomingMessage;
  const bad = { rawHeaders: ["Host", "evil.example"] } as unknown as http.IncomingMessage;
  assert.equal(guard(ok, fakeRes, () => nexted++), true);
  assert.equal(guard(bad, fakeRes, () => nexted++), false);
  assert.equal(nexted, 1);
  assert.equal(fakeRes.statusCode, 403);
});
