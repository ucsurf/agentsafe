import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import {
  BlockedAddressError,
  BlockedURLError,
  FetchError,
  FetchTimeoutError,
  ResponseTooLargeError,
  TooManyRedirectsError,
  safeFetch,
} from "../src/index.js";
import { fakeResolver, startServer } from "./helpers.js";

const LOCAL = ["127.0.0.1"];
let A: Awaited<ReturnType<typeof startServer>>;
let B: Awaited<ReturnType<typeof startServer>>;
before(async () => {
  A = await startServer();
  B = await startServer();
});
after(async () => {
  await A.close();
  await B.close();
});
const q = encodeURIComponent;

test("plain GET", async () => {
  const r = await safeFetch(A.base + "/ok", { allowHosts: LOCAL });
  assert.equal(r.status, 200);
  assert.equal(r.text(), "hello");
  assert.equal(r.header("content-type"), "text/plain");
  assert.equal(r.address, "127.0.0.1");
});

test("loopback blocked without an allowlist", async () => {
  await assert.rejects(safeFetch(A.base + "/ok"), BlockedAddressError);
});

test("redirect to cloud metadata is blocked (GHSA-8fxj-2g9q-8fjw class)", async () => {
  await assert.rejects(
    safeFetch(A.base + "/redirect?to=" + q("http://169.254.169.254/latest/meta-data/"), { allowHosts: LOCAL }),
    BlockedAddressError,
  );
});

test("redirect to IPv4-mapped IPv6 is blocked (GHSA-2p57-rm9w-gvfp class)", async () => {
  await assert.rejects(safeFetch(A.base + "/redirect?to=" + q("http://[::ffff:10.0.0.1]/"), { allowHosts: LOCAL }), BlockedAddressError);
});

test("redirect to a decimal IP is blocked (GHSA-78xj-cgh5-2h22 class)", async () => {
  await assert.rejects(safeFetch(A.base + "/redirect?to=" + q("http://2852039166/"), { allowHosts: LOCAL }), BlockedAddressError);
});

test("cross-protocol redirect is blocked (GHSA-p8p7-x288-28g6)", async () => {
  await assert.rejects(safeFetch(A.base + "/redirect?to=" + q("file:///etc/passwd"), { allowHosts: LOCAL }), BlockedURLError);
});

test("redirect loop is capped", async () => {
  await assert.rejects(safeFetch(A.base + "/loop", { allowHosts: LOCAL, maxRedirects: 3 }), TooManyRedirectsError);
});

test("same-origin redirect is followed", async () => {
  const r = await safeFetch(A.base + "/redirect?to=/ok", { allowHosts: LOCAL });
  assert.equal(r.text(), "hello");
  assert.deepEqual(r.redirects, [A.base + "/ok"]);
});

test("cross-origin redirect strips credentials (GHSA-74fj-2j2h-c42q, GHSA-pw2r-vq6v-hr8c)", async () => {
  const r = await safeFetch(A.base + "/redirect?to=" + q(B.base + "/echo"), {
    allowHosts: LOCAL,
    headers: { Authorization: "Bearer test-not-a-real-token", Cookie: "sid=fake", "X-Keep": "1" },
  });
  const seen = (r.json() as { headers: Record<string, string> }).headers;
  assert.equal(seen.authorization, undefined);
  assert.equal(seen.cookie, undefined);
  assert.equal(seen["x-keep"], "1");
});

test("same-origin redirect keeps credentials", async () => {
  const r = await safeFetch(A.base + "/redirect?to=/echo", { allowHosts: LOCAL, headers: { Authorization: "Bearer fake" } });
  assert.equal((r.json() as { headers: Record<string, string> }).headers.authorization, "Bearer fake");
});

test("303 turns POST into GET", async () => {
  const r = await safeFetch(A.base + "/redirect?status=303&to=/echo", {
    allowHosts: LOCAL,
    method: "POST",
    body: "x=1",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
  });
  const d = r.json() as { method: string; body: string };
  assert.equal(d.method, "GET");
  assert.equal(d.body, "");
});

test("307 keeps method and body", async () => {
  const r = await safeFetch(A.base + "/redirect?status=307&to=/echo", { allowHosts: LOCAL, method: "POST", body: "x=1" });
  const d = r.json() as { method: string; body: string };
  assert.equal(d.method, "POST");
  assert.equal(d.body, "x=1");
});

test("body cap without Content-Length (chunked)", async () => {
  await assert.rejects(safeFetch(A.base + "/big-chunked", { allowHosts: LOCAL, maxBytes: 100_000 }), ResponseTooLargeError);
});

test("body cap with a large declared Content-Length", async () => {
  await assert.rejects(safeFetch(A.base + "/big-declared", { allowHosts: LOCAL, maxBytes: 100_000 }), ResponseTooLargeError);
});

test("lying Content-Length never yields more than the cap", async () => {
  // Node's parser stops at the declared length; extra bytes may surface as a
  // FetchError afterwards. Either way no more than the cap is returned.
  try {
    const r = await safeFetch(A.base + "/lying-length", { allowHosts: LOCAL, maxBytes: 1000 });
    assert.ok(r.body.byteLength <= 1000);
  } catch (e) {
    if (!(e instanceof FetchError)) throw e;
  }
});

test("total timeout beats a slow drip", async () => {
  const start = Date.now();
  await assert.rejects(safeFetch(A.base + "/slow", { allowHosts: LOCAL, timeoutMs: 600 }), FetchTimeoutError);
  assert.ok(Date.now() - start < 2500);
});

test("DNS answer is pinned: one lookup, socket goes to that address", async () => {
  const answers = [["127.0.0.1"], ["10.0.0.9"]];
  const calls: string[] = [];
  const r = await safeFetch(`http://app.test:${A.port}/echo`, {
    allowHosts: ["127.0.0.1/32"],
    resolver: (h) => {
      calls.push(h);
      return answers.shift() ?? [];
    },
  });
  assert.deepEqual(calls, ["app.test"]);
  assert.equal(r.address, "127.0.0.1");
  assert.equal((r.json() as { headers: Record<string, string> }).headers.host, `app.test:${A.port}`);
});

test("redirect hop to a name that resolves privately is blocked", async () => {
  const table = { "app.test": ["127.0.0.1"], "evil.test": ["10.0.0.9"] };
  const url = `http://app.test:${A.port}/redirect?to=` + q(`http://evil.test:${A.port}/ok`);
  await assert.rejects(safeFetch(url, { resolver: fakeResolver(table), allowHosts: ["127.0.0.1/32"] }), BlockedAddressError);
});

test("header injection and Host override are rejected", async () => {
  await assert.rejects(safeFetch("http://example.com/", { headers: { Host: "evil" }, resolver: fakeResolver() }), TypeError);
  await assert.rejects(
    safeFetch("http://example.com/", { headers: { "X-A": "a\r\nX-B: b" }, resolver: fakeResolver() }),
    TypeError,
  );
});

test("userinfo is rejected", async () => {
  await assert.rejects(safeFetch("http://user:pass@example.com/", { resolver: fakeResolver() }), BlockedURLError);
});

test("https: pinned IP still verifies the hostname", async (t) => {
  const { execFileSync } = await import("node:child_process");
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const https = await import("node:https");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentsafe-tls-"));
  try {
    try {
      execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", path.join(dir, "key.pem"),
        "-out", path.join(dir, "cert.pem"), "-days", "1", "-subj", "/CN=app.test", "-addext", "subjectAltName=DNS:app.test"],
        { stdio: "ignore" });
    } catch {
      t.skip("openssl not available");
      return;
    }
    const cert = fs.readFileSync(path.join(dir, "cert.pem"));
    const srv = https.createServer({ key: fs.readFileSync(path.join(dir, "key.pem")), cert }, (_req, res) => res.end("hello"));
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const port = (srv.address() as { port: number }).port;
    try {
      const resolver = fakeResolver({ "app.test": ["127.0.0.1"], "other.test": ["127.0.0.1"] });
      const r = await safeFetch(`https://app.test:${port}/ok`, { resolver, allowHosts: LOCAL, ca: cert });
      assert.equal(r.text(), "hello");
      await assert.rejects(safeFetch(`https://other.test:${port}/ok`, { resolver, allowHosts: LOCAL, ca: cert }), FetchError);
    } finally {
      srv.closeAllConnections();
      await new Promise<void>((r) => srv.close(() => r()));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
