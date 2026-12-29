import assert from "node:assert/strict";
import { test } from "node:test";
import { BlockedAddressError, BlockedURLError, blockedReason, checkUrl, isBlockedIp } from "../src/index.js";
import { CASES, fakeResolver } from "./helpers.js";

const ERRORS = { BlockedAddressError, BlockedURLError } as const;

for (const c of CASES.ip) {
  test(`ip ${c.ip} blocked=${c.blocked}`, () => {
    assert.equal(isBlockedIp(c.ip), c.blocked, String(blockedReason(c.ip)));
  });
}

for (const c of CASES.url) {
  test(`url ${c.url} -> ${c.error ?? "ok"}`, async () => {
    const resolver = fakeResolver();
    if (c.error === null) {
      const t = await checkUrl(c.url, { resolver });
      assert.equal(t.ip, c.ip);
    } else {
      await assert.rejects(checkUrl(c.url, { resolver }), ERRORS[c.error as keyof typeof ERRORS]);
    }
  });
}

test("metadata reason is specific", () => {
  assert.equal(blockedReason("169.254.169.254"), "cloud metadata");
  assert.match(String(blockedReason("64:ff9b::a9fe:a9fe")), /NAT64/);
});

test("blockedReason rejects garbage", () => {
  assert.throws(() => blockedReason("not-an-ip"), TypeError);
});

test("resolver is called once and the first address is pinned", async () => {
  const resolver = fakeResolver({ "two.test": ["93.184.215.14", "93.184.215.15"] });
  const t = await checkUrl("https://two.test/x", { resolver });
  assert.deepEqual(resolver.calls, ["two.test"]);
  assert.equal(t.ip, "93.184.215.14");
  assert.equal(t.host, "two.test");
  assert.equal(t.port, 443);
});

test("allowHosts by CIDR and by name", async () => {
  const resolver = fakeResolver({ "dev.test": ["127.0.0.1"] });
  await assert.rejects(checkUrl("http://dev.test/", { resolver }), BlockedAddressError);
  assert.equal((await checkUrl("http://dev.test/", { resolver, allowHosts: ["127.0.0.0/8"] })).ip, "127.0.0.1");
  assert.equal((await checkUrl("http://dev.test/", { resolver, allowHosts: ["dev.test"] })).ip, "127.0.0.1");
});

test("allowHosts does not widen to other ranges", async () => {
  await assert.rejects(checkUrl("http://10.0.0.1/", { allowHosts: ["127.0.0.1"] }), BlockedAddressError);
});

test("custom scheme allowlist", async () => {
  await assert.rejects(checkUrl("http://example.com/", { allowedSchemes: ["https"], resolver: fakeResolver() }), BlockedURLError);
});

test("BlockedAddressError carries the address and reason", async () => {
  try {
    await checkUrl("http://rebind.test/", { resolver: fakeResolver() });
    assert.fail("expected an error");
  } catch (e) {
    if (!(e instanceof BlockedAddressError)) throw e;
    assert.equal(e.address, "10.0.0.5");
    assert.equal(e.reason, "private");
  }
});
