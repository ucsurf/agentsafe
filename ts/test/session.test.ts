import assert from "node:assert/strict";
import { test } from "node:test";
import { InvalidSessionIdError, constantTimeEquals, ensureSessionId, newSessionId, validateSessionId } from "../src/index.js";
import { CASES } from "./helpers.js";

for (const c of CASES.session) {
  test(`session id ${JSON.stringify(c.id.slice(0, 20))} valid=${c.valid}`, () => {
    assert.equal(validateSessionId(c.id), c.valid);
  });
}

test("new ids are valid, unique and long", () => {
  const ids = new Set(Array.from({ length: 1000 }, () => newSessionId()));
  assert.equal(ids.size, 1000);
  for (const id of ids) {
    assert.ok(validateSessionId(id));
    assert.ok(id.length >= 43);
  }
});

test("minimum entropy is enforced", () => {
  assert.throws(() => newSessionId(8), RangeError);
  assert.equal(newSessionId(16).length, 22);
});

test("too long and wrong types", () => {
  assert.equal(validateSessionId("a".repeat(300)), false);
  assert.equal(validateSessionId(null), false);
  assert.equal(validateSessionId(42), false);
});

test("ensureSessionId", () => {
  assert.throws(() => ensureSessionId("bad id"), InvalidSessionIdError);
  const id = newSessionId();
  assert.equal(ensureSessionId(id), id);
});

test("constantTimeEquals", () => {
  assert.ok(constantTimeEquals("abc", "abc"));
  assert.ok(constantTimeEquals(new TextEncoder().encode("abc"), "abc"));
  assert.ok(!constantTimeEquals("abc", "abd"));
  assert.ok(!constantTimeEquals("abc", "abcd"));
  assert.ok(!constantTimeEquals(null, null));
  assert.ok(!constantTimeEquals("abc", undefined));
  assert.ok(!constantTimeEquals(123 as unknown as string, 123 as unknown as string));
});
