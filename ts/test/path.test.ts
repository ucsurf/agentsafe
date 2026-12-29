import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, test } from "node:test";
import { UnsafePathError, safeJoin, safeOpen } from "../src/index.js";
import { CASES } from "./helpers.js";

let tmp: string;
let base: string;
beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "agentsafe-")));
  base = path.join(tmp, "allowed");
  fs.mkdirSync(path.join(base, "sub"), { recursive: true });
  fs.writeFileSync(path.join(base, "sub", "file.txt"), "inside");
  fs.writeFileSync(path.join(base, "notes.txt"), "notes");
});
afterEach(() => fs.rmSync(tmp, { recursive: true, force: true }));
const posix = process.platform !== "win32";

for (const c of CASES.paths) {
  test(`path ${JSON.stringify(c.parts)} ok=${c.ok}`, () => {
    if (c.ok) {
      const r = safeJoin(base, ...c.parts);
      assert.ok(r === base || r.startsWith(base + path.sep));
    } else {
      assert.throws(() => safeJoin(base, ...c.parts), UnsafePathError);
    }
  });
}

test("prefix collision is rejected (GHSA-hc55-p739-j48w / CVE-2025-53110)", () => {
  fs.mkdirSync(path.join(tmp, "allowed_evil"));
  fs.writeFileSync(path.join(tmp, "allowed_evil", "secret.txt"), "x");
  assert.throws(() => safeJoin(base, "../allowed_evil/secret.txt"), UnsafePathError);
});

test("symlink escape is rejected (GHSA-q66q-fx2p-7w4m / CVE-2025-53109)", { skip: !posix }, async () => {
  fs.mkdirSync(path.join(tmp, "outside"));
  fs.writeFileSync(path.join(tmp, "outside", "secret.txt"), "secret");
  fs.symlinkSync(path.join(tmp, "outside"), path.join(base, "link"));
  assert.throws(() => safeJoin(base, "link", "secret.txt"), UnsafePathError);
  await assert.rejects(safeOpen(base, ["link", "secret.txt"]), UnsafePathError);
});

test("dangling symlink pointing outside cannot be used to create files", { skip: !posix }, async () => {
  fs.symlinkSync(path.join(tmp, "created-by-attacker.txt"), path.join(base, "new.txt"));
  assert.throws(() => safeJoin(base, "new.txt"), UnsafePathError);
  await assert.rejects(safeOpen(base, "new.txt", { flags: "w" }), UnsafePathError);
  assert.equal(fs.existsSync(path.join(tmp, "created-by-attacker.txt")), false);
});

test("symlink inside base: allowed by safeJoin, refused by safeOpen", { skip: !posix }, async () => {
  fs.symlinkSync(path.join(base, "sub"), path.join(base, "alias"));
  assert.equal(safeJoin(base, "alias", "file.txt"), path.join(base, "sub", "file.txt"));
  await assert.rejects(safeOpen(base, ["alias", "file.txt"]), UnsafePathError);
});

test("symlinked base is resolved", { skip: !posix }, () => {
  fs.symlinkSync(base, path.join(tmp, "base-link"));
  assert.equal(safeJoin(path.join(tmp, "base-link"), "notes.txt"), path.join(base, "notes.txt"));
});

test("safeOpen reads and writes", async () => {
  const r = await safeOpen(base, ["sub", "file.txt"]);
  assert.equal(await r.readFile("utf8"), "inside");
  await r.close();
  const w = await safeOpen(base, ["sub", "new.txt"], { flags: "w" });
  await w.writeFile("hello");
  await w.close();
  assert.equal(fs.readFileSync(path.join(base, "sub", "new.txt"), "utf8"), "hello");
});

test("safeOpen rejects directories, base and traversal", async () => {
  await assert.rejects(safeOpen(base, "sub"), UnsafePathError);
  await assert.rejects(safeOpen(base, ""), UnsafePathError);
  await assert.rejects(safeOpen(base, "../x"), UnsafePathError);
});

test("base must exist", () => {
  assert.throws(() => safeJoin(path.join(tmp, "missing"), "a"), UnsafePathError);
});
