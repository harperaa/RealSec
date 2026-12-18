/**
 * Challenge 02: Information disclosure via API errors.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/information-disclosure-api-error
 *
 * OopsSec: the user data export returns a `debug.systemDiagnostics` block
 * (feature flags, versions, internal values) on validation errors.
 * RealSec control: convex/profile.ts `exportData` validates against a fixed
 * field allow-list and fails with a fixed message; Next API routes return
 * generic JSON errors.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { assertNoLeak, convexApi, http, httpSkip, newBackend, postWithCsrf, rejects, signIn } from "./lib.mjs";

test("invalid export requests fail with a fixed message and no diagnostics", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");

  for (const fields of [["password"], ["id", "passwordHash"], ["__proto__"], ["debug"]]) {
    const err = await rejects(alice.query(api.profile.exportData, { format: "json", fields }), "Invalid field names in export request");
    assert.equal(err.data, "Invalid field names in export request");
  }
  await rejects(alice.query(api.profile.exportData, { format: "json", fields: [] }), "Fields must be a non-empty array");
});

test("a valid export returns only allow-listed fields", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");
  const out = await alice.query(api.profile.exportData, { format: "json", fields: ["email", "role"] });
  assert.deepEqual(Object.keys(out.data).sort(), ["email", "role"]);
  assert.equal(out.debug, undefined);
  assertNoLeak(JSON.stringify(out));
});

test("the OopsSec export endpoint does not exist and API errors are generic", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const exp = await http("/api/user/export", { method: "POST", body: "{}" });
  assert.ok([403, 404, 405].includes(exp.status), `got ${exp.status}`);

  const bad = await postWithCsrf("/api/ai-assistant", { message: 42, debug: true });
  assert.equal(bad.status, 400);
  const text = await bad.text();
  assertNoLeak(text);
  assert.doesNotMatch(text, /systemDiagnostics|nodeVersion|stack/i);
});
