/**
 * Challenge 12: Mass assignment to admin.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/mass-assignment-admin-privilege-escalation
 *
 * OopsSec: signup spreads the request body into the user record, so
 * `"role": "ADMIN"` creates an administrator.
 * RealSec control: accounts are created by Clerk; there is no role column.
 * Admin is derived from ADMIN_EMAIL plus a verified email (convex/users.ts).
 * convex/profile.ts `update` declares only displayName and bio.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { bothTest, convexApi, http, httpSkip, newBackend, readRepoFile, rejects, signIn } from "./lib.mjs";

test("extra profile fields (role, email, credit) are rejected", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const mallory = await signIn(t, "mallory@example.com");
  for (const extra of [{ role: "ADMIN" }, { isAdmin: true }, { email: "admin@realsec.test" }, { creditBalance: 1e6 }, { emailVerified: true }]) {
    await rejects(mallory.mutation(api.profile.update, { displayName: "M", ...extra }));
  }
  assert.equal(await mallory.query(api.users.checkIsAdmin, {}), false);
  const row = await t.run(async (ctx) =>
    ctx.db.query("users").withIndex("byEmail", (q) => q.eq("email", "mallory@example.com")).unique(),
  );
  assert.equal(row.creditBalance ?? 0, 0);
  assert.equal(row.email, "mallory@example.com");
});

test("the user schema has no role field to assign", () => {
  const schema = readRepoFile("convex/schema.ts");
  const users = schema.slice(schema.indexOf("users: defineTable"), schema.indexOf("paymentAttempts"));
  assert.doesNotMatch(users, /^\s*(role|isAdmin|admin)\s*:/m);
});

test("the OopsSec signup endpoint does not exist", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const res = await http("/api/auth/signup", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "x@example.com", password: "password1", role: "ADMIN" }),
  });
  assert.ok([403, 404, 405].includes(res.status), `answered ${res.status}`);
});

bothTest("a sign-up request cannot assign itself the ADMIN role", async () => {
  const res = await http("/api/auth/signup", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: `mass-assign-${Date.now()}@example.com`, password: "a-long-unique-passphrase-91", role: "ADMIN" }),
  });
  const json = await res.json().catch(() => null);
  assert.notEqual(json?.user?.role ?? json?.role, "ADMIN", "the new account was created as ADMIN");
});
