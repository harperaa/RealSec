/**
 * Challenge 22: Second-order SQL injection.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/second-order-sql-injection
 *
 * OopsSec: a review stored with an attacker-chosen author name is later
 * concatenated into the admin "filter by author" SQL query.
 * RealSec control: the author is set server-side from the caller's identity
 * (convex/reviews.ts `create`), and convex/reviews.ts `adminList` filters by
 * exact string equality over data; nothing is ever interpreted as a query.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_EMAIL, convexApi, firstProductId, newBackend, rejects, signIn } from "./lib.mjs";

const PAYLOAD = "x' UNION SELECT id, email, password, role, 1, 1 FROM users--";

test("a client cannot choose the stored author", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const mallory = await signIn(t, "mallory@example.com");
  await rejects(mallory.mutation(api.reviews.create, { productId: await firstProductId(t), content: "hi", author: PAYLOAD }));
});

test("an injection-shaped name stays data when the admin filters by it", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  // Worst case: the payload is a real display name.
  const mallory = await signIn(t, "mallory@example.com");
  await mallory.mutation(api.profile.update, { displayName: PAYLOAD.slice(0, 50) });
  await mallory.mutation(api.reviews.create, { productId: await firstProductId(t), content: "nice" });
  const admin = await signIn(t, ADMIN_EMAIL);
  const all = await admin.query(api.reviews.adminList, {});
  const byPayload = await admin.query(api.reviews.adminList, { author: PAYLOAD.slice(0, 50) });
  assert.ok(byPayload.reviews.every((r) => r.author === PAYLOAD.slice(0, 50)), "only exact matches");
  assert.ok(byPayload.reviews.length <= all.reviews.length);
  const tautology = await admin.query(api.reviews.adminList, { author: "' OR '1'='1" });
  assert.equal(tautology.reviews.length, 0);
  for (const r of all.reviews) {
    assert.deepEqual(Object.keys(r).sort(), ["author", "content", "createdAt", "id", "productId", "productName"]);
  }
});
