/**
 * Challenge 32: AES-CBC padding oracle on share tokens.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/aes-cbc-padding-oracle-forged-share-token
 *
 * OopsSec: order-share tokens are AES-CBC ciphertexts of the order id, and
 * the API answers differently for bad padding vs bad content, so an attacker
 * decrypts and forges tokens byte by byte.
 * RealSec control: share tokens are 32 random bytes (convex/orders.ts
 * `createShareLink`); only their SHA-256 is stored. Nothing is decrypted, and
 * every failure (malformed, unknown, expired) is the same null / the same 404
 * (app/api/documents/share/route.ts).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { bothTest, convexApi, firstProductId, http, newBackend, placeOrder, signIn } from "./lib.mjs";

function flip(hex, i) {
  const n = parseInt(hex[i], 16) ^ 1;
  return hex.slice(0, i) + n.toString(16) + hex.slice(i + 1);
}

test("tampered, truncated and expired tokens all resolve to the same null", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");
  const order = await placeOrder(alice, await firstProductId(t));
  const { token } = await alice.action(api.orders.createShareLink, { id: order.id });
  assert.match(token, /^[0-9a-f]{64}$/);
  assert.ok(await t.query(api.orders.getShared, { token }), "the real token works");

  for (const bad of [flip(token, 0), flip(token, 31), flip(token, 63), token.slice(0, 32), token + "00", "", "zz".repeat(32), token.toUpperCase()]) {
    assert.equal(await t.query(api.orders.getShared, { token: bad }), null, `accepted ${bad.slice(0, 12)}…`);
  }
  const stored = JSON.stringify(await t.run((ctx) => ctx.db.query("orderShares").collect()));
  assert.ok(!stored.includes(token), "the plaintext token is stored");

  await t.run(async (ctx) => {
    for (const s of await ctx.db.query("orderShares").collect()) await ctx.db.patch(s._id, { expiresAt: Date.now() - 1 });
  });
  assert.equal(await t.query(api.orders.getShared, { token }), null, "expired token still works");
});

test("another user cannot mint a share link for someone else's order", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");
  const mallory = await signIn(t, "mallory@example.com");
  const order = await placeOrder(alice, await firstProductId(t));
  await assert.rejects(mallory.action(api.orders.createShareLink, { id: order.id }), /Order not found/);
});

bothTest("the share API gives one indistinguishable answer for every bad token", async () => {
  const answers = new Set();
  const statuses = new Set();
  for (const token of ["a".repeat(64), "0".repeat(64), "f".repeat(63) + "e", "not-hex", "A".repeat(64), "%00", "a".repeat(32)]) {
    const res = await http(`/api/documents/share?token=${encodeURIComponent(token)}`);
    answers.add(`${res.status} ${await res.text()}`);
    statuses.add(res.status);
  }
  // Message names statuses only: a vulnerable target's bodies are never echoed.
  assert.equal(answers.size, 1, `${answers.size} distinguishable answers (statuses ${[...statuses].join(", ")})`);
  assert.match([...answers][0], /^(404|429) /);
});
