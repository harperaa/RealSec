/**
 * Challenge 31: Insecure randomness in gift-card codes.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/insecure-randomness-gift-card
 *
 * OopsSec: codes come from a seeded Math.random-style generator, so one known
 * code predicts the others.
 * RealSec control: convex/giftCards.ts draws 12 bytes from
 * crypto.getRandomValues, shows the code once to the buyer and stores only
 * its SHA-256 hash; nobody, including the buyer, can list it again. A card
 * is redeemable only after markPaid (internal) records a confirmed payment.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, newBackend, readRepoFile, signIn } from "./lib.mjs";

test("codes come from a CSPRNG, never Math.random", () => {
  const src = readRepoFile("convex/giftCards.ts");
  assert.match(src, /crypto\.getRandomValues/);
  assert.doesNotMatch(src, /Math\.random|Date\.now\(\)\s*[%^*]/);
});

test("codes are unique, unpredictable in shape, and never stored or listed", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const buyer = await signIn(t, "buyer@example.com");
  const codes = [];
  for (let i = 0; i < 10; i++) {
    const card = await buyer.action(api.giftCards.create, { amount: 25, recipientEmail: "friend@example.com" });
    assert.match(card.code, /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    codes.push(card.code);
  }
  assert.equal(new Set(codes).size, codes.length);
  const stored = JSON.stringify(await t.run((ctx) => ctx.db.query("giftCards").collect()));
  for (const c of codes) assert.ok(!stored.includes(c), "plaintext code stored");
  const listed = JSON.stringify(await buyer.query(api.giftCards.listMine, {}));
  for (const c of codes) assert.ok(!listed.includes(c), "code listed back");
});

test("the buyer cannot redeem their own card; the recipient can, once, after payment", async () => {
  const { api, internal } = await convexApi();
  const t = await newBackend();
  const buyer = await signIn(t, "buyer@example.com");
  const friend = await signIn(t, "friend@example.com");
  const { id, code } = await buyer.action(api.giftCards.create, { amount: 50, recipientEmail: "friend@example.com" });
  assert.deepEqual(await buyer.mutation(api.giftCards.redeem, { code }), {
    success: false,
    error: "You cannot redeem a gift card you sent yourself",
  });
  // Assessment finding RS-002: an unpaid card mints no credit.
  assert.deepEqual(await friend.mutation(api.giftCards.redeem, { code }), {
    success: false,
    error: "This gift card is not active yet: its payment has not been confirmed",
  });
  assert.equal((await friend.query(api.profile.get, {})).creditBalance, 0);
  await t.mutation(internal.giftCards.markPaid, { id });
  const ok = await friend.mutation(api.giftCards.redeem, { code });
  assert.equal(ok.amount, 50);
  assert.deepEqual(await friend.mutation(api.giftCards.redeem, { code }), {
    success: false,
    error: "Invalid or already redeemed gift card code",
  });
});
