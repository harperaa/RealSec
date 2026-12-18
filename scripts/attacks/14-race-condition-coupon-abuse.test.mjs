/**
 * Challenge 14: Race condition, single-use coupon.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/race-condition-coupon-abuse
 *
 * OopsSec: the coupon is checked, then (after a delay) marked used, so
 * parallel checkouts all get the discount.
 * RealSec control: convex/orders.ts `create` checks and increments the
 * coupon inside one Convex mutation (serializable transaction); a conflicting
 * concurrent mutation is retried and then sees the coupon used. A used-up
 * coupon gets the same generic answer as an unknown one (no validity oracle),
 * and coupon guesses are rate limited per user.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, firstProductId, newBackend, placeOrder, signIn } from "./lib.mjs";

const COUPON_ERROR = "Invalid or expired coupon code";

test("parallel checkouts redeem a single-use coupon exactly once", async () => {
  const t = await newBackend();
  const productId = await firstProductId(t);
  const buyers = await Promise.all(
    Array.from({ length: 8 }, (_, i) => signIn(t, `racer${i}@example.com`)),
  );
  const results = await Promise.all(buyers.map((b) => placeOrder(b, productId, 1, "FLASHSALE")));
  const ok = results.filter((r) => r.ok);
  const refused = results.filter((r) => !r.ok);
  assert.equal(ok.length, 1, "exactly one order gets the discount");
  for (const r of refused) assert.equal(r.error, COUPON_ERROR);
  const coupon = await t.run(async (ctx) =>
    ctx.db.query("coupons").withIndex("byCode", (q) => q.eq("code", "FLASHSALE")).unique(),
  );
  assert.equal(coupon.usedCount, 1);
  const orders = await t.run(async (ctx) => ctx.db.query("orders").collect());
  assert.equal(orders.length, 1, "a refused coupon places no order");
  assert.equal(orders[0].couponCode, "FLASHSALE");
});

test("the same buyer cannot reuse it either", async () => {
  const t = await newBackend();
  const productId = await firstProductId(t);
  const buyer = await signIn(t, "racer@example.com");
  assert.equal((await placeOrder(buyer, productId, 1, "FLASHSALE")).ok, true);
  assert.deepEqual(await placeOrder(buyer, productId, 1, "FLASHSALE"), { ok: false, error: COUPON_ERROR });
});

test("coupon preview is no validity oracle and guesses are rate limited", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const productId = await firstProductId(t);
  const first = await signIn(t, "first@example.com");
  await placeOrder(first, productId, 1, "FLASHSALE");

  const guesser = await signIn(t, "guesser@example.com");
  // Used-up, unknown and blank codes all get the same answer.
  for (const code of ["FLASHSALE", "NOSUCHCODE", " "]) {
    assert.deepEqual(await guesser.mutation(api.orders.previewCoupon, { code }), { ok: false, error: COUPON_ERROR });
  }
  // 10 guesses per 10 minutes, shared by preview and checkout; failures count.
  for (let i = 3; i < 10; i++) await guesser.mutation(api.orders.previewCoupon, { code: `GUESS${i}` });
  await assert.rejects(guesser.mutation(api.orders.previewCoupon, { code: "GUESS10" }), /Too many requests/);
  await assert.rejects(placeOrder(guesser, productId, 1, "GUESS11"), /Too many requests/);
  // Another user is unaffected.
  const other = await signIn(t, "other@example.com");
  assert.deepEqual(await other.mutation(api.orders.previewCoupon, { code: "NOSUCHCODE" }), { ok: false, error: COUPON_ERROR });
});
