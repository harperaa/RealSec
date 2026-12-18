/**
 * Challenge 14: Race condition, single-use coupon.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/race-condition-coupon-abuse
 *
 * OopsSec: the coupon is checked, then (after a delay) marked used, so
 * parallel checkouts all get the discount.
 * RealSec control: convex/orders.ts `create` checks and increments the
 * coupon inside one Convex mutation (serializable transaction); a conflicting
 * concurrent mutation is retried and then sees the coupon used.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, firstProductId, newBackend, placeOrder, signIn } from "./lib.mjs";

test("parallel checkouts redeem a single-use coupon exactly once", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const productId = await firstProductId(t);
  const buyers = await Promise.all(
    Array.from({ length: 8 }, (_, i) => signIn(t, `racer${i}@example.com`)),
  );
  const results = await Promise.allSettled(buyers.map((b) => placeOrder(b, productId, 1, "FLASHSALE")));
  const ok = results.filter((r) => r.status === "fulfilled");
  const failed = results.filter((r) => r.status === "rejected");
  assert.equal(ok.length, 1, "exactly one order gets the discount");
  for (const f of failed) assert.match(String(f.reason.data ?? f.reason.message), /Coupon has already been used/);
  const coupon = await t.run(async (ctx) =>
    ctx.db.query("coupons").withIndex("byCode", (q) => q.eq("code", "FLASHSALE")).unique(),
  );
  assert.equal(coupon.usedCount, 1);
  const discounted = await t.run(async (ctx) =>
    (await ctx.db.query("orders").collect()).filter((o) => o.couponCode === "FLASHSALE"),
  );
  assert.equal(discounted.length, 1);
  void api;
});

test("the same buyer cannot reuse it either", async () => {
  const t = await newBackend();
  const productId = await firstProductId(t);
  const buyer = await signIn(t, "racer@example.com");
  await placeOrder(buyer, productId, 1, "FLASHSALE");
  await assert.rejects(placeOrder(buyer, productId, 1, "FLASHSALE"));
});
