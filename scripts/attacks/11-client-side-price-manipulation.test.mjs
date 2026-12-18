/**
 * Challenge 11: Client-side price manipulation.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/client-side-price-manipulation
 *
 * OopsSec: checkout POSTs the order total from the browser and the server
 * stores whatever it is told (an order for $0.01).
 * RealSec control: convex/orders.ts `create` accepts only an optional coupon
 * code; the total is computed server-side from the cart and catalogue prices.
 * convex/cart.ts validates quantities (positive integer, capped).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, firstProductId, newBackend, rejects, signIn } from "./lib.mjs";

test("a client-supplied total or price is refused by the argument validator", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const mallory = await signIn(t, "mallory@example.com");
  const productId = await firstProductId(t);
  await mallory.mutation(api.cart.add, { productId, quantity: 1 });
  await rejects(mallory.mutation(api.orders.create, { total: 0.01 }));
  await rejects(mallory.mutation(api.orders.create, { couponCode: "", subtotal: 0, discount: 999 }));
  await rejects(mallory.mutation(api.cart.add, { productId, quantity: 1, price: 0.01 }));
});

test("the stored order total is the server's catalogue price", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const mallory = await signIn(t, "mallory@example.com");
  const productId = await firstProductId(t);
  const price = await t.run(async (ctx) => (await ctx.db.get(ctx.db.normalizeId("products", productId))).price);
  await mallory.mutation(api.cart.add, { productId, quantity: 3 });
  const order = await mallory.mutation(api.orders.create, {});
  assert.equal(order.total, Math.round(price * 3 * 100) / 100);
  const stored = await t.run(async (ctx) =>
    ctx.db.query("orders").withIndex("byOrderNumber", (q) => q.eq("orderNumber", order.id)).unique(),
  );
  assert.equal(stored.total, order.total);
});

test("negative, fractional and huge quantities are rejected", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const mallory = await signIn(t, "mallory@example.com");
  const productId = await firstProductId(t);
  for (const quantity of [-5, 0, 1.5, 1000, Number.MAX_SAFE_INTEGER]) {
    await rejects(mallory.mutation(api.cart.add, { productId, quantity }));
  }
  assert.equal((await mallory.query(api.cart.get, {})).cartItems.length, 0);
});
