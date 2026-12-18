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
import { convexApi, firstProductId, newBackend, placeOrder, rejects, signIn } from "./lib.mjs";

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

// Assessment finding RS-004: checkout authorises an explicit (demo) payment for
// the server-computed total and records it; an order with no recorded payment
// cannot be shipped, and tracked stock is checked and decremented.
test("checkout authorises a demo payment for the server total and records it", async () => {
  const t = await newBackend();
  const buyer = await signIn(t, "buyer@example.com");
  const order = await placeOrder(buyer, await firstProductId(t));
  const stored = await t.run((ctx) =>
    ctx.db.query("orders").withIndex("byOrderNumber", (q) => q.eq("orderNumber", order.id)).unique());
  assert.equal(stored.status, "PENDING");
  assert.equal(typeof stored.paidAt, "number", "the demo payment is recorded");
});

test("an order with no recorded payment cannot be marked shipped", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const admin = await signIn(t, "admin@realsec.test");
  const buyer = await signIn(t, "buyer@example.com");
  const order = await placeOrder(buyer, await firstProductId(t));
  // Simulate a legacy/unpaid row to exercise the fulfilment guard.
  await t.run(async (ctx) => {
    const row = await ctx.db.query("orders").withIndex("byOrderNumber", (q) => q.eq("orderNumber", order.id)).unique();
    await ctx.db.patch(row._id, { paidAt: undefined });
  });
  await rejects(admin.mutation(api.orders.updateStatus, { id: order.id, status: "SHIPPED" }), /payment is confirmed/);
});

test("checkout decrements tracked stock and refuses to oversell", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const productId = await firstProductId(t);
  await t.run((ctx) => ctx.db.patch(ctx.db.normalizeId("products", productId), { stock: 2 }));
  const first = await signIn(t, "first@example.com");
  await placeOrder(first, productId, 2);
  const left = await t.run((ctx) => ctx.db.get(ctx.db.normalizeId("products", productId)).then((p) => p.stock));
  assert.equal(left, 0);
  const second = await signIn(t, "second@example.com");
  await rejects(placeOrder(second, productId, 1), /out of stock/);
  void api;
});
