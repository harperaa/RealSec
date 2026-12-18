/**
 * Challenge 06: Insecure Direct Object Reference (IDOR), order details.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/idor-order-privacy-breach
 *
 * OopsSec: GET /api/orders/[id] returns any order (name, email, address) to
 * any logged-in user, and IDs are sequential (ORD-001, ORD-002, ...).
 * RealSec control: convex/orders.ts `get` / `invoiceData` return the order to
 * its owner or the admin only; everyone else gets the same `null` as a
 * missing order. Invoice PDFs are admin-only (app/api/admin/documents/invoice).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, firstProductId, http, httpSkip, newBackend, placeOrder, rejects, signIn } from "./lib.mjs";

test("another customer cannot read an order by enumerating its number", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");
  const mallory = await signIn(t, "mallory@example.com");
  const order = await placeOrder(alice, await firstProductId(t));

  assert.ok(await alice.query(api.orders.get, { id: order.id }), "owner can read their order");
  assert.equal(await mallory.query(api.orders.get, { id: order.id }), null);
  assert.equal(await mallory.query(api.orders.invoiceData, { id: order.id }), null);
  for (const guess of ["ORD-001", "ORD-002", "ORD-003", "ORD-999"]) {
    assert.equal(await mallory.query(api.orders.get, { id: guess }), null, `${guess} must not be readable`);
  }
});

test("anonymous callers cannot read orders", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");
  const order = await placeOrder(alice, await firstProductId(t));
  await rejects(t.query(api.orders.get, { id: order.id }), "Unauthorized");
});

test("the invoice PDF route refuses anonymous callers", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const res = await http("/api/admin/documents/invoice?order=ORD-001");
  assert.ok([401, 403, 404].includes(res.status), `expected 401/403/404, got ${res.status}`);
  assert.notEqual(res.headers.get("content-type"), "application/pdf");
});
