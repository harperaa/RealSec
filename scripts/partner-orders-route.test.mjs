/**
 * app/api/partner/orders/route.ts, called as a plain function against the real
 * convex/partners.ts running in-memory: no server and no network. The key
 * lookup itself is covered by scripts/attacks/33; these tests cover the HTTP
 * layer: the header, the response, and one identical 401 for every failure.
 */
import "./attacks/register.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";

// `next` has no exports map, so plain Node needs the file extension.
registerHooks({
  resolve: (specifier, context, nextResolve) =>
    nextResolve(specifier === "next/server" ? "next/server.js" : specifier, context),
});
for (const name of ["NEXT_PUBLIC_CONVEX_URL", "SECURITY_LOG_KEY", "VERCEL"]) delete process.env[name];

const { ADMIN_EMAIL, convexApi, newBackend, signIn } = await import("./attacks/lib.mjs");
const { stubConvexHttp } = await import("./lib/convex-http-stub.mjs");
const { NextRequest } = await import("next/server.js");
const { api } = await convexApi();
const route = await import("../app/api/partner/orders/route.ts");

const get = (authorization, { ip = "198.51.100.1", search = "" } = {}) =>
  route.GET(
    new NextRequest(`http://localhost/api/partner/orders${search}`, {
      headers: { "x-real-ip": ip, ...(authorization === undefined ? {} : { authorization }) },
    }),
  );

async function assertUnauthorized(res) {
  assert.equal(res.status, 401);
  assert.deepEqual(await res.json(), { error: "Invalid or missing partner credentials" });
}

/** A backend with orders for two suppliers and an issued credential for SUP-A. */
async function partnerBackend() {
  const t = await newBackend({ seed: false });
  const admin = await signIn(t, ADMIN_EMAIL);
  const issued = await admin.action(api.partners.issueKey, { supplierId: "SUP-A", label: "test" });
  const base = Date.UTC(2026, 0, 1);
  const order = (supplierId, orderId, total, day, channel = "PARTNER_PORTAL") => ({
    supplierId, orderId, total, channel, createdAt: base + day * 86_400_000,
  });
  await t.run(async (ctx) => {
    await ctx.db.insert("supplierOrders", order("SUP-A", "PO-1", 842.5, 0));
    await ctx.db.insert("supplierOrders", { ...order("SUP-A", "PO-2", 1310.75, 2), notes: "Second" });
    await ctx.db.insert("supplierOrders", order("SUP-A", "XML-1", 5, 3, "XML_IMPORT"));
    await ctx.db.insert("supplierOrders", order("SUP-B", "PO-9", 77, 1));
  });
  return { t, bearer: `Bearer ${issued.key}` };
}

test("a partner gets its own portal orders, newest first, uncached", async (t) => {
  const { t: backend, bearer } = await partnerBackend();
  stubConvexHttp(t, backend);
  const res = await get(bearer);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.deepEqual(await res.json(), {
    partnerId: "SUP-A",
    count: 2,
    orders: [
      { purchaseOrderId: "PO-2", total: 1310.75, notes: "Second", createdAt: "2026-01-03T00:00:00.000Z" },
      { purchaseOrderId: "PO-1", total: 842.5, notes: null, createdAt: "2026-01-01T00:00:00.000Z" },
    ],
  });
});

test("a supplier named in the URL does not change whose orders are returned", async (t) => {
  const { t: backend, bearer } = await partnerBackend();
  stubConvexHttp(t, backend);
  const body = await (await get(bearer, { search: "?supplierId=SUP-B&partnerId=SUP-B" })).json();
  assert.equal(body.partnerId, "SUP-A");
  assert.deepEqual(body.orders.map((o) => o.purchaseOrderId), ["PO-2", "PO-1"]);
});

test("a missing or malformed Authorization header gets 401 without a lookup", async (t) => {
  const { t: backend } = await partnerBackend();
  const calls = stubConvexHttp(t, backend);
  for (const header of [undefined, "", "Bearer", "Bearer   ", "Basic abc", "abc"]) await assertUnauthorized(await get(header));
  assert.deepEqual(calls, []);
});

test("unknown and revoked credentials and a failing backend all get the same 401", async (t) => {
  const { t: backend, bearer } = await partnerBackend();
  const calls = stubConvexHttp(t, backend);
  await assertUnauthorized(await get("Bearer unknown"));
  await backend.run(async (ctx) => {
    const row = await ctx.db.query("partnerApiKeys").first();
    await ctx.db.patch(row._id, { revokedAt: Date.now() });
  });
  await assertUnauthorized(await get(bearer));
  assert.deepEqual(calls, Array(2).fill("partners:ordersForKey"));

  // stubConvexHttp restores the real fetch after the test.
  globalThis.fetch = async () => {
    throw new Error("backend detail that must not be returned");
  };
  await assertUnauthorized(await get(bearer));
  delete process.env.NEXT_PUBLIC_CONVEX_URL;
  await assertUnauthorized(await get(bearer));
});

test("the 61st request in a minute from one address is refused", async (t) => {
  t.mock.method(console, "warn", () => {});
  t.mock.method(console, "error", () => {});
  const ip = "198.51.100.2";
  for (let i = 0; i < 60; i++) assert.equal((await get(undefined, { ip })).status, 401);
  assert.equal((await get(undefined, { ip })).status, 429);
});
