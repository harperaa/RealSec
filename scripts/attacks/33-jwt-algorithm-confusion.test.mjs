/**
 * Challenge 33: JWT algorithm confusion on the partner API.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/jwt-algorithm-confusion-partner-api
 *
 * OopsSec: the partner API verifies with whatever `alg` the token names, so an
 * HS256 token signed with the published RSA public key is accepted, and it
 * authorizes on the token's own `sub` — any partner's orders are readable.
 *
 * RealSec control: the ported partner API (convex/partners.ts + GET
 * /api/partner/orders) uses an OPAQUE random bearer key, not a JWT. There is no
 * `alg` to confuse and no published signing key. The partner is the key row's
 * own `supplierId`, never a request value, so there is no BOLA; and a
 * missing/forged/unknown key all return the same 401. This file asserts the
 * Convex resolver directly (no deployment) and, when a server is up, the route.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { ADMIN_EMAIL, convexApi, http, httpSkip, newBackend, signIn } from "./lib.mjs";

const b64 = (v) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");

/** Seed two partners with one PARTNER_PORTAL order each; return their issued keys. */
async function seedPartners(t) {
  const { api } = await convexApi();
  const admin = await signIn(t, ADMIN_EMAIL);
  const keys = {};
  for (const sup of ["SUP-ALPHA", "SUP-BETA"]) {
    keys[sup] = (await admin.action(api.partners.issueKey, { supplierId: sup, label: `${sup} key` })).key;
    await t.run((ctx) =>
      ctx.db.insert("supplierOrders", {
        supplierId: sup,
        orderId: `PO-${sup}-1`,
        total: 100,
        notes: `${sup} order`,
        channel: "PARTNER_PORTAL",
        createdAt: Date.now(),
      }),
    );
  }
  return keys;
}

test("a partner key reads only its own supplier's orders", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const keys = await seedPartners(t);
  const alpha = await t.query(api.partners.ordersForKey, { key: keys["SUP-ALPHA"] });
  assert.equal(alpha.partnerId, "SUP-ALPHA");
  assert.equal(alpha.count, 1);
  assert.ok(alpha.orders.every((o) => o.purchaseOrderId.includes("SUP-ALPHA")), "no other supplier's order leaks");
});

test("a forged JWT (alg:none / HS256-with-a-public-key) is not a valid key → null", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  await seedPartners(t);
  const claims = { iss: "https://realsec", sub: "SUP-ALPHA", scope: "orders:read", exp: Math.floor(Date.now() / 1000) + 3600 };
  const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const head = `${b64({ alg: "HS256", typ: "JWT" })}.${b64(claims)}`;
  const tokens = [
    `${b64({ alg: "none", typ: "JWT" })}.${b64(claims)}.`, // alg:none
    `${head}.${crypto.createHmac("sha256", pem).update(head).digest("base64url")}`, // HS256 w/ public key
    "SUP-ALPHA", // raw supplier id as a guess
    "",
  ];
  for (const tok of tokens) {
    assert.equal(await t.query(api.partners.ordersForKey, { key: tok }), null, `forged token accepted: ${tok.slice(0, 16)}`);
  }
});

test("a revoked key stops working", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const keys = await seedPartners(t);
  await t.run(async (ctx) => {
    const hash = crypto.createHash("sha256").update(keys["SUP-ALPHA"]).digest("hex");
    const row = await ctx.db.query("partnerApiKeys").withIndex("byKeyHash", (q) => q.eq("keyHash", hash)).unique();
    await ctx.db.patch(row._id, { revokedAt: Date.now() });
  });
  assert.equal(await t.query(api.partners.ordersForKey, { key: keys["SUP-ALPHA"] }), null);
});

test("re-seeding with a new demo key revokes the old demo key only", async () => {
  const { api, internal } = await convexApi();
  const t = await newBackend();
  const admin = await signIn(t, ADMIN_EMAIL);
  const issued = (await admin.action(api.partners.issueKey, { supplierId: "SUP-DEMO", label: "Issued" })).key;
  const [first, second] = [crypto.randomUUID(), crypto.randomUUID()];
  const works = async (key) => (await t.query(api.partners.ordersForKey, { key })) !== null;

  await t.mutation(internal.seed.partnerDemo, { key: first });
  await t.mutation(internal.seed.partnerDemo, { key: first });
  assert.equal(await works(first), true, "re-seeding with the same key keeps it");

  await t.mutation(internal.seed.partnerDemo, { key: second });
  assert.equal(await works(first), false, "the old demo key is revoked");
  assert.equal(await works(second), true, "the new demo key works");
  assert.equal(await works(issued), true, "an admin-issued key is untouched");
});

test("issuing a partner key requires an admin", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const mallory = await signIn(t, "mallory@example.com");
  await assert.rejects(mallory.action(api.partners.issueKey, { supplierId: "SUP-EVIL", label: "x" }), /Forbidden/);
});

test("the live route answers 401 to a missing or forged bearer, never 200", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const claims = { sub: "SUP-DEMO", exp: Math.floor(Date.now() / 1000) + 3600 };
  const forged = `${b64({ alg: "none", typ: "JWT" })}.${b64(claims)}.`;
  for (const headers of [{}, { authorization: `Bearer ${forged}` }, { authorization: "Bearer nope" }]) {
    const res = await http("/api/partner/orders", { headers });
    assert.equal(res.status, 401, `partner route answered ${res.status}`);
    const body = await res.text();
    assert.doesNotMatch(body, /purchaseOrderId|PO-/, "no orders leaked on a rejected request");
  }
});
