/**
 * Challenge 17: CSRF on the admin order-status update.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/csrf-admin-order-update
 *
 * OopsSec: POST /api/orders/[id] changes an order's status using only the
 * session cookie, with no token or origin check, so a third-party page can
 * make an admin's browser do it.
 * RealSec control: order status changes go through convex/orders.ts
 * `updateStatus` (admin only), authenticated by a Clerk bearer token the
 * Convex client attaches itself; a cross-site page cannot attach it. Every
 * state-changing Next.js route is wrapped in withCsrf (secure-vibe-runtime).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { bothTest, convexApi, firstProductId, http, httpSkip, newBackend, placeOrder, readRepoFile, rejects, signIn, walkRepo } from "./lib.mjs";

test("only an admin can change an order's status", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const alice = await signIn(t, "alice@example.com");
  const order = await placeOrder(alice, await firstProductId(t));
  await rejects(alice.mutation(api.orders.updateStatus, { id: order.id, status: "DELIVERED" }), "Forbidden");
  await rejects(t.mutation(api.orders.updateStatus, { id: order.id, status: "DELIVERED" }), "Unauthorized");
  assert.equal((await alice.query(api.orders.get, { id: order.id })).status, "PENDING");
});

test("Convex calls carry a bearer token, not an ambient cookie", () => {
  const provider = readRepoFile("components/ConvexClientProvider.tsx");
  assert.match(provider, /ConvexProviderWithClerk/);
});

test("every state-changing API route is CSRF-protected or not cookie-authenticated", () => {
  // revalidate-secrets is a server-to-server webhook authenticated by a shared secret header.
  // mcp is a public, read-only JSON-RPC endpoint: no cookie auth and no state change, so CSRF does not apply.
  const exempt = new Set(["app/api/revalidate-secrets/route.ts", "app/api/test-rate-limit/route.ts", "app/api/mcp/route.ts"]);
  for (const file of walkRepo("app/api")) {
    if (!file.endsWith("route.ts") || exempt.has(file)) continue;
    const src = readRepoFile(file);
    if (/export (const|async function) (POST|PUT|PATCH|DELETE)\b/.test(src)) {
      assert.match(src, /withCsrf\(/, `${file} has a state-changing handler without withCsrf`);
    }
  }
});

test("forged cross-site posts are refused", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const forged = { "content-type": "application/x-www-form-urlencoded", origin: "https://evil.example" };
  const legacy = await http("/api/orders/ORD-001", { method: "POST", headers: forged, body: "status=DELIVERED" });
  assert.ok([403, 404, 405].includes(legacy.status), `legacy route answered ${legacy.status}`);
  for (const path of ["/api/tracking", "/api/ai-assistant"]) {
    const res = await http(path, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: JSON.stringify({ path: "/", message: "hi" }),
    });
    assert.equal(res.status, 403, `${path} answered ${res.status} without a CSRF token`);
  }
});

bothTest("a cross-site state-changing post without a CSRF token is refused", async () => {
  const res = await http("/api/tracking", {
    method: "POST",
    headers: { "content-type": "application/json", origin: "https://evil.example" },
    body: JSON.stringify({ path: "/" }),
  });
  assert.ok([401, 403].includes(res.status), `forged post answered ${res.status}`);
});
