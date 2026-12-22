import { v } from "convex/values";
import { action, internalMutation, query } from "./_generated/server";
import { internal } from "./_generated/api";
import { fail, requireUser, sha256Hex } from "./lib/store";
import { isCurrentUserAdminMutation } from "./users";

/**
 * RealSec Partner API — the hardened port of OopsSec's `/api/partner/*`.
 *
 * OopsSec authenticated partners with RS256 JWTs, published the RSA public key,
 * ALSO accepted HS256 (so the public key doubled as an HMAC secret — algorithm
 * confusion), and authorized on the token's own `sub` claim (so any partner's
 * orders were readable). RealSec removes every one of those:
 *
 *   - No JWT. A partner presents an opaque random bearer key; there is no `alg`
 *     field to confuse and no signing key to publish.
 *   - Only the key's SHA-256 is stored; the key is shown once at issuance.
 *   - The partner a key belongs to is the key row's own `supplierId`, set at
 *     issuance and never read from the request — so there is no object-level
 *     access to tamper with (no BOLA).
 *   - A partner sees only PARTNER_PORTAL orders for its own supplier, and only
 *     non-sensitive fields (no costs, margins or contract terms exist in the
 *     row). Every failure is a uniform null → the route answers 401.
 */

const KEY_PREFIX = "rsk_live_";

function normalizeKey(raw: string): string {
  return raw.trim().slice(0, 128);
}

// scorecard:start partner-ordersforkey
/**
 * Resolve an opaque partner key to that partner's own purchase orders, or null.
 *
 * Public (no Clerk session): a partner is not an app user. Authorization is the
 * key itself — hashed, looked up, and the orders scoped to the key row's
 * `supplierId`. A missing, malformed, unknown or revoked key all return null,
 * so the caller cannot tell them apart. No request value chooses the supplier.
 */
// @public-endpoint: partners are not app users, so there is no Clerk identity to check; the 256-bit opaque key is the credential (SHA-256 hash lookup, revocation check, uniform null), results are scoped to the key row's own supplierId (never a request value), and the HTTP route is rate limited.
export const ordersForKey = query({
  args: { key: v.string() },
  handler: async (ctx, { key }) => {
    const normalized = normalizeKey(key);
    if (!normalized) return null;
    const hash = await sha256Hex(normalized);
    const row = await ctx.db
      .query("partnerApiKeys")
      .withIndex("byKeyHash", (q) => q.eq("keyHash", hash))
      .unique();
    if (!row || row.revokedAt !== undefined) return null;
    const orders = await ctx.db
      .query("supplierOrders")
      .withIndex("byChannel", (q) => q.eq("channel", "PARTNER_PORTAL"))
      .take(1000);
    const mine = orders
      .filter((o) => o.supplierId === row.supplierId)
      .sort((a, b) => b.createdAt - a.createdAt)
      .slice(0, 200)
      .map((o) => ({
        purchaseOrderId: o.orderId,
        total: o.total,
        notes: o.notes ?? null,
        createdAt: new Date(o.createdAt).toISOString(),
      }));
    return { partnerId: row.supplierId, count: mine.length, orders: mine };
  },
});
// scorecard:end partner-ordersforkey

/**
 * Admin-only: issue a partner key for a supplier. The key is returned once and
 * only its SHA-256 is stored. Runs in an action so crypto.getRandomValues is
 * real entropy.
 */
export const issueKey = action({
  args: { supplierId: v.string(), label: v.string() },
  handler: async (ctx, { supplierId, label }): Promise<{ supplierId: string; key: string }> => {
    if (!(await ctx.auth.getUserIdentity())) fail("Unauthorized");
    if (!/^SUP-[A-Z0-9-]{1,40}$/.test(supplierId)) fail("Invalid supplierId");
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    const key = KEY_PREFIX + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    await ctx.runMutation(internal.partners.insertKey, {
      keyHash: await sha256Hex(key),
      supplierId,
      label: label.slice(0, 80),
    });
    return { supplierId, key };
  },
});

export const insertKey = internalMutation({
  args: { keyHash: v.string(), supplierId: v.string(), label: v.string() },
  handler: async (ctx, args) => {
    const admin = await requireUser(ctx);
    if (!(await isCurrentUserAdminMutation(ctx))) fail("Forbidden");
    void admin;
    await ctx.db.insert("partnerApiKeys", { ...args, createdAt: Date.now() });
  },
});
