/**
 * Shared helpers for the RealSec store functions.
 *
 * Every store function authorizes through these helpers, so the rules live in
 * one place:
 *   - identity comes from the Clerk-verified Convex JWT, never from arguments
 *   - admin is decided server-side by isCurrentUserAdmin* (verified ADMIN_EMAIL)
 *   - user-facing errors are ConvexError with a fixed, non-leaky message
 */
import { ConvexError } from "convex/values";
import type { Doc, Id } from "../_generated/dataModel";
import type { MutationCtx, QueryCtx } from "../_generated/server";
import {
  getCurrentUser,
  getCurrentUserOrThrowForMutation,
  isCurrentUserAdmin,
  isCurrentUserAdminMutation,
} from "../users";

export const MAX_CART_ITEM_QUANTITY = 99;
export const MAX_CART_ITEM_QUANTITY_MESSAGE =
  "Maximum order limit is 99 per customer";

/** The address OopsSec assigns to every new account (no address editor exists). */
export const DEFAULT_ADDRESS = {
  street: "123 Main Street",
  city: "New York",
  state: "NY",
  zipCode: "10001",
  country: "USA",
};

/** Throw a user-facing error. `data` is the exact string the UI shows. */
export function fail(message: string): never {
  throw new ConvexError(message);
}

export async function requireUserQuery(ctx: QueryCtx): Promise<Doc<"users">> {
  const user = await getCurrentUser(ctx);
  if (!user) fail("Unauthorized");
  return user;
}

export async function requireUser(ctx: MutationCtx): Promise<Doc<"users">> {
  const identity = await ctx.auth.getUserIdentity();
  if (!identity) fail("Unauthorized");
  return await getCurrentUserOrThrowForMutation(ctx);
}

export async function requireAdminQuery(ctx: QueryCtx): Promise<Doc<"users">> {
  const user = await requireUserQuery(ctx);
  if (!(await isCurrentUserAdmin(ctx))) fail("Forbidden");
  return user;
}

export async function requireAdmin(ctx: MutationCtx): Promise<Doc<"users">> {
  const user = await requireUser(ctx);
  if (!(await isCurrentUserAdminMutation(ctx))) fail("Forbidden");
  return user;
}

/** `bob@example.com` -> `Bob` (OopsSec's customer display-name rule). */
export function nameFromEmail(email: string | undefined): string {
  const local = (email ?? "").split("@")[0] ?? "";
  if (!local) return "Customer";
  return local.charAt(0).toUpperCase() + local.slice(1);
}

export function roundMoney(n: number): number {
  return Math.round(n * 100) / 100;
}

/**
 * Demo payment authorisation. This demo store has no real payment provider —
 * real payment capture is out of scope — so this stands in for the provider
 * call a production store would make before fulfilling an order or activating
 * a gift card. It authorises the exact server-computed amount (never a
 * client-supplied one) and returns when it was authorised, so the caller can
 * record that nothing is activated without an explicit payment step. It never
 * handles, stores or logs card data.
 */
export function authorizeDemoPayment(amount: number): { authorizedAt: number; amount: number } {
  if (!Number.isFinite(amount) || amount < 0) fail("Invalid payment amount");
  return { authorizedAt: Date.now(), amount: roundMoney(amount) };
}

/**
 * Fixed-window rate limit stored in Convex. Mutations are serializable, so
 * concurrent callers cannot both slip under the limit.
 */
export async function enforceRateLimit(
  ctx: MutationCtx,
  key: string,
  max: number,
  windowMs: number,
  message = "Too many requests. Please try again later.",
): Promise<void> {
  const now = Date.now();
  const row = await ctx.db
    .query("rateLimits")
    .withIndex("byKey", (q) => q.eq("key", key))
    .unique();
  if (!row || now - row.windowStart >= windowMs) {
    if (row) await ctx.db.patch(row._id, { windowStart: now, count: 1 });
    else await ctx.db.insert("rateLimits", { key, windowStart: now, count: 1 });
    return;
  }
  if (row.count >= max) fail(message);
  await ctx.db.patch(row._id, { count: row.count + 1 });
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Resolve a client-supplied id string to a table id, or null (never throws). */
export function normalize<T extends "products" | "wishlists" | "orders" | "cartItems" | "wishlistItems">(
  ctx: QueryCtx,
  table: T,
  id: string,
): Id<T> | null {
  return ctx.db.normalizeId(table, id);
}

/** Product image URL: an admin upload (Convex storage) wins over the seed URL. */
export async function productImageUrl(
  ctx: QueryCtx,
  product: Doc<"products">,
): Promise<string> {
  if (product.imageStorageId) {
    const url = await ctx.storage.getUrl(product.imageStorageId);
    if (url) return url;
  }
  return product.imageUrl;
}

export async function publicProduct(ctx: QueryCtx, p: Doc<"products">) {
  return {
    id: p._id as string,
    name: p.name,
    price: p.price,
    description: p.description ?? null,
    imageUrl: await productImageUrl(ctx, p),
  };
}
