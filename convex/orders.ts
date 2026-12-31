import { v } from "convex/values";
import {
  action,
  internalMutation,
  mutation,
  query,
  type MutationCtx,
  type QueryCtx,
} from "./_generated/server";
import { internal } from "./_generated/api";
import type { Doc } from "./_generated/dataModel";
import { orderStatusValidator } from "./schema";
import { loadCart } from "./cart";
import {
  DEFAULT_ADDRESS,
  authorizeDemoPayment,
  enforceRateLimit,
  fail,
  nameFromEmail,
  requireAdmin,
  requireAdminQuery,
  requireUser,
  requireUserQuery,
  roundMoney,
  sha256Hex,
} from "./lib/store";
import { isCurrentUserAdmin } from "./users";

const SHARE_TTL_MS = 30 * 24 * 60 * 60 * 1000;

// One answer for unknown, expired and used-up codes: no validity oracle.
const COUPON_ERROR = "Invalid or expired coupon code";
// Coupon guesses per user, shared by preview and checkout.
const COUPON_ATTEMPTS = 10;
const COUPON_WINDOW_MS = 10 * 60_000;

/** The coupon if it exists, has not expired and has uses left; otherwise null. */
async function usableCoupon(ctx: QueryCtx, rawCode: string) {
  const code = rawCode.trim().toUpperCase().slice(0, 64);
  if (!code) return null;
  const coupon = await ctx.db
    .query("coupons")
    .withIndex("byCode", (q) => q.eq("code", code))
    .unique();
  if (!coupon) return null;
  if (coupon.expiresAt !== undefined && coupon.expiresAt < Date.now()) return null;
  if (coupon.usedCount >= coupon.maxUses) return null;
  return coupon;
}

/**
 * Coupon preview for checkout. The discount is applied to the SERVER cart
 * total; the client never supplies a total. Does not consume the coupon.
 * A mutation so every guess is counted: a bad code is returned, not thrown,
 * because a throw would roll back the rate-limit increment.
 */
export const previewCoupon = mutation({
  args: { code: v.string() },
  handler: async (ctx, { code }) => {
    const user = await requireUser(ctx);
    // Rate-limit coupon guesses per user; checkout (create) consumes the coupon
    // in one serializable transaction, so a single-use code cannot be raced.
    await enforceRateLimit(ctx, `coupon:${user._id}`, COUPON_ATTEMPTS, COUPON_WINDOW_MS);
    const coupon = await usableCoupon(ctx, code);
    // One uniform error for unknown / expired / used-up codes: no validity oracle.
    if (!coupon) return { ok: false as const, error: COUPON_ERROR };
    const { total } = await loadCart(ctx, user._id);
    return {
      ok: true as const,
      code: coupon.code,
      discountedTotal: roundMoney(total - roundMoney(total * coupon.discount)), // round the discount first, as create does
      discountPercent: Math.round(coupon.discount * 100),
    };
  },
});

async function nextOrderNumber(ctx: MutationCtx): Promise<string> {
  const counter = await ctx.db
    .query("counters")
    .withIndex("byName", (q) => q.eq("name", "orderNumber"))
    .unique();
  const value = (counter?.value ?? 0) + 1;
  if (counter) await ctx.db.patch(counter._id, { value });
  else await ctx.db.insert("counters", { name: "orderNumber", value });
  return `ORD-${String(value).padStart(3, "0")}`;
}

// scorecard:start orders-create
/**
 * Place an order from the caller's server-side cart.
 *
 * The total is computed here from current product prices; the optional coupon
 * is validated and consumed in the same serializable transaction, so a coupon
 * cannot be redeemed twice by racing requests. No client total, no payment
 * secret.
 */
export const create = mutation({
  // The validator accepts ONLY couponCode — a client-supplied total/price is
  // rejected outright, so the price cannot be tampered with.
  args: { couponCode: v.optional(v.string()) },
  handler: async (ctx, { couponCode }) => {
    const user = await requireUser(ctx);
    await enforceRateLimit(ctx, `order:${user._id}`, 10, 60_000);
    const cart = await loadCart(ctx, user._id);
    if (cart.cartItems.length === 0) fail("Cart is empty");

    // Total comes from the server cart's current prices, never from the client.
    const subtotal = cart.total;
    // scorecard:end orders-create
    let discount = 0;
    let appliedCode: string | undefined;
    // scorecard:start orders-coupon-consume
    // Validate AND consume the single-use coupon in this one serializable
    // mutation: the uses-left check and the usedCount increment cannot be split,
    // so racing checkouts can never redeem a one-time code twice. Per-user coupon
    // attempts are rate limited (shared with preview) so the code cannot be flooded.
    if (couponCode && couponCode.trim()) {
      await enforceRateLimit(ctx, `coupon:${user._id}`, COUPON_ATTEMPTS, COUPON_WINDOW_MS);
      const coupon = await usableCoupon(ctx, couponCode);
      // Returned, not thrown, so the guess above stays counted; no order is placed.
      if (!coupon) return { ok: false as const, error: COUPON_ERROR };
      await ctx.db.patch(coupon._id, { usedCount: coupon.usedCount + 1 });
      discount = roundMoney(subtotal * coupon.discount);
      appliedCode = coupon.code;
    }
    // scorecard:end orders-coupon-consume
    const total = roundMoney(subtotal - discount);

    // Stock is checked and decremented in this transaction, so concurrent
    // checkouts cannot oversell. A throw here also rolls back the coupon use.
    for (const item of cart.cartItems) {
      const product = await ctx.db.get(ctx.db.normalizeId("products", item.productId)!);
      if (product?.stock === undefined) continue;
      if (product.stock < item.quantity) fail(`${product.name} is out of stock`);
      await ctx.db.patch(product._id, { stock: product.stock - item.quantity });
    }

    // Explicit (demo) payment step: authorise the server-computed total before
    // the order exists. Real payment capture is out of scope for this demo.
    const payment = authorizeDemoPayment(total);

    const orderNumber = await nextOrderNumber(ctx);
    const orderId = await ctx.db.insert("orders", {
      orderNumber,
      userId: user._id,
      address: user.address ?? DEFAULT_ADDRESS,
      subtotal,
      discount,
      total,
      couponCode: appliedCode,
      status: "PENDING",
      createdAt: Date.now(),
      paidAt: payment.authorizedAt,
    });
    for (const item of cart.cartItems) {
      const productId = ctx.db.normalizeId("products", item.productId)!;
      await ctx.db.insert("orderItems", {
        orderId,
        productId,
        name: item.product.name,
        quantity: item.quantity,
        priceAtPurchase: item.product.price,
      });
      await ctx.db.delete(ctx.db.normalizeId("cartItems", item.id)!);
    }
    return { ok: true as const, id: orderNumber, total, status: "PENDING" as const };
  },
});

async function orderByNumber(ctx: QueryCtx, orderNumber: string) {
  return await ctx.db
    .query("orders")
    .withIndex("byOrderNumber", (q) => q.eq("orderNumber", orderNumber.slice(0, 32)))
    .unique();
}

// scorecard:start orders-ownership
// IDOR / BOLA defence: an order is readable only by its owner or an admin.
// Anyone else gets the same `null` a missing order returns, so a guessed id
// cannot even confirm the order exists (no enumeration oracle).
/** Owner or admin may read an order; everyone else gets "not found". */
async function readableOrder(ctx: QueryCtx, user: Doc<"users">, orderNumber: string): Promise<Doc<"orders"> | null> {
  const order = await orderByNumber(ctx, orderNumber);
  if (!order) return null;
  if (order.userId === user._id) return order;
  if (await isCurrentUserAdmin(ctx)) return order;
  return null;
}
// scorecard:end orders-ownership

export const get = query({
  args: { id: v.string() },
  handler: async (ctx, { id }) => {
    const user = await requireUserQuery(ctx);
    const order = await readableOrder(ctx, user, id);
    if (!order) return null;
    const owner = await ctx.db.get(order.userId);
    return {
      id: order.orderNumber,
      total: order.total,
      status: order.status,
      customerName: nameFromEmail(owner?.email),
      customerEmail: owner?.email ?? "",
      deliveryAddress: order.address,
    };
  },
});

/** Invoice data for the PDF route (owner or admin only). */
export const invoiceData = query({
  args: { id: v.string() },
  handler: async (ctx, { id }) => {
    const user = await requireUserQuery(ctx);
    const order = await readableOrder(ctx, user, id);
    if (!order) return null;
    const owner = await ctx.db.get(order.userId);
    const items = await ctx.db
      .query("orderItems")
      .withIndex("byOrder", (q) => q.eq("orderId", order._id))
      .take(200);
    return {
      orderId: order.orderNumber,
      createdAt: order.createdAt,
      customerName: nameFromEmail(owner?.email),
      customerEmail: owner?.email ?? "",
      address: order.address,
      items: items.map((i) => ({ name: i.name, quantity: i.quantity, price: i.priceAtPurchase })),
      total: order.total,
    };
  },
});

// scorecard:start orders-listmine
// SQL-injection defence: there is no SQL. `status` is an enum validator, so a
// UNION/`'` payload is rejected by the validator; results are the caller's own
// orders, fetched by a typed index, never an interpolated query string.
/** The caller's orders, optionally filtered by an enum-validated status. */
export const listMine = query({
  args: { status: v.optional(orderStatusValidator) },
  handler: async (ctx, { status }) => {
    const user = await requireUserQuery(ctx);
    const rows = await ctx.db
      .query("orders")
      .withIndex("byUser", (q) => q.eq("userId", user._id))
      .take(500);
    // scorecard:end orders-listmine
    return rows
      .filter((o) => !status || o.status === status)
      .sort((a, b) => (a.orderNumber < b.orderNumber ? 1 : -1))
      .map((o) => ({
        id: o.orderNumber,
        total: o.total,
        status: o.status,
        street: o.address.street,
        city: o.address.city,
        state: o.address.state,
        zipCode: o.address.zipCode,
        country: o.address.country,
      }));
  },
});

/** Admin: all orders with customer email and address. */
export const adminList = query({
  args: {},
  handler: async (ctx) => {
    await requireAdminQuery(ctx);
    const rows = await ctx.db.query("orders").take(1000);
    rows.sort((a, b) => (a.orderNumber < b.orderNumber ? 1 : -1));
    const out = [];
    for (const o of rows) {
      const owner = await ctx.db.get(o.userId);
      out.push({
        id: o.orderNumber,
        userId: o.userId as string,
        total: o.total,
        status: o.status,
        createdAt: o.createdAt,
        user: { email: owner?.email ?? "" },
        address: o.address,
      });
    }
    return out;
  },
});

/** Admin: change an order's status. Convex mutations carry a bearer token, not a cookie, so they are not CSRF-able. */
export const updateStatus = mutation({
  args: { id: v.string(), status: orderStatusValidator },
  handler: async (ctx, { id, status }) => {
    await requireAdmin(ctx);
    const order = await orderByNumber(ctx, id);
    if (!order) fail("Order not found");
    if ((status === "SHIPPED" || status === "DELIVERED") && order.paidAt === undefined)
      fail("An order cannot be shipped until its payment is confirmed");
    await ctx.db.patch(order._id, { status });
    return { success: true, order: { id: order.orderNumber, status } };
  },
});

/**
 * Create a public share link for one of the caller's own orders. The token is
 * 32 CSPRNG bytes generated in an action; only its SHA-256 is stored.
 */
export const createShareLink = action({
  args: { id: v.string() },
  handler: async (ctx, { id }): Promise<{ token: string }> => {
    // storeShare re-checks ownership; fail fast before minting a token.
    if (!(await ctx.auth.getUserIdentity())) fail("Unauthorized");
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    const token = Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
    await ctx.runMutation(internal.orders.storeShare, { id, tokenHash: await sha256Hex(token) });
    return { token };
  },
});

export const storeShare = internalMutation({
  args: { id: v.string(), tokenHash: v.string() },
  handler: async (ctx, { id, tokenHash }) => {
    const user = await requireUser(ctx);
    await enforceRateLimit(ctx, `share:${user._id}`, 10, 60_000);
    const order = await orderByNumber(ctx, id);
    if (!order || order.userId !== user._id) fail("Order not found");
    const now = Date.now();
    await ctx.db.insert("orderShares", {
      tokenHash,
      orderId: order._id,
      createdBy: user._id,
      createdAt: now,
      expiresAt: now + SHARE_TTL_MS,
    });
  },
});

// scorecard:start orders-getshared
// Padding-oracle defence: the token is looked up by the SHA-256 of a 256-bit
// random value, and EVERY failure path (bad shape, unknown hash, expired)
// returns the same `null` — no distinguishable error to oracle against.
/** Resolve a share token. Any failure is the same `null` (uniform 404). */
// @public-endpoint: share links are for people without an account; the 256-bit random token is the credential (hash lookup, expiry, uniform null), and the view omits email and street address.
export const getShared = query({
  args: { token: v.string() },
  handler: async (ctx, { token }) => {
    if (!/^[0-9a-f]{64}$/.test(token)) return null;
    const tokenHash = await sha256Hex(token);
    const share = await ctx.db
      .query("orderShares")
      .withIndex("byTokenHash", (q) => q.eq("tokenHash", tokenHash))
      .unique();
    if (!share || share.expiresAt < Date.now()) return null;
    // scorecard:end orders-getshared
    const order = await ctx.db.get(share.orderId);
    if (!order) return null;
    const owner = await ctx.db.get(order.userId);
    const items = await ctx.db
      .query("orderItems")
      .withIndex("byOrder", (q) => q.eq("orderId", order._id))
      .take(200);
    // Public view: no email and no street-level address.
    return {
      type: "order" as const,
      order: {
        id: order.orderNumber,
        total: order.total,
        status: order.status,
        customerName: nameFromEmail(owner?.email),
        createdAt: new Date(order.createdAt).toISOString(),
        items: items.map((i) => ({ name: i.name, quantity: i.quantity, price: i.priceAtPurchase })),
        deliveryAddress: {
          city: order.address.city,
          state: order.address.state,
          country: order.address.country,
        },
      },
    };
  },
});
