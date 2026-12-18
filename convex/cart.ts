import { v } from "convex/values";
import { mutation, query, type QueryCtx } from "./_generated/server";
import type { Doc, Id } from "./_generated/dataModel";
import {
  MAX_CART_ITEM_QUANTITY,
  MAX_CART_ITEM_QUANTITY_MESSAGE,
  enforceRateLimit,
  fail,
  productImageUrl,
  requireUser,
  roundMoney,
} from "./lib/store";
import { getCurrentUser } from "./users";

/** Server-side cart snapshot; the total is always computed from current prices. */
export async function loadCart(ctx: QueryCtx, userId: Id<"users">) {
  const rows = await ctx.db
    .query("cartItems")
    .withIndex("byUser", (q) => q.eq("userId", userId))
    .take(200);
  const cartItems = [];
  let total = 0;
  for (const row of rows) {
    const product = await ctx.db.get(row.productId);
    if (!product) continue;
    total += product.price * row.quantity;
    cartItems.push({
      id: row._id as string,
      productId: row.productId as string,
      quantity: row.quantity,
      product: {
        id: product._id as string,
        name: product.name,
        price: product.price,
        imageUrl: await productImageUrl(ctx, product),
      },
    });
  }
  return { cartItems, total: roundMoney(total) };
}

/** The caller's cart. Signed-out callers get an empty cart. */
export const get = query({
  args: {},
  handler: async (ctx) => {
    const user = await getCurrentUser(ctx);
    if (!user) return { cartItems: [], total: 0 };
    return await loadCart(ctx, user._id);
  },
});

function checkQuantity(quantity: number) {
  if (!Number.isInteger(quantity) || quantity < 1) fail("Valid quantity is required");
  if (quantity > MAX_CART_ITEM_QUANTITY) fail(MAX_CART_ITEM_QUANTITY_MESSAGE);
}

export const add = mutation({
  args: { productId: v.string(), quantity: v.number() },
  handler: async (ctx, { productId, quantity }) => {
    const user = await requireUser(ctx);
    checkQuantity(quantity);
    await enforceRateLimit(ctx, `cart:${user._id}`, 60, 60_000);
    const id = ctx.db.normalizeId("products", productId);
    if (!id || !(await ctx.db.get(id))) fail("Product not found");
    const existing = await ctx.db
      .query("cartItems")
      .withIndex("byUserProduct", (q) => q.eq("userId", user._id).eq("productId", id))
      .unique();
    if (existing) {
      if (existing.quantity + quantity > MAX_CART_ITEM_QUANTITY) fail(MAX_CART_ITEM_QUANTITY_MESSAGE);
      await ctx.db.patch(existing._id, { quantity: existing.quantity + quantity });
    } else {
      await ctx.db.insert("cartItems", { userId: user._id, productId: id, quantity });
    }
    return { success: true };
  },
});

async function ownItem(ctx: Parameters<typeof requireUser>[0], user: Doc<"users">, itemId: string) {
  const id = ctx.db.normalizeId("cartItems", itemId);
  const item = id ? await ctx.db.get(id) : null;
  if (!id || !item) fail("Cart item not found");
  if (item.userId !== user._id) fail("Cart item not found");
  return item;
}

export const updateQuantity = mutation({
  args: { itemId: v.string(), quantity: v.number() },
  handler: async (ctx, { itemId, quantity }) => {
    const user = await requireUser(ctx);
    checkQuantity(quantity);
    const item = await ownItem(ctx, user, itemId);
    await ctx.db.patch(item._id, { quantity });
    return { success: true };
  },
});

export const remove = mutation({
  args: { itemId: v.string() },
  handler: async (ctx, { itemId }) => {
    const user = await requireUser(ctx);
    const item = await ownItem(ctx, user, itemId);
    await ctx.db.delete(item._id);
    return { success: true };
  },
});
