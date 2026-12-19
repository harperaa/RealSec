import { v } from "convex/values";
import { mutation, query, type QueryCtx } from "./_generated/server";
import type { Doc } from "./_generated/dataModel";
import { enforceRateLimit, fail, publicProduct, requireUser, requireUserQuery } from "./lib/store";
import { getCurrentUser, isCurrentUserAdmin } from "./users";

async function itemsFor(ctx: QueryCtx, wishlist: Doc<"wishlists">) {
  const rows = await ctx.db
    .query("wishlistItems")
    .withIndex("byWishlist", (q) => q.eq("wishlistId", wishlist._id))
    .take(500);
  const items = [];
  for (const row of rows) {
    const product = await ctx.db.get(row.productId);
    if (!product) continue;
    items.push({
      id: row._id as string,
      wishlistId: wishlist._id as string,
      productId: row.productId as string,
      addedAt: new Date(row.addedAt).toISOString(),
      product: await publicProduct(ctx, product),
    });
  }
  return items;
}

/** The caller's own wishlists, most recently updated first. */
export const listMine = query({
  args: {},
  handler: async (ctx) => {
    const user = await getCurrentUser(ctx);
    if (!user) return [];
    const rows = await ctx.db
      .query("wishlists")
      .withIndex("byUser", (q) => q.eq("userId", user._id))
      .take(200);
    rows.sort((a, b) => b.updatedAt - a.updatedAt);
    return await Promise.all(
      rows.map(async (w) => ({
        id: w._id as string,
        name: w.name,
        isPublic: w.isPublic,
        createdAt: new Date(w.createdAt).toISOString(),
        updatedAt: new Date(w.updatedAt).toISOString(),
        items: await itemsFor(ctx, w),
      })),
    );
  },
});

// scorecard:start wishlists-get
/**
 * One wishlist. Readable by its owner, an admin, or anyone when it is public
 * (the public view omits owner email and note). Otherwise `null`, the same as
 * a wishlist that does not exist.
 */
export const get = query({
  args: { id: v.string() },
  handler: async (ctx, { id }) => {
    const user = await requireUserQuery(ctx);
    const wid = ctx.db.normalizeId("wishlists", id);
    const w = wid ? await ctx.db.get(wid) : null;
    if (!w) return null;
    // BOLA defence: only the owner, an admin, or a public list is readable;
    // anyone else gets the same `null` a missing wishlist returns.
    const isOwner = w.userId === user._id;
    const privileged = isOwner || (await isCurrentUserAdmin(ctx));
    if (!privileged && !w.isPublic) return null;
    // scorecard:end wishlists-get
    const owner = privileged ? await ctx.db.get(w.userId) : null;
    return {
      id: w._id as string,
      name: w.name,
      ownerEmail: privileged ? (owner?.email ?? "") : undefined,
      isOwner,
      isPublic: w.isPublic,
      createdAt: new Date(w.createdAt).toISOString(),
      updatedAt: new Date(w.updatedAt).toISOString(),
      items: (await itemsFor(ctx, w)).map((i) => ({
        id: i.id,
        addedAt: i.addedAt,
        product: i.product,
      })),
    };
  },
});

export const create = mutation({
  args: { name: v.string() },
  handler: async (ctx, { name }) => {
    const user = await requireUser(ctx);
    const trimmed = name.trim();
    if (!trimmed) fail("Wishlist name is required");
    if (trimmed.length > 100) fail("Wishlist name must be 100 characters or fewer");
    await enforceRateLimit(ctx, `wishlist:${user._id}`, 20, 60_000);
    const now = Date.now();
    const id = await ctx.db.insert("wishlists", {
      name: trimmed,
      userId: user._id,
      isPublic: false,
      createdAt: now,
      updatedAt: now,
    });
    return { id: id as string };
  },
});

async function ownWishlist(ctx: Parameters<typeof requireUser>[0], user: Doc<"users">, id: string) {
  const wid = ctx.db.normalizeId("wishlists", id);
  const w = wid ? await ctx.db.get(wid) : null;
  // Not found and not-yours are indistinguishable.
  if (!w || w.userId !== user._id) fail("Wishlist not found");
  return w;
}

export const remove = mutation({
  args: { id: v.string() },
  handler: async (ctx, { id }) => {
    const user = await requireUser(ctx);
    const w = await ownWishlist(ctx, user, id);
    const items = await ctx.db
      .query("wishlistItems")
      .withIndex("byWishlist", (q) => q.eq("wishlistId", w._id))
      .take(500);
    for (const i of items) await ctx.db.delete(i._id);
    await ctx.db.delete(w._id);
    return { success: true };
  },
});

export const addItem = mutation({
  args: { id: v.string(), productId: v.string() },
  handler: async (ctx, { id, productId }) => {
    const user = await requireUser(ctx);
    const w = await ownWishlist(ctx, user, id);
    const pid = ctx.db.normalizeId("products", productId);
    if (!pid || !(await ctx.db.get(pid))) fail("Product not found");
    const existing = await ctx.db
      .query("wishlistItems")
      .withIndex("byWishlistProduct", (q) => q.eq("wishlistId", w._id).eq("productId", pid))
      .unique();
    if (existing) fail("Product already in wishlist");
    const now = Date.now();
    await ctx.db.insert("wishlistItems", { wishlistId: w._id, productId: pid, addedAt: now });
    await ctx.db.patch(w._id, { updatedAt: now });
    return { success: true };
  },
});

export const removeItem = mutation({
  args: { id: v.string(), itemId: v.string() },
  handler: async (ctx, { id, itemId }) => {
    const user = await requireUser(ctx);
    const w = await ownWishlist(ctx, user, id);
    const iid = ctx.db.normalizeId("wishlistItems", itemId);
    const item = iid ? await ctx.db.get(iid) : null;
    if (!item || item.wishlistId !== w._id) fail("Item not found in wishlist");
    await ctx.db.delete(item._id);
    await ctx.db.patch(w._id, { updatedAt: Date.now() });
    return { success: true };
  },
});
