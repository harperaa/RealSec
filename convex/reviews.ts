import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import { enforceRateLimit, fail, requireAdminQuery, requireUser } from "./lib/store";

const MAX_REVIEW_LENGTH = 2000;

/** Reviews for a product, newest first (public). Content is plain text. */
// @public-endpoint: reviews show on public product pages; read-only, max 200 rows, no author ids or emails beyond the display author.
export const listForProduct = query({
  args: { productId: v.string() },
  handler: async (ctx, { productId }) => {
    const id = ctx.db.normalizeId("products", productId);
    if (!id || !(await ctx.db.get(id))) return null;
    const rows = await ctx.db
      .query("reviews")
      .withIndex("byProduct", (q) => q.eq("productId", id))
      .order("desc")
      .take(200);
    return rows.map((r) => ({
      id: r._id as string,
      productId: r.productId as string,
      content: r.content,
      author: r.author,
      createdAt: new Date(r.createdAt).toISOString(),
    }));
  },
});

// scorecard:start reviews-create
/**
 * Post a review. Requires sign-in; the author is the caller's own display name
 * (or "anonymous") chosen server-side, so it cannot be spoofed or used to smuggle a
 * stored payload into another query. Rate limited per user.
 */
export const create = mutation({
  // XSS defence: `content` is accepted as text only (no `author` arg to spoof);
  // it is stored verbatim and rendered as React text on the page, so markup is
  // inert. The author is set server-side below, never from the client.
  args: { productId: v.string(), content: v.string() },
  handler: async (ctx, { productId, content }) => {
    const user = await requireUser(ctx);
    const id = ctx.db.normalizeId("products", productId);
    if (!id || !(await ctx.db.get(id))) fail("Product not found");
    const text = content.trim();
    if (!text) fail("Content is required");
    if (text.length > MAX_REVIEW_LENGTH) fail("Review must be 2000 characters or fewer");
    await enforceRateLimit(ctx, `review:${user._id}`, 5, 60_000);
    // Reviews are public: never fall back to the email address.
    const author = user.displayName?.trim() || "anonymous";
    // scorecard:end reviews-create
    const reviewId = await ctx.db.insert("reviews", {
      productId: id,
      content: text,
      author,
      authorUserId: user._id,
      createdAt: Date.now(),
    });
    return { id: reviewId as string };
  },
});

// scorecard:start reviews-adminlist
/** Admin review list with an optional exact-match author filter. */
export const adminList = query({
  args: { author: v.optional(v.string()) },
  handler: async (ctx, { author }) => {
    // Access-control + 2nd-order-SQLi defence: admin-only, and the stored author
    // is compared by EXACT match over data (no SQL), so a stored payload is never
    // concatenated into a query.
    await requireAdminQuery(ctx);
    // Newest first by the review's own timestamp, as in the reference store.
    const all = (await ctx.db.query("reviews").order("desc").take(1000)).sort((a, b) => b.createdAt - a.createdAt);
    const authors = [...new Set(all.map((r) => r.author))].sort();
    const filtered = author ? all.filter((r) => r.author === author) : all;
    // scorecard:end reviews-adminlist
    const names = new Map<string, string>();
    const reviews = [];
    for (const r of filtered) {
      const key = r.productId as string;
      if (!names.has(key)) names.set(key, (await ctx.db.get(r.productId))?.name ?? "");
      reviews.push({
        id: r._id as string,
        productId: key,
        content: r.content,
        author: r.author,
        createdAt: new Date(r.createdAt).toISOString(),
        productName: names.get(key) ?? "",
      });
    }
    return { reviews, authors };
  },
});
