import { v } from "convex/values";
import { action, internalMutation, internalQuery, mutation, query } from "./_generated/server";
import { internal } from "./_generated/api";
import type { Id } from "./_generated/dataModel";
import { fail, publicProduct, requireAdmin, requireAdminQuery } from "./lib/store";
import { isCurrentUserAdmin } from "./users";

/** All products in catalogue order (public). */
// @public-endpoint: anonymous catalogue browsing; read-only, public product fields only, bounded result size.
export const list = query({
  args: {},
  handler: async (ctx) => {
    const rows = await ctx.db.query("products").withIndex("bySortOrder").take(500);
    return await Promise.all(rows.map((p) => publicProduct(ctx, p)));
  },
});

/** One product, or null for an unknown/malformed id (public). */
// @public-endpoint: anonymous product pages; read-only, public product fields only.
export const get = query({
  args: { id: v.string() },
  handler: async (ctx, { id }) => {
    const productId = ctx.db.normalizeId("products", id);
    if (!productId) return null;
    const p = await ctx.db.get(productId);
    return p ? await publicProduct(ctx, p) : null;
  },
});

// scorecard:start products-search
/**
 * Product search (replaces the raw-SQL LIKE query). The term is only ever
 * compared as data; it is length-limited and matched case-insensitively
 * against name and description, sorted by name, max 50 results.
 */
// @public-endpoint: anonymous search; read-only, term capped at 100 chars, max 50 public results.
export const search = query({
  args: { q: v.string() },
  handler: async (ctx, { q }) => {
    const term = q.trim().slice(0, 100).toLowerCase();
    if (!term) return { products: [] };
    const rows = await ctx.db.query("products").withIndex("bySortOrder").take(500);
    // SQLi defence: the term is matched as a plain substring of product fields,
    // never interpolated into a query string — there is no SQL to inject into.
    const hits = rows
      .filter(
        (p) =>
          p.name.toLowerCase().includes(term) ||
          (p.description ?? "").toLowerCase().includes(term),
      )
    // scorecard:end products-search
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      .slice(0, 50);
    return { products: await Promise.all(hits.map((p) => publicProduct(ctx, p))) };
  },
});

/** Admin product list, ordered by name. */
export const adminList = query({
  args: {},
  handler: async (ctx) => {
    await requireAdminQuery(ctx);
    const rows = await ctx.db.query("products").take(500);
    rows.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    return await Promise.all(rows.map((p) => publicProduct(ctx, p)));
  },
});

/** Admin: short-lived upload URL for a product image (Convex file storage). */
export const generateImageUploadUrl = mutation({
  args: {},
  handler: async (ctx) => {
    await requireAdmin(ctx);
    return await ctx.storage.generateUploadUrl();
  },
});

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;

// scorecard:start products-setimage
// Malicious-upload defence: a raster upload is accepted only if its MAGIC BYTES
// are a real image (JPEG/PNG/GIF/WebP), never by the client-declared MIME type.
// SVG has no magic bytes (it is text), so it is handled separately: it is
// accepted, but only after DOMPurify strips every active construct from it (see
// setImage below), so the stored file renders as a drawing and can never run a
// script. setImage is admin-only and deletes the stored blob before failing.
/** Identify a raster image by its magic bytes. SVG is handled separately. */
function sniffImageType(b: Uint8Array): string | null {
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  if (
    b.length >= 8 &&
    [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a].every((x, i) => b[i] === x)
  )
    return "image/png";
  if (b.length >= 6) {
    const sig = String.fromCharCode(...b.slice(0, 6));
    if (sig === "GIF87a" || sig === "GIF89a") return "image/gif";
  }
  if (
    b.length >= 12 &&
    String.fromCharCode(...b.slice(0, 4)) === "RIFF" &&
    String.fromCharCode(...b.slice(8, 12)) === "WEBP"
  )
    return "image/webp";
  return null;
}
// scorecard:end products-setimage

/**
 * Admin: attach an uploaded file to a product. A raster upload is accepted only
 * when its bytes really are a JPEG/PNG/GIF/WebP (not the client-declared MIME
 * type); an SVG is accepted but first sanitised into an inert image (scripts and
 * event handlers stripped). The upload is capped at 5 MB, and anything that is
 * neither a valid raster image nor a usable SVG is deleted and rejected.
 */
export const setImage = action({
  args: { productId: v.string(), storageId: v.id("_storage") },
  handler: async (ctx, { productId, storageId }): Promise<{ message: string; imageUrl: string; productName: string }> => {
    const isAdmin =
      (await ctx.auth.getUserIdentity()) !== null && (await ctx.runQuery(internal.products.callerIsAdmin, {}));
    if (!isAdmin) {
      await ctx.storage.delete(storageId);
      fail("Forbidden");
    }
    const blob = await ctx.storage.get(storageId);
    if (!blob) fail("No image file provided");
    if (blob.size > MAX_IMAGE_BYTES) {
      await ctx.storage.delete(storageId);
      fail("File size exceeds 5MB limit");
    }
    const head = new Uint8Array(await blob.slice(0, 16).arrayBuffer());
    if (sniffImageType(head)) {
      // A real raster image: attach the uploaded bytes unchanged.
      return await ctx.runMutation(internal.products.attachImage, { productId, storageId });
    }
    // Not a raster image. Treat it as a candidate SVG: sanitise it into an inert
    // drawing (sanitize-html, Node runtime). A usable SVG comes back as a fresh,
    // script-free blob; anything else returns null and is already deleted.
    const cleanId = await ctx.runAction(internal.productsNode.sanitizeSvgUpload, { storageId });
    if (!cleanId) {
      fail("Invalid file type. Allowed types: JPEG, PNG, GIF, WebP, SVG");
    }
    return await ctx.runMutation(internal.products.attachImage, { productId, storageId: cleanId as Id<"_storage"> });
  },
});

export const callerIsAdmin = internalQuery({
  args: {},
  handler: async (ctx) => {
    const identity = await ctx.auth.getUserIdentity();
    if (!identity) return false;
    return await isCurrentUserAdmin(ctx);
  },
});

export const attachImage = internalMutation({
  args: { productId: v.string(), storageId: v.id("_storage") },
  handler: async (ctx, { productId, storageId }) => {
    await requireAdmin(ctx);
    const id = ctx.db.normalizeId("products", productId);
    const product = id ? await ctx.db.get(id) : null;
    if (!id || !product) {
      await ctx.storage.delete(storageId);
      fail("Product not found");
    }
    if (product.imageStorageId) await ctx.storage.delete(product.imageStorageId);
    await ctx.db.patch(id, { imageStorageId: storageId });
    const imageUrl = (await ctx.storage.getUrl(storageId)) ?? product.imageUrl;
    return { message: "Image uploaded successfully", imageUrl, productName: product.name };
  },
});
