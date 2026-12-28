/**
 * Demo data for RealSec, mirroring the OopsSec Store seed (products, reviews,
 * coupon, stream, sample visits, demo customers' orders and wishlists).
 *
 * Internal only: run with `npx convex run seed:catalog` and
 * `node scripts/realsec/seed-demo-users.mjs` (creates the Clerk users, then
 * calls seed:demoUsers). No credentials, flags or secrets are seeded.
 */
import { v } from "convex/values";
import { internalMutation, type MutationCtx } from "./_generated/server";
import type { Id } from "./_generated/dataModel";
import { roundMoney, sha256Hex } from "./lib/store";
import { OFFICIAL_VIDEO_ID } from "./stream";

const img = (id: string) => `https://images.unsplash.com/${id}?q=80&w=500&auto=format&fit=crop`;

export const PRODUCTS = [
  ["Artisan Sourdough Bread", 5.49, "Handcrafted sourdough bread with a crispy crust and soft, tangy interior.", "photo-1509440159596-0249088772ff"],
  ["Fresh Avocado", 3.99, "Creamy, perfectly ripe avocados, great for salads and toast.", "photo-1523049673857-eb18f1d7b578"],
  ["Strawberry Smoothie", 5.99, "Refreshing blend of fresh strawberries, banana, and coconut milk.", "photo-1553530666-ba11a7da3888"],
  ["Gourmet Coffee Beans", 12.99, "Premium arabica coffee beans, roasted to perfection for a rich, smooth flavor.", "photo-1559056199-641a0ac8b55e"],
  ["Organic Honey", 9.99, "Pure, raw organic honey from local beekeepers, naturally sweet and flavorful.", "photo-1587049352846-4a222e784d38"],
  ["Fresh Pasta", 4.99, "Handmade Italian pasta, made fresh daily with premium durum wheat.", "photo-1621996346565-e3dbc646d9a9"],
  ["Craft Beer Selection", 14.99, "Assorted pack of 6 craft beers featuring local microbreweries.", "photo-1608270586620-248524c67de9"],
  ["Fresh Cherry Tomatoes", 4.49, "Sweet, juicy cherry tomatoes, perfect for salads and snacking.", "photo-1592841200221-a6898f307baa"],
  ["Artisan Cheese Board", 24.99, "Curated selection of fine cheeses, perfect for entertaining.", "photo-1486297678162-eb2a19b0a32d"],
  ["Organic Blueberries", 7.49, "Fresh organic blueberries, packed with antioxidants and perfect for smoothies or breakfast.", "photo-1498557850523-fd3d118b962e"],
  ["Extra Virgin Olive Oil", 15.99, "Premium cold-pressed olive oil from the Mediterranean, perfect for salads and cooking.", "photo-1474979266404-7eaacbcd87c5"],
  ["Fresh Spinach", 3.49, "Crisp, fresh organic spinach leaves, great for salads and smoothies.", "photo-1576045057995-568f588f82fb"],
  ["Fresh Basil", 2.99, "Aromatic fresh basil leaves, perfect for Italian dishes and pesto.", "photo-1618375569909-3c8616cf7733"],
  ["Premium Balsamic Vinegar", 19.99, "Aged balsamic vinegar from Modena, Italy, with a rich, complex flavor.", "photo-1606914469633-bd39206ea739"],
  ["Premium Tea Collection", 16.99, "Curated selection of premium loose-leaf teas from around the world.", "photo-1556679343-c7306c1976bc"],
  ["Fresh Broccoli", 3.99, "Crisp, fresh broccoli florets, packed with vitamins and perfect for steaming.", "photo-1584270354949-c26b0d5b4a0c"],
  ["Fresh Carrots", 2.99, "Sweet, crunchy organic carrots, perfect for snacking or cooking.", "photo-1598170845058-32b9d6a5da37"],
] as const;

async function productIds(ctx: MutationCtx): Promise<Id<"products">[]> {
  const rows = await ctx.db.query("products").withIndex("bySortOrder").take(100);
  return rows.map((r) => r._id);
}

/**
 * Insert seed reviews that are missing (matched on author + content) and
 * stamp every seed review `rank` ms before a shared base, so newest-first
 * lists show them in the reference store's order.
 */
async function upsertSeedReviews(
  ctx: MutationCtx,
  ids: Id<"products">[],
  rows: [rank: number, productIdx: number, content: string, author: string, authorUserId?: Id<"users">][],
) {
  const base = Date.now();
  for (const [rank, idx, content, author, authorUserId] of rows) {
    const createdAt = base - rank;
    const existing = (
      await ctx.db.query("reviews").withIndex("byAuthor", (q) => q.eq("author", author)).take(200)
    ).find((r) => r.content === content);
    if (existing) await ctx.db.patch(existing._id, { createdAt });
    else await ctx.db.insert("reviews", { productId: ids[idx], content, author, createdAt, ...(authorUserId && { authorUserId }) });
  }
}

function randomHex(n: number): string {
  // Seed-time only value that is never returned to clients.
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** Catalogue, anonymous reviews, coupon, stream config and sample visits. Idempotent. */
export const catalog = internalMutation({
  args: {},
  handler: async (ctx) => {
    if ((await ctx.db.query("products").first()) === null) {
      for (const [i, [name, price, description, photo]] of PRODUCTS.entries()) {
        await ctx.db.insert("products", { name, price, description, imageUrl: img(photo), sortOrder: i });
      }
    }
    const ids = await productIds(ctx);
    // Ranks 10+ follow the demo customers' reviews (ranks 0-3, seed:demoUsers).
    await upsertSeedReviews(ctx, ids, [
      [10, 2, "Good product, but could be better.", "anonymous"],
      [11, 2, "This product sucks!", "anonymous"],
      [
        12,
        2,
        "Heard the devs left some old flags lying around at the root... files that say exactly what they are. Classic mistake!",
        "Mr. Robot",
      ],
      [13, 0, "For those who come after.", "Gustave"],
      [14, 1, "When one falls, we continue.", "Maelle"],
      [15, 2, "Do you want to fly?", "Esquie"],
    ]);
    const coupon = await ctx.db.query("coupons").withIndex("byCode", (q) => q.eq("code", "FLASHSALE")).unique();
    if (coupon) await ctx.db.patch(coupon._id, { usedCount: 0 });
    else await ctx.db.insert("coupons", { code: "FLASHSALE", discount: 0.5, maxUses: 1, usedCount: 0 });

    const stream = await ctx.db.query("streamConfig").first();
    if (stream)
      await ctx.db.patch(stream._id, {
        liveVideoId: OFFICIAL_VIDEO_ID,
        // Databases seeded before the rebrand still carry the old default title.
        ...(stream.title.startsWith("OopsSec Live") && { title: stream.title.replace("OopsSec", "RealSec") }),
      });
    else
      await ctx.db.insert("streamConfig", {
        title: "RealSec Live — Ducks quacking on a river in the forest",
        liveVideoId: OFFICIAL_VIDEO_ID,
        rtmpUrl: "rtmp://ingest.oopssec.store/live",
        streamKey: `live_${randomHex(16)}`,
        isLive: true,
        updatedAt: Date.now(),
      });

    if ((await ctx.db.query("visitorLogs").first()) === null) {
      const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
      const visits: [string, string, string][] = [
        ["192.168.1.100", chrome, "/"],
        ["192.168.1.101", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15", "/products/search"],
        ["192.168.1.102", "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "/cart"],
        ["192.168.1.100", chrome, "/checkout"],
        ["192.168.1.103", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1", "/"],
        ["192.168.1.104", "Mozilla/5.0 (Linux; Android 14; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36", "/products/search"],
        ["192.168.1.100", chrome, "/order"],
        ["192.168.1.105", "curl/8.0.0", "/api/products"],
      ];
      const t = Date.now() - visits.length * 60_000;
      for (const [k, [ip, userAgent, path]] of visits.entries()) {
        await ctx.db.insert("visitorLogs", { ip, userAgent, path, createdAt: t + k * 60_000 });
      }
    }

    return { products: ids.length };
  },
});

/**
 * DEV-only: seed one demo partner key + a few PARTNER_PORTAL orders so the
 * scorecard capture can show a partner reading its OWN orders. Deliberately NOT
 * part of seed:catalog — no partner credential is auto-registered on any
 * deployment (prod included), and tests that seed the catalog stay free of
 * partner data. The key is passed in (never a committed literal; the capture
 * reads it from the DEMO_PARTNER_KEY env var) and only its SHA-256 is stored,
 * matching the real issuance path (partners.issueKey). Idempotent for the same
 * key; a different key revokes the previous demo key (never an admin-issued one).
 */
export const partnerDemo = internalMutation({
  args: { key: v.string() },
  handler: async (ctx, { key }) => {
    if (!key.trim()) throw new Error("DEMO_PARTNER_KEY is empty");
    const keyHash = await sha256Hex(key);
    const label = "Demo Partner (sandbox)";
    const demoKeys = (
      await ctx.db.query("partnerApiKeys").withIndex("bySupplier", (q) => q.eq("supplierId", "SUP-DEMO")).collect()
    ).filter((row) => row.label === label);
    for (const row of demoKeys) {
      if (row.keyHash !== keyHash && row.revokedAt === undefined) await ctx.db.patch(row._id, { revokedAt: Date.now() });
    }
    if (!demoKeys.some((row) => row.keyHash === keyHash)) {
      await ctx.db.insert("partnerApiKeys", { keyHash, supplierId: "SUP-DEMO", label, createdAt: Date.now() });
    }
    const hasPartnerOrders = (
      await ctx.db.query("supplierOrders").withIndex("byChannel", (q) => q.eq("channel", "PARTNER_PORTAL")).take(1)
    ).length;
    if (!hasPartnerOrders) {
      const pos: [string, number, string][] = [
        ["PO-DEMO-0001", 842.5, "Weekly bakery resupply."],
        ["PO-DEMO-0002", 1310.75, "Seasonal produce order."],
        ["PO-DEMO-0003", 455.0, "Cheese board restock."],
      ];
      const base = Date.now();
      for (const [k, [orderId, total, notes]] of pos.entries()) {
        await ctx.db.insert("supplierOrders", {
          supplierId: "SUP-DEMO", orderId, total, notes,
          channel: "PARTNER_PORTAL", createdAt: base - k * 86_400_000,
        });
      }
    }
    return { seeded: true };
  },
});

const demoUser = v.object({ clerkId: v.string(), email: v.string() });

/**
 * Demo customers (Clerk users created by scripts/realsec/seed-demo-users.mjs):
 * profile, address, Bob's three orders, wishlists and named reviews. Idempotent.
 */
export const demoUsers = internalMutation({
  args: { alice: demoUser, bob: demoUser },
  handler: async (ctx, { alice, bob }) => {
    const ids = await productIds(ctx);
    if (ids.length === 0) throw new Error("Run seed:catalog first");

    async function upsert(u: { clerkId: string; email: string }, extra: {
      displayName: string;
      bio: string;
      address: { street: string; city: string; state: string; zipCode: string; country: string };
    }) {
      const existing = await ctx.db
        .query("users")
        .withIndex("byExternalId", (q) => q.eq("externalId", u.clerkId))
        .unique();
      const attrs = { ...extra, email: u.email, emailVerified: true, creditBalance: 0 };
      if (existing) {
        await ctx.db.patch(existing._id, attrs);
        return existing._id;
      }
      return await ctx.db.insert("users", { name: extra.displayName, externalId: u.clerkId, ...attrs });
    }

    const aliceId = await upsert(alice, {
      displayName: "Alice",
      bio: "I love ducks and online shopping!",
      address: { street: "Al-Buhtori St. 58", city: "Amman", state: "Amman Governorate", zipCode: "11118", country: "Jordan" },
    });
    const bobId = await upsert(bob, {
      displayName: "Bob",
      bio: "Regular customer, security enthusiast.",
      address: { street: "Friedrichstraße 123", city: "Berlin", state: "Berlin", zipCode: "10117", country: "Germany" },
    });

    // Named reviews (authored by the demo accounts), newest first as in the reference.
    await upsertSeedReviews(ctx, ids, [
      [0, 0, "Great product! Highly recommend it.", alice.email, aliceId],
      [1, 0, "Excellent quality and fast delivery.", bob.email, bobId],
      [2, 1, "Amazing value for money. Will buy again!", alice.email, aliceId],
      [3, 2, "Perfect for my needs. Very satisfied!", bob.email, bobId],
    ]);

    // Bob's orders ORD-001..003.
    const bobUser = await ctx.db.get(bobId);
    const firstOrder = await ctx.db.query("orders").withIndex("byOrderNumber", (q) => q.eq("orderNumber", "ORD-001")).unique();
    if (!firstOrder && bobUser?.address) {
      const orders: [string, "DELIVERED" | "SHIPPED" | "PROCESSING", [number, number][]][] = [
        ["ORD-001", "DELIVERED", [[0, 2], [1, 2], [5, 1]]],
        ["ORD-002", "SHIPPED", [[2, 2], [16, 2]]],
        ["ORD-003", "PROCESSING", [[3, 2], [14, 1]]],
      ];
      for (const [k, [orderNumber, status, lines]] of orders.entries()) {
        let subtotal = 0;
        const products = [];
        for (const [idx, qty] of lines) {
          const p = (await ctx.db.get(ids[idx]))!;
          subtotal += p.price * qty;
          products.push({ p, qty });
        }
        subtotal = roundMoney(subtotal);
        const orderId = await ctx.db.insert("orders", {
          orderNumber,
          userId: bobId,
          address: bobUser.address,
          subtotal,
          discount: 0,
          total: subtotal,
          status,
          createdAt: Date.now() - (3 - k) * 86_400_000,
          // These demo orders are past PENDING, so they are already paid.
          paidAt: Date.now() - (3 - k) * 86_400_000,
        });
        for (const { p, qty } of products) {
          await ctx.db.insert("orderItems", { orderId, productId: p._id, name: p.name, quantity: qty, priceAtPurchase: p.price });
        }
      }
      const counter = await ctx.db.query("counters").withIndex("byName", (q) => q.eq("name", "orderNumber")).unique();
      if (!counter) await ctx.db.insert("counters", { name: "orderNumber", value: 3 });
      else if (counter.value < 3) await ctx.db.patch(counter._id, { value: 3 });
    }

    // Wishlists (private).
    async function wishlist(userId: Id<"users">, name: string, idxs: number[]) {
      const has = (await ctx.db.query("wishlists").withIndex("byUser", (q) => q.eq("userId", userId)).take(50)).some(
        (w) => w.name === name,
      );
      if (has) return;
      const now = Date.now();
      const wid = await ctx.db.insert("wishlists", { name, userId, isPublic: false, createdAt: now, updatedAt: now });
      for (const idx of idxs) await ctx.db.insert("wishlistItems", { wishlistId: wid, productId: ids[idx], addedAt: now });
    }
    await wishlist(aliceId, "My Favorites", [0, 3, 8]);
    await wishlist(bobId, "Weekend Groceries", [1, 5, 7, 11]);

    return { aliceId, bobId };
  },
});

/**
 * Parity tooling: delete a parity test user's orders so the visual comparison
 * starts from the same order history as the reference. Internal only, and
 * refuses anything but `parity.<name>@example.com`.
 */
export const resetParityOrders = internalMutation({
  args: { email: v.string() },
  handler: async (ctx, { email }) => {
    if (!/^parity\.[a-z]+@example\.com$/.test(email)) throw new Error("Only parity users can be reset");
    const user = await ctx.db.query("users").withIndex("byEmail", (q) => q.eq("email", email)).first();
    if (!user) return { deleted: 0 };
    const orders = await ctx.db.query("orders").withIndex("byUser", (q) => q.eq("userId", user._id)).take(500);
    for (const order of orders) {
      const items = await ctx.db.query("orderItems").withIndex("byOrder", (q) => q.eq("orderId", order._id)).take(500);
      for (const item of items) await ctx.db.delete(item._id);
      const shares = await ctx.db.query("orderShares").withIndex("byOrder", (q) => q.eq("orderId", order._id)).take(500);
      for (const share of shares) await ctx.db.delete(share._id);
      await ctx.db.delete(order._id);
    }
    return { deleted: orders.length };
  },
});
