import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";
import { paymentAttemptSchemaValidator } from "./paymentAttemptTypes";
import { securityTables } from "secure-vibe-runtime/convex";

export const addressValidator = v.object({
  street: v.string(),
  city: v.string(),
  state: v.string(),
  zipCode: v.string(),
  country: v.string(),
});

export const orderStatusValidator = v.union(
  v.literal("PENDING"),
  v.literal("PROCESSING"),
  v.literal("SHIPPED"),
  v.literal("DELIVERED"),
  v.literal("CANCELLED"),
);

export default defineSchema({
    // scorecard:start schema-users
    // Weak-password-hash defence: the users table stores NO password and NO
    // password hash. Authentication is delegated entirely to Clerk, so there is
    // no MD5 (or any) credential digest in this database to leak or crack —
    // only Clerk identifiers and server-owned profile fields live here.
    users: defineTable({
      name: v.string(),
      // this the Clerk ID, stored in the subject JWT field
      externalId: v.string(),
      // Primary email from Clerk
      email: v.optional(v.string()),
      // Whether Clerk has verified that primary email. Optional so rows written
      // before this field existed stay valid; see isAdminUser in users.ts.
      emailVerified: v.optional(v.boolean()),
      // Clerk's updated_at of the last webhook snapshot applied, so an older
      // snapshot delivered late cannot overwrite newer state.
      clerkUpdatedAt: v.optional(v.number()),
      // RealSec store profile. Server-owned: creditBalance is only changed by
      // gift-card redemption; displayName/bio are the only user-editable fields.
      displayName: v.optional(v.string()),
      bio: v.optional(v.string()),
      creditBalance: v.optional(v.number()),
      address: v.optional(addressValidator),
    })
      .index("byExternalId", ["externalId"])
      .index("byEmail", ["email"]),
    // scorecard:end schema-users

    paymentAttempts: defineTable(paymentAttemptSchemaValidator)
      .index("byPaymentId", ["payment_id"])
      .index("byUserId", ["userId"])
      .index("byPayerUserId", ["payer.user_id"]),

    // ---------------------------------------------------------------------
    // RealSec store tables (port of the OopsSec Store data model).
    // Every read/write goes through convex/*.ts functions that check the
    // caller's identity and ownership; there is no raw query surface.
    // ---------------------------------------------------------------------
    products: defineTable({
      name: v.string(),
      price: v.number(),
      description: v.optional(v.string()),
      imageUrl: v.string(),
      // Admin-uploaded replacement image in Convex file storage (served from
      // the Convex storage origin, never from the app origin).
      imageStorageId: v.optional(v.id("_storage")),
      sortOrder: v.number(),
      // Units in stock; unset means stock is not tracked for this product.
      // Checkout checks and decrements it in the order's transaction.
      stock: v.optional(v.number()),
    }).index("bySortOrder", ["sortOrder"]),

    reviews: defineTable({
      productId: v.id("products"),
      content: v.string(),
      // Display name chosen by the server from the signed-in user's profile.
      author: v.string(),
      authorUserId: v.optional(v.id("users")),
      createdAt: v.number(),
    })
      .index("byProduct", ["productId"])
      .index("byAuthor", ["author"]),

    cartItems: defineTable({
      userId: v.id("users"),
      productId: v.id("products"),
      quantity: v.number(),
    })
      .index("byUser", ["userId"])
      .index("byUserProduct", ["userId", "productId"]),

    orders: defineTable({
      // Human-facing order number (ORD-001...). Not a capability: every read
      // checks ownership.
      orderNumber: v.string(),
      userId: v.id("users"),
      address: addressValidator,
      subtotal: v.number(),
      discount: v.number(),
      total: v.number(),
      couponCode: v.optional(v.string()),
      status: orderStatusValidator,
      createdAt: v.number(),
      // Set only by orders.markPaid (internal: payment webhook or operator).
      // An unpaid order cannot be shipped or delivered.
      paidAt: v.optional(v.number()),
    })
      .index("byOrderNumber", ["orderNumber"])
      .index("byUser", ["userId"]),

    orderItems: defineTable({
      orderId: v.id("orders"),
      productId: v.id("products"),
      name: v.string(),
      quantity: v.number(),
      priceAtPurchase: v.number(),
    }).index("byOrder", ["orderId"]),

    // Opaque random share links (replaces the AES-CBC share token). Only the
    // SHA-256 of the token is stored.
    orderShares: defineTable({
      tokenHash: v.string(),
      orderId: v.id("orders"),
      createdBy: v.id("users"),
      createdAt: v.number(),
      expiresAt: v.number(),
    })
      .index("byTokenHash", ["tokenHash"])
      .index("byOrder", ["orderId"]),

    counters: defineTable({ name: v.string(), value: v.number() }).index(
      "byName",
      ["name"],
    ),

    wishlists: defineTable({
      name: v.string(),
      userId: v.id("users"),
      isPublic: v.boolean(),
      note: v.optional(v.string()),
      createdAt: v.number(),
      updatedAt: v.number(),
    }).index("byUser", ["userId"]),

    wishlistItems: defineTable({
      wishlistId: v.id("wishlists"),
      productId: v.id("products"),
      addedAt: v.number(),
    })
      .index("byWishlist", ["wishlistId"])
      .index("byWishlistProduct", ["wishlistId", "productId"]),

    coupons: defineTable({
      code: v.string(),
      discount: v.number(),
      maxUses: v.number(),
      usedCount: v.number(),
      expiresAt: v.optional(v.number()),
    }).index("byCode", ["code"]),

    giftCards: defineTable({
      // SHA-256 of the CSPRNG redemption code; the code itself is never stored.
      codeHash: v.string(),
      amount: v.number(),
      recipientEmail: v.string(),
      message: v.optional(v.string()),
      status: v.union(v.literal("PENDING"), v.literal("REDEEMED")),
      buyerId: v.id("users"),
      createdAt: v.number(),
      // Set only by giftCards.markPaid (internal: payment webhook or dashboard).
      // Unpaid cards cannot be redeemed, so no store credit is minted for free.
      paidAt: v.optional(v.number()),
      redeemedAt: v.optional(v.number()),
      redeemedById: v.optional(v.id("users")),
    })
      .index("byCodeHash", ["codeHash"])
      .index("byBuyer", ["buyerId"]),

    supplierOrders: defineTable({
      supplierId: v.string(),
      orderId: v.string(),
      total: v.number(),
      notes: v.optional(v.string()),
      channel: v.union(v.literal("XML_IMPORT"), v.literal("PARTNER_PORTAL")),
      createdAt: v.number(),
    }).index("byChannel", ["channel"]),

    // Partner API credentials. A partner authenticates with an opaque random
    // bearer key; only its SHA-256 is stored (the key itself is shown once at
    // issuance), and the key is bound server-side to exactly one supplierId.
    // Authorization is the key's own supplierId — never a value in the request
    // — so there is no object-level access to tamper with, and there is no JWT
    // and no published key, so the RS256→HS256 algorithm-confusion class that
    // broke OopsSec's partner API cannot exist here.
    partnerApiKeys: defineTable({
      keyHash: v.string(),
      supplierId: v.string(),
      label: v.string(),
      createdAt: v.number(),
      revokedAt: v.optional(v.number()),
    })
      .index("byKeyHash", ["keyHash"])
      .index("bySupplier", ["supplierId"]),

    streamConfig: defineTable({
      title: v.string(),
      liveVideoId: v.string(),
      rtmpUrl: v.string(),
      // Server-only. Never returned by any query (admin sees a masked value).
      streamKey: v.string(),
      isLive: v.boolean(),
      updatedAt: v.number(),
    }),

    visitorLogs: defineTable({
      ip: v.string(),
      userAgent: v.optional(v.string()),
      path: v.string(),
      createdAt: v.number(),
    })
      .index("byIp", ["ip"])
      .index("byCreatedAt", ["createdAt"]),

    supportTickets: defineTable({
      email: v.string(),
      title: v.string(),
      description: v.string(),
      // Stored as text only. The server never fetches it (no SSRF).
      screenshotUrl: v.optional(v.string()),
      userId: v.optional(v.id("users")),
      status: v.literal("OPEN"),
      createdAt: v.number(),
    }),

    // Fixed-window counters for rate limiting inside Convex mutations.
    rateLimits: defineTable({
      key: v.string(),
      windowStart: v.number(),
      count: v.number(),
    }).index("byKey", ["key"]),

    // Security log tables (securityEvents, securityEventCounts,
    // securityCountsRebuild): owned by the secure-vibe-runtime package so index
    // and field changes ship as a package update. See docs/security/AUDIT_LOGGING.md.
    ...securityTables,
  });