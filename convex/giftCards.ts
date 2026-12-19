import { v } from "convex/values";
import { action, internalMutation, mutation, query } from "./_generated/server";
import { internal } from "./_generated/api";
import { authorizeDemoPayment, enforceRateLimit, fail, requireUser, requireUserQuery, roundMoney, sha256Hex } from "./lib/store";

export const GIFT_CARD_DENOMINATIONS = [25, 50, 100, 500];
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 chars, no I/O/0/1
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// scorecard:start giftcards-create
/**
 * XXXX-XXXX-XXXX from a CSPRNG. 32 is a power of two, so `byte & 31` is
 * unbiased. Runs in an action, where crypto.getRandomValues is real entropy
 * (never seeded from time like the OopsSec LCG).
 */
function generateCode(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  const chars = Array.from(bytes, (b) => CODE_ALPHABET[b & 31]);
  return `${chars.slice(0, 4).join("")}-${chars.slice(4, 8).join("")}-${chars.slice(8).join("")}`;
}
// scorecard:end giftcards-create

function normalizeCode(code: string): string {
  return code.trim().toUpperCase();
}

/** Cards the caller has sent, newest first. The code is never returned. */
export const listMine = query({
  args: {},
  handler: async (ctx) => {
    const user = await requireUserQuery(ctx);
    const rows = await ctx.db
      .query("giftCards")
      .withIndex("byBuyer", (q) => q.eq("buyerId", user._id))
      .order("desc")
      .take(200);
    return rows.map((g) => ({
      id: g._id as string,
      amount: g.amount,
      recipientEmail: g.recipientEmail,
      message: g.message ?? null,
      status: g.status,
      createdAt: new Date(g.createdAt).toISOString(),
      redeemedAt: g.redeemedAt ? new Date(g.redeemedAt).toISOString() : null,
    }));
  },
});

/**
 * Send a gift card. Email delivery is simulated (no mail service is wired up),
 * so the code is returned once to the authenticated buyer; only its SHA-256 is
 * stored. An explicit (demo) payment for the card's amount is authorised before
 * the card is activated; a card without a recorded payment cannot be redeemed.
 */
export const create = action({
  args: { amount: v.number(), recipientEmail: v.string(), message: v.optional(v.string()) },
  handler: async (ctx, args): Promise<{ id: string; amount: number; recipientEmail: string; code: string }> => {
    // insert re-checks via requireUser; fail fast before generating a code.
    if (!(await ctx.auth.getUserIdentity())) fail("Unauthorized");
    if (!GIFT_CARD_DENOMINATIONS.includes(args.amount))
      fail("Select a valid denomination ($25, $50, $100, or $500)");
    const recipientEmail = args.recipientEmail.trim().toLowerCase();
    if (!EMAIL_RE.test(recipientEmail) || recipientEmail.length > 254)
      fail("A valid recipient email is required");
    const message = args.message?.trim() || undefined;
    if (message && message.length > 500) fail("Message must be 500 characters or fewer");
    const code = generateCode();
    const id: string = await ctx.runMutation(internal.giftCards.insert, {
      amount: args.amount,
      recipientEmail,
      message,
      codeHash: await sha256Hex(code),
    });
    return { id, amount: args.amount, recipientEmail, code };
  },
});

export const insert = internalMutation({
  args: {
    amount: v.number(),
    recipientEmail: v.string(),
    message: v.optional(v.string()),
    codeHash: v.string(),
  },
  handler: async (ctx, args) => {
    const user = await requireUser(ctx);
    await enforceRateLimit(ctx, `giftcard:${user._id}`, 10, 60 * 60_000);
    // Explicit (demo) payment for the card's amount; real capture is out of scope.
    const payment = authorizeDemoPayment(args.amount);
    const id = await ctx.db.insert("giftCards", {
      ...args,
      status: "PENDING",
      buyerId: user._id,
      createdAt: Date.now(),
      paidAt: payment.authorizedAt,
    });
    return id as string;
  },
});

/**
 * Redeem a code into the caller's store credit. Lookup is by hash, attempts
 * are rate limited (failed and successful alike), and the status flip and
 * credit happen in one serializable transaction.
 */
export const redeem = mutation({
  args: { code: v.string() },
  handler: async (ctx, { code }) => {
    const user = await requireUser(ctx);
    await enforceRateLimit(ctx, `redeem:${user._id}`, 5, 15 * 60_000);
    const normalized = normalizeCode(code).slice(0, 32);
    const hash = await sha256Hex(normalized);
    const found = await ctx.db
      .query("giftCards")
      .withIndex("byCodeHash", (q) => q.eq("codeHash", hash))
      .unique();
    // Wrong guesses are returned, not thrown: a throw rolls back the whole
    // mutation, including the rate-limit increment above, and guesses would
    // never be counted.
    if (!found || found.status !== "PENDING")
      return { success: false as const, error: "Invalid or already redeemed gift card code" };
    if (found.buyerId === user._id)
      return { success: false as const, error: "You cannot redeem a gift card you sent yourself" };
    // Defence in depth: a card is activated with a payment at creation, so one
    // without a recorded payment should never exist; refuse it if it does.
    if (found.paidAt === undefined)
      return { success: false as const, error: "This gift card is not active yet" };
    const now = Date.now();
    await ctx.db.patch(found._id, { status: "REDEEMED", redeemedAt: now, redeemedById: user._id });
    const balance = roundMoney((user.creditBalance ?? 0) + found.amount);
    await ctx.db.patch(user._id, { creditBalance: balance });
    return { success: true as const, amount: found.amount, balance };
  },
});

/**
 * Activate a card once its payment is confirmed. Internal only: no client can
 * call it. A payment provider's verified webhook (or an operator via the
 * Convex dashboard) calls it; no payment provider is wired up yet.
 */
export const markPaid = internalMutation({
  args: { id: v.id("giftCards") },
  handler: async (ctx, { id }) => {
    const card = await ctx.db.get(id);
    if (!card) fail("Gift card not found");
    if (card.paidAt === undefined) await ctx.db.patch(id, { paidAt: Date.now() });
  },
});

/** Email delivery is not configured; same behaviour as OopsSec. */
export const resend = mutation({
  args: { id: v.string() },
  handler: async (ctx) => {
    await requireUser(ctx);
    fail("Email service temporarily unavailable. Please try again later.");
  },
});
