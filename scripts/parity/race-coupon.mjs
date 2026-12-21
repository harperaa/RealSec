/**
 * Row #14 — coupon race condition: a true-concurrency redemption burst, run the
 * SAME way against both stores (loopback only).
 *
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/race-condition-coupon-abuse
 *
 * The one-time coupon FLASHSALE (50% off, maxUses 1) is redeemed by N racers
 * who all fire at once. `concurrentRedeem` starts every `fire(i)` before it
 * awaits any of them, so the requests overlap in flight — the TOCTOU window the
 * attack needs.
 *
 *   - OopsSec: checks `usedCount < maxUses`, waits, then increments — two
 *     non-atomic steps. Every racer passes the check before any increment lands,
 *     so the single-use code is applied many times (usedCount climbs past 1).
 *   - RealSec: `orders.create` validates AND consumes the coupon in one Convex
 *     mutation (a serializable transaction). Exactly one racer wins; the rest
 *     re-run and see the coupon used up, so they get the generic
 *     "Invalid or expired coupon code". A second burst of repeated attempts from
 *     one user then trips the per-user coupon rate limit.
 *
 * This module is pure orchestration: it never holds a session, a token, a URL or
 * a flag. The caller supplies `fire(i)` (which performs the real request in the
 * harness's authenticated page) and a `classify` that maps a result to a bucket.
 * The tally is counts only, so nothing sensitive can reach a screenshot.
 */

export const COUPON = "FLASHSALE";
export const RACERS = 6;
export const RATELIMIT_BURST = 12;

export const BUCKETS = ["redeemed", "already-redeemed", "rate-limited", "other"];

/**
 * Fire `fire(0..count-1)` ALL AT ONCE (every promise is created before the first
 * await) and bucket each settled result with `classify`. Returns counts only.
 */
export async function concurrentRedeem(count, fire, classify) {
  const promises = Array.from({ length: count }, (_, i) => Promise.resolve().then(() => fire(i)));
  const settled = await Promise.allSettled(promises);
  const tally = Object.fromEntries(BUCKETS.map((b) => [b, 0]));
  for (const s of settled) {
    const value = s.status === "fulfilled" ? s.value : { error: String(s.reason?.message ?? s.reason ?? "error") };
    const bucket = classify(value);
    tally[BUCKETS.includes(bucket) ? bucket : "other"] += 1;
  }
  return { fired: count, ...tally };
}

const RATE_LIMITED = /too many requests/i;
const COUPON_REJECTED = /invalid or expired coupon/i;

/** Classify a RealSec orders.create / previewCoupon result into a bucket. */
export function classifyRs(r) {
  if (r && r.ok === true) return "redeemed";
  const msg = String((r && (r.error || r.message)) || "");
  if (RATE_LIMITED.test(msg)) return "rate-limited";
  if (COUPON_REJECTED.test(msg)) return "already-redeemed";
  return "other";
}

/**
 * Classify an OopsSec POST /api/orders result. An order that is created with the
 * coupon applied is a redemption; because OopsSec is non-atomic, many of them
 * succeed for the one single-use code. We never inspect or keep the response's
 * `flag` field — only whether an order came back.
 */
export function classifyOss(r) {
  if (r && r.redeemed === true) return "redeemed";
  const msg = String((r && (r.error || r.message)) || "");
  if (RATE_LIMITED.test(msg)) return "rate-limited";
  return "other";
}

/** A short, screenshot-safe tally line (counts only — never a code, token or flag). */
export function tallyLine(t) {
  return BUCKETS.filter((b) => t[b]).map((b) => `${b}: ${t[b]}`).join("   ");
}
