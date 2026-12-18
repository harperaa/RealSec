/**
 * Challenge 26: Brute force with no rate limiting.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/brute-force-no-rate-limiting
 *
 * OopsSec: POST /api/auth/login accepts unlimited password guesses.
 * RealSec control: there is no app login endpoint; sign-in goes to Clerk,
 * which rate-limits and locks out attempts. Guessable app secrets are rate
 * limited server-side too: gift-card redemption allows 5 attempts per
 * 15 minutes (convex/giftCards.ts), API routes use withRateLimit.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, http, httpSkip, newBackend, readRepoFile, rejects, signIn } from "./lib.mjs";

test("gift-card code guessing is cut off after 5 attempts", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  const mallory = await signIn(t, "mallory@example.com");
  for (let i = 0; i < 5; i++) {
    const res = await mallory.mutation(api.giftCards.redeem, { code: `AAAA-BBBB-CCC${i}` });
    assert.deepEqual(res, { success: false, error: "Invalid or already redeemed gift card code" });
  }
  // Failed guesses must count: the 6th attempt is refused before any lookup.
  await rejects(mallory.mutation(api.giftCards.redeem, { code: "AAAA-BBBB-CCC9" }), "Too many requests");
  const other = await signIn(t, "other@example.com");
  const ok = await other.mutation(api.giftCards.redeem, { code: "AAAA-BBBB-CCC9" });
  assert.equal(ok.success, false, "the limit is per user, other users are unaffected");
});

test("sign-in is delegated to Clerk, not a local password check", () => {
  const form = readRepoFile("app/login/LoginForm.tsx");
  assert.match(form, /useSignIn/);
  assert.doesNotMatch(form, /fetch\(["'`]\/api\/auth/);
});

test("the OopsSec login endpoint does not exist", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (let i = 0; i < 3; i++) {
    const res = await http("/api/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "admin@realsec.test", password: `guess${i}` }),
    });
    assert.ok([403, 404, 405].includes(res.status), `answered ${res.status}`);
  }
});

test("API routes are rate limited", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  // test-rate-limit is the OS's demonstration endpoint: 5 requests/minute per IP.
  let limited = false;
  for (let i = 0; i < 12 && !limited; i++) limited = (await http("/api/test-rate-limit")).status === 429;
  assert.ok(limited, "no 429 after 12 rapid requests");
});
