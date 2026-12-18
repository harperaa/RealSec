/**
 * Challenge 01: Public env variable leak.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/next-public-env-variable-leak
 *
 * OopsSec: the checkout reads NEXT_PUBLIC_PAYMENT_SECRET, so the "secret" is
 * inlined into the client bundle and sent as X-Payment-Auth on every order.
 * RealSec control: no payment secret exists; the only NEXT_PUBLIC_* values the
 * code reads are public by design (Convex URL, Clerk frontend API, site
 * name). Secrets live in Doppler and are read server-side only.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { FLAG_PATTERN, http, httpSkip, readRepoFile, walkRepo } from "./lib.mjs";

const PUBLIC_BY_DESIGN = new Set([
  "NEXT_PUBLIC_CONVEX_URL",
  "NEXT_PUBLIC_CLERK_FRONTEND_API_URL",
  "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY",
  "NEXT_PUBLIC_SITE_NAME",
  "NEXT_PUBLIC_SITE_URL",
  "NEXT_PUBLIC_CLERK_SIGN_IN_URL",
  "NEXT_PUBLIC_CLERK_SIGN_UP_URL",
  "NEXT_PUBLIC_CLERK_SIGN_IN_FORCE_REDIRECT_URL",
  "NEXT_PUBLIC_CLERK_SIGN_UP_FORCE_REDIRECT_URL",
  "NEXT_PUBLIC_CLERK_SIGN_IN_FALLBACK_REDIRECT_URL",
  "NEXT_PUBLIC_CLERK_SIGN_UP_FALLBACK_REDIRECT_URL",
  // Boolean switch for the /login demo box (public demo credentials that are
  // already in the page source); it carries no secret.
  "NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS",
]);

test("source reads no NEXT_PUBLIC_* variable that is not public by design", () => {
  const names = new Set();
  for (const dir of ["app", "lib", "components", "hooks", "convex"]) {
    for (const file of walkRepo(dir)) {
      if (!/\.(ts|tsx|js|mjs)$/.test(file)) continue;
      for (const m of readRepoFile(file).matchAll(/NEXT_PUBLIC_[A-Z0-9_]+/g)) names.add(m[0]);
    }
  }
  const unexpected = [...names].filter((n) => !PUBLIC_BY_DESIGN.has(n));
  assert.deepEqual(unexpected, [], `unexpected public env names: ${unexpected.join(", ")}`);
  assert.ok(![...names].some((n) => /SECRET|PAYMENT|PRIVATE|TOKEN|PASSWORD/.test(n)));
});

test("checkout client sends no payment secret header", () => {
  const checkout = readRepoFile("app/checkout/CheckoutClient.tsx");
  assert.doesNotMatch(checkout, /X-Payment-Auth|PAYMENT_SECRET/i);
});

test("the served checkout page carries no payment secret or flag", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const html = await (await http("/checkout")).text();
  assert.doesNotMatch(html, /PAYMENT_SECRET|X-Payment-Auth/i);
  assert.doesNotMatch(html, FLAG_PATTERN);
});
