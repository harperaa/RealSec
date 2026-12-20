/**
 * Challenge 07: Open redirect to login bypass.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/open-redirect-login-bypass
 *
 * OopsSec: /login?redirect=<anything> navigates there after sign-in,
 * including off-site (https://evil.example/login), protocol-relative URLs and
 * SAME-ORIGIN internal pages (/internal/oauth/callback, the writeup's exploit).
 * RealSec control: app/login/authShared.ts `safeRedirect` honours only an
 * allowlist of authorized post-login destinations; same-origin alone is not
 * enough. Everything else falls back to the default.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readRepoFile, walkRepo } from "./lib.mjs";

const { safeRedirect, POST_LOGIN_DESTINATIONS } = await import("../../app/login/authShared.ts");

test("off-site and scheme-smuggling redirect targets are dropped", () => {
  for (const evil of [
    "https://evil.example/login",
    "http://evil.example",
    "//evil.example/login",
    "/\\evil.example",
    "\\\\evil.example",
    "javascript:alert(document.cookie)",
    "JaVaScRiPt:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "/%2F%2Fevil.example",
    "/\tevil",
    "https:evil.example",
    "",
    null,
    undefined,
  ]) {
    assert.equal(safeRedirect(evil), null, `${JSON.stringify(evil)} was honoured`);
  }
});

test("same-origin but unauthorized targets are dropped (same-origin is not enough)", () => {
  for (const internal of [
    "/internal/oauth/callback", // the OopsSec writeup's same-origin exploit target
    "/sso-callback", // Clerk's OAuth return page, never a post-login destination
    "/monitoring/siem",
    "/api/csrf",
    "/login?redirect=https://evil.example",
    "/profile/../internal/oauth/callback",
    "/profile/",
    "/PROFILE",
  ]) {
    assert.equal(safeRedirect(internal), null, `${internal} was honoured`);
  }
});

test("authorized destinations are kept, without attacker query or fragment", () => {
  assert.equal(safeRedirect("/profile"), "/profile");
  assert.equal(safeRedirect("/admin/products"), "/admin/products");
  assert.equal(safeRedirect("/checkout/redeem?code=ATTACKER#x"), "/checkout/redeem");
});

test("every in-app login redirect the app emits is on the allowlist", () => {
  const emitted = new Set();
  for (const file of walkRepo("app")) {
    if (!/\.(ts|tsx)$/.test(file)) continue;
    const src = readRepoFile(file);
    for (const m of src.matchAll(/\/login\?redirect=(\/[^"'`$&#\s]+)/g)) emitted.add(m[1]);
    for (const m of src.matchAll(/useAdminGate\("([^"]+)"\)/g)) emitted.add(m[1]);
  }
  assert.ok(emitted.size >= 5, "expected to find the app's login-redirect callers");
  for (const p of emitted) assert.ok(POST_LOGIN_DESTINATIONS.has(p), `${p} is sent to /login?redirect= but is not authorized`);
});

test("the login form only navigates to safeRedirect output", () => {
  const form = readRepoFile("app/login/LoginForm.tsx");
  assert.match(form, /const redirect = safeRedirect\(searchParams\.get\("redirect"\)\)/);
  assert.doesNotMatch(form, /window\.location(\.href)?\s*=/);
});
