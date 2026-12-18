/**
 * Challenge 07: Open redirect to login bypass.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/open-redirect-login-bypass
 *
 * OopsSec: /login?redirect=<anything> navigates there after sign-in,
 * including off-site (https://evil.example/login) and protocol-relative URLs.
 * RealSec control: app/login/authShared.ts `safeRedirect` keeps only
 * same-origin relative paths; everything else falls back to the default.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readRepoFile } from "./lib.mjs";

const { safeRedirect } = await import("../../app/login/authShared.ts");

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
    const out = safeRedirect(evil);
    if (out !== null) {
      const url = new URL(out, "https://realsec.invalid");
      assert.equal(url.origin, "https://realsec.invalid", `${JSON.stringify(evil)} escaped to ${out}`);
      assert.ok(out.startsWith("/") && !out.startsWith("//"), `${JSON.stringify(evil)} became ${out}`);
    }
  }
});

test("same-origin paths are kept", () => {
  assert.equal(safeRedirect("/profile"), "/profile");
  assert.equal(safeRedirect("/orders/search?status=PENDING#top"), "/orders/search?status=PENDING#top");
});

test("the login form only navigates to safeRedirect output", () => {
  const form = readRepoFile("app/login/LoginForm.tsx");
  assert.match(form, /const redirect = safeRedirect\(searchParams\.get\("redirect"\)\)/);
  assert.doesNotMatch(form, /window\.location(\.href)?\s*=/);
});
