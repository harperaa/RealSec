/**
 * Challenge 18: CSRF + self-XSS profile takeover chain.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/self-xss-csrf-profile-takeover
 *
 * OopsSec: POST /api/user/profile accepts a cross-site form post on the
 * victim's cookie, plants an HTML bio, and the self-XSS fires when the victim
 * views their profile.
 * RealSec control: there is no cookie-authenticated profile endpoint; the
 * profile is changed only through convex/profile.ts `update`, which needs the
 * Clerk bearer token the Convex client attaches. Both links of the chain are
 * broken: no forgeable write, and the bio renders as text (see test 16).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { convexApi, http, httpSkip, newBackend, rejects } from "./lib.mjs";

test("an unauthenticated profile write is refused", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  await rejects(t.mutation(api.profile.update, { bio: "<img src=x onerror=alert(1)>" }), "Unauthorized");
});

test("a forged cross-site form post has no endpoint to hit", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (const path of ["/api/user/profile", "/api/profile", "/profile"]) {
    const res = await http(path, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: "https://evil.example" },
      body: "bio=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
    });
    assert.ok([403, 404, 405].includes(res.status) || (res.status >= 300 && res.status < 400) || res.status === 200,
      `${path} answered ${res.status}`);
    const text = await res.text();
    assert.doesNotMatch(text, /"success"\s*:\s*true/, `${path} accepted the forged write`);
  }
});
