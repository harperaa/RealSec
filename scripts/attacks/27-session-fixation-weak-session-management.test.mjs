/**
 * Challenge 27: Session fixation / weak session management.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/session-fixation-weak-session-management
 *
 * OopsSec: the profile "Support Access" tab issues a long-lived token; anyone
 * holding the /support-login link is logged in as that user, and it survives
 * logout and password changes.
 * RealSec control: no shareable login tokens exist. Sessions are Clerk's
 * (short-lived, rotated, revoked on sign-out). The Support Access tab only
 * points to the support form (app/profile/ProfileClient.tsx).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { http, httpSkip, readRepoFile, walkRepo } from "./lib.mjs";

test("support-login endpoints do not exist", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (const path of [
    "/api/user/support-access",
    "/api/auth/support-login?token=abc",
    "/support-login?token=abc",
    "/api/auth/session?sessionId=attacker-chosen",
  ]) {
    const res = await http(path, { method: path.includes("support-access") ? "POST" : "GET" });
    assert.ok([403, 404, 405].includes(res.status), `${path} answered ${res.status}`);
    assert.equal(res.headers.get("set-cookie")?.includes("__session") ?? false, false, `${path} set a session`);
  }
});

test("nothing in the app mints login or impersonation tokens", () => {
  for (const dir of ["app", "convex", "lib"]) {
    for (const file of walkRepo(dir)) {
      if (!/\.(ts|tsx)$/.test(file) || file.includes("_generated")) continue;
      assert.doesNotMatch(readRepoFile(file), /supportToken|support_token|signInTokens|actor_tokens|createSignInToken/, file);
    }
  }
  const profile = readRepoFile("app/profile/ProfileClient.tsx");
  assert.doesNotMatch(profile, /Generate Support Access Token/);
});
