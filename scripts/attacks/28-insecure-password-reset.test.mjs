/**
 * Challenge 28: Insecure password reset.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/insecure-password-reset
 *
 * OopsSec: the reset token is derived from predictable data (email + time),
 * so an attacker can compute a victim's reset link.
 * RealSec control: password reset is Clerk's `reset_password_email_code`
 * flow (app/login/forgot-password/ForgotPasswordForm.tsx); the code is random,
 * emailed, single-use and short-lived, and the app never sees or derives it.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { bothTest, http, httpSkip, readRepoFile } from "./lib.mjs";

test("reset uses Clerk's emailed one-time code", () => {
  const src = readRepoFile("app/login/forgot-password/ForgotPasswordForm.tsx");
  assert.match(src, /reset_password_email_code/);
  assert.doesNotMatch(src, /md5|sha1|Date\.now\(\)|Math\.random/);
});

test("the OopsSec reset endpoints do not exist", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const json = { "content-type": "application/json" };
  for (const [path, body] of [
    ["/api/auth/forgot-password", { email: "admin@realsec.test" }],
    ["/api/auth/reset-password", { token: "0".repeat(32), password: "pwned123" }],
  ]) {
    const res = await http(path, { method: "POST", headers: json, body: JSON.stringify(body) });
    assert.ok([403, 404, 405].includes(res.status), `${path} answered ${res.status}`);
  }
  const page = await http("/reset-password?token=00000000000000000000000000000000");
  assert.equal(page.status, 404);
});

bothTest("a reset request discloses no token and no value the token is derived from", async () => {
  const res = await http("/api/auth/forgot-password", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "alice@example.com" }),
  });
  const json = await res.json().catch(() => null);
  const disclosed = ["token", "resetToken", "requestedAt", "timestamp", "expiresAt"].filter((k) => json && k in json);
  assert.deepEqual(disclosed, [], `reset response discloses: ${disclosed.join(", ")}`);
});
