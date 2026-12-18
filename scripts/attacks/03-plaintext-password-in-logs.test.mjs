/**
 * Challenge 03: Plaintext passwords in logs.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/plaintext-password-in-logs
 *
 * OopsSec: the login route logs email + plaintext password on every attempt,
 * and an "internal" SIEM page with hardcoded credentials streams those logs.
 * RealSec control: passwords go from the browser straight to Clerk; the app
 * has no password endpoint and logs no request bodies. The SIEM page is ported
 * at the same path but secured — admin-only, anonymous callers are redirected
 * to sign-in before it renders, there is no logs API and no raw log file, so no
 * plaintext password can ever be served.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { http, httpSkip, readRepoFile, walkRepo } from "./lib.mjs";

test("no server code handles or logs a password", () => {
  for (const file of [...walkRepo("app/api"), ...walkRepo("convex"), ...walkRepo("lib")]) {
    if (!/\.(ts|tsx)$/.test(file) || file.includes("_generated")) continue;
    const src = readRepoFile(file);
    assert.doesNotMatch(src, /console\.(log|info|warn|error)\([^)]*password/i, `${file} logs a password`);
    assert.doesNotMatch(src, /body\.password|\{\s*email,\s*password\s*\}\s*=\s*await/i, `${file} reads a password`);
  }
});

test("login form hands credentials to Clerk only", () => {
  const form = readRepoFile("app/login/LoginForm.tsx");
  assert.match(form, /useSignIn/);
  assert.doesNotMatch(form, /fetch\(\s*["'`]\/api\/auth\/login/);
});

test("the OopsSec password-logging endpoints do not exist", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  // The vulnerable endpoints OopsSec used to log/stream plaintext passwords
  // (a password login route, the raw-log API, and the fake SIEM auth) must not
  // exist in RealSec.
  for (const [method, path] of [
    ["POST", "/api/auth/login"],
    ["GET", "/api/monitoring/logs"],
    ["POST", "/api/monitoring/auth"],
  ]) {
    const res = await http(path, { method, headers: { "Content-Type": "application/json" }, body: method === "POST" ? "{}" : undefined });
    assert.ok([403, 404, 405].includes(res.status), `${method} ${path} answered ${res.status}`);
  }
});

test("the ported SIEM page is gated and serves no log content to anonymous callers", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  // RealSec ports /monitoring/siem as an admin-only console: an anonymous caller
  // is redirected to sign-in (or denied) before it renders — never a 200 — and
  // the response carries no raw log line or plaintext password.
  const res = await http("/monitoring/siem");
  assert.ok(
    [301, 302, 303, 307, 308, 401, 403].includes(res.status),
    `anon GET /monitoring/siem answered ${res.status} (expected a redirect to sign-in or a denial, never 200)`
  );
  const body = await res.text();
  assert.doesNotMatch(body, /password/i, "SIEM response exposed a password to an anonymous caller");
});
