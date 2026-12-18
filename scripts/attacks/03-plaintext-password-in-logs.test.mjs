/**
 * Challenge 03: Plaintext passwords in logs.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/plaintext-password-in-logs
 *
 * OopsSec: the login route logs email + plaintext password on every attempt,
 * and an "internal" SIEM page with hardcoded credentials shows those logs.
 * RealSec control: passwords go from the browser straight to Clerk; the app
 * has no password endpoint, logs no request bodies, and has no SIEM page.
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

test("the OopsSec login and SIEM endpoints do not exist", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (const [method, path] of [
    ["POST", "/api/auth/login"],
    ["GET", "/monitoring/siem"],
    ["GET", "/api/monitoring/logs"],
    ["POST", "/api/monitoring/auth"],
  ]) {
    const res = await http(path, { method, headers: { "Content-Type": "application/json" }, body: method === "POST" ? "{}" : undefined });
    assert.ok([403, 404, 405].includes(res.status), `${method} ${path} answered ${res.status}`);
  }
});
