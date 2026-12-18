/**
 * Shared helpers for the RealSec attack suite (scripts/attacks/*.test.mjs).
 *
 * DEFENSIVE ONLY. Each test sends an OopsSec challenge's input and asserts
 * that a control blocks it.
 *
 * Three kinds of test:
 *  - Convex level: the real Convex functions run in-memory through
 *    `convex-test` (no deployment, no secrets). RealSec only; runs in CI.
 *  - Static: checks on RealSec's own source. RealSec only.
 *  - HTTP level: requests to a running local server. `httpSkip` tests are
 *    RealSec-only. `bothTest` tests ("[both]" in the name) send the same
 *    request and make the same assertion against either site:
 *      TARGET=realsec  (default) TARGET_URL defaults to http://localhost:3210
 *      TARGET=oopssec  the LOCAL OopsSec reference copy (an intentionally
 *                      vulnerable training app), default http://localhost:3211
 *    OopsSec is expected to FAIL the [both] assertions and RealSec to PASS.
 *    `npm run test:attacks:oopssec` runs only the [both] tests. CI runs the
 *    RealSec target only; OopsSec never runs in CI.
 * Both targets must be localhost. HTTP tests skip, with the reason printed,
 * when the server is not reachable. Tests that need a signed-in Clerk session
 * also need CLERK_SECRET_KEY (a development `sk_test_` key).
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { convexTest } from "convex-test";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
export const TARGET = (process.env.TARGET ?? "realsec").toLowerCase();
const DEFAULT_URLS = { realsec: "http://localhost:3210", oopssec: "http://localhost:3211" };
if (!(TARGET in DEFAULT_URLS)) throw new Error(`TARGET must be realsec or oopssec (got ${TARGET}).`);
export const IS_OOPSSEC = TARGET === "oopssec";
export const TARGET_URL = (process.env.TARGET_URL ?? process.env.BASE_URL ?? DEFAULT_URLS[TARGET]).replace(/\/$/, "");
/** Kept for older call sites: the URL every HTTP helper uses. */
export const BASE_URL = TARGET_URL;
export const FLAG_PATTERN = /OSS\{/;

{
  const host = new URL(TARGET_URL).hostname;
  if (host !== "localhost" && host !== "127.0.0.1") {
    throw new Error(`The attack suite only targets localhost (got ${TARGET_URL}).`);
  }
}

/** Read a repo file as text (for static checks). */
export function readRepoFile(rel) {
  return fs.readFileSync(path.join(ROOT, rel), "utf8");
}

/** A repo source file with block and line comments removed (for code-only scans). */
export function readRepoCode(rel) {
  return readRepoFile(rel).replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
}

export function repoFileExists(rel) {
  return fs.existsSync(path.join(ROOT, rel));
}

/** Every file under `dir` (relative to the repo), skipping build output and dependencies. */
export function walkRepo(dir, { skip = ["node_modules", ".next", "reference", "tmp", ".git"] } = {}) {
  const out = [];
  const start = path.join(ROOT, dir);
  if (!fs.existsSync(start)) return out;
  const stack = [start];
  while (stack.length) {
    const current = stack.pop();
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      if (skip.includes(entry.name)) continue;
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else out.push(path.relative(ROOT, full));
    }
  }
  return out;
}

// ------------------------------------------------------------------ Convex

export const ADMIN_EMAIL = "admin@realsec.test";

function convexModules() {
  const modules = {};
  for (const rel of walkRepo("convex")) {
    if (!/\.(ts|js)$/.test(rel) || rel.endsWith(".d.ts")) continue;
    const abs = path.join(ROOT, rel);
    modules[abs] = () => import(pathToFileURL(abs).href);
  }
  return modules;
}

let schemaPromise;
let apiPromise;

/** The generated Convex `api` / `internal` references. */
export async function convexApi() {
  apiPromise ??= import(pathToFileURL(path.join(ROOT, "convex/_generated/api.js")).href);
  return apiPromise;
}

/**
 * A fresh in-memory Convex backend running the real RealSec functions, with
 * the catalog seeded. ADMIN_EMAIL is a test-only address.
 */
export async function newBackend({ seed = true } = {}) {
  process.env.ADMIN_EMAIL = ADMIN_EMAIL;
  schemaPromise ??= import(pathToFileURL(path.join(ROOT, "convex/schema.ts")).href);
  const schema = (await schemaPromise).default;
  const t = convexTest(schema, convexModules());
  if (seed) {
    const { internal } = await convexApi();
    await t.mutation(internal.seed.catalog, {});
  }
  return t;
}

/**
 * A signed-in caller. Creates the user row (as the Clerk webhook would) and
 * returns the backend scoped to that identity.
 */
export async function signIn(t, email, { verified = true } = {}) {
  const subject = `user_${email.replace(/[^a-z0-9]/gi, "_")}`;
  await t.run(async (ctx) => {
    const existing = await ctx.db
      .query("users")
      .withIndex("byExternalId", (q) => q.eq("externalId", subject))
      .unique();
    if (!existing) {
      await ctx.db.insert("users", { name: email, externalId: subject, email, emailVerified: verified });
    }
  });
  return t.withIdentity({ subject, email, emailVerified: verified, name: email });
}

export async function firstProductId(t) {
  const { api } = await convexApi();
  const products = await t.query(api.products.list, {});
  return products[0].id;
}

/** Put one product in the caller's cart and check out; returns `{ id, total }`. */
export async function placeOrder(caller, productId, quantity = 1, couponCode) {
  const { api } = await convexApi();
  await caller.mutation(api.cart.add, { productId, quantity });
  return caller.mutation(api.orders.create, couponCode ? { couponCode } : {});
}

/** Assert a Convex call is rejected; optionally with an exact user-facing message. */
export async function rejects(promise, message) {
  let error;
  try {
    await promise;
  } catch (e) {
    error = e;
  }
  assert.ok(error, "expected the call to be rejected");
  if (message !== undefined) {
    const data = error.data ?? error.message;
    assert.match(String(data), message instanceof RegExp ? message : new RegExp(escapeRegExp(message)));
  }
  return error;
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// -------------------------------------------------------------------- HTTP

let serverCheck;

/** Reason to skip a [both] test, or `false` when the target server answers. */
export async function targetSkip() {
  const name = IS_OOPSSEC ? "OopsSec" : "RealSec";
  serverCheck ??= fetch(`${TARGET_URL}/`, { signal: AbortSignal.timeout(15_000), redirect: "manual" })
    .then((r) => (r.status < 500 ? false : `${name} at ${TARGET_URL} answered ${r.status}`))
    .catch(() => `${name} is not running at ${TARGET_URL}`);
  const reason = await serverCheck;
  // CI sets this when it started a server: a dead server must fail, not skip.
  if (reason && process.env.ATTACKS_REQUIRE_HTTP === "1") throw new Error(`HTTP tests required but ${reason}`);
  return reason;
}

/** Reason to skip a RealSec-only HTTP test, or `false` when local RealSec answers. */
export async function httpSkip() {
  if (IS_OOPSSEC) return "RealSec-only HTTP test (TARGET=oopssec)";
  return targetSkip();
}

/**
 * A two-site test: the same request and the same assertion on the response,
 * against TARGET_URL. The assertion states that the control holds, so the
 * vulnerable OopsSec copy fails it and RealSec passes it.
 */
export function bothTest(name, fn) {
  test(`[both] ${name}`, async (t) => {
    const reason = await targetSkip();
    if (reason) return t.skip(reason);
    await fn(t);
  });
}

/** Reason to skip tests that need a Clerk session, or `false`. */
export async function clerkSkip() {
  const reason = await httpSkip();
  if (reason) return reason;
  const key = process.env.CLERK_SECRET_KEY ?? "";
  if (!key) return "CLERK_SECRET_KEY is not set";
  if (!key.startsWith("sk_test_")) return "CLERK_SECRET_KEY is not a development (sk_test_) key";
  return false;
}

/** fetch against the local target with a timeout and no automatic redirects. */
// node:test runs each file in its own process. Each process presents its own
// TEST-NET-2 address so one file's requests don't spend another file's
// per-IP rate-limit budget, and auth checks answer 401/403 rather than 429.
// This works only on a local server with no proxy in front (the runtime
// trusts the rightmost X-Forwarded-For entry); on Vercel the header is ignored.
const CLIENT_IP = `198.51.100.${1 + crypto.randomInt(254)}`;

export function http(pathname, init = {}) {
  const headers = new Headers(init.headers);
  if (!headers.has("x-forwarded-for")) headers.set("x-forwarded-for", CLIENT_IP);
  return fetch(`${BASE_URL}${pathname}`, {
    redirect: "manual",
    signal: AbortSignal.timeout(30_000),
    ...init,
    headers,
  });
}

function cookieHeader(res) {
  return res.headers
    .getSetCookie()
    .map((c) => c.split(";")[0])
    .join("; ");
}

/** A valid CSRF token plus the cookies it is bound to. */
export async function csrf() {
  const res = await http("/api/csrf");
  assert.equal(res.status, 200, "GET /api/csrf should succeed");
  const { csrfToken } = await res.json();
  return { token: csrfToken, cookie: cookieHeader(res) };
}

/** POST JSON with a fresh, valid CSRF token (so only the control under test can block it). */
export async function postWithCsrf(pathname, body, headers = {}) {
  const { token, cookie } = await csrf();
  return http(pathname, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": token, Cookie: cookie, ...headers },
    body: JSON.stringify(body),
  });
}

async function clerkApi(method, pathname, body) {
  const res = await fetch(`https://api.clerk.com/v1${pathname}`, {
    method,
    headers: { Authorization: `Bearer ${process.env.CLERK_SECRET_KEY}`, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`Clerk ${method} ${pathname} failed: ${res.status}`);
  return res.json();
}

/**
 * A Clerk session token for a passwordless test user (created on first use),
 * usable as `Authorization: Bearer <token>`. Development instances only.
 */
export async function clerkBearer(email) {
  const found = await clerkApi("GET", `/users?email_address=${encodeURIComponent(email)}`);
  const user = found[0] ?? (await clerkApi("POST", "/users", { email_address: [email], skip_password_requirement: true }));
  const session = await clerkApi("POST", "/sessions", { user_id: user.id });
  const { jwt } = await clerkApi("POST", `/sessions/${session.id}/tokens`);
  return jwt;
}

/** Assert a response body leaks nothing: no flag, stack trace or internal detail. */
export function assertNoLeak(text) {
  assert.doesNotMatch(text, FLAG_PATTERN, "response contains a flag");
  assert.doesNotMatch(text, /\bat [\w.<>]+ \(.*:\d+:\d+\)/, "response contains a stack trace");
  assert.doesNotMatch(text, /sk_(test|live)_|CONVEX_DEPLOY_KEY|SECURITY_LOG_KEY|DATABASE_URL|PRIVATE KEY/, "response leaks a secret name or value");
}
