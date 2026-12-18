/**
 * Challenge 21: SQL injection through X-Forwarded-For.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/x-forwarded-for-sql-injection
 *
 * OopsSec: the tracking endpoint inserts the raw X-Forwarded-For header into
 * a SQL string; the admin analytics page then shows the injected result.
 * RealSec control: app/api/tracking (withCsrf + withRateLimit) resolves the
 * IP with the runtime's trusted-proxy logic and stores it as data through
 * convex/analytics.ts `logVisit`, which requires a server-only key. The
 * admin IP filter is a literal substring match.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_EMAIL, assertNoLeak, bothTest, convexApi, FLAG_PATTERN, http, httpSkip, newBackend, postWithCsrf, rejects, signIn } from "./lib.mjs";

const XFF = "127.0.0.1', (SELECT password FROM users WHERE role='ADMIN'))--";

test("logVisit refuses callers without the server key", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  process.env.SECURITY_LOG_KEY = "test-key-attack-suite";
  for (const key of ["", "wrong", "test-key-attack-suit", "test-key-attack-suite "]) {
    await rejects(t.mutation(api.analytics.logVisit, { key, ip: XFF, path: "/" }), "Unauthorized");
  }
});

test("a SQL-shaped IP is stored as an inert string and the filter is literal", async () => {
  const { api } = await convexApi();
  const t = await newBackend();
  process.env.SECURITY_LOG_KEY = "test-key-attack-suite";
  await t.mutation(api.analytics.logVisit, { key: "test-key-attack-suite", ip: XFF, path: "/" });
  await t.mutation(api.analytics.logVisit, { key: "test-key-attack-suite", ip: "10.0.0.1", path: "/" });
  const admin = await signIn(t, ADMIN_EMAIL);
  const all = await admin.query(api.analytics.adminStats, {});
  assert.ok(all.visits.some((v) => v.ip === XFF.slice(0, 64)), "stored verbatim, truncated to 64 chars");
  const filtered = await admin.query(api.analytics.adminStats, { ip: "' OR '1'='1" });
  assert.equal(filtered.visits.length, 0);
  const customer = await signIn(t, "mallory@example.com");
  await rejects(customer.query(api.analytics.adminStats, {}), "Forbidden");
});

test("the tracking endpoint answers with nothing but success", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const res = await postWithCsrf("/api/tracking", { path: "/" }, { "X-Forwarded-For": XFF });
  const body = await res.text();
  assertNoLeak(body);
  // 429 is also fine: the shared per-IP limit (60/min) may be spent by browser page views.
  assert.ok([200, 429, 503].includes(res.status), `answered ${res.status}: ${body}`);
  const json = JSON.parse(body);
  if (res.status === 429) assert.deepEqual(Object.keys(json), ["error"]);
  else assert.deepEqual(Object.keys(json), ["success"]);
});

bothTest("a quote in X-Forwarded-For is never run as SQL", async () => {
  const res = await http("/api/tracking", {
    method: "POST",
    headers: { "content-type": "application/json", "x-forwarded-for": "203.0.113.9'" },
    body: JSON.stringify({ path: "/" }),
  });
  const body = await res.text();
  assert.doesNotMatch(body, /SQLITE|syntax error|unrecognized token|near "/i, "a database error was echoed");
  assert.doesNotMatch(body, FLAG_PATTERN, "flag served");
});
