/**
 * Challenge 13: Middleware authorization bypass (CVE-2025-29927).
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/middleware-authorization-bypass-cve-2025-29927
 *
 * OopsSec: a vulnerable Next.js whose middleware is the only guard for an
 * internal page; sending `x-middleware-subrequest` skips the middleware.
 * RealSec control: a patched Next.js, and authorization never lives only in
 * proxy.ts: every admin read/write is checked again in Convex
 * (requireAdmin*) and in each route handler (app/api/admin/...).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { http, httpSkip, readRepoFile } from "./lib.mjs";

const BYPASS = "middleware:middleware:middleware:middleware:middleware";

test("the installed Next.js is past the CVE-2025-29927 fix", () => {
  const { version } = JSON.parse(readRepoFile("node_modules/next/package.json"));
  const [major, minor, patch] = version.split(/[.-]/).map(Number);
  const fixed = major > 15 || (major === 15 && (minor > 2 || (minor === 2 && patch >= 3)));
  assert.ok(fixed, `next ${version} is vulnerable`);
});

test("the bypass header does not unlock admin data", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (const sub of [BYPASS, "src/middleware", "middleware", "proxy:proxy:proxy:proxy:proxy"]) {
    const headers = { "x-middleware-subrequest": sub };
    const invoice = await http("/api/admin/documents/invoice?order=ORD-001", { headers });
    assert.ok([401, 403].includes(invoice.status), `invoice answered ${invoice.status}`);
    const internal = await http("/monitoring/internal-status", { headers });
    assert.equal(internal.status, 404);
  }
});

test("admin pages gate on a server-side admin check, not on routing", () => {
  const gate = readRepoFile("app/admin/useAdminGate.ts");
  assert.match(gate, /api\.users\.checkIsAdmin/);
});
