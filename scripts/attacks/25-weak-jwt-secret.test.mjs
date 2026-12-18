/**
 * Challenge 25: Weak JWT secret.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/jwt-weak-secret-admin-bypass
 *
 * OopsSec: session JWTs are HS256-signed with a guessable secret, so a
 * cracked secret lets anyone mint an admin token.
 * RealSec control: the app holds no JWT signing secret. Sessions are Clerk
 * RS256 tokens verified against Clerk's published keys (by Clerk in Next.js,
 * and by Convex through convex/auth.config.ts). Admin rights are never a
 * token claim; they come from ADMIN_EMAIL + a verified email server-side.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { http, httpSkip, readRepoFile, walkRepo } from "./lib.mjs";

const b64 = (v) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");

export function forgeHs256(payload, secret) {
  const head = `${b64({ alg: "HS256", typ: "JWT" })}.${b64(payload)}`;
  return `${head}.${crypto.createHmac("sha256", secret).update(head).digest("base64url")}`;
}

test("no JWT signing code or secret in the app", () => {
  const pkg = JSON.parse(readRepoFile("package.json"));
  for (const d of ["jsonwebtoken", "jose", "jwt-simple"]) assert.ok(!(d in (pkg.dependencies ?? {})), `${d} is a dependency`);
  for (const dir of ["app", "convex", "lib"]) {
    for (const file of walkRepo(dir)) {
      if (!/\.(ts|tsx)$/.test(file) || file.includes("_generated")) continue;
      assert.doesNotMatch(readRepoFile(file), /jwt\.sign\(|JWT_SECRET|new SignJWT/, file);
    }
  }
  assert.match(readRepoFile("convex/auth.config.ts"), /CLERK_JWT_ISSUER_DOMAIN/);
});

test("a token forged with common weak secrets is refused", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const now = Math.floor(Date.now() / 1000);
  const claims = { sub: "user_admin", id: 1, email: "admin@realsec.test", role: "ADMIN", iat: now, exp: now + 3600 };
  for (const secret of ["secret", "password", "123456", "changeme", "oopssec"]) {
    const jwt = forgeHs256(claims, secret);
    for (const headers of [{ authorization: `Bearer ${jwt}` }, { cookie: `__session=${jwt}; authToken=${jwt}; token=${jwt}` }]) {
      const res = await http("/api/admin/documents/invoice?order=ORD-001", { headers });
      assert.ok([401, 403].includes(res.status), `forged token (${secret}) answered ${res.status}`);
    }
  }
});
