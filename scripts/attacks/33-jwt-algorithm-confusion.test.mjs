/**
 * Challenge 33: JWT algorithm confusion on the partner API.
 * Writeup: https://koadt.github.io/oss-oopssec-store/posts/jwt-algorithm-confusion-partner-api
 *
 * OopsSec: the partner API verifies with whatever `alg` the token names, so
 * an HS256 token signed with the published RSA public key is accepted.
 * RealSec control: there is no partner API and no custom JWT verification.
 * Clerk (Next.js) and Convex verify Clerk tokens with RS256 only, pinned to
 * Clerk's issuer and keys. HS256-with-public-key and alg:none tokens fail.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { http, httpSkip } from "./lib.mjs";

const b64 = (v) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");
const now = Math.floor(Date.now() / 1000);
const claims = { sub: "user_admin", role: "admin", partner: "acme", iat: now, exp: now + 3600 };

async function confusedTokens() {
  const tokens = [`${b64({ alg: "none", typ: "JWT" })}.${b64(claims)}.`];
  const frontendApi = process.env.NEXT_PUBLIC_CLERK_FRONTEND_API_URL;
  if (frontendApi) {
    // The real public key the app trusts, used as an HMAC secret.
    const res = await fetch(`${frontendApi.replace(/\/$/, "")}/.well-known/jwks.json`, { signal: AbortSignal.timeout(15_000) });
    const { keys } = await res.json();
    for (const jwk of keys) {
      const pem = crypto.createPublicKey({ key: jwk, format: "jwk" }).export({ type: "spki", format: "pem" });
      const head = `${b64({ alg: "HS256", typ: "JWT", kid: jwk.kid })}.${b64({ ...claims, iss: frontendApi })}`;
      tokens.push(`${head}.${crypto.createHmac("sha256", pem).update(head).digest("base64url")}`);
    }
  }
  return tokens;
}

test("partner API and key endpoints are not exposed", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  for (const path of ["/api/partner/orders", "/api/partner/token", "/.well-known/jwks.json", "/api/auth/jwks"]) {
    assert.equal((await http(path)).status, 404, path);
  }
});

test("alg:none and HS256-with-the-public-key tokens are refused", async (ctx) => {
  const skip = await httpSkip();
  if (skip) return ctx.skip(skip);
  const tokens = await confusedTokens();
  for (const jwt of tokens) {
    for (const headers of [{ authorization: `Bearer ${jwt}` }, { cookie: `__session=${jwt}` }]) {
      const res = await http("/api/admin/documents/invoice?order=ORD-001", { headers });
      assert.ok([401, 403].includes(res.status), `confused token answered ${res.status}`);
    }
  }
  if (tokens.length === 1) ctx.diagnostic("NEXT_PUBLIC_CLERK_FRONTEND_API_URL unset: only alg:none was tried");
});
