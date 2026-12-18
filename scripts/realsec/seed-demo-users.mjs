#!/usr/bin/env node
/**
 * Seed RealSec demo data in the DEV Clerk app + DEV Convex deployment.
 *
 *   doppler run -- node scripts/realsec/seed-demo-users.mjs
 *
 * 1. Runs `convex run seed:catalog` (products, reviews, coupon, stream, visits).
 * 2. Creates (or finds) passwordless Clerk users for the demo customers
 *    alice@example.com and bob@example.com and the parity test customer
 *    parity.customer@example.com. No password is ever created or stored:
 *    tests sign in with short-lived Clerk sign-in tokens
 *    (scripts/parity/clerk-session.mjs).
 * 3. Runs `convex run seed:demoUsers` to give Alice/Bob their profiles,
 *    Bob's three orders, wishlists and named reviews.
 *
 * The /login demo box's accounts (OopsSec's alice, bob, vis.bruta and admin,
 * with OopsSec's passwords) are set by scripts/seed-demo-users.mjs
 * (`npm run seed:demo-logins`); this script never touches a password.
 *
 * Refuses to run against a production Clerk instance (sk_live_).
 */
import { execFileSync } from "node:child_process";

const secret = process.env.CLERK_SECRET_KEY;
if (!secret) {
  console.error("CLERK_SECRET_KEY is not set. Run via `doppler run -- node scripts/realsec/seed-demo-users.mjs`.");
  process.exit(1);
}
if (!secret.startsWith("sk_test_")) {
  console.error("Refusing to seed: CLERK_SECRET_KEY is not a development (sk_test_) key.");
  process.exit(1);
}

const CLERK_API = "https://api.clerk.com/v1";

async function clerk(path, init = {}) {
  const res = await fetch(`${CLERK_API}${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${secret}`, "Content-Type": "application/json", ...(init.headers ?? {}) },
  });
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`Clerk ${init.method ?? "GET"} ${path} -> ${res.status}: ${JSON.stringify(body?.errors ?? body)}`);
  return body;
}

export async function ensureClerkUser(email, firstName) {
  const found = await clerk(`/users?email_address=${encodeURIComponent(email)}`);
  if (Array.isArray(found) && found.length > 0) return found[0].id;
  const created = await clerk("/users", {
    method: "POST",
    body: JSON.stringify({
      email_address: [email],
      first_name: firstName,
      skip_password_requirement: true,
      skip_legal_checks: true,
    }),
  });
  return created.id;
}

function convexRun(fn, args) {
  const out = execFileSync("npx", ["convex", "run", fn, JSON.stringify(args ?? {})], { encoding: "utf8" });
  return out.trim();
}

async function main() {
  console.log("seed:catalog ->", convexRun("seed:catalog", {}));
  const alice = { clerkId: await ensureClerkUser("alice@example.com", "Alice"), email: "alice@example.com" };
  const bob = { clerkId: await ensureClerkUser("bob@example.com", "Bob"), email: "bob@example.com" };
  const parity = await ensureClerkUser("parity.customer@example.com", "Parity");
  console.log("Clerk users ready (alice, bob, parity customer)", Boolean(parity));
  console.log("seed:demoUsers ->", convexRun("seed:demoUsers", { alice, bob }));
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
