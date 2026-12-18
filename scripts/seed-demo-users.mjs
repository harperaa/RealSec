#!/usr/bin/env node
/**
 * Seed RealSec's demo users in the DEV Clerk instance with the SAME emails and
 * passwords OopsSec seeds, so the ported /login demo box (gated by
 * NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS) really signs in through the normal Clerk
 * flow.
 *
 *   doppler run -- node scripts/seed-demo-users.mjs            # all users
 *   doppler run -- node scripts/seed-demo-users.mjs --check    # report only
 *
 * These are PUBLIC throwaway demo credentials for demo data only. Clerk stores
 * and hashes the passwords; nothing here (and nothing in Convex) stores or logs
 * a password or a hash. The list is read from the OopsSec reference clone at
 * runtime so it is never retyped. Admin role is NOT granted here: RealSec grants
 * admin server-side from ADMIN_EMAIL + a verified email, never a client field.
 *
 * Clerk's dev password policy (strength / breach checks) is bypassed ONLY for
 * these seeds via the backend `skip_password_checks` migration flag — the same
 * mechanism used to import existing password hashes. Real user sign-ups still
 * go through the full policy. Production keeps the strict policy and hides the
 * demo box.
 *
 * Clerk Device Trust (the new-device email code, sign-in status
 * `needs_client_trust`) is bypassed ONLY for these demo users via the per-user
 * `bypass_client_trust` flag: their addresses (example.com / oss.com) can never
 * receive the code. Every other user keeps Device Trust; production keeps it on.
 *
 * reference/ is gitignored, so this script fails clearly without the local
 * OopsSec clone; it never runs in CI.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const USERS_FILE = path.join(ROOT, "reference/oopssec-store/prisma/seeds/users.ts");
const CLERK_API = "https://api.clerk.com/v1";
const CHECK_ONLY = process.argv.includes("--check");

const secret = process.env.CLERK_SECRET_KEY;
if (!secret) {
  console.error("CLERK_SECRET_KEY is not set. Run via `doppler run -- node scripts/seed-demo-users.mjs`.");
  process.exit(1);
}
if (!secret.startsWith("sk_test_")) {
  console.error("Refusing to seed: CLERK_SECRET_KEY is not a development (sk_test_) key.");
  process.exit(1);
}
if (!fs.existsSync(USERS_FILE)) {
  console.error(
    "Demo-user seed needs the local OopsSec reference clone at\n" +
      "  reference/oopssec-store/prisma/seeds/users.ts\n" +
      "It is gitignored and intentionally absent in CI. Clone the reference locally first.",
  );
  process.exit(1);
}

/** Parse { email, password, role } triples from the OopsSec users seed. */
function readUsers() {
  const src = fs.readFileSync(USERS_FILE, "utf8");
  const re = /email:\s*"([^"]+)"[\s\S]*?password:\s*"([^"]+)"[\s\S]*?role:\s*"([^"]+)"/g;
  const users = [];
  for (let m = re.exec(src); m; m = re.exec(src)) {
    users.push({ email: m[1], password: m[2], role: m[3] });
  }
  if (users.length === 0) throw new Error("No users parsed from the OopsSec seed; its format may have changed.");
  return users;
}

async function clerk(apiPath, init = {}) {
  const res = await fetch(`${CLERK_API}${apiPath}`, {
    ...init,
    headers: { Authorization: `Bearer ${secret}`, "Content-Type": "application/json", ...(init.headers ?? {}) },
  });
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    // Never echo the request body (it may carry a password).
    throw new Error(`Clerk ${init.method ?? "GET"} ${apiPath} -> ${res.status}: ${JSON.stringify(body?.errors ?? body)}`);
  }
  return body;
}

async function findUser(email) {
  const found = await clerk(`/users?email_address=${encodeURIComponent(email)}`);
  return Array.isArray(found) && found.length > 0 ? found[0] : null;
}

/** Create or update the user so its password is exactly the seed's. */
async function seedUser({ email, password, role }) {
  const first = email.split("@")[0];
  const existing = await findUser(email);
  if (CHECK_ONLY) return { email, role, present: Boolean(existing) };
  if (existing) {
    await clerk(`/users/${existing.id}`, {
      method: "PATCH",
      body: JSON.stringify({ password, skip_password_checks: true, bypass_client_trust: true }),
    });
    return { email, role, action: "updated" };
  }
  await clerk("/users", {
    method: "POST",
    body: JSON.stringify({
      email_address: [email],
      first_name: first.charAt(0).toUpperCase() + first.slice(1),
      password,
      skip_password_checks: true,
      skip_legal_checks: true,
      bypass_client_trust: true,
    }),
  });
  return { email, role, action: "created" };
}

async function main() {
  const users = readUsers();
  console.log(`Seeding ${users.length} demo users into the DEV Clerk instance (passwords not shown).`);
  for (const u of users) {
    const r = await seedUser(u);
    // Log email and role only — never the password.
    console.log(`  ${r.email} [${r.role}] ${CHECK_ONLY ? (r.present ? "present" : "MISSING") : r.action}`);
  }
  console.log("Done. Admin role (if any) is granted by RealSec from ADMIN_EMAIL + a verified email, not here.");
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
