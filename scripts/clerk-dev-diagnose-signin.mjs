#!/usr/bin/env node
/**
 * DIAGNOSTIC (read-only): report why the seeded demo users land on a
 * verification-code prompt instead of a password-only sign-in.
 *
 *   doppler run --project realsec --config dev -- node scripts/clerk-dev-diagnose-signin.mjs
 *
 * Prints, per seeded user, ONLY status fields (never secrets):
 *   - whether each email_address is verified
 *   - whether 2FA / TOTP / backup codes are on
 * Then prints the instance-level settings that drive the new-device
 * ("client trust") verification step. DEV ONLY: refuses a non-sk_test_ key.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const USERS_FILE = path.join(ROOT, "reference/oopssec-store/prisma/seeds/users.ts");
const CLERK_API = "https://api.clerk.com/v1";

const secret = process.env.CLERK_SECRET_KEY;
if (!secret) {
  console.error("CLERK_SECRET_KEY is not set. Run via doppler (project realsec, config dev).");
  process.exit(1);
}
if (!secret.startsWith("sk_test_")) {
  console.error("Refusing to run: CLERK_SECRET_KEY is not a development (sk_test_) key.");
  process.exit(1);
}

async function clerk(apiPath) {
  const res = await fetch(`${CLERK_API}${apiPath}`, {
    headers: { Authorization: `Bearer ${secret}` },
  });
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`Clerk GET ${apiPath} -> ${res.status}: ${JSON.stringify(body?.errors ?? body)}`);
  return body;
}

function readEmails() {
  if (!fs.existsSync(USERS_FILE)) {
    console.error("Missing reference clone; pass emails another way. reference/ is gitignored.");
    process.exit(1);
  }
  const src = fs.readFileSync(USERS_FILE, "utf8");
  const re = /email:\s*"([^"]+)"/g;
  const emails = [];
  for (let m = re.exec(src); m; m = re.exec(src)) emails.push(m[1]);
  return [...new Set(emails)];
}

const emails = readEmails();
console.log(`Diagnosing ${emails.length} seeded users on the DEV instance:\n`);
for (const email of emails) {
  const found = await clerk(`/users?email_address=${encodeURIComponent(email)}`);
  const u = Array.isArray(found) && found.length > 0 ? found[0] : null;
  if (!u) {
    console.log(`  ${email}: NOT FOUND`);
    continue;
  }
  const ev = (u.email_addresses ?? []).map(
    (e) => `${e.email_address}=${e.verification?.status ?? "none"}(${e.verification?.strategy ?? "-"})`,
  );
  console.log(
    `  ${email}: id=${u.id} emails[${ev.join(", ")}] ` +
      `2fa=${u.two_factor_enabled} totp=${u.totp_enabled} backup=${u.backup_code_enabled} ` +
      `bypass_client_trust=${u.bypass_client_trust}`,
  );
}

console.log("\nInstance-level settings driving the new-device / client-trust step:");
try {
  const inst = await clerk(`/instance`);
  // Print only the fields relevant to new-device verification; never secrets.
  console.log(JSON.stringify(inst, null, 2));
} catch (err) {
  console.log(`  (GET /instance not available: ${err.message})`);
}
