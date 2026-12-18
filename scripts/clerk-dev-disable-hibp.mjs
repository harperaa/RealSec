#!/usr/bin/env node
/**
 * Turn OFF Clerk's breached-password (HIBP) check on the DEV instance so the
 * ported /login demo box can sign in with OopsSec's exact demo password
 * ("iloveduck"), which appears in public breach lists.
 *
 *   doppler run --project realsec --config dev -- node scripts/clerk-dev-disable-hibp.mjs
 *
 * DEV ONLY: refuses to run unless CLERK_SECRET_KEY is a development (sk_test_)
 * key, so it can never touch production. It never prints the key — only the HTTP
 * status. Production must keep HIBP ON; this is recorded in DEVIATIONS.md and
 * docs/security/README.md.
 */
const secret = process.env.CLERK_SECRET_KEY;
if (!secret) {
  console.error("CLERK_SECRET_KEY is not set. Run via doppler (project realsec, config dev).");
  process.exit(1);
}
if (!secret.startsWith("sk_test_")) {
  console.error("Refusing to run: CLERK_SECRET_KEY is not a development (sk_test_) key.");
  process.exit(1);
}

const res = await fetch("https://api.clerk.com/v1/instance", {
  method: "PATCH",
  headers: { Authorization: `Bearer ${secret}`, "Content-Type": "application/json" },
  body: JSON.stringify({ hibp: false }),
});
const body = await res.json().catch(() => null);
if (res.ok) {
  console.log(`OK ${res.status}: breached-password (HIBP) check disabled on the DEV instance.`);
  process.exit(0);
}
console.error(`FAILED ${res.status}: ${JSON.stringify(body?.errors ?? body)}`);
console.error("Fallback: Clerk Dashboard (dev) -> Attack protection -> turn off 'Reject compromised passwords'.");
process.exit(1);
