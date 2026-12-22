/**
 * Session helpers for the LOCAL OopsSec reference instance (localhost only).
 *
 * Parity users are created through the store's normal sign-up form API with a
 * random password kept in the gitignored tmp/ folder. No seeded credential is
 * used. The parity admin is promoted by an operator UPDATE on the local
 * reference SQLite database (no exploit is run against the app).
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const STATE_FILE = path.resolve("tmp/parity-oss-users.json");
const OSS_DB = path.resolve("reference/oopssec-store/prisma/dev.db");

function loadState() {
  try {
    return JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
  } catch {
    return {};
  }
}

function saveState(state) {
  fs.mkdirSync(path.dirname(STATE_FILE), { recursive: true });
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), { mode: 0o600 });
}

// Seeded demo accounts shipped by the reference store's prisma/seed.ts. The
// OopsSec writeups sign in with these (e.g. the CSRF writeup's ADMIN account),
// so the admin dashboard lists the seeded orders. Use the known seeded password
// and never sign up or re-promote — the role is already set by the seed.
const SEEDED = {
  // pragma: allowlist secret — seeded demo passwords, local OopsSec reference only
  "admin@oss.com": "admin",
  "alice@example.com": "iloveduck",
  "bob@example.com": "qwerty",
  "vis.bruta@example.com": "sunshine",
};

/** Sign up (once) and log in; returns the user object the OopsSec UI keeps in localStorage. */
export async function ossLogin(context, baseUrl, email, { admin = false } = {}) {
  if (SEEDED[email]) {
    const res = await context.request.post(`${baseUrl}/api/auth/login`, { data: { email, password: SEEDED[email] } });
    if (!res.ok()) throw new Error(`OopsSec login for seeded account failed (${res.status()})`);
    return (await res.json()).user;
  }
  const state = loadState();
  if (!state[email]) {
    const password = randomBytes(18).toString("base64url");
    const res = await context.request.post(`${baseUrl}/api/auth/signup`, { data: { email, password } });
    if (!res.ok()) throw new Error(`OopsSec signup for parity user failed (${res.status()}); delete ${STATE_FILE} only if the user does not exist yet.`);
    state[email] = password;
    saveState(state);
  }
  if (admin) {
    execFileSync("sqlite3", [OSS_DB, `UPDATE users SET role='ADMIN' WHERE email='${email.replace(/'/g, "")}';`]);
  }
  const res = await context.request.post(`${baseUrl}/api/auth/login`, { data: { email, password: state[email] } });
  if (!res.ok()) throw new Error(`OopsSec login for parity user failed (${res.status()})`);
  const body = await res.json();
  return body.user;
}

/**
 * Delete the parity customer's orders from the local reference database so
 * every run starts from the same order history on both sides.
 */
export function ossResetParityOrders(email) {
  if (!/^parity\.[a-z]+@example\.com$/.test(email)) throw new Error("Only parity users can be reset.");
  const users = `SELECT id FROM users WHERE email='${email}'`;
  execFileSync("sqlite3", [
    OSS_DB,
    `DELETE FROM order_items WHERE orderId IN (SELECT id FROM orders WHERE userId IN (${users})); DELETE FROM orders WHERE userId IN (${users});`,
  ]);
}

/** localStorage keys that keep OopsSec's CTF overlays (onboarding, ribbon, banners) closed. */
export function ossInitScript(user) {
  const year = new Date().getFullYear();
  return `
    try {
      localStorage.setItem("oss_onboarding_seen", "1");
      localStorage.setItem("oss_anniversary_dismissed_${year}", "1");
      localStorage.setItem("oss_support_dismissed", "1");
      ${user ? `localStorage.setItem("user", ${JSON.stringify(JSON.stringify(user))});` : `localStorage.removeItem("user");`}
    } catch {}
  `;
}
