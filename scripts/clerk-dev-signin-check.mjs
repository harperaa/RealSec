#!/usr/bin/env node
/**
 * Sign every seeded demo user in through RealSec's real /login page, each in a
 * FRESH cookie-less Playwright context, and report Clerk's sign-in status.
 *
 *   node scripts/clerk-dev-signin-check.mjs [baseUrl]     # default http://localhost:3210
 *
 * Pass = the sign-in reaches "complete" with no verification-code prompt and
 * the browser leaves /login signed in. Prints email + Clerk status only, never
 * a password. Credentials are read from the gitignored OopsSec reference seed
 * at runtime (same source as scripts/seed-demo-users.mjs); localhost only.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const USERS_FILE = path.join(ROOT, "reference/oopssec-store/prisma/seeds/users.ts");
const BASE = process.argv[2] ?? "http://localhost:3210";

if (!/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(BASE)) {
  console.error("Refusing: base URL must be localhost.");
  process.exit(1);
}
if (!fs.existsSync(USERS_FILE)) {
  console.error("Needs the local OopsSec reference clone (gitignored, absent in CI).");
  process.exit(1);
}

const src = fs.readFileSync(USERS_FILE, "utf8");
const re = /email:\s*"([^"]+)"[\s\S]*?password:\s*"([^"]+)"/g;
const users = [];
for (let m = re.exec(src); m; m = re.exec(src)) users.push({ email: m[1], password: m[2] });

const launch = { headless: true };
if (process.env.PW_CHROMIUM_PATH) launch.executablePath = process.env.PW_CHROMIUM_PATH;
const browser = await chromium.launch(launch);
let failed = 0;

for (const { email, password } of users) {
  const context = await browser.newContext(); // fresh: no cookies, no storage
  const page = await context.newPage();
  const statuses = [];
  page.on("response", async (res) => {
    if (!/\/v1\/client\/sign_ins/.test(res.url())) return;
    const body = await res.json().catch(() => null);
    const s = body?.response?.status ?? body?.errors?.[0]?.code;
    if (s) statuses.push(`${res.status()}:${s}`);
  });
  try {
    await page.goto(`${BASE}/login`, { waitUntil: "domcontentloaded", timeout: 60_000 });
    await page.waitForFunction(() => window.Clerk?.loaded === true, null, { timeout: 60_000 });
    await page.locator("#email").fill(email);
    await page.locator("#password").fill(password);
    await page.locator('button[type="submit"]').click();
    const outcome = await Promise.race([
      page.waitForURL((u) => !u.pathname.startsWith("/login"), { timeout: 30_000 }).then(() => "left /login"),
      page.getByText("We sent a verification code").waitFor({ timeout: 30_000 }).then(() => "CODE PROMPT"),
    ]).catch(() => "timeout");
    const ok = outcome === "left /login" && statuses.some((s) => s.endsWith(":complete"));
    if (!ok) failed++;
    const alert = ok ? "" : await page.locator('[role="alert"], .text-red-600').first().textContent({ timeout: 1000 }).catch(() => "");
    console.log(`${ok ? "PASS" : "FAIL"} ${email}: ${outcome}; clerk=[${statuses.join(", ")}]${alert ? `; page="${alert.trim()}"` : ""}`);
  } catch (err) {
    failed++;
    console.log(`FAIL ${email}: ${err.message.split("\n")[0]}`);
  } finally {
    await context.close();
  }
}
await browser.close();
process.exit(failed ? 1 : 0);
