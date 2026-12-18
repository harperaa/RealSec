/**
 * Capture the three access states of the admin-only SIEM console at
 * /monitoring/siem (RealSec's secured port of OopsSec's unauth SIEM page):
 *   1. admin  -> the SIEM console with logged blocked-attack events
 *   2. alice  -> signed-in non-admin: Access Denied
 *   3. anon   -> redirected to sign-in (blocked before the page renders)
 *
 * DEV instance only; reuses the parity Clerk helpers (ticket sign-in, no
 * credentials stored). Run under `doppler run --` so CLERK_SECRET_KEY (sk_test_)
 * and ADMIN_EMAIL are present. Screenshots never contain the owner's real admin
 * email: the admin state uses the seeded demo admin admin@example.com.
 */
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { ensureClerkUser, signInPage, signOutPage } from "../parity/clerk-session.mjs";

const RS = process.env.BASE_URL ?? "http://localhost:3210";
const OUT = "docs/parity/evidence/monitoring";
const VIEWPORT = { width: 1280, height: 800 };

mkdirSync(OUT, { recursive: true });

const launch = { headless: true };
if (process.env.PW_CHROMIUM_PATH) launch.executablePath = process.env.PW_CHROMIUM_PATH;

const browser = await chromium.launch(launch);
const ctxOpts = { viewport: VIEWPORT, colorScheme: "dark", locale: "en-US", timezoneId: "UTC", deviceScaleFactor: 1 };

async function shot(page, name) {
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/${name}.png` });
  console.log(`saved ${OUT}/${name}.png`);
}

try {
  // 1. Admin — seeded demo admin (admin@example.com), not the owner's address.
  const adminId = await ensureClerkUser("admin@example.com", "Admin");
  const admin = await browser.newContext(ctxOpts);
  const ap = await admin.newPage();
  await ap.goto(`${RS}/`, { waitUntil: "domcontentloaded" });
  await signInPage(ap, adminId);
  // Visit the dashboard first so the app upserts the Convex user row before the
  // admin check runs on the SIEM page.
  await ap.goto(`${RS}/dashboard`, { waitUntil: "networkidle" }).catch(() => {});
  await ap.goto(`${RS}/monitoring/siem`, { waitUntil: "networkidle" });
  await ap.waitForFunction(
    () => /SIEM Console/.test(document.body.innerText) &&
          !/Authenticating/.test(document.body.innerText),
    null,
    { timeout: 30_000 }
  ).catch(() => {});
  await shot(ap, "01-admin-siem-console");
  await admin.close();

  // 2. Signed-in non-admin (alice) — Access Denied.
  const aliceId = await ensureClerkUser("alice@example.com", "Alice");
  const alice = await browser.newContext(ctxOpts);
  const lp = await alice.newPage();
  await lp.goto(`${RS}/`, { waitUntil: "domcontentloaded" });
  await signInPage(lp, aliceId);
  await lp.goto(`${RS}/monitoring/siem`, { waitUntil: "networkidle" });
  await lp.waitForFunction(
    () => /Access Denied/.test(document.body.innerText),
    null,
    { timeout: 30_000 }
  ).catch(() => {});
  await shot(lp, "02-nonadmin-access-denied");
  await alice.close();

  // 3. Anonymous — redirected to sign-in before the page renders.
  const anon = await browser.newContext(ctxOpts);
  const np = await anon.newPage();
  await np.goto(`${RS}/`, { waitUntil: "domcontentloaded" });
  await signOutPage(np).catch(() => {});
  await np.goto(`${RS}/monitoring/siem`, { waitUntil: "domcontentloaded" }).catch(() => {});
  await np.waitForTimeout(2500);
  await shot(np, "03-anonymous-redirected");
  await anon.close();
} finally {
  await browser.close();
}
