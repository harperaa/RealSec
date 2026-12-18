/**
 * Capture evidence for the restyled, full-width SIEM security dashboard:
 *   05-dashboard-security-siem  -> admin view of /dashboard/security (no sidebar,
 *                                  SIEM look: dark #0a0e17, cyan header, stat
 *                                  cards, filters, Recent Security Events feed)
 *   06-admin-security-links     -> /admin showing the two appended links
 *                                  (Security Monitor -> /dashboard/security and
 *                                  SIEM Console -> /monitoring/siem)
 *
 * DEV instance only; reuses the parity Clerk helpers (ticket sign-in, no stored
 * credentials). Run under `doppler run --`. Screenshots use the seeded demo
 * admin admin@example.com, never the owner's real admin email.
 */
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { ensureClerkUser, signInPage } from "../parity/clerk-session.mjs";

const RS = process.env.BASE_URL ?? "http://localhost:3210";
const OUT = "docs/parity/evidence/monitoring";
const VIEWPORT = { width: 1280, height: 800 };

mkdirSync(OUT, { recursive: true });

const launch = { headless: true };
if (process.env.PW_CHROMIUM_PATH) launch.executablePath = process.env.PW_CHROMIUM_PATH;

const browser = await chromium.launch(launch);
const ctxOpts = { viewport: VIEWPORT, colorScheme: "dark", locale: "en-US", timezoneId: "UTC", deviceScaleFactor: 1 };

async function shot(page, name, fullPage = true) {
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage });
  console.log(`saved ${OUT}/${name}.png`);
}

try {
  const adminId = await ensureClerkUser("admin@example.com", "Admin");
  const admin = await browser.newContext(ctxOpts);
  const ap = await admin.newPage();
  await ap.goto(`${RS}/`, { waitUntil: "domcontentloaded" });
  await signInPage(ap, adminId);
  // Visit the dashboard first so the app upserts the Convex user row before the
  // admin check runs.
  await ap.goto(`${RS}/dashboard`, { waitUntil: "domcontentloaded" }).catch(() => {});
  await ap.waitForTimeout(1500);

  // 05 — restyled /dashboard/security (full-width SIEM console).
  await ap.goto(`${RS}/dashboard/security`, { waitUntil: "domcontentloaded" });
  await ap.waitForFunction(
    () => /Security Dashboard/.test(document.body.innerText) &&
          !/Checking access/.test(document.body.innerText) &&
          !/Loading Security Dashboard/.test(document.body.innerText),
    null,
    { timeout: 30_000 }
  ).catch(() => {});
  await shot(ap, "05-dashboard-security-siem");

  // 06 — /admin with the two appended security links.
  await ap.goto(`${RS}/admin`, { waitUntil: "domcontentloaded" });
  await ap.waitForFunction(
    () => /SIEM Console/.test(document.body.innerText) &&
          /Security Monitor/.test(document.body.innerText),
    null,
    { timeout: 30_000 }
  ).catch(() => {});
  await shot(ap, "06-admin-security-links");
  await admin.close();
} finally {
  await browser.close();
}
