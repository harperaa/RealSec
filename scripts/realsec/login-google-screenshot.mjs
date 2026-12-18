/**
 * Screenshot the /login form showing the "Continue with Google" button, straight
 * into the in-worktree evidence folder. Public page, no sign-in needed.
 */
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";

const RS = process.env.BASE_URL ?? "http://localhost:3210";
const OUT = "docs/parity/evidence/monitoring";
mkdirSync(OUT, { recursive: true });

const launch = { headless: true };
if (process.env.PW_CHROMIUM_PATH) launch.executablePath = process.env.PW_CHROMIUM_PATH;

const browser = await chromium.launch(launch);
try {
  const ctx = await browser.newContext({
    viewport: { width: 1280, height: 900 },
    colorScheme: "light",
    locale: "en-US",
    timezoneId: "UTC",
    deviceScaleFactor: 1,
  });
  const page = await ctx.newPage();
  await page.goto(`${RS}/login`, { waitUntil: "networkidle" });
  await page.waitForFunction(
    () => /Continue with Google/.test(document.body.innerText),
    null,
    { timeout: 20_000 }
  ).catch(() => {});
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${OUT}/04-login-google-button.png` });
  console.log(`saved ${OUT}/04-login-google-button.png`);
} finally {
  await browser.close();
}
