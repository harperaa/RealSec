/**
 * Screenshot the secured /partners page straight into the in-worktree evidence
 * folder (no copying from outside the worktree). DEV instance; public page, so
 * no sign-in needed.
 */
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";

const RS = process.env.BASE_URL ?? "http://localhost:3210";
const OUT = "docs/parity/evidence/partners";
mkdirSync(OUT, { recursive: true });

const launch = { headless: true };
if (process.env.PW_CHROMIUM_PATH) launch.executablePath = process.env.PW_CHROMIUM_PATH;

const browser = await chromium.launch(launch);
try {
  const ctx = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    colorScheme: "light",
    locale: "en-US",
    timezoneId: "UTC",
    deviceScaleFactor: 1,
  });
  const page = await ctx.newPage();
  await page.goto(`${RS}/partners`, { waitUntil: "networkidle" });
  await page.waitForTimeout(600);
  await page.screenshot({ path: `${OUT}/partners-secured.png`, fullPage: true });
  console.log(`saved ${OUT}/partners-secured.png`);
} finally {
  await browser.close();
}
