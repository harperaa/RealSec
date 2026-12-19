/**
 * Evidence capture for the Security Scorecard deviation.
 *
 * Writes PNGs DIRECTLY into the worktree (docs/parity/evidence/scorecard/):
 *   01-security-scorecard-full.png  RealSec /security/scorecard (two rows expanded)
 *   02-footer-realsec.png           RealSec footer (Security Scorecard link, no CTF links)
 *   03-footer-oopssec.png           OopsSec footer (the unported CTF links, for comparison)
 *
 * Run: PW_CHROMIUM_PATH=<headless-shell> node scripts/parity/capture-scorecard.mjs
 * (both local servers up: RealSec :3210, OopsSec :3211)
 */

import { chromium } from "playwright";
import fs from "fs";

const RS = process.env.RS_URL ?? "http://localhost:3210";
const OSS = process.env.OSS_URL ?? "http://localhost:3211";
const OUT = "docs/parity/evidence/scorecard";

fs.mkdirSync(OUT, { recursive: true });

const launch = { headless: true };
if (process.env.PW_CHROMIUM_PATH) launch.executablePath = process.env.PW_CHROMIUM_PATH;

const browser = await chromium.launch(launch);
const ctx = await browser.newContext({
  viewport: { width: 1280, height: 900 },
  colorScheme: "light",
  deviceScaleFactor: 1,
});
const page = await ctx.newPage();

// 1. Scorecard page, two rows expanded.
await page.goto(`${RS}/security/scorecard`, { waitUntil: "networkidle" });
await page.evaluate(() => {
  const d = document.querySelectorAll("details");
  if (d[0]) d[0].open = true;
  if (d[13]) d[13].open = true;
});
await page.screenshot({ path: `${OUT}/01-security-scorecard-full.png`, fullPage: true });

// 2. RealSec footer.
await page.goto(`${RS}/`, { waitUntil: "networkidle" });
await page.locator("footer").screenshot({ path: `${OUT}/02-footer-realsec.png` });

// 3. OopsSec footer (unported CTF links, for the both-side comparison).
await page.goto(`${OSS}/`, { waitUntil: "networkidle" });
await page.locator("footer").screenshot({ path: `${OUT}/03-footer-oopssec.png` });

await browser.close();
console.log(`✓ wrote evidence PNGs to ${OUT}/`);
