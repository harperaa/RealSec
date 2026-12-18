#!/usr/bin/env node
/**
 * Visual parity gallery: OopsSec Store (reference) vs RealSec.
 *
 *   doppler run -- node scripts/parity/run.mjs [--only name1,name2] [--mobile]
 *
 * Env:
 *   OSS_URL       OopsSec reference base URL (default http://localhost:3211, localhost only)
 *   REALSEC_URL   RealSec base URL           (default http://localhost:3210)
 *   PW_CHROMIUM_PATH  optional Chromium/headless-shell executable
 *   PARITY_PASS_PCT   pass threshold in % of differing pixels (default 1)
 *
 * For every route in routes.mjs it screenshots both apps at the same viewport
 * with the same steps, pixel-diffs them with pixelmatch and writes
 * docs/parity/<route>/{oopssec,realsec,diff}.png plus docs/parity/README.md.
 *
 * Normalisation applied identically to BOTH screenshots (documented in the
 * README): animations off, OopsSec CTF-only overlays removed (flag checker,
 * hint panel, onboarding, anniversary ribbon), Next dev indicator hidden,
 * order numbers -> ORD-000, the configured ADMIN_EMAIL -> parity.admin@example.com,
 * and per-route masks over volatile data (timestamps, IPs).
 */
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";
import { PNG } from "pngjs";
import pixelmatch from "pixelmatch";
import { ROUTES } from "./routes.mjs";
import { ensureClerkUser, signInPage, signOutPage } from "./clerk-session.mjs";
import { ossInitScript, ossLogin, ossResetParityOrders } from "./oopssec-session.mjs";
import { execFileSync } from "node:child_process";

const OSS = process.env.OSS_URL ?? "http://localhost:3211";
const RS = process.env.REALSEC_URL ?? "http://localhost:3210";
const PASS_PCT = Number(process.env.PARITY_PASS_PCT ?? "1");
const OUT = path.resolve("docs/parity");
const args = process.argv.slice(2);
const only = args.includes("--only") ? args[args.indexOf("--only") + 1].split(",") : null;
const mobile = args.includes("--mobile");
const VIEWPORT = mobile ? { width: 390, height: 844 } : { width: 1280, height: 800 };

for (const u of [OSS, RS]) {
  const host = new URL(u).hostname;
  if (host !== "localhost" && host !== "127.0.0.1") throw new Error(`Parity only runs against localhost (got ${u}).`);
}

const CUSTOMER_EMAIL = "parity.customer@example.com";
const ADMIN_ALIAS = "parity.admin@example.com";
// ADMIN_EMAIL may be a comma/space-separated list (multi-admin); parity signs
// in as the first address and masks it to ADMIN_ALIAS in every screenshot.
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL ?? "")
  .split(/[,\s]+/)
  .map((e) => e.trim())
  .filter(Boolean)[0];

const NORMALIZE_CSS = `
  *, *::before, *::after { animation: none !important; transition: none !important; caret-color: transparent !important; }
  nextjs-portal { display: none !important; }
  /* The footer is hidden on both sides: its build id always differed, and
     RealSec intentionally drops the unported CTF links (Flags, Player Dashboard,
     Hall of Fame, News) for a Security Scorecard link, so the footer differs in
     content and height. It is volatile chrome, not the layout under test, and
     hiding it on both sides keeps page heights aligned. See DEVIATIONS.md. */
  footer { display: none !important; }
`;

/** Remove CTF overlays, apply text normalisation. Runs in the page. */
async function normalizePage(page, adminEmail) {
  await page.addStyleTag({ content: NORMALIZE_CSS });
  return page.evaluate(
    ({ adminEmail, alias }) => {
      for (const sel of ["div.fixed.bottom-6.right-6", "div.fixed.bottom-6.left-6"]) {
        document.querySelectorAll(sel).forEach((el) => el.remove());
      }
      // CTF flags and hints never reach a screenshot: drop the flag box (or,
      // failing that, the element holding the flag) and the CTF hint lines.
      const FLAG = /OSS\{/;
      const flagWalker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      const flagNodes = [];
      while (flagWalker.nextNode()) if (FLAG.test(flagWalker.currentNode.nodeValue)) flagNodes.push(flagWalker.currentNode);
      for (const n of flagNodes) {
        const box = n.parentElement?.closest("div.border-2, div.rounded-xl, div.rounded-2xl, div.rounded-lg") ?? n.parentElement;
        if (box && box !== document.body) box.remove();
        else n.nodeValue = "";
      }
      document.querySelectorAll("input, textarea").forEach((i) => {
        if (FLAG.test(i.value)) i.value = "";
      });
      document.querySelectorAll("p").forEach((p) => {
        if (!/Looking for vulnerabilities\?/.test(p.textContent ?? "")) return;
        // The hint's wrapper holds only the hint and a hidden exploit link: drop it whole.
        const wrapper = p.parentElement;
        if (wrapper && wrapper.innerText.trim() === p.innerText.trim()) wrapper.remove();
        else p.remove();
      });
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      const nodes = [];
      while (walker.nextNode()) nodes.push(walker.currentNode);
      for (const n of nodes) {
        let t = n.nodeValue;
        if (adminEmail) t = t.split(adminEmail).join(alias);
        t = t.replace(/ORD-\d{3,}/g, "ORD-000");
        if (t !== n.nodeValue) n.nodeValue = t;
      }
      document.querySelectorAll("input").forEach((i) => {
        if (adminEmail && i.value.includes(adminEmail)) i.value = i.value.split(adminEmail).join(alias);
      });
      // Store name is an intended difference (owner decision: RealSec vs
      // OopsSec). Each occurrence gets the same fixed-width inline box on both
      // sides, so nothing around it reflows, and only that box is masked.
      const NAME = /RealSecBot|OSSBot|OopsSec|RealSec/g;
      let names = 0;
      for (const n of nodes) {
        const text = n.nodeValue;
        if (!n.parentElement || n.parentElement.closest("script, style") || !/RealSec|OopsSec|OSSBot/.test(text)) continue;
        const frag = document.createDocumentFragment();
        let last = 0;
        for (const m of text.matchAll(NAME)) {
          frag.append(text.slice(last, m.index));
          const box = document.createElement("span");
          box.setAttribute("data-parity-name", "");
          box.textContent = m[0];
          box.style.cssText = `display:inline-block;width:${m[0].endsWith("Bot") ? 10 : 7}ch;overflow:hidden;white-space:nowrap;vertical-align:bottom`;
          frag.append(box);
          last = m.index + m[0].length;
          names++;
        }
        frag.append(text.slice(last));
        n.replaceWith(frag);
      }
      return names;
    },
    { adminEmail, alias: ADMIN_ALIAS },
  );
}

/** RealSec must show no "OopsSec" (or OSSBot) to users: visible text or tab title. */
async function oldNameVisible(page) {
  return page.evaluate(() => {
    const hit = /OopsSec|OSSBot/.exec(`${document.title}\n${document.body.innerText}`);
    return hit ? hit[0] : null;
  });
}

async function settle(page) {
  await page.waitForLoadState("networkidle", { timeout: 20_000 }).catch(() => {});
  await page
    .waitForFunction(() => !/\bLoading( [a-z ]+)?\.\.\./i.test(document.body?.innerText ?? ""), null, { timeout: 20_000 })
    .catch(() => {});
  // Bounded: lazy images below the fold never fire onload until scrolled to.
  await page.evaluate(async () => {
    await document.fonts.ready;
    const images = Promise.all(
      [...document.images].map((img) =>
        img.complete ? null : new Promise((r) => { img.onload = img.onerror = r; }),
      ),
    );
    await Promise.race([images, new Promise((r) => setTimeout(r, 10_000))]);
  });
  await page.waitForTimeout(400);
}

function readPng(file) {
  return PNG.sync.read(fs.readFileSync(file));
}

function pad(png, width, height) {
  if (png.width === width && png.height === height) return png;
  const out = new PNG({ width, height });
  out.data.fill(255);
  PNG.bitblt(png, out, 0, 0, png.width, png.height, 0, 0);
  return out;
}

function diffImages(aFile, bFile, outFile) {
  const a0 = readPng(aFile);
  const b0 = readPng(bFile);
  const width = Math.max(a0.width, b0.width);
  const height = Math.max(a0.height, b0.height);
  const a = pad(a0, width, height);
  const b = pad(b0, width, height);
  const diff = new PNG({ width, height });
  const n = pixelmatch(a.data, b.data, diff.data, width, height, { threshold: 0.1 });
  fs.writeFileSync(outFile, PNG.sync.write(diff));
  return { pct: (n / (width * height)) * 100, sizes: `${a0.width}x${a0.height} vs ${b0.width}x${b0.height}` };
}

async function main() {
  const launch = { headless: true };
  if (process.env.PW_CHROMIUM_PATH) launch.executablePath = process.env.PW_CHROMIUM_PATH;
  const browser = await chromium.launch(launch);

  // Same starting order history on both sides (each full run places one order).
  if (!only) {
    ossResetParityOrders(CUSTOMER_EMAIL);
    execFileSync("npx", ["convex", "run", "seed:resetParityOrders", JSON.stringify({ email: CUSTOMER_EMAIL })], {
      stdio: "ignore",
    });
  }

  const customerId = await ensureClerkUser(CUSTOMER_EMAIL, "Parity");
  const adminId = ADMIN_EMAIL ? await ensureClerkUser(ADMIN_EMAIL, "Admin") : null;

  const ctxOpts = { viewport: VIEWPORT, colorScheme: "light", locale: "en-US", timezoneId: "UTC", deviceScaleFactor: 1 };
  const sessions = {};
  async function session(role) {
    if (sessions[role]) return sessions[role];
    const oss = await browser.newContext(ctxOpts);
    const rs = await browser.newContext(ctxOpts);
    let ossUser = null;
    if (role === "customer") ossUser = await ossLogin(oss, OSS, CUSTOMER_EMAIL);
    if (role === "admin") ossUser = await ossLogin(oss, OSS, ADMIN_ALIAS, { admin: true });
    await oss.addInitScript(ossInitScript(ossUser));
    const ossPage = await oss.newPage();
    const rsPage = await rs.newPage();
    await rsPage.goto(`${RS}/`);
    if (role === "customer") await signInPage(rsPage, customerId);
    else if (role === "admin") {
      if (!adminId) throw new Error("ADMIN_EMAIL not set; run under doppler.");
      await signInPage(rsPage, adminId);
    } else await signOutPage(rsPage);
    sessions[role] = { oss: ossPage, rs: rsPage };
    return sessions[role];
  }

  const shared = {};
  const results = [];
  for (const route of ROUTES) {
    if (only && !only.includes(route.name)) continue;
    const { oss, rs } = await session(route.as ?? "anon");
    const dir = path.join(OUT, mobile ? `mobile-${route.name}` : route.name);
    fs.rmSync(dir, { recursive: true, force: true }); // no stale shots survive a failed run
    fs.mkdirSync(dir, { recursive: true });
    const shots = {};
    const nameBoxes = {};
    let error = null;
    for (const [side, page, base] of [["oopssec", oss, OSS], ["realsec", rs, RS]]) {
      try {
        const target = typeof route.path === "function" ? route.path(side, shared) : route.path;
        if (target) await page.goto(`${base}${target}`, { waitUntil: "domcontentloaded" });
        await settle(page);
        if (route.steps) {
          await route.steps(page, { side, base, shared });
          await settle(page);
        }
        if (side === "realsec") {
          const old = await oldNameVisible(page);
          if (old) throw new Error(`old store name "${old}" is visible on RealSec`);
        }
        nameBoxes[side] = await normalizePage(page, ADMIN_EMAIL);
        const leaked = await page.evaluate(() =>
          /OSS\{/.test(document.documentElement.innerText) ||
          [...document.querySelectorAll("input, textarea")].some((i) => /OSS\{/.test(i.value)),
        );
        if (leaked) throw new Error("CTF flag still visible after normalisation; screenshot skipped");
        const file = path.join(dir, `${side}.png`);
        const mask = [...(route.mask ?? []), "[data-parity-name]"].map((sel) => page.locator(sel));
        await page.screenshot({ path: file, fullPage: true, mask, maskColor: "#ff00ff" });
        shots[side] = file;
      } catch (e) {
        error = `${side}: ${e.message.split("\n")[0]}`;
      }
    }
    let r = {
      name: route.name,
      path: typeof route.path === "string" ? route.path : route.label ?? "(flow)",
      as: route.as ?? "anon",
      ...(route.deviation && { deviation: route.deviation }),
    };
    if (shots.oopssec && shots.realsec) {
      const d = diffImages(shots.oopssec, shots.realsec, path.join(dir, "diff.png"));
      const nameNote =
        nameBoxes.oopssec === nameBoxes.realsec
          ? nameBoxes.realsec
            ? `mask: store name ×${nameBoxes.realsec}`
            : ""
          : `store name count differs (OopsSec ${nameBoxes.oopssec}, RealSec ${nameBoxes.realsec})`;
      r = { ...r, pct: d.pct, sizes: d.sizes, pass: d.pct <= PASS_PCT, note: [route.note, nameNote].filter(Boolean).join("; ") };
    } else r = { ...r, pct: null, pass: false, note: error ?? "screenshot missing" };
    if (error && r.pct !== null) r.note = `${r.note} ${error}`.trim();
    results.push(r);
    console.log(`${r.pass ? "PASS" : "FAIL"} ${r.name.padEnd(28)} ${r.pct === null ? "n/a" : r.pct.toFixed(2) + "%"} ${r.note}`);
  }
  await browser.close();
  writeReport(results);
}

function writeReport(results) {
  const file = path.join(OUT, mobile ? "results-mobile.json" : "results.json");
  let merged = results;
  if (only && fs.existsSync(file)) {
    const prev = JSON.parse(fs.readFileSync(file, "utf8"));
    const byName = new Map(prev.map((r) => [r.name, r]));
    for (const r of results) byName.set(r.name, r);
    merged = [...byName.values()];
  }
  fs.writeFileSync(file, JSON.stringify(merged, null, 2));
  const desktop = fs.existsSync(path.join(OUT, "results.json")) ? JSON.parse(fs.readFileSync(path.join(OUT, "results.json"), "utf8")) : [];
  const mob = fs.existsSync(path.join(OUT, "results-mobile.json")) ? JSON.parse(fs.readFileSync(path.join(OUT, "results-mobile.json"), "utf8")) : [];
  const table = (rows, prefix) =>
    rows
      .map(
        (r) =>
          `| [${r.name}](${prefix}${r.name}/) | \`${r.path}\` | ${r.as} | ${r.pct === null ? "n/a" : r.pct.toFixed(2) + "%"} | ${r.pass ? "PASS" : r.deviation && r.pct !== null ? "DEVIATION" : "FAIL"} | ${r.note ?? ""} |`,
      )
      .join("\n");
  const deviations = [
    ...desktop.filter((r) => !r.pass && r.deviation).map((r) => ({ ...r, viewport: "desktop" })),
    ...mob.filter((r) => !r.pass && r.deviation).map((r) => ({ ...r, viewport: "mobile" })),
  ];
  const deviationRows = deviations
    .map((r) => `| ${r.viewport} | \`${r.path}\` | ${r.pct === null ? "n/a" : r.pct.toFixed(2) + "%"} | ${r.deviation} |`)
    .join("\n");
  const head = "| Route | Path | Session | Diff | Result | Notes |\n|---|---|---|---|---|---|";
  const passCount = (rows) => rows.filter((r) => r.pass).length;
  const md = `# Visual parity: OopsSec Store vs RealSec

Generated by \`scripts/parity/run.mjs\` (Playwright + pixelmatch, threshold 0.1, pass at <= ${PASS_PCT}% differing pixels).
Each folder holds \`oopssec.png\`, \`realsec.png\` and \`diff.png\` (red = differing pixels).

Both apps run locally (OopsSec reference bound to localhost). Same viewport, light colour scheme, en-US, UTC.
Normalisation applied to both sides: animations off; OopsSec's CTF-only overlays removed (flag checker, hint panel,
onboarding guide, anniversary ribbon); CTF flag boxes and the admin "hidden links" hint removed (a run aborts the
screenshot if any flag text is still visible); Next.js dev indicator hidden; order numbers shown as ORD-000; the
configured admin email shown as ${ADMIN_ALIAS}; the parity customer's orders are reset on both sides before a full run;
the store name is an intended difference (owner decision: RealSec vs OopsSec), so each occurrence is wrapped in a
fixed-width box and masked identically on both sides ("mask: store name ×N"), and a run aborts if any user-visible
"OopsSec"/"OSSBot" string remains on a RealSec page; magenta boxes are masks over volatile data (timestamps, IPs,
store name) listed per route.

Desktop 1280x800: **${passCount(desktop)} / ${desktop.length} pass**${mob.length ? ` · Mobile 390x844: **${passCount(mob)} / ${mob.length} pass**` : ""}

## Accepted deviations

Only pages where the OopsSec page itself is the vulnerability may differ.

${deviations.length ? `| Viewport | Route | Diff | Reason |\n|---|---|---|---|\n${deviationRows}` : "None."}

## Desktop (1280x800)

${head}
${table(desktop, "")}
${mob.length ? `\n## Mobile (390x844)\n\n${head}\n${table(mob, "mobile-")}\n` : ""}
## Other intentional differences

See [DEVIATIONS.md](DEVIATIONS.md) for differences that sit outside the compared screenshots (states after an action,
pages that are not ported) and why each exists.
`;
  fs.writeFileSync(path.join(OUT, "README.md"), md);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
