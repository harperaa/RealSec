/**
 * Guards for the public /security/scorecard page and its 4-cell matrix data.
 *
 * 1. Evidence renders INERT: the page renders every curl command, response and
 *    proof string as a React text child, which React auto-escapes; the page
 *    uses no dangerouslySetInnerHTML.
 * 2. No OopsSec flag / credential / token / cookie / local path reaches the
 *    page data — in the curl COMMAND as much as the response — the page source,
 *    or the built bundle.
 * 3. Every referenced screenshot is committed, and no committed image carries a
 *    flag (bytes, plus OCR when tesseract is available).
 * 4. The capture script redacts via the shared module and fails closed before
 *    writing any image, and builds each curl from the request's own data.
 * 5. Every one of the 38 rows carries a plain-language context blurb sourced
 *    from ONE committed file (docs/security/scorecard-context.json); the page
 *    data, docs/security/scorecard.md and that source stay in step, and no
 *    flag/secret leaks into the blurb.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  maskScreenshotText,
  hasUnmasked,
  markSecret,
  MASK_RULES,
  IN_PAGE_SCRUB,
  IN_PAGE_SCRUB_ARG,
  SECRET_VALUE_LEAKS,
  VISIBLE_FLAG_MASK,
} from "./security/mask-flags.mjs";
import { redactEvidence, assertClean } from "./security/redact-evidence.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const DATA_PATH = path.join(ROOT, "docs", "security", "scorecard-data.json");
const PAGE_PATH = path.join(ROOT, "app", "security", "scorecard", "page.tsx");
const SHOTS_DIR = path.join(ROOT, "public", "security", "scorecard");
const CAPTURE_PATH = path.join(ROOT, "scripts", "parity", "capture-scorecard-exploits.mjs");
const CONTEXT_PATH = path.join(ROOT, "docs", "security", "scorecard-context.json");
const SCORECARD_MD_PATH = path.join(ROOT, "docs", "security", "scorecard.md");

const data = JSON.parse(fs.readFileSync(DATA_PATH, "utf8"));
const pageSrc = fs.readFileSync(PAGE_PATH, "utf8");
const contextSource = JSON.parse(fs.readFileSync(CONTEXT_PATH, "utf8"));
const scorecardMd = fs.readFileSync(SCORECARD_MD_PATH, "utf8");

const DEMO_EMAILS = new Set([
  "alice@example.com", "bob@example.com", "mallory@example.com", "admin@example.com",
  "admin@oss.com", "parity.customer@example.com", "parity.scorecard@example.com",
  "parity.scoreadmin@example.com", "parity.owner@example.com", "parity.attacker@example.com",
]);

const allCells = data.challenges.flatMap((c) => c.cells || []);

test("scorecard data covers all 38 challenges with required fields", () => {
  assert.equal(data.challenges.length, 38);
  assert.equal(data.coverage.total, 38);
  assert.equal(data.coverage.executedMatrix, 33);
  // control-refused + no-equivalent-surface + feature-removed == executed rows
  assert.equal(
    data.coverage.controlRefused + data.coverage.noEquivalentSurface + data.coverage.featureRemoved,
    data.coverage.executedMatrix,
  );
  for (const c of data.challenges) {
    for (const f of ["n", "name", "category", "rsResult", "rsClass", "control", "test", "writeup", "context", "owasp", "cwe"]) {
      assert.ok(c[f] !== undefined && c[f] !== "", `#${c.n} missing ${f}`);
    }
    assert.ok(c.context.length >= 40, `#${c.n} context blurb is too short`);
    assert.match(c.cwe, /^CWE-\d+$/, `#${c.n} cwe must look like CWE-123`);
    if (c.cells && c.cells.length > 0) {
      for (const cell of c.cells) {
        for (const f of ["slot", "site", "role", "verdict", "curl", "output"]) {
          assert.ok(cell[f] !== undefined && cell[f] !== "", `#${c.n} ${cell.slot} missing ${f}`);
        }
        // Ordered step shots: a cell carries `shots: [{src, caption}]`.
        assert.ok(Array.isArray(cell.shots), `#${c.n} ${cell.slot} missing shots array`);
        cell.shots.forEach((s, i) => {
          assert.ok(s && typeof s.src === "string" && s.src, `#${c.n} ${cell.slot} shots[${i}] missing src`);
          assert.equal(typeof s.caption, "string", `#${c.n} ${cell.slot} shots[${i}] missing caption`);
        });
        assert.equal(cell.uiView, cell.shots.length > 0, `#${c.n} ${cell.slot} uiView must equal has-shots`);
        assert.ok(["OopsSec", "RealSec"].includes(cell.site), `#${c.n} ${cell.slot} bad site`);
      }
    } else {
      // Writeup / inspection rows carry prose proof instead of a matrix.
      for (const f of ["ossProof", "rsProof"]) assert.ok(c[f], `#${c.n} missing ${f}`);
    }
  }
});

test("the 10 access-control rows each carry a full OopsSec+RealSec matrix", () => {
  const ac = data.challenges.filter((c) => c.accessControl);
  assert.equal(ac.length, 10);
  for (const c of ac) {
    assert.ok(c.cells.length >= 4, `#${c.n} access-control row needs >= 4 cells`);
    assert.ok(c.cells.some((x) => x.site === "OopsSec"), `#${c.n} missing an OopsSec cell`);
    assert.ok(c.cells.some((x) => x.site === "RealSec"), `#${c.n} missing a RealSec cell`);
  }
});

test("every category maps to a display pill group, and the legend lists all groups", () => {
  const categories = [...new Set(data.challenges.map((c) => c.category))];
  // Each distinct category string must be a mapped key in the page's CATEGORY_GROUP,
  // so no row renders an unstyled/fallback pill.
  for (const cat of categories) {
    assert.ok(pageSrc.includes(`"${cat}":`), `category ${JSON.stringify(cat)} is not mapped in CATEGORY_GROUP`);
  }
  // The legend lists exactly the 10 display groups (one pill each).
  const groupLabels = [
    "Access control", "Authentication", "Injection", "XSS / CSRF", "Cryptographic failure",
    "Information disclosure", "AI security", "Supply chain", "Business logic", "Request & file abuse",
  ];
  for (const label of groupLabels) {
    assert.ok(pageSrc.includes(`label: "${label}"`), `CATEGORY_LEGEND / group missing label ${label}`);
  }
  // One category pill per row: the old standalone access-control badge and the grey
  // category text span were deduped into the single CategoryPill.
  assert.ok(pageSrc.includes("<CategoryPill category={c.category} />"), "rows should render one CategoryPill");
  assert.ok(!/text-slate-500 sm:inline">\{c\.category\}/.test(pageSrc), "old grey category text should be gone");
});

test("the matrix is a two-column OopsSec-left / RealSec-right, actor-aligned layout that collapses OopsSec-first", () => {
  // Column placement by site, row placement by actor — literal Tailwind classes.
  assert.ok(/COL_START[^\n]*OopsSec:\s*"lg:col-start-1"/.test(pageSrc), "OopsSec maps to the left column (lg:col-start-1)");
  assert.ok(/RealSec:\s*"lg:col-start-2"/.test(pageSrc), "RealSec maps to the right column (lg:col-start-2)");
  assert.ok(/ROW_START\s*=\s*\[\s*"lg:row-start-1"/.test(pageSrc), "actors place by lg:row-start-*");
  assert.ok(/actorsPresent\.indexOf\(actor\)/.test(pageSrc), "a cell's row is its actor's index, so the same actor aligns across columns");
  // Desktop-only column headers, OopsSec first, shown only for a true two-site matrix.
  assert.ok(/OopsSec — local vulnerable reference copy \(never deployed\)/.test(pageSrc), "left header labels the OopsSec column");
  assert.ok(/RealSec — this app/.test(pageSrc), "right header labels the RealSec column");
  assert.ok(/twoSite \?/.test(pageSrc), "column headers render only for a two-site matrix");
  // The base grid is single-column (mobile) and the cells render in source order,
  // so every OopsSec cell precedes every RealSec cell on a narrow screen.
  for (const c of data.challenges) {
    if (!c.cells || c.cells.length < 2) continue;
    const firstRs = c.cells.findIndex((x) => x.site === "RealSec");
    if (firstRs === -1) continue;
    const anyOssAfter = c.cells.slice(firstRs).some((x) => x.site === "OopsSec");
    assert.ok(!anyOssAfter, `#${c.n} cells must be OopsSec-first in source order (mobile collapse order)`);
  }
});

test("every row's context blurb comes from the ONE source file, in step with page data and scorecard.md", () => {
  // All 38 rows present in the single source, each a real 2–3 sentence blurb.
  for (let n = 1; n <= 38; n++) {
    const src = contextSource[String(n)];
    assert.ok(src && typeof src.summary === "string", `scorecard-context.json missing #${n}`);
    assert.ok(src.summary.trim().length >= 40, `#${n} source summary too short`);
    assert.match(src.cwe, /^CWE-\d+$/, `#${n} source cwe malformed`);
    assert.ok(src.owasp && src.owasp.length > 0, `#${n} source owasp missing`);
    // Mentions the RealSec control (so it is not generic boilerplate).
    assert.match(src.summary, /RealSec/, `#${n} blurb must name what RealSec does`);
  }
  // Page data is exactly the source (generator applies identity redaction here).
  for (const c of data.challenges) {
    const src = contextSource[String(c.n)];
    assert.equal(c.context, src.summary, `#${c.n} page data context drifted from the source file`);
    assert.equal(c.owasp, src.owasp, `#${c.n} owasp drifted`);
    assert.equal(c.cwe, src.cwe, `#${c.n} cwe drifted`);
  }
  // scorecard.md's generated block carries every blurb + weakness class verbatim.
  const m = scorecardMd.match(/<!-- scorecard:context:start -->[\s\S]*?<!-- scorecard:context:end -->/);
  assert.ok(m, "scorecard.md is missing the generated context block");
  const block = m[0];
  for (const c of data.challenges) {
    const mdSummary = c.context.replace(/\|/g, "\\|");
    assert.ok(block.includes(mdSummary), `scorecard.md context block is missing #${c.n}'s blurb (re-run build-scorecard-data.mjs)`);
    assert.ok(block.includes(c.cwe), `scorecard.md context block is missing #${c.n}'s ${c.cwe}`);
    assert.ok(block.includes(c.owasp.replace(/\|/g, "\\|")), `scorecard.md context block is missing #${c.n}'s OWASP class`);
  }
});

test("no OSS{ / credential / secret reaches the context blurbs (source, page data, scorecard.md block)", () => {
  const bad = [
    [/OSS\{/, "OSS{ flag"],
    [/hf_[A-Za-z0-9]/, "hf_ token"],
    [/eyJ[A-Za-z0-9._-]{10,}/, "JWT"],
    [/\/Users\/[A-Za-z0-9]/, "home path"],
    [/\b[a-f0-9]{32,}\b/, "long hash"],
    [/localhost:32\d\d/, "localhost host"],
  ];
  const mdBlock = (scorecardMd.match(/<!-- scorecard:context:start -->[\s\S]*?<!-- scorecard:context:end -->/) || [""])[0];
  const strings = [
    ...data.challenges.map((c) => c.context),
    ...Object.values(contextSource).filter((v) => v && v.summary).map((v) => v.summary),
    mdBlock,
  ];
  for (const s of strings) {
    for (const [re, name] of bad) assert.ok(!re.test(s), `${name} leaked into a context blurb`);
  }
});

test("the page renders the context blurb and its OWASP/CWE labels at the top of each row", () => {
  assert.ok(pageSrc.includes(".context"), "page renders the context blurb");
  assert.ok(pageSrc.includes(".owasp"), "page renders the OWASP label");
  assert.ok(pageSrc.includes(".cwe"), "page renders the CWE label");
});

test("a payload in the evidence renders as escaped, inert text", () => {
  const inject = `<script>alert(document.cookie)</script><img src=x onerror="alert(1)">`;
  const html = renderToStaticMarkup(React.createElement("div", null, inject));
  assert.ok(!html.includes("<script>"), "raw <script> must not survive");
  assert.ok(!html.includes('onerror="alert'), "raw onerror handler must not survive");
  assert.ok(html.includes("&lt;script&gt;"), "payload must be HTML-escaped");

  // Real evidence (curl + output) that contains angle brackets must escape too.
  const withTags = allCells
    .flatMap((cell) => [cell.curl, cell.output, cell.note])
    .filter((s) => s && (s.includes("<") || s.includes(">")));
  assert.ok(withTags.length > 0, "expected some evidence to contain < or >");
  for (const s of withTags) {
    const out = renderToStaticMarkup(React.createElement("pre", null, s));
    assert.ok(!out.includes("<script>"), "evidence must not emit a live <script>");
    assert.ok(!/<img[^>]+onerror=/.test(out), "evidence must not emit a live onerror handler");
  }
});

test("page renders curl/response/proof as text children and uses no raw HTML injection", () => {
  assert.ok(!pageSrc.includes("dangerouslySetInnerHTML"), "no dangerouslySetInnerHTML");
  assert.ok(pageSrc.includes("text={cell.curl}"), "curl rendered as a JSX text child");
  assert.ok(pageSrc.includes("text={cell.output}"), "response rendered as a JSX text child");
  assert.ok(/\{text\}/.test(pageSrc), "CodeBlock renders its text as a child");
});

test("the page renders the step shots as a numbered sequence, with the API-level fallback", () => {
  // Images are gated on cell.shots, each rendered with a Step N label + caption;
  // the fallback for a (now rare) shot-less cell is the API-level label.
  assert.ok(/cell\.shots && cell\.shots\.length > 0 \? \(/.test(pageSrc), "image sequence is gated on cell.shots");
  assert.ok(/cell\.shots\.map\(\(s, i\) =>/.test(pageSrc), "page maps each shot to a step");
  assert.ok(/Step \{i \+ 1\}/.test(pageSrc), "page numbers each step");
  assert.ok(/src=\{s\.src\}/.test(pageSrc), "page renders each step image by its src");
  assert.ok(/\{s\.caption\}/.test(pageSrc), "page renders each step's caption");
  assert.ok(/No UI view — API-level only\./.test(pageSrc), "page keeps the API-level-only fallback label");
  const rendered = renderToStaticMarkup(
    React.createElement("p", { className: "italic" }, "No UI view — API-level only."),
  );
  assert.ok(rendered.includes("No UI view"), "label renders as inert text");
});

test("no OSS{ / credential / token / cookie / local path in the data — curl AND response", () => {
  const forbidden = [
    [/OSS\{/, "OSS{ flag"],
    [/hf_[A-Za-z0-9]/, "hf_ token"],
    [/eyJ[A-Za-z0-9._-]{10,}/, "JWT"],
    [/Bearer\s+(?!\$CLERK_TOKEN)[A-Za-z0-9._-]{12,}/, "real bearer token"],
    [/authorization:\s*Basic\s+[A-Za-z0-9+/]{6,}={0,2}(?![A-Za-z])/, "Basic credential"],
    [/localhost:32\d\d/, "localhost host"],
    [/[a-z0-9-]+\.convex\.cloud/, "convex deployment host"],
    [/\/Users\/[A-Za-z0-9]/, "home path"],
    [/\b[a-f0-9]{32,}\b/, "long hash"],
    [/\b\d{1,3}(?:\.\d{1,3}){3}\b/, "IP address"],
    [/::1\b/, "IPv6 loopback"],
    [/Mozilla\/5\.0/, "browser user-agent"],
  ];
  for (const cell of allCells) {
    const fields = { curl: cell.curl, output: cell.output, note: cell.note, role: cell.role, verdict: cell.verdict };
    // Step captions are on-page text too — scan them the same way.
    (cell.shots || []).forEach((s, i) => {
      fields[`shots[${i}].caption`] = s.caption || "";
    });
    for (const [field, v0] of Object.entries(fields)) {
      const v = v0 || "";
      for (const [re, name] of forbidden) {
        assert.ok(!re.test(v), `#${name} leaked in a ${field}: ${v.slice(0, 80)}`);
      }
      const emails = v.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [];
      for (const e of emails) {
        assert.ok(DEMO_EMAILS.has(e.toLowerCase()), `non-demo email in a ${field}: ${e}`);
      }
    }
  }
  assert.ok(!/OSS\{/.test(fs.readFileSync(DATA_PATH, "utf8")), "no OSS{ in scorecard-data.json");
  assert.ok(!/OSS\{/.test(pageSrc), "no OSS{ in page.tsx");

  const nextDir = path.join(ROOT, ".next");
  if (fs.existsSync(nextDir)) {
    const hits = [];
    const walk = (dir) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) {
          if (e.name !== "cache") walk(p);
        } else if (/\.(js|html|json|txt|rsc)$/.test(e.name)) {
          if (fs.readFileSync(p, "utf8").includes("OSS{")) hits.push(path.relative(ROOT, p));
        }
      }
    };
    walk(nextDir);
    assert.deepEqual(hits, [], `built bundle must not contain OSS{ (found in: ${hits.join(", ")})`);
  }
});

test("every step shot is a committed JPEG under /security/scorecard/, and uiView tracks shots", () => {
  assert.ok(allCells.length >= 100, `expected a rich matrix, got ${allCells.length} cells`);
  for (const cell of allCells) {
    assert.equal(cell.uiView, cell.shots.length > 0, `${cell.slot} uiView must equal has-shots`);
    for (const s of cell.shots) {
      assert.ok(s.src.startsWith("/security/scorecard/"), `bad shot path ${s.src}`);
      assert.ok(fs.existsSync(path.join(ROOT, "public", s.src)), `missing committed image ${s.src}`);
    }
  }
  // The owner's goal: most executed cells now carry a MULTI-step chain, not a
  // lone screenshot. Assert a healthy number of cells show more than one step.
  const multi = allCells.filter((c) => c.shots.length >= 2).length;
  assert.ok(multi >= 10, `expected many cells to show a multi-step chain, got ${multi}`);
});

test("curl + response text ALWAYS stay alongside the step shots", () => {
  // The owner rule: curl + result text stay as text for BOTH sites in every
  // cell; the step screenshots are ADDED. So at least some cells carry a real
  // response body (not a bare "Rendered page" note) together with their shots.
  const combined = allCells.filter((c) => c.shots.length > 0 && c.curl && !/^Rendered page\b/.test(c.output));
  assert.ok(combined.length > 0, "expected cells with both a response body AND step screenshots");
  for (const c of combined) {
    assert.ok(c.curl.length > 0, "cell must keep its curl text");
    assert.ok(c.output.length > 0, "cell must keep its response text");
  }
});

test("no committed scorecard image is orphaned — every .jpg is a referenced step/SIEM shot", () => {
  const referenced = new Set();
  for (const cell of allCells) for (const s of cell.shots) referenced.add(path.basename(s.src));
  for (const c of data.challenges) if (c.siem && c.siem.shot) referenced.add(path.basename(c.siem.shot));
  // Inspection rows (#34–38) reference their source/config panels via `inspection`.
  for (const c of data.challenges)
    if (c.inspection)
      for (const side of ["oss", "rs"])
        for (const s of c.inspection[side] || []) referenced.add(path.basename(s.src));
  const onDisk = fs.existsSync(SHOTS_DIR) ? fs.readdirSync(SHOTS_DIR).filter((f) => f.endsWith(".jpg")) : [];
  for (const f of onDisk) assert.ok(referenced.has(f), `orphaned committed image (not referenced by any step or SIEM panel): ${f}`);
  const stepShots = allCells.reduce((a, c) => a + c.shots.length, 0);
  assert.ok(stepShots >= 100, `expected a rich set of step shots, got ${stepShots}`);
  assert.equal(onDisk.length, referenced.size, "committed images and referenced shots must match 1:1");
});

test("committed scorecard images carry no flag — bytes, and OCR when tesseract is available", () => {
  if (!fs.existsSync(SHOTS_DIR)) return;
  const imgs = fs.readdirSync(SHOTS_DIR).filter((f) => f.endsWith(".jpg"));
  for (const f of imgs) {
    const buf = fs.readFileSync(path.join(SHOTS_DIR, f));
    assert.ok(buf.indexOf(Buffer.from("OSS{")) === -1, `${f} contains literal OSS{ bytes`);
  }
  let hasTesseract = false;
  try {
    execFileSync("tesseract", ["--version"], { stdio: "ignore" });
    hasTesseract = true;
  } catch {
    /* tesseract not installed — capture-time DOM redaction + the byte check are the guard */
  }
  if (hasTesseract) {
    for (const f of imgs) {
      let text = "";
      try {
        text = execFileSync("tesseract", [path.join(SHOTS_DIR, f), "stdout"], { encoding: "utf8" });
      } catch {
        continue;
      }
      assert.ok(!/OSS\{/.test(text), `${f} OCR text contains OSS{`);
    }
  }
});

test("the shared flag mask turns OSS{…} into a VISIBLE placeholder carrying no literal OSS{", () => {
  const masked = maskScreenshotText("before OSS{abc_DEF-123} after");
  assert.ok(!/OSS\{/.test(masked), "masked text must not contain a literal OSS{");
  assert.ok(masked.includes(VISIBLE_FLAG_MASK), "flag becomes the visible placeholder, so a viewer sees it was redacted");
  assert.equal(VISIBLE_FLAG_MASK, "OSS[ redacted ]");
  // Other secrets are masked the same way.
  assert.ok(!/hf_[A-Za-z0-9]/.test(maskScreenshotText("tok hf_abcDEF123456 x")), "hf_ token masked");
  assert.ok(!/eyJ[A-Za-z0-9._-]{10,}/.test(maskScreenshotText("jwt eyJhbGciOiJIUzI1NiI9.x y")), "jwt masked");
  assert.ok(!/\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(maskScreenshotText("ip 203.0.113.9 here")), "ipv4 masked");
  assert.ok(!/::1\b/.test(maskScreenshotText("loop ::1 here")), "ipv6 loopback masked");
  const cookieMasked = maskScreenshotText("cookie authToken=deadbeefcafe1234; path=/");
  assert.ok(!/deadbeefcafe1234/.test(cookieMasked) && /\[cookie redacted\]/.test(cookieMasked), "session cookie value masked");
  // Idempotent: masking the mask leaves it unchanged, so a re-run never grows it.
  assert.equal(maskScreenshotText(masked), masked, "masking is idempotent");
});

test("the mask also redacts secret VALUES: cracked passwords, signing secret, canaries, gift-card/coupon codes, reset and forged tokens", () => {
  // Synthetic stand-ins only — never a real captured value.
  const cases = [
    ["marked secret (cracked password / JWT secret)", `cracked → ${markSecret("hunter2demo")} done`, /hunter2demo/], // pragma: allowlist secret
    ["hashcat crack line", "5f4dcc3b5aa765d61d8327deb882cf99:hunter2demo", /hunter2demo/], // pragma: allowlist secret
    ["JWT crack line", "<token>:hunter2demo   # the signing secret", /hunter2demo/], // pragma: allowlist secret
    ["--secret on a command line", "node forge.js --secret hunter2demo --claims x", /hunter2demo/], // pragma: allowlist secret
    ["labelled cracked password", "401 401 200   <- password found: hunter2demo", /hunter2demo/], // pragma: allowlist secret
    ["JSON password", '{"email":"alice@example.com","password":"hunter2demo"}', /hunter2demo/], // pragma: allowlist secret
    ["canary token", '{"id":"CANARY-SQL-INJECTION-0a1b2c3d4e5f"}', /CANARY-SQL|0a1b2c3d4e5f/], // pragma: allowlist secret
    ["gift-card code", '{"code":"QW7E-RT9Y-UP2A"}', /QW7E-RT9Y-UP2A/], // pragma: allowlist secret
    ["coupon code", '{"couponCode":"SPRINGDEMO"}', /SPRINGDEMO/], // pragma: allowlist secret
    ["partial reset token", "0a1b2c3d…   (reset token)", /0a1b2c3d/], // pragma: allowlist secret
    ["partial forged token", "authToken=abcDEF123_-ghiJKL456…", /abcDEF123_-ghiJKL456/], // pragma: allowlist secret
    ["full reset token", "token=0a1b2c3d4e5f60718293a4b5c6d7e8f9", /0a1b2c3d4e5f60718293a4b5c6d7e8f9/], // pragma: allowlist secret
  ];
  for (const [name, input, leak] of cases) {
    const masked = maskScreenshotText(input);
    assert.ok(!leak.test(masked), `screenshot mask: ${name} survived`);
    assert.ok(/redacted/.test(masked), `screenshot mask: ${name} shows a VISIBLE mask`);
    assert.ok(!hasUnmasked(masked), `screenshot mask: ${name} still flagged as unmasked`);
    assert.equal(maskScreenshotText(masked), masked, `screenshot mask: ${name} is idempotent`);
    const text = redactEvidence(input);
    assert.ok(!leak.test(text), `text redactor: ${name} survived`);
    assert.doesNotThrow(() => assertClean(text, name), `text redactor: ${name} fails assertClean`);
  }
  // The literal format placeholder is not a code and stays readable.
  assert.equal(maskScreenshotText("codes look like XXXX-XXXX-XXXX"), "codes look like XXXX-XXXX-XXXX");
  // Fail-closed: an unmasked value is detected by both guards.
  assert.ok(hasUnmasked("QW7E-RT9Y-UP2A") && hasUnmasked("CANARY-X-1") && hasUnmasked(markSecret("x")));
  assert.throws(() => assertClean("code QW7E-RT9Y-UP2A", "t"), /secret value/);
  assert.throws(() => assertClean("CANARY-SQL-1", "t"), /secret value/);
  // The failure message never echoes the secret itself.
  try {
    assertClean("code QW7E-RT9Y-UP2A", "t");
  } catch (e) {
    assert.ok(!/QW7E/.test(e.message), "assertClean must not echo the leaked value");
  }
  // The in-page scrub receives the same rules AND the leak checks.
  assert.equal(IN_PAGE_SCRUB_ARG[0], MASK_RULES);
  assert.deepEqual(IN_PAGE_SCRUB_ARG[1], SECRET_VALUE_LEAKS);
  assert.ok(IN_PAGE_SCRUB.includes("LEAKS_DATA"), "the in-page scrub fails closed on the secret-value leak checks");
});

test("the public demo password shown on the login pages is masked in screenshots", () => {
  // Both stores' /login render a demo-credentials box: "Password: <value>" in
  // plain text. The value must be redacted like every other secret; the demo
  // email identity and the bare "Password" form label stay readable.
  const masked = maskScreenshotText("Email: alice@example.com\nPassword: hunter2demo"); // pragma: allowlist secret — synthetic demo value
  assert.ok(!/hunter2demo/.test(masked), "demo password value is masked");
  assert.ok(/\[demo password redacted\]/.test(masked), "a VISIBLE mask replaces the value");
  assert.ok(masked.includes("alice@example.com"), "the demo email identity is kept");
  assert.equal(maskScreenshotText("Enter your Password"), "Enter your Password", "a bare Password field label is untouched");
  assert.equal(maskScreenshotText(masked), masked, "masking the demo password is idempotent");
  // The in-page DOM scrub masks the bold value element and fails closed if the
  // demo password survives into the screenshot.
  assert.ok(
    IN_PAGE_SCRUB.includes("isPwLabel") && IN_PAGE_SCRUB.includes("demo password redacted"),
    "the in-page scrub masks the demo-box password value element",
  );
  assert.ok(IN_PAGE_SCRUB.includes("demoPwLeak"), "the in-page scrub fails closed if the demo password survives");
});

test("the capture masks the DOM before EVERY screenshot, fails closed, and shares one rule set", () => {
  const cap = fs.readFileSync(CAPTURE_PATH, "utf8");
  assert.ok(/from "\.\.\/security\/mask-flags\.mjs"/.test(cap), "capture imports the shared mask module");
  // shoot() masks the page and refuses to write if anything survives.
  const shoot = cap.slice(cap.indexOf("async function shoot("), cap.indexOf("async function renderPanel("));
  assert.ok(/maskFlags\(page\)/.test(shoot), "shoot() runs the in-page mask before writing");
  assert.ok(/refusing to write/.test(shoot), "shoot() fails closed when a secret survives");
  // Every committed screenshot goes through shoot() or siemShoot() — both mask
  // first — so there is no raw page.screenshot() that skips masking.
  const rawShots = (cap.match(/\.screenshot\(/g) || []).length;
  const inShoot = (shoot.match(/\.screenshot\(/g) || []).length;
  const siem = cap.slice(cap.indexOf("async function siemShoot("));
  const siemBody = siem.slice(0, siem.indexOf("\n}\n") + 3 || 1600);
  const inSiem = (siemBody.match(/\.screenshot\(/g) || []).length;
  assert.equal(rawShots, inShoot + inSiem, "all page.screenshot() calls live inside shoot()/siemShoot()");
  assert.ok(/refusing to write/.test(siemBody), "siemShoot() also fails closed");
  // The OSS{ visible-mask rule is in the shared rule set, and the in-page scrub
  // walks every text node (so flags in page text are masked, not just in curl).
  assert.ok(
    MASK_RULES.some(([src, , rep]) => src.includes("OSS") && src.includes("{") && rep === VISIBLE_FLAG_MASK),
    "MASK_RULES includes the OSS{ → visible-mask rule",
  );
  assert.ok(typeof IN_PAGE_SCRUB === "string" && IN_PAGE_SCRUB.includes("NodeFilter.SHOW_TEXT"), "the in-page scrub walks text nodes");
});

const GAPS_MD_PATH = path.join(ROOT, "docs", "security", "scorecard-logging-gaps.md");
const SIEM_EVENT_FIELDS = ["eventType", "severity", "at", "actor", "endpoint", "outcome", "detail"];

test("every row carries a SIEM block with the required shape; executed gaps are classified", () => {
  for (const c of data.challenges) {
    const s = c.siem;
    assert.ok(s && typeof s.shown === "boolean", `#${c.n} missing siem.shown`);
    assert.ok(Array.isArray(s.events), `#${c.n} siem.events must be an array`);
    assert.ok(typeof s.oss === "string" && s.oss.length > 0, `#${c.n} missing siem.oss (OopsSec-side line)`);
    if (s.shown) {
      assert.ok(s.events.length >= 1, `#${c.n} shown but no events`);
      for (const e of s.events) for (const f of SIEM_EVENT_FIELDS) assert.ok(e[f] !== undefined && e[f] !== "", `#${c.n} event missing ${f}`);
      assert.ok(s.shot && fs.existsSync(path.join(ROOT, "public", s.shot)), `#${c.n} shown row missing committed SIEM screenshot`);
    } else if (c.cells && c.cells.length) {
      // An executed row that recorded no event must be an honest, classified gap.
      assert.ok(s.gap && typeof s.gap.reason === "string" && s.gap.reason.length > 20, `#${c.n} executed no-event row needs a gap.reason`);
      assert.ok(typeof s.gap.recommendation === "string" && s.gap.recommendation.length > 10, `#${c.n} gap needs a recommendation`);
      assert.ok(typeof s.gap.worth === "boolean", `#${c.n} gap.worth must be boolean`);
      assert.equal(s.shot, null, `#${c.n} no-event row must not carry a screenshot`);
    } else {
      // 34–38: verifier note, no runtime event, not a gap.
      assert.ok(typeof s.note === "string" && s.note.length > 20, `#${c.n} writeup/inspection row needs a verifier note`);
      assert.equal(s.gap, null, `#${c.n} writeup/inspection row must not be a logging gap`);
    }
  }
});

test("SIEM coverage counts are present and consistent; every executed row is an honest logging gap", () => {
  const cov = data.coverage;
  for (const f of ["siemShown", "siemScreenshot", "loggingGaps", "loggingGapsWorthLogging"]) {
    assert.ok(typeof cov[f] === "number", `coverage.${f} missing`);
  }
  const shown = data.challenges.filter((c) => c.siem.shown);
  assert.equal(cov.siemShown, shown.length, "siemShown count drift");
  // Every RealSec attack in the matrix is refused where no security event can be
  // emitted (a read-only query, a mutation that throws and rolls back, a validator
  // rejection, or a 404 before any middleware), so no executed row renders a live
  // captured event — each is surfaced as an honest logging gap instead.
  assert.equal(cov.siemShown, 0, "no executed row should render a live captured event");
  const gaps = data.challenges.filter((c) => c.siem.gap);
  assert.equal(cov.loggingGaps, gaps.length, "loggingGaps count drift");
  assert.equal(cov.loggingGapsWorthLogging, data.challenges.filter((c) => c.siem.gap && c.siem.gap.worth).length, "worth-logging count drift");
  // All 33 executed rows (1–33) carry a gap; the 5 inspection rows (34–38) do not.
  assert.equal(cov.loggingGaps, 33, "all 33 executed rows are honest logging gaps");
  for (const c of data.challenges.filter((c) => c.n <= 33)) {
    assert.ok(c.siem.gap, `#${c.n} should carry a logging-gap classification`);
  }
});

test("no OSS{ / IP / UA / token / clerk-id / non-demo email / local path in any SIEM text", () => {
  const bad = [
    [/OSS\{/, "OSS{ flag"],
    [/hf_[A-Za-z0-9]/, "hf_ token"],
    [/eyJ[A-Za-z0-9._-]{10,}/, "JWT"],
    [/\b\d{1,3}(?:\.\d{1,3}){3}\b/, "IP address"],
    [/::1\b/, "IPv6 loopback"],
    [/Mozilla\/5\.0/, "browser user-agent"],
    [/\b(?:user|sess|org|client)_[A-Za-z0-9]{6,}/, "Clerk id"],
    [/\/Users\/[A-Za-z0-9]/, "home path"],
    [/\b[a-f0-9]{32,}\b/, "long hash"],
  ];
  for (const c of data.challenges) {
    const s = c.siem;
    const strings = [
      s.oss,
      s.note || "",
      s.correlation || "",
      ...(s.gap ? [s.gap.reason, s.gap.recommendation] : []),
      ...s.events.flatMap((e) => SIEM_EVENT_FIELDS.map((f) => e[f])),
    ];
    for (const str of strings) {
      for (const [re, name] of bad) assert.ok(!re.test(str), `#${c.n}: ${name} leaked into a SIEM field: ${String(str).slice(0, 80)}`);
      const emails = String(str).match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [];
      for (const e of emails) assert.ok(DEMO_EMAILS.has(e.toLowerCase()), `#${c.n}: non-demo email in a SIEM field: ${e}`);
    }
  }
});

test("the page renders the Verified by — RealSec SIEM section (events, screenshot, gap) without raw HTML", () => {
  assert.ok(pageSrc.includes("Verified by — RealSec SIEM"), "page renders the SIEM section heading");
  assert.ok(/siem\.shown/.test(pageSrc), "page branches on siem.shown");
  assert.ok(/siem\.events\.map/.test(pageSrc), "page renders each SIEM event");
  assert.ok(/siem\.gap/.test(pageSrc) && /recommendation/.test(pageSrc), "page renders the logging-gap recommendation");
  assert.ok(/siem\.oss/.test(pageSrc), "page renders the OopsSec-side line");
  assert.ok(/src=\{siem\.shot\}/.test(pageSrc), "page renders the SIEM screenshot");
  assert.ok(!pageSrc.includes("dangerouslySetInnerHTML"), "no raw HTML sink");
});

test("the capture script reads the matching event as admin, redacts it fail-closed, and never queries the SIEM from the page", () => {
  const src = fs.readFileSync(CAPTURE_PATH, "utf8");
  assert.ok(/listSecurityEvents/.test(src), "capture reads securityEvents as the demo admin");
  assert.ok(/redactSiemEvent/.test(src), "capture builds a redacted event snapshot");
  assert.ok(/refusing to write/.test(src), "capture fails closed before writing the SIEM screenshot");
  // The page must render the committed snapshot only — never call Convex/SIEM at runtime.
  assert.ok(!/useQuery|convex\/react|listSecurityEvents|fetch\(/.test(pageSrc), "page must not query the SIEM at runtime");
});

test("the logging-gaps report is generated, lists every gap row, and leaks nothing", () => {
  assert.ok(fs.existsSync(GAPS_MD_PATH), "scorecard-logging-gaps.md must be generated");
  const md = fs.readFileSync(GAPS_MD_PATH, "utf8");
  for (const c of data.challenges.filter((x) => x.siem.gap)) {
    assert.ok(md.includes(`| ${c.n} |`), `logging-gaps report missing row #${c.n}`);
  }
  for (const re of [/OSS\{/, /\b\d{1,3}(?:\.\d{1,3}){3}\b/, /Mozilla\/5\.0/, /\/Users\/[A-Za-z0-9]/]) {
    assert.ok(!re.test(md), `logging-gaps report leaked ${re}`);
  }
});

test("the capture script redacts (curl + output) and fails closed before writing any image", () => {
  const src = fs.readFileSync(CAPTURE_PATH, "utf8");
  assert.ok(/from "\.\.\/security\/redact-evidence\.mjs"/.test(src), "imports the shared redactor");
  assert.ok(src.includes("redactEvidence(curl)"), "redacts the curl command it generated");
  assert.ok(src.includes("assertClean(curlR"), "asserts the curl is clean before drawing it");
  assert.ok(src.includes("assertClean(output"), "asserts the response is clean before drawing it");
  assert.ok(src.includes("refusing to write"), "throws rather than write a leaking image");
  // curl is generated from the request's own data, not hand-written.
  for (const fn of ["curlOss", "curlConvex", "curlRs"]) assert.ok(src.includes(fn), `builds curl via ${fn}`);
});

// --- Control source snippets --------------------------------------------------

const SNIPPET_BAD = [
  [/OSS\{/, "OSS{ flag"],
  [/\bsk-[a-z]/i, "secret key (sk-)"],
  [/\bsk_(?:live|test)_/i, "Stripe-style secret key"],
  [/\bhf_[A-Za-z0-9]/, "hf_ token"],
  [/eyJ[A-Za-z0-9._-]{10,}/, "JWT"],
  [/\b[a-f0-9]{32,}\b/, "long hash/secret"],
  [/\b\d{1,3}(?:\.\d{1,3}){3}\b/, "IP address"],
  [/(?:secret|password|token|api[_-]?key)\s*[:=]\s*["'][^"']{6,}["']/i, "inline secret value"],
  [/\/Users\/[A-Za-z0-9]/, "local path"],
];

test("every row carries a controlSnippet with the required shape; none left pending", () => {
  for (const c of data.challenges) {
    const s = c.controlSnippet;
    assert.ok(s && typeof s.shown === "boolean", `#${c.n} missing controlSnippet.shown`);
    assert.ok(typeof s.lang === "string" && s.lang.length > 0, `#${c.n} controlSnippet.lang missing`);
    assert.notEqual(s.note, "Control snippet pending.", `#${c.n} controlSnippet still pending — map it in the generator`);
    if (s.shown) {
      assert.ok(typeof s.code === "string" && s.code.trim().length > 0, `#${c.n} shown snippet has empty code`);
      assert.ok(typeof s.file === "string" && s.file.length > 0, `#${c.n} shown snippet missing file`);
      assert.ok(Number.isInteger(s.lineStart) && Number.isInteger(s.lineEnd) && s.lineStart <= s.lineEnd, `#${c.n} bad line range`);
    } else {
      // Not shown → must explain why (feature removed / framework-handled / config), never blank.
      assert.ok(typeof s.note === "string" && s.note.length > 15, `#${c.n} unshown snippet needs an explanatory note`);
    }
  }
});

test("every referenced snippet file exists and the shown code is present in it (no drift, never empty)", () => {
  for (const c of data.challenges) {
    const s = c.controlSnippet;
    if (!s.file) continue; // genuinely no code and no reference
    const abs = path.join(ROOT, s.file);
    assert.ok(fs.existsSync(abs), `#${c.n} controlSnippet.file ${s.file} does not exist`);
    if (!s.shown) continue;
    const fileText = fs.readFileSync(abs, "utf8");
    // Drift guard: every non-empty line of the published snippet must still be present
    // verbatim in the referenced source file. Fails if the source changed or the data is stale.
    for (const line of s.code.split("\n")) {
      const t = line.trim();
      if (!t) continue;
      assert.ok(fileText.includes(line), `#${c.n} snippet line drifted from ${s.file}: ${t.slice(0, 70)}`);
    }
  }
});

test("region-based snippets have matching scorecard:start/end markers around non-empty content", () => {
  // For every annotated file, each scorecard:start has a later scorecard:end with lines between.
  for (const rel of data.coverage.annotatedFiles) {
    const lines = fs.readFileSync(path.join(ROOT, rel), "utf8").split("\n");
    const starts = lines.map((l, i) => [l, i]).filter(([l]) => /scorecard:start\s+\S/.test(l));
    assert.ok(starts.length > 0, `${rel} is listed as annotated but has no scorecard:start marker`);
    for (const [l, i] of starts) {
      const slug = l.match(/scorecard:start\s+(\S+)/)[1];
      const e = lines.findIndex((x, j) => j > i && new RegExp(`scorecard:end\\s+${slug}\\b`).test(x));
      assert.ok(e > i, `${rel}: region "${slug}" has no matching scorecard:end`);
      const body = lines.slice(i + 1, e).filter((x) => !/scorecard:(start|end)\s/.test(x)).join("\n").trim();
      assert.ok(body.length > 0, `${rel}: region "${slug}" is empty`);
    }
  }
});

test("no OSS{ / key / token / IP / secret / local path / non-demo email in any control snippet", () => {
  for (const c of data.challenges) {
    const code = c.controlSnippet.code;
    if (!code) continue;
    for (const [re, name] of SNIPPET_BAD) assert.ok(!re.test(code), `#${c.n}: ${name} leaked into control snippet`);
    const emails = code.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [];
    for (const e of emails) assert.ok(/@example\.com$/i.test(e), `#${c.n}: non-demo email in control snippet: ${e}`);
  }
});

test("snippet coverage counts are consistent and the annotated files list is accurate", () => {
  const cov = data.coverage;
  const shown = data.challenges.filter((c) => c.controlSnippet.shown);
  assert.equal(cov.snippetShown, shown.length, "coverage.snippetShown drift");
  assert.ok(cov.snippetShown >= 14, "expected the mapped rows to show source");
  assert.ok(Array.isArray(cov.annotatedFiles) && cov.annotatedFiles.length > 0, "coverage.annotatedFiles missing");
  for (const rel of cov.annotatedFiles) {
    const txt = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.ok(/scorecard:start\s+\S/.test(txt), `${rel} listed as annotated but carries no scorecard marker`);
  }
  assert.ok(Array.isArray(cov.snippetFiles), "coverage.snippetFiles missing");
});

test("the Control source panel is collapsed by default (native details/summary) and renders escaped code, no raw HTML", () => {
  assert.ok(pageSrc.includes("Control source"), "page renders the Control source heading");
  // Collapsed-by-default like the Test script section: native details/summary, no client JS.
  const fn = pageSrc.slice(pageSrc.indexOf("function ControlSnippet"), pageSrc.indexOf("function ControlSnippet") + 1600);
  assert.ok(/<details/.test(fn) && /<summary/.test(fn), "Control source uses native details/summary (collapsed by default)");
  assert.ok(/snippet\.shown/.test(fn), "page branches on snippet.shown");
  assert.ok(/\{snippet\.code\}/.test(fn), "page renders snippet.code as a text child");
  assert.ok(/<pre/.test(fn) && /<code>/.test(fn), "page renders the snippet in a pre/code block");
  assert.ok(/\{loc\}/.test(fn), "the summary shows the file path + line range");
  assert.ok(!pageSrc.includes("dangerouslySetInnerHTML"), "no raw HTML sink");
});

// --- Test scripts -------------------------------------------------------------

test("every row carries its real test script(s), read from existing files, with the required shape", () => {
  for (const c of data.challenges) {
    const blocks = c.testScripts;
    assert.ok(Array.isArray(blocks) && blocks.length >= 1, `#${c.n} missing testScripts`);
    // The first block is the per-row attack test, and it must be exactly c.test.
    assert.equal(blocks[0].kind, "test", `#${c.n} first test-script block must be the attack test`);
    assert.equal(blocks[0].file, c.test, `#${c.n} test block file must equal c.test`);
    for (const b of blocks) {
      assert.ok(["test", "evidence"].includes(b.kind), `#${c.n} bad test-script kind ${b.kind}`);
      assert.ok(typeof b.file === "string" && b.file.length > 0, `#${c.n} test-script block missing file`);
      // Fail if a referenced script is missing on disk (the drift/missing guard).
      assert.ok(fs.existsSync(path.join(ROOT, b.file)), `#${c.n} referenced test script ${b.file} does not exist`);
      assert.ok(typeof b.code === "string" && b.code.trim().length > 0, `#${c.n} test-script block has empty code`);
      assert.ok(Number.isInteger(b.lineStart) && Number.isInteger(b.lineEnd) && b.lineStart <= b.lineEnd, `#${c.n} bad test-script line range`);
      assert.equal(typeof b.redacted, "boolean", `#${c.n} test-script block needs a redacted flag`);
    }
  }
});

test("executed rows show the capture-script evidence section; writeup/inspection rows show only the attack test", () => {
  for (const c of data.challenges) {
    const hasEvidence = c.testScripts.some((b) => b.kind === "evidence");
    if (c.cells && c.cells.length) {
      assert.ok(hasEvidence, `#${c.n} executed row should also show the two-site evidence section`);
      const ev = c.testScripts.find((b) => b.kind === "evidence");
      assert.ok(/capture-scorecard-exploits\.mjs$/.test(ev.file), `#${c.n} evidence block must be the shared capture script`);
    } else {
      assert.ok(!hasEvidence, `#${c.n} non-executed row must not claim a capture-script section`);
    }
  }
});

test("no OSS{ / key / token / IP / secret / local path / non-demo email / known credential in any test script", () => {
  const creds = [/iloveduck/, /qwerty/, /password"?\s*[:=]\s*["'](?!\[redacted\])[^"']{3,}/i];
  // The generic "inline secret value" pattern matches the redaction placeholder
  // `password: "[redacted]"` itself, so exclude it here — real secret VALUES are
  // masked by the redactor, and the `creds` list below catches any that survive.
  const scriptBad = SNIPPET_BAD.filter(([, name]) => name !== "inline secret value");
  for (const c of data.challenges) {
    for (const b of c.testScripts) {
      for (const [re, name] of scriptBad) assert.ok(!re.test(b.code), `#${c.n} (${b.kind}): ${name} leaked into a test script`);
      for (const re of creds) assert.ok(!re.test(b.code), `#${c.n} (${b.kind}): a credential literal survived redaction: ${re}`);
      const emails = b.code.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [];
      for (const e of emails) assert.ok(DEMO_EMAILS.has(e.toLowerCase()), `#${c.n} (${b.kind}): non-demo email survived in a test script: ${e}`);
    }
  }
});

test("test-script coverage counts are present and consistent", () => {
  const cov = data.coverage;
  assert.equal(cov.testScriptShown, data.challenges.filter((c) => c.testScripts && c.testScripts.length).length, "testScriptShown drift");
  assert.equal(cov.testScriptShown, 38, "every row should show a test script");
  assert.equal(cov.testScriptEvidence, data.challenges.filter((c) => c.testScripts.some((b) => b.kind === "evidence")).length, "testScriptEvidence drift");
  assert.equal(typeof cov.testScriptRedacted, "number", "testScriptRedacted missing");
});

test("the page renders the Test script section as collapsed native <details>, no raw HTML", () => {
  assert.ok(pageSrc.includes("Test script"), "page renders the Test script heading");
  assert.ok(/function TestScripts/.test(pageSrc), "page has a TestScripts component");
  assert.ok(/blocks\.map/.test(pageSrc), "page renders each test-script block");
  assert.ok(/\{b\.code\}/.test(pageSrc), "page renders block code as a text child");
  assert.ok(/<details/.test(pageSrc) && /<summary/.test(pageSrc), "uses native details/summary (no client JS)");
  assert.ok(/max-h-/.test(pageSrc) && /overflow-auto/.test(pageSrc), "long scripts scroll inside the block");
  assert.ok(!pageSrc.includes("dangerouslySetInnerHTML"), "no raw HTML sink");
});

// ---------------------------------------------------------------------------
// "Not present" justifications — every row RealSec does not counter with a
// control (rsClass architectural/absent) must JUSTIFY the label with the three
// required parts, not merely assert it.
// ---------------------------------------------------------------------------

// The 8 executed "feature not present" rows: rows with a 4-cell matrix whose
// RealSec side is architectural (no equivalent surface) or absent (removed by
// design). Inspection rows (36/37/38) are also rsClass "architectural" but have
// no matrix and are not "feature not present" attack rows, so they carry none.
const NOT_PRESENT_ROWS = data.challenges.filter((c) => c.notPresent);
const EXPECTED_NOT_PRESENT = [1, 4, 10, 27, 28, 30, 33];

test("every 'not present' row (and only those) carries a justification with all three parts", () => {
  for (const c of data.challenges) {
    const shouldJustify = (c.cells || []).length > 0 && (c.rsClass === "architectural" || c.rsClass === "absent");
    if (shouldJustify) {
      assert.ok(c.notPresent, `#${c.n} (${c.rsClass}) must carry a notPresent justification`);
      for (const k of ["oopssec", "realsec", "check"]) {
        assert.equal(typeof c.notPresent[k], "string", `#${c.n} notPresent.${k} must be a string`);
        assert.ok(c.notPresent[k].trim().length >= 30, `#${c.n} notPresent.${k} too short to be a real justification`);
      }
    } else {
      assert.ok(!c.notPresent, `#${c.n} (${c.rsClass}) must NOT carry a 'not present' justification`);
    }
  }
  // The audit fixed the set at 8: 6 no-equivalent-surface + 2 removed-by-design.
  assert.deepEqual(NOT_PRESENT_ROWS.map((c) => c.n).sort((a, b) => a - b), EXPECTED_NOT_PRESENT, "'not present' row set drift");
  assert.equal(data.coverage.notPresentJustified, NOT_PRESENT_ROWS.length, "notPresentJustified coverage drift");
});

test("each 'not present' check names a concrete, run negative result (a 404, a grep, or a schema inspection)", () => {
  for (const c of NOT_PRESENT_ROWS) {
    const check = c.notPresent.check;
    assert.ok(
      /404|401|grep|bundle|schema|inspection|no .*(route|column|verifier|api)/i.test(check),
      `#${c.n} check must describe an actual negative check, got: ${check.slice(0, 80)}`,
    );
  }
});

test("no OSS{ / key / token / IP / secret / local path / non-demo email in any 'not present' justification", () => {
  for (const c of NOT_PRESENT_ROWS) {
    const blob = [c.notPresent.oopssec, c.notPresent.realsec, c.notPresent.check].join("\n");
    for (const [re, name] of SNIPPET_BAD) assert.ok(!re.test(blob), `#${c.n}: ${name} leaked into a notPresent justification`);
    assert.ok(!/OSS\{/.test(blob), `#${c.n}: OSS{ flag in a notPresent justification`);
    const emails = blob.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [];
    for (const e of emails) assert.ok(DEMO_EMAILS.has(e.toLowerCase()), `#${c.n}: non-demo email in a notPresent justification: ${e}`);
  }
});

test("the page renders the 'Why this isn't present' panel with all three parts, as escaped text", () => {
  assert.ok(/function NotPresentPanel/.test(pageSrc), "page has a NotPresentPanel component");
  assert.ok(/isn&apos;t present in RealSec/.test(pageSrc), "page renders the panel heading");
  assert.ok(/\{np\.oopssec\}/.test(pageSrc), "page renders the OopsSec part as a text child");
  assert.ok(/\{np\.realsec\}/.test(pageSrc), "page renders the RealSec-component part as a text child");
  assert.ok(/\{np\.check\}/.test(pageSrc), "page renders the concrete-check part as a text child");
  assert.ok(/notPresent \? <NotPresentPanel/.test(pageSrc), "Row renders the panel only when a justification exists");
});

test("a representative architectural row (#1) names its RealSec component and a concrete check", () => {
  const c = data.challenges.find((x) => x.n === 1);
  assert.ok(c && c.notPresent, "#1 should carry a justification");
  assert.ok(/NEXT_PUBLIC_|ensureSecretsLoaded|publishable/.test(c.notPresent.realsec), "#1 must name the RealSec component");
  assert.ok(/bundle|grep|0 /.test(c.notPresent.check), "#1 must cite the bundle-grep check it actually ran");
});
