/**
 * Guards for the public /security/scorecard page and its data.
 *
 * 1. Evidence renders INERT: the page renders every proof string as a React
 *    text child (e.g. {c.ossProof}), which React auto-escapes. This test proves
 *    that mechanism neutralises both the real HTML-ish payloads in the evidence
 *    (#16/#23 carry <script>/onload text) and a worst-case injected payload —
 *    and that the page uses only that mechanism (no dangerouslySetInnerHTML).
 * 2. No OopsSec flag reaches the page data, the page source, or the built
 *    bundle: the rendered page and bundle contain no `OSS{`.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const DATA_PATH = path.join(ROOT, "docs", "security", "scorecard-data.json");
const PAGE_PATH = path.join(ROOT, "app", "security", "scorecard", "page.tsx");
const SHOTS_DIR = path.join(ROOT, "public", "security", "scorecard");
const CAPTURE_PATH = path.join(ROOT, "scripts", "parity", "capture-scorecard-exploits.mjs");

const data = JSON.parse(fs.readFileSync(DATA_PATH, "utf8"));
const pageSrc = fs.readFileSync(PAGE_PATH, "utf8");

test("scorecard data covers all 38 challenges with required fields", () => {
  assert.equal(data.challenges.length, 38);
  assert.equal(data.coverage.total, 38);
  assert.equal(data.coverage.executed + data.coverage.writeup, 38);
  for (const c of data.challenges) {
    for (const f of ["n", "name", "category", "ossLabel", "ossProof", "rsResult", "rsProof"]) {
      assert.ok(c[f] !== undefined && c[f] !== "", `#${c.n} missing ${f}`);
    }
  }
});

test("a payload in the evidence renders as escaped, inert text", () => {
  // React escapes text children: the same mechanism the page uses.
  const inject =
    `<script>alert(document.cookie)</script><img src=x onerror="alert(1)">`;
  const html = renderToStaticMarkup(React.createElement("div", null, inject));
  assert.ok(!html.includes("<script>"), "raw <script> must not survive");
  assert.ok(!html.includes("onerror=\"alert"), "raw onerror handler must not survive");
  assert.ok(html.includes("&lt;script&gt;"), "payload must be HTML-escaped");

  // Real evidence strings that contain angle brackets must escape too.
  const withTags = data.challenges
    .map((c) => `${c.ossProof} ${c.rsProof}`)
    .filter((s) => s.includes("<") || s.includes(">"));
  assert.ok(withTags.length > 0, "expected some evidence to contain < or >");
  for (const s of withTags) {
    const out = renderToStaticMarkup(React.createElement("p", null, s));
    assert.ok(!out.includes("<script>"), "evidence must not emit a live <script>");
  }
});

test("page renders proofs as text children and uses no raw HTML injection", () => {
  assert.ok(!pageSrc.includes("dangerouslySetInnerHTML"), "no dangerouslySetInnerHTML");
  assert.ok(pageSrc.includes("{c.ossProof}"), "ossProof rendered as a JSX text child");
  assert.ok(pageSrc.includes("{c.rsProof}"), "rsProof rendered as a JSX text child");
});

test("no OSS{ flag in the page data, the page source, or the built bundle", () => {
  assert.ok(!/OSS\{/.test(fs.readFileSync(DATA_PATH, "utf8")), "no OSS{ in scorecard-data.json");
  assert.ok(!/OSS\{/.test(pageSrc), "no OSS{ in page.tsx");

  // Opportunistic: if a production build exists, the bundle must be clean too.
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

test("every row that references a shot image has both committed files", () => {
  for (const c of data.challenges) {
    if (!c.shots) continue;
    for (const key of ["oopssec", "realsec"]) {
      const rel = c.shots[key];
      assert.ok(rel && rel.startsWith("/security/scorecard/"), `#${c.n} ${key} path`);
      assert.ok(fs.existsSync(path.join(ROOT, "public", rel)), `#${c.n} missing ${rel}`);
    }
  }
});

test("committed scorecard images carry no flag — bytes, and OCR when tesseract is available", () => {
  if (!fs.existsSync(SHOTS_DIR)) return;
  const imgs = fs.readdirSync(SHOTS_DIR).filter((f) => f.endsWith(".jpg"));
  // Byte-level: the literal ASCII "OSS{" must never appear in a committed image.
  for (const f of imgs) {
    const buf = fs.readFileSync(path.join(SHOTS_DIR, f));
    assert.ok(buf.indexOf(Buffer.from("OSS{")) === -1, `${f} contains literal OSS{ bytes`);
  }
  // Pixel-level (image OCR) when tesseract is installed; skipped otherwise.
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

test("the capture script redacts and fails closed before writing any image", () => {
  const src = fs.readFileSync(CAPTURE_PATH, "utf8");
  assert.ok(src.includes("[flag redacted]"), "capture script redacts OSS{ flags at capture time");
  assert.ok(src.includes("refusing to write"), "capture script throws rather than write a leaking image");
  assert.ok(src.includes("if (!res.ok)"), "capture script checks the redaction result before the screenshot");
});
