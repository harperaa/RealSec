/**
 * Release-prep link + license guards.
 *
 * 1. A root LICENSE exists, is MIT, and preserves the UPSTREAM copyright while
 *    adding RealSec's (MIT compliance for a public, derived repo).
 * 2. RealSec's own CHANGELOG.md exists.
 * 3. Changelog / License links point at the RealSec repo, never at the upstream
 *    OopsSec repo.
 * 4. The only remaining links to the upstream OopsSec repo/site are the
 *    deliberate CREDITS (footer "Insecure Reference", Terms attribution,
 *    scorecard writeup links).
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), "utf8");

test("a root LICENSE exists, is MIT, and keeps both the upstream and RealSec copyrights", () => {
  const lic = read("LICENSE");
  assert.match(lic, /MIT License/, "LICENSE must be MIT");
  assert.match(lic, /Permission is hereby granted, free of charge/, "MIT permission grant present");
  assert.match(lic, /THE SOFTWARE IS PROVIDED "AS IS"/, "MIT warranty disclaimer present");
  // Upstream copyright preserved verbatim (MIT compliance).
  assert.match(lic, /Copyright \(c\) 2025 OSS .+ OopsSec Store kOaDT/, "upstream copyright preserved");
  // RealSec's own copyright line added.
  assert.match(lic, /Copyright \(c\) 20\d\d RealSec/, "RealSec copyright line added");
});

test("RealSec ships its own CHANGELOG.md", () => {
  const cl = read("CHANGELOG.md");
  assert.match(cl, /# Changelog/, "CHANGELOG.md present");
  // It must not be the upstream OopsSec store's changelog.
  assert.ok(!/oopssec store/i.test(cl.split("\n").slice(0, 3).join("\n")), "CHANGELOG is not OopsSec's");
});

test("Changelog / License links point at the RealSec repo, never upstream", () => {
  const config = read("lib/config.ts");
  assert.match(config, /REALSEC_REPO\s*=\s*`https:\/\/github\.com\/\$\{REALSEC_REPO_SLUG\}`/, "REALSEC_REPO defined");
  assert.match(config, /REALSEC_REPO_SLUG\s*=\s*"harperaa\/RealSec"/, "RealSec repo slug correct");
  assert.match(config, /REALSEC_CHANGELOG_URL.*blob\/main\/CHANGELOG\.md/, "RealSec changelog url");
  assert.match(config, /REALSEC_LICENSE_URL.*blob\/main\/LICENSE/, "RealSec license url");

  const footer = read("app/components/Footer.tsx");
  assert.match(footer, /href=\{REALSEC_CHANGELOG_URL\}/, "footer Changelog -> RealSec");
  assert.match(footer, /href=\{REALSEC_LICENSE_URL\}/, "footer License -> RealSec");

  const terms = read("app/terms/page.tsx");
  assert.match(terms, /href=\{REALSEC_LICENSE_URL\}/, "terms License link -> RealSec");

  // No source file may link a Changelog/License blob on the upstream repo.
  for (const rel of ["app/components/Footer.tsx", "app/terms/page.tsx", "app/contact/page.tsx"]) {
    const src = read(rel);
    assert.ok(
      !/github\.com\/kOaDT\/oss-oopssec-store\/blob\/main\/(CHANGELOG|LICENSE)/.test(src),
      `${rel} must not link upstream's CHANGELOG/LICENSE`,
    );
    assert.ok(
      !/GITHUB_REPO\}\/blob\/main\/(CHANGELOG|LICENSE)/.test(src),
      `${rel} must not build a CHANGELOG/LICENSE link off the upstream GITHUB_REPO`,
    );
  }
});

test("the contact page points at the RealSec repo, not upstream", () => {
  const contact = read("app/contact/page.tsx");
  assert.match(contact, /href=\{REALSEC_REPO\}/, "contact Repository -> RealSec");
  assert.ok(!/GITHUB_REPO/.test(contact), "contact must not reference the upstream GITHUB_REPO");
});

test("every user-visible 'Secure Vibe Coding OS' prose mention links to the public OS repo", () => {
  const config = read("lib/config.ts");
  assert.match(
    config,
    /SECURE_VIBE_OS_URL\s*=\s*"https:\/\/github\.com\/harperaa\/secure-vibe-coding-OS"/,
    "SECURE_VIBE_OS_URL constant points at the public OS repo",
  );

  const OS = /secure[ -]vibe[ -]coding[ -]os/i;
  // metadata/OG description strings cannot carry a hyperlink — exclude them.
  const UNLINKABLE = new Set(["app/layout.tsx"]);

  // Walk app/**/*.tsx; any file whose PROSE names the OS must also link it
  // (via the shared constant).
  const walk = (dir) => {
    const out = [];
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) out.push(...walk(p));
      else if (e.name.endsWith(".tsx")) out.push(p);
    }
    return out;
  };
  const appDir = path.join(ROOT, "app");
  let checked = 0;
  for (const abs of walk(appDir)) {
    const rel = path.relative(ROOT, abs);
    if (UNLINKABLE.has(rel)) continue;
    const src = fs.readFileSync(abs, "utf8");
    if (!OS.test(src)) continue;
    checked += 1;
    assert.ok(
      /SECURE_VIBE_OS_URL/.test(src),
      `${rel} names Secure Vibe Coding OS in prose but does not link it via SECURE_VIBE_OS_URL`,
    );
  }
  assert.ok(checked >= 1, "expected at least one page to name + link Secure Vibe Coding OS (terms)");

  // README links it as markdown at least once.
  const readme = read("README.md");
  assert.ok(OS.test(readme), "README should name Secure Vibe Coding OS");
  assert.match(
    readme,
    /\]\(https:\/\/github\.com\/harperaa\/secure-vibe-coding-OS\)/,
    "README must link Secure Vibe Coding OS to the public repo",
  );
});

test("the only remaining upstream OopsSec links are deliberate credits", () => {
  // Footer keeps the Insecure Reference credit; Terms keeps the attribution.
  const footer = read("app/components/Footer.tsx");
  assert.match(footer, /INSECURE_REFERENCE[\s\S]*href: GITHUB_REPO/, "footer Insecure Reference credit -> upstream");

  const terms = read("app/terms/page.tsx");
  assert.match(terms, /href=\{GITHUB_REPO\}/, "terms attribution credit -> upstream");

  // The orphaned upstream social/doc exports were removed from config.
  const config = read("lib/config.ts");
  for (const dead of ["DEV_TO_URL", "MEDIUM_URL", "THM_ROOM_URL", "GITHUB_DISCUSSIONS"]) {
    assert.ok(!new RegExp(`export const ${dead}\\b`).test(config), `${dead} should be removed (unused upstream link)`);
  }
});
