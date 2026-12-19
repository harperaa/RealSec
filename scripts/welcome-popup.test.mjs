/**
 * Welcome popup guards.
 *
 * The first-visit purpose walkthrough must:
 *  - render on first visit and remember dismissal in localStorage ONLY (no
 *    cookies / tracking / PII);
 *  - stay dismissed on later visits, with a persistent reopen control;
 *  - be accessible (role=dialog, aria-modal, focus handling, reduced-motion);
 *  - be CSP-safe (no dangerouslySetInnerHTML);
 *  - link the OSS OopsSec Store and Secure Vibe Coding OS to their repos;
 *  - be mounted site-wide and suppressed in the scorecard capture harness so it
 *    never leaks into evidence screenshots.
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), "utf8");

const POPUP = "app/components/WelcomePopup.tsx";

test("WelcomePopup is a client component and renders on first visit via localStorage only", () => {
  const src = read(POPUP);
  assert.match(src, /^"use client";/, "must be a client component");
  assert.match(src, /realsec_welcome_dismissed/, "uses the dismissal storage key");
  assert.match(src, /localStorage\.getItem\(/, "reads dismissal state from localStorage");
  assert.match(src, /localStorage\.setItem\(/, "persists dismissal to localStorage");
  // No cookies / tracking / network — privacy requirement.
  assert.ok(!/document\.cookie/.test(src), "must not use cookies");
  assert.ok(!/fetch\(|csrfPost|navigator\.sendBeacon/.test(src), "must not send any network/tracking request");
});

test("WelcomePopup is accessible and CSP-safe", () => {
  const src = read(POPUP);
  assert.match(src, /role="dialog"/, "has role=dialog");
  assert.match(src, /aria-modal="true"/, "is a modal dialog");
  assert.match(src, /aria-labelledby=/, "labelled by its title");
  // Esc, backdrop click, close button all dismiss.
  assert.match(src, /"Escape"/, "Esc dismisses");
  assert.match(src, /aria-label="Close"/, "has a close button");
  // Focus management: trap on Tab + restore previous focus.
  assert.match(src, /"Tab"/, "traps Tab");
  assert.match(src, /previouslyFocused/, "restores focus on close");
  // Reduced-motion respected (animations gated behind motion-safe).
  assert.match(src, /motion-safe:/, "animations gated behind motion-safe");
  assert.ok(!/animate-in(?![^"]*motion-safe)/.test(src.replace(/motion-safe:animate-in/g, "")), "no unconditional entrance animation");
  // CSP-safe: no raw HTML injection (match actual JSX usage, not the doc note).
  assert.ok(!/dangerouslySetInnerHTML\s*=/.test(src), "must not use dangerouslySetInnerHTML");
});

test("WelcomePopup links the reference and the OS to their repos", () => {
  const src = read(POPUP);
  assert.match(src, /GITHUB_REPO/, "links the OSS OopsSec Store (upstream repo)");
  assert.match(src, /SECURE_VIBE_OS_URL/, "links Secure Vibe Coding OS");
  assert.match(src, /REALSEC_REPO/, "links RealSec's own source");
  assert.match(src, /OSS OopsSec Store/, "names the reference respectfully");
  assert.match(src, /\/security\/scorecard/, "points at the Security Scorecard as proof");
  // External links are safe.
  assert.match(src, /rel="noopener noreferrer"/, "external links use rel=noopener noreferrer");
});

test("WelcomePopup is mounted site-wide with a persistent reopen control", () => {
  const layout = read("app/layout.tsx");
  assert.match(layout, /import WelcomePopup from/, "layout imports the popup");
  assert.match(layout, /<WelcomePopup \/>/, "layout mounts the popup site-wide");

  // Reopen control dispatches the event the popup listens for.
  const about = read("app/components/AboutSiteButton.tsx");
  assert.match(about, /^"use client";/, "reopen control is a client island");
  assert.match(about, /realsec:open-welcome/, "dispatches the reopen event");
  assert.match(about, /About this site/, "labelled 'About this site'");
  assert.match(read(POPUP), /realsec:open-welcome/, "popup listens for the reopen event");

  const footer = read("app/components/Footer.tsx");
  assert.match(footer, /AboutSiteButton/, "footer renders the reopen control");
});

test("the scorecard capture harness pre-dismisses the popup so it never appears in evidence", () => {
  const cap = read("scripts/parity/capture-scorecard-exploits.mjs");
  assert.match(
    cap,
    /addInitScript[\s\S]*realsec_welcome_dismissed/,
    "RealSec capture context pre-sets the dismissal key before any page load",
  );
});
