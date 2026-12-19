/**
 * PQ bonus guards.
 *
 * 1. The scorecard carries a post-quantum bonus card with HONEST framing:
 *    - the inbound hybrid is credited to the Vercel edge (platform), not app code;
 *    - the OS contributes the outbound offer + a downgrade guard, framed as
 *      "prefers / protects against downgrade", never "enforces";
 *    - it names the still-classical certs/RS256 caveat;
 *    - it uses NO "quantum-proof / quantum-safe / unhackable" absolutes;
 *    - it cites the real OopsSec crypto flaws and links the in-repo scripts/doc.
 * 2. The deploy-time PQ gate workflow checks the LIVE site and must NOT itself
 *    deploy anything (no vercel/deploy step; read-only token).
 * 3. No flag/secret value leaks into the card.
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), "utf8");

const PAGE = "app/security/scorecard/page.tsx";
const GATE = ".github/workflows/pq-gate.yml";

/** The PqBonusCard component plus its URL constants (so page-wide text does
 * not bleed in, but the linked-script constants defined just above it do). */
function cardBody() {
  const src = read(PAGE);
  const start = src.indexOf("const PQ_DOC_URL");
  const end = src.indexOf("export default function SecurityScorecardPage");
  assert.ok(start >= 0 && end > start, "PqBonusCard body found");
  return src.slice(start, end);
}

test("the scorecard renders a post-quantum bonus card", () => {
  const src = read(PAGE);
  assert.match(src, /function PqBonusCard\(/, "PqBonusCard component defined");
  assert.match(src, /<PqBonusCard \/>/, "card is rendered on the page");
  assert.match(src, /Post-quantum key exchange/, "card titled for PQ key exchange");
  assert.match(src, /X25519MLKEM768/, "names the hybrid group");
  assert.match(src, /harvest now, decrypt later/i, "frames the HNDL threat");
});

test("the bonus card is honestly framed (platform credit, prefers-not-enforces, caveats)", () => {
  const src = read(PAGE);
  // Inbound hybrid credited to the platform, not app code.
  assert.match(src, /Vercel-edge-provided/, "credits the inbound hybrid to the Vercel edge");
  // OS contribution framed as prefer/protect, not enforce.
  assert.match(src, /prefers hybrid and protects against downgrade/, "prefer/protect framing present");
  assert.match(src, /does not\{?"?\s*\}?\s*<em>enforce<\/em>|does not[\s\S]{0,40}enforce/, "explicitly not 'enforce'");
  // The still-classical caveat (certs + RS256 signatures) is stated.
  assert.match(src, /still[\s\S]{0,40}classical/, "states certs/signatures are still classical");
  // Downgrade guard + Node floor are cited as the OS contribution.
  assert.match(src, /engines\.node/, "cites the Node floor");
  assert.match(src, /downgrade guard/, "cites the downgrade guard");

  // No absolutes.
  for (const banned of ["quantum-proof", "quantum-safe", "unhackable"]) {
    // The card may NEGATE them ("not 'quantum-proof'"), so only fail on a bare
    // positive claim. We assert the word only ever appears alongside a negation.
    const re = new RegExp(banned, "i");
    if (re.test(src)) {
      assert.match(
        src,
        new RegExp(`not[^.]{0,80}${banned}`, "i"),
        `"${banned}" may only appear as an explicitly negated claim`,
      );
    }
  }
});

test("the bonus card cites real OopsSec flaws and links the in-repo scripts/doc", () => {
  const card = cardBody();
  assert.match(card, /unsalted MD5/i, "cites OopsSec unsalted MD5 hashing");
  assert.match(card, /server-auth\.ts/, "cites the real OopsSec auth file");
  assert.match(card, /plain HTTP/i, "notes OopsSec runs over plain HTTP (no TLS)");
  // Links point at the in-repo scripts + analysis (via REALSEC_REPO), never the copy.
  assert.match(card, /scripts\/pq-check\.mjs/, "links pq-check.mjs (live gate)");
  assert.match(card, /scripts\/tls-pq-guard\.test\.mjs/, "links the downgrade guard test");
  assert.match(card, /docs\/security\/POST-QUANTUM\.md/, "links the full analysis");
  assert.ok(!/localhost|127\.0\.0\.1|:3211/.test(card), "the card must never link a running OopsSec instance");
});

test("the deploy-time PQ gate checks the live site and never deploys", () => {
  const gate = read(GATE);
  // Strip YAML comments so prose ("e.g. Vercel", "no `vercel deploy` step")
  // doesn't trip the no-deploy assertion — only real steps count.
  const steps = gate
    .split("\n")
    .filter((l) => !/^\s*#/.test(l))
    .join("\n");
  // Triggers: reacts to a deployment, and a manual post-deploy run.
  assert.match(gate, /deployment_status:/, "reacts to deployment_status");
  assert.match(gate, /workflow_dispatch:/, "supports manual post-deploy runs");
  // Runs the live-site gate.
  assert.match(steps, /scripts\/pq-check\.mjs --site/, "runs pq-check against the live site");
  // Read-only + no deploy of any kind. (Match real deploy commands, not the
  // "realsec.vercel.app" example URL in the input description.)
  assert.match(steps, /permissions:\s+contents:\s*read/, "token is read-only");
  assert.ok(
    !/vercel\s+(?:deploy|build|promote|alias|--prod)|deploy\s+--prod|\s--prod\b/i.test(steps),
    "the gate must not deploy anything",
  );
});

test("no flag or obvious secret leaks into the scorecard card", () => {
  const src = read(PAGE);
  assert.ok(!/OSS\{/.test(src), "no OopsSec flag value");
  assert.ok(!/\beyJ[A-Za-z0-9._-]{10,}/.test(src), "no JWT");
  assert.ok(!/\b(?:sk|pk|rk)_[A-Za-z0-9]{12,}/.test(src), "no API key");
});
