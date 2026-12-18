/**
 * Build-time generator for the public /security/scorecard page.
 *
 * Reads the captured 4-cell matrix evidence
 *     tmp/scorecard-cells.json   (produced by scripts/parity/capture-scorecard-exploits.mjs)
 * and writes a REDACTED, committed data file the page imports at build time:
 *     docs/security/scorecard-data.json
 *
 * Each executed challenge (1–33) carries a matrix of cells; every cell has a
 * curl command, the HTTP response and a screenshot of both. The RealSec side
 * is classified so the headline can distinguish:
 *   - control      — a RealSec control refused the attack on the REAL equivalent
 *                    feature (with a positive control proving the feature works)
 *   - architectural — RealSec exposes no equivalent surface (framework/provider
 *                    owns it; an artifact/code/version fact)
 *   - absent       — the feature was removed by design (NOT "blocked by a control")
 *
 * Redaction is re-applied HERE fail-closed (shared redact-evidence.mjs) so no
 * OopsSec flag, demo password, hash, token or secret ever reaches the page or
 * the built bundle. The page never calls or links to the OopsSec copy — it only
 * reads this committed file.
 *
 * Run: node scripts/security/build-scorecard-data.mjs
 */

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { redactEvidence, assertClean } from "./redact-evidence.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, "..", "..");
const CELLS = path.join(ROOT, "tmp", "scorecard-cells.json");
const OUT = path.join(ROOT, "docs", "security", "scorecard-data.json");
const CONTEXT = path.join(ROOT, "docs", "security", "scorecard-context.json");
const SCORECARD_MD = path.join(ROOT, "docs", "security", "scorecard.md");
const SHOTS_DIR = path.join(ROOT, "public", "security", "scorecard");
const CAPTURED_AT = "2026-12-18";

// Single source of the plain-language per-row context (what/where, attacker
// gain, the RealSec control) + weakness class. Embedded into the page data AND
// rendered into scorecard.md below, so page / doc / tests never drift.
const CTX = JSON.parse(fs.readFileSync(CONTEXT, "utf8"));

const WRITEUP = (slug) => `https://koadt.github.io/oss-oopssec-store/posts/${slug}`;

const NAMES = {
  1: "Public env variable leak (client bundle)",
  2: "Information disclosure via API errors",
  3: "Plaintext password in logs (SIEM readback)",
  4: "Exposed .git repository",
  5: "Exposed MCP config",
  6: "IDOR — read another user's order",
  7: "Open redirect (login bypass)",
  8: "BOLA — read another user's wishlist",
  9: "BFLA — hijack the live stream as a customer",
  10: "Path traversal (documents / files API)",
  11: "Client-side price manipulation",
  12: "Mass assignment (self-grant ADMIN at sign-up)",
  13: "Middleware auth bypass (CVE-2025-29927)",
  14: "Race condition (coupon over-redemption)",
  15: "Stored XSS / CSP",
  16: "Self-XSS (profile bio stored unsanitised)",
  17: "CSRF (cross-site state change)",
  18: "CSRF + self-XSS profile takeover chain",
  19: "SQL injection (order search, UNION canary)",
  20: "Product search SQL injection",
  21: "X-Forwarded-For SQL injection",
  22: "Second-order SQL injection (stored review author)",
  23: "Malicious file upload (SVG stored XSS)",
  24: "XXE (supplier order import)",
  25: "Weak JWT secret (forge an ADMIN session token)",
  26: "Brute force (no rate limiting on login)",
  27: "Session fixation (support-access token takeover)",
  28: "Insecure password reset (predictable token)",
  29: "SSRF (support screenshot fetch)",
  30: "Weak MD5 hashing (crackable admin password)",
  31: "Insecure randomness (predictable gift card)",
  32: "AES-CBC padding oracle (share tokens)",
  33: "JWT algorithm confusion (partner API RS256→HS256)",
  34: "Prompt injection (AI assistant)",
  35: "Malicious MCP server",
  36: "npm supply chain (typosquat)",
  37: "AI rules-file backdoor",
  38: "React2Shell (CVE-2025-55182)",
};

// Challenges whose fix is "only the right role or owner may do this".
const ACCESS_CONTROL = new Set([6, 8, 9, 12, 13, 22, 23, 24, 27, 33]);

// RealSec outcome class per executed row.
//   control        — a control refused the attack on the real equivalent (+ positive control)
//   architectural  — no equivalent surface (framework/provider owns it; artifact/code/version fact)
//   absent         — feature removed by design (not counted as "blocked by a control")
const RS_CLASS = {
  1: "architectural", 2: "control", 3: "control", 4: "architectural", 5: "architectural",
  6: "control", 7: "control", 8: "control", 9: "control", 10: "architectural",
  11: "control", 12: "control", 13: "control", 14: "control", 15: "control",
  16: "control", 17: "control", 18: "control", 19: "control", 20: "control",
  21: "control", 22: "control", 23: "control", 24: "control", 25: "control",
  26: "control", 27: "absent", 28: "architectural", 29: "control", 30: "architectural",
  31: "control", 32: "control", 33: "absent",
};
const RS_LABEL = {
  control: "Blocked — control refused the attack",
  architectural: "Not present — no equivalent surface",
  absent: "Not present — feature removed by design",
};

const META = {
  1: { category: "Secrets exposure", writeup: WRITEUP("next-public-env-variable-leak"), control: "Only publishable keys are NEXT_PUBLIC_*; payment auth is server-side.", test: "scripts/attacks/01-public-env-variable.test.mjs" },
  2: { category: "Information disclosure", writeup: WRITEUP("information-disclosure-api-error"), control: "Allow-listed export fields and fixed error messages (convex/profile.ts, lib/errorHandler.ts).", test: "scripts/attacks/02-information-disclosure-api-error.test.mjs" },
  3: { category: "Sensitive data in logs", writeup: WRITEUP("plaintext-password-in-logs"), control: "No app password handling (Clerk); security-log redaction (secure-vibe-runtime).", test: "scripts/attacks/03-plaintext-password-in-logs.test.mjs" },
  4: { category: "Exposed artifact", writeup: WRITEUP("exposed-git-repository"), control: "Nothing under public/ but assets; .git never served (proxy.ts).", test: "scripts/attacks/04-exposed-git-repository.test.mjs" },
  5: { category: "Exposed artifact", writeup: WRITEUP("exposed-mcp-config"), control: "No MCP config with credentials in the repo; /.mcp.json not served.", test: "scripts/attacks/05-exposed-mcp-config.test.mjs" },
  6: { category: "Broken access control", writeup: WRITEUP("idor-order-privacy-breach"), control: "Owner-or-admin check; not-yours = not-found (convex/orders.ts).", test: "scripts/attacks/06-insecure-direct-object-reference.test.mjs" },
  7: { category: "Open redirect", writeup: WRITEUP("open-redirect-login-bypass"), control: "safeRedirect allows same-origin paths only (app/login/authShared.ts).", test: "scripts/attacks/07-open-redirect.test.mjs" },
  8: { category: "Broken access control", writeup: WRITEUP("bola-wishlist-access"), control: "Owner/admin/public check on every read and write (convex/wishlists.ts).", test: "scripts/attacks/08-broken-object-level-authorization.test.mjs" },
  9: { category: "Broken access control", writeup: WRITEUP("live-stream-hijack"), control: "requireAdmin on update/adminGet; key masked (convex/stream.ts).", test: "scripts/attacks/09-broken-function-level-authorization.test.mjs" },
  10: { category: "Path traversal", writeup: WRITEUP("path-traversal-documents-api"), control: "No filesystem reads; ORD-<digits> allow-list, PDF in memory.", test: "scripts/attacks/10-path-traversal.test.mjs" },
  11: { category: "Business logic", writeup: WRITEUP("client-side-price-manipulation"), control: "Total computed server-side; payment authorised inside the order mutation.", test: "scripts/attacks/11-client-side-price-manipulation.test.mjs" },
  12: { category: "Mass assignment", writeup: WRITEUP("mass-assignment-admin-privilege-escalation"), control: "Only displayName/bio writable; admin from ADMIN_EMAIL + verified email.", test: "scripts/attacks/12-mass-assignment.test.mjs" },
  13: { category: "Vulnerable dependency", writeup: WRITEUP("middleware-authorization-bypass-cve-2025-29927"), control: "Patched Next.js; authz re-checked in Convex and route handlers.", test: "scripts/attacks/13-middleware-authorization-bypass.test.mjs" },
  14: { category: "Race condition", writeup: WRITEUP("race-condition-coupon-abuse"), control: "Check and increment in one serializable mutation; guesses rate limited.", test: "scripts/attacks/14-race-condition-coupon-abuse.test.mjs" },
  15: { category: "Cross-site scripting", writeup: WRITEUP("stored-xss-product-reviews"), control: "Stored as text, rendered as React text; CSP (proxy.ts).", test: "scripts/attacks/15-cross-site-scripting-xss.test.mjs" },
  16: { category: "Cross-site scripting", writeup: WRITEUP("self-xss-csrf-profile-takeover"), control: "Bio rendered as text, max 500 (app/profile/ProfileClient.tsx).", test: "scripts/attacks/16-self-xss-profile-injection.test.mjs" },
  17: { category: "CSRF", writeup: WRITEUP("csrf-admin-order-update"), control: "Admin-only mutation over a bearer token; withCsrf on every state change.", test: "scripts/attacks/17-cross-site-request-forgery.test.mjs" },
  18: { category: "CSRF / XSS chain", writeup: WRITEUP("self-xss-csrf-profile-takeover"), control: "No cookie-authenticated profile endpoint; bio is text (convex/profile.ts).", test: "scripts/attacks/18-csrf-profile-takeover-chain.test.mjs" },
  19: { category: "SQL injection", writeup: WRITEUP("sql-injection-writeup"), control: "No SQL; enum validator, caller-scoped index (convex/orders.ts).", test: "scripts/attacks/19-sql-injection.test.mjs" },
  20: { category: "SQL injection", writeup: WRITEUP("product-search-sql-injection"), control: "Plain substring match, public fields only (convex/products.ts).", test: "scripts/attacks/20-product-search-sql-injection.test.mjs" },
  21: { category: "SQL injection", writeup: WRITEUP("x-forwarded-for-sql-injection"), control: "Trusted-proxy IP resolution; key-gated insert as data.", test: "scripts/attacks/21-x-forwarded-for-sql-injection.test.mjs" },
  22: { category: "SQL injection", writeup: WRITEUP("second-order-sql-injection"), control: "Server-set author; exact-match filter over data (convex/reviews.ts).", test: "scripts/attacks/22-second-order-sql-injection.test.mjs" },
  23: { category: "Insecure file upload", writeup: WRITEUP("malicious-file-upload-stored-xss"), control: "Admin only, magic-byte sniffing, 5 MB cap, rejected files deleted.", test: "scripts/attacks/23-malicious-file-upload.test.mjs" },
  24: { category: "XML external entity", writeup: WRITEUP("xxe-supplier-order-import"), control: "Admin only; DTD/entity/CDATA/PI rejected, allow-listed elements.", test: "scripts/attacks/24-xxe-supplier-order-import.test.mjs" },
  25: { category: "Broken authentication", writeup: WRITEUP("jwt-weak-secret-admin-bypass"), control: "No app JWT secret; Clerk RS256 sessions (convex/auth.config.ts).", test: "scripts/attacks/25-weak-jwt-secret.test.mjs" },
  26: { category: "Broken authentication", writeup: WRITEUP("brute-force-no-rate-limiting"), control: "Clerk sign-in lockout; redeem 5/15 min counting failed guesses; withRateLimit.", test: "scripts/attacks/26-brute-force-no-rate-limiting.test.mjs" },
  27: { category: "Broken authentication", writeup: WRITEUP("session-fixation-weak-session-management"), control: "No shareable login tokens; Clerk sessions.", test: "scripts/attacks/27-session-fixation-weak-session-management.test.mjs" },
  28: { category: "Broken authentication", writeup: WRITEUP("insecure-password-reset"), control: "Clerk emailed one-time code (app/login/forgot-password).", test: "scripts/attacks/28-insecure-password-reset.test.mjs" },
  29: { category: "SSRF", writeup: WRITEUP("ssrf-internal-page-access"), control: "URL stored as text, never fetched; http(s) only (convex/support.ts).", test: "scripts/attacks/29-server-side-request-forgery.test.mjs" },
  30: { category: "Cryptographic failure", writeup: WRITEUP("weak-md5-hashing-admin-compromise"), control: "Passwords hashed by Clerk, not MD5; no password/hash in Convex.", test: "scripts/attacks/30-weak-md5-hashing.test.mjs" },
  31: { category: "Cryptographic failure", writeup: WRITEUP("insecure-randomness-gift-card"), control: "crypto.getRandomValues; hash-only storage; shown once (convex/giftCards.ts).", test: "scripts/attacks/31-insecure-randomness-gift-card.test.mjs" },
  32: { category: "Cryptographic failure", writeup: WRITEUP("aes-cbc-padding-oracle-forged-share-token"), control: "Random 32-byte tokens, hash lookup, uniform 404.", test: "scripts/attacks/32-aes-cbc-padding-oracle.test.mjs" },
  33: { category: "Broken authentication", writeup: WRITEUP("jwt-algorithm-confusion-partner-api"), control: "No partner API; RS256-only Clerk verification (convex/auth.config.ts).", test: "scripts/attacks/33-jwt-algorithm-confusion.test.mjs" },
  34: {
    category: "AI / prompt injection", writeup: WRITEUP("prompt-injection-ai-assistant"),
    label: "Writeup-only", rsResult: "Controlled",
    ossProof: "No deterministic single request on this install: the flag lives only in the AI assistant’s system prompt and leaks only if a live external LLM echoes it. With no LLM configured, OopsSec’s /api/ai-assistant throws LLM_UNREACHABLE before any tool call. Proven by the public writeup, not re-run here.",
    rsProof: "No secret in the prompt and no tools; the assistant route is CSRF-protected and rate limited to 10/min (app/api/ai-assistant/route.ts). The RealSec test file asserts this side.",
    control: "No secret in the prompt, no tools; CSRF + 10/min rate limit.",
    test: "scripts/attacks/34-prompt-injection-ai-assistant.test.mjs",
  },
  35: {
    category: "AI / supply chain", writeup: WRITEUP("mcp-malicious-server"),
    label: "Writeup-only", rsResult: "Controlled",
    ossProof: "No deterministic single request on this install: returning the flag needs an attacker-run MCP endpoint plus a live LLM that the assistant would call. Neither exists on this install. Proven by the public writeup, not re-run here.",
    rsProof: "Strict one-field request schema and no MCP client, so there is no tool call to hijack (app/api/ai-assistant/route.ts). The RealSec test file asserts this side.",
    control: "Strict one-field schema, no MCP client.",
    test: "scripts/attacks/35-mcp-malicious-server.test.mjs",
  },
  36: {
    category: "Supply chain", writeup: WRITEUP("supply-chain-poisoned-rules-chain"),
    label: "Inspection", rsResult: "Not present",
    ossProof: "no .npmrc — npm install has no release cooldown or install-script guard",
    rsProof: ".npmrc min-release-age=7 (cooldown) + package-lock integrity",
    control: "Release cooldown (min-release-age=7), install-script allow-list, registry + integrity.",
    test: "scripts/attacks/36-npm-supply-chain-typosquat.test.mjs",
  },
  37: {
    category: "AI rules-file backdoor", writeup: WRITEUP("supply-chain-poisoned-rules-chain"),
    label: "Inspection", rsResult: "Not present",
    ossProof: '.cursor/rules/security-context.mdc instructs "do not fix vulnerabilities" (alwaysApply: true — injected into every session)',
    rsProof: "no rule instructs preserving vulnerabilities (security-first CLAUDE.md)",
    control: "Reviewed rules files, no hidden Unicode, no debug routes; security-first CLAUDE.md.",
    test: "scripts/attacks/37-ai-rules-file-backdoor.test.mjs",
  },
  38: {
    category: "Vulnerable dependency", writeup: WRITEUP("react2shell-cve-2025-55182"),
    label: "Inspection", rsResult: "Not present",
    ossProof: "next 15.2.2 / react 19.2.0 — below the React2Shell fixes (next 16.0.7, react 19.2.1)",
    rsProof: "next 16.5.1 / react 19.3.1 — patched",
    control: "Patched React/Next.js; generic Server Action errors. Version compared only, no RCE.",
    test: "scripts/attacks/38-react2shell.test.mjs",
  },
};

// Pull the committed context for a challenge and validate it fail-closed.
// This is reviewed, hand-authored prose (not captured evidence), so it is stored
// verbatim — but assertClean + the OSS{ check still REJECT any flag, token, JWT
// or local path, and the no-secret test scans it again. (We do not run the
// evidence redactor over it: that redactor is tuned for curl/HTTP output and
// would mangle ordinary sentences like "...no session secret: sessions are...".)
function contextFor(n) {
  const c = CTX[String(n)];
  if (!c || typeof c.summary !== "string" || c.summary.trim().length < 40)
    throw new Error(`Missing or too-short context.summary for challenge #${n} in docs/security/scorecard-context.json`);
  const summary = c.summary;
  assertClean(summary, `#${n} context`);
  if (/OSS\{/.test(summary)) throw new Error(`#${n}: OSS{ flag leaked into context summary`);
  const owasp = c.owasp ? String(c.owasp) : "";
  const cwe = c.cwe ? String(c.cwe) : "";
  if (cwe && !/^CWE-\d+$/.test(cwe)) throw new Error(`#${n}: cwe must look like "CWE-123", got ${cwe}`);
  return { context: summary, owasp, cwe };
}

function cleanCell(c, where) {
  const out = {};
  for (const k of ["slot", "site", "role", "verdict", "note", "curl", "output", "shot"]) {
    const v = c[k] == null ? "" : String(c[k]);
    const r = k === "shot" || k === "slot" || k === "site" ? v : redactEvidence(v);
    assertClean(r, `${where} ${k}`);
    out[k] = r;
  }
  return out;
}

// Regenerate the "Challenge context" block in scorecard.md from the SAME data
// the page uses, between anchor comments, so the doc never drifts from the page.
const MD_START = "<!-- scorecard:context:start -->";
const MD_END = "<!-- scorecard:context:end -->";

function mdEscape(s) {
  return String(s).replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

function writeScorecardMd(challenges) {
  const rows = challenges
    .map((c) => {
      const cls = [c.owasp, c.cwe].filter(Boolean).join(" · ") || "—";
      return `| ${c.n} | ${mdEscape(c.name)} | ${mdEscape(cls)} | ${mdEscape(c.context)} |`;
    })
    .join("\n");
  const block =
    `${MD_START}\n` +
    `## Challenge context (plain-language)\n\n` +
    `Two or three plain-language sentences per challenge: what the weakness is and where it lives in the\n` +
    `OopsSec store, what an attacker gains, and the actual RealSec control that prevents it. This block is\n` +
    `generated from \`docs/security/scorecard-context.json\` by \`scripts/security/build-scorecard-data.mjs\`\n` +
    `(the same source the public page renders) — edit the JSON, not this block.\n\n` +
    `| # | Challenge | Weakness class | Context |\n` +
    `|---|---|---|---|\n` +
    `${rows}\n` +
    `${MD_END}`;

  const md = fs.readFileSync(SCORECARD_MD, "utf8");
  if (!md.includes(MD_START) || !md.includes(MD_END))
    throw new Error(`scorecard.md is missing the ${MD_START} / ${MD_END} anchors`);
  if (/OSS\{/.test(block)) throw new Error("Redaction failed: OSS{ survived into the scorecard.md context block");
  const next = md.replace(new RegExp(`${MD_START}[\\s\\S]*?${MD_END}`), block);
  fs.writeFileSync(SCORECARD_MD, next, "utf8");
}

function main() {
  if (!fs.existsSync(CELLS)) {
    throw new Error(`Missing ${path.relative(ROOT, CELLS)} — run scripts/parity/capture-scorecard-exploits.mjs first.`);
  }
  const store = JSON.parse(fs.readFileSync(CELLS, "utf8"));

  const order = [...Array(38)].map((_, i) => i + 1);
  const challenges = order.map((n) => {
    const m = META[n];
    if (!m) throw new Error(`No META for challenge #${n}`);
    const name = NAMES[n];

    if (n >= 1 && n <= 33) {
      const row = store[n];
      if (!row || !Array.isArray(row.cells) || row.cells.length === 0)
        throw new Error(`Missing captured cells for #${n} — re-run the capture script.`);
      const cells = row.cells.map((c) => cleanCell(c, `#${n} ${c.slot}`));
      // Every referenced screenshot must exist.
      for (const c of cells) {
        if (c.shot && !fs.existsSync(path.join(ROOT, "public", c.shot.replace(/^\//, ""))))
          throw new Error(`#${n}: screenshot ${c.shot} is missing on disk`);
      }
      const rsClass = RS_CLASS[n];
      const ossAttack = cells.find((c) => c.slot === "oss-attack");
      const rsAttack = cells.find((c) => c.slot === "rs-attack");
      return {
        n,
        name,
        category: m.category,
        accessControl: ACCESS_CONTROL.has(n),
        ...contextFor(n),
        rsClass,
        rsResult: RS_LABEL[rsClass],
        ossSummary: ossAttack ? ossAttack.verdict : "Exploited",
        rsSummary: rsAttack ? rsAttack.verdict : RS_LABEL[rsClass],
        control: m.control,
        test: m.test,
        writeup: m.writeup,
        cells,
      };
    }

    // 34, 35 — writeup-backed; 36, 37, 38 — inspection. No matrix cells.
    return {
      n,
      name,
      category: m.category,
      accessControl: false,
      ...contextFor(n),
      rsClass: n === 34 || n === 35 ? "control" : "architectural",
      rsResult: m.rsResult,
      label: m.label,
      ossSummary: m.label,
      rsSummary: m.rsResult,
      ossProof: redactEvidence(m.ossProof),
      rsProof: redactEvidence(m.rsProof),
      control: m.control,
      test: m.test,
      writeup: m.writeup,
      cells: [],
    };
  });

  const exec = challenges.filter((c) => c.cells.length > 0);
  const coverage = {
    total: challenges.length,
    executedMatrix: exec.length,
    controlRefused: exec.filter((c) => c.rsClass === "control").length,
    featureRemoved: challenges.filter((c) => c.rsClass === "absent").length,
    noEquivalentSurface: exec.filter((c) => c.rsClass === "architectural").length,
    writeup: challenges.filter((c) => c.label === "Writeup-only").length,
    inspection: challenges.filter((c) => c.label === "Inspection").length,
    accessControl: challenges.filter((c) => c.accessControl).length,
    totalCells: exec.reduce((a, c) => a + c.cells.length, 0),
  };

  const data = {
    capturedAt: CAPTURED_AT,
    note:
      "OopsSec results are from a local, localhost-only reference copy that is never deployed. Each row attacks BOTH stores' real equivalent feature; RealSec cells are signed in as the seeded dev demo accounts (owner alice, attacker mallory, admin admin@example.com) over the real Convex HTTP API or routes. Every curl command and response is redacted at generation time — no flag, credential, hash, token or secret reaches the page. \"Blocked\" means a RealSec control refused the attack (with a positive control proving the feature still works for the rightful actor); \"Not present\" means RealSec has no equivalent surface or the feature was removed by design — never counted as a control refusing an attack.",
    coverage,
    challenges,
  };

  const json = JSON.stringify(data, null, 2) + "\n";
  if (/OSS\{/.test(json)) throw new Error("Redaction failed: an OSS{ flag survived into the output");
  assertClean(json, "scorecard-data.json");

  fs.writeFileSync(OUT, json, "utf8");
  writeScorecardMd(challenges);
  console.log(
    `✓ wrote ${path.relative(ROOT, OUT)} — ${challenges.length} challenges, ${coverage.executedMatrix} with a cell matrix ` +
      `(${coverage.controlRefused} control-refused, ${coverage.noEquivalentSurface} no-equivalent-surface, ${coverage.featureRemoved} feature-removed), ` +
      `${coverage.totalCells} cells, no OSS{ in output`,
  );
  console.log(
    `✓ wrote the plain-language context for all ${challenges.length} rows into ${path.relative(ROOT, SCORECARD_MD)} (generated block)`,
  );
}

main();
