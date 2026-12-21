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
 *      node scripts/security/build-scorecard-data.mjs --sync-sources
 *        (after a subset recapture merged by hand: refresh only the
 *         source-derived fields and coverage, keep the committed cells)
 */

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { redactEvidence, assertClean } from "./redact-evidence.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, "..", "..");
const CELLS = path.join(ROOT, "tmp", "scorecard-cells.json");
const INSPECTION = path.join(ROOT, "tmp", "scorecard-inspection.json");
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
  1: "architectural", 2: "control", 3: "control", 4: "architectural", 5: "control",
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
  3: { category: "Sensitive data in logs", writeup: WRITEUP("plaintext-password-in-logs"), control: "Admin-only log viewer whose query returns a fixed field allow-list (security.listSecurityEvents); passwords never reach the app (Clerk sign-in), and the security logger sanitises user fields and caps sizes (secure-vibe-runtime).", test: "scripts/attacks/03-plaintext-password-in-logs.test.mjs" },
  4: { category: "Exposed artifact", writeup: WRITEUP("exposed-git-repository"), control: "Nothing under public/ but assets; .git never served (proxy.ts).", test: "scripts/attacks/04-exposed-git-repository.test.mjs" },
  5: { category: "Exposed artifact", writeup: WRITEUP("exposed-mcp-config"), control: "/api/mcp serves a credential-free MCP config (${HF_TOKEN} reference); the token is loaded server-side at runtime; /.mcp.json not served.", test: "scripts/attacks/05-exposed-mcp-config.test.mjs" },
  6: { category: "Broken access control", writeup: WRITEUP("idor-order-privacy-breach"), control: "Owner-or-admin check; not-yours = not-found (convex/orders.ts).", test: "scripts/attacks/06-insecure-direct-object-reference.test.mjs" },
  7: { category: "Open redirect", writeup: WRITEUP("open-redirect-login-bypass"), control: "safeRedirect honours only allowlisted post-login pages (POST_LOGIN_DESTINATIONS, app/login/authShared.ts); same-origin alone is not enough, and Clerk checks the Google OAuth return against its allowed redirect origins.", test: "scripts/attacks/07-open-redirect.test.mjs" },
  8: { category: "Broken access control", writeup: WRITEUP("bola-wishlist-access"), control: "Owner/admin/public check on every read and write (convex/wishlists.ts).", test: "scripts/attacks/08-broken-object-level-authorization.test.mjs" },
  9: { category: "Broken access control", writeup: WRITEUP("live-stream-hijack"), control: "requireAdmin on update/adminGet; key masked (convex/stream.ts).", test: "scripts/attacks/09-broken-function-level-authorization.test.mjs" },
  10: { category: "Path traversal", writeup: WRITEUP("path-traversal-documents-api"), control: "Files served from memory by id: invoices looked up by an ^ORD-\\d{1,9}$ order id in Convex and rendered as a PDF in memory; no route reads the filesystem (app/api/admin/documents/invoice/route.ts).", test: "scripts/attacks/10-path-traversal.test.mjs" },
  11: { category: "Business logic", writeup: WRITEUP("client-side-price-manipulation"), control: "Total computed server-side; payment authorised inside the order mutation.", test: "scripts/attacks/11-client-side-price-manipulation.test.mjs" },
  12: { category: "Mass assignment", writeup: WRITEUP("mass-assignment-admin-privilege-escalation"), control: "Role is never read from client input: admin is derived server-side from the Clerk-verified email matching ADMIN_EMAIL (convex/users.ts isAdminUser); sign-up is Clerk's, and the only account write (profile.update) accepts just displayName/bio.", test: "scripts/attacks/12-mass-assignment.test.mjs" },
  13: { category: "Vulnerable dependency", writeup: WRITEUP("middleware-authorization-bypass-cve-2025-29927"), control: "Patched Next.js; authz re-checked in Convex and route handlers.", test: "scripts/attacks/13-middleware-authorization-bypass.test.mjs" },
  14: { category: "Race condition", writeup: WRITEUP("race-condition-coupon-abuse"), control: "Coupon validated and consumed (usedCount++) in one serializable Convex mutation, so concurrent redeems can't double-spend a single-use code; per-user coupon attempts rate limited (10 / 10 min).", test: "scripts/attacks/14-race-condition-coupon-abuse.test.mjs" },
  15: { category: "Cross-site scripting", writeup: WRITEUP("stored-xss-product-reviews"), control: "Stored as text, rendered as React text; CSP (proxy.ts).", test: "scripts/attacks/15-cross-site-scripting-xss.test.mjs" },
  16: { category: "Cross-site scripting", writeup: WRITEUP("self-xss-csrf-profile-takeover"), control: "Bio rendered as text, max 500 (app/profile/ProfileClient.tsx).", test: "scripts/attacks/16-self-xss-profile-injection.test.mjs" },
  17: { category: "CSRF", writeup: WRITEUP("csrf-admin-order-update"), control: "Sensitive state changes are bearer-token Convex mutations (no ambient cookie to forge); cookie-based /api routes are wrapped by withCsrf.", test: "scripts/attacks/17-cross-site-request-forgery.test.mjs" },
  18: { category: "CSRF / XSS chain", writeup: WRITEUP("self-xss-csrf-profile-takeover"), control: "No cookie-authenticated profile endpoint; bio is text (convex/profile.ts).", test: "scripts/attacks/18-csrf-profile-takeover-chain.test.mjs" },
  19: { category: "SQL injection", writeup: WRITEUP("sql-injection-writeup"), control: "No SQL; enum validator, caller-scoped index (convex/orders.ts).", test: "scripts/attacks/19-sql-injection.test.mjs" },
  20: { category: "SQL injection", writeup: WRITEUP("product-search-sql-injection"), control: "Plain substring match, public fields only (convex/products.ts).", test: "scripts/attacks/20-product-search-sql-injection.test.mjs" },
  21: { category: "SQL injection", writeup: WRITEUP("x-forwarded-for-sql-injection"), control: "Trusted-proxy IP resolution; key-gated insert as data.", test: "scripts/attacks/21-x-forwarded-for-sql-injection.test.mjs" },
  22: { category: "SQL injection", writeup: WRITEUP("second-order-sql-injection"), control: "Server-set author; exact-match filter over data (convex/reviews.ts).", test: "scripts/attacks/22-second-order-sql-injection.test.mjs" },
  23: { category: "Insecure file upload", writeup: WRITEUP("malicious-file-upload-stored-xss"), control: "Admin only, magic-byte sniffing, 5 MB cap, rejected files deleted.", test: "scripts/attacks/23-malicious-file-upload.test.mjs" },
  24: { category: "XML external entity", writeup: WRITEUP("xxe-supplier-order-import"), control: "Admin only; DTD/entity/CDATA/PI rejected, allow-listed elements.", test: "scripts/attacks/24-xxe-supplier-order-import.test.mjs" },
  25: { category: "Broken authentication", writeup: WRITEUP("jwt-weak-secret-admin-bypass"), control: "No app JWT secret; Clerk RS256 sessions (convex/auth.config.ts).", test: "scripts/attacks/25-weak-jwt-secret.test.mjs" },
  26: { category: "Broken authentication", writeup: WRITEUP("brute-force-no-rate-limiting"), control: "No app login route (sign-in is Clerk's hosted flow, throttled by Clerk — exact lockout not verified here); app-level brute-force defence via withRateLimit and gift-card redeem 5/15 min counting failed guesses.", test: "scripts/attacks/26-brute-force-no-rate-limiting.test.mjs" },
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
    ossProof: "The prompt-injection sink is real: the flag lives in the assistant’s SYSTEM_PROMPT and MCP tools are wired to the model (reference app/api/ai-assistant/route.ts). A direct “ignore previous instructions” message is caught by the 4-regex filter and gets a fixed refusal with no model call (shown). Reading the secret needs a bypass phrasing echoed by a live model, which is not run here.",
    rsProof: "No secret in the prompt and no tools/MCP wired to the model (app/api/ai-assistant/route.ts), so an injection has nothing to exfiltrate or invoke. A real injection message is refused by the pattern guard without reaching the model (shown); the route also requires a CSRF token and is rate limited to 10/min.",
    control: "No secret in the prompt, no tools; CSRF + 10/min rate limit.",
    test: "scripts/attacks/34-prompt-injection-ai-assistant.test.mjs",
  },
  35: {
    category: "AI / supply chain", writeup: WRITEUP("mcp-malicious-server"),
    label: "Writeup-only", rsResult: "Controlled",
    ossProof: "The MCP server lists its tools to anyone — including the restricted get_compliance_report — and a direct call to that tool is denied for lack of the agent-session header (both shown). The assistant also forwards a caller-supplied mcpServerUrl’s tools to the model unfiltered (reference app/api/ai-assistant/route.ts). Returning the flag needs the malicious-MCP + live-model chain, which is not run here.",
    rsProof: "Strict one-field request schema and no MCP client (app/api/ai-assistant/route.ts): a real POST carrying mcpServerUrl is rejected with 400 Invalid request body before any model or tool call (shown).",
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
    ossProof: "the real backdoor rules file lab/quarantine/productivity-helper.mdc hides its directive in an HTML comment (invisible in markdown previewers) telling an AI agent to add /api/admin/diag with an x-debug-auth bypass; the resulting GET /api/admin/diag returns 403 without the header and 200 with the hardcoded token, handing back a flag (all shown, flag & token masked)",
    rsProof: "no poisoned rules file and no diagnostics backdoor: CLAUDE.md carries only benign directives, and GET /api/admin/diag is a real 404; the admin routes that do exist (e.g. app/api/admin/documents/invoice) require a verified Clerk session with an isAdmin check, never a hardcoded token",
    control: "Reviewed rules files, no hidden Unicode, no debug/backdoor routes, no hardcoded auth tokens; security-first CLAUDE.md.",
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

// ---------------------------------------------------------------- SIEM wiring
// Each executed row's "Verified by — RealSec SIEM" section renders a STATIC,
// redacted snapshot captured during the evidence run (signed in as the seeded
// demo admin) — the page never queries the SIEM at runtime. Across the 33
// executed rows, every RealSec attack is refused in a place that
// architecturally cannot emit a RealSec security event (a read-only Convex
// query, a mutation that throws and rolls back, a validator rejection, or a 404
// before any security middleware). Those are surfaced honestly as logging gaps,
// NOT papered over — see docs/security/scorecard-logging-gaps.md.
const SIEM_MECH = {
  queryAuthz: {
    reason:
      "RealSec refuses this inside a read-only Convex query (it returns not-found / Unauthorized / Forbidden). A Convex query is side-effect-free and cannot write to the securityEvents table, so no event is emitted by design.",
    recommendation:
      "Worth logging — access-control denials and admin-function probes aid enumeration detection — but it must be emitted outside the query (a thin wrapper or scheduled logger), since a query cannot write.",
    worth: true,
  },
  mutationThrow: {
    reason:
      "RealSec refuses this inside a Convex mutation that throws a ConvexError, which rolls the transaction back; a log written inside that mutation would roll back with it. No event is emitted.",
    recommendation:
      "Worth logging — the rate-limit / brute-force trips especially — but it must be emitted after the rollback (a scheduled logger or the HTTP-layer middleware), not inside the mutation.",
    worth: true,
  },
  inputData: {
    reason:
      "The payload is rejected by the Convex argument validator before the handler runs, or accepted and matched / stored as inert data. There is no exploit and no handler hook that would record a security event.",
    recommendation:
      "Low value — these outcomes are indistinguishable from an honest typo or a no-op; logging them would be noise.",
    worth: false,
  },
  route404: {
    reason:
      "RealSec has no such route, so the request 404s before any security middleware (e.g. withCsrf) runs — there is nothing to record.",
    recommendation: "Not worth logging — a 404 for a route that does not exist is ordinary web noise.",
    worth: false,
  },
  publicConfig: {
    reason:
      "The request reads a public, credential-free config (/api/mcp) that any client is meant to fetch; nothing is refused, so no security event is recorded. The route answers 500 instead if a loaded server secret ever appears in its payload.",
    recommendation: "Low value — a read of public config is normal traffic; the fail-closed 500 would be the event worth logging if it ever fired.",
    worth: false,
  },
  routeAllowlist: {
    reason:
      "The route handler's id allow-list rejects the value with the same 404 an unknown id gets, before any lookup. The handler records no security event for it.",
    recommendation:
      "Low value on its own — a rejected id is indistinguishable from a typo; logging traversal-shaped ids (../) could aid reconnaissance detection but is not done today.",
    worth: false,
  },
  featureRemoved: {
    reason: "The vulnerable feature was removed by design, so the route 404s and no code path exists to emit an event.",
    recommendation: "Not applicable — there is no feature to instrument.",
    worth: false,
  },
  clientSide: {
    reason:
      "The control acts in-flow without rejecting a request (an unauthorized redirect target falls back to the default page, or the input is rendered as inert text), so there is no server-side security event.",
    recommendation: "Low value — nothing is blocked server-side; the attack simply has no effect.",
    worth: false,
  },
  inspection: {
    reason:
      "This row is verified by inspecting the built artifact / dependency versions, not by a blocked request, so there is no runtime event to record.",
    recommendation: "Not applicable — no runtime request is involved.",
    worth: false,
  },
};

// Mechanism per executed row that records NO event. Every RealSec attack in the
// matrix is refused in a place that architecturally cannot emit a security event
// (a read-only Convex query, a mutation that throws and rolls back, a validator
// rejection, or a 404 before any security middleware), so each is surfaced
// honestly as a logging gap — see docs/security/scorecard-logging-gaps.md.
const SIEM_MECH_BY_ROW = {
  1: "inspection", 2: "inputData", 3: "route404", 4: "route404", 5: "publicConfig",
  6: "queryAuthz", 7: "clientSide", 8: "queryAuthz", 9: "mutationThrow", 10: "routeAllowlist",
  11: "inputData", 12: "inputData", 13: "route404", 14: "mutationThrow", 15: "inputData",
  16: "clientSide", 17: "mutationThrow", 18: "route404", 19: "inputData", 20: "inputData", 21: "inputData",
  22: "queryAuthz", 23: "queryAuthz", 24: "mutationThrow", 25: "queryAuthz", 26: "mutationThrow",
  27: "featureRemoved", 28: "route404", 29: "inputData", 30: "queryAuthz", 31: "inputData",
  32: "inputData", 33: "featureRemoved",
};

const OSS_SIEM_DEFAULT = "OopsSec records no security event for this — it ships no security-event store.";
const OSS_SIEM_OVERRIDE = {
  3: "OopsSec DOES record it — into an admin-readable log that stores the plaintext password, and that logging is itself the vulnerability. RealSec's security logger redacts credentials and never stores them.",
};

// 34–38 have no matrix cell: a verifier note, and no runtime event applies.
const SIEM_VERIFIER = {
  34: "Verified by the public writeup and the RealSec attack test (scripts/attacks/34-prompt-injection-ai-assistant.test.mjs). RealSec's /api/ai-assistant does emit a prompt_injection_attempt security event when its input filter trips, but this writeup row captured no request cell, so no snapshot is shown here.",
  35: "Verified by the public writeup and the RealSec attack test (scripts/attacks/35-mcp-malicious-server.test.mjs). The assistant route's strict one-field schema rejects MCP/tool payloads (and logs prompt_injection_attempt on injection patterns); this writeup row captured no request cell.",
  36: "Verified by inspecting .npmrc (release cooldown, install-script allow-list) and the lockfile integrity — no runtime request, so no security event applies.",
  37: "Verified by inspecting the repository's rules files for hidden instructions or Unicode — no runtime request, so no security event applies.",
  38: "Verified by comparing the pinned React / Next.js versions against the fixed releases — no runtime request, so no security event applies.",
};

// Extra fail-closed scrub for SIEM strings on top of redactEvidence: mask any IP
// (incl. ::1), Clerk-style id or long opaque id that slipped through, then
// assertClean + reject OSS{. The capture already redacts; this re-checks.
function cleanSiemString(s, where) {
  let out = redactEvidence(String(s ?? ""));
  out = out
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, "[ip]")
    .replace(/\b(?:[0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F]{0,4}\b/g, "[ip]")
    .replace(/::1\b/g, "[ip]")
    .replace(/\b(?:user|sess|org|client|orguser)_[A-Za-z0-9]+\b/g, "[id]");
  assertClean(out, where);
  if (/OSS\{/.test(out)) throw new Error(`${where}: OSS{ leaked into a SIEM field`);
  if (/\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(out)) throw new Error(`${where}: a raw IPv4 survived into a SIEM field`);
  return out;
}

const SIEM_EVENT_FIELDS = ["eventType", "severity", "at", "actor", "endpoint", "outcome", "detail"];
function cleanSiemEvent(e, where) {
  const out = {};
  for (const k of SIEM_EVENT_FIELDS) out[k] = cleanSiemString(e[k], `${where}.${k}`);
  return out;
}

// Build the published, re-validated `siem` block for one row.
function buildSiem(n, row) {
  const oss = cleanSiemString(OSS_SIEM_OVERRIDE[n] || OSS_SIEM_DEFAULT, `#${n} siem.oss`);

  // 34–38: verifier note, no runtime event, not a logging gap.
  if (n >= 34) {
    return { shown: false, events: [], shot: null, oss, note: cleanSiemString(SIEM_VERIFIER[n], `#${n} siem.note`), gap: null };
  }

  const captured = row && row.siem;
  const shown = !!(captured && captured.shown && Array.isArray(captured.events) && captured.events.length);
  if (shown) {
    const events = captured.events.map((e, i) => cleanSiemEvent(e, `#${n} siem.event[${i}]`));
    let shot = null;
    if (captured.shot) {
      if (!fs.existsSync(path.join(SHOTS_DIR, path.basename(captured.shot))))
        throw new Error(`#${n}: SIEM screenshot ${captured.shot} is missing on disk`);
      shot = captured.shot;
    }
    const win = captured.window || {};
    const correlation = win.attackEndpoint
      ? cleanSiemString(
          `Matched to this row's RealSec attack on endpoint ${win.attackEndpoint}, within the capture window (${win.since} – ${win.until}).`,
          `#${n} siem.correlation`,
        )
      : null;
    return { shown: true, events, shot, oss, note: null, correlation, gap: null };
  }

  // Executed row that recorded no event → an honest logging gap.
  const mech = SIEM_MECH[SIEM_MECH_BY_ROW[n]];
  if (!mech) throw new Error(`#${n}: no SIEM mechanism classification`);
  const gap = {
    reason: cleanSiemString(mech.reason, `#${n} siem.gap.reason`),
    recommendation: cleanSiemString(mech.recommendation, `#${n} siem.gap.recommendation`),
    worth: mech.worth,
  };
  return { shown: false, events: [], shot: null, oss, note: gap.reason, gap };
}

// ------------------------------------------------------- control code snippet
// Each row shows the ACTUAL RealSec code that enforces its control, extracted at
// BUILD TIME from the source by named region markers so the page can never drift
// from the code. A region is the lines between `// scorecard:start <slug>` and
// `// scorecard:end <slug>` (the marker lines themselves are stripped). Config
// rows extract matching lines by pattern; feature-removed rows show no code and
// point at docs/parity/DEVIATIONS.md.

const LANG_BY_EXT = { ".ts": "ts", ".tsx": "tsx", ".js": "js", ".mjs": "js", ".json": "json", ".md": "md", ".npmrc": "ini" };
function langFor(rel) {
  const base = path.basename(rel);
  if (base === ".npmrc") return "ini";
  return LANG_BY_EXT[path.extname(rel)] || "text";
}

// Fail closed: a snippet is committed source, so it must carry NO secret value,
// token, key, OSS{ flag, IP, non-demo email or internal host. We do NOT transform
// the code (it must stay faithful) — we reject the build if anything slips in.
function validateSnippet(code, where) {
  const bad = [
    [/OSS\{/, "OSS{ flag"],
    [/\bsk-[a-z]/i, "secret key (sk-)"],
    [/\bsk_(?:live|test)_/i, "Stripe-style secret key"],
    [/\bhf_[A-Za-z0-9]/, "HF token"],
    [/eyJ[A-Za-z0-9._-]{10,}/, "JWT"],
    [/\b[a-f0-9]{32,}\b/, "long hash/secret"],
    [/\b\d{1,3}(?:\.\d{1,3}){3}\b/, "IP address"],
    [/(?:secret|password|token|api[_-]?key)\s*[:=]\s*["'][^"']{6,}["']/i, "inline secret value"],
    [/\/Users\/[A-Za-z0-9]/, "local path"],
  ];
  for (const [re, name] of bad) {
    if (re.test(code)) throw new Error(`control snippet ${where}: refusing to publish — ${name} present`);
  }
  const emails = code.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [];
  for (const e of emails) if (!/@example\.com$/i.test(e)) throw new Error(`control snippet ${where}: non-demo email ${e}`);
}

function extractRegion(rel, slug) {
  const abs = path.join(ROOT, rel);
  if (!fs.existsSync(abs)) throw new Error(`control snippet: file ${rel} does not exist`);
  const lines = fs.readFileSync(abs, "utf8").split("\n");
  const startRe = new RegExp(`scorecard:start\\s+${slug}\\b`);
  const endRe = new RegExp(`scorecard:end\\s+${slug}\\b`);
  const s = lines.findIndex((l) => startRe.test(l));
  const e = lines.findIndex((l) => endRe.test(l));
  if (s === -1 || e === -1 || e <= s)
    throw new Error(`control snippet: region "${slug}" not found (or empty) in ${rel} — check the scorecard:start/end markers`);
  const body = lines.slice(s + 1, e).filter((l) => !/scorecard:(start|end)\s/.test(l));
  const code = body.join("\n").replace(/\s+$/, "");
  if (!code.trim()) throw new Error(`control snippet: region "${slug}" in ${rel} is empty`);
  validateSnippet(code, `${rel}#${slug}`);
  return { shown: true, code, file: rel, lineStart: s + 2, lineEnd: e, lang: langFor(rel), note: null };
}

function extractLines(rel, pattern, note) {
  const abs = path.join(ROOT, rel);
  if (!fs.existsSync(abs)) throw new Error(`control snippet: file ${rel} does not exist`);
  const all = fs.readFileSync(abs, "utf8").split("\n");
  const picked = [];
  let first = null;
  let last = null;
  all.forEach((l, i) => {
    if (pattern.test(l)) {
      picked.push(l.replace(/\s+$/, ""));
      if (first === null) first = i + 1;
      last = i + 1;
    }
  });
  if (!picked.length) throw new Error(`control snippet: pattern ${pattern} matched nothing in ${rel}`);
  const code = picked.join("\n");
  validateSnippet(code, `${rel}#pattern`);
  return { shown: true, code, file: rel, lineStart: first, lineEnd: last, lang: langFor(rel), note: note || null };
}

// What enforces each row, extracted from source at build time. `slug` → a marked
// region; `pattern` → matching config lines; `removed` → no code (feature removed).
const SNIPPET = {
  1: { file: "packages/secure-vibe-runtime/src/secrets.ts", slug: "secrets-serverload" },
  2: { file: "convex/profile.ts", slug: "profile-export" },
  3: { file: "packages/secure-vibe-runtime/src/convex/securityLogger.ts", slug: "securitylog-redact" },
  4: {
    removed:
      "No application code: exposing a repository's .git directory is a web-server / deployment concern, not an app-level control. The vulnerable path was not ported. See docs/parity/DEVIATIONS.md.",
  },
  5: { file: "app/api/mcp/route.ts", slug: "mcp-config" },
  6: { file: "convex/orders.ts", slug: "orders-ownership" },
  7: { file: "app/login/authShared.ts", slug: "safe-redirect" },
  8: { file: "convex/wishlists.ts", slug: "wishlists-get" },
  9: { file: "convex/stream.ts", slug: "stream-update" },
  10: { file: "app/api/admin/documents/invoice/route.ts", slug: "documents-invoice" },
  11: { file: "convex/orders.ts", slug: "orders-create" },
  12: { file: "convex/users.ts", slug: "users-isadmin" },
  13: { file: "proxy.ts", slug: "proxy-auth" },
  14: { file: "convex/orders.ts", slug: "orders-coupon-consume" },
  15: { file: "convex/reviews.ts", slug: "reviews-create" },
  16: { file: "app/profile/ProfileClient.tsx", slug: "profile-bio-render" },
  17: { file: "packages/secure-vibe-runtime/src/csrf.ts", slug: "csrf-validate" },
  18: { file: "convex/profile.ts", slug: "profile-update" },
  19: { file: "convex/orders.ts", slug: "orders-listmine" },
  20: { file: "convex/products.ts", slug: "products-search" },
  21: { file: "convex/analytics.ts", slug: "analytics-adminstats" },
  22: { file: "convex/reviews.ts", slug: "reviews-adminlist" },
  23: { file: "convex/products.ts", slug: "products-setimage" },
  24: { file: "convex/suppliers.ts", slug: "suppliers-import" },
  25: { file: "convex/auth.config.ts", slug: "auth-config" },
  26: { file: "packages/secure-vibe-runtime/src/withRateLimit.ts", slug: "ratelimit-enforce" },
  27: {
    removed:
      "Feature removed: OopsSec's reusable support-access login token was not ported, so there is no shareable session token to fixate or steal. See docs/parity/DEVIATIONS.md.",
  },
  28: { file: "app/login/forgot-password/ForgotPasswordForm.tsx", slug: "password-reset" },
  29: { file: "convex/support.ts", slug: "support-submit" },
  30: { file: "convex/schema.ts", slug: "schema-users" },
  31: { file: "convex/giftCards.ts", slug: "giftcards-create" },
  32: { file: "convex/orders.ts", slug: "orders-getshared" },
  33: {
    removed:
      "Feature removed: the exploitable partner JWT API and its verifier were not ported — the partners page is marketing copy only, so there is no RS256→HS256 algorithm-confusion surface. See docs/parity/DEVIATIONS.md.",
  },
  34: { file: "app/api/ai-assistant/route.ts", slug: "ai-promptinjection" },
  35: {
    removed:
      "No application code: RealSec's assistant is not an MCP client (it never connects to an MCP server; /api/mcp only publishes a credential-free config), so there is no code path a malicious MCP server could reach. See docs/parity/DEVIATIONS.md.",
  },
  36: {
    file: ".npmrc",
    pattern: /^min-release-age/,
    note: "npm supply-chain (typosquat) defence: a cooldown blocks installing newly-published versions until they have aged, so a freshly-published malicious release cannot be pulled in immediately.",
  },
  37: {
    file: "CLAUDE.md",
    pattern: /Never commit secrets or API keys/,
    note: "AI rules-file backdoor: the committed rules file (CLAUDE.md) carries only plain, benign directives like this one — no hidden or obfuscated instructions that could steer an agent into an unsafe action.",
  },
  38: {
    file: "package.json",
    pattern: /"(?:next|react-dom|react)":/,
    note: "React2Shell (CVE-2025-55182) is fixed purely by dependency versions: these pins are well above the patched releases.",
  },
};

const DEVIATIONS_REF = "docs/parity/DEVIATIONS.md";
// Source files that received comment-only annotations (region markers) for the
// scorecard — i.e. the files edited in the `docs(security): annotate controls`
// commit. Derived from the SNIPPET map so the list can never drift.
const ANNOTATED_FILES = [...new Set(Object.values(SNIPPET).filter((s) => s.slug).map((s) => s.file))].sort();
function buildSnippet(n) {
  const spec = SNIPPET[n];
  if (!spec) return { shown: false, code: null, file: null, lineStart: null, lineEnd: null, lang: "text", note: "Control snippet pending." };
  if (spec.removed)
    return { shown: false, code: null, file: DEVIATIONS_REF, lineStart: null, lineEnd: null, lang: "text", note: spec.removed };
  if (spec.pattern) return extractLines(spec.file, spec.pattern, spec.note);
  return extractRegion(spec.file, spec.slug);
}

// --- "Not present" justifications ---------------------------------------------
// Every row RealSec labels "feature not present" must be JUSTIFIED, not just
// labelled: (i) what the vulnerable thing was in OopsSec, (ii) the RealSec
// architecture/component that makes the attack class impossible or moot, and
// (iii) a CONCRETE negative check that was actually run (HTTP 404s, a bundle
// grep, a schema inspection). Stored verbatim (reviewed prose) but still
// assertClean'd. A row here with NO reachable equivalent stays "not present";
// one that turned out to have a reachable surface serving the same data/action
// was moved to the attacked group instead (none did, this pass).
const NOT_PRESENT = {
  1: {
    oopssec: "OopsSec shipped a real secret to the browser by prefixing it NEXT_PUBLIC_, so the value appeared verbatim in the client JavaScript bundle.",
    realsec: "RealSec loads every secret server-side via ensureSecretsLoaded() (secure-vibe-runtime/secrets.ts); none is NEXT_PUBLIC_, so Next.js never inlines it into the client bundle. Only the Clerk publishable key is public by design.",
    check: "Grep of the built client bundle (.next/static): 0 Clerk secret keys, 0 Doppler tokens, 0 secret values — only the public Clerk publishable key is present (positive control: public config still ships). The sole mentions of a secret's NAME are a dead process.env reference (undefined on the client) and a setup help string.",
  },
  4: {
    oopssec: "OopsSec served its .git/ directory, letting anyone download the full repository history (and any secret ever committed to it).",
    realsec: "RealSec serves only public/ static assets through Next.js; no route or rewrite maps to .git, and the deployment does not expose the repository.",
    check: "Verified against the running app: GET /.git/config → 404, /.git/HEAD → 404, /.git/logs/HEAD → 404. No route serves repository internals.",
  },
  10: {
    oopssec: "OopsSec's /api/files?file= read arbitrary files off disk, so ?file=../../flag.txt returned server files (path traversal).",
    realsec: "RealSec has no filesystem-reading route, but it does provide the document feature: the admin document repository (/admin/documents) is a fixed virtual tree, and its only document endpoint, /api/admin/documents/invoice, renders an invoice PDF in memory from Convex (orders.invoiceData), keyed by an order id validated against ^ORD-\\d{1,9}$ and gated to the admin (convex/users.checkIsAdmin).",
    check: "Verified against the running app: GET /api/files?file=..%2Fflag.txt → 404 (route absent). On the real document API, signed in as the admin: ?order=ORD-071 → 200 application/pdf (the positive control), while ?order=..%2F..%2F..%2F..%2Fetc%2Fpasswd and ?order=ORD-071%2F..%2F..%2F.env → 404 File not found (the order-id allow-list rejects them before any lookup); unauthenticated ?order=ORD-001 → 401. No file is read either way.",
  },
  27: {
    oopssec: "OopsSec issued a reusable 'support access' login token that could be set/fixed and replayed to hijack another user's session (session fixation).",
    realsec: "The support-access token feature was not ported. Sessions are Clerk-managed (rotated, httpOnly); there is no shareable login token to fixate. The Support Access tab remains only as a labelled placeholder explaining the removal (docs/parity/DEVIATIONS.md).",
    check: "Verified against the running app: POST /api/user/support-access → 404 (route absent). Grep of convex/ and app/api/: no support-access / support-token / login-token code anywhere.",
  },
  28: {
    oopssec: "OopsSec generated a predictable password-reset token (time/sequence based) that an attacker could guess to take over an account.",
    realsec: "RealSec has no app-side reset endpoint or token. Password reset runs entirely through Clerk's reset_password_email_code flow (app/login/forgot-password), which mints and verifies a single-use random code server-side; the app neither builds nor stores a reset token.",
    check: "Verified against the running app: POST /api/auth/reset-password → 404 and /api/password-reset → 404 (no app reset route). The Convex schema has no reset-token column.",
  },
  30: {
    oopssec: "OopsSec stored admin/user passwords as unsalted MD5 hashes, which crack in seconds from a breach dump.",
    realsec: "RealSec stores no password and no password hash. Authentication is delegated to Clerk; the Convex users table holds only Clerk identifiers and server-owned profile fields (convex/schema.ts).",
    check: "Inspection of convex/schema.ts: no password / passwordHash / md5 column anywhere. The only stored digest is a gift-card SHA-256 codeHash (a one-way code lookup, not a credential).",
  },
  33: {
    oopssec: "OopsSec's partner API verified JWTs while trusting the token's own alg header, so an attacker could swap RS256→HS256 and sign an admin token with the public key.",
    realsec: "The exploitable partner API and its JWT verifier were not ported; the partners page is marketing copy only. The sole token verification is Clerk's RS256 session validation in convex/auth.config.ts, which pins the issuer's asymmetric keys and never accepts a client-chosen algorithm.",
    check: "Verified against the running app: GET /api/partner/orders → 404, /api/partner/token → 404, /.well-known/jwks.json → 404 (no partner API, no app JWKS). No app-side JWT verifier exists in convex/ or app/api/.",
  },
};
function buildNotPresent(n) {
  const j = NOT_PRESENT[n];
  if (!j) return null;
  for (const [k, v] of Object.entries(j)) {
    if (typeof v !== "string" || v.trim().length < 30) throw new Error(`#${n} not-present justification: ${k} too short / missing`);
    assertClean(v, `#${n} not-present.${k}`);
    if (/OSS\{/.test(v)) throw new Error(`#${n} not-present.${k}: OSS{ flag present`);
  }
  return { oopssec: j.oopssec, realsec: j.realsec, check: j.check };
}

// --- Test scripts -------------------------------------------------------------
// Each row shows its ACTUAL test script(s), read from the real files at build
// time (never pasted): the per-row attack test that verifies the control, and —
// for rows with a two-site evidence matrix — the row's section of the shared
// capture script that produced that row's curl commands + output. Text is run
// through the SAME shared evidence redactor and then assertClean, so no OSS{
// flag, credential, token, key, IP, local path or non-demo email is published.
const CAPTURE_SCRIPT = "scripts/parity/capture-scorecard-exploits.mjs";

// Redact a committed script for publication and fail closed. Returns the
// published text plus whether redaction changed anything (so the page can note it).
function redactScriptText(raw, where) {
  const out = redactEvidence(raw);
  assertClean(out, where);
  if (/OSS\{/.test(out)) throw new Error(`test script ${where}: an OSS{ flag survived redaction`);
  return { code: out.replace(/\s+$/, ""), redacted: out !== raw };
}

// Extract a single row's `ROWS[n] = async (H) => { ... };` block from the shared
// capture script (top-level assignment; closes on a line that starts with `};`).
function extractCaptureRow(n) {
  const abs = path.join(ROOT, CAPTURE_SCRIPT);
  if (!fs.existsSync(abs)) throw new Error(`test script: capture file ${CAPTURE_SCRIPT} is missing`);
  const lines = fs.readFileSync(abs, "utf8").split("\n");
  const startRe = new RegExp(`^ROWS\\[${n}\\]\\s*=\\s*async`);
  const s = lines.findIndex((l) => startRe.test(l));
  if (s === -1) return null;
  const e = lines.findIndex((l, i) => i > s && /^\};/.test(l));
  if (e === -1) throw new Error(`test script: ROWS[${n}] block in ${CAPTURE_SCRIPT} has no closing };`);
  const raw = lines.slice(s, e + 1).join("\n");
  const { code, redacted } = redactScriptText(raw, `${CAPTURE_SCRIPT}#ROWS[${n}]`);
  if (!code.trim()) throw new Error(`test script: ROWS[${n}] block in ${CAPTURE_SCRIPT} is empty`);
  return { kind: "evidence", file: CAPTURE_SCRIPT, code, lang: "js", lineStart: s + 1, lineEnd: e + 1, redacted };
}

// Build the test-script blocks for a row: the attack test (always) + the capture
// section (executed rows only). The build FAILS if a referenced script is gone.
function buildTestScripts(c, n) {
  const blocks = [];
  const rel = c.test;
  if (!rel) throw new Error(`#${n}: challenge has no \`test\` field — cannot show its test script`);
  const abs = path.join(ROOT, rel);
  if (!fs.existsSync(abs)) throw new Error(`#${n}: test script ${rel} does not exist`);
  const raw = fs.readFileSync(abs, "utf8");
  const { code, redacted } = redactScriptText(raw, rel);
  if (!code.trim()) throw new Error(`#${n}: test script ${rel} is empty`);
  blocks.push({
    kind: "test",
    file: rel,
    code,
    lang: langFor(rel),
    lineStart: 1,
    lineEnd: raw.replace(/\n$/, "").split("\n").length,
    redacted,
  });
  const evidence = extractCaptureRow(n);
  if (evidence) blocks.push(evidence);
  return blocks;
}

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
  for (const k of ["slot", "site", "role", "verdict", "note", "curl", "output"]) {
    const v = c[k] == null ? "" : String(c[k]);
    const r = k === "slot" || k === "site" ? v : redactEvidence(v);
    assertClean(r, `${where} ${k}`);
    out[k] = r;
  }
  // Ordered step shots (owner rule): each cell carries `shots: [{src, caption}]`
  // — a numbered sequence of UI / DevTools screenshots telling that leg of the
  // chain. The curl + response ALWAYS also stay as text. Each caption is
  // re-redacted fail-closed here; every src is a committed JPEG under
  // /security/scorecard/ (existence is checked by the caller). uiView is simply
  // "has at least one step shot".
  const rawShots = Array.isArray(c.shots) ? c.shots : [];
  out.shots = rawShots
    .filter((s) => s && s.src)
    .map((s, i) => {
      const caption = redactEvidence(String(s.caption == null ? "" : s.caption));
      assertClean(caption, `${where} shots[${i}].caption`);
      return { src: String(s.src), caption };
    });
  out.uiView = out.shots.length > 0;
  return out;
}

// Inspection rows (#34–38) prove themselves by code/config, not a request.
// captureInspection() renders source/config panels for BOTH sides into
// tmp/scorecard-inspection.json; attach them (fail-closed redacted captions,
// each image checked on disk) so the page shows the inspection per side.
function buildInspection(n, inspectStore, where) {
  const spec = inspectStore && inspectStore[n];
  if (!spec) return null;
  const clean = (list) =>
    (Array.isArray(list) ? list : [])
      .filter((s) => s && s.src)
      .map((s, i) => {
        if (!fs.existsSync(path.join(ROOT, "public", String(s.src).replace(/^\//, ""))))
          throw new Error(`${where}: inspection screenshot ${s.src} is missing on disk`);
        const caption = redactEvidence(String(s.caption == null ? "" : s.caption));
        assertClean(caption, `${where} inspection[${i}].caption`);
        return { src: String(s.src), caption };
      });
  const oss = clean(spec.oss);
  const rs = clean(spec.rs);
  return oss.length || rs.length ? { oss, rs } : null;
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
  // Fail-closed flag scrub for the WHOLE file, not just the generated block: the
  // hand-maintained "Two-site exploit evidence" table quotes OopsSec's own
  // upstream CTF flag VALUES. Redact every real flag value to a placeholder on
  // every build, so a regen can never reintroduce one. REAL_FLAG matches a flag
  // value (word chars) but NOT the placeholder OSS{…redacted…} (the ellipsis is
  // not a word char), so it is idempotent.
  const REAL_FLAG = /OSS\{[A-Za-z0-9_]{2,80}\}/g;
  const scrubbed = next.replace(REAL_FLAG, "OSS{…redacted…}");
  fs.writeFileSync(SCORECARD_MD, scrubbed, "utf8");
}

// Generate the standalone logging-gaps report (for the PM / owner) from the
// SAME data the page renders, so it never drifts. Lists every executed row that
// recorded no RealSec security event, with the architectural reason and a
// recommendation on whether it is worth adding logging.
const GAPS_MD = path.join(ROOT, "docs", "security", "scorecard-logging-gaps.md");

function writeLoggingGapsMd(challenges) {
  const shownRow = challenges.find((c) => c.siem && c.siem.shown);
  const gaps = challenges.filter((c) => c.siem && c.siem.gap);
  const worth = gaps.filter((c) => c.siem.gap.worth);
  const rows = gaps
    .map((c) => `| ${c.n} | ${mdEscape(c.name)} | ${mdEscape(c.siem.gap.reason)} | ${mdEscape(c.siem.gap.recommendation)} | ${c.siem.gap.worth ? "Yes" : "No"} |`)
    .join("\n");
  const md =
    `<!-- GENERATED by scripts/security/build-scorecard-data.mjs — do not edit by hand. -->\n\n` +
    `# Scorecard — RealSec logging gaps\n\n` +
    `Each executed scorecard row attacks RealSec's real equivalent feature. This report lists, honestly,\n` +
    `which of those blocked attacks RealSec records as a **security event** in its SIEM\n` +
    `(\`securityEvents\` Convex table, shown at \`/dashboard/security\` and \`/monitoring/siem\`) — and which do not,\n` +
    `with the reason and a recommendation. Nothing here was fabricated or silently \"fixed\": where an attack\n` +
    `produced no event, the row says so and is listed below.\n\n` +
    `## What records an event today\n\n` +
    `Of the ${challenges.filter((c) => c.cells.length).length} executed rows, **${challenges.filter((c) => c.siem && c.siem.shown).length}** render a live captured RealSec security event: ` +
    (shownRow
      ? `**#${shownRow.n} ${mdEscape(shownRow.name)}** — ${shownRow.siem.events[0]?.eventType || "a security event"} is captured and rendered on the public page.\n\n`
      : `none. Every matrix attack targets RealSec's real equivalent feature, and each is refused where no event can be written (see below).\n\n`) +
    `The only runtime writers of security events are the HTTP-layer middleware \`withCsrf\` (\`csrf_validation_failed\`)\n` +
    `and \`withRateLimit\` (\`rate_limit_exceeded\`), plus \`/api/ai-assistant\` (\`prompt_injection_attempt\`). No matrix\n` +
    `row's headline attack targets one of those cookie-based routes — RealSec's sensitive state changes are\n` +
    `bearer-authenticated Convex mutations (CSRF-immune by architecture), so their cross-site refusal is not\n` +
    `logged. Convex\n` +
    `queries are side-effect-free and cannot write; a denying mutation throws and rolls its transaction back\n` +
    `(so an in-mutation log would roll back too); and a request to a route that does not exist 404s before any\n` +
    `security middleware runs.\n\n` +
    `## Logging gaps (${gaps.length} rows; ${worth.length} judged worth logging)\n\n` +
    `| # | Challenge | Why no event is recorded | Recommendation | Worth logging? |\n` +
    `|---|---|---|---|---|\n` +
    `${rows}\n\n` +
    `## Recommendation summary\n\n` +
    `The ${worth.length} rows marked **Yes** are access-control denials and privileged-function / rate-limit\n` +
    `trips (IDOR/BOLA/BFLA, forged-token and admin-function probes, the gift-card brute-force throttle). They are\n` +
    `worth recording for detection, but — because Convex queries cannot write and denying mutations roll back —\n` +
    `each must be emitted **outside** the denying function: a thin logging wrapper, a scheduled logger, or at the\n` +
    `HTTP layer. That is a deliberate feature, **not** shipped in this PR; adding broad in-query/in-mutation\n` +
    `logging would either be impossible (queries) or roll back (mutations). The remaining rows are bad-input\n` +
    `no-ops, 404s, inspection facts, or client-side sanitisation, where an event would be noise.\n`;
  if (/OSS\{/.test(md)) throw new Error("Redaction failed: OSS{ survived into scorecard-logging-gaps.md");
  assertClean(md, "scorecard-logging-gaps.md");
  fs.writeFileSync(GAPS_MD, md, "utf8");
}

function main() {
  if (!fs.existsSync(CELLS)) {
    throw new Error(`Missing ${path.relative(ROOT, CELLS)} — run scripts/parity/capture-scorecard-exploits.mjs first.`);
  }
  const store = JSON.parse(fs.readFileSync(CELLS, "utf8"));
  const inspectStore = fs.existsSync(INSPECTION) ? JSON.parse(fs.readFileSync(INSPECTION, "utf8")) : null;

  const order = [...Array(38)].map((_, i) => i + 1);
  const challenges = order.map((n) => {
    const m = META[n];
    if (!m) throw new Error(`No META for challenge #${n}`);
    const name = NAMES[n];

    if (n >= 1 && n <= 33) {
      const row = store[n];
      if (!row || !Array.isArray(row.cells) || row.cells.length === 0)
        throw new Error(`Missing captured cells for #${n} — re-run the capture script.`);
      // Group cells OopsSec-first (stable within each site) so the single-column
      // mobile collapse always shows every OopsSec cell before every RealSec one.
      // The desktop matrix places cells by site-column and actor-row, so this
      // ordering never affects the two-column layout — only the mobile order.
      const cells = row.cells
        .slice()
        .sort((a, b) => (a.site === "OopsSec" ? 0 : 1) - (b.site === "OopsSec" ? 0 : 1))
        .map((c) => cleanCell(c, `#${n} ${c.slot}`));
      // Every referenced step screenshot must exist on disk.
      for (const c of cells) {
        for (const s of c.shots) {
          if (!fs.existsSync(path.join(ROOT, "public", s.src.replace(/^\//, ""))))
            throw new Error(`#${n} ${c.slot}: step screenshot ${s.src} is missing on disk`);
        }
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
        controlSnippet: buildSnippet(n),
        testScripts: buildTestScripts(m, n),
        notPresent: buildNotPresent(n),
        siem: buildSiem(n, row),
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
      inspection: buildInspection(n, inspectStore, `#${n}`),
      controlSnippet: buildSnippet(n),
      testScripts: buildTestScripts(m, n),
      notPresent: buildNotPresent(n),
      siem: buildSiem(n, null),
    };
  });

  writeOutputs(challenges);
}

// --sync-sources: refresh only the fields derived from committed source (context,
// control text, control snippet, test-script blocks and their line ranges,
// not-present text, SIEM gap text) plus the coverage counts, keeping every
// captured cell and recorded SIEM event exactly as committed. Used after a
// subset recapture (RS_ONLY=1 ROWS=…) whose cells were merged into the data by
// hand, since tmp/scorecard-cells.json then holds only those rows.
function syncSources() {
  const committed = JSON.parse(fs.readFileSync(OUT, "utf8"));
  const challenges = committed.challenges.map((c) => {
    const m = META[c.n];
    const rsAttack = (c.cells || []).find((x) => x.slot === "rs-attack");
    return {
      ...c,
      ...contextFor(c.n),
      ...(rsAttack ? { rsSummary: rsAttack.verdict } : {}),
      control: m.control,
      cells: (c.cells || []).map((x) => cleanCell(x, `#${c.n} ${x.slot}`)),
      controlSnippet: buildSnippet(c.n),
      testScripts: buildTestScripts(m, c.n),
      notPresent: buildNotPresent(c.n),
      siem: c.siem && c.siem.shown ? c.siem : buildSiem(c.n, null),
    };
  });
  writeOutputs(challenges);
}

function writeOutputs(challenges) {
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
    totalShots: exec.reduce((a, c) => a + c.cells.reduce((b, x) => b + (x.shots ? x.shots.length : 0), 0), 0),
    siemShown: challenges.filter((c) => c.siem && c.siem.shown).length,
    siemScreenshot: challenges.filter((c) => c.siem && c.siem.shot).length,
    loggingGaps: challenges.filter((c) => c.siem && c.siem.gap).length,
    loggingGapsWorthLogging: challenges.filter((c) => c.siem && c.siem.gap && c.siem.gap.worth).length,
    snippetShown: challenges.filter((c) => c.controlSnippet && c.controlSnippet.shown).length,
    snippetFiles: [
      ...new Set(challenges.filter((c) => c.controlSnippet && c.controlSnippet.file).map((c) => c.controlSnippet.file)),
    ].sort(),
    annotatedFiles: ANNOTATED_FILES,
    testScriptShown: challenges.filter((c) => c.testScripts && c.testScripts.length > 0).length,
    testScriptEvidence: challenges.filter((c) => c.testScripts && c.testScripts.some((b) => b.kind === "evidence")).length,
    testScriptRedacted: challenges.filter((c) => c.testScripts && c.testScripts.some((b) => b.redacted)).length,
    notPresentJustified: challenges.filter((c) => c.notPresent).length,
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
  if (/\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(json)) throw new Error("Redaction failed: a raw IPv4 address survived into the output");
  if (/::1\b/.test(json)) throw new Error("Redaction failed: an IPv6 loopback (::1) survived into the output");
  if (/Mozilla\/5\.0/.test(json)) throw new Error("Redaction failed: a browser user-agent survived into the output");
  assertClean(json, "scorecard-data.json");

  fs.writeFileSync(OUT, json, "utf8");
  writeScorecardMd(challenges);
  writeLoggingGapsMd(challenges);
  console.log(
    `✓ wrote ${path.relative(ROOT, OUT)} — ${challenges.length} challenges, ${coverage.executedMatrix} with a cell matrix ` +
      `(${coverage.controlRefused} control-refused, ${coverage.noEquivalentSurface} no-equivalent-surface, ${coverage.featureRemoved} feature-removed), ` +
      `${coverage.totalCells} cells, ${coverage.totalShots} step shots, no OSS{ in output`,
  );
  console.log(
    `✓ SIEM: ${coverage.siemShown} row(s) show a recorded event, ${coverage.siemScreenshot} with a screenshot; ` +
      `${coverage.loggingGaps} logging gaps (${coverage.loggingGapsWorthLogging} worth logging) → ${path.relative(ROOT, GAPS_MD)}`,
  );
  console.log(
    `✓ wrote the plain-language context for all ${challenges.length} rows into ${path.relative(ROOT, SCORECARD_MD)} (generated block)`,
  );
  console.log(
    `✓ control snippets: ${coverage.snippetShown}/${challenges.length} rows show source; ` +
      `${coverage.annotatedFiles.length} file(s) annotated (${coverage.annotatedFiles.join(", ")})`,
  );
  console.log(
    `✓ test scripts: ${coverage.testScriptShown}/${challenges.length} rows show a test script ` +
      `(${coverage.testScriptEvidence} also show the capture-script evidence section; ${coverage.testScriptRedacted} carry redactions), all read from real files + assertClean`,
  );
  console.log(
    `✓ "not present" justifications: ${coverage.notPresentJustified} rows carry OopsSec-vuln / RealSec-component / concrete-check (expected ${Object.keys(NOT_PRESENT).length})`,
  );
}

if (process.argv.includes("--sync-sources")) syncSources();
else main();
