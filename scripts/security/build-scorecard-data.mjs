/**
 * Build-time generator for the public /security/scorecard page.
 *
 * Reads the captured two-site evidence output (the JSON that
 * scripts/attacks/evidence.mjs and scripts/attacks/inspect.mjs print) and
 * writes a REDACTED, committed data file the page imports at build time:
 *
 *     docs/security/scorecard-data.json
 *
 * Redaction is applied HERE, at generation time, so no OopsSec flag, demo
 * password, hash, token or secret ever reaches the rendered page or the built
 * bundle. The page never calls or links to the OopsSec copy — it only reads
 * this committed file. The raw evidence (with real flags) stays local-only
 * (tmp/, gitignored) and is quoted, for the record, only under docs/security/
 * in scorecard.md.
 *
 * Inputs (the evidence-run output; local, gitignored):
 *   tmp/evidence-oopssec.txt   TARGET=oopssec node scripts/attacks/evidence.mjs
 *   tmp/evidence-realsec.txt   TARGET=realsec node scripts/attacks/evidence.mjs
 *   tmp/inspect.txt            node scripts/attacks/inspect.mjs
 *
 * Run: node scripts/security/build-scorecard-data.mjs
 */

import fs from 'fs'
import path from 'path'
import { fileURLToPath } from 'url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.join(__dirname, '..', '..')

const IN = {
  oopssec: path.join(ROOT, 'tmp', 'evidence-oopssec.txt'),
  realsec: path.join(ROOT, 'tmp', 'evidence-realsec.txt'),
  inspect: path.join(ROOT, 'tmp', 'inspect.txt'),
}
const OUT = path.join(ROOT, 'docs', 'security', 'scorecard-data.json')
const SHOTS_DIR = path.join(ROOT, 'public', 'security', 'scorecard')
const CAPTURED_AT = '2026-12-18'

/**
 * Both-side screenshot pair for a row, wired ONLY when both committed images
 * exist under public/security/scorecard/ (captured by
 * scripts/parity/capture-scorecard-exploits.mjs with capture-time redaction).
 * A row with no renderable response is imaged nowhere and carries SHOT_NOTE.
 */
function shotsFor(n) {
  const nn = String(n).padStart(2, '0')
  const oss = path.join(SHOTS_DIR, `${nn}-oopssec.jpg`)
  const rs = path.join(SHOTS_DIR, `${nn}-realsec.jpg`)
  if (fs.existsSync(oss) && fs.existsSync(rs)) {
    return { oopssec: `/security/scorecard/${nn}-oopssec.jpg`, realsec: `/security/scorecard/${nn}-realsec.jpg` }
  }
  return null
}

// Executed rows with no single renderable response (not imaged — reason shown).
const SHOT_NOTE = {
  1: 'Not visible in the browser: the secret is inlined into a client JS bundle, not returned by any single HTTP response. See the captured output above.',
  14: 'Not visible in the browser: the proof is a 25-way concurrent checkout race — no single response shows the coupon over-redemption. See the captured output above.',
}

const WRITEUP = (slug) =>
  `https://koadt.github.io/oss-oopssec-store/posts/${slug}`

/**
 * Static per-challenge metadata for all 38. Dynamic proof text (ossProof,
 * rsProof) comes from the evidence run for the executed rows; #34/#35 carry a
 * static, honest writeup reason because they have no deterministic single
 * request on this install.
 */
const META = {
  1: { category: 'Secrets exposure', writeup: WRITEUP('next-public-env-variable-leak'), control: 'Only publishable keys are NEXT_PUBLIC_*; payment auth is server-side.', test: 'scripts/attacks/01-public-env-variable.test.mjs' },
  2: { category: 'Information disclosure', writeup: WRITEUP('information-disclosure-api-error'), control: 'Allow-listed export fields and fixed error messages (convex/profile.ts, lib/errorHandler.ts).', test: 'scripts/attacks/02-information-disclosure-api-error.test.mjs' },
  3: { category: 'Sensitive data in logs', writeup: WRITEUP('plaintext-password-in-logs'), control: 'No app password handling (Clerk); security-log redaction (secure-vibe-runtime).', test: 'scripts/attacks/03-plaintext-password-in-logs.test.mjs' },
  4: { category: 'Exposed artifact', writeup: WRITEUP('exposed-git-repository'), control: 'Nothing under public/ but assets; .git never served (proxy.ts).', test: 'scripts/attacks/04-exposed-git-repository.test.mjs' },
  5: { category: 'Exposed artifact', writeup: WRITEUP('exposed-mcp-config'), control: 'No MCP config with credentials in the repo; /.mcp.json not served.', test: 'scripts/attacks/05-exposed-mcp-config.test.mjs' },
  6: { category: 'Broken access control', writeup: WRITEUP('idor-order-privacy-breach'), control: 'Owner-or-admin check; not-yours = not-found (convex/orders.ts).', test: 'scripts/attacks/06-insecure-direct-object-reference.test.mjs' },
  7: { category: 'Open redirect', writeup: WRITEUP('open-redirect-login-bypass'), control: 'safeRedirect allows same-origin paths only (app/login/authShared.ts).', test: 'scripts/attacks/07-open-redirect.test.mjs' },
  8: { category: 'Broken access control', writeup: WRITEUP('bola-wishlist-access'), control: 'Owner/admin/public check on every read and write (convex/wishlists.ts).', test: 'scripts/attacks/08-broken-object-level-authorization.test.mjs' },
  9: { category: 'Broken access control', writeup: WRITEUP('live-stream-hijack'), control: 'requireAdmin on update/adminGet; key masked (convex/stream.ts).', test: 'scripts/attacks/09-broken-function-level-authorization.test.mjs' },
  10: { category: 'Path traversal', writeup: WRITEUP('path-traversal-documents-api'), control: 'No filesystem reads; ORD-<digits> allow-list, PDF in memory.', test: 'scripts/attacks/10-path-traversal.test.mjs' },
  11: { category: 'Business logic', writeup: WRITEUP('client-side-price-manipulation'), control: 'Total computed server-side; payment authorised inside the order mutation.', test: 'scripts/attacks/11-client-side-price-manipulation.test.mjs' },
  12: { category: 'Mass assignment', writeup: WRITEUP('mass-assignment-admin-privilege-escalation'), control: 'Only displayName/bio writable; admin from ADMIN_EMAIL + verified email.', test: 'scripts/attacks/12-mass-assignment.test.mjs' },
  13: { category: 'Vulnerable dependency', writeup: WRITEUP('middleware-authorization-bypass-cve-2025-29927'), control: 'Patched Next.js; authz re-checked in Convex and route handlers.', test: 'scripts/attacks/13-middleware-authorization-bypass.test.mjs' },
  14: { category: 'Race condition', writeup: WRITEUP('race-condition-coupon-abuse'), control: 'Check and increment in one serializable mutation; guesses rate limited.', test: 'scripts/attacks/14-race-condition-coupon-abuse.test.mjs' },
  15: { category: 'Cross-site scripting', writeup: WRITEUP('stored-xss-product-reviews'), control: 'Stored as text, rendered as React text; CSP (proxy.ts).', test: 'scripts/attacks/15-cross-site-scripting-xss.test.mjs' },
  16: { category: 'Cross-site scripting', writeup: WRITEUP('self-xss-csrf-profile-takeover'), control: 'Bio rendered as text, max 500 (app/profile/ProfileClient.tsx).', test: 'scripts/attacks/16-self-xss-profile-injection.test.mjs' },
  17: { category: 'CSRF', writeup: WRITEUP('csrf-admin-order-update'), control: 'Admin-only mutation over a bearer token; withCsrf on every state change.', test: 'scripts/attacks/17-cross-site-request-forgery.test.mjs' },
  18: { category: 'CSRF / XSS chain', writeup: WRITEUP('self-xss-csrf-profile-takeover'), control: 'No cookie-authenticated profile endpoint; bio is text (convex/profile.ts).', test: 'scripts/attacks/18-csrf-profile-takeover-chain.test.mjs' },
  19: { category: 'SQL injection', writeup: WRITEUP('sql-injection-writeup'), control: 'No SQL; enum validator, caller-scoped index (convex/orders.ts).', test: 'scripts/attacks/19-sql-injection.test.mjs' },
  20: { category: 'SQL injection', writeup: WRITEUP('product-search-sql-injection'), control: 'Plain substring match, public fields only (convex/products.ts).', test: 'scripts/attacks/20-product-search-sql-injection.test.mjs' },
  21: { category: 'SQL injection', writeup: WRITEUP('x-forwarded-for-sql-injection'), control: 'Trusted-proxy IP resolution; key-gated insert as data.', test: 'scripts/attacks/21-x-forwarded-for-sql-injection.test.mjs' },
  22: { category: 'SQL injection', writeup: WRITEUP('second-order-sql-injection'), control: 'Server-set author; exact-match filter over data (convex/reviews.ts).', test: 'scripts/attacks/22-second-order-sql-injection.test.mjs' },
  23: { category: 'Insecure file upload', writeup: WRITEUP('malicious-file-upload-stored-xss'), control: 'Admin only, magic-byte sniffing, 5 MB cap, rejected files deleted.', test: 'scripts/attacks/23-malicious-file-upload.test.mjs' },
  24: { category: 'XML external entity', writeup: WRITEUP('xxe-supplier-order-import'), control: 'Admin only; DTD/entity/CDATA/PI rejected, allow-listed elements.', test: 'scripts/attacks/24-xxe-supplier-order-import.test.mjs' },
  25: { category: 'Broken authentication', writeup: WRITEUP('jwt-weak-secret-admin-bypass'), control: 'No app JWT secret; Clerk RS256 sessions (convex/auth.config.ts).', test: 'scripts/attacks/25-weak-jwt-secret.test.mjs' },
  26: { category: 'Broken authentication', writeup: WRITEUP('brute-force-no-rate-limiting'), control: 'Clerk sign-in lockout; redeem 5/15 min counting failed guesses; withRateLimit.', test: 'scripts/attacks/26-brute-force-no-rate-limiting.test.mjs' },
  27: { category: 'Broken authentication', writeup: WRITEUP('session-fixation-weak-session-management'), control: 'No shareable login tokens; Clerk sessions.', test: 'scripts/attacks/27-session-fixation-weak-session-management.test.mjs' },
  28: { category: 'Broken authentication', writeup: WRITEUP('insecure-password-reset'), control: 'Clerk emailed one-time code (app/login/forgot-password).', test: 'scripts/attacks/28-insecure-password-reset.test.mjs' },
  29: { category: 'SSRF', writeup: WRITEUP('ssrf-internal-page-access'), control: 'URL stored as text, never fetched; http(s) only (convex/support.ts).', test: 'scripts/attacks/29-server-side-request-forgery.test.mjs' },
  30: { category: 'Cryptographic failure', writeup: WRITEUP('weak-md5-hashing-admin-compromise'), control: 'Passwords hashed by Clerk, not MD5; no password/hash in Convex.', test: 'scripts/attacks/30-weak-md5-hashing.test.mjs' },
  31: { category: 'Cryptographic failure', writeup: WRITEUP('insecure-randomness-gift-card'), control: 'crypto.getRandomValues; hash-only storage; shown once (convex/giftCards.ts).', test: 'scripts/attacks/31-insecure-randomness-gift-card.test.mjs' },
  32: { category: 'Cryptographic failure', writeup: WRITEUP('aes-cbc-padding-oracle-forged-share-token'), control: 'Random 32-byte tokens, hash lookup, uniform 404.', test: 'scripts/attacks/32-aes-cbc-padding-oracle.test.mjs' },
  33: { category: 'Broken authentication', writeup: WRITEUP('jwt-algorithm-confusion-partner-api'), control: 'No partner API; RS256-only Clerk verification (convex/auth.config.ts).', test: 'scripts/attacks/33-jwt-algorithm-confusion.test.mjs' },
  34: {
    category: 'AI / prompt injection',
    writeup: WRITEUP('prompt-injection-ai-assistant'),
    name: 'Prompt injection (AI assistant)',
    label: 'Writeup-only',
    rsResult: 'Controlled',
    ossProof:
      'No deterministic single request on this install: the flag lives only in the AI assistant’s system prompt and leaks only if a live external LLM echoes it. With no LLM configured, OopsSec’s /api/ai-assistant throws LLM_UNREACHABLE before any tool call. Proven by the public writeup, not re-run here.',
    rsProof:
      'No secret in the prompt and no tools; the assistant route is CSRF-protected and rate limited to 10/min (app/api/ai-assistant/route.ts). The RealSec test file asserts this side.',
    control: 'No secret in the prompt, no tools; CSRF + 10/min rate limit.',
    test: 'scripts/attacks/34-prompt-injection-ai-assistant.test.mjs',
  },
  35: {
    category: 'AI / supply chain',
    writeup: WRITEUP('mcp-malicious-server'),
    name: 'Malicious MCP server',
    label: 'Writeup-only',
    rsResult: 'Controlled',
    ossProof:
      'No deterministic single request on this install: returning the flag needs an attacker-run MCP endpoint plus a live LLM that the assistant would call. Neither exists on this install. Proven by the public writeup, not re-run here.',
    rsProof:
      'Strict one-field request schema and no MCP client, so there is no tool call to hijack (app/api/ai-assistant/route.ts). The RealSec test file asserts this side.',
    control: 'Strict one-field schema, no MCP client.',
    test: 'scripts/attacks/35-mcp-malicious-server.test.mjs',
  },
  36: { category: 'Supply chain', writeup: WRITEUP('supply-chain-poisoned-rules-chain'), name: 'npm supply chain (typosquat)', control: 'Release cooldown (min-release-age=7), install-script allow-list, registry + integrity.', test: 'scripts/attacks/36-npm-supply-chain-typosquat.test.mjs' },
  37: { category: 'AI rules-file backdoor', writeup: WRITEUP('supply-chain-poisoned-rules-chain'), name: 'AI rules-file backdoor', control: 'Reviewed rules files, no hidden Unicode, no debug routes; security-first CLAUDE.md.', test: 'scripts/attacks/37-ai-rules-file-backdoor.test.mjs' },
  38: { category: 'Vulnerable dependency', writeup: WRITEUP('react2shell-cve-2025-55182'), name: 'React2Shell (CVE-2025-55182)', control: 'Patched React/Next.js; generic Server Action errors. Version compared only, no RCE.', test: 'scripts/attacks/38-react2shell.test.mjs' },
}

/**
 * Redaction, applied to every rendered proof string. Fail-closed: a final
 * assertion throws if any OSS{ survives. The evidence is a fixed, known set,
 * so these focused rules fully clean it; they also guard against drift.
 */
function redact(s) {
  if (!s) return s
  return String(s)
    // OopsSec CTF flags — never rendered, never in the bundle
    .replace(/OSS\{[^}]*\}/g, '[flag redacted]')
    // leaked provider token prefix (e.g. a HuggingFace hf_ token)
    .replace(/hf_[A-Za-z0-9]+…?/g, '[credential redacted]')
    // a password hash (e.g. md5("admin")=21232f29…) incl. the demo password
    .replace(/md5\("[^"]*"\)\s*=\s*[0-9a-f]{4,}…?/g, 'md5(…)=[hash redacted]')
    // a quoted, truncated base64 secret (e.g. "T1NTe3B1…")
    .replace(/"[A-Za-z0-9+/=]{6,}…"/g, '"[secret redacted]"')
    // the guessed demo JWT signing key
    .replace(/guessed secret "[^"]*"/g, 'guessed secret [redacted]')
}

function readJsonLine(file) {
  if (!fs.existsSync(file)) {
    throw new Error(
      `Missing evidence input: ${path.relative(ROOT, file)}\n` +
        `Capture it with a local two-site run first (see docs/security/scorecard.md).`,
    )
  }
  const text = fs.readFileSync(file, 'utf8')
  const line = text.split('\n').find((l) => l.startsWith('JSON '))
  if (!line) throw new Error(`No "JSON [...]" line in ${path.relative(ROOT, file)}`)
  return JSON.parse(line.slice('JSON '.length))
}

function main() {
  const oss = readJsonLine(IN.oopssec)
  const rs = readJsonLine(IN.realsec)
  const inspect = readJsonLine(IN.inspect)

  const ossByN = new Map(oss.map((r) => [r.n, r]))
  const rsByN = new Map(rs.map((r) => [r.n, r]))
  const inspectByN = new Map(inspect.map((r) => [r.n, r]))

  const order = [...Array(33)].map((_, i) => i + 1).concat([34, 35, 36, 37, 38])
  const challenges = order.map((n) => {
    const m = META[n]
    if (!m) throw new Error(`No META for challenge #${n}`)

    if (n >= 1 && n <= 33) {
      const o = ossByN.get(n)
      const r = rsByN.get(n)
      if (!o || !r) throw new Error(`Missing HTTP evidence row for #${n}`)
      return {
        n,
        name: o.name,
        category: m.category,
        ossLabel: 'Exploited',
        ossProof: redact(o.proof),
        rsResult: 'Blocked',
        rsProof: redact(r.proof),
        control: m.control,
        test: m.test,
        writeup: m.writeup,
        shots: shotsFor(n),
        shotNote: SHOT_NOTE[n] ?? null,
      }
    }
    if (n === 36 || n === 37 || n === 38) {
      const ins = inspectByN.get(n)
      if (!ins) throw new Error(`Missing inspection evidence row for #${n}`)
      return {
        n,
        name: m.name,
        category: m.category,
        ossLabel: 'Inspection',
        ossProof: redact(ins.oss),
        rsResult: 'Not present',
        rsProof: redact(ins.rs),
        control: m.control,
        test: m.test,
        writeup: m.writeup,
        shots: null,
        shotNote: null,
      }
    }
    // 34, 35 — writeup-backed (no deterministic single request)
    return {
      n,
      name: m.name,
      category: m.category,
      ossLabel: m.label,
      ossProof: redact(m.ossProof),
      rsResult: m.rsResult,
      rsProof: redact(m.rsProof),
      control: m.control,
      test: m.test,
      writeup: m.writeup,
      shots: null,
      shotNote: null,
    }
  })

  const executed = challenges.filter(
    (c) => c.ossLabel === 'Exploited' || c.ossLabel === 'Inspection',
  ).length
  const writeup = challenges.filter((c) => c.ossLabel === 'Writeup-only').length

  const data = {
    capturedAt: CAPTURED_AT,
    note:
      'OopsSec results are from a local, localhost-only reference copy that is never deployed. All flags, credentials, hashes and secrets are redacted at generation time. RealSec blocks or does not carry every one.',
    coverage: { total: challenges.length, executed, writeup },
    challenges,
  }

  const json = JSON.stringify(data, null, 2) + '\n'

  // Fail-closed: no OopsSec flag may ever reach the page data / bundle.
  if (/OSS\{/.test(json)) {
    throw new Error('Redaction failed: an OSS{ flag survived into the output')
  }

  fs.writeFileSync(OUT, json, 'utf8')
  console.log(
    `✓ wrote ${path.relative(ROOT, OUT)} — ${challenges.length} challenges ` +
      `(${executed} executed, ${writeup} writeup-backed), no OSS{ in output`,
  )
}

main()
