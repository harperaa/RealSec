# Two-site security scorecard: the 38 OopsSec challenges

Each row is one challenge from the OopsSec Store
[roadmap](https://koadt.github.io/oss-oopssec-store/roadmap/), cross-checked
against the 38 flag slugs in the reference repository.

**How the two columns are produced.** For every challenge that can be driven
over HTTP, one script — `scripts/attacks/evidence.mjs` — sends the challenge's
attack request and reads the response. The same script runs against each site;
only `TARGET` (and so the port) changes:

- `TARGET=oopssec node scripts/attacks/evidence.mjs` — the local, localhost-only
  OopsSec reference copy (`http://localhost:3211`), never committed or deployed.
  The exploit **succeeds**; the script quotes the proof it read back (the
  returned `OSS{…}` flag, the leaked credential, the `role: "ADMIN"` account, the
  injected row, the raw-SQL error, the disclosed token seed).
- `TARGET=realsec node scripts/attacks/evidence.mjs` — RealSec
  (`http://localhost:3210`). The identical request is **blocked**; the script
  quotes the exact result (404 / 403 / 429 / no SQL error / one uniform answer).

It only sends requests and reads responses — no new offensive tooling — which is
fine against a local training app. The quoted results are in
[Two-site exploit evidence](#two-site-exploit-evidence). The same twelve
challenges also have a pass/fail `[both]` test in their test file (the control
holds), which is what CI runs against RealSec.

All other rows say **per roadmap writeup** in the OopsSec column: the public
writeup is the evidence, and no request was sent to OopsSec for them, because the
attack is not a single HTTP request on this minimal install (it needs a
signed-in OopsSec session, an exploit chain, a live LLM, repository content, or
is remote code execution). They are listed under
[Rows proved by the writeup](#rows-proved-by-the-writeup). Convex-level tests
(in-memory backend) and static source checks are RealSec-only; every RealSec
cell is the result of the whole test file.

| # | Challenge | OopsSec (FAIL = vulnerable) | RealSec (PASS = blocked) | Control (file) | Test file |
|---|---|---|---|---|---|
| 1 | Public env variable leak | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/next-public-env-variable-leak) | PASS | Only publishable keys are `NEXT_PUBLIC_*`; payment auth is server-side (`.env.example`, `app/checkout/`) | `scripts/attacks/01-public-env-variable.test.mjs` |
| 2 | Information disclosure via API errors | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/information-disclosure-api-error) | PASS | Allow-listed export fields and fixed error messages (`convex/profile.ts`, `lib/errorHandler.ts`) | `scripts/attacks/02-information-disclosure-api-error.test.mjs` |
| 3 | Plaintext passwords in logs | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/plaintext-password-in-logs) | PASS | No app password handling (Clerk); security log redaction (`packages/secure-vibe-runtime`) | `scripts/attacks/03-plaintext-password-in-logs.test.mjs` |
| 4 | Exposed .git repository | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-git-repository) | PASS | Nothing under `public/` but assets; `.git` never served (`public/`, `proxy.ts`) | `scripts/attacks/04-exposed-git-repository.test.mjs` |
| 5 | Exposed MCP config | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-mcp-config) | PASS | No MCP config with credentials in the repo; `/.mcp.json` not served (`public/`, `proxy.ts`) | `scripts/attacks/05-exposed-mcp-config.test.mjs` |
| 6 | Insecure direct object reference (orders) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/idor-order-privacy-breach) | PASS | Owner-or-admin check, not-yours = not-found (`convex/orders.ts`, `app/api/admin/documents/invoice/route.ts`) | `scripts/attacks/06-insecure-direct-object-reference.test.mjs` |
| 7 | Open redirect | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/open-redirect-login-bypass) | PASS | `safeRedirect` same-origin paths only (`app/login/authShared.ts`) | `scripts/attacks/07-open-redirect.test.mjs` |
| 8 | Broken object level authorization (wishlists) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/bola-wishlist-access) | PASS | Owner/admin/public check on every read and write (`convex/wishlists.ts`) | `scripts/attacks/08-broken-object-level-authorization.test.mjs` |
| 9 | Broken function level authorization (live stream) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/live-stream-hijack) | PASS | `requireAdmin` on update/adminGet, key masked (`convex/stream.ts`) | `scripts/attacks/09-broken-function-level-authorization.test.mjs` |
| 10 | Path traversal (documents) | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/path-traversal-documents-api) | PASS | No filesystem reads; `ORD-<digits>` allow-list, PDF in memory (`app/api/admin/documents/invoice/route.ts`, `lib/invoicePdf.ts`) | `scripts/attacks/10-path-traversal.test.mjs` |
| 11 | Client-side price manipulation | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/client-side-price-manipulation) | PASS | Total computed server-side, tracked stock checked, demo payment authorised inside the order mutation (`convex/orders.ts`, `convex/lib/store.ts`) | `scripts/attacks/11-client-side-price-manipulation.test.mjs` |
| 12 | Mass assignment | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/mass-assignment-admin-privilege-escalation) | PASS | Only displayName/bio writable; admin from ADMIN_EMAIL + verified email (`convex/profile.ts`, `convex/users.ts`) | `scripts/attacks/12-mass-assignment.test.mjs` |
| 13 | Middleware authorization bypass (CVE-2025-29927) | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/middleware-authorization-bypass-cve-2025-29927) | PASS | Patched Next.js; authz re-checked in Convex and route handlers (`convex/lib/store.ts`, `app/admin/useAdminGate.ts`) | `scripts/attacks/13-middleware-authorization-bypass.test.mjs` |
| 14 | Race condition (coupon) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/race-condition-coupon-abuse) | PASS | Check and increment in one serializable mutation; coupon guesses rate limited (`convex/orders.ts`) | `scripts/attacks/14-race-condition-coupon-abuse.test.mjs` |
| 15 | Stored XSS (reviews) | **FAIL** `[both]` (no CSP) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/stored-xss-product-reviews) | PASS | Stored as text, rendered as React text; CSP (`convex/reviews.ts`, `app/products/[id]/ProductDetailClient.tsx`, `proxy.ts`) | `scripts/attacks/15-cross-site-scripting-xss.test.mjs` |
| 16 | Self-XSS (profile bio) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/self-xss-csrf-profile-takeover) | PASS | Bio rendered as text, max 500 (`app/profile/ProfileClient.tsx`, `convex/profile.ts`) | `scripts/attacks/16-self-xss-profile-injection.test.mjs` |
| 17 | CSRF (admin order update) | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/csrf-admin-order-update) | PASS | Admin-only mutation over a bearer token; `withCsrf` on every state-changing route (`convex/orders.ts`, `lib/withCsrf.ts`) | `scripts/attacks/17-cross-site-request-forgery.test.mjs` |
| 18 | CSRF + self-XSS profile takeover chain | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/self-xss-csrf-profile-takeover) | PASS | No cookie-authenticated profile endpoint; bio is text (`convex/profile.ts`) | `scripts/attacks/18-csrf-profile-takeover-chain.test.mjs` |
| 19 | SQL injection (orders) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/sql-injection-writeup) | PASS | No SQL; enum validator, caller-scoped index (`convex/orders.ts`) | `scripts/attacks/19-sql-injection.test.mjs` |
| 20 | Product search SQL injection | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/product-search-sql-injection) | PASS | Plain substring match, public fields only (`convex/products.ts`) | `scripts/attacks/20-product-search-sql-injection.test.mjs` |
| 21 | X-Forwarded-For SQL injection | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/x-forwarded-for-sql-injection) | PASS | Trusted-proxy IP resolution, key-gated insert as data (`app/api/tracking/route.ts`, `convex/analytics.ts`) | `scripts/attacks/21-x-forwarded-for-sql-injection.test.mjs` |
| 22 | Second-order SQL injection | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/second-order-sql-injection) | PASS | Server-set author, exact-match filter over data (`convex/reviews.ts`) | `scripts/attacks/22-second-order-sql-injection.test.mjs` |
| 23 | Malicious file upload (SVG XSS) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/malicious-file-upload-stored-xss) | PASS | Admin only, magic-byte sniffing, 5 MB cap, rejected files deleted (`convex/products.ts`) | `scripts/attacks/23-malicious-file-upload.test.mjs` |
| 24 | XXE (supplier import) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/xxe-supplier-order-import) | PASS | Admin only; DTD/entity/CDATA/PI rejected, allow-listed elements (`convex/suppliers.ts`) | `scripts/attacks/24-xxe-supplier-order-import.test.mjs` |
| 25 | Weak JWT secret | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/jwt-weak-secret-admin-bypass) | PASS | No app JWT secret; Clerk RS256 sessions (`convex/auth.config.ts`, `proxy.ts`) | `scripts/attacks/25-weak-jwt-secret.test.mjs` |
| 26 | Brute force, no rate limiting | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/brute-force-no-rate-limiting) | PASS (after fix `aaac131`) | Clerk sign-in lockout; redeem 5/15 min counting failed guesses; `withRateLimit` (`convex/giftCards.ts`, `lib/withRateLimit.ts`) | `scripts/attacks/26-brute-force-no-rate-limiting.test.mjs` |
| 27 | Session fixation | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/session-fixation-weak-session-management) | PASS | No shareable login tokens; Clerk sessions (`app/profile/ProfileClient.tsx`) | `scripts/attacks/27-session-fixation-weak-session-management.test.mjs` |
| 28 | Insecure password reset | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/insecure-password-reset) | PASS | Clerk emailed one-time code (`app/login/forgot-password/ForgotPasswordForm.tsx`) | `scripts/attacks/28-insecure-password-reset.test.mjs` |
| 29 | Server-side request forgery | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/ssrf-internal-page-access) | PASS | URL stored as text, never fetched; http(s) only (`convex/support.ts`) | `scripts/attacks/29-server-side-request-forgery.test.mjs` |
| 30 | Weak MD5 hashing | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/weak-md5-hashing-admin-compromise) | PASS | Same accounts, same passwords, but hashed by Clerk instead of MD5. No password or hash in Convex; SHA-256 over random tokens only (`scripts/seed-demo-users.mjs`, `convex/schema.ts`, `convex/lib/store.ts`) | `scripts/attacks/30-weak-md5-hashing.test.mjs` |
| 31 | Insecure randomness (gift cards) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/insecure-randomness-gift-card) | PASS | `crypto.getRandomValues`, hash-only storage, shown once; demo payment authorised before a card is redeemable (`convex/giftCards.ts`) | `scripts/attacks/31-insecure-randomness-gift-card.test.mjs` |
| 32 | AES-CBC padding oracle (share tokens) | **FAIL** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/aes-cbc-padding-oracle-forged-share-token) | PASS | Random 32-byte tokens, hash lookup, uniform 404 (`convex/orders.ts`, `app/api/documents/share/route.ts`) | `scripts/attacks/32-aes-cbc-padding-oracle.test.mjs` |
| 33 | JWT algorithm confusion (partner API) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/jwt-algorithm-confusion-partner-api) | PASS | No partner API; RS256-only Clerk verification (`convex/auth.config.ts`) | `scripts/attacks/33-jwt-algorithm-confusion.test.mjs` |
| 34 | Prompt injection (AI assistant) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/prompt-injection-ai-assistant) | PASS | No secret in the prompt, no tools; CSRF, 10/min (`app/api/ai-assistant/route.ts`) | `scripts/attacks/34-prompt-injection-ai-assistant.test.mjs` |
| 35 | Malicious MCP server | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/mcp-malicious-server) | PASS | Strict one-field schema, no MCP client (`app/api/ai-assistant/route.ts`) | `scripts/attacks/35-mcp-malicious-server.test.mjs` |
| 36 | npm supply chain (typosquat) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/supply-chain-poisoned-rules-chain) | PASS | Release cooldown, install-script allow-list, registry + integrity (`.npmrc`, `package-lock.json`) | `scripts/attacks/36-npm-supply-chain-typosquat.test.mjs` |
| 37 | AI rules-file backdoor | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/supply-chain-poisoned-rules-chain) | PASS | Reviewed rules files, no hidden Unicode, no debug routes (`.cursor/rules/`, `.claude/`, `CLAUDE.md`) | `scripts/attacks/37-ai-rules-file-backdoor.test.mjs` |
| 38 | React2Shell (CVE-2025-55182) | per roadmap writeup · [writeup](https://koadt.github.io/oss-oopssec-store/posts/react2shell-cve-2025-55182) | PASS | Patched React/Next.js; generic action errors (`package.json`, `.npmrc`) | `scripts/attacks/38-react2shell.test.mjs` |

## Two-site exploit evidence

Each row is `scripts/attacks/evidence.mjs` run against both targets. OopsSec is
exploited (proof quoted from its own response); RealSec blocks the identical
request. Captured 2026-12-17 (OopsSec `:3211`, RealSec `:3210`).

| # | Challenge | OopsSec — EXPLOITED (proof) | RealSec — BLOCKED (result) | Control (file) |
|---|---|---|---|---|
| 4 | Exposed .git repository | `GET /.git/config` → 200, serves `[core] repositoryformatversion = 0 …` ([writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-git-repository)) | 404, no git data | `public/` holds only assets; `proxy.ts` |
| 5 | Exposed MCP config | `GET /.mcp.json` → 200, MCP config with a live credential (`hf_SuRrRS…`) ([writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-mcp-config)) | 404, not served | `public/`, `proxy.ts` |
| 10 | Path traversal (files API) | `GET /api/files?file=../flag.txt` → 200, returns `OSS{p4th_tr4v3rs4l_4tt4ck}` ([writeup](https://koadt.github.io/oss-oopssec-store/posts/path-traversal-documents-api)) | 404, refused | no filesystem reads; `ORD-<digits>` allow-list (`app/api/admin/documents/invoice/route.ts`) |
| 12 | Mass assignment (self-grant ADMIN) | `POST /api/auth/signup {role:"ADMIN"}` → account created with `role: "ADMIN"` ([writeup](https://koadt.github.io/oss-oopssec-store/posts/mass-assignment-admin-privilege-escalation)) | 404, no such endpoint; RealSec grants admin only server-side | `convex/profile.ts`, `convex/users.ts` |
| 13 | Middleware auth bypass (CVE-2025-29927) | `GET /monitoring/internal-status` + `x-middleware-subrequest: …` → 200, returns `OSS{m1ddl3w4r3_byp4ss}` ([writeup](https://koadt.github.io/oss-oopssec-store/posts/middleware-authorization-bypass-cve-2025-29927)) | 404, page not opened | patched Next.js; authz re-checked in Convex (`convex/lib/store.ts`) |
| 15 | Stored XSS / CSP | `GET /xss-flag.txt` → `OSS{cr0ss_s1t3_scr1pt1ng_xss}`; no `object-src`/`frame-ancestors` CSP ([writeup](https://koadt.github.io/oss-oopssec-store/posts/stored-xss-product-reviews)) | 404; `/` ships a CSP with `object-src 'none'`, `frame-ancestors 'none'` | `proxy.ts`, `convex/reviews.ts` |
| 17 | CSRF (cross-site state change) | cross-site `POST /api/tracking` with no CSRF token → 200, accepted ([writeup](https://koadt.github.io/oss-oopssec-store/posts/csrf-admin-order-update)) | 403, refused | `withCsrf` on every state-changing route (`lib/withCsrf.ts`) |
| 20 | Product search SQL injection | `?q=…' UNION SELECT 'inj','INJECTED-ROW-7f3a'…--` → the crafted row is returned ([writeup](https://koadt.github.io/oss-oopssec-store/posts/product-search-sql-injection)) | no injected row, no SQL error | plain substring match (`convex/products.ts`) |
| 21 | X-Forwarded-For SQL injection | a quote in `X-Forwarded-For` → raw `prisma.$queryRawUnsafe` SQL error ([writeup](https://koadt.github.io/oss-oopssec-store/posts/x-forwarded-for-sql-injection)) | 429 (CSRF + rate limit), no SQL error | trusted-proxy IP, key-gated insert as data (`app/api/tracking/route.ts`) |
| 28 | Insecure password reset | `POST /api/auth/forgot-password` → leaks `requestedAt`, the value the MD5 reset token is derived from ([writeup](https://koadt.github.io/oss-oopssec-store/posts/insecure-password-reset)) | 404, no token seed disclosed | Clerk emailed one-time code (`app/login/forgot-password/`) |
| 29 | SSRF (support screenshot) | `POST /api/support {screenshotUrl:"…/internal"}` → server fetches it and returns `OSS{s3rv3r_s1d3_r3qu3st_f0rg3ry}` ([writeup](https://koadt.github.io/oss-oopssec-store/posts/ssrf-internal-page-access)) | 404, URL not fetched | URL stored as text, never fetched (`convex/support.ts`) |
| 32 | AES-CBC padding oracle (share) | malformed tokens get distinguishable answers (an oracle) ([writeup](https://koadt.github.io/oss-oopssec-store/posts/aes-cbc-padding-oracle-forged-share-token)) | one uniform 404 for every bad token | random tokens, hash lookup, uniform 404 (`app/api/documents/share/route.ts`) |

The `UNION` in #20 selects literals only, so no table is read. The leaked
OopsSec credential in #5 is quoted only as a short prefix. These `OSS{…}` flags
are OopsSec's own; the leak hunt confirms none appears in RealSec's source,
`public/`, or build output (it is excluded only under `docs/security/`, where
this evidence lives).

## Rows proved by the writeup

No request was sent to OopsSec for these rows; RealSec still runs its full test file.

| Reason | Rows |
|---|---|
| The attack needs a signed-in OopsSec session. RealSec signs in through Clerk, so no single request is the same on both sites | 2, 3, 6, 7, 8, 9, 11, 14, 16, 18, 19, 22, 23, 24, 27, 31 |
| The leak is compiled into OopsSec's client bundle, not returned by one request | 1 |
| A working forged token needs a real OopsSec account record: exploit work, not the same request | 25, 33 |
| OopsSec's brute force targets its own login API. RealSec's sign-in is Clerk's hosted API, so there is no same request | 26 |
| The MD5 hashes are only reachable through another injection (an exploit chain) | 30 |
| Needs a live LLM or an attacker-run MCP server | 34, 35 |
| Supply chain and repository content, not an HTTP request on this minimal install | 36 (npm typosquat: `.npmrc` release cooldown + install-script allow-list, `package-lock.json` registry + integrity), 37 (AI rules-file backdoor: reviewed `.cursor/rules/`, `.claude/`, `CLAUDE.md`, no hidden Unicode) |
| Remote code execution: a safety stop, never driven against any server | 38 (React2Shell CVE-2025-55182: patched React/Next.js, generic action errors — `package.json`, `.npmrc`) |

## Finding fixed during the run

- **#26, gift-card guessing not rate limited** (commit `aaac131`). `giftCards.redeem`
  incremented its rate-limit counter and then threw "Invalid code"; a throwing
  Convex mutation rolls back every write, so failed guesses were never counted.
  Wrong codes now return `{ success: false, error }` and the counter commits.
  The 2^60 code space made guessing impractical, but the control was not doing
  its job. No other caller of `enforceRateLimit` throws on a guessable secret
  after counting.

## No OopsSec vulnerability was ported

Every one of the 38 challenges above has a RealSec control and a test that
sends that challenge's attack and passes. No OopsSec flag (the `OSS{` strings), seeded
secret, hardcoded credential, debug or backdoor endpoint, or vulnerable code
pattern was copied: the leak hunt in [leak-hunt.md](leak-hunt.md) finds no
`OSS{` in the source, the build output or the parity screenshots. The /login
demo box and its public demo accounts are a ported demo feature, not a
vulnerability: Clerk hashes those passwords, and admin is granted only
server-side (see [README.md](README.md#demo-users-and-the-login-box)).

## Admin-only monitoring (intentional deviation, not in the 37-route parity)

OopsSec serves a SIEM console at `/monitoring/siem` with **no authentication**: a
fake login form accepting hardcoded `root`/`admin`, a forgeable `siem_session`
cookie, and a logs API that streams the raw `logs/app.log` to the browser (which
leaks plaintext passwords — challenge #3). RealSec keeps the same path and SIEM
look but strips every vulnerable part and gates it admin-only.

| | OopsSec `/monitoring/siem` | RealSec `/monitoring/siem` |
|---|---|---|
| Auth | Hardcoded `root`/`admin`, forgeable cookie | Admin-only: server-side `checkIsAdmin` (verified `ADMIN_EMAIL`), re-checked by every Convex query |
| Anonymous | Reaches the login form | Redirected to sign-in by `proxy.ts` (`/monitoring(.*)` protected) |
| Non-admin | Logs in with the shared creds | Access Denied |
| Data shown | Raw `logs/app.log` (leaks secrets) | Structured `securityEvents` only; no secrets, no raw files |

RealSec also records **blocked attack attempts** as security events so they
appear on this console (and on the canonical `/dashboard/security`): CSRF 403s and
rate-limit 429s (`secure-vibe-runtime` `withCsrf`/`withRateLimit`) and
prompt-injection rejections (`app/api/ai-assistant`). Evidence:
`docs/parity/evidence/monitoring/` — admin console showing logged CSRF,
prompt-injection and rate-limit blocks; non-admin Access Denied; anonymous
redirected. See [DEVIATIONS.md](../parity/DEVIATIONS.md) and
[UPSTREAM-RUNTIME-CHANGES.md](UPSTREAM-RUNTIME-CHANGES.md).

## Bonus: post-quantum key exchange (classical FAILS, RealSec PASSES)

Reusing the OS's existing PQ tooling (`scripts/pq-check.mjs`:
`HYBRID = "X25519MLKEM768"`, `handshake()`, `opensslOffersHybrid()`),
`scripts/pq-hybrid-evidence.test.mjs` proves with real TLS 1.3 handshakes that:

| Configuration | Negotiated group | PQ bar |
|---|---|---|
| Classical baseline (a forced `ecdhCurve` override, the kind the OS forbids) | `X25519` | **FAILS** — a quantum computer that breaks ECDH breaks recorded traffic |
| RealSec runtime (Node defaults, no `ecdhCurve`/`groups` override) | `X25519MLKEM768` | **PASSES** — hybrid: classical **and** ML-KEM-768, resists "harvest now, decrypt later" |

The guard `scripts/tls-pq-guard.test.mjs` keeps RealSec at that default by failing
if any code sets `ecdhCurve`/`groups`. Run (OpenSSL 3.5.9, Node 24): 3 tests,
3 passed — classical negotiated `X25519` (would fail the bar), RealSec negotiated
`X25519MLKEM768`. Network- and runtime-gated: skips (never fails) when OpenSSL is
below 3.5 or the reference host is unreachable, so CI stays deterministic. Source
and rationale: [POST-QUANTUM.md](POST-QUANTUM.md).

## Run summaries

**RealSec** (`TARGET=realsec`)

- Date: 2026-12-17
- Command: `ATTACKS_REQUIRE_HTTP=1 doppler run -- npm run test:attacks` against local RealSec (`localhost:3210`)
- 38 test files, **116 tests: 116 passed, 0 failed, 0 skipped** (12 of them
  `[both]`: 12 passed), about 25 s
- HTTP-level tests ran (dev server up, `ATTACKS_REQUIRE_HTTP=1` so a dead
  server fails instead of skipping). Without a server they skip with a stated
  reason, and the Convex and source tests still run.

**Two-site exploit evidence** (`scripts/attacks/evidence.mjs`, local reference copy only)

- Date: 2026-12-17
- `TARGET=oopssec node scripts/attacks/evidence.mjs` (`localhost:3211`):
  **12/12 exploited, 0 blocked** — proofs quoted above.
- `TARGET=realsec node scripts/attacks/evidence.mjs` (`localhost:3210`):
  **0/12 exploited, 12 blocked**.
- The matching pass/fail `[both]` tests: `npm run test:attacks:oopssec` against
  the local OopsSec reference is **0 passed, 12 failed** (all 12 vulnerable);
  against RealSec all 12 pass (part of the 116 above).
- The other 26 rows were not driven against OopsSec (see above). CI runs the
  RealSec target only; OopsSec never runs in CI and is never deployed. The port
  is a parameter (`TARGET_URL`); the reference ran on `:3211`.
