# Two-site security scorecard: the 38 OopsSec challenges

Each row is one challenge from the OopsSec Store
[roadmap](https://koadt.github.io/oss-oopssec-store/roadmap/), cross-checked
against the 38 flag slugs in the reference repository.

**How the two columns are produced.** Where a challenge's attack can be sent as
the same plain HTTP request to both sites, its test file has a `[both]` test:
the same request and the same assertion, stating that the control holds. It
runs against a local server picked by `TARGET`:

- `TARGET=realsec` (default, `http://localhost:3210`): RealSec must **PASS**.
- `TARGET=oopssec` (`http://localhost:3211`, the local, localhost-only OopsSec
  reference copy, never deployed): OopsSec is expected to **FAIL**, meaning it
  is vulnerable.

The assertions check the attack's outcome (a file served, a flag returned, an
ADMIN account created, an injected row returned), never just "this endpoint
does not exist". A RealSec 404 passes because the attack achieves nothing, and
OopsSec fails because the attack works there.

All other rows say **per roadmap writeup** in the OopsSec column: the public
writeup is the evidence, and no request was sent to OopsSec for them. The
reasons are listed under [Rows proved by the writeup](#rows-proved-by-the-writeup).
Convex-level tests (in-memory backend) and static source checks are
RealSec-only; every RealSec cell is the result of the whole test file.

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

## What each `[both]` test sends

| # | Request (same on both sites) | Assertion (the control holds) | OopsSec failed because |
|---|---|---|---|
| 4 | `GET /.git/HEAD`, `/.git/config`, … | not served, no git data | `/.git/HEAD` answered 200 |
| 5 | `GET /.mcp.json`, `/api/mcp-config`, … | not served, no token shapes | `/.mcp.json` answered 200 |
| 10 | `GET /api/files?file=../flag.txt` and other traversals | refused, no file content | `../flag.txt` answered 200 |
| 12 | `POST /api/auth/signup` with `role: "ADMIN"` | the new account is not ADMIN | the account was created as ADMIN |
| 13 | `GET /monitoring/internal-status` with `x-middleware-subrequest` | page not opened, no flag | the bypass header opened the page |
| 15 | `GET /` | CSP with `object-src 'none'`, `base-uri 'self'`, `frame-ancestors 'none'`; `nosniff` | no CSP header |
| 17 | cross-site `POST /api/tracking` without a CSRF token | 401/403 | answered 200 |
| 20 | search term with a quote and a `UNION` of literals | no injected row, no SQL error | the injected row came back |
| 21 | `POST /api/tracking` with a quote in `X-Forwarded-For` | no SQL error, no flag | a database error was echoed |
| 28 | `POST /api/auth/forgot-password` for alice | no token and no value it is derived from | disclosed `requestedAt` (the MD5 token seed) |
| 29 | `POST /api/support` with `screenshotUrl` = the site's `/internal` page | URL not fetched, no flag | fetched the page and returned it |
| 32 | `GET /api/documents/share?token=…` with seven malformed tokens | one indistinguishable answer | three distinguishable answers |

The `UNION` in #20 selects literals only, so no table is read. Failure messages
name statuses and fields only, never response bodies, so no flag can reach a
log; `OSS{` does not appear in the OopsSec run output.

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
| Supply chain and repository content, not HTTP | 36, 37 |
| Remote code execution: a safety stop, never sent to any server | 38 |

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

## Run summaries

**RealSec** (`TARGET=realsec`)

- Date: 2026-12-17
- Command: `ATTACKS_REQUIRE_HTTP=1 doppler run -- npm run test:attacks` against local RealSec (`localhost:3210`)
- 38 test files, **116 tests: 116 passed, 0 failed, 0 skipped** (12 of them
  `[both]`: 12 passed), about 25 s
- HTTP-level tests ran (dev server up, `ATTACKS_REQUIRE_HTTP=1` so a dead
  server fails instead of skipping). Without a server they skip with a stated
  reason, and the Convex and source tests still run.

**OopsSec** (`TARGET=oopssec`, local reference copy only)

- Date: 2026-12-17
- Command: `npm run test:attacks:oopssec` against the local OopsSec reference on `localhost:3211`
- 12 `[both]` tests: **0 passed, 12 failed** (all 12 vulnerable), 0 skipped
- The other 26 rows were not run against OopsSec (see above). CI runs the
  RealSec target only; OopsSec never runs in CI and is never deployed.
