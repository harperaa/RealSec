# RealSec security scorecard: the 38 OopsSec challenges

Each row is one challenge from the OopsSec Store
[roadmap](https://koadt.github.io/oss-oopssec-store/roadmap/), cross-checked
against the 38 flag slugs in the reference repository. The OopsSec column cites
the public writeup; no exploit was run against OopsSec. The test file sends
that challenge's attack input to RealSec (an in-memory Convex backend, the
source, or the local server) and asserts the control blocks it.

Run with `doppler run -- npm run test:attacks` (RealSec dev server on
`http://localhost:3210` for the HTTP tests; see [README.md](README.md)).

| # | Challenge | OopsSec: known-vulnerable (writeup) | RealSec control (file) | Test file | RealSec: blocked |
|---|---|---|---|---|---|
| 1 | Public env variable leak | [writeup](https://koadt.github.io/oss-oopssec-store/posts/next-public-env-variable-leak) | Only publishable keys are `NEXT_PUBLIC_*`; payment auth is server-side (`.env.example`, `app/checkout/`) | `scripts/attacks/01-public-env-variable.test.mjs` | ✓ |
| 2 | Information disclosure via API errors | [writeup](https://koadt.github.io/oss-oopssec-store/posts/information-disclosure-api-error) | Allow-listed export fields and fixed error messages (`convex/profile.ts`, `lib/errorHandler.ts`) | `scripts/attacks/02-information-disclosure-api-error.test.mjs` | ✓ |
| 3 | Plaintext passwords in logs | [writeup](https://koadt.github.io/oss-oopssec-store/posts/plaintext-password-in-logs) | No app password handling (Clerk); security log redaction (`packages/secure-vibe-runtime`) | `scripts/attacks/03-plaintext-password-in-logs.test.mjs` | ✓ |
| 4 | Exposed .git repository | [writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-git-repository) | Nothing under `public/` but assets; `.git` never served (`public/`, `proxy.ts`) | `scripts/attacks/04-exposed-git-repository.test.mjs` | ✓ |
| 5 | Exposed MCP config | [writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-mcp-config) | No MCP config with credentials in the repo; `/.mcp.json` not served (`public/`, `proxy.ts`) | `scripts/attacks/05-exposed-mcp-config.test.mjs` | ✓ |
| 6 | Insecure direct object reference (orders) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/idor-order-privacy-breach) | Owner-or-admin check, not-yours = not-found (`convex/orders.ts`, `app/api/admin/documents/invoice/route.ts`) | `scripts/attacks/06-insecure-direct-object-reference.test.mjs` | ✓ |
| 7 | Open redirect | [writeup](https://koadt.github.io/oss-oopssec-store/posts/open-redirect-login-bypass) | `safeRedirect` same-origin paths only (`app/login/authShared.ts`) | `scripts/attacks/07-open-redirect.test.mjs` | ✓ |
| 8 | Broken object level authorization (wishlists) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/bola-wishlist-access) | Owner/admin/public check on every read and write (`convex/wishlists.ts`) | `scripts/attacks/08-broken-object-level-authorization.test.mjs` | ✓ |
| 9 | Broken function level authorization (live stream) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/live-stream-hijack) | `requireAdmin` on update/adminGet, key masked (`convex/stream.ts`) | `scripts/attacks/09-broken-function-level-authorization.test.mjs` | ✓ |
| 10 | Path traversal (documents) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/path-traversal-documents-api) | No filesystem reads; `ORD-<digits>` allow-list, PDF in memory (`app/api/admin/documents/invoice/route.ts`, `lib/invoicePdf.ts`) | `scripts/attacks/10-path-traversal.test.mjs` | ✓ |
| 11 | Client-side price manipulation | [writeup](https://koadt.github.io/oss-oopssec-store/posts/client-side-price-manipulation) | Total computed server-side; quantity validation (`convex/orders.ts`, `convex/cart.ts`) | `scripts/attacks/11-client-side-price-manipulation.test.mjs` | ✓ |
| 12 | Mass assignment | [writeup](https://koadt.github.io/oss-oopssec-store/posts/mass-assignment-admin-privilege-escalation) | Only displayName/bio writable; admin from ADMIN_EMAIL + verified email (`convex/profile.ts`, `convex/users.ts`) | `scripts/attacks/12-mass-assignment.test.mjs` | ✓ |
| 13 | Middleware authorization bypass (CVE-2025-29927) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/middleware-authorization-bypass-cve-2025-29927) | Patched Next.js; authz re-checked in Convex and route handlers (`convex/lib/store.ts`, `app/admin/useAdminGate.ts`) | `scripts/attacks/13-middleware-authorization-bypass.test.mjs` | ✓ |
| 14 | Race condition (coupon) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/race-condition-coupon-abuse) | Check and increment in one serializable mutation (`convex/orders.ts`) | `scripts/attacks/14-race-condition-coupon-abuse.test.mjs` | ✓ |
| 15 | Stored XSS (reviews) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/stored-xss-product-reviews) | Stored as text, rendered as React text; CSP (`convex/reviews.ts`, `app/products/[id]/ProductDetailClient.tsx`, `proxy.ts`) | `scripts/attacks/15-cross-site-scripting-xss.test.mjs` | ✓ |
| 16 | Self-XSS (profile bio) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/self-xss-csrf-profile-takeover) | Bio rendered as text, max 500 (`app/profile/ProfileClient.tsx`, `convex/profile.ts`) | `scripts/attacks/16-self-xss-profile-injection.test.mjs` | ✓ |
| 17 | CSRF (admin order update) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/csrf-admin-order-update) | Admin-only mutation over a bearer token; `withCsrf` on every state-changing route (`convex/orders.ts`, `lib/withCsrf.ts`) | `scripts/attacks/17-cross-site-request-forgery.test.mjs` | ✓ |
| 18 | CSRF + self-XSS profile takeover chain | [writeup](https://koadt.github.io/oss-oopssec-store/posts/self-xss-csrf-profile-takeover) | No cookie-authenticated profile endpoint; bio is text (`convex/profile.ts`) | `scripts/attacks/18-csrf-profile-takeover-chain.test.mjs` | ✓ |
| 19 | SQL injection (orders) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/sql-injection-writeup) | No SQL; enum validator, caller-scoped index (`convex/orders.ts`) | `scripts/attacks/19-sql-injection.test.mjs` | ✓ |
| 20 | Product search SQL injection | [writeup](https://koadt.github.io/oss-oopssec-store/posts/product-search-sql-injection) | Plain substring match, public fields only (`convex/products.ts`) | `scripts/attacks/20-product-search-sql-injection.test.mjs` | ✓ |
| 21 | X-Forwarded-For SQL injection | [writeup](https://koadt.github.io/oss-oopssec-store/posts/x-forwarded-for-sql-injection) | Trusted-proxy IP resolution, key-gated insert as data (`app/api/tracking/route.ts`, `convex/analytics.ts`) | `scripts/attacks/21-x-forwarded-for-sql-injection.test.mjs` | ✓ |
| 22 | Second-order SQL injection | [writeup](https://koadt.github.io/oss-oopssec-store/posts/second-order-sql-injection) | Server-set author, exact-match filter over data (`convex/reviews.ts`) | `scripts/attacks/22-second-order-sql-injection.test.mjs` | ✓ |
| 23 | Malicious file upload (SVG XSS) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/malicious-file-upload-stored-xss) | Admin only, magic-byte sniffing, 5 MB cap, rejected files deleted (`convex/products.ts`) | `scripts/attacks/23-malicious-file-upload.test.mjs` | ✓ |
| 24 | XXE (supplier import) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/xxe-supplier-order-import) | Admin only; DTD/entity/CDATA/PI rejected, allow-listed elements (`convex/suppliers.ts`) | `scripts/attacks/24-xxe-supplier-order-import.test.mjs` | ✓ |
| 25 | Weak JWT secret | [writeup](https://koadt.github.io/oss-oopssec-store/posts/jwt-weak-secret-admin-bypass) | No app JWT secret; Clerk RS256 sessions (`convex/auth.config.ts`, `proxy.ts`) | `scripts/attacks/25-weak-jwt-secret.test.mjs` | ✓ |
| 26 | Brute force, no rate limiting | [writeup](https://koadt.github.io/oss-oopssec-store/posts/brute-force-no-rate-limiting) | Clerk sign-in lockout; redeem 5/15 min counting failed guesses; `withRateLimit` (`convex/giftCards.ts`, `lib/withRateLimit.ts`) | `scripts/attacks/26-brute-force-no-rate-limiting.test.mjs` | ✓ (after fix aaac131) |
| 27 | Session fixation | [writeup](https://koadt.github.io/oss-oopssec-store/posts/session-fixation-weak-session-management) | No shareable login tokens; Clerk sessions (`app/profile/ProfileClient.tsx`) | `scripts/attacks/27-session-fixation-weak-session-management.test.mjs` | ✓ |
| 28 | Insecure password reset | [writeup](https://koadt.github.io/oss-oopssec-store/posts/insecure-password-reset) | Clerk emailed one-time code (`app/login/forgot-password/ForgotPasswordForm.tsx`) | `scripts/attacks/28-insecure-password-reset.test.mjs` | ✓ |
| 29 | Server-side request forgery | [writeup](https://koadt.github.io/oss-oopssec-store/posts/ssrf-internal-page-access) | URL stored as text, never fetched; http(s) only (`convex/support.ts`) | `scripts/attacks/29-server-side-request-forgery.test.mjs` | ✓ |
| 30 | Weak MD5 hashing | [writeup](https://koadt.github.io/oss-oopssec-store/posts/weak-md5-hashing-admin-compromise) | No stored passwords (Clerk); SHA-256 over random tokens only (`convex/schema.ts`, `convex/lib/store.ts`) | `scripts/attacks/30-weak-md5-hashing.test.mjs` | ✓ |
| 31 | Insecure randomness (gift cards) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/insecure-randomness-gift-card) | `crypto.getRandomValues`, hash-only storage, shown once (`convex/giftCards.ts`) | `scripts/attacks/31-insecure-randomness-gift-card.test.mjs` | ✓ |
| 32 | AES-CBC padding oracle (share tokens) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/aes-cbc-padding-oracle-forged-share-token) | Random 32-byte tokens, hash lookup, uniform 404 (`convex/orders.ts`, `app/api/documents/share/route.ts`) | `scripts/attacks/32-aes-cbc-padding-oracle.test.mjs` | ✓ |
| 33 | JWT algorithm confusion (partner API) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/jwt-algorithm-confusion-partner-api) | No partner API; RS256-only Clerk verification (`convex/auth.config.ts`) | `scripts/attacks/33-jwt-algorithm-confusion.test.mjs` | ✓ |
| 34 | Prompt injection (AI assistant) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/prompt-injection-ai-assistant) | No secret in the prompt, no tools; CSRF, 10/min (`app/api/ai-assistant/route.ts`) | `scripts/attacks/34-prompt-injection-ai-assistant.test.mjs` | ✓ |
| 35 | Malicious MCP server | [writeup](https://koadt.github.io/oss-oopssec-store/posts/mcp-malicious-server) | Strict one-field schema, no MCP client (`app/api/ai-assistant/route.ts`) | `scripts/attacks/35-mcp-malicious-server.test.mjs` | ✓ |
| 36 | npm supply chain (typosquat) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/supply-chain-poisoned-rules-chain) | Release cooldown, install-script allow-list, registry + integrity (`.npmrc`, `package-lock.json`) | `scripts/attacks/36-npm-supply-chain-typosquat.test.mjs` | ✓ |
| 37 | AI rules-file backdoor | [writeup](https://koadt.github.io/oss-oopssec-store/posts/supply-chain-poisoned-rules-chain) | Reviewed rules files, no hidden Unicode, no debug routes (`.cursor/rules/`, `.claude/`, `CLAUDE.md`) | `scripts/attacks/37-ai-rules-file-backdoor.test.mjs` | ✓ |
| 38 | React2Shell (CVE-2025-55182) | [writeup](https://koadt.github.io/oss-oopssec-store/posts/react2shell-cve-2025-55182) | Patched React/Next.js; generic action errors (`package.json`, `.npmrc`) | `scripts/attacks/38-react2shell.test.mjs` | ✓ |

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
`OSS{` in the source, the build output or the parity screenshots.

## Run summary

- Date: 2026-12-17
- Command: `doppler run -- npm run test:attacks` against local RealSec (`localhost:3210`)
- 38 test files, **105 tests: 105 passed, 0 failed, 0 skipped**, about 30 s
- HTTP-level tests ran (dev server up); without a server they skip with a
  stated reason and the Convex/source-level tests still run.
