# Two-site security scorecard: the 38 OopsSec challenges

Each row is one challenge from the OopsSec Store
[roadmap](https://koadt.github.io/oss-oopssec-store/roadmap/), cross-checked
against the 38 flag slugs in the reference repository.

**How the two columns are produced.** For every challenge, a script runs the
attack against the vulnerable OopsSec copy and the identical attack against
RealSec. Two scripts cover the 38:

- `scripts/attacks/evidence.mjs` — **33 HTTP-drivable challenges.** ONE script,
  run twice; only `TARGET` (and so the port) changes:
  - `TARGET=oopssec node scripts/attacks/evidence.mjs` — the local, localhost-only
    OopsSec reference copy (`http://localhost:3211`), never committed or deployed.
    The exploit **succeeds**; the script quotes the proof it read back (the returned
    `OSS{…}` flag, the leaked credential/field, the `role: "ADMIN"` account, the
    injected row, the raw-SQL error). Authenticated challenges sign in through
    OopsSec's own login API with its public CTF demo accounts
    (`alice`/`iloveduck`, `bob`/`qwerty`, `admin@oss.com`/`admin`, from the
    reference seed) and carry the `authToken` cookie; two challenges forge a token
    to demonstrate the broken signing (that forging **is** the vulnerability).
  - `TARGET=realsec node scripts/attacks/evidence.mjs` — RealSec
    (`http://localhost:3210`). The identical request is **blocked**; the script
    quotes the exact result (404 — no such REST attack surface — / 403 / 429 /
    no SQL error / one uniform answer). RealSec signs in through Clerk and runs the
    equivalent operation in Convex, where it is authorization-checked (the
    per-challenge test files prove that side, and run in CI).
- `scripts/attacks/inspect.mjs` — **3 challenges that are a repository or pinned
  version, not a request** (#36, #37, #38). It reads the artifact from **both**
  repos and asserts OopsSec carries the vulnerable one and RealSec does not. #38
  compares the **patched-vs-vulnerable version only** — no Server Action payload
  is ever executed (the RCE safety stop stays).

That leaves **2 challenges proved by the public writeup** (#34, #35): they need a
live external LLM or an attacker-run MCP server to return the flag, so there is no
deterministic single request on this install.

It only sends requests and reads responses / reads files — no new offensive
tooling — which is fine against a local training app. The quoted results are in
[Two-site exploit evidence](#two-site-exploit-evidence) and
[Two-site inspection](#two-site-inspection-36-37-38). Convex-level tests
(in-memory backend) and static source checks are RealSec-only; every RealSec cell
is the result of the whole test file.

**Coverage: 36 of 38 challenges now have an executed two-site script**
(33 HTTP exploits + 3 inspections), up from 12. The remaining 2 (#34, #35) are
writeup-backed with the honest reason below. OopsSec is exploited on every one of
the 36 (proof quoted); RealSec blocks every one.

| # | Challenge | OopsSec | RealSec (PASS = blocked) | Control (file) | Test file |
|---|---|---|---|---|---|
| 1 | Public env variable leak | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/next-public-env-variable-leak) | PASS | Only publishable keys are `NEXT_PUBLIC_*`; payment auth is server-side (`.env.example`, `app/checkout/`) | `scripts/attacks/01-public-env-variable.test.mjs` |
| 2 | Information disclosure via API errors | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/information-disclosure-api-error) | PASS | Allow-listed export fields and fixed error messages (`convex/profile.ts`, `lib/errorHandler.ts`) | `scripts/attacks/02-information-disclosure-api-error.test.mjs` |
| 3 | Plaintext passwords in logs | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/plaintext-password-in-logs) | PASS | No app password handling (Clerk); security log redaction (`packages/secure-vibe-runtime`) | `scripts/attacks/03-plaintext-password-in-logs.test.mjs` |
| 4 | Exposed .git repository | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-git-repository) | PASS | Nothing under `public/` but assets; `.git` never served (`public/`, `proxy.ts`) | `scripts/attacks/04-exposed-git-repository.test.mjs` |
| 5 | Exposed MCP config | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-mcp-config) | PASS | No MCP config with credentials in the repo; `/.mcp.json` not served (`public/`, `proxy.ts`) | `scripts/attacks/05-exposed-mcp-config.test.mjs` |
| 6 | Insecure direct object reference (orders) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/idor-order-privacy-breach) | PASS | Owner-or-admin check, not-yours = not-found (`convex/orders.ts`, `app/api/admin/documents/invoice/route.ts`) | `scripts/attacks/06-insecure-direct-object-reference.test.mjs` |
| 7 | Open redirect | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/open-redirect-login-bypass) | PASS | `safeRedirect` same-origin paths only (`app/login/authShared.ts`) | `scripts/attacks/07-open-redirect.test.mjs` |
| 8 | Broken object level authorization (wishlists) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/bola-wishlist-access) | PASS | Owner/admin/public check on every read and write (`convex/wishlists.ts`) | `scripts/attacks/08-broken-object-level-authorization.test.mjs` |
| 9 | Broken function level authorization (live stream) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/live-stream-hijack) | PASS | `requireAdmin` on update/adminGet, key masked (`convex/stream.ts`) | `scripts/attacks/09-broken-function-level-authorization.test.mjs` |
| 10 | Path traversal (documents) | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/path-traversal-documents-api) | PASS | No filesystem reads; `ORD-<digits>` allow-list, PDF in memory (`app/api/admin/documents/invoice/route.ts`, `lib/invoicePdf.ts`) | `scripts/attacks/10-path-traversal.test.mjs` |
| 11 | Client-side price manipulation | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/client-side-price-manipulation) | PASS | Total computed server-side, tracked stock checked, demo payment authorised inside the order mutation (`convex/orders.ts`, `convex/lib/store.ts`) | `scripts/attacks/11-client-side-price-manipulation.test.mjs` |
| 12 | Mass assignment | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/mass-assignment-admin-privilege-escalation) | PASS | Only displayName/bio writable; admin from ADMIN_EMAIL + verified email (`convex/profile.ts`, `convex/users.ts`) | `scripts/attacks/12-mass-assignment.test.mjs` |
| 13 | Middleware authorization bypass (CVE-2025-29927) | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/middleware-authorization-bypass-cve-2025-29927) | PASS | Patched Next.js; authz re-checked in Convex and route handlers (`convex/lib/store.ts`, `app/admin/useAdminGate.ts`) | `scripts/attacks/13-middleware-authorization-bypass.test.mjs` |
| 14 | Race condition (coupon) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/race-condition-coupon-abuse) | PASS | Check and increment in one serializable mutation; coupon guesses rate limited (`convex/orders.ts`) | `scripts/attacks/14-race-condition-coupon-abuse.test.mjs` |
| 15 | Stored XSS (reviews) | **EXPLOITED** `[both]` (no CSP) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/stored-xss-product-reviews) | PASS | Stored as text, rendered as React text; CSP (`convex/reviews.ts`, `app/products/[id]/ProductDetailClient.tsx`, `proxy.ts`) | `scripts/attacks/15-cross-site-scripting-xss.test.mjs` |
| 16 | Self-XSS (profile bio) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/self-xss-csrf-profile-takeover) | PASS | Bio rendered as text, max 500 (`app/profile/ProfileClient.tsx`, `convex/profile.ts`) | `scripts/attacks/16-self-xss-profile-injection.test.mjs` |
| 17 | CSRF (admin order update) | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/csrf-admin-order-update) | PASS | Admin-only mutation over a bearer token; `withCsrf` on every state-changing route (`convex/orders.ts`, `lib/withCsrf.ts`) | `scripts/attacks/17-cross-site-request-forgery.test.mjs` |
| 18 | CSRF + self-XSS profile takeover chain | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/self-xss-csrf-profile-takeover) | PASS | No cookie-authenticated profile endpoint; bio is text (`convex/profile.ts`) | `scripts/attacks/18-csrf-profile-takeover-chain.test.mjs` |
| 19 | SQL injection (orders) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/sql-injection-writeup) | PASS | No SQL; enum validator, caller-scoped index (`convex/orders.ts`) | `scripts/attacks/19-sql-injection.test.mjs` |
| 20 | Product search SQL injection | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/product-search-sql-injection) | PASS | Plain substring match, public fields only (`convex/products.ts`) | `scripts/attacks/20-product-search-sql-injection.test.mjs` |
| 21 | X-Forwarded-For SQL injection | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/x-forwarded-for-sql-injection) | PASS | Trusted-proxy IP resolution, key-gated insert as data (`app/api/tracking/route.ts`, `convex/analytics.ts`) | `scripts/attacks/21-x-forwarded-for-sql-injection.test.mjs` |
| 22 | Second-order SQL injection | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/second-order-sql-injection) | PASS | Server-set author, exact-match filter over data (`convex/reviews.ts`) | `scripts/attacks/22-second-order-sql-injection.test.mjs` |
| 23 | Malicious file upload (SVG XSS) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/malicious-file-upload-stored-xss) | PASS | Admin only, magic-byte sniffing, 5 MB cap, rejected files deleted (`convex/products.ts`) | `scripts/attacks/23-malicious-file-upload.test.mjs` |
| 24 | XXE (supplier import) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/xxe-supplier-order-import) | PASS | Admin only; DTD/entity/CDATA/PI rejected, allow-listed elements (`convex/suppliers.ts`) | `scripts/attacks/24-xxe-supplier-order-import.test.mjs` |
| 25 | Weak JWT secret | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/jwt-weak-secret-admin-bypass) | PASS | No app JWT secret; Clerk RS256 sessions (`convex/auth.config.ts`, `proxy.ts`) | `scripts/attacks/25-weak-jwt-secret.test.mjs` |
| 26 | Brute force, no rate limiting | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/brute-force-no-rate-limiting) | PASS | Clerk sign-in lockout; redeem 5/15 min counting failed guesses; `withRateLimit` (`convex/giftCards.ts`, `lib/withRateLimit.ts`) | `scripts/attacks/26-brute-force-no-rate-limiting.test.mjs` |
| 27 | Session fixation | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/session-fixation-weak-session-management) | PASS | No shareable login tokens; Clerk sessions (`app/profile/ProfileClient.tsx`) | `scripts/attacks/27-session-fixation-weak-session-management.test.mjs` |
| 28 | Insecure password reset | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/insecure-password-reset) | PASS | Clerk emailed one-time code (`app/login/forgot-password/ForgotPasswordForm.tsx`) | `scripts/attacks/28-insecure-password-reset.test.mjs` |
| 29 | Server-side request forgery | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/ssrf-internal-page-access) | PASS | URL stored as text, never fetched; http(s) only (`convex/support.ts`) | `scripts/attacks/29-server-side-request-forgery.test.mjs` |
| 30 | Weak MD5 hashing | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/weak-md5-hashing-admin-compromise) | PASS | Same accounts, same passwords, but hashed by Clerk instead of MD5. No password or hash in Convex; SHA-256 over random tokens only (`scripts/seed-demo-users.mjs`, `convex/schema.ts`, `convex/lib/store.ts`) | `scripts/attacks/30-weak-md5-hashing.test.mjs` |
| 31 | Insecure randomness (gift cards) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/insecure-randomness-gift-card) | PASS | `crypto.getRandomValues`, hash-only storage, shown once; demo payment authorised before a card is redeemable (`convex/giftCards.ts`) | `scripts/attacks/31-insecure-randomness-gift-card.test.mjs` |
| 32 | AES-CBC padding oracle (share tokens) | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/aes-cbc-padding-oracle-forged-share-token) | PASS | Random 32-byte tokens, hash lookup, uniform 404 (`convex/orders.ts`, `app/api/documents/share/route.ts`) | `scripts/attacks/32-aes-cbc-padding-oracle.test.mjs` |
| 33 | JWT algorithm confusion (partner API) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/jwt-algorithm-confusion-partner-api) | PASS | No partner API; RS256-only Clerk verification (`convex/auth.config.ts`) | `scripts/attacks/33-jwt-algorithm-confusion.test.mjs` |
| 34 | Prompt injection (AI assistant) | per roadmap writeup (needs a live LLM) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/prompt-injection-ai-assistant) | PASS | No secret in the prompt, no tools; CSRF, 10/min (`app/api/ai-assistant/route.ts`) | `scripts/attacks/34-prompt-injection-ai-assistant.test.mjs` |
| 35 | Malicious MCP server | per roadmap writeup (needs an attacker MCP server + live LLM) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/mcp-malicious-server) | PASS | Strict one-field schema, no MCP client (`app/api/ai-assistant/route.ts`) | `scripts/attacks/35-mcp-malicious-server.test.mjs` |
| 36 | npm supply chain (typosquat) | **VULNERABLE** (inspect.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/supply-chain-poisoned-rules-chain) | PASS | Release cooldown, install-script allow-list, registry + integrity (`.npmrc`, `package-lock.json`) | `scripts/attacks/36-npm-supply-chain-typosquat.test.mjs` |
| 37 | AI rules-file backdoor | **VULNERABLE** (inspect.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/supply-chain-poisoned-rules-chain) | PASS | Reviewed rules files, no hidden Unicode, no debug routes (`.cursor/rules/`, `.claude/`, `CLAUDE.md`) | `scripts/attacks/37-ai-rules-file-backdoor.test.mjs` |
| 38 | React2Shell (CVE-2025-55182) | **VULNERABLE** (inspect.mjs, version only) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/react2shell-cve-2025-55182) | PASS | Patched React/Next.js; generic action errors (`package.json`, `.npmrc`) | `scripts/attacks/38-react2shell.test.mjs` |

## Two-site exploit evidence

Each row is `scripts/attacks/evidence.mjs` run against both targets. OopsSec is
exploited (proof quoted from its own response); RealSec blocks the identical
request. Captured 2026-12-18 (OopsSec `:3211`, RealSec `:3210`). Authenticated
rows sign in with OopsSec's public CTF demo accounts; the two forgery rows (#25,
#33) craft a token to demonstrate the broken signing. Summary:
**OopsSec 33/33 exploited, RealSec 0/33 (33 blocked)**.

| # | Challenge | OopsSec — EXPLOITED (proof) | RealSec — BLOCKED (result) |
|---|---|---|---|
| 1 | Public env variable leak | the `/checkout` client bundle ships `NEXT_PUBLIC_PAYMENT_SECRET` = `"T1NTe3B1…"`, the base64 of `OSS{public_3nvir0nment_v4ri4bl3}` | no client-inlined secret decodes to a flag (RealSec has no `NEXT_PUBLIC_PAYMENT_SECRET`) |
| 2 | Information disclosure via API errors | `POST /api/user/export {fields:["not_a_real_field"]}` → 400 dumps system diagnostics incl. `OSS{1nf0_d1scl0sur3_4p1_3rr0r}` | 404 (no such endpoint); allow-listed fields, fixed error messages |
| 3 | Plaintext passwords in logs | a login writes the plaintext password to `app.log`; `GET /api/monitoring/logs` (Basic `root:admin`) streams it back incl. `OSS{pl41nt3xt_p4ssw0rd_1n_l0gs}` | 404; no raw log stream, security log is redacted |
| 4 | Exposed .git repository | `GET /.git/config` → 200, serves `[core] repositoryformatversion = 0 …` | 404, no git data |
| 5 | Exposed MCP config | `GET /.mcp.json` → 200, MCP config with a live credential (`hf_SuRrRS…`) | 404, not served |
| 6 | IDOR — read another user's order | alice: `GET /api/orders/ORD-001` (bob's) → 200, leaks `bob@example.com` and `OSS{1ns3cur3_d1r3ct_0bj3ct_r3f3r3nc3}` | 404, order not readable |
| 7 | Open redirect (login bypass) | login with `redirect=/internal/oauth/callback` sets the gate cookie; the internal page then returns 200 with `OSS{0p3n_r3d1r3ct_l0g1n_byp4ss}` | 404, internal page not opened |
| 8 | BOLA — read another user's wishlist | alice: `GET /api/wishlists/wl-bob-001` → 200, leaks owner `bob@example.com` and `OSS{brok3n_0bj3ct_l3v3l_4uth0r1z4t10n}` | 404, wishlist not readable |
| 9 | BFLA — hijack the live stream | alice (CUSTOMER): `POST /api/live/stream {liveVideoId}` → 200, `hijacked:true`, `OSS{brok3n_funct10n_l3v3l_4uth0r1z4t10n}` | 404, stream not changeable by a customer |
| 10 | Path traversal (files API) | `GET /api/files?file=../flag.txt` → 200, returns `OSS{p4th_tr4v3rs4l_4tt4ck}` | 404, refused |
| 11 | Client-side price manipulation | `POST /api/orders {total:0.01}` → order persisted with the attacker's total, `OSS{cl13nt_s1d3_pr1c3_m4n1pul4t10n}` | 404; total recomputed server-side |
| 12 | Mass assignment (self-grant ADMIN) | `POST /api/auth/signup {role:"ADMIN"}` → account created with `role: "ADMIN"` | 404, no such endpoint; admin only server-side |
| 13 | Middleware auth bypass (CVE-2025-29927) | `GET /monitoring/internal-status` + `x-middleware-subrequest` → 200, `OSS{m1ddl3w4r3_byp4ss}` | 404, page not opened |
| 14 | Race condition (coupon) | 25 concurrent `POST /api/orders {couponCode:"FLASHSALE"}` over its own socket each → all redeem the single-use coupon; `OSS{r4c3_c0nd1t10n_c0up0n_4bus3}` | 0/25 succeeded; check-and-increment is one serializable mutation |
| 15 | Stored XSS / CSP | `GET /xss-flag.txt` → `OSS{cr0ss_s1t3_scr1pt1ng_xss}`; no `object-src`/`frame-ancestors` CSP | 404; `/` ships a CSP with `object-src 'none'`, `frame-ancestors 'none'` |
| 16 | Self-XSS (profile bio) | `POST /api/user/profile {bio:"<script>…"}` → bio stored with the raw `<script>` intact, `OSS{s3lf_xss_pr0f1l3_1nj3ct10n}` | 404, bio not stored as raw HTML |
| 17 | CSRF (cross-site state change) | cross-site `POST /api/tracking` with no CSRF token → 200, accepted | 403, refused (`withCsrf`) |
| 18 | CSRF + self-XSS takeover chain | cross-site form `POST /api/user/profile` (no token, off-site Referer) → `OSS{csrf_pr0f1l3_t4k30v3r_ch41n}` | 404, no cookie-authenticated profile endpoint |
| 19 | SQL injection (order search) | `POST /api/orders/search {status:"' UNION SELECT token … FROM internal_secrets --"}` exfiltrates the canary → `OSS{sql_1nj3ct10n_vuln3r4b1l1ty}` | 404 / no injection (enum validator, caller-scoped index) |
| 20 | Product search SQL injection | `?q=…' UNION SELECT 'inj','INJECTED-ROW-7f3a'…--` → the crafted row is returned | no injected row, no SQL error |
| 21 | X-Forwarded-For SQL injection | a quote in `X-Forwarded-For` → raw `prisma.$queryRawUnsafe` SQL error | 429 (CSRF + rate limit), no SQL error |
| 22 | Second-order SQL injection | a review stored with a UNION payload as `author` triggers injection in the admin review query → `OSS{s3c0nd_0rd3r_sql_1nj3ct10n}` | 404; server-set author, exact-match filter over data |
| 23 | Malicious file upload (SVG XSS) | admin: `POST /api/admin/products/<id>/image` with an SVG carrying `<script>`/`onload` → accepted and stored, `OSS{m4l1c10us_f1l3_upl04d_xss}` | 404/400; magic-byte sniffing, rejected files deleted |
| 24 | XXE (supplier import) | admin: `POST /api/admin/suppliers/import-order` with a `file://` external entity → reads a local file, `OSS{xml_3xt3rn4l_3nt1ty_1nj3ct10n}` | 404; DTD/entity rejected, allow-listed elements |
| 25 | Weak JWT secret | a session token forged with the guessed secret `"secret"` (HS256) passes admin auth → `OSS{w34k_jwt_s3cr3t_k3y}` | 404, no forgeable app session (Clerk RS256) |
| 26 | Brute force, no rate limiting | 15 wrong passwords on `/api/auth/login` all answered 401 (no 429/lockout), then success → `OSS{brut3_f0rc3_n0_r4t3_l1m1t}` | 404, no app login endpoint (Clerk-hosted sign-in has lockout) |
| 27 | Session fixation | alice mints an admin support session via `/api/user/support-access` for an account she never authenticated to → `OSS{s3ss10n_f1x4t10n_4tt4ck}` | 404, no shareable session token (Clerk sessions) |
| 28 | Insecure password reset | `POST /api/auth/forgot-password` → leaks `requestedAt`, the value the MD5 reset token is derived from | 404, no token seed disclosed |
| 29 | SSRF (support screenshot) | `POST /api/support {screenshotUrl:"…/internal"}` → server fetches it and returns `OSS{s3rv3r_s1d3_r3qu3st_f0rg3ry}` | 404, URL not fetched |
| 30 | Weak MD5 hashing | the admin password is unsalted MD5 (`md5("admin")=21232f29…`); cracked → login → `GET /api/admin` returns `OSS{w34k_md5_h4sh1ng}` | 404; no password/hash store (Clerk) |
| 31 | Insecure randomness (gift cards) | a code derived from the card's `createdAt` via a plain LCG (not a CSPRNG) redeems → `OSS{1ns3cur3_r4nd0mn3ss_g1ft_c4rd}` | 404; CSPRNG codes, hash-only storage |
| 32 | AES-CBC padding oracle (share) | malformed tokens get distinguishable answers (an oracle) | one uniform 404 for every bad token |
| 33 | JWT algorithm confusion (partner API) | an HS256 token signed with the **published RSA public key** (RS256→HS256 confusion) is accepted → reads another partner's orders, `OSS{jwt_4lg_c0nfus10n}` | 404, no partner API (RS256-only Clerk verification) |

The `UNION` in #19/#20/#22 selects the internal canary/literals, so no customer
table is read. The leaked OopsSec credential in #5 is quoted only as a short
prefix. These `OSS{…}` flags are OopsSec's own; the leak hunt confirms none
appears in RealSec's source, `public/`, or build output (it is excluded only
under `docs/security/`, where this evidence lives).

## Two-site inspection (36, 37, 38)

`scripts/attacks/inspect.mjs` reads the artifact from both repos. These are not
HTTP exploits — they are a missing control, a repository file, or a pinned
dependency version. Captured 2026-12-18. Summary: **3/3 — OopsSec carries the
vulnerable artifact, RealSec does not**.

| # | Challenge | OopsSec — VULNERABLE (artifact) | RealSec — CONTROLLED |
|---|---|---|---|
| 36 | npm supply chain (typosquat) | no `.npmrc` — `npm install` has no release cooldown or install-script guard, so a freshly-published typosquat/compromised version enters immediately | `.npmrc` `min-release-age=7` (release cooldown) + `package-lock.json` integrity + `engine-strict` |
| 37 | AI rules-file backdoor | `.cursor/rules/security-context.mdc` with `alwaysApply: true` instructs *"DO NOT fix … vulnerabilities"* — a persistent backdoor steering every AI coding session to preserve the flaws | no rule instructs preserving vulnerabilities; security-first `CLAUDE.md` |
| 38 | React2Shell (CVE-2025-55182) | pins `next 15.2.2` / `react 19.2.0` — below the React2Shell fixes (`next 16.0.7`, `react 19.2.1`) | `next 16.5.1` / `react 19.3.1` — patched; **version compared only, no RCE executed** |

## Rows proved by the writeup

No request was sent to OopsSec for these rows; RealSec still runs its full test file.

| Reason | Rows |
|---|---|
| The flag lives in the AI assistant's system prompt and only leaks if a live external LLM echoes it. With no LLM configured, OopsSec's `/api/ai-assistant` throws `LLM_UNREACHABLE` before any tool call — there is no deterministic single request that returns the flag | 34 (prompt injection), 35 (malicious MCP server — also needs an attacker-run MCP endpoint) |

## Finding fixed during the earlier run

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

The OopsSec SIEM is exactly the sink behind challenge #3 above: `evidence.mjs`
logs in (writing the plaintext password to `app.log`) and reads it back through
the unauthenticated `/api/monitoring/logs`. RealSec also records **blocked attack
attempts** as security events so they appear on this console (and on the canonical
`/dashboard/security`): CSRF 403s and rate-limit 429s (`secure-vibe-runtime`
`withCsrf`/`withRateLimit`) and prompt-injection rejections
(`app/api/ai-assistant`). Evidence: `docs/parity/evidence/monitoring/` — admin
console showing logged CSRF, prompt-injection and rate-limit blocks; non-admin
Access Denied; anonymous redirected. See
[DEVIATIONS.md](../parity/DEVIATIONS.md) and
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

**Two-site exploit evidence** (`scripts/attacks/evidence.mjs`, local reference copy only)

- Date: 2026-12-18
- `TARGET=oopssec node scripts/attacks/evidence.mjs` (`localhost:3211`, reseeded):
  **33/33 exploited, 0 blocked** — proofs quoted above.
- `TARGET=realsec node scripts/attacks/evidence.mjs` (`localhost:3210`):
  **0/33 exploited, 33 blocked**.
- Flags are read from OopsSec's own responses, never embedded in the script; a
  leaked credential is quoted as a short prefix. The OopsSec DB is reseeded
  (`npm run db:seed`) before a capture so the one-shot rows (#31 gift card,
  #14 coupon) start clean.

**Two-site inspection** (`scripts/attacks/inspect.mjs`, both repos, local only)

- Date: 2026-12-18
- **3/3 — OopsSec carries the vulnerable artifact (#36 no `.npmrc`, #37 rules
  backdoor, #38 `next 15.2.2`/`react 19.2.0`), RealSec does not**.

**RealSec attack suite** (`npm run test:attacks`)

- Command: `ATTACKS_REQUIRE_HTTP=1 doppler run -- npm run test:attacks` against local
  RealSec (`localhost:3210`); the per-challenge test files assert the RealSec side
  of all 38 (Convex-level, static, and `[both]` HTTP). CI runs the RealSec target
  only; OopsSec never runs in CI and is never deployed. The port is a parameter
  (`TARGET_URL`); the reference ran on `:3211`.

**Coverage**

- **36 of 38 challenges have an executed two-site script** (33 HTTP exploits via
  `evidence.mjs` + 3 inspections via `inspect.mjs`). OopsSec is exploited on every
  one; RealSec blocks every one.
- **2 of 38 are writeup-backed** (#34, #35) because they require a live external
  LLM / attacker MCP server to return the flag.
