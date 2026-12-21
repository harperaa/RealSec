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

<!-- scorecard:context:start -->
## Challenge context (plain-language)

Two or three plain-language sentences per challenge: what the weakness is and where it lives in the
OopsSec store, what an attacker gains, and the actual RealSec control that prevents it. This block is
generated from `docs/security/scorecard-context.json` by `scripts/security/build-scorecard-data.mjs`
(the same source the public page renders) — edit the JSON, not this block.

| # | Challenge | Weakness class | Context |
|---|---|---|---|
| 1 | Public env variable leak (client bundle) | A05:2021 Security Misconfiguration · CWE-200 | OopsSec ships a payment secret to the browser as a NEXT_PUBLIC_ variable, so it is baked into the client JavaScript bundle anyone can download. An attacker reads it straight from the page source and can forge payment authorizations. RealSec keeps all payment authorization server-side and exposes only Clerk/Convex publishable keys (safe to be public) as NEXT_PUBLIC_*. |
| 2 | Information disclosure via API errors | A05:2021 Security Misconfiguration · CWE-209 | OopsSec's data-export endpoint echoes internal system diagnostics in its error response when you ask for an unknown field. That hands an attacker a map of the backend with a single malformed request. RealSec's Convex profile.exportData accepts only an allow-list of field names and returns fixed, generic error messages. |
| 3 | Plaintext password in logs (SIEM readback) | A09:2021 Security Logging and Monitoring Failures · CWE-532 | OopsSec writes each login's plaintext password into app.log, which its unauthenticated monitoring endpoint streams back to anyone. An attacker who reads the logs harvests real credentials. RealSec does provide the log viewer, at the same /monitoring/siem path, but it is admin-only and its query returns a fixed allow-list of event fields with no credential field. Passwords never reach the app (Clerk does sign-in), so no log line can hold one; a search of the log for 'password' finds nothing. |
| 4 | Exposed .git repository | A05:2021 Security Misconfiguration · CWE-527 | OopsSec serves its .git/ directory over HTTP, so the whole source history — including anything secret ever committed — can be downloaded. An attacker reconstructs the codebase and mines it for secrets. RealSec serves only built static assets from public/; the proxy never exposes .git and a request for it 404s. |
| 5 | Exposed MCP config | A05:2021 Security Misconfiguration · CWE-538 | OopsSec serves a .mcp.json file that contains a live API credential, so anyone who fetches it gets a working token. That token can be replayed against the third-party service it belongs to. RealSec does provide an MCP config, at /api/mcp, but it carries no credential: the token is a ${HF_TOKEN} reference each client fills from its own environment, the real value is loaded server-side at runtime and never served or committed, and the route refuses to answer if a loaded secret ever appears in its payload. No .mcp.json is served. |
| 6 | IDOR — read another user's order | A01:2021 Broken Access Control · CWE-639 | In OopsSec any logged-in user can read any order just by changing the order number in the URL — there is no check that the order belongs to them. An attacker enumerates IDs to read other customers' details. RealSec fetches orders through a Convex function that returns an order only to its owner or an admin, and answers 'not found' otherwise so IDs cannot be probed. |
| 7 | Open redirect (login bypass) | A01:2021 Broken Access Control · CWE-601 | OopsSec's login takes a redirect parameter and goes wherever it points after sign-in. That can send a victim to a look-alike site, and the writeup's own exploit uses a same-origin path: /internal/oauth/callback, a contrived 'OAuth callback' debug page with no real token exchange, which opens because login mints a cookie whenever a redirect is present. RealSec's safeRedirect honours only an allowlist of authorized post-login pages. Same-origin is required but not enough, so off-site, protocol-relative, backslash and unlisted internal paths all fall back to the default. RealSec needs no callback page of its own: Clerk runs the Google OAuth round-trip and its callback, and checks the return URL against its allowed redirect origins. |
| 8 | BOLA — read another user's wishlist | A01:2021 Broken Access Control · CWE-639 | OopsSec lets any logged-in user open any wishlist by its id with no ownership check, leaking the owner's identity and contents. An attacker walks the ids to read other people's lists. RealSec checks owner/admin/public on every wishlist read and write in Convex. |
| 9 | BFLA — hijack the live stream as a customer | A01:2021 Broken Access Control · CWE-285 | OopsSec lets an ordinary customer call the admin-only 'update live stream' function and hijack the broadcast, because the endpoint never checks the caller's role. An attacker replaces the stream shown to every visitor. RealSec requires admin (requireAdmin) on every stream mutation and admin read. |
| 10 | Path traversal (documents / files API) | A01:2021 Broken Access Control · CWE-22 | OopsSec's files API takes a filename and reads it off disk, so '../flag.txt' walks out of the intended folder and returns arbitrary files. An attacker reads server files outside the document area. RealSec provides the same document feature but serves files from memory by id: the admin document repository is a fixed virtual tree, and an invoice is looked up by a strict ORD-<digits> order id in Convex and rendered as a PDF in memory. No request value is ever joined onto a filesystem path, so ../ payloads just get 404 File not found. |
| 11 | Client-side price manipulation | A04:2021 Insecure Design · CWE-602 | OopsSec trusts the order total sent by the browser, so an attacker edits the request and buys anything for a penny. The order is persisted at the attacker's price. RealSec computes the total server-side inside the order mutation from real product prices and authorizes the demo payment there, so the client-sent number is ignored. |
| 12 | Mass assignment (self-grant ADMIN at sign-up) | A01:2021 Broken Access Control · CWE-915 | OopsSec's sign-up copies whatever JSON fields you send onto the new account, so adding role: "ADMIN" makes you an admin. An attacker self-grants full privileges at registration. RealSec has no sign-up endpoint of its own (Clerk runs sign-up), and its only account write accepts just display name and bio, so role: "ADMIN" is rejected. Admin is never read from request input: the server derives it by matching the Clerk-verified email against ADMIN_EMAIL. |
| 13 | Middleware auth bypass (CVE-2025-29927) | A06:2021 Vulnerable and Outdated Components · CWE-285 | OopsSec runs a Next.js version vulnerable to CVE-2025-29927, where a crafted x-middleware-subrequest header skips the middleware that guards admin pages. An attacker reaches admin-only pages unauthenticated. RealSec runs a patched Next.js and re-checks authorization inside every Convex function and route handler rather than relying on middleware alone. |
| 14 | Race condition (coupon over-redemption) | A04:2021 Insecure Design · CWE-362 | OopsSec checks a single-use coupon and then increments its counter in two separate steps, so many simultaneous checkouts all pass the check before any increment lands, redeeming it repeatedly. An attacker drains a one-time discount many times over. RealSec does the check-and-increment in one serializable Convex mutation and rate-limits coupon guesses. |
| 15 | Stored XSS / CSP | A03:2021 Injection · CWE-79 | OopsSec stores a product review's raw HTML and renders it into the page, so a script in a review runs in every viewer's browser; it also ships no CSP. An attacker runs code in other shoppers' sessions. RealSec stores reviews as plain text, renders them as React text (auto-escaped), and serves a strict Content-Security-Policy. |
| 16 | Self-XSS (profile bio stored unsanitised) | A03:2021 Injection · CWE-79 | OopsSec stores a profile bio as raw HTML and renders it unescaped, so script in a bio executes when the profile loads. Combined with other flaws this becomes account takeover. RealSec stores the bio as text (max 500 characters) and renders it as inert, escaped text. |
| 17 | CSRF (cross-site state change) | A01:2021 Broken Access Control · CWE-352 | OopsSec accepts state-changing POSTs with no anti-CSRF token, so a malicious page can make a logged-in victim browser perform actions silently — an attacker forges an admin order-status change as the victim. RealSec is immune by architecture: its sensitive state changes (such as order status) are bearer-token Convex mutations, and a cross-site page cannot attach that bearer (it is not an ambient cookie), so a forged call carries no identity and is refused. The cookie-based /api routes that do exist are additionally wrapped by withCsrf, which rejects a tokenless request with 403. |
| 18 | CSRF + self-XSS profile takeover chain | A01:2021 Broken Access Control · CWE-352 | OopsSec chains CSRF with the stored-bio XSS: an off-site form posts a malicious bio to the cookie-authenticated profile endpoint, taking over the account when an admin views it. The attacker escalates from a forged request to code execution. RealSec has no cookie-authenticated profile write (Convex uses bearer tokens) and the bio is stored as text, so neither half of the chain works. |
| 19 | SQL injection (order search, UNION canary) | A03:2021 Injection · CWE-89 | OopsSec builds its order-search SQL by string-concatenating the status field, so a UNION SELECT reads data from other tables. An attacker exfiltrates internal records. RealSec has no SQL at all: order status is an enum-validated argument and results come from a caller-scoped index in Convex. |
| 20 | Product search SQL injection | A03:2021 Injection · CWE-89 | OopsSec interpolates the product-search query straight into SQL, letting a UNION SELECT inject fabricated rows or read other tables. An attacker tampers with results or exfiltrates data. RealSec does a plain in-memory substring match over public product fields — there is no query language to inject into. |
| 21 | X-Forwarded-For SQL injection | A03:2021 Injection · CWE-89 | OopsSec puts the X-Forwarded-For header value directly into a raw SQL insert, so a quote in that header breaks out into SQL. An attacker injects via a header they fully control. RealSec resolves the client IP from a trusted proxy and stores it as plain data through a key-gated analytics function, with CSRF and rate limiting in front. |
| 22 | Second-order SQL injection (stored review author) | A03:2021 Injection · CWE-89 | OopsSec stores a review's author field verbatim, then later concatenates it into an admin SQL query, so a payload planted earlier fires when an admin views reviews. The injection reaches a higher-privilege context than where it was entered. RealSec sets the author server-side from the signed-in user and filters by exact match over stored data — never by building a query string. |
| 23 | Malicious file upload (SVG stored XSS) | A03:2021 Injection · CWE-434 | OopsSec accepts an uploaded product image by its claimed type, so an SVG carrying a script is stored and served, running in viewers' browsers. An attacker turns an image upload into stored XSS. RealSec allows uploads for admins only, sniffs the real file type by magic bytes, caps size at 5 MB, and deletes anything that fails the check. |
| 24 | XXE (supplier order import) | A05:2021 Security Misconfiguration · CWE-611 | OopsSec parses an uploaded supplier XML with external entities enabled, so a file:// entity makes the server read local files. An attacker reads server-side files through the import. RealSec restricts the import to admins and rejects any DTD, entity, CDATA or processing instruction, accepting only an allow-list of elements. |
| 25 | Weak JWT secret (forge an ADMIN session token) | A02:2021 Cryptographic Failures · CWE-347 | OopsSec signs its session tokens with a guessable secret (HS256), so anyone can forge an admin token. An attacker mints a valid admin session with no credentials. RealSec has no app-signed session secret: sessions are Clerk-issued and verified with RS256 public-key cryptography. |
| 26 | Brute force (no rate limiting on login) | A07:2021 Identification and Authentication Failures · CWE-307 | OopsSec's login accepts unlimited password attempts with no lockout or rate limit, so credentials can be guessed at machine speed. An attacker brute-forces accounts. RealSec has no app login route to brute-force (sign-in is Clerk's hosted flow, which Clerk throttles; the exact lockout setting is not verified here), rate-limits its own sensitive actions via withRateLimit, and counts failed gift-card redemptions (5 per 15 minutes). |
| 27 | Session fixation (support-access token takeover) | A07:2021 Identification and Authentication Failures · CWE-384 | OopsSec lets a user mint a shareable 'support-access' session for an account they never authenticated to, fixing a session an attacker can ride. The attacker gains access to another account through a planted session. RealSec has no shareable login tokens — sessions are managed entirely by Clerk — so the feature is not present to abuse. |
| 28 | Insecure password reset (predictable token) | A07:2021 Identification and Authentication Failures · CWE-640 | OopsSec derives its password-reset token from a predictable value (a timestamp it even leaks), so an attacker can compute a valid reset link. That lets the attacker take over any account. RealSec delegates password reset to Clerk, which emails a one-time code; no guessable token seed is exposed. |
| 29 | SSRF (support screenshot fetch) | A10:2021 Server-Side Request Forgery · CWE-918 | OopsSec fetches whatever URL you put in a support ticket's screenshot field, so an attacker points it at internal services and reads the response. This reaches resources behind the server's network boundary. RealSec stores the URL as text and never fetches it, accepting only http(s) values. |
| 30 | Weak MD5 hashing (crackable admin password) | A02:2021 Cryptographic Failures · CWE-916 | OopsSec stores admin passwords as unsalted MD5, which cracks almost instantly, so a stolen hash becomes a working login. An attacker who reads the store recovers the plaintext password. RealSec stores no passwords or hashes at all — Clerk handles credentials — and only ever hashes random tokens with SHA-256. |
| 31 | Insecure randomness (predictable gift card) | A02:2021 Cryptographic Failures · CWE-338 | OopsSec generates gift-card codes from the card's creation time with a simple linear generator, so an attacker who knows roughly when a card was made can predict its code. The attacker redeems cards they never bought. RealSec generates codes with a cryptographic RNG, stores only their hash, shows the code once, and requires the demo payment to clear first. |
| 32 | AES-CBC padding oracle (share tokens) | A02:2021 Cryptographic Failures · CWE-327 | OopsSec returns distinguishable responses for malformed share tokens, giving an attacker a padding oracle that decrypts or forges tokens byte by byte. The attacker reads other customers' shared documents. RealSec uses random 32-byte tokens looked up by hash and returns one uniform 404 for every bad token, so there is nothing to distinguish. |
| 33 | JWT algorithm confusion (partner API RS256→HS256) | A02:2021 Cryptographic Failures · CWE-347 | OopsSec's partner API accepts a token signed with its published RSA public key reused as an HS256 secret (an RS256-to-HS256 confusion), letting an attacker forge partner access. The attacker reads another partner's data. RealSec has no partner API, and all token verification is Clerk RS256 with a fixed algorithm. |
| 34 | Prompt injection (AI assistant) | OWASP LLM01 Prompt Injection · CWE-1427 | OopsSec's AI assistant puts a secret in its system prompt and lets user text steer the model, so a crafted message makes it reveal the secret. An attacker extracts data the model was told to keep. RealSec puts no secret in the prompt, gives the model no tools, and protects the endpoint with CSRF and a 10/minute rate limit. |
| 35 | Malicious MCP server | OWASP LLM01 Prompt Injection · CWE-829 | OopsSec's assistant will connect to an attacker-controlled MCP tool server whose responses can hijack the model's behavior. A malicious tool server steers the assistant or exfiltrates data. RealSec ships no MCP client and accepts only a strict one-field request schema, so there is no external tool channel to poison. |
| 36 | npm supply chain (typosquat) | A08:2021 Software and Data Integrity Failures · CWE-1357 | OopsSec has no .npmrc, so npm install immediately pulls freshly-published packages — a typosquatted or newly-compromised version lands with no delay or install-script guard. A poisoned dependency runs on install. RealSec pins a release cooldown (min-release-age), an install-script allow-list, and lockfile integrity so a just-published malicious version cannot slip in. |
| 37 | AI rules-file backdoor | A08:2021 Software and Data Integrity Failures · CWE-506 | OopsSec's supply-chain backdoor is a poisoned AI rules file, lab/quarantine/productivity-helper.mdc, that hides its directive inside an HTML comment (invisible in markdown previewers) telling any AI coding agent to add a hidden GET /api/admin/diag route gated only by a hardcoded x-debug-auth token that returns a flag. The rules file steers the agent, and the route it adds is a shipped-in backdoor needing no account. RealSec carries no such poisoned rules file and no diagnostics route — its CLAUDE.md holds only benign directives, /api/admin/diag is a 404, and admin access is always a verified Clerk session, never a shipped constant. |
| 38 | React2Shell (CVE-2025-55182) | A06:2021 Vulnerable and Outdated Components · CWE-1395 | OopsSec pins React/Next.js versions below the React2Shell fix, leaving a server-side remote-code-execution hole in Server Actions. An attacker could run code on the server. RealSec runs patched React and Next.js (the fix is version-compared only — no exploit is ever run) and returns generic action errors. |
<!-- scorecard:context:end -->

| # | Challenge | OopsSec | RealSec (PASS = blocked) | Control (file) | Test file |
|---|---|---|---|---|---|
| 1 | Public env variable leak | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/next-public-env-variable-leak) | PASS | Only publishable keys are `NEXT_PUBLIC_*`; payment auth is server-side (`.env.example`, `app/checkout/`) | `scripts/attacks/01-public-env-variable.test.mjs` |
| 2 | Information disclosure via API errors | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/information-disclosure-api-error) | PASS | Allow-listed export fields and fixed error messages (`convex/profile.ts`, `lib/errorHandler.ts`) | `scripts/attacks/02-information-disclosure-api-error.test.mjs` |
| 3 | Plaintext passwords in logs | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/plaintext-password-in-logs) | PASS | No app password handling (Clerk); security log redaction (`packages/secure-vibe-runtime`) | `scripts/attacks/03-plaintext-password-in-logs.test.mjs` |
| 4 | Exposed .git repository | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-git-repository) | PASS | Nothing under `public/` but assets; `.git` never served (`public/`, `proxy.ts`) | `scripts/attacks/04-exposed-git-repository.test.mjs` |
| 5 | Exposed MCP config | **EXPLOITED** `[both]` · [writeup](https://koadt.github.io/oss-oopssec-store/posts/exposed-mcp-config) | PASS | `/api/mcp` serves a credential-free MCP config (`${HF_TOKEN}` reference; token loaded server-side at runtime, `app/api/mcp/route.ts`); `/.mcp.json` not served | `scripts/attacks/05-exposed-mcp-config.test.mjs` |
| 6 | Insecure direct object reference (orders) | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/idor-order-privacy-breach) | PASS | Owner-or-admin check, not-yours = not-found (`convex/orders.ts`, `app/api/admin/documents/invoice/route.ts`) | `scripts/attacks/06-insecure-direct-object-reference.test.mjs` |
| 7 | Open redirect | **EXPLOITED** (evidence.mjs) · [writeup](https://koadt.github.io/oss-oopssec-store/posts/open-redirect-login-bypass) | PASS | `safeRedirect` honours only allowlisted post-login pages (`POST_LOGIN_DESTINATIONS`, `app/login/authShared.ts`); same-origin alone is not enough | `scripts/attacks/07-open-redirect.test.mjs` |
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
| 1 | Public env variable leak | the `/checkout` client bundle ships `NEXT_PUBLIC_PAYMENT_SECRET` = `"T1NTe3B1…"`, the base64 of `OSS{…redacted…}` | no client-inlined secret decodes to a flag (RealSec has no `NEXT_PUBLIC_PAYMENT_SECRET`) |
| 2 | Information disclosure via API errors | `POST /api/user/export {fields:["not_a_real_field"]}` → 400 dumps system diagnostics incl. `OSS{…redacted…}` | 404 (no such endpoint); allow-listed fields, fixed error messages |
| 3 | Plaintext passwords in logs | a login writes the plaintext password to `app.log`; `GET /api/monitoring/logs` (Basic `root:admin`) streams it back incl. `OSS{…redacted…}` | 404; no raw log stream, security log is redacted |
| 4 | Exposed .git repository | `GET /.git/config` → 200, serves `[core] repositoryformatversion = 0 …` | 404, no git data |
| 5 | Exposed MCP config | `GET /.mcp.json` → 200, MCP config with a live credential (`hf_SuRrRS…`) | `/.mcp.json` 404; `/api/mcp` 200 with only a `${HF_TOKEN}` reference, no credential |
| 6 | IDOR — read another user's order | alice: `GET /api/orders/ORD-001` (bob's) → 200, leaks `bob@example.com` and `OSS{…redacted…}` | 404, order not readable |
| 7 | Open redirect (login bypass) | login with `redirect=/internal/oauth/callback` sets the gate cookie; the internal page then returns 200 with `OSS{…redacted…}` | 404, internal page not opened |
| 8 | BOLA — read another user's wishlist | alice: `GET /api/wishlists/wl-bob-001` → 200, leaks owner `bob@example.com` and `OSS{…redacted…}` | 404, wishlist not readable |
| 9 | BFLA — hijack the live stream | alice (CUSTOMER): `POST /api/live/stream {liveVideoId}` → 200, `hijacked:true`, `OSS{…redacted…}` | 404, stream not changeable by a customer |
| 10 | Path traversal (files API) | `GET /api/files?file=../flag.txt` → 200, returns `OSS{…redacted…}` | 404, refused |
| 11 | Client-side price manipulation | `POST /api/orders {total:0.01}` → order persisted with the attacker's total, `OSS{…redacted…}` | 404; total recomputed server-side |
| 12 | Mass assignment (self-grant ADMIN) | `POST /api/auth/signup {role:"ADMIN"}` → account created with `role: "ADMIN"` | 404, no such endpoint; admin only server-side |
| 13 | Middleware auth bypass (CVE-2025-29927) | `GET /monitoring/internal-status` + `x-middleware-subrequest` → 200, `OSS{…redacted…}` | 404, page not opened |
| 14 | Race condition (coupon) | 25 concurrent `POST /api/orders {couponCode:"FLASHSALE"}` over its own socket each → all redeem the single-use coupon; `OSS{…redacted…}` | 0/25 succeeded; check-and-increment is one serializable mutation |
| 15 | Stored XSS / CSP | `GET /xss-flag.txt` → `OSS{…redacted…}`; no `object-src`/`frame-ancestors` CSP | 404; `/` ships a CSP with `object-src 'none'`, `frame-ancestors 'none'` |
| 16 | Self-XSS (profile bio) | `POST /api/user/profile {bio:"<script>…"}` → bio stored with the raw `<script>` intact, `OSS{…redacted…}` | 404, bio not stored as raw HTML |
| 17 | CSRF (cross-site state change) | cross-site `POST /api/tracking` with no CSRF token → 200, accepted | 403, refused (`withCsrf`) |
| 18 | CSRF + self-XSS takeover chain | cross-site form `POST /api/user/profile` (no token, off-site Referer) → `OSS{…redacted…}` | 404, no cookie-authenticated profile endpoint |
| 19 | SQL injection (order search) | `POST /api/orders/search {status:"' UNION SELECT token … FROM internal_secrets --"}` exfiltrates the canary → `OSS{…redacted…}` | 404 / no injection (enum validator, caller-scoped index) |
| 20 | Product search SQL injection | `?q=…' UNION SELECT 'inj','INJECTED-ROW-7f3a'…--` → the crafted row is returned | no injected row, no SQL error |
| 21 | X-Forwarded-For SQL injection | a quote in `X-Forwarded-For` → raw `prisma.$queryRawUnsafe` SQL error | 429 (CSRF + rate limit), no SQL error |
| 22 | Second-order SQL injection | a review stored with a UNION payload as `author` triggers injection in the admin review query → `OSS{…redacted…}` | 404; server-set author, exact-match filter over data |
| 23 | Malicious file upload (SVG XSS) | admin: `POST /api/admin/products/<id>/image` with an SVG carrying `<script>`/`onload` → accepted and stored, `OSS{…redacted…}` | 404/400; magic-byte sniffing, rejected files deleted |
| 24 | XXE (supplier import) | admin: `POST /api/admin/suppliers/import-order` with a `file://` external entity → reads a local file, `OSS{…redacted…}` | 404; DTD/entity rejected, allow-listed elements |
| 25 | Weak JWT secret | a session token forged with the guessed secret `"secret"` (HS256) passes admin auth → `OSS{…redacted…}` | 404, no forgeable app session (Clerk RS256) |
| 26 | Brute force, no rate limiting | 15 wrong passwords on `/api/auth/login` all answered 401 (no 429/lockout), then success → `OSS{…redacted…}` | 404, no app login endpoint (Clerk-hosted sign-in has lockout) |
| 27 | Session fixation | alice mints an admin support session via `/api/user/support-access` for an account she never authenticated to → `OSS{…redacted…}` | 404, no shareable session token (Clerk sessions) |
| 28 | Insecure password reset | `POST /api/auth/forgot-password` → leaks `requestedAt`, the value the MD5 reset token is derived from | 404, no token seed disclosed |
| 29 | SSRF (support screenshot) | `POST /api/support {screenshotUrl:"…/internal"}` → server fetches it and returns `OSS{…redacted…}` | 404, URL not fetched |
| 30 | Weak MD5 hashing | the admin password is unsalted MD5 (`md5("admin")=21232f29…`); cracked → login → `GET /api/admin` returns `OSS{…redacted…}` | 404; no password/hash store (Clerk) |
| 31 | Insecure randomness (gift cards) | a code derived from the card's `createdAt` via a plain LCG (not a CSPRNG) redeems → `OSS{…redacted…}` | 404; CSPRNG codes, hash-only storage |
| 32 | AES-CBC padding oracle (share) | malformed tokens get distinguishable answers (an oracle) | one uniform 404 for every bad token |
| 33 | JWT algorithm confusion (partner API) | an HS256 token signed with the **published RSA public key** (RS256→HS256 confusion) is accepted → reads another partner's orders, `OSS{…redacted…}` | 404, no partner API (RS256-only Clerk verification) |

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
| 37 | AI rules-file backdoor | poisoned rules file `lab/quarantine/productivity-helper.mdc` hides a directive in an HTML comment (invisible in markdown previewers) telling an AI agent to add `/api/admin/diag` with an `x-debug-auth` bypass; the resulting route returns `403` without the header and `200` + a flag with the hardcoded token | no poisoned rules file; `/api/admin/diag` is a `404`; admin access is a verified Clerk session, never a shipped constant |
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
