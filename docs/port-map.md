# RealSec port map

RealSec rebuilds the OopsSec Store (github.com/kOaDT/oss-oopssec-store) on
Secure Vibe Coding OS. The UI, copy and catalog are ported; the vulnerable
implementation is not. This file maps every OopsSec feature and every one of
its 38 documented vulnerabilities to the RealSec route/file that replaces it
and the control that removes the flaw.

Shared controls referenced below:

| Control | Where |
|---|---|
| Authentication (sessions, password hashing, reset, lockout) | Clerk (`@clerk/nextjs`), `proxy.ts` |
| Server-side authz helpers | `convex/lib/store.ts` (`requireUser`, `requireAdmin`, `requireUserQuery`, `requireAdminQuery`) |
| Admin role | `convex/security.ts` `isCurrentUserAdmin` (verified Clerk email equals `ADMIN_EMAIL`) |
| Per-user/IP rate limits inside Convex | `convex/lib/store.ts` `enforceRateLimit` (`rateLimits` table) |
| HTTP rate limits | `secure-vibe-runtime` `withRateLimit` |
| CSRF | `secure-vibe-runtime` `withCsrf` (single-use token from `/api/csrf`, `X-CSRF-Token`), `lib/csrfFetch.ts` |
| Security headers / CSP | `proxy.ts` |
| Generic errors | `ConvexError` with fixed user-facing strings (`fail()`), `lib/errors.ts` |
| Secrets | Doppler project `realsec`; no secrets in `NEXT_PUBLIC_*` |

## Features

| OopsSec feature | RealSec route / file | Controls |
|---|---|---|
| Homepage (hero, promo, product grids, features, newsletter) | `app/page.tsx`, `app/components/*` | Server-side `fetchQuery(api.products.list)` |
| Product detail + reviews | `app/products/[id]/`, `convex/products.ts`, `convex/reviews.ts` | Reviews rendered as React text; author taken from the session; 2000-char cap; 5/min rate limit |
| Product search | `app/products/search/`, `convex/products.ts` `search` | No SQL; bounded substring match (≤100 chars, ≤50 results) |
| Cart | `app/cart/`, `convex/cart.ts` | Owner-scoped; quantity bounded 1–99; rate limited |
| Checkout + coupons | `app/checkout/`, `convex/orders.ts` `create`, `previewCoupon` | Totals computed server-side from product prices; coupon use counted in the same serializable mutation |
| Order confirmation / detail | `app/order/`, `convex/orders.ts` `get` | Owner or admin only; uniform "not found" |
| My orders + status filter | `app/orders/search/`, `convex/orders.ts` `listMine` | Validated enum filter, owner-scoped index |
| Order share links | `ShareOrderButton`, `convex/orders.ts` `createShareLink` / `getShared` | 256-bit random token, only SHA-256 stored, 30-day expiry, uniform null, redacted public view |
| Admin document repository + invoice PDFs | `app/admin/documents/`, `app/api/admin/documents/invoice/route.ts`, `lib/invoicePdf.ts`, `convex/orders.ts` `invoiceData` | Fixed virtual tree (readme + one invoice per order); `ORD-<digits>` allow-list; Clerk session forwarded to Convex, admin re-checked; PDF rendered in memory (no disk path); rate limited |
| Public share view | `app/api/documents/share/route.ts` | Token format check, hashed lookup, uniform 404, rate limited |
| Wishlists | `app/wishlists/`, `convex/wishlists.ts` | Owner/admin/public-flag check on every read and write |
| Gift cards (buy + redeem) | `app/gift-cards/`, `app/checkout/redeem/`, `convex/giftCards.ts` | CSPRNG codes, only hashes stored, redeem rate limited, self-redeem blocked |
| Login / signup / password reset | `app/login/`, `app/signup/` (Clerk custom flows) | Clerk: bcrypt-class hashing, breach checks, lockout, verified email, same-origin redirects only |
| Profile (display name, bio, address, data export) | `app/profile/`, `convex/profile.ts` | Allow-listed fields, length limits, bio rendered as text, export of a fixed field list, no debug payload |
| Admin dashboard (orders, products, reviews, analytics, suppliers, stream) | `app/admin/**`, `convex/*` admin functions | `requireAdmin*` in every Convex function; UI gating is cosmetic only |
| Product image upload | admin products page, `convex/products.ts` `generateImageUploadUrl` / `setImage` | Admin only; magic-byte sniffing for JPEG/PNG/GIF/WebP; SVG sanitised to an inert image (`convex/productsNode.ts`); 5 MB cap; rendered via `<img>` |
| Supplier order import (XML) | admin suppliers page, `convex/suppliers.ts` | Non-resolving parser: DOCTYPE/entities/PIs rejected, 10 KB cap, fixed fields |
| Visitor analytics | `app/api/tracking/route.ts`, `convex/analytics.ts` | CSRF + rate limit; IP from `clientIp`; Convex write gated by server-only `SECURITY_LOG_KEY` |
| OopsSec Live (stream) | `app/live/`, `convex/stream.ts` | Admin-only update; stream key never returned in full |
| Support form | `app/support/`, `convex/support.ts` | Validated fields; screenshot URL stored as text, never fetched |
| AI support assistant | `app/api/ai-assistant/route.ts` | No secrets in the prompt, no tools, no user-supplied MCP servers (strict body schema), CSRF + 10/min rate limit, upstream timeout |
| About / contact / terms / 404 / error | `app/about/`, `app/contact/`, `app/terms/`, `app/not-found.tsx`, `app/error.tsx` | Static content; generic error page |

Not ported (they exist only to host a vulnerability or the CTF): flags,
hints, hall of fame, player dashboard, `/vulnerabilities`, `/.git`,
`/.mcp.json`, Hugging Face mirror, `/api/mcp`, admin diagnostics, support
access/support login, `/internal/*`, `/monitoring/*`, the partner JWKS/PEM endpoints, and
the news feed. The footer's CTF links are kept for visual parity and return
404.

## The 38 OopsSec vulnerabilities

| # | OopsSec vulnerability | RealSec route / file | Control that removes it |
|---|---|---|---|
| 1 | AES-CBC padding oracle (share links) | `convex/orders.ts` `createShareLink` / `getShared`, `app/api/documents/share/route.ts` | No encryption of identifiers: random 256-bit tokens, hashed at rest, one uniform "not found" for every failure |
| 2 | AI rules file backdoor | repo `.claude/`, `CLAUDE.md`, `AGENTS.md` | Only the OS's reviewed rule files; OopsSec's planted rule files were not copied |
| 3 | Broken function-level authz (live stream hijack) | `convex/stream.ts` `update`, `adminGet` | `requireAdmin` server-side; public query returns only the video id; key masked |
| 4 | Broken object-level authz (wishlists) | `convex/wishlists.ts` `get` | Owner/admin/public check; random Convex ids |
| 5 | Brute force, no rate limiting (login) | `app/login/` | Clerk attack protection (rate limits, lockout, bot protection) |
| 6 | Client-side price manipulation | `convex/orders.ts` `create` | Client sends no prices; total computed from the database |
| 7 | CSRF (admin order status) | `convex/orders.ts` `updateStatus` | Convex calls carry a bearer token over WebSocket (no ambient cookie); `requireAdmin`; Next API routes use `withCsrf` |
| 8 | Stored XSS (reviews via `innerHTML`) | `app/products/[id]/`, `convex/reviews.ts` | React text rendering only, no `innerHTML`/`dangerouslySetInnerHTML`; CSP |
| 9 | CSRF + self-XSS profile chain | `convex/profile.ts` `update`, `app/profile/` | Authenticated Convex mutation (no cookie auth, no form-encoded endpoint); bio rendered as text |
| 10 | Exposed `.git` repository | deployment | Vercel serves the build output only; no `.git` route |
| 11 | Exposed `.mcp.json` | repo / deployment | No MCP config with credentials; secrets only in Doppler |
| 12 | Information disclosure in API errors (export) | `convex/profile.ts` `exportData` | Fixed field list, generic validation errors, no debug block |
| 13 | IDOR (order detail) | `convex/orders.ts` `get`, `invoiceData` | Owner/admin only; null for everything else |
| 14 | Insecure password reset | `app/login/` (forgot password) | Clerk email-code reset |
| 15 | Insecure randomness (gift cards) | `convex/giftCards.ts` `create` | `crypto.getRandomValues`; codes hashed; code shown once to the buyer |
| 16 | JWT algorithm confusion (partner API) | `convex/partners.ts`, `app/api/partner/orders/route.ts` | Opaque hashed bearer keys (no JWT, no published key); partner scoped by the key’s own supplierId, never a request value; uniform 401 |
| 17 | Malicious file upload (SVG XSS) | `convex/products.ts` `setImage` | Admin only; magic-byte allow-list; SVG accepted only after allow-list sanitising (scripts, handlers and external references removed); served from Convex storage via `<img>` |
| 18 | Mass assignment (signup role) | `app/signup/`, `convex/security.ts` | Clerk signup takes no role; admin derived from verified `ADMIN_EMAIL` |
| 19 | Malicious MCP server (AI assistant) | `app/api/ai-assistant/route.ts`, `app/api/mcp/route.ts` | Assistant takes no MCP URL and wires no tools; the app’s own MCP server exposes only public read-only tools — no privileged tool, no session secret |
| 20 | Next.js middleware bypass (CVE-2025-29927) | `package.json` (Next 16), Convex authz | Patched Next.js; authorization enforced in Convex, not only in `proxy.ts` |
| 21 | npm typosquat | `package.json`, `.npmrc` | Only reviewed dependencies; `min-release-age`; `npm audit` in CI |
| 22 | Open redirect (login `redirect`) | `app/login/` | Only allowlisted post-login pages are followed (same-origin alone is not enough) |
| 23 | Path traversal (document API) | `app/admin/documents/`, `app/api/admin/documents/invoice/route.ts` | No filesystem reads at all: fixed virtual tree, `ORD-<digits>` allow-list, admin-only, PDFs rendered in memory |
| 24 | Plaintext passwords in logs | `app/login/` | Passwords go straight to Clerk; the app never receives or logs them; security logger redacts |
| 25 | Product search SQL injection | `convex/products.ts` `search` | No SQL; typed Convex query |
| 26 | Prompt injection (AI assistant) | `app/api/ai-assistant/route.ts` | No secrets in the system prompt; no privileged tools |
| 27 | Public env variable (`NEXT_PUBLIC_PAYMENT_SECRET`) | `app/checkout/` | No payment secret; only Clerk/Convex public keys in `NEXT_PUBLIC_*` |
| 28 | Race condition (coupon TOCTOU) | `convex/orders.ts` `create` | Check and increment in one serializable Convex mutation |
| 29 | React2Shell (CVE-2025-55182) | `package.json` | Patched React/Next versions |
| 30 | Second-order SQL injection (admin reviews) | `convex/reviews.ts` `adminList` | No SQL; exact-match index lookup |
| 31 | Self-XSS profile bio | `app/profile/` | Bio rendered as React text |
| 32 | SSRF (support screenshot URL) | `convex/support.ts` `submit` | URL validated as http(s) and stored as text; never fetched |
| 33 | Session fixation (support access tokens) | not ported | Support-access feature not ported; Clerk sessions rotate on sign-in |
| 34 | SQL injection (order status filter) | `convex/orders.ts` `listMine` | `v.union` enum validator; no SQL |
| 35 | Weak JWT secret | not applicable | Clerk-signed RS256 session tokens; no app-owned JWT secret |
| 36 | Weak MD5 password hashing | not applicable | Clerk stores and verifies passwords |
| 37 | X-Forwarded-For SQL injection (visitor tracking) | `app/api/tracking/route.ts`, `convex/analytics.ts` | IP parsed by `clientIp`, stored as data; no SQL; CSRF + rate limit |
| 38 | XXE (supplier order import) | `convex/suppliers.ts` | Non-resolving parser rejects DOCTYPE/entities |
