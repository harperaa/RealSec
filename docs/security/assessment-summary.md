# Security assessment summary

`/security-assessment` (security-orchestrator agent), run `assessment_20261217_213822`, 2026-12-17.
Mode FRESH, headless. DeepSec skipped (not set up in this install); Semgrep, `npm audit`,
the audit gate, the Convex auth gate, a manual review of `convex/`, `app/api/`, `proxy.ts`,
`lib/`, the runtime package and the client components, dynamic checks against
`localhost:3210` only, input tracing and the post-quantum phase all ran.

The raw outputs (`security_context/`, `security_reports/`, `threat_modeling_output/`) are
gitignored, so they are not in this repository. The reporter could not write its Markdown
report files in this run; the findings tracker, metrics and priority list were written, and
this page is the record.

**Result: 0 critical, 0 high, 4 medium, 10 low, 5 info (19 findings).**
Semgrep ERROR scan: 0 findings. `npm audit` (production and full): 0 vulnerabilities.
Convex auth gate: 67 functions, 0 violations.

The scan also tested and refuted these threats: order IDOR, price or quantity tampering,
coupon and gift-card races, webhook spoofing, XSS through user text, open redirect, upload,
path traversal, XXE and SSRF.

## Medium and above

| ID | Severity | Finding | Status |
|---|---|---|---|
| RS-001 | Medium | The public reviews list showed the author's email (reviews fell back to it when there was no display name). | **Fixed** in `77d2d6d`: the author is the display name or "anonymous", never the email. Existing reviews were reseeded. Test: `scripts/attacks/15-cross-site-scripting-xss.test.mjs`. |
| RS-002 | Medium | Gift cards were issued with no payment, so two accounts could mint store credit. | **Fixed**: `giftCards.create` now authorises an explicit demo payment (`authorizeDemoPayment`, `convex/lib/store.ts`) for the card's amount and records it (`paidAt`); `redeem` refuses a card with no recorded payment. This is a demo store with no real payment provider — **real payment capture is out of scope** — so the demo step stands in for the provider call a production build would make. Test: `scripts/attacks/31-insecure-randomness-gift-card.test.mjs`. |
| RS-003 | Medium | The seeded one-use `FLASHSALE` coupon is public, and `previewCoupon` was an unthrottled query that told unknown, expired and used-up codes apart. | **Fixed** in `d8a6da0`: `previewCoupon` is now a mutation; each guess counts (10 per user per 10 minutes, shared with checkout) and every bad code gets the same answer. `FLASHSALE` stays in the dev seed on purpose: it is the one-use coupon the race-condition challenge (#14) and the checkout parity flow need, it gives 50% off an unpaid order once, and it is created only by the internal `seed` functions. Test: `scripts/attacks/14-race-condition-coupon-abuse.test.mjs`. |
| RS-004 | Medium | Checkout places orders with no payment capture and no stock check. | **Fixed (server-side integrity).** `orders.create` now: prices the cart on the server (no client total, already the case); checks and decrements tracked `stock` in the same serializable transaction, so concurrent checkouts cannot oversell; and authorises an explicit demo payment (`authorizeDemoPayment`) for the server total, recording `paidAt`. `orders.updateStatus` refuses to ship or deliver an order with no recorded payment. This is a demo store with no real payment provider — **real payment capture (a provider account, keys and a verified webhook) is out of scope** — so the demo step stands in for the provider call. No checkout UI or visible page changed. Tests: `scripts/attacks/11-client-side-price-manipulation.test.mjs`, and admin-only status (#09, #17). |

## Low and info (listed, not fixed)

| ID | Severity | Finding | Why it stays for now |
|---|---|---|---|
| RS-005 | Low | Off Vercel, the rate limiter trusts the rightmost `X-Forwarded-For` entry. | Template runtime package (`secure-vibe-runtime`); changing it needs a package release, which needs the owner's go-ahead. On Vercel the platform header is used, so a Vercel deployment is not affected. Off Vercel, run behind a proxy that sets the header. |
| RS-006 | Low | The anonymous AI assistant is an open LLM proxy; the blocklist is cosmetic. | Cost only: no SSRF or XSS, and it is CSRF-protected and limited to 10 requests per minute per IP. It points at a local Ollama by default. Requiring sign-in would change the OopsSec page flow. |
| RS-007 | Low | The AI assistant page shows the LLM host and model to every visitor. | The default is a localhost Ollama URL, which reveals nothing usable. Hide it in production if a remote LLM is configured. |
| RS-008 | Low | Anonymous support submissions share one rate-limit bucket (30 per hour). | Fails safe: a flood blocks other anonymous submissions but leaks nothing. A per-IP bucket or CAPTCHA needs a product decision. |
| RS-009 | Low | `visitorLogs` and `rateLimits` are never pruned. | Storage growth only; add prune crons before production. |
| RS-010 | Low | Order share links can't be revoked, and the token is in the URL. | Tokens are 256-bit random values stored only as SHA-256 hashes, expire after 30 days, give one uniform answer for any bad token, and only the order owner can mint them; the shared view omits email and street address. Revocation is a feature to add. |
| RS-011 | Low | A free-form display name lets users post as "Admin" or similar. | Impersonation risk only; reserving names is a product decision. |
| RS-012 | Low | `/admin` HTML is served to anonymous visitors. | Every admin query and mutation is gated in Convex (`requireAdmin*`), so the page shell carries no data. |
| RS-018 | Low | Cart and wishlist mutations are not rate limited. | Impact is limited to the caller's own account. |
| RS-019 | Low | A CSRF token is minted for a client-chosen `temp-session` cookie. | Template code; impact limited to anonymous low-value routes. |
| RS-013 | Info | The CSP keeps `unsafe-inline`; no `Referrer-Policy` or `Permissions-Policy`; `X-Powered-By` is sent. | Template headers (`proxy.ts`); tightening them is a template change. |
| RS-014 | Info | The template demo routes `/api/test-rate-limit` and `/api/example-protected` are reachable. | Template demos; test #26 uses the rate-limit route. |
| RS-015 | Info | A stale `braces` entry in `scripts/audit-allowlist.json`. | Template file. |
| RS-016 | Info | Public queries throw a configuration error when `ADMIN_EMAIL` is unset. | Fails closed. |
| RS-017 | Info | Older template CI jobs use mutable action tags. | Template jobs; the new `attacks` job pins every action to a commit SHA. |

## Post-quantum phase

9 of 10 TLS links negotiate hybrid post-quantum key exchange; only GitHub HTTPS is classical
(outside our control). No deployed site URL was set, so the site row was skipped.
