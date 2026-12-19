# Proposal — log authorization denials to the RealSec SIEM

**Status: proposed, NOT implemented. Awaiting owner confirmation.** This document is the
change-size estimate the orchestrator asked for so the work is ready the moment the owner
says go. Nothing in this PR implements logging; until the owner confirms, scorecard rows
with no event continue to show "No security event recorded" honestly.

See the full per-row event table in
[scorecard-logging-gaps.md](./scorecard-logging-gaps.md) (generated): of the 33 executed
rows, **1** records an event today (#17 CSRF via `withCsrf`), and **9** are judged worth
logging. This proposal covers only those 9.

## Why logging is not already there (the architectural constraint)

The only runtime writers of `securityEvents` today are at the HTTP layer:
`withCsrf` (`csrf_validation_failed`), `withRateLimit` (`rate_limit_exceeded`), and
`/api/ai-assistant` (`prompt_injection_attempt`). The 9 worth-logging denials happen deeper,
inside Convex, where neither obvious emission point works:

- **Queries are side-effect-free** — `requireUserQuery` / `requireAdminQuery` in
  `convex/lib/store.ts` throw `Unauthorized` / `Forbidden`, and a query physically cannot
  write to `securityEvents`. (#6, #8, #22, #23, #25, #30)
- **Denying mutations roll back** — `requireUser` / `requireAdmin` throw a `ConvexError`,
  which rolls the whole transaction back. A log written inside the mutation rolls back with
  it, and `ctx.scheduler.runAfter(...)` scheduled inside that mutation is rolled back too,
  so neither survives. (#9, #24, #26)

The reliable place to record these is therefore **outside the Convex function** — the same
HTTP / action boundary that already observes the thrown `Unauthorized` / `Forbidden` error
and where `withCsrf` and `withRateLimit` already write events.

## The 9 enforcing functions (owner-scoped and role-scoped)

| Row | Attack | Enforcing function | Guard | Kind |
|----|--------|--------------------|-------|------|
| #6  | IDOR — read another user's order | `orders.get` (and the adjacent `orders.invoiceData`, `orders.getShared`) | owner-or-admin check after `requireUserQuery` | query |
| #8  | BOLA — read another user's wishlist | `wishlists.get` | owner-or-admin check after `requireUserQuery` | query |
| #9  | BFLA — hijack the live stream | `stream.update` | `requireAdmin` | mutation |
| #22 | Second-order SQLi (stored review author) | `reviews.adminList` | `requireAdminQuery` | query |
| #23 | Malicious file upload (admin product surface) | `products.adminList` / `products.generateImageUploadUrl` | `requireAdminQuery` / `requireAdmin` | query / mutation |
| #24 | XXE (supplier order import) | `suppliers.importOrder` | `requireAdmin` | mutation |
| #25 | Weak JWT (forge an ADMIN session) | the admin read the forged token targets (`orders.adminList` / `products.adminList`) | `requireAdminQuery` | query |
| #26 | Brute force (rate-limited redeem path) | `giftCards.redeem` | `withRateLimit` + `requireUser` | mutation |
| #30 | Weak MD5 (forge/guess an admin credential) | the admin read the forged credential targets | `requireAdminQuery` | query |

Nine rows, but every denial funnels through **four central guards** in
`convex/lib/store.ts` (`requireUserQuery`, `requireUser`, `requireAdminQuery`,
`requireAdmin`) plus the owner-equality checks in `orders.ts` / `wishlists.ts`. #26 already
trips `withRateLimit`, which logs today; it is listed because the *credential-stuffing*
signal (repeated `Unauthorized`) is distinct from the rate-limit trip.

## Proposed change

Add one new event type, `authorization_denied`, emitted at the HTTP / action boundary
(never inside the Convex function):

1. **`convex/lib/store.ts`** — have `fail()` throw a `ConvexError` carrying a small,
   structured, **non-sensitive** `data` object `{ code: "unauthorized" | "forbidden",
   fn: "<module.function>" }` instead of a bare string. (`fail` is the single throw site for
   all four guards, so this is one edit, and the UI already reads `error.data`.)
2. **One emission helper** at the boundary that already catches these errors (the Convex
   `httpAction` wrapper / the Next.js route proxy that calls these functions): on a caught
   `authorization_denied` `ConvexError`, call the existing `securityLogger` to write an
   event with `{ eventType: "authorization_denied", severity: "warning", actor:
   <clerkUserId|anon>, endpoint: <fn>, outcome: "denied" }` — **no order ids, no payload,
   no query args**.
3. **Rate-aware** — dedupe per `(actor, fn)` within a short window (reuse the existing
   per-actor counter the rate limiter already maintains) so a scripted probe produces one
   event per window, not thousands.

### Size

- **Source files touched: 3** — `convex/lib/store.ts` (the `fail()` shape, ~5 lines),
  the boundary wrapper (~1 new 20–30 line helper), and the `securityEvents` event-type
  union / `securityLogger` to admit `authorization_denied` (~3 lines + the runtime package
  shim). No change to the 9 business functions themselves — they already throw through the
  guards.
- **New event type: 1** (`authorization_denied`).
- **Net ≈ 60–90 lines**, one focused commit.

### Test plan

- **Unit (generator/schema):** `authorization_denied` is a valid `securityEvents` type and
  carries no sensitive fields (extend the existing redaction/shape tests).
- **Convex behaviour:** signed in as the seeded demo attacker (`mallory@example.com`),
  calling `orders.get` on `alice@example.com`'s order, `wishlists.get` cross-user, and
  `stream.update` / `suppliers.importOrder` as a non-admin each produce exactly one
  `authorization_denied` event with the right actor, `fn`, and `outcome: "denied"` — and
  **no** order id / payload in the event.
- **Positive control:** the rightful owner / an admin performing the same action produces
  **no** `authorization_denied` event (the control still works, denials only).
- **Rate-aware:** N rapid denials from one actor produce one event per window, not N.
- **Rollback safety:** the mutation rows (#9, #24) still roll their transaction back (no
  partial write) *and* the event is recorded — proving emission is outside the transaction.
- **Scorecard regen:** after implementation, `build-scorecard-data.mjs` picks up the new
  events, and the 9 rows flip from "No security event recorded" to a rendered SIEM entry;
  `siemShown` rises from 1 to 10. The attack tests for these rows gain an assertion that the
  event was written.

### Guardrails for the implementing commit

Separate, named commit in this PR (`feat: log authorization denials to the SIEM`), tests
included, CI green, redaction fail-closed (no actor email, no order id, no payload — only
clerk id / `anon`, the function name, and the outcome). Not merged, not redeployed.
