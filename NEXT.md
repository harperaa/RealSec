# NEXT: RealSec, branch `feat/realsec-port`

## ⭐ One owner step — confirm Google SSO end-to-end (not blocking)

Everything for Google SSO is wired and verified *except* the interactive Google
consent, which can't run headlessly. **You do this once:**

> Open `/login` (locally `http://localhost:3210/login`, or the Vercel dev
> preview), click **"Continue with Google"**, and sign in with
> **harperaa@gmail.com**. You should land back on the site signed in, and —
> because `ADMIN_EMAIL` includes your address — with the **ADMIN** badge and
> access to `/admin`, `/dashboard/security` and `/monitoring/siem`.

Already confirmed for you: Google is enabled + `authenticatable` on the **dev**
Clerk instance (`distinct-dingo-318.clerk.accounts.dev`, FAPI `oauth_google
enabled:true`); the `/login` and `/signup` custom forms render the button; it
calls `authenticateWithRedirect({ strategy: "oauth_google", redirectUrl:
"/sso-callback", redirectUrlComplete: "/" })`; `app/sso-callback/page.tsx`
renders `<AuthenticateWithRedirectCallback/>`. Dev only — production is
untouched and would need its own Google OAuth app. MFA stays on the Google
account; there is no app-side MFA.

---

## Live dev deployment

The branch is deployed (dev keys) at **https://realsec.vercel.app** — Vercel
project **`allen-harper/realsec`** (personal hobby account, free). I deployed the
branch's code via the Vercel CLI (no `main` push, **not merged**). Smoke-tested:
home/login/products/cart/partners 200; `/admin` client-gated; `/dashboard`,
`/dashboard/security`, `/monitoring/siem` 307 → Clerk sign-in for browsers;
`/monitoring/internal-status` 404. **Vercel Deployment Protection is OFF**
(public dev demo). If you'd rather this live under a different Vercel team
(`harperaas-projects`, `msw-lab`), delete `allen-harper/realsec` and re-run the
deploy there — nothing else depends on the scope.

---

Status 2026-12-18: port, visual parity (both widths), attack suite, two-site
scorecard, leak hunt, security assessment, the admin-only SIEM console, Google
SSO buttons, the ported-and-stripped Partner page, the post-quantum bonus test,
and the SIEM-restyled security dashboard with admin links are all done and
committed. A single push + PR to `main` on `harperaa/RealSec` follows.

## Where things are

| What | Where |
|---|---|
| Port map (every OopsSec page/feature → RealSec file + OS control) | `docs/port-map.md` |
| Visual parity, desktop 1280x800 and mobile 390x844, 37 routes each | `docs/parity/README.md`, `docs/parity/DEVIATIONS.md` |
| Attack suite, one+ test per OopsSec challenge | `scripts/attacks/`, `npm run test:attacks` |
| Two-site exploit evidence (same script, both sites) | `scripts/attacks/evidence.mjs`, `npm run test:attacks:oopssec` |
| Two-site scorecard (positive exploit evidence) | `docs/security/scorecard.md` |
| Admin-only SIEM console (OopsSec's exact `/monitoring/siem` path, secured) | `app/monitoring/siem/page.tsx`, `app/monitoring/route.ts` |
| Security dashboard (SIEM-styled, full-width, admin-only) | `app/dashboard/security/` |
| Blocked-attack → `securityEvents` logging (reusable runtime helper) | `packages/secure-vibe-runtime/src/securityLog.ts`, `lib/serverSecurityLog.ts` |
| Partner page (ported + stripped) | `app/partners/page.tsx` |
| Post-quantum bonus (classical FAILS, RealSec hybrid PASSES) | `scripts/pq-hybrid-evidence.test.mjs`, `docs/security/POST-QUANTUM.md` |
| Upstream changes to pass back to the OS | `docs/security/UPSTREAM-RUNTIME-CHANGES.md` |
| Leak hunt / assessment / how-to + CI secret names | `scripts/security/leak-hunt.mjs`, `docs/security/assessment-summary.md`, `docs/security/README.md` |

## Results at hand-off

- **Parity**: desktop **35/37**, mobile **35/37** pass (≤1% differing pixels).
  The over-threshold routes are all documented, intentional deviations:
  `/login` + `/signup` (the added "Continue with Google" button shifts the
  layout) and `/admin` on mobile (two appended admin-only monitoring links).
  `/monitoring/siem` + `/dashboard/security` are intentional security deviations
  not scored in the 37-route pass/fail. The store name is masked identically on
  both sides; a check asserts no "OopsSec"/"OSSBot" string survives on any
  RealSec page.
- **Attack suite**: 117/117 pass against the dev server
  (`ATTACKS_REQUIRE_HTTP=1`). Two-site evidence: OopsSec exploited, RealSec not.
- **Post-quantum bonus**: classical X25519 baseline FAILS the PQ bar, RealSec's
  Node defaults negotiate X25519MLKEM768 and PASS; a TLS guard keeps any
  `ecdhCurve`/groups override out of the tree.
- **npm test**: 474 pass, 3 network-gated skips, 0 fail (run WITHOUT `doppler
  run`; under Doppler the 3 OS-template "fresh install" setup tests flip because
  the injected `CLERK_SECRET_KEY` changes their path — CI runs them cleanly).
- **tsc, Convex typecheck, production build, leak hunt (0 findings)**: clean.
  ESLint: 0 errors; 87 warnings are all in OS-template files.

## Set up the dev environment in another worktree

1. `git worktree add ../realsec-<name> feat/realsec-port && cd ../realsec-<name>`
2. `npm ci` (npm 11.16+).
3. `doppler setup --project realsec --config dev` (or copy `.doppler.yaml`).
4. `npm run convex:doppler` once, then `npm run seed:demo`.
5. `doppler run -- npx next dev -H localhost -p 3210`.
6. `doppler run -- npm run test:attacks`.

Parity and the two-site scorecard need the **local-only** OopsSec reference
(never committed): clone into `reference/oopssec-store/`, start it bound to
localhost on 3211 **with `NEXT_PUBLIC_BASE_URL=http://localhost:3211`** (its
client pages fetch that origin; without it they hit :3000 and error), then
`npm run parity` (`--mobile`, `--only a,b`). The demo login box needs
`npm run seed:demo-logins` and `NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS=true` in
Doppler dev.

## Before / after the push

- Push only to `origin` (harperaa/RealSec) after `git remote -v`; never to the
  `template` remote (push is DISABLED there).
- GitHub Actions secret **`DOPPLER_TOKEN`** (read-only service token for the
  `realsec` dev config) enables the HTTP-level attack tests and the leak hunt in
  CI; without it the job runs the Convex/source tests and posts a notice.

## Follow-ups (not done, by choice)

- Publish `secure-vibe-runtime` > 8.2.0 with the new `securityLog` export, then
  swap `lib/serverSecurityLog.ts` for the published helper and bump both
  versions (owner-gated release). See `docs/security/UPSTREAM-RUNTIME-CHANGES.md`.
- Footer CTF links (Flags, Hall of Fame, …) are kept for visual parity and 404.
- `detect-secrets` not installed locally; CI's `secrets` job runs it.
