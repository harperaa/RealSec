# RealSec security docs

| File | What it is |
|---|---|
| [scorecard.md](scorecard.md) | The 38 OopsSec challenges: writeup, RealSec control, test, result |
| [leak-hunt.md](leak-hunt.md) | Search for flags, secrets, internal URLs and stack traces in source, build output and responses |
| [assessment-summary.md](assessment-summary.md) | `/security-assessment` results for this branch and what was fixed |
| `SECURITY_ARCHITECTURE.md`, `OWASP_TOP_10_ASSESSMENT.md`, `AUDIT_LOGGING.md`, `POST-QUANTUM.md` | Secure Vibe Coding OS baseline docs |

## Demo users and the login box

`/login` shows a demo-credentials box (`alice@example.com` / `iloveduck`) gated
by `NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS` — on for local and the dev preview, off by
default so production hides it. These are throwaway **public** demo credentials
for demo data only.

`scripts/seed-demo-users.mjs` seeds the demo users (alice, bob, vis.bruta and an
admin) in the **development** Clerk instance with the same emails and passwords
OopsSec seeds, read from the local OopsSec reference clone at runtime (never
printed). Clerk stores and hashes the passwords; nothing in Convex holds a
password or a hash. Admin is granted only server-side from `ADMIN_EMAIL` + a
verified email, never a client-writable field. The script needs the gitignored
`reference/` clone and fails clearly without it, so it never runs in CI.

**Dev-only password policy.** OopsSec's demo passwords are deliberately weak and
appear in public breach lists, so Clerk's breached-password (HIBP) check rejects
them at sign-in. `scripts/clerk-dev-disable-hibp.mjs` turns HIBP **off on the
development instance only** (it refuses any non-`sk_test_` key). **Production must
keep HIBP on** — real sign-ups and sign-ins there go through the full strength and
breach checks.

**Dev-only Device Trust bypass for the demo users.** Clerk's Device Trust asks
for an emailed code on a sign-in from a new device (sign-in status
`needs_client_trust`). The demo addresses (`example.com`, `oss.com`) can never
receive that code, so the seed sets the per-user `bypass_client_trust` flag on
those four demo users only, in the development instance only. Every other user
keeps Device Trust, and **production keeps this on**. The Backend API has no
instance-wide Device Trust switch; the per-user flag is the narrower change
anyway. `scripts/clerk-dev-diagnose-signin.mjs` prints each demo user's
email-verification and bypass status (status fields only), and
`scripts/clerk-dev-signin-check.mjs` signs every demo user in through `/login`,
each in a fresh cookie-less browser, and fails on any code prompt.

## Google SSO (development instance)

Google is enabled as a sign-in method on the **development** Clerk instance
(`oauth_google`, verified via Clerk's environment API). Development Clerk
instances use Clerk's **shared Google OAuth credentials**, so no Google Cloud
OAuth client is needed for dev and there is nothing to paste.

Where it appears: RealSec's in-app `/login` and `/signup` custom
`useSignIn`/`useSignUp` forms render a "Continue with Google" button (above the
email/password fields) that calls `signIn.authenticateWithRedirect({ strategy:
"oauth_google", redirectUrl: "/sso-callback", redirectUrlComplete: … })`; the
`/sso-callback` route (`AuthenticateWithRedirectCallback`) completes the flow. It
is also available on Clerk's hosted sign-in page (the account portal protected
routes redirect to). Google returns a verified email, so signing in as
`harperaa@gmail.com` lands with **admin** access, granted server-side by
`ADMIN_EMAIL` exactly like email/password admin sign-in — which keeps working
unchanged. There is **no app-side MFA**: any MFA stays on the Google account.
Adding the button shifts `/login` and `/signup` layout versus OopsSec (which has
no social login), an intentional deviation recorded in
`docs/parity/DEVIATIONS.md`.

**Owner step to complete a real Google sign-in.** The headless tooling cannot
drive Google's consent screen, so verify it manually: in a fresh browser open
`/login`, click **Continue with Google**, and sign in as `harperaa@gmail.com`.
You should land signed in (admin) and be able to open `/monitoring/siem`. If the
button returns to `/login` with an error instead, the dev instance's Google
connection needs credentials: Clerk dashboard → **(dev instance) → User &
authentication → SSO connections → Google** → either keep "Use Clerk development
credentials" enabled, or paste a Google Cloud OAuth client ID + secret and add
the redirect URI Clerk shows there. No other app change is needed.

**Production needs its own Google OAuth app.** Clerk's shared development
credentials only work on `*.accounts.dev` dev instances and must not be used in
production. For a production instance, create a Google Cloud OAuth 2.0 client
(authorized redirect URI from the Clerk dashboard → **User & authentication →
Social connections → Google**) and paste its Client ID and secret there. The
deploy flow (`/deploy-to-prod`) does not configure Google automatically; it is a
one-time owner step in the Clerk dashboard. See `docs/parity/DEVIATIONS.md`.

## Attack suite

`scripts/attacks/NN-<challenge>.test.mjs`, one `node:test` file per OopsSec
roadmap challenge. Each file's header names the challenge, links its public
writeup and states the RealSec control. Shared helpers are in
`scripts/attacks/lib.mjs`; `register.mjs` + `ts-hooks.mjs` let Node import the
app's TypeScript directly (no extra dependency).

Three levels of test:

- **Convex**: the real Convex functions on an in-memory backend
  ([convex-test](https://www.npmjs.com/package/convex-test)) seeded with the
  catalogue, with signed-in identities built per test. No secrets needed.
- **Source**: static checks on the repo (no raw SQL, no `dangerouslySetInnerHTML`,
  `.npmrc` protections, rules files free of hidden Unicode…). No secrets needed.
- **HTTP**: requests to a running RealSec at `BASE_URL` (default
  `http://localhost:3210`, localhost only). Skipped with a stated reason when no
  server answers, unless `ATTACKS_REQUIRE_HTTP=1`, which turns a missing
  server into a failure.

Run locally:

```bash
npm run dev:doppler            # RealSec on :3210 (or: doppler run -- npx next dev -p 3210)
doppler run -- npm run test:attacks
```

Without the server, `npm run test:attacks` runs the 79 Convex/source tests and
skips the 26 HTTP tests. With it, all 105 run.

HTTP tests send a per-file `X-Forwarded-For` from TEST-NET-2 (198.51.100.0/24)
so one file does not spend another's per-IP rate-limit budget. That only works
on a server with no proxy in front: the runtime trusts the rightmost
`X-Forwarded-For` entry, which is correct behind Vercel or an appending proxy,
and is a deployment assumption, not something a production client can use
(on Vercel the platform header is used instead).

The OopsSec reference was never attacked: the tests cite the writeups, and
`scripts/attacks/lib.mjs` refuses any `BASE_URL` that is not localhost.

## CI

`.github/workflows/ci.yml`, job **attacks** (after `test`):

1. Always: `npm run test:attacks` without a server (Convex + source levels).
2. When secrets are readable: build, `next start` on localhost:3210, then
   `npm run test:attacks` with `ATTACKS_REQUIRE_HTTP=1`, then
   `scripts/security/leak-hunt.mjs --http`.
3. When they are not (no secret configured, Dependabot, PRs from forks): a
   `::notice` says the HTTP tests were skipped. Nothing is skipped silently.

### Secrets the job needs (names only)

| GitHub Actions secret | Why |
|---|---|
| `DOPPLER_TOKEN` | Read-only Doppler service token for the `realsec` project, `dev` config. The same secret the `build` job already uses. Doppler supplies everything below at run time. |

Values the app reads from Doppler during the HTTP run (never set them in GitHub
directly): `NEXT_PUBLIC_CONVEX_URL`, `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY`,
`NEXT_PUBLIC_CLERK_FRONTEND_API_URL`, `CLERK_SECRET_KEY` (must be a development
`sk_test_` key), `CLERK_JWT_ISSUER_DOMAIN`, `CSRF_SECRET`, `SESSION_SECRET`,
`SECURITY_LOG_KEY`, `ADMIN_EMAIL`.

The HTTP run talks to the **development** Convex deployment and Clerk instance:
it reads the public catalogue, gets 401/403/404 everywhere else, and may record
one page-view row through `/api/tracking`. Point `DOPPLER_TOKEN` at a dev or CI
config, never production.

## Leak hunt

```bash
doppler run -- node scripts/security/leak-hunt.mjs           # files only
BASE_URL=http://localhost:3212 doppler run -- node scripts/security/leak-hunt.mjs --http
```

Run `--http` against a production server (`next start`): the dev server's 404
payload carries framework module paths by design. Reviewed, expected hits are in
the script's `ALLOW` list with a reason each. See [leak-hunt.md](leak-hunt.md).
