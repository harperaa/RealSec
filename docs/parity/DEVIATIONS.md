# Parity deviations

RealSec reproduces the OopsSec Store pixel for pixel wherever the original
is not itself the vulnerability. The differences below are deliberate. Each
one is either a vulnerability or CTF artefact that must not be copied, or a
consequence of running on Clerk/Convex instead of the original's hand-rolled
auth and SQLite.

## Brand colour — RealSec blue vs OopsSec green (intentional visual deviation)

RealSec's brand/primary colour is **blue** (`--color-primary-*` = Tailwind blue,
`#2563eb`; `--color-secondary-*` = Tailwind indigo for gradient accents, in
`app/globals.css`), where upstream OopsSec is **green**. This is a deliberate
visual deviation so the two stores are unmistakable in side-by-side evidence:
**blue = RealSec, green = OopsSec**. The change is token-level — logo, nav,
buttons, links, focus rings and header/footer all read from `primary-*`/
`secondary-*`, so they turn blue without touching component markup. **Semantic
colours stay semantic:** on `/security/scorecard` green = pass/blocked/success and
red = failure are unchanged, and in-app success states (order-confirmed
checkmark, "profile saved" banner, SIEM "healthy" status) stay green because
green there means *success*, not *brand*. The RealSec brand blue was chosen not
to collide with the scorecard's sky/cyan "info" or indigo SIEM accents. OopsSec
(the local-only reference copy) keeps its green and is never changed. This
deviation is not scored in the 37-route parity pass/fail.

## Normalised before comparison (both sides)

`scripts/parity/run.mjs` applies the same treatment to both apps so the
diff measures layout, not volatile data:

- Floating CTF widgets (`div.fixed.bottom-6.right-6/left-6`: hints, flag
  checker, support banner) are removed, and the onboarding, anniversary and
  support-banner popups are pre-dismissed. They are CTF infrastructure and are
  not ported.
- The admin email is replaced with `parity.admin@example.com` and order
  numbers with `ORD-000`, because the two databases number orders differently.
- Volatile regions are painted over identically on both sides: the YouTube
  iframe, analytics tables, review dates, supplier rows.
- **Footer.** The whole `<footer>` is masked on both sides. Its build id always
  differed (OopsSec's exposed-`.git` SHA vs RealSec's version), and RealSec
  intentionally drops the unported CTF links for a Security Scorecard link, so
  the footer differs in content and height. It is volatile chrome, not the
  layout under test; the mask keeps that difference from inflating every route.
- **Store name.** The store is branded "RealSec" so the owner can tell the two
  sites apart at a glance (owner decision). This is an intended difference, so
  the name's own bounding boxes are masked identically on both sides before the
  diff — the header/footer wordmark and any heading that contains the store
  name — leaving the rest of every page to be compared. The mask is named per
  route in `scripts/parity/routes.mjs`.

## Deliberate differences

| Page / flow | OopsSec | RealSec | Why |
|---|---|---|---|
| `/login` demo box | Box listing a demo customer email and password | **Ported** — same box, same wording, same `alice@example.com` / `iloveduck` | Owner decision: the demo-credentials box is a demo feature, not the vulnerability. Gated behind `NEXT_PUBLIC_SHOW_DEMO_CREDENTIALS` (on for local and the dev preview, off by default so production hides it). The account is a seeded demo **customer**; the admin account is never shown. The only non-visual differences are server-side: sign-in is Clerk (hashed passwords, lockout), and to accept the exact breached demo password the **dev** Clerk instance has the HIBP check turned off (`scripts/clerk-dev-disable-hibp.mjs`); production keeps HIBP on. The four demo users also carry Clerk's per-user `bypass_client_trust` flag on the **dev** instance, so a new device gets no emailed code their addresses could never receive; every other user keeps Device Trust, and production keeps this on. See `docs/security/README.md`. |
| Footer | `v2.26.1 · build 982676c` from a committed `HEAD_COMMIT` | `v<app version> · build <Vercel SHA or "local">` | OopsSec's build id comes from its exposed-`.git` setup |
| Footer links | CTF links: Flags, Player Dashboard, Hall of Fame, News (all live CTF pages) | **Removed** — the dead CTF links are gone. The "Your progress" column becomes **"Security"** with a **Security Scorecard** link (`/security/scorecard`) plus Roadmap; Partner API stays (now resolves) | Flags / Player Dashboard / Hall of Fame / News were never ported (pure CTF — see "Not ported"), so those links only 404'd. Replaced with the public two-site Security Scorecard. The footer now legitimately differs site-wide (links **and** height), so `run.mjs` masks the `<footer>` on both sides — it is volatile chrome (the build id already differed) and not scored in the per-route pass/fail |
| Footer social + 4th column (release prep) | Social row had GitHub + DEV + Medium icons; a "Learn & community" column (TryHackMe room, Walkthroughs, Issues, Discussions) | **GitHub icon only**, pointing at this app's own repo `https://github.com/harperaa/RealSec` (DEV + Medium removed). The "Learn & community" column is **removed** and replaced in the same grid slot with an **"Insecure Reference"** column: one link **"OSS OopsSec Store"** to the upstream **public** repo `https://github.com/kOaDT/oss-oopssec-store`. "Attack surface" and "Security" columns are unchanged and stay in place. The blurb now reads "A more secure e-commerce application designed for modern web security training and educational purposes." | Owner decision for the public release. The social icon should point at RealSec's own repo, not upstream; the insecure reference is credited by a link to the upstream public repo only — never a running OopsSec instance, localhost, or any private oopssec repo. The in-app column links (Partner API → `/partners`, Admin → `/admin`) were verified to resolve (both are real pages; `/partners` is now marketing-only copy), so none were dropped. `GITHUB_REPO` in `lib/config.ts` still points at the upstream repo (cross-referenced by `/contact` and `/terms`); the RealSec repo URL is a footer-local constant |
| Changelog / License / Terms + attribution (release prep) | OopsSec content: footer Changelog/License linked the OopsSec repo; `/terms` was OopsSec's verbatim "this app ships real, exploitable vulnerabilities" copy; `/contact` linked the OopsSec repo; no root `LICENSE` | **Repointed to RealSec**: footer Changelog/License and the `/contact` repo/discussions/issues cards now point at `harperaa/RealSec`; a root **`LICENSE`** (MIT) is added that **preserves the upstream `kOaDT` copyright** and **adds RealSec's** (MIT compliance for a public derived repo). `/terms` is **rewritten for RealSec**: a more secure e-commerce demo for education (not a real shop; demo accounts/data only; don't enter real data), how it complements and differs from the credited OopsSec reference, a short store-features + security-controls list linking `/security/scorecard`, an acceptable-use section (public demo is **not** an open pentest target — run both locally from the repos to practise), MIT attribution + license pointer, and private security reporting via the RealSec repo's GitHub security advisories (no personal email). The only remaining upstream links are deliberate **credits** (footer "Insecure Reference", Terms attribution, scorecard writeup links). `GITHUB_REPO` in `lib/config.ts` still resolves to the upstream repo for those credits; `REALSEC_REPO` + `REALSEC_CHANGELOG_URL`/`REALSEC_LICENSE_URL`/`REALSEC_SECURITY_URL` are the RealSec targets. Unused upstream social/doc exports (`DEV_TO_URL`, `MEDIUM_URL`, `THM_ROOM_URL`, `GITHUB_DISCUSSIONS`) were removed. Guarded by `scripts/links.test.mjs` | Owner decision for the public release. `CHANGELOG.md` is this codebase's real history (the Secure Vibe Coding OS platform RealSec is built on), not OopsSec's, so it is kept as-is. The upstream OopsSec Store is MIT-licensed, so publishing a derived public repo is permitted provided the copyright notice + license text are retained |
| `/security/scorecard` (Security Scorecard) | No OopsSec counterpart | **New RealSec page**: a public, read-only table of all 38 challenges. 33 are executed as a **per-cell attack matrix** run against the REAL equivalent feature on BOTH stores; the remaining 5 are writeup/inspection rows. The 10 **access-control** rows (IDOR / missing-authz / role / ownership / admin-only: #6, 8, 9, 12, 13, 22, 23, 24, 27, 33) get a 4-cell matrix — (a) OopsSec rightful actor succeeds, (b) OopsSec non-privileged/anon actor ALSO succeeds (the vuln), (c) RealSec rightful actor succeeds on the real equivalent (**positive control**), (d) RealSec attacker/anon is refused by a control. Non-access-control executed rows run each site's real equivalent plus a RealSec positive control. RealSec sign-ins use **seeded Clerk dev demo accounts only** (owner/attacker/other-customer/admin `@example.com`) — no auth bypass in app code, no production keys, the owner's real account never used or shown. Every cell shows the exact request as copy-pasteable **curl** (method, URL, headers, full body), then the actual **HTTP output** (status line, relevant headers, body truncated with `…truncated`), then a screenshot of both sides (`public/security/scorecard/<nn>-<slot>.jpg`, 104 cells total). Convex/action equivalents are shown as the real HTTP curl (Convex endpoint + JSON args) with a one-line note. The **headline distinguishes** "blocked by a control" (25 rows) from "feature not present in RealSec" (2 rows: #27, #33 — never counted as blocked) and "no equivalent attack surface" (6 rows). The curl command is generated from the script's own request data (never hand-written) and redacted as aggressively as the output — cookies, bearer/Clerk/CSRF tokens, API keys, passwords → placeholders; demo emails may show, others masked; hosts shown as `$OOPSSEC`/`$REALSEC`, never a private address; no `OSS{`, hash, secret or local path in command, output, pixels, alt text or captions. Curl + output render as **escaped text in `<pre>` code blocks** (React text children, no `dangerouslySetInnerHTML`); CSP unchanged. RealSec SIEM look (dark `#0a0e17`, cyan mono), linked from the footer. Built from committed, redacted data (`docs/security/scorecard-data.json`) generated by `scripts/security/build-scorecard-data.mjs`; no `OSS{` flag or secret in the page or bundle | Makes the two-site security proof visible and replaces the removed CTF progress links. Intentional addition, not scored in the 37-route parity pass/fail. Cells captured by `scripts/parity/capture-scorecard-exploits.mjs`, redacted via the shared `scripts/security/redact-evidence.mjs` (fail-closed: refuses to write a leaking image), guarded by `scripts/scorecard-page.test.mjs` (matrix shape, no-`OSS{`/secret in curl **and** output, inert escaped rendering, every referenced image committed and flag-free) |
| `/gift-cards` after sending | "emailed to …" | "created for …" plus the code, shown once | RealSec sends no email; the code is generated with a CSPRNG and only its hash is stored, so the buyer gets it once to pass on |
| `/admin/documents` | Real `documents/` directory on disk; invoice files show sizes | Fixed virtual tree (readme + one invoice per order); invoice sizes blank | No filesystem reads (path traversal). PDFs are rendered in memory on request, so there is no size to list |
| Admin PDF viewer | `<iframe src="/api/files?file=…">` | `<iframe src="blob:…">` after an authenticated fetch | `X-Frame-Options: DENY` / `frame-ancestors 'none'` stay on every response; CSP `frame-src` gains `blob:` only |
| Login / signup / reset errors | Distinct "user not found" vs "wrong password" | One generic message; Clerk handles lockout and reset codes | Account enumeration and brute force |
| `/support/ai-assistant` + `/api/mcp` | Assistant accepts an `mcpServerUrl` and hands a request-supplied MCP server's tools to the model; the MCP server exposes a privileged `get_compliance_report` tool gated on an `X-MCP-Session` secret | Assistant takes a strict one-field `message` schema (no MCP URL, no tools); the app's own MCP server (`app/api/mcp/route.ts`) exposes only public, read-only tools — no privileged tool, no session secret | Prompt injection and malicious-MCP vulnerabilities |
| `/monitoring` + `/monitoring/siem` (SIEM console) | Unauthenticated: a fake login form accepting hardcoded `root`/`admin`, a forgeable `siem_session` cookie, and a logs API that streams the raw `logs/app.log` (leaking plaintext passwords) | Same path and SIEM look, **admin-only**: no login form, no hardcoded credentials, no raw log file. Access is decided server-side (`checkIsAdmin` → verified `ADMIN_EMAIL`) and re-checked by every Convex query; anonymous is redirected to sign-in by `proxy.ts`, signed-in non-admins get Access Denied. It shows structured `securityEvents` (blocked attack attempts the app's controls recorded), never secrets. This is an **intentional deviation**, not scored in the 37-route parity pass/fail; evidence in `docs/parity/evidence/monitoring/`. The canonical dashboard at `/dashboard/security` is kept and shows the same data. |
| `/dashboard/security` (security dashboard) | No OopsSec counterpart (Secure Vibe Coding OS-native page) | Restyled to the RealSec **SIEM look** (full-width, dark `#0a0e17`, cyan mono header, matching `/monitoring/siem`); the dashboard **left sidebar is intentionally removed** for this route (via `app/dashboard/layout.tsx`) so the console is full-width. All data and functionality are preserved: stat cards (Total / Critical / High / Medium / Low / Status), time-range + status + event-type filters, and the Recent Security Events feed. Admin-only; two links (Security Monitor → `/dashboard/security`, SIEM Console → `/monitoring/siem`) are appended to the bottom of the `/admin` panel's link grid in the existing card style. Evidence: `docs/parity/evidence/monitoring/05-dashboard-security-siem.png`, `06-admin-security-links.png`. |
| `/profile` bio hint | "Bio supports basic HTML formatting for rich text display." | "Your bio is displayed as plain text." | Self-XSS: the bio is rendered as text (within threshold: desktop 0.06%, mobile 0.21%) |
| `/profile` → Support Access tab | Generates / revokes a reusable support-login token | Same tab; the panel explains support never needs your session and links to `/support` | Session fixation: no shareable login token exists (the tab is kept so the tab bar wraps identically at 390px) |
| `/login/forgot-password` intro | "…send you a link to reset your password. Email delivery is simulated…" | "…send you a code to reset your password. Each emailed code works once and expires." | Reset is Clerk's emailed one-time code, not a predictable link; worded to the same line count (desktop 0.10%, mobile 0.42%) |
| `/admin/reviews` order | `createdAt desc` | `createdAt desc` (was creation time before the parity fix) | Same now; listed because the date column is volatile: both sides get fixed text, then a mask |

## Google SSO (development instance)

Google is enabled as a sign-in method on the **dev** Clerk instance (shared dev
credentials). The custom `/login` and `/signup` forms render a "Continue with
Google" / "Sign up with Google" button with an "or" divider that runs Clerk's
`oauth_google` flow via `authenticateWithRedirect` → `/sso-callback`
(`AuthenticateWithRedirectCallback`). On `/signup` the Google button sits above
the email/password fields; on `/login` the sign-in widget was reordered (owner
request) so the order top-to-bottom is demo-credentials box → Email → Password →
"Forgot password?" → **Sign In** → "or" divider → **Continue with Google** — the
Google button is last, after the Sign In button, and stays `type="button"` so
pressing Enter in the password field still submits the email/password flow.
OopsSec had **no** social login, so this is an intentional **branding/SSO
deviation**: `/login` and `/signup` gain the Google button and divider, which
shifts the form layout versus OopsSec. Both routes are therefore treated as
deviations, not scored in the 37-route pass/fail; the rest of each page still
matches. Email/password sign-in is unchanged, and admin is still granted
server-side by `ADMIN_EMAIL`, so Google sign-in as the owner lands as admin and
can open `/monitoring/siem`. No app-side MFA (any MFA stays on the Google
account). Evidence: `docs/parity/evidence/monitoring/04-login-google-button.png`.
Production needs its own Google OAuth app — see `docs/security/README.md`.

## Partner API (`/partners`) — ported-and-secured

OopsSec's `/partners` advertises a JWT partner API and publishes its RSA public
key, while the token verifier also accepts `HS256` keyed off that public key
(algorithm confusion) and authorizes solely on the token's `sub` claim (BOLA),
leaking another supplier's orders (including a flag). RealSec keeps the marketing
page's path and look and ships a hardened equivalent of the API. `GET
/api/partner/orders` authenticates with an opaque, SHA-256-hashed bearer key
(`convex/partners.ts`, `convex/schema.ts` `partnerApiKeys`): there is no JWT and
no `alg` to confuse, no published signing key, and the partner is the key row's
own `supplierId` — never a request value — so one partner can only read its own
orders (no BOLA). There is no `/.well-known/*` key material and no anonymous
sandbox-token minting; keys are issued out of band by an admin
(`partners.issueKey`), so the page keeps a "contact us for partner access"
placeholder instead of a public token button. Every auth failure is a uniform
401. The footer's "Partner API" link, previously a 404, now resolves. Evidence:
`docs/parity/evidence/partners/partners-secured.png`. This is an intentional
deviation, not scored in the 37-route parity pass/fail.

## Not ported (no RealSec route)

**Pure CTF-only (no legitimate page to port):** flags, hints, hall of fame,
player dashboard, `/vulnerabilities/*`, `/.git`, `/.mcp.json`, the Hugging
Face mirror, admin diagnostics, support access / support login,
`/internal/*` (SSRF / open-redirect probes gated only by a request header or
cookie), and the news feed (a hardcoded breach dump of emails + MD5 hashes).
Each exists only to host a vulnerability or the CTF. See `docs/port-map.md`.

**Ported-and-secured (legitimate page kept, vulnerable parts stripped):**
`/monitoring` + `/monitoring/siem` (see the row above) and the Partner API
(`/partners`, see the Partner section below). These keep the original's path
and look but enforce real auth and remove the sensitive/exploitable parts.
