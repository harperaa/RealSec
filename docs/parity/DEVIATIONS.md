# Parity deviations

RealSec reproduces the OopsSec Store pixel for pixel wherever the original
is not itself the vulnerability. The differences below are deliberate. Each
one is either a vulnerability or CTF artefact that must not be copied, or a
consequence of running on Clerk/Convex instead of the original's hand-rolled
auth and SQLite.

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

## Deliberate differences

| Page / flow | OopsSec | RealSec | Why |
|---|---|---|---|
| `/login` | Box listing a demo customer email and password | No credential box | Hardcoded credentials are one of the things the brief forbids copying (and they feed the brute-force vulnerability) |
| Footer | `v2.26.1 · build 982676c` from a committed `HEAD_COMMIT` | `v<app version> · build <Vercel SHA or "local">` | OopsSec's build id comes from its exposed-`.git` setup |
| Footer CTF links (Flags, Player Dashboard, Hall of Fame, Partner API, News, Roadmap) | Live CTF pages | Same links; the pages are not ported, so they 404 | Kept for visual parity; the pages exist only for the CTF |
| `/gift-cards` after sending | "emailed to …" | "created for …" plus the code, shown once | RealSec sends no email; the code is generated with a CSPRNG and only its hash is stored, so the buyer gets it once to pass on |
| `/admin/documents` | Real `documents/` directory on disk; invoice files show sizes | Fixed virtual tree (readme + one invoice per order); invoice sizes blank | No filesystem reads (path traversal). PDFs are rendered in memory on request, so there is no size to list |
| Admin PDF viewer | `<iframe src="/api/files?file=…">` | `<iframe src="blob:…">` after an authenticated fetch | `X-Frame-Options: DENY` / `frame-ancestors 'none'` stay on every response; CSP `frame-src` gains `blob:` only |
| Login / signup / reset errors | Distinct "user not found" vs "wrong password" | One generic message; Clerk handles lockout and reset codes | Account enumeration and brute force |
| `/support/ai-assistant` | Accepts an `mcpServerUrl`; prompt embeds a secret code | Same UI; no MCP field accepted, no secret in the prompt | Prompt injection and malicious-MCP vulnerabilities |
| `/profile` bio hint | "Bio supports basic HTML formatting for rich text display." | "Your bio is displayed as plain text." | Self-XSS: the bio is rendered as text (within threshold: desktop 0.06%, mobile 0.21%) |
| `/profile` → Support Access tab | Generates / revokes a reusable support-login token | Same tab; the panel explains support never needs your session and links to `/support` | Session fixation: no shareable login token exists (the tab is kept so the tab bar wraps identically at 390px) |
| `/login/forgot-password` intro | "…send you a link to reset your password. Email delivery is simulated…" | "…send you a code to reset your password. Each emailed code works once and expires." | Reset is Clerk's emailed one-time code, not a predictable link; worded to the same line count (desktop 0.10%, mobile 0.42%) |
| `/admin/reviews` order | `createdAt desc` | `createdAt desc` (was creation time before the parity fix) | Same now; listed because the date column is volatile: both sides get fixed text, then a mask |

## Not ported (no RealSec route)

Flags, hints, hall of fame, player dashboard, `/vulnerabilities/*`,
`/.git`, `/.mcp.json`, the Hugging Face mirror, `/api/mcp`, admin
diagnostics, support access / support login, `/internal/*`,
`/monitoring/*`, the partner JWT/JWKS API and the news feed. Each exists
only to host a vulnerability or the CTF. See `docs/port-map.md`.
