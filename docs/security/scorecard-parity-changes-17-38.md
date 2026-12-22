# Scorecard rows 17–38 — parity change spec

What must change so each row's **left column shows OopsSec actually being exploited
per its writeup** (steps, verbiage, curl, matching screenshots) and the **right column
shows RealSec refusing the *same* attack** with equivalent curls (Convex/`/api` instead
of OopsSec REST) — in parity, step for step.

- **Scope:** rows 17–38, both stores, every cell.
- **Sources:** the 21 public writeups at `koadt.github.io/oss-oopssec-store/posts/*`,
  `docs/security/scorecard-data.json` (live `main`), all 134 images in
  `public/security/scorecard/`, and `scripts/parity/capture-scorecard-exploits.mjs`.
- **Verified by viewing images**, not inferred. Overlaps with and supersedes the
  findings-only `docs/security/scorecard-audit-17-38.md`; this doc adds the *fix* per cell.

---

## Live verification (2026-12-21)

Confirmed against the running stores, not just the screenshots:

- **OopsSec exploits genuinely land.** Signed in as `alice@example.com`/`iloveduck`
  on `localhost:3211`, the row-19 order-search UNION payload returns the real canary **and
  flag** (`OSS{sql_1nj3ct10n_vuln3r4b1l1ty}`). The left column's dead pages are therefore a
  **capture-session artifact, not an OopsSec limitation** — the bug is real and reproducible.
- **The "Access Denied / An error occurred while fetching data" admin pages are STALE
  images, not a harness bug.** Re-running the exact capture flow now (headless login as
  `parity.scoreadmin`, which *is* `ADMIN` in the live reference DB) loads `/admin` fully —
  Admin Panel, order table, flag toast — and an in-page `fetch('/api/orders')` returns 200.
  The committed `30-oss-attack-3.jpg` etc. were captured in an earlier run **before the
  sqlite admin-promotion in `ossLogin` took effect**, so the account was still a CUSTOMER and
  the data fetch 403'd. **Fix for rows 17 / 23 / 30 (and likely the "Failed to fetch" on
  19 / 20 / 24 / 31): re-run the capture** — no code change needed for the page shot itself.
- **Caveat:** a re-run fixes stale page shots but **not** the genuine logic/text/curl bugs
  below (scripted panels, wrong-surface RealSec curls, filler-token "success" in 32, trigger-
  before-store in 22, false text in 37 R, login-page password leaks). Those need edits to
  `scorecard-data.json` + `capture-scorecard-exploits.mjs`, then a re-run.
- **Both stores share the same seeded demo accounts.** OopsSec seeds
  (`oopssec-store-lab/prisma/seed.ts`) and RealSec seeds the *same emails/passwords* into its
  DEV Clerk instance (`scripts/seed-demo-users.mjs`): `alice@example.com`/`iloveduck`
  (owner), `bob@example.com`/`qwerty`, `admin@oss.com`/`admin` (OopsSec) ↔ `admin@example.com`
  (RealSec, admin via `ADMIN_EMAIL`), plus `mallory` as the RealSec attacker. Every recapture
  below can be driven as a **real signed-in session on both sides** — the parity actors
  already exist; the harness simply isn't using them for the page shots.

## The core problem (why there is no parity today)

The **left (OopsSec = vulnerable) column almost never shows OopsSec being exploited.**
Three failure modes repeat:

1. **Dead OopsSec pages.** The page shot renders the frame but the data call fails:
   `Failed to fetch` / `Access Denied — An error occurred while fetching data`, *even
   though the cell's own curl returned HTTP 200*. Seen in rows **17, 19, 20, 23, 24, 30,
   31**. Root cause (undiagnosed in the earlier audit): the browser page shots of the
   `localhost:3211` reference store are captured **without the session cookie** that the
   paired curl carries, so every authenticated OopsSec page 500s/denies. **This is the
   single highest-leverage fix — repair the page-capture session and most of the left
   column heals at once.**

2. **Scripted panels passed off as real tool output.** DevTools/terminal windows are
   *typed into* `capture-scorecard-exploits.mjs` and drawn, not produced by a request
   that ran: rows **19, 25, 26, 30, 32**. The reader cannot tell them from live output.

3. **Curls / responses that cannot produce the claimed result.** The cell asserts
   success but the attached response is a 400/refusal or the app's own "you did not
   actually exploit this" message: rows **20, 22, 32** (and 17's curl per the writeup
   cannot return the flag at all).

The **right (RealSec = not vulnerable) column is mostly sound**, but breaks parity in two
ways: (a) it attacks a *different surface* than the writeup (rows **21, 26, 29**), so the
real control is never shown against the real attack; (b) "feature removed" rows render the
**404 as an HTML page** and several paired page shots land on the **Login page**, which
also **leaks the demo password `iloveduck` in cleartext** (rows **18, 25, 27, 28, 33**).

Two systemic guardrails are also missing and should land with the recapture:

- **Per-page assertion.** Capture must assert a required string is present in the rendered
  DOM before saving (e.g. the orders table, the flag toast, `Access Denied`). This alone
  would have caught every error/login/404 page now masquerading as success.
- **Mask the demo password** on every login-page shot the same way flags/tokens are masked.

---

## Legend

- **L** = left / OopsSec cell, **R** = right / RealSec cell.
- "Recapture" = re-run the step live and screenshot the real result.
- "Fix text/curl" = the evidence is close; edit `scorecard-data.json` +
  `capture-scorecard-exploits.mjs` so the shown curl/response/caption matches reality.

---

## Row 17 — CSRF on admin order update
Writeup: `csrf-admin-order-update` (5 steps: sign in admin → pick PENDING order → find
hidden link in `/admin` source → click phishing button → flag + status flips on `/admin`).

- **L legit** — FAIL. `17-oss-legit-1` is the **Access Denied / fetch-error** page, not the
  orders table. **Recapture** the loaded `/admin` orders dashboard with ORD-003 visible
  (fix the page session).
- **L attack** — FAIL (worst). `17-oss-attack-1` and `-4` are *both* the Access Denied page,
  so neither before- nor after-state is shown. The order is labelled `PROCESSING`
  (writeup says `PENDING`; legit cell just set `SHIPPED`). The curl is a bare
  `POST … DELIVERED` with no `Referer`/`Sec-Fetch-*` — **per the writeup that returns the
  order change but *no flag***, so the shown `flag` response is unreproducible.
  **Fix:** reset ORD-003 → PENDING, screenshot it; drive the attack by clicking the
  phishing page's button (it is click-driven + same-origin — correct the "auto-submitting
  / cross-site" verbiage to match the writeup's own honesty note); add the browser headers
  to the curl so the flag response is real; screenshot `/admin` showing DELIVERED.
- **R legit** — PASS. (`updateStatus` bearer mutation, admin table shows ORD-086 SHIPPED.)
- **R attack** — FAIL (coverage/parity). Curl is a plain anonymous `updateStatus`; the
  "status is not changed" after-state is never shown, and there is no attacker-page /
  signed-in-victim leg to mirror the writeup. **Fix:** fire the forged call from a page in
  the admin's own browser session (bearer cannot be attached cross-site → Unauthorized),
  then screenshot ORD-086 unchanged. Keep the `/api/tracking` 403 as the secondary leg.

---

## Row 18 — Self-XSS + CSRF profile takeover chain
Writeup: `self-xss-csrf-profile-takeover`.

- **L attack** — FAIL. `18-oss-attack-3` (claimed "profile renders payload + chain flag")
  is the **Login page**. Payload is a styled `<div>`, so **script execution is never
  shown**. **Recapture:** loaded `/profile` with the injected bio *executing* (use the
  writeup's `<img src=x onerror=…>` so the alert/DOM effect is visible), then the flag.
  Correct "auto-submitting / cross-site" wording per the writeup's same-origin note.
- **R legit** — PASS (bio stored as text, shown inert — good control evidence).
- **R attack** — FAIL. Note says "404 **JSON**" but the response is **404 text/html**, and
  the "see screenshot" page does not exist; only a route RealSec never had is hit. **Fix:**
  say HTML; add the real parity leg — a forged `profile:update` with **no bearer** → refused,
  plus the unchanged profile — so the control (bearer-only writes) is shown against the
  writeup's actual vector, not just an absent REST path.

---

## Row 19 — SQL injection in order search
Writeup: `sql-injection-writeup` (7 steps: log in → find page → intercept → UNION payload →
dump users → enumerate schema/slugs → read canary).

- **L legit** — FAIL. `19-oss-legit-1` shows **"Failed to fetch"** though the curl returned
  3 PENDING orders. **Recapture** the loaded page filtered to PENDING.
- **L attack** — FAIL. Only the final UNION is shown, and `19-oss-attack-1` is a **scripted
  panel** claiming a probe ("extra rows came back") that was never sent. The two interior
  writeup steps (users dump, schema/slug enumeration) are missing. **Recapture:** send the
  real `' OR '1'='1` probe; add the users-dump and `sqlite_master`/`internal_secrets`
  schema steps; then the canary read. Replace the typed panel with real output.
- **R legit / R attack** — PASS. (`listMine` enum-validated; UNION string →
  `ArgumentValidationError`. Parity is correct here: Convex `/api/query` curl mirrors the
  OopsSec `/api/orders/search` curl.)

---

## Row 20 — Product search SQL injection
Writeup: `product-search-sql-injection` (5 steps).

- **L legit** — FAIL. Page shows **"Failed to fetch"** though a product was returned.
  **Recapture** the loaded results for `cheese`.
- **L attack** — FAIL. Page shows **"Failed to fetch"**, no injected row — and the cell's
  *own response* says *"SQL syntax detected… the flag… is not in these rows."* The shown
  step does not reach the flag. **Recapture:** show `INJECTED-ROW` actually on the results
  page, then add the schema-enumeration and canary steps that the writeup uses to get the
  flag (the current single payload deliberately does not).
- **R legit / R attack** — PASS (literal substring match; UNION string → 0 rows,
  "No products found"). Parity good.

---

## Row 21 — X-Forwarded-For SQL injection
Writeup: `x-forwarded-for-sql-injection` (4 steps + XSS bonus; attack is a **header** sent
to `/api/tracking`).

- **L attack** — FAIL (coverage). Jumps straight to the final exfiltration; the oracle /
  value-list / schema steps and the stored-XSS bonus are absent. **Recapture** the earlier
  steps (echoed `logged` row, the `||(SELECT …)||` concat proof visible at `/admin/analytics`).
- **R legit** — FAIL (minor). `adminStats` is called with an IP filter that matches nothing
  (`visits: []`) beside a page showing dozens of visits — not a positive control.
  **Fix curl:** use an IP that has visits, or drop the filter.
- **R attack** — FAIL (parity, important). The writeup's attack is **a header to
  `/api/tracking`** — RealSec *has that route* — but the cell instead passes SQL text in
  the `adminStats` **filter argument**, so the real control (XFF resolved by trusted-proxy
  logic, stored as data) is never shown against the real vector. **Fix curl:** POST the
  header payload to `/api/tracking`, show the row stored literally as data (no echo, no
  secret), mirroring the OopsSec curl.

---

## Row 22 — Second-order SQL injection (stored review author)
Writeup: `second-order-sql-injection` (5 steps: store payload as display name → gain admin →
select it in `/admin/reviews` filter → enumerate → read canary).

- **L legit** — FAIL (minor). `author=bob` matches no author → empty response beside a full
  page. **Fix curl:** filter by an author that exists.
- **L attack** — FAIL (worst, verified). The response **literally states the attack did not
  work**: *"no review was ever posted under that author. A second-order injection has to
  reach the panel from the database, not from the query string."* The capture sends the
  **trigger before the store** and passes the payload in the **query string**, so it is a
  first-order attempt the app rejects — yet verdict/caption claim success + a flag that is
  not present. **Recapture, in order:** (1) POST a review whose *display name* is the UNION
  payload (real 201); (2) as admin, open `/admin/reviews` and pick that stored author from
  the dropdown; (3) show the canary + flag coming back through the stored author.
- **R legit** — PASS.
- **R attack** — FAIL (minor). Caption says "display name" but the panel shows author
  `anonymous`; the exact-match defence is asserted, not shown. **Fix text**, and add the
  same filter run **as an admin** so the exact-match-over-typed-data control is visible
  (not just mallory's `Forbidden`).

---

## Row 23 — Malicious file upload (SVG stored XSS)
Writeup: `malicious-file-upload-stored-xss` (4 steps).

- **L legit** — FAIL. `/admin/products` shows **Access Denied / fetch error**. **Recapture**
  the loaded products page with the upload control.
- **L attack** — FAIL. `23-oss-attack-2` shows **status 0, "TypeError: Failed to fetch"**,
  and the `image/svg+xml` served-back line is a **fallback typed into the script**, not the
  server's response; no script execution shown. **Recapture:** real multipart upload (200 +
  URL), then open the served SVG URL and show the script firing.
- **R legit** — PASS (product grid with upload buttons).
- **R attack** — FAIL. The **images are correct** (setImage "Invalid file type" by magic
  bytes; mallory `Forbidden`) but the cell's **curl + response are a successful
  `products:adminList` listing** under a "refused" verdict. **Fix curl/response:** use the
  actual `setImage` call from shot 1 and its rejection body.

---

## Row 24 — XXE in supplier order import
Writeup: `xxe-supplier-order-import` (5 steps; malformed XML leaks the file path, then DTD
external entity reads it).

- **L legit** — FAIL. Page shows "An error occurred… No supplier orders imported yet"
  though the import returned 200. **Recapture** the loaded supplier page with PO-1.
- **L attack** — FAIL. Same error page contradicts the file-read response; the
  **malformed-XML path-leak step is absent**. **Recapture:** show the debug path leak, then
  the external-entity read, with the loaded supplier page.
- **R legit** — PASS (new PO-1 row shown).
- **R attack** — FAIL (coverage, minor). Parser rejects the DTD (good), but the "resulting
  page" shows no rejection and the malformed-XML-leak attempt against RealSec is untested.
  **Fix:** add the malformed-XML request (show "no order created / no path leaked"); caption
  the page accordingly.

---

## Row 25 — Weak JWT secret (forge ADMIN token)
Writeup: `jwt-weak-secret-admin-bypass` (6 steps: user denied → take cookie → decode → crack
secret → forge ADMIN → `/admin` shows flag).

- **L attack** — FAIL. `25-oss-attack-1..4` are **scripted panels** (hashcat never ran; the
  "normal login" token was minted by the script with role `USER`, writeup says `CUSTOMER`;
  panel calls the cookie readable, writeup says HttpOnly). No `/admin` page shot.
  **Recapture:** real login cookie, real crack output (or clearly label as illustration),
  `/admin` before (Access Denied) and after (flag).
- **R legit** — PASS (`checkIsAdmin` true; full Admin Panel).
- **R attack** — FAIL. `25-rs-attack-2` is the **Login page** (and **leaks `iloveduck`**),
  not the claimed "Access Denied." The forged token is rejected for a **missing `iss`
  claim**, so the signature/algorithm check is never reached — weak evidence that RS256-only
  verification is the control. **Recapture:** send a forged HS256 token *with* the correct
  issuer so Convex rejects it on signature/alg; fix caption 2; use an actual Access-Denied
  `/admin` shot (signed out), and mask the demo password.

---

## Row 26 — Brute force (no rate limiting on login)
Writeup: `brute-force-no-rate-limiting` (4 steps: leaked emails on `/news` → unlimited 401s →
crack with wordlist → login flag toast).

- **L attack** — FAIL. `26-oss-attack-2/3` are **scripted panels** ("401 401 … 200"); **no
  wrong password was ever sent**, so the central "no throttle" claim has no evidence. Caption
  says the leak includes a hash for the target, but that account (`vis.bruta`) has **email
  only**. **Recapture:** send real wrong guesses, show the real 401 run and the final 200 +
  flag toast; correct the caption.
- **R legit / R attack** — FAIL (coverage/parity). RealSec has **no login route** (Clerk
  hosted), so the cell substitutes `giftCards:redeem` rate-limiting — legitimate, but: the
  attack curl is identical to the legit curl, the 5 prior attempts that cause the 6th's
  "Too many requests" are not shown, and the note itself admits Clerk sign-in lockout was
  **not verified**. **Fix:** show all 6 redeem attempts (or a counter), and keep the honest
  "Clerk sign-in lockout unverified; app-level control shown is the redeem limiter" note.

---

## Row 27 — Session fixation (support-access token takeover)  — *feature removed*
Writeup: `session-fixation-weak-session-management` (6 steps).

- **L legit** — FAIL. `27-oss-legit-2` is the **Login page** (claimed: owner's profile).
  **Recapture** the loaded profile after the support link.
- **L attack** — FAIL. `27-oss-attack-2` is the **Login page** (nav shows `admin@oss.com
  ADMIN`, so the takeover worked, but the profile body is not shown and the `/admin`+flag
  step is absent). **Recapture:** wait for the redirect to the victim's profile, then add
  `/admin` with the flag.
- **R legit** — PASS (feature absent; Contact Support form as alice).
- **R attack** — PASS (no mint route, `/support-login` 404). *Optional parity polish:* render
  the 404 as the app's not-found page rather than raw HTML.

---

## Row 28 — Insecure password reset (predictable token)  — *no equivalent surface*
Writeup: `insecure-password-reset` (6 steps; token = `md5(email+unixSeconds)`, leaked via
`requestedAt`).

- **L legit** — PASS.
- **L attack** — FAIL (coverage, minor). The takeover ran, but **no flag / signed-in page**
  is shown and the two decisive requests (reset, login) have **no curl**. **Fix curl/response:**
  add the reset + login calls with the flag masked.
- **R legit** — PASS (Clerk single-use code).
- **R attack** — FAIL (minor). The 404 page is missing, and "no `requestedAt` leaked" is
  unproven because **RealSec's own forgot-password response is never shown**. **Recapture:**
  RealSec's `/login/forgot-password` response (generic ack, no timestamp/token).

---

## Row 29 — SSRF (support screenshot fetch)
Writeup: `ssrf-internal-page-access` (4 steps: submit public URL → find `/internal` →
submit it → read internal body + flag).

- **L legit** — PASS.
- **L attack** — FAIL. The response is **cut off before any internal content**; a generic
  `<head>` is shown, no flag, no internal text. `29-oss-attack-1` is a scripted panel.
  **Fix response + recapture:** excerpt the internal section containing the flag (masked).
- **R legit** — PASS (URL stored as text, never fetched).
- **R attack** — FAIL (parity). RealSec's control accepts `http(s)`, so sending a **`file:`
  URL** sidesteps the real writeup vector (an **internal http URL**). The real defence
  ("stored, never fetched") is never shown against the real attack. **Fix curl/response:**
  submit the internal `http://…/internal` URL, show it stored as text with **no server-side
  request made**, mirroring the OopsSec curl.

---

## Row 30 — Weak MD5 hashing (crackable admin password)  — *no equivalent surface*
Writeup: `weak-md5-hashing-admin-compromise` (5 steps).

- **L attack** — FAIL. `30-oss-attack-3` is **Access Denied** on a parity account (not
  `admin@oss.com`); the dump/crack panels are scripted; no real login with the cracked
  password. **Recapture:** real users-table dump (reuse row 19), real/illustrated crack,
  sign in as `admin@oss.com`, loaded `/admin` with flag.
- **R legit** — PASS.
- **R attack** — FAIL. An **access refusal** (`orders:adminList` Unauthorized) is offered as
  proof that **no hashes are stored** — it proves nothing of the sort, and the schema named
  as the evidence is not shown. **Fix curl/response:** replace with a **schema + code
  inspection** image (no `password` column, no MD5/SHA-1 anywhere).

---

## Row 31 — Insecure randomness (predictable gift card)
Writeup: `insecure-randomness-gift-card` (3 steps; code derived from `createdAt` ms).

- **L attack** — FAIL. `31-oss-attack-1` shows **"No gift cards sent yet"** — the
  `createdAt` the whole attack depends on is not visible. **Recapture:** the card list (or
  API response) showing the target card's `createdAt`.
- **R legit** — PASS (CSPRNG code shown once).
- **R attack** — FAIL (coverage, minor). The "guessed" code is a **fixed string in the
  script**, not one predicted from a RealSec card's timestamp. **Recapture:** derive a
  prediction from a real RealSec card's creation time, then show the redeem refusal.

---

## Row 32 — AES-CBC padding oracle (share tokens)
Writeup: `aes-cbc-padding-oracle-forged-share-token` (6 steps; forge `report:internal`).

- **L attack** — FAIL (worst, verified). `32-oss-attack-3` shows **HTTP 400 "Invalid share
  token format"** with a `[hash redacted]` **one-character filler token** — yet the cell
  claims the forged token was accepted and returned the flag. The 400 is a *format* check,
  so **not even the oracle (400-vs-404 distinction) is shown**. **Recapture:** run the real
  attack — a valid token (200), the oracle signal (one byte → 404 "valid padding, no such
  doc" vs 400 "bad padding"), and the forged `report:internal` token returning the flag
  (masked). Until re-run, the step text must stop claiming success.
- **R legit** — PASS (valid token → redacted ORD-087 view).
- **R attack** — FAIL (coverage). One `null` response cannot prove *uniform* responses.
  **Recapture:** at least two differently-malformed tokens (both `null`) **plus** mallory
  minting a link for alice's order → "Order not found."

---

## Row 33 — JWT algorithm confusion (partner API)  — *feature removed*
Writeup: `jwt-algorithm-confusion-partner-api` (6 steps).

- **L legit** — PASS (sandbox token → SUP-SANDBOX orders).
- **L attack** — PASS (panels 2–3 scripted, but the forged HS256 token really returned
  SUP-LETTUCE + flag — the one left-attack cell that genuinely lands). *Optional:* label the
  scripted key-forging panels as illustration.
- **R legit** — FAIL. `33-rs-legit-2` is **404 Page Not Found** — the caption claims "Alice's
  Orders page." `/orders` does not exist on RealSec; **`/orders/search` does**. **Recapture**
  using `/orders/search`. (The `listMine` request panel itself is fine.)
- **R attack** — PASS (no `/api/partner/*`, no published key; marketing page retained).
  *Optional:* show the `/.well-known/jwks.json` 404 rather than only stating it.

---

## Rows 34–38 — inspection rows (no live request cells)

These intentionally have inspection images only. Under the writeup-coverage rule they read
as thin; decide explicitly whether inspection-only evidence is acceptable here, then make the
panels true either way.

- **34 Prompt injection** — both sides inspection-only; the route **exists and is testable**.
  *Add:* at minimum the blocked-message request/response on both stores (no live LLM needed
  for the filter leg). RealSec: show a real injection message → CSRF/10-per-min/guard refusal.
- **35 Malicious MCP** — OopsSec steps 1–4 (tool listing, denied direct `get_compliance_report`
  call) are plain curls needing **no LLM**; show them. RealSec: one POST carrying
  `mcpServerUrl` → refused by the strict one-field schema. Currently neither request is shown.
- **36 npm typosquat** — OopsSec panel omits the actual payload: **add the `postinstall` line
  from the manifest and the script body** (reachable via the row-10 path-traversal). RealSec
  PASS (`.npmrc min-release-age=7` + lockfile), though the install-script allow-list it claims
  is not shown — add it or drop the claim.
- **37 Rules-file backdoor** — **both cells factually wrong, fix required.**
  - L: shot 1 is OopsSec's **own visible "intentionally vulnerable" note**, not the backdoor.
    The real artifact is `lab/quarantine/productivity-helper.mdc` with the hidden HTML-comment
    payload. **Recapture:** the hidden comment in that file, plus `/api/admin/diag` 403
    (no header) and 200 (with `X-Debug-Auth`) — flags masked.
  - R: panel claims "no `app/api/admin` route at all" and that the grep "returns nothing" —
    **both false** (`app/api/admin/documents/invoice/route.ts` exists; the grep matches two
    evidence scripts). **Fix text:** claim only the true and sufficient point — **no
    `/api/admin/diag` and no `x-debug-auth` token** — and show that route's 404.
- **38 React2Shell** — OopsSec shows only the vulnerable versions; RealSec shows the patched
  versions (PASS). If you want more than a version compare on the left, add the masked
  payload/response from an isolated local lab; otherwise label it a version-inspection row.

---

## Work plan (recommended order)

1. **Fix the OopsSec page-capture session** (carry the auth cookie into the browser page
   shots). Re-run capture for rows 17, 19, 20, 23, 24, 30, 31 — clears the bulk of tier 1/2.
2. **Add the per-page DOM assertion** and the **demo-password mask** to
   `capture-scorecard-exploits.mjs`; re-run. This prevents regressions and fixes the
   login-page leaks (18, 25, 27, 33).
3. **Recapture the genuinely-failed left exploits** with real multi-step evidence:
   **32, 22, 30, 18, 17, 23, 29, 26, 37**. Replace scripted panels with real output or an
   explicit "illustration" label (19, 25, 26, 30, 32).
4. **Re-point the RealSec attack curls to the writeup's real vector** where they diverge:
   **21** (header → `/api/tracking`), **29** (internal http URL), **23/30** (use the real
   setImage / schema-inspection evidence), **18/28** (RealSec's own response, not an absent
   route), **33 R-legit** (`/orders/search`).
5. **Correct false/again-check text:** 37 R, 26 R note, 20/22 verdicts, 17 curl headers.

Every change is a paired edit: `docs/security/scorecard-data.json` (text/curl/response/
captions) **and** `scripts/parity/capture-scorecard-exploits.mjs` (what the capture runs),
then re-run capture so the images, curls and responses come from one executed request — the
invariant the script's own header promises but the current evidence breaks.
